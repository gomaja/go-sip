package sip

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

func TestListenPortsRetainEveryRegistration(t *testing.T) {
	l := NewTransportLayer(net.DefaultResolver, NewParser(), nil)
	l.addListenPort("udp", 5060)
	l.addListenPort("udp", 5061)
	got := l.ListenPorts("udp")
	if len(got) != 2 || got[0] != 5060 || got[1] != 5061 {
		t.Fatalf("ports = %v, want [5060 5061]", got)
	}
	got[0] = 0
	if l.GetListenPort("udp") != 5060 {
		t.Fatal("returned ports alias internal slice")
	}
}

func TestListenPortConcurrentRegistration(t *testing.T) {
	l := NewTransportLayer(net.DefaultResolver, NewParser(), nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for j := 0; j < 100; j++ {
				l.addListenPort("tcp", 5000+j)
				_ = l.GetListenPort("tcp")
				_ = l.ListenPorts("tcp")
			}
		})
	}
	wg.Wait()
	if len(l.ListenPorts("tcp")) != 800 {
		t.Fatal("lost registered ports")
	}
}

func TestParseFailuresDoNotLogPayload(t *testing.T) {
	const secret = "private-untrusted-payload"
	for _, transport := range []string{"UDP", "TCP", "WS"} {
		t.Run(transport, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			data := []byte(secret + "\r\n\r\n")
			switch transport {
			case "UDP":
				tr := &TransportUDP{log: logger}
				tr.init(NewParser())
				tr.parseAndHandle(data, "127.0.0.1:1", func(Message) { t.Fatal("parsed invalid input") })
			case "TCP":
				tr := &TransportTCP{log: logger}
				tr.init(NewParser())
				_ = tr.parseStream(NewParser().NewSIPStream(), data, "127.0.0.1:1", func(Message) { t.Fatal("parsed invalid input") })
			case "WS":
				tr := &TransportWS{log: logger}
				tr.init(NewParser())
				_ = tr.parseMessage(data, "127.0.0.1:1", func(Message) { t.Fatal("parsed invalid input") })
			}
			logs := buf.String()
			if strings.Contains(logs, secret) {
				t.Fatalf("payload leaked into logs: %s", logs)
			}
			if strings.Contains(logs, "level=ERROR") {
				t.Fatalf("parse failure at Error: %s", logs)
			}
			for _, key := range []string{"transport=", "raddr=", "bytes=", "error="} {
				if !strings.Contains(logs, key) {
					t.Fatalf("missing %s in %s", key, logs)
				}
			}
		})
	}
}

type wssFailureConn struct {
	net.Conn
	closed      bool
	deadlineErr error
	resets      int
}

func (c *wssFailureConn) Close() error { c.closed = true; return nil }
func (c *wssFailureConn) SetDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		c.resets++
	}
	return c.deadlineErr
}
func (c *wssFailureConn) Write([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (c *wssFailureConn) Read([]byte) (int, error)  { return 0, io.EOF }
func (c *wssFailureConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1000}
}
func (c *wssFailureConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1001}
}

func TestWSSClosesConnectionOnSetupFailure(t *testing.T) {
	for _, failure := range []string{"uri", "deadline", "upgrade"} {
		t.Run(failure, func(t *testing.T) {
			conn := &wssFailureConn{}
			tr := &TransportWSS{TransportWS: &TransportWS{}}
			tr.init(NewParser(), &tls.Config{})
			if failure == "uri" {
				tr.DialURI = func(string) string { return "%" }
			}
			if failure == "deadline" {
				conn.deadlineErr = errors.New("deadline failure")
			}
			tr.DialerCreate = func(net.Addr) ws.Dialer {
				return ws.Dialer{NetDial: func(context.Context, string, string) (net.Conn, error) { return conn, nil }, TLSClient: func(net.Conn, string) net.Conn { return conn }}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_, err := tr.CreateConnection(ctx, Addr{}, Addr{IP: net.IPv4(127, 0, 0, 1), Port: 1001}, func(Message) {})
			if err == nil {
				t.Fatal("expected setup failure")
			}
			if failure == "deadline" && !strings.Contains(err.Error(), "set WSS deadline") {
				t.Fatalf("deadline error discarded: %v", err)
			}
			if !conn.closed {
				t.Fatalf("connection leaked on %s failure: %v", failure, err)
			}
		})
	}
}

type m1Tracer struct {
	reads  atomic.Int64
	writes atomic.Int64
}

func (t *m1Tracer) SIPTraceRead(string, string, string, []byte)  { t.reads.Add(1) }
func (t *m1Tracer) SIPTraceWrite(string, string, string, []byte) { t.writes.Add(1) }

type m1TraceConn struct{ net.Conn }

func (m1TraceConn) SetReadDeadline(time.Time) error  { return nil }
func (m1TraceConn) SetWriteDeadline(time.Time) error { return nil }
func (m1TraceConn) Close() error                     { return nil }
func (m1TraceConn) Write(b []byte) (int, error)      { return len(b), nil }
func (m1TraceConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (m1TraceConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (m1TraceConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2} }

func TestTracerConcurrentConfiguration(t *testing.T) {
	defer SIPDebug.Store(false)
	defer SIPDebugTracer(nil)
	global := &m1Tracer{}
	SIPDebugTracer(global)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for j := 0; j < 100; j++ {
				SIPDebug.Store(j%2 == 0)
				SIPDebugTracer(global)
				logSIPRead("TCP", "local", "remote", nil)
				logSIPWrite("TCP", "local", "remote", nil)
			}
		})
	}
	wg.Wait()
	if global.reads.Load() != 800 || global.writes.Load() != 800 {
		t.Fatal("lost traces")
	}
}

func TestTransportLayerTracerIsIndependent(t *testing.T) {
	SIPDebug.Store(false)
	first, second := &m1Tracer{}, &m1Tracer{}
	a := NewTransportLayer(net.DefaultResolver, NewParser(), nil, WithTransportLayerTracer(first))
	b := NewTransportLayer(net.DefaultResolver, NewParser(), nil, WithTransportLayerTracer(second))
	for _, transport := range []string{"TCP", "TLS", "WS", "WSS", "UDP"} {
		switch transport {
		case "TCP":
			_, _ = a.tcp.newConnection(m1TraceConn{}, 1).Write([]byte("a"))
			_, _ = b.tcp.newConnection(m1TraceConn{}, 1).Write([]byte("b"))
		case "TLS":
			_, _ = a.tls.newConnection(m1TraceConn{}, 1).Write([]byte("a"))
			_, _ = b.tls.newConnection(m1TraceConn{}, 1).Write([]byte("b"))
		case "WS":
			_, _ = a.ws.newConnection(m1TraceConn{}, 1, false).Write([]byte("a"))
			_, _ = b.ws.newConnection(m1TraceConn{}, 1, false).Write([]byte("b"))
		case "WSS":
			_, _ = a.wss.newConnection(m1TraceConn{}, 1, false).Write([]byte("a"))
			_, _ = b.wss.newConnection(m1TraceConn{}, 1, false).Write([]byte("b"))
		case "UDP":
			ac := &UDPConnection{PacketConn: m1TracePacketConn{}, tracer: a.udp.tracer}
			bc := &UDPConnection{PacketConn: m1TracePacketConn{}, tracer: b.udp.tracer}
			if _, err := ac.WriteTo([]byte("a"), m1TracePacketConn{}.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			if _, err := bc.WriteTo([]byte("b"), m1TracePacketConn{}.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if first.writes.Load() != 5 || second.writes.Load() != 5 {
		t.Fatalf("per-layer traces lost: %d %d", first.writes.Load(), second.writes.Load())
	}
}

type m1ReadyPacketConn struct {
	net.PacketConn
	ready *bool
	t     *testing.T
}

func (c m1ReadyPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060}
}
func (c m1ReadyPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	if !*c.ready {
		c.t.Error("read before readiness")
	}
	return 0, nil, net.ErrClosed
}
func (c m1ReadyPacketConn) Close() error { return nil }

type m1ReadyListener struct {
	ready *bool
	t     *testing.T
}

func (c m1ReadyListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060} }
func (c m1ReadyListener) Accept() (net.Conn, error) {
	if !*c.ready {
		c.t.Error("accept before readiness")
	}
	return nil, net.ErrClosed
}
func (c m1ReadyListener) Close() error { return nil }

func TestTransportReadinessAfterRegistration(t *testing.T) {
	for _, network := range []string{"udp", "tcp", "tls", "ws", "wss"} {
		t.Run(network, func(t *testing.T) {
			l := NewTransportLayer(net.DefaultResolver, NewParser(), nil)
			ready := false
			callback := func() {
				if l.GetListenPort(network) != 5060 {
					t.Error("readiness before port registration")
				}
				if network == "udp" && l.udp.pool.getUnref("127.0.0.1:5060") == nil {
					t.Error("readiness before UDP pool registration")
				}
				ready = true
			}
			if network == "udp" {
				_ = l.ServeUDPWithReady(m1ReadyPacketConn{ready: &ready, t: t}, callback)
			} else {
				listener := m1ReadyListener{ready: &ready, t: t}
				switch network {
				case "tcp":
					_ = l.ServeTCPWithReady(listener, callback)
				case "tls":
					_ = l.ServeTLSWithReady(listener, callback)
				case "ws":
					_ = l.ServeWSWithReady(listener, callback)
				case "wss":
					_ = l.ServeWSSWithReady(listener, callback)
				}
			}
			if !ready {
				t.Fatal("readiness callback never called")
			}
		})
	}
}

type wssResetFailureConn struct {
	net.Conn
	closed   bool
	resetErr error
}

func (c *wssResetFailureConn) SetDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		return c.resetErr
	}
	return c.Conn.SetDeadline(deadline)
}
func (c *wssResetFailureConn) Close() error { c.closed = true; return c.Conn.Close() }

func TestWSSClosesConnectionOnDeadlineResetFailure(t *testing.T) {
	client, server := net.Pipe()
	resetErr := errors.New("reset deadline failed")
	conn := &wssResetFailureConn{Conn: client, resetErr: resetErr}
	done := make(chan error, 1)
	go func() { _, err := m1UpgradeSIP(server); _ = server.Close(); done <- err }()
	tr := &TransportWSS{TransportWS: &TransportWS{}}
	tr.init(NewParser(), &tls.Config{})
	tr.DialerCreate = func(net.Addr) ws.Dialer {
		return ws.Dialer{NetDial: func(context.Context, string, string) (net.Conn, error) { return conn, nil }, TLSClient: func(net.Conn, string) net.Conn { return conn }}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := tr.CreateConnection(ctx, Addr{}, Addr{IP: net.IPv4(127, 0, 0, 1), Port: 1001}, func(Message) {})
	if !errors.Is(err, resetErr) {
		t.Fatalf("deadline reset error discarded: %v", err)
	}
	if !conn.closed {
		t.Error("connection leaked on reset failure")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTransportLayerTracerWithCustomTransportOptionOrder(t *testing.T) {
	tracer := &m1Tracer{}
	layer := NewTransportLayer(net.DefaultResolver, NewParser(), nil, WithTransportLayerTransports(TransportsConfig{UDP: &TransportUDP{}}), WithTransportLayerTracer(tracer))
	if layer.udp.tracer != tracer {
		t.Fatal("tracer lost when custom transport option precedes tracer option")
	}
}

type m1TracePacketConn struct{ net.PacketConn }

func (m1TracePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (m1TracePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }

func m1WSSWithPipe(client net.Conn) *TransportWSS {
	tr := &TransportWSS{TransportWS: &TransportWS{}}
	tr.init(NewParser(), &tls.Config{})
	tr.DialerCreate = func(net.Addr) ws.Dialer {
		return ws.Dialer{NetDial: func(context.Context, string, string) (net.Conn, error) { return client, nil }, TLSClient: func(net.Conn, string) net.Conn { return client }}
	}
	return tr
}

func TestWSSCancellationWithoutDeadlineClosesSetup(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	requestRead := make(chan error, 1)
	go func() { _, err := http.ReadRequest(bufio.NewReader(server)); requestRead <- err }()
	tr := m1WSSWithPipe(client)
	cause := errors.New("setup canceled by caller")
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(cause)
	result := make(chan error, 1)
	go func() {
		_, err := tr.CreateConnection(ctx, Addr{}, Addr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, func(Message) {})
		result <- err
	}()
	if err := <-requestRead; err != nil {
		t.Fatal(err)
	}
	cancel(cause)
	select {
	case err := <-result:
		if !errors.Is(err, cause) {
			t.Fatalf("cancellation cause lost: %v", err)
		}
	case <-time.After(time.Second):
		_ = server.Close()
		if err := <-result; err == nil {
			t.Error("setup succeeded after force closing peer")
		}
		t.Fatal("WSS setup remained blocked after context cancellation")
	}
}

func TestWSSSuccessfulSetupSurvivesLaterCancellation(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	serverUpgraded := make(chan error, 1)
	go func() { _, err := m1UpgradeSIP(server); serverUpgraded <- err }()
	tr := m1WSSWithPipe(client)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	received := make(chan Message, 1)
	connection, err := tr.CreateConnection(ctx, Addr{}, Addr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, func(msg Message) { received <- msg })
	if err != nil {
		t.Fatal(err)
	}
	if err := <-serverUpgraded; err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	cancel()
	// A canceled setup context must no longer own the established connection.
	time.Sleep(20 * time.Millisecond)
	written := make(chan error, 1)
	go func() { written <- wsutil.WriteServerMessage(server, ws.OpText, testRawOptions("after-setup-cancel")) }()
	select {
	case msg := <-received:
		if msg.CallID() == nil || msg.CallID().Value() != "after-setup-cancel" {
			t.Fatalf("wrong message after setup cancellation: %v", msg)
		}
	case <-time.After(time.Second):
		t.Fatal("established connection closed by later setup cancellation")
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

type m1WSSBlockingCloseConn struct {
	net.Conn
	closeStarted chan struct{}
	releaseClose chan struct{}
}

func (c *m1WSSBlockingCloseConn) Close() error {
	err := c.Conn.Close()
	close(c.closeStarted)
	<-c.releaseClose
	return err
}

func TestWSSCancellationWaitsForSocketClose(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	raw := &m1WSSBlockingCloseConn{Conn: client, closeStarted: make(chan struct{}), releaseClose: make(chan struct{})}
	release := sync.OnceFunc(func() { close(raw.releaseClose) })
	defer release()
	requestRead := make(chan error, 1)
	go func() { _, err := http.ReadRequest(bufio.NewReader(server)); requestRead <- err }()
	tr := m1WSSWithPipe(raw)
	// The TLS wrapper owns the same socket but has independent Close bookkeeping.
	tr.DialerCreate = func(net.Addr) ws.Dialer {
		return ws.Dialer{NetDial: func(context.Context, string, string) (net.Conn, error) { return raw, nil }, TLSClient: func(net.Conn, string) net.Conn { return client }}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := tr.CreateConnection(ctx, Addr{}, Addr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, func(Message) {})
		result <- err
	}()
	if err := <-requestRead; err != nil {
		t.Fatal(err)
	}
	cancel()
	<-raw.closeStarted
	select {
	case err := <-result:
		t.Fatalf("setup returned before cancellation cleanup finished: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	release()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("setup remained blocked after cancellation cleanup finished")
	}
}

func m1UpgradeSIP(conn net.Conn) (ws.Handshake, error) {
	upgrader := ws.Upgrader{Protocol: func(protocol []byte) bool { return bytes.Equal(protocol, []byte("sip")) }}
	return upgrader.Upgrade(conn)
}

func TestWSCloseCancelsPendingDial(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "shared"}[reuse], func(t *testing.T) {
			tr := &TransportWS{connectionReuse: reuse}
			tr.init(NewParser())
			entered := make(chan struct{})
			tr.DialerCreate = func(net.Addr) ws.Dialer {
				return ws.Dialer{NetDial: func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(entered)
					<-ctx.Done()
					return nil, ctx.Err()
				}}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := tr.CreateConnection(ctx, Addr{}, Addr{IP: net.IPv4(127, 0, 0, 1), Port: 5060}, nil)
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("dial never started")
			}
			if err := tr.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, net.ErrClosed) || ctx.Err() != nil || tr.pool.Size() != 0 {
					t.Fatalf("dial returned %v, caller %v, pool size %d", err, ctx.Err(), tr.pool.Size())
				}
			case <-time.After(time.Second):
				t.Fatal("dial outlived transport shutdown")
			}
		})
	}
}
