package sip

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-sctp"
)

type sctpTestSocket struct {
	net.Conn
	mu       sync.Mutex
	messages [][]byte
	sent     [][]byte
	sendInfo []sctp.SndInfo
	max      int
	writeErr error
	short    bool
	closes   int
}

func (*sctpTestSocket) LocalAddr() net.Addr {
	return &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Port: 5060}
}
func (*sctpTestSocket) RemoteAddr() net.Addr {
	return &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}, Port: 5070}
}
func (*sctpTestSocket) SetReadDeadline(time.Time) error { return nil }
func (s *sctpTestSocket) Close() error                  { s.mu.Lock(); defer s.mu.Unlock(); s.closes++; return nil }
func (s *sctpTestSocket) ReadMsg(max int) ([]byte, sctp.RcvInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.max = max
	if len(s.messages) == 0 {
		return nil, sctp.RcvInfo{}, io.EOF
	}
	data := s.messages[0]
	s.messages = s.messages[1:]
	if len(data) > max {
		return data[:max], sctp.RcvInfo{}, sctp.ErrMessageTooLong
	}
	return data, sctp.RcvInfo{Stream: 3}, nil
}
func (s *sctpTestSocket) SendMsgContext(_ context.Context, data []byte, opts sctp.SendOptions) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, bytes.Clone(data))
	s.sendInfo = append(s.sendInfo, *opts.Info)
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	if s.short {
		return len(data) - 1, nil
	}
	return len(data), nil
}

func sctpTestRequest(body []byte) *Request {
	req := NewRequest(OPTIONS, Uri{Scheme: "sip", Host: "example.test"})
	req.SetBody(body)
	return req
}

func sctpTestConnection(t *testing.T, socket *sctpTestSocket) (*TransportSCTP, *SCTPConnection) {
	t.Helper()
	tr := &TransportSCTP{}
	tr.init(NewParser())
	tr.active.Store(1)
	c := &SCTPConnection{conn: socket, transport: tr, refcount: 2}
	tr.pool.Add("peer", c)
	t.Cleanup(func() { _ = c.Close() })
	return tr, c
}

func TestSCTPOneMessagePerSend(t *testing.T) {
	socket := &sctpTestSocket{}
	_, c := sctpTestConnection(t, socket)
	var writers sync.WaitGroup
	for i := range 8 {
		writers.Go(func() {
			if err := c.WriteMsg(sctpTestRequest(bytes.Repeat([]byte{byte(i), 0, 0xff}, 3000))); err != nil {
				t.Error(err)
			}
		})
	}
	writers.Wait()
	if len(socket.sent) != 8 {
		t.Fatalf("%d sends", len(socket.sent))
	}
	for i, data := range socket.sent {
		msg, err := NewParser().ParseSIP(data)
		if err != nil {
			t.Fatal(err)
		}
		if len(msg.Body()) != 9000 {
			t.Fatalf("body length %d", len(msg.Body()))
		}
		if socket.sendInfo[i].PPID != 0 || socket.sendInfo[i].Flags != sctp.SendUnordered {
			t.Fatalf("metadata %+v", socket.sendInfo[i])
		}
	}
}

func TestSCTPWriteFailureEvicts(t *testing.T) {
	for _, short := range []bool{false, true} {
		t.Run(map[bool]string{false: "error", true: "short"}[short], func(t *testing.T) {
			socket := &sctpTestSocket{short: short}
			if !short {
				socket.writeErr = io.ErrClosedPipe
			}
			tr, c := sctpTestConnection(t, socket)
			err := c.WriteMsg(sctpTestRequest(nil))
			want := io.ErrClosedPipe
			if short {
				want = io.ErrShortWrite
			}
			if !errors.Is(err, want) {
				t.Fatalf("got %v want %v", err, want)
			}
			if !c.IsClosed() || socket.closes != 1 || tr.pool.Size() != 0 {
				t.Fatal("failed association remained live")
			}
			for range 8 {
				if _, err := c.TryClose(); err != nil {
					t.Fatal(err)
				}
			}
			if c.Ref(0) < 0 || c.Ref(1) != 0 {
				t.Fatal("closed association acquired references")
			}
		})
	}
}

func TestSCTPReadMessageBoundaries(t *testing.T) {
	first, err := sctpTestRequest([]byte{0, 0, 0xff}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	second, err := sctpTestRequest(bytes.Repeat([]byte{0}, 40000)).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	socket := &sctpTestSocket{messages: [][]byte{first, second}}
	tr, c := sctpTestConnection(t, socket)
	var messages []Message
	tr.readConnection(c, func(msg Message) { messages = append(messages, msg) })
	if len(messages) != 2 {
		t.Fatalf("got %d messages", len(messages))
	}
	if !bytes.Equal(messages[0].Body(), []byte{0, 0, 0xff}) || len(messages[1].Body()) != 40000 {
		t.Fatal("message body changed")
	}
	for _, msg := range messages {
		if msg.Transport() != "SCTP" || msg.Source() != "192.0.2.2:5070" {
			t.Fatalf("message properties %s %s", msg.Transport(), msg.Source())
		}
	}
	if socket.max != tr.Config.MaxMessageSize || !c.IsClosed() {
		t.Fatal("message budget or EOF cleanup lost")
	}
}

func TestSCTPRejectsOversizeAndCoalescedRecords(t *testing.T) {
	data, err := sctpTestRequest(nil).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range [][]byte{bytes.Repeat([]byte("x"), 65536), append(bytes.Clone(data), data...)} {
		socket := &sctpTestSocket{messages: [][]byte{record}}
		tr, c := sctpTestConnection(t, socket)
		tr.readConnection(c, func(Message) { t.Error("invalid record delivered") })
		if !c.IsClosed() {
			t.Fatal("invalid association not closed")
		}
	}
}

func TestSCTPAdmissionBudget(t *testing.T) {
	tr := &TransportSCTP{Config: SCTPConfig{MaxConnections: 2}}
	tr.init(NewParser())
	first, second, third := tr.acquire(), tr.acquire(), tr.acquire()
	if !first || !second || third {
		t.Fatal("connection limit not enforced")
	}
	tr.active.Add(-1)
	if !tr.acquire() {
		t.Fatal("connection slot not reusable")
	}
}

func TestSCTPClosedWriteAndLastRelease(t *testing.T) {
	socket := &sctpTestSocket{}
	_, c := sctpTestConnection(t, socket)
	if n, err := c.TryClose(); n != 1 || err != nil {
		t.Fatalf("first release: %d %v", n, err)
	}
	if n, err := c.TryClose(); n != 0 || err != nil {
		t.Fatalf("last release: %d %v", n, err)
	}
	if !c.IsClosed() || c.Ref(1) != 0 {
		t.Fatal("last release did not atomically prevent acquisition")
	}
	if err := c.WriteMsg(sctpTestRequest(nil)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed write: %v", err)
	}
	if len(socket.sent) != 0 || socket.closes != 1 {
		t.Fatal("closed association sent data or closed twice")
	}
}

func TestSCTPMessageSizeConfiguration(t *testing.T) {
	parser := NewParser()
	tr := &TransportSCTP{Config: SCTPConfig{MaxMessageSize: 100000}}
	tr.init(parser)
	if tr.parser.MaxMessageLength != 100000 || parser.MaxMessageLength != 65535 {
		t.Fatal("SCTP limit did not stay local to transport")
	}
	for _, conf := range []SCTPConfig{{MaxMessageSize: -1}, {MaxConnections: -1}} {
		tr := &TransportSCTP{Config: conf}
		tr.init(NewParser())
		if _, err := tr.socketConfig(); err == nil {
			t.Fatal("invalid resource budget accepted")
		}
	}
}

func TestSCTPDefaults(t *testing.T) {
	tr := &TransportSCTP{}
	tr.init(NewParser())
	conf, err := tr.socketConfig()
	if err != nil {
		t.Fatal(err)
	}
	if conf.NoDelay == nil || !*conf.NoDelay {
		t.Fatal("SCTP_NODELAY must default to true")
	}
	info := tr.sendInfo(nil)
	if info.Stream != 0 || info.PPID != 0 || info.Flags != sctp.SendUnordered {
		t.Fatalf("default send policy: %+v", info)
	}
	if tr.Config.MaxMessageSize != 65535 {
		t.Fatalf("message budget: %d", tr.Config.MaxMessageSize)
	}
	if tr.Config.MaxConnections <= 0 || tr.Config.ReadTimeout <= 0 || tr.Config.WriteTimeout <= 0 {
		t.Fatal("resource budgets missing")
	}
}

func TestSCTPExplicitConfig(t *testing.T) {
	off := false
	tr := &TransportSCTP{Config: SCTPConfig{NoDelay: &off, Ordered: true, MaxMessageSize: 1024, InitMsg: sctp.InitMsg{OutStreams: 4, MaxInStreams: 8}, StreamSelector: func(Message) uint16 { return 2 }}}
	tr.init(NewParser())
	conf, err := tr.socketConfig()
	if err != nil {
		t.Fatal(err)
	}
	if *conf.NoDelay || conf.InitMsg.OutStreams != 4 || conf.InitMsg.MaxInStreams != 8 {
		t.Fatalf("config lost: %+v", conf)
	}
	info := tr.sendInfo(nil)
	if info.Stream != 2 || info.Flags != 0 || info.PPID != 0 {
		t.Fatalf("send policy: %+v", info)
	}
}

func TestSCTPAddress(t *testing.T) {
	addr, err := sctpTransportAddr(Addr{IP: net.ParseIP("192.0.2.1"), Port: 5060}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(addr.IPs) != 1 || addr.IPs[0] != netip.MustParseAddr("192.0.2.1") || addr.Port != 5060 {
		t.Fatalf("address: %+v", addr)
	}
	multi := &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, Port: 5070}
	addr, err = sctpTransportAddr(Addr{}, multi)
	if err != nil {
		t.Fatal(err)
	}
	addr.IPs[0] = netip.MustParseAddr("192.0.2.3")
	if multi.IPs[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatal("configured address was aliased")
	}
	for _, port := range []int{-1, 65536} {
		if _, err := sctpTransportAddr(Addr{Port: port}, nil); err == nil {
			t.Fatalf("accepted port %d", port)
		}
	}
}

func TestSCTPAssociationNotifications(t *testing.T) {
	tr := &TransportSCTP{}
	tr.init(NewParser())
	conf, err := tr.socketConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err := conf.NotificationHandler(&sctp.AssocChange{State: sctp.AssocCommUp}); err != nil {
		t.Fatal(err)
	}
	for _, state := range []sctp.AssocChangeState{sctp.AssocCommLost, sctp.AssocShutdownComplete, sctp.AssocCantStart} {
		if err := conf.NotificationHandler(&sctp.AssocChange{State: state}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("state %v: %v", state, err)
		}
	}
}

func TestSCTPLocalWriteRefusals(t *testing.T) {
	socket := &sctpTestSocket{}
	tr, c := sctpTestConnection(t, socket)
	var observed []error
	tr.writePolicy = &outboundPolicy{observer: func(_ TransportWriteProps, _ []byte, err error) {
		observed = append(observed, err)
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.WriteMsgContext(ctx, sctpTestRequest(nil)); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled write returned %v", err)
	}
	tr.Config.MaxMessageSize = 1
	if err := c.WriteMsg(sctpTestRequest(nil)); !errors.Is(err, ErrMessageTooLarge) {
		t.Errorf("oversized write returned %v", err)
	}
	if len(observed) != 2 || !errors.Is(observed[0], context.Canceled) || !errors.Is(observed[1], ErrMessageTooLarge) {
		t.Errorf("write results %v", observed)
	}
	if len(socket.sent) != 0 || c.IsClosed() || tr.pool.Size() != 1 {
		t.Fatal("local refusal changed the association")
	}
}

func TestSCTPZeroByteCancellationDuringSend(t *testing.T) {
	socket := &sctpTestSocket{writeErr: context.Canceled}
	tr, c := sctpTestConnection(t, socket)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tr.Config.StreamSelector = func(Message) uint16 { cancel(); return 0 }
	if err := c.WriteMsgContext(ctx, sctpTestRequest(nil)); !errors.Is(err, context.Canceled) {
		t.Fatalf("write returned %v", err)
	}
	if c.IsClosed() || tr.pool.Size() != 1 {
		t.Fatal("canceled writer closed the shared association")
	}
}

func TestSCTPWriteTimeoutEvicts(t *testing.T) {
	socket := &sctpTestSocket{writeErr: context.DeadlineExceeded}
	tr, c := sctpTestConnection(t, socket)
	tr.Config.WriteTimeout = time.Millisecond
	tr.Config.StreamSelector = func(Message) uint16 { time.Sleep(20 * time.Millisecond); return 0 }
	if err := c.WriteMsg(sctpTestRequest(nil)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("write returned %v", err)
	}
	if !c.IsClosed() || tr.pool.Size() != 0 {
		t.Fatal("stalled association stayed in the pool")
	}
}
