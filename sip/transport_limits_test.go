package sip

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/gomaja/go-sip/internal/loglimit"
	"github.com/stretchr/testify/require"
)

func readTrunk(t *testing.T, network string, messages ...string) (ids []string, replies []int) {
	t.Helper()
	var wire bytes.Buffer
	socket := network == "WS" || network == "WSS"
	for _, msg := range messages {
		if socket {
			require.NoError(t, ws.WriteFrame(&wire, ws.MaskFrameInPlace(ws.NewTextFrame([]byte(msg)))))
		} else {
			wire.WriteString(msg)
		}
	}
	raw := &streamMemoryConn{input: bytes.NewReader(wire.Bytes())}
	handler := func(m Message) { ids = append(ids, m.CallID().Value()) }
	if socket {
		tr := &TransportWS{}
		tr.init(NewParser())
		tr.transport = network
		tr.readConnection(tr.newConnection(raw, 1, false), "local", "127.0.0.2:5060", handler)
	} else {
		tr := &TransportTCP{}
		tr.init(NewParser())
		tr.transport = network
		tr.readConnection(tr.newConnection(raw, 1), "local", "127.0.0.2:5060", handler)
	}
	for raw.output.Len() > 0 {
		data := raw.output.Bytes()
		if socket {
			header, err := ws.ReadHeader(&raw.output)
			require.NoError(t, err)
			require.LessOrEqual(t, header.Length, int64(raw.output.Len()))
			data = raw.output.Next(int(header.Length))
		}
		reply, n, err := NewParser().Parse(data, false)
		require.NoError(t, err)
		replies = append(replies, reply.(*Response).StatusCode)
		if !socket {
			raw.output.Next(n)
		}
	}
	return ids, replies
}

func TestSharedTrunkFraming(t *testing.T) {
	for _, network := range []string{"TCP", "TLS", "WS", "WSS"} {
		t.Run(network, func(t *testing.T) {
			opts := strings.ReplaceAll(string(testRawOptions("broken")), "UDP", network)
			bad := strings.Replace(opts, "Content-Length: 0", "Max-Forwards: bad\r\nl: 4", 1) + "\r\nxx"
			ack := strings.ReplaceAll(bad, "OPTIONS", "ACK")
			response := strings.Replace(bad, "OPTIONS sip:example.com SIP/2.0", "SIP/2.0 200 OK", 1)
			early := strings.Replace(opts, "Via:", "bad header\r\nVia:", 1)
			ids, replies := readTrunk(t, network, bad, ack, response, early, string(testRawOptions("next")))
			require.Equal(t, []string{"next"}, ids)
			require.Equal(t, []int{400, 400}, replies)
		})
	}
}

func TestSharedTrunkErrorBudget(t *testing.T) {
	for _, network := range []string{"TCP", "WS"} {
		t.Run(network, func(t *testing.T) {
			bad := strings.Replace(string(testRawOptions("bad")), "CSeq: 1", "CSeq: invalid", 1)
			messages := make([]string, 12)
			for i := range messages {
				messages[i] = bad
			}
			ids, replies := readTrunk(t, network, append(messages, string(testRawOptions("excess")))...)
			require.Empty(t, ids)
			require.Len(t, replies, 8)
		})
	}
}

func TestTCPBoundaryLossStopsPipeline(t *testing.T) {
	for _, framing := range []string{"", "l: +1", "Content-Length: 0\r\nL: 0", "l: 65536", "Content-Length: 0\r\n more", "X: " + strings.Repeat("x", 16384) + "\r\nl: 0"} {
		bad := strings.Replace(string(testRawOptions("lost")), "Content-Length: 0", framing, 1)
		ids, _ := readTrunk(t, "TCP", bad, string(testRawOptions("after")))
		require.Empty(t, ids)
	}
}

func TestTCPAbsoluteBodyDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := &TransportTCP{ReadTimeout: time.Minute * 2}
		tr.init(NewParser())
		server, client := net.Pipe()
		defer closeTestTransport(t, client)
		conn := tr.newConnection(server, 1)
		go tr.readConnection(conn, "local", "peer", func(Message) { t.Error("partial body delivered") })
		_, err := client.Write(bytes.Replace(testRawOptions("body"), []byte("Length: 0"), []byte("Length: 200"), 1))
		require.NoError(t, err)
		for range 4 {
			synctest.Wait()
			time.Sleep(9 * time.Second)
			if conn.IsClosed() {
				break
			}
			_, _ = client.Write([]byte("x"))
		}
		synctest.Wait()
		require.True(t, conn.IsClosed(), "trickled bytes extended body deadline")
	})
}

func TestInboundStreamLimits(t *testing.T) {
	for _, network := range []string{"TCP", "WS"} {
		t.Run(network, func(t *testing.T) {
			tcp := &TransportTCP{MaxConnections: 3}
			tcp.init(NewParser())
			socket := &TransportWS{MaxConnections: 3}
			socket.init(NewParser())
			inbound, dial := tcp.reserveInbound, tcp.reserve
			if network == "WS" {
				inbound, dial = socket.reserveInbound, socket.reserve
			}
			ip := func(i, port int) net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, byte(i)), Port: port} }
			first, ok := inbound(ip(1, 1))
			require.True(t, ok)
			defer first()
			second, ok := inbound(ip(2, 1))
			require.True(t, ok)
			defer second()
			_, ok = inbound(ip(3, 1))
			require.False(t, ok, "last slot reserved for outbound")
			release, ok := dial()
			require.True(t, ok)
			defer release()
			_, ok = dial()
			require.False(t, ok)
		})
		t.Run(network+"-source", func(t *testing.T) {
			tcp := &TransportTCP{}
			tcp.init(NewParser())
			socket := &TransportWS{}
			socket.init(NewParser())
			inbound := tcp.reserveInbound
			if network == "WS" {
				inbound = socket.reserveInbound
			}
			addr := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}
			for i := range 64 {
				addr.Port = i + 1
				release, ok := inbound(addr)
				require.True(t, ok)
				defer release()
			}
			addr.Port = 70
			_, ok := inbound(addr)
			require.False(t, ok)
			addr.IP = net.IPv4(192, 0, 2, 2)
			release, ok := inbound(addr)
			require.True(t, ok)
			release()
		})
	}
}

func TestSharedTrunkBadHeaderLargeBody(t *testing.T) {
	bad := strings.Replace(string(testRawOptions("bad")), "Content-Length: 0", "Max-Forwards: ?\r\nContent-Length: 18000", 1) + strings.Repeat("x", 18000)
	ids, replies := readTrunk(t, "TCP", bad, string(testRawOptions("next")))
	require.Equal(t, []string{"next"}, ids)
	require.Equal(t, []int{400}, replies)
}

func TestSharedTrunkEmptyWSBudget(t *testing.T) {
	ids, _ := readTrunk(t, "WS", "", "", "", "", "", "", "", "", string(testRawOptions("excess")))
	require.Empty(t, ids)
}

func TestSharedTrunkWSOneMessage(t *testing.T) {
	// RFC 7118 §5 and RFC 3261 §18.3. Never parse a second request
	// out of the bytes following the declared body.
	first := string(testRawOptions("first")) + string(testRawOptions("trailing"))
	ids, replies := readTrunk(t, "WS", first, string(testRawOptions("next")))
	require.Equal(t, []string{"first", "next"}, ids)
	require.Empty(t, replies)
}

func TestWSTrailingBytesResponse(t *testing.T) {
	for _, network := range []string{"WS", "WSS"} {
		t.Run(network, func(t *testing.T) {
			var wire bytes.Buffer
			for _, suffix := range []string{"\r\n", "extra"} {
				msg := strings.Replace(string(testRawOptions("body")), "Length: 0", "Length: 3", 1)
				require.NoError(t, wsutil.WriteClientText(&wire, []byte(msg+"abc"+suffix)))
			}
			tr := &TransportWS{}
			tr.init(NewParser())
			tr.transport = network
			raw := &streamMemoryConn{input: bytes.NewReader(wire.Bytes())}
			conn := tr.newConnection(raw, 1, false)
			tr.readConnection(conn, "local", "127.0.0.2:5060", func(m Message) {
				require.Equal(t, "abc", string(m.Body()))
				require.NoError(t, conn.WriteMsg(NewResponseFromRequest(m.(*Request), 200, "OK", nil)))
			})
			for range 2 {
				data, _, err := wsutil.ReadServerData(&raw.output)
				require.NoError(t, err)
				msg, err := ParseMessage(data)
				require.NoError(t, err)
				require.Equal(t, 200, msg.(*Response).StatusCode)
			}
			require.Empty(t, raw.output.Bytes())
		})
	}
}

func TestTCPStartLineInvalidFramingClosesConnection(t *testing.T) {
	for _, sep := range []string{"\n", "\r"} {
		t.Run(fmt.Sprintf("0x%02x", sep), func(t *testing.T) {
			tr := &TransportTCP{}
			tr.init(NewParser())
			server, client := net.Pipe()
			defer closeTestTransport(t, client)
			require.NoError(t, client.SetDeadline(time.Now().Add(2*time.Second)))
			conn := tr.newConnection(server, 1)
			done := make(chan struct{})
			go func() {
				defer close(done)
				tr.readConnection(conn, "local", "peer", func(Message) { t.Error("dispatched after broken start line") })
			}()
			// RFC 3261 §7.1. Split the final CRLF across reads.
			_, err := io.WriteString(client, "OPTIONS sip:exam"+sep+"ple.com SIP/2.0\r")
			require.NoError(t, err)
			_, err = io.WriteString(client, "\nContent-Length: 0\r\n\r\n"+string(testRawOptions("next")))
			require.NoError(t, err)
			_, err = client.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF)
			<-done
			require.True(t, conn.IsClosed())
		})
	}
}

func TestInboundStreamListenerReservesDial(t *testing.T) {
	tr := &TransportTCP{MaxConnections: 2, MaxConnectionsPerIP: 1}
	tr.init(NewParser())
	defer closeTestTransport(t, tr)
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
	listener, err := net.ListenTCP("tcp4", addr)
	require.NoError(t, err)
	messages := make(chan Message, 2)
	done := make(chan error, 1)
	go func() { done <- tr.Serve(listener, func(m Message) { messages <- m }) }()
	defer func() { closeTestTransport(t, listener); require.ErrorIs(t, <-done, net.ErrClosed) }()
	first, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	defer closeTestTransport(t, first)
	_, err = first.Write(testRawOptions("first"))
	require.NoError(t, err)
	select {
	case <-messages:
	case <-time.After(time.Second):
		t.Fatal("first connection was not accepted")
	}
	second, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	defer closeTestTransport(t, second)
	require.NoError(t, second.SetReadDeadline(time.Now().Add(time.Second)))
	_, err = second.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)
	outbound, err := net.ListenTCP("tcp4", addr)
	require.NoError(t, err)
	defer closeTestTransport(t, outbound)
	c, err := tr.CreateConnection(t.Context(), Addr{}, Addr{IP: addr.IP, Port: outbound.Addr().(*net.TCPAddr).Port}, func(Message) {})
	require.NoError(t, err)
	require.NoError(t, c.Close())
}

func TestSharedTrunkBadFieldLineEnding(t *testing.T) {
	bad := strings.Replace(string(testRawOptions("bad")), "Content-Length: 0", "Subject: bad\ntext\r\nContent-Length: 0", 1)
	ids, replies := readTrunk(t, "TCP", bad, string(testRawOptions("next")))
	require.Equal(t, []string{"next"}, ids)
	require.Equal(t, []int{400}, replies)
	ambiguous := strings.Replace(bad, "\ntext", "\nl: 0", 1)
	ids, _ = readTrunk(t, "TCP", ambiguous, string(testRawOptions("excess")))
	require.Empty(t, ids)
}

func TestSharedTrunkBadResponseKeyBudget(t *testing.T) {
	l := limitLayer(t)
	tr := l.tpl.tcp
	tr.MaxBadMessages = 2
	bad := strings.Replace(string(testRawOptions("bad")), "OPTIONS sip:example.com SIP/2.0", "SIP/2.0 200 OK", 1)
	bad = strings.Replace(bad, ";branch=z9hG4bK-test", "", 1)
	data := bad + bad + string(testRawOptions("excess"))
	raw := &streamMemoryConn{input: bytes.NewReader([]byte(data))}
	tr.readConnection(tr.newConnection(raw, 1), "local", "127.0.0.2:5060", l.tpl.handleMessage)
	require.Empty(t, l.serverTransactions.items)
	require.Zero(t, raw.output.Len())
}

func TestInviteReconnectChargesInboundCap(t *testing.T) {
	for _, network := range []string{"TCP", "TLS"} {
		t.Run(network, func(t *testing.T) {
			tp := NewTransportLayer(nil, nil, nil)
			defer closeTestTransport(t, tp)
			tr := tp.tcp
			if network == "TLS" {
				tr = tp.tls.TransportTCP
			}
			tr.MaxConnections, tr.MaxConnectionsPerIP, tr.ReservedOutbound = 3, 1, 1
			peer := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42000}
			release, ok := tr.reserveInbound(peer)
			require.True(t, ok)
			defer release()
			req := testCreateNonInvite(t, "INVITE", network, "cap")
			req.SetTransport(network)
			req.SetSource(peer.String())
			req.Via().Host = "peer.invalid"
			reply := NewResponseFromRequest(req, 486, "Busy Here", nil)
			reconnect := tp.inviteReconnect(req)
			require.ErrorIs(t, reconnect(reply), ErrStreamAdmission)

			var copied Addr
			original := Addr{chargeTo: peer}
			original.Copy(&copied)
			require.Same(t, peer, copied.chargeTo)

			// Fill the inbound pool with other sources. Even with the
			// peer's own bucket free, reconnect cannot use the reserve.
			release()
			other, ok := tr.reserveInbound(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)})
			require.True(t, ok)
			defer other()
			last, ok := tr.reserveInbound(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 3)})
			require.True(t, ok)
			defer last()
			require.ErrorIs(t, reconnect(reply), ErrStreamAdmission)
			outbound, ok := tr.reserve()
			require.True(t, ok)
			outbound()
		})
	}
}

func TestInviteReconnectObservedPeerOnlyAndCancelOnClose(t *testing.T) {
	tp := NewTransportLayer(nil, nil, nil)
	defer closeTestTransport(t, tp)
	inbound, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	require.NoError(t, err)
	defer closeTestTransport(t, inbound)
	peer, err := net.DialTCP("tcp6", nil, inbound.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	defer closeTestTransport(t, peer)
	conn, err := inbound.AcceptTCP()
	require.NoError(t, err)
	req := testCreateNonInvite(t, "INVITE", "TCP", "pin")
	req.SetTransport("TCP")
	req.SetSource(conn.RemoteAddr().String())
	closeTestTransport(t, conn)
	req.Via().Host, req.Via().Port = "127.0.0.1", 5090
	var attempts []string
	tp.tcp.BaseDialer = &net.Dialer{ControlContext: func(_ context.Context, _, addr string, _ syscall.RawConn) error {
		attempts = append(attempts, addr)
		return syscall.ECONNREFUSED
	}}
	reply := NewResponseFromRequest(req, 486, "Busy Here", nil)
	require.ErrorIs(t, tp.inviteReconnect(req)(reply), syscall.ECONNREFUSED)
	require.Equal(t, []string{"[::1]:5090"}, attempts)

	entered := make(chan string, 1)
	stopped := make(chan error, 1)
	tp.tls.BaseDialer = &net.Dialer{ControlContext: func(ctx context.Context, _, addr string, _ syscall.RawConn) error {
		entered <- addr
		<-ctx.Done()
		stopped <- ctx.Err()
		return ctx.Err()
	}}
	req.SetTransport("TLS")
	req.Via().Port = 0
	reconnect := tp.inviteReconnect(req)
	done := make(chan error, 1)
	go func() { done <- reconnect(reply) }()
	select {
	case addr := <-entered:
		require.Equal(t, "[::1]:5061", addr)
	case <-time.After(2 * time.Second):
		t.Fatal("TLS reconnect did not start")
	}
	require.NoError(t, tp.Close())
	for _, result := range []chan error{stopped, done} {
		select {
		case err := <-result:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(time.Second):
			t.Fatal("shutdown left the reconnect running")
		}
	}
}

func TestInboundIPv6PrefixLimit(t *testing.T) {
	for _, network := range []string{"TCP", "WS"} {
		t.Run(network, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			tcp := &TransportTCP{MaxConnectionsPerIP: 1, log: logger}
			tcp.init(NewParser())
			socket := &TransportWS{MaxConnectionsPerIP: 1, log: logger}
			socket.init(NewParser())
			reserve := tcp.reserveInbound
			if network == "WS" {
				reserve = socket.reserveInbound
			}
			for _, ip := range []string{"2001:db8:0:1::1", "2001:db8:0:2::1"} {
				release, ok := reserve(&net.TCPAddr{IP: net.ParseIP(ip)})
				require.True(t, ok)
				defer release()
			}
			for i := range 12 {
				_, ok := reserve(&net.TCPAddr{IP: net.ParseIP("2001:db8:0:1:ffff::2"), Port: 5060 + i})
				require.False(t, ok)
			}
			require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"))
			require.Contains(t, logs.String(), "transport="+network)
			require.NotContains(t, logs.String(), "2001:db8")
		})
	}
}

func TestLimitWarningAggregatesDrops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var warning loglimit.Counter
		require.Equal(t, 1, warning.Record())
		for range 10 {
			require.Zero(t, warning.Record())
		}
		time.Sleep(time.Minute)
		require.Equal(t, 11, warning.Record())
		require.Zero(t, warning.Record())
	})
}
