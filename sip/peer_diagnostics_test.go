package sip

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPeerDiagnosticsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		l := limitLayer(t, WithTransactionLayerLogger(logger))
		r := limitInvite(t, &m4Connection{err: net.ErrClosed}, "192.0.2.1:5060")
		r.Method = "private-token"
		res := NewResponse(200, "private-reason")
		stray := NewResponseFromRequest(r, 404, "private-reason", nil)
		udp := &TransportUDP{log: logger}
		udp.init(NewParser())
		tcp := &TransportTCP{log: logger}
		tcp.init(NewParser())
		ws := &TransportWS{log: logger}
		ws.init(NewParser())
		bad := []byte("private-packet\r\n\r\n")
		for minute := 1; minute <= 2; minute++ {
			for range 25 {
				l.handleRequestBackground(r)
				l.handleResponseBackground(res)
				l.handleResponseBackground(stray)
				udp.parseAndHandle(bad, "peer", nil)
				_ = tcp.parseStream(NewParser().NewSIPStream(), bad, "peer", nil)
				_ = ws.parseMessage(bad, "peer", nil)
			}
			for _, event := range []string{"Failed to send stateless 400", "Server tx failed", "Client tx failed", "Unhandled SIP response", "transport=UDP", "transport=TCP", "transport=WS"} {
				require.Equal(t, minute, strings.Count(logs.String(), event), event)
			}
			require.NotContains(t, logs.String(), "private-")
			time.Sleep(time.Minute)
		}
	})
}

func wsUpgradeRequest(headers string) string {
	return "GET / HTTP/1.1\r\nHost: example.org\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: sip\r\n" + headers + "\r\n"
}

func TestWSOriginDuringUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name, headers, want string
		check               bool
	}{
		{"default", "Origin: https://other.example\r\n", "101 Switching Protocols", false},
		{"allow", "oRiGin: https://app.example\r\n", "101 Switching Protocols", true},
		{"deny", "Origin: https://other.example\r\n", "403 Forbidden", true},
		{"absent", "", "403 Forbidden", true},
		{"duplicate", "Origin: https://other.example\r\nOrigin: https://app.example\r\n", "403 Forbidden", true},
		{"three", "Origin: https://app.example\r\noRiGin: https://other.example\r\nOrigin: https://app.example\r\n", "403 Forbidden", true},
		{"four identical", strings.Repeat("Origin: https://app.example\r\n", 4), "403 Forbidden", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := wsUpgradeRequest(tc.headers)
			raw := &streamMemoryConn{input: bytes.NewReader([]byte(request))}
			tr := &TransportWS{}
			if tc.check {
				tr.CheckOrigin = func(origin string, addr net.Addr) bool {
					require.Equal(t, raw.RemoteAddr(), addr)
					return origin == "https://app.example"
				}
			}
			_, _ = tr.upgrader(raw.RemoteAddr()).Upgrade(raw)
			require.True(t, strings.HasPrefix(raw.output.String(), "HTTP/1.1 "+tc.want), raw.output.String())
		})
	}
}

func serveDiagnosticPeer(t *testing.T, serve func(net.Listener, MessageHandler) error) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- serve(l, func(Message) {}) }()
	t.Cleanup(func() {
		closeTestTransport(t, l)
		require.ErrorIs(t, <-done, net.ErrClosed)
	})
	return l.Addr().String()
}

func exchangeDiagnosticPeer(t *testing.T, addr, request, want string, reset bool) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	require.NoError(t, err)
	defer closeTestTransport(t, c)
	require.NoError(t, c.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = io.WriteString(c, request)
	require.NoError(t, err)
	line, err := bufio.NewReader(c).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, want+"\r\n", line)
	if reset {
		require.NoError(t, c.(*net.TCPConn).SetLinger(0))
	}
}

func TestWSOriginPanicRejectsOnlyOnePeer(t *testing.T) {
	tr := &TransportWS{log: slog.New(slog.DiscardHandler), CheckOrigin: func(origin string, _ net.Addr) bool {
		if origin == "https://panic.example" {
			panic("origin policy failed")
		}
		return origin == "https://app.example"
	}}
	tr.init(NewParser())
	t.Cleanup(func() { closeTestTransport(t, tr) })
	addr := serveDiagnosticPeer(t, tr.Serve)
	exchangeDiagnosticPeer(t, addr, wsUpgradeRequest("Origin: https://panic.example\r\n"), "HTTP/1.1 403 Forbidden", false)
	exchangeDiagnosticPeer(t, addr, wsUpgradeRequest("Origin: https://app.example\r\n"), "HTTP/1.1 101 Switching Protocols", false)
}

func TestConnectionReadErrorsBounded(t *testing.T) {
	for _, network := range []string{"TCP", "WS"} {
		t.Run(network, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelError}))
			closed := make(chan struct{}, 1)
			onClose := func(Connection) { closed <- struct{}{} }
			var addr, request, reply, event string
			if network == "WS" {
				tr := &TransportWS{log: logger, onConnClose: onClose}
				tr.init(NewParser())
				t.Cleanup(func() { closeTestTransport(t, tr) })
				addr = serveDiagnosticPeer(t, tr.Serve)
				request, reply, event = wsUpgradeRequest(""), "HTTP/1.1 101 Switching Protocols", "Got TCP error"
			} else {
				tr := &TransportTCP{log: logger, onConnClose: onClose}
				tr.init(NewParser())
				t.Cleanup(func() { closeTestTransport(t, tr) })
				addr = serveDiagnosticPeer(t, tr.Serve)
				request, reply, event = "\r\n\r\n", "", "Read error"
			}
			// Wait for the pong or 101 before resetting each established connection.
			for i := range 200 {
				exchangeDiagnosticPeer(t, addr, request, reply, true)
				select {
				case <-closed:
				case <-time.After(3 * time.Second):
					t.Fatalf("reader %d did not exit after reset", i)
				}
			}
			require.Less(t, strings.Count(logs.String(), "\n"), 10)
			require.Contains(t, logs.String(), event)
			require.Contains(t, logs.String(), "count=1")
			require.NotContains(t, logs.String(), "127.0.0.1")
		})
	}
}
