package sip

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gobwas/ws"
	"github.com/stretchr/testify/require"
)

type streamMemoryConn struct {
	net.Conn
	input         *bytes.Reader
	output        bytes.Buffer
	short         bool
	closed        bool
	readDeadlines []time.Time
}

func (c *streamMemoryConn) Read(b []byte) (int, error) { return c.input.Read(b) }
func (c *streamMemoryConn) Write(b []byte) (int, error) {
	if c.short {
		return len(b) / 2, nil
	}
	return c.output.Write(b)
}
func (c *streamMemoryConn) Close() error { c.closed = true; return nil }
func (*streamMemoryConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060}
}
func (*streamMemoryConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 5060}
}
func (c *streamMemoryConn) SetReadDeadline(deadline time.Time) error {
	c.readDeadlines = append(c.readDeadlines, deadline)
	return nil
}
func (*streamMemoryConn) SetWriteDeadline(time.Time) error { return nil }

func TestStreamHardCloseReferences(t *testing.T) {
	for _, kind := range []string{"tcp", "ws"} {
		t.Run(kind, func(t *testing.T) {
			raw := &streamMemoryConn{}
			var c Connection
			if kind == "tcp" {
				c = &TCPConnection{Conn: raw, refcount: 2}
			} else {
				c = &WSConnection{Conn: raw, refcount: 2}
			}
			require.NoError(t, c.Close())
			for range 4 {
				n, err := c.TryClose()
				require.NoError(t, err)
				require.GreaterOrEqual(t, n, 0)
			}
			require.Zero(t, c.Ref(1), "closed sockets cannot be acquired")
		})
	}
}

func TestStreamShortWriteInvalidates(t *testing.T) {
	raw := &streamMemoryConn{short: true}
	c := &TCPConnection{Conn: raw, refcount: 1}
	_, err := c.Write([]byte("hello"))
	require.ErrorIs(t, err, io.ErrShortWrite)
	require.True(t, raw.closed)
}

func TestWSBinaryAndOverflow(t *testing.T) {
	for _, op := range []ws.OpCode{ws.OpText, ws.OpBinary} {
		t.Run(fmt.Sprint(op), func(t *testing.T) {
			var frames bytes.Buffer
			require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(op, false, []byte("abc")))))
			require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpContinuation, true, []byte("def")))))
			c := &WSConnection{Conn: &streamMemoryConn{input: bytes.NewReader(frames.Bytes())}}
			b := make([]byte, 8)
			n, err := c.Read(b)
			require.NoError(t, err)
			require.Equal(t, "abcdef", string(b[:n]))
			c = &WSConnection{Conn: &streamMemoryConn{input: bytes.NewReader(frames.Bytes())}}
			_, err = c.Read(make([]byte, 4))
			require.Error(t, err, "a complete message must never be silently truncated")
		})
	}
}

func TestWSBinaryOpcode(t *testing.T) {
	raw := &streamMemoryConn{}
	c := &WSConnection{Conn: raw}
	_, err := c.Write([]byte{0xff, 0x00})
	require.NoError(t, err)
	f := readTestWSFrame(t, &raw.output)
	require.Equal(t, ws.OpBinary, f.Header.OpCode)
}

func TestTCPAllNULBodyRead(t *testing.T) {
	first := bytes.Replace(testRawOptions("binary"), []byte("Content-Length: 0\r\n\r\n"), []byte("Content-Length: 3\r\n\r\n"), 1)
	tcp := &TransportTCP{}
	tcp.init(NewParser())
	local, remote := net.Pipe()
	defer func() { require.NoError(t, remote.Close()) }()
	c := tcp.newConnection(local, 1)
	messages := make(chan Message, 2)
	go tcp.readConnection(c, "local", "remote", func(m Message) { messages <- m })
	for _, part := range [][]byte{first, {0, 0, 0}, testRawOptions("after-binary")} {
		require.NoError(t, remote.SetWriteDeadline(time.Now().Add(time.Second)))
		_, err := remote.Write(part)
		require.NoError(t, err)
	}
	for i := range 2 {
		select {
		case m := <-messages:
			if i == 0 {
				require.Equal(t, []byte{0, 0, 0}, m.Body())
			} else {
				require.Equal(t, "after-binary", m.CallID().Value())
			}
		case <-time.After(time.Second):
			t.Fatal("binary body was discarded")
		}
	}
}

func TestTCPKeepaliveSplitAndCoalesced(t *testing.T) {
	ids := readConnectionOverPipe(t, 1, []byte("\r"), []byte("\n\r"), append([]byte("\n"), testRawOptions("after-ping")...))
	require.Equal(t, []string{"after-ping"}, ids)
}

func TestWSAggregateBudget(t *testing.T) {
	for _, size := range []int{7, 8, 9} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			var frames bytes.Buffer
			payload := bytes.Repeat([]byte{'a'}, size)
			require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpBinary, false, bytes.Clone(payload[:size/2])))))
			require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpContinuation, true, bytes.Clone(payload[size/2:])))))
			c := &WSConnection{Conn: &streamMemoryConn{input: bytes.NewReader(frames.Bytes())}, maxMessageSize: 8}
			b := make([]byte, 16)
			n, err := c.Read(b)
			if size > 8 {
				require.ErrorIs(t, err, ErrWSMessageTooLarge)
			} else {
				require.NoError(t, err)
				require.Equal(t, payload, b[:n])
			}
		})
	}
}

func TestWSShortFrameWriteInvalidates(t *testing.T) {
	raw := &streamMemoryConn{short: true}
	c := &WSConnection{Conn: raw, refcount: 1}
	_, err := c.Write([]byte("hello"))
	require.ErrorIs(t, err, io.ErrShortWrite)
	require.True(t, c.IsClosed())
	require.True(t, raw.closed)
}

func TestStreamAdmissionReleasedOnce(t *testing.T) {
	tcp := &TransportTCP{MaxConnections: 1}
	release, ok := tcp.reserve()
	require.True(t, ok)
	_, ok = tcp.reserve()
	require.False(t, ok)
	raw := &streamMemoryConn{}
	c := &admittedConn{Conn: raw, release: release}
	require.NoError(t, c.Close())
	require.NoError(t, c.Close())
	release, ok = tcp.reserve()
	require.True(t, ok)
	release()
	require.Zero(t, tcp.admission.active)
}

func TestTCPKeepaliveEvents(t *testing.T) {
	tcp := &TransportTCP{}
	tcp.init(NewParser())
	raw := &streamMemoryConn{}
	c := tcp.newConnection(raw, 1)
	defer func() { require.NoError(t, c.Close()) }()
	var events []bool
	tcp.KeepaliveHandler = func(_ Connection, ping bool) { events = append(events, ping) }
	par := tcp.parser.NewSIPStream()
	defer par.Close()
	for _, part := range [][]byte{[]byte("\r"), []byte("\n\r"), []byte("\n")} {
		require.NoError(t, tcp.consumeStream(par, part, c, "peer", func(Message) {}))
	}
	require.Equal(t, []bool{true}, events)
	require.Equal(t, "\r\n", raw.output.String())
	c.setAwaitingPong(true)
	require.NoError(t, tcp.consumeStream(par, []byte("\r"), c, "peer", func(Message) {}))
	require.NoError(t, tcp.consumeStream(par, []byte("\n"), c, "peer", func(Message) {}))
	require.Equal(t, []bool{true, false}, events)
	require.False(t, c.awaitingPong())
}

func TestTCPHeaderAbsoluteDeadline(t *testing.T) {
	tcp := &TransportTCP{HeaderTimeout: 40 * time.Millisecond, ReadTimeout: time.Second}
	tcp.init(NewParser())
	server, client := net.Pipe()
	defer func() { require.NoError(t, client.Close()) }()
	done := make(chan struct{})
	c := tcp.newConnection(server, 1)
	go func() {
		defer close(done)
		tcp.readConnection(c, "local", "remote", func(Message) { t.Error("incomplete message delivered") })
	}()
	require.NoError(t, client.SetWriteDeadline(time.Now().Add(time.Second)))
	_, err := client.Write([]byte("OPTIONS "))
	require.NoError(t, err)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-done:
			require.True(t, c.IsClosed())
			return
		case <-ticker.C:
			_, _ = client.Write([]byte("x"))
		case <-timeout.C:
			t.Fatal("trickle extended the absolute header deadline")
		}
	}
}

func TestTCPOutboundKeepalive(t *testing.T) {
	tcp := &TransportTCP{KeepaliveInterval: 10 * time.Millisecond}
	tcp.init(NewParser())
	local, remote := net.Pipe()
	defer func() { require.NoError(t, remote.Close()) }()
	c := tcp.newConnection(local, 1)
	defer func() { require.NoError(t, c.Close()) }()
	require.NoError(t, remote.SetReadDeadline(time.Now().Add(time.Second)))
	ping := make([]byte, 4)
	_, err := io.ReadFull(remote, ping)
	require.NoError(t, err)
	require.Equal(t, "\r\n\r\n", string(ping))
}

func TestWSOutboundPingPongDeadline(t *testing.T) {
	tran := &TransportWS{PingInterval: 10 * time.Millisecond, PongTimeout: 20 * time.Millisecond, ReadTimeout: time.Second}
	tran.init(NewParser())
	local, remote := net.Pipe()
	defer func() { require.NoError(t, remote.Close()) }()
	c := tran.newConnection(local, 1, false)
	done := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 64)); done <- err; _ = c.Close() }()
	require.NoError(t, remote.SetReadDeadline(time.Now().Add(time.Second)))
	ping := readTestWSFrame(t, remote)
	require.Equal(t, ws.OpPing, ping.Header.OpCode)
	require.NotEmpty(t, ping.Payload)
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("missing pong did not terminate the flow")
	}
}

func FuzzWSBinaryMessageBoundaries(f *testing.F) {
	f.Add([]byte{0, 0xff, 0})
	f.Add([]byte("OPTIONS"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 4096 {
			return
		}
		var frames bytes.Buffer
		split := len(payload) / 2
		require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpBinary, false, bytes.Clone(payload[:split])))))
		require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpContinuation, true, bytes.Clone(payload[split:])))))
		c := &WSConnection{Conn: &streamMemoryConn{input: bytes.NewReader(frames.Bytes())}, maxMessageSize: 2048}
		b := make([]byte, 4096)
		n, err := c.Read(b)
		if len(payload) > 2048 {
			require.ErrorIs(t, err, ErrWSMessageTooLarge)
			return
		}
		require.NoError(t, err)
		require.Equal(t, payload, b[:n])
	})
}

func TestWSHandshakePathAndSubprotocol(t *testing.T) {
	for _, test := range []struct {
		name, path, protocol string
		valid                bool
	}{
		{"sip path", "/sip", "sip", true},
		{"query string", "/sip?token=test", "sip", true},
		{"wrong path", "/other", "sip", false},
		{"no protocol", "/sip", "", false},
		{"case sensitive protocol", "/sip", "SIP", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := "GET " + test.path + " HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
			if test.protocol != "" {
				request += "Sec-WebSocket-Protocol: " + test.protocol + "\r\n"
			}
			request += "\r\n"
			raw := &streamMemoryConn{input: bytes.NewReader([]byte(request))}
			tran := &TransportWS{HandshakePath: "/sip"}
			upgrader := tran.upgrader(raw.RemoteAddr())
			hs, err := upgrader.Upgrade(raw)
			if !test.valid {
				require.Error(t, err)
				require.NotContains(t, raw.output.String(), "101 Switching Protocols")
				return
			}
			require.NoError(t, err)
			require.Equal(t, "sip", hs.Protocol)
			require.Contains(t, raw.output.String(), "Sec-WebSocket-Protocol: sip")
		})
	}
}

func TestWSPongFloodCannotExtendMessageBudget(t *testing.T) {
	local, remote := net.Pipe()
	defer func() { require.NoError(t, remote.Close()) }()
	c := &WSConnection{Conn: local, readTimeout: time.Second, messageTimeout: 40 * time.Millisecond, refcount: 1}
	done := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 64)); done <- err; _ = c.Close() }()
	require.NoError(t, remote.SetWriteDeadline(time.Now().Add(time.Second)))
	require.NoError(t, ws.WriteFrame(remote, ws.MaskFrameInPlace(ws.NewFrame(ws.OpText, false, []byte("OPTIONS ")))))
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(time.Second)
	defer timeout.Stop()
	for {
		select {
		case err := <-done:
			require.Error(t, err)
			return
		case <-ticker.C:
			_ = ws.WriteFrame(remote, ws.MaskFrameInPlace(ws.NewPongFrame([]byte("unsolicited"))))
		case <-timeout.C:
			t.Fatal("control traffic extended absolute message budget")
		}
	}
}

func TestWSWriteDoesNotMaskCallerPayload(t *testing.T) {
	payload := []byte{0xff, 0, 1, 2}
	before := bytes.Clone(payload)
	c := &WSConnection{Conn: &streamMemoryConn{}, clientSide: true}
	_, err := c.Write(payload)
	require.NoError(t, err)
	require.Equal(t, before, payload)
}

func TestWSInvalidUTF8TextRejectedAndBinaryPreserved(t *testing.T) {
	for _, op := range []ws.OpCode{ws.OpText, ws.OpBinary} {
		t.Run(fmt.Sprint(op), func(t *testing.T) {
			var frames bytes.Buffer
			payload := []byte{0xff, 0, 0xfe}
			require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(op, true, bytes.Clone(payload)))))
			c := &WSConnection{Conn: &streamMemoryConn{input: bytes.NewReader(frames.Bytes())}}
			b := make([]byte, 8)
			n, err := c.Read(b)
			if op == ws.OpText {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.Equal(t, payload, b[:n])
			}
		})
	}
}
func TestWSUpgradeBufferedFramesPreserved(t *testing.T) {
	var frames bytes.Buffer
	require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpBinary, true, []byte("first")))))
	require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpBinary, true, []byte("second")))))
	raw := &streamMemoryConn{input: bytes.NewReader(frames.Bytes())}
	br := bufio.NewReader(raw)
	_, err := br.Peek(2)
	require.NoError(t, err)
	c := &WSConnection{Conn: wrapWSBuffered(raw, br)}
	for _, want := range []string{"first", "second"} {
		b := make([]byte, 16)
		n, err := c.Read(b)
		require.NoError(t, err)
		require.Equal(t, want, string(b[:n]))
	}
}

func TestWSLargeCompleteMessageThroughTransport(t *testing.T) {
	body := bytes.Repeat([]byte{0xff, 0}, 24000)
	header := bytes.Replace(testRawOptions("large-websocket"), []byte("Content-Length: 0\r\n\r\n"), fmt.Appendf(nil, "Content-Length: %d\r\n\r\n", len(body)), 1)
	message := append(header, body...)
	var frames bytes.Buffer
	require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpBinary, false, bytes.Clone(message[:30000])))))
	require.NoError(t, ws.WriteFrame(&frames, ws.MaskFrameInPlace(ws.NewFrame(ws.OpContinuation, true, bytes.Clone(message[30000:])))))
	tran := &TransportWS{}
	tran.init(NewParser())
	raw := &streamMemoryConn{input: bytes.NewReader(frames.Bytes())}
	c := tran.newConnection(raw, 1, false)
	var messages []Message
	tran.readConnection(c, "local", "remote", func(m Message) { messages = append(messages, m) })
	require.Len(t, messages, 1)
	require.Equal(t, body, messages[0].Body())
	require.True(t, c.IsClosed())
}

func TestTCPHeaderDeadlineClearedForUnlimitedBody(t *testing.T) {
	raw := &streamMemoryConn{input: bytes.NewReader([]byte("xy"))}
	c := &TCPConnection{Conn: raw, readTimeout: -1, absoluteReadDeadline: time.Now().Add(time.Second)}
	_, err := c.Read(make([]byte, 1))
	require.NoError(t, err)
	c.absoluteReadDeadline = time.Time{}
	_, err = c.Read(make([]byte, 1))
	require.NoError(t, err)
	require.Len(t, raw.readDeadlines, 2)
	require.False(t, raw.readDeadlines[0].IsZero())
	require.True(t, raw.readDeadlines[1].IsZero())
}

func TestTCPContinuousHeaderDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := &TransportTCP{}
		tr.init(NewParser())
		defer closeTestTransport(t, tr)
		server, client := net.Pipe()
		defer closeTestTransport(t, client)
		conn := tr.newConnection(server, 1)
		messages := make(chan Message, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			tr.readConnection(conn, "local", "remote", func(m Message) { messages <- m })
		}()
		require.NoError(t, client.SetDeadline(time.Now().Add(time.Minute)))
		// Every read leaves the next request's first byte buffered.
		_, err := client.Write([]byte("O"))
		require.NoError(t, err)
		for i := range 6 {
			synctest.Wait()
			time.Sleep(tr.HeaderTimeout / 3)
			id := fmt.Sprint(i)
			chunk := testRawOptions(id)[1:]
			if i < 5 {
				chunk = append(chunk, 'O')
			}
			_, err = client.Write(chunk)
			require.NoError(t, err)
			select {
			case msg := <-messages:
				require.Equal(t, id, msg.CallID().Value())
			case <-done:
				t.Fatal("busy connection closed")
			}
		}
		require.NoError(t, client.Close())
		<-done
	})
}
