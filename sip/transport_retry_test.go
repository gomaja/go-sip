package sip

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"
)

func closeTestTransport(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

type retryPacketConn struct {
	net.PacketConn
	failures []error
}

func (c *retryPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	if len(c.failures) > 0 {
		err := c.failures[0]
		c.failures = c.failures[1:]
		return 0, nil, err
	}
	return c.PacketConn.ReadFrom(buf)
}

func TestUDPReceiveMaximumDatagram(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer closeTestTransport(t, server)
	client, err := net.Dial("udp4", server.LocalAddr().String())
	require.NoError(t, err)
	defer closeTestTransport(t, client)
	tr := &TransportUDP{}
	tr.init(NewParser())
	defer closeTestTransport(t, tr)
	packets := make(chan Message, 1)
	done := make(chan error, 1)
	go func() { done <- tr.Serve(server, func(m Message) { packets <- m }) }()
	// RFC 3261 §18.1.1, with 20 bytes of IPv4 and 8 bytes of UDP overhead.
	const size = 65535 - 20 - 8
	const format = "MESSAGE sip:x SIP/2.0\r\nContent-Length: %05d\r\n\r\n"
	body := bytes.Repeat([]byte("x"), size-len(fmt.Sprintf(format, 0)))
	wire := append(fmt.Appendf(nil, format, len(body)), body...)
	require.NoError(t, client.(*net.UDPConn).SetWriteBuffer(65535))
	n, err := client.Write(wire)
	require.NoError(t, err)
	require.Equal(t, size, n)
	select {
	case msg := <-packets:
		require.True(t, bytes.Equal(body, msg.Body()))
	case <-time.After(2 * time.Second):
		t.Fatal("maximum datagram not delivered")
	}
	require.NoError(t, server.Close())
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("UDP did not stop")
	}
}

func TestUDPServeRetries(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer closeTestTransport(t, pc)
	server := &retryPacketConn{pc, []error{syscall.ENOBUFS, syscall.ENFILE}}
	tr := &TransportUDP{}
	tr.init(NewParser())
	defer closeTestTransport(t, tr)
	reject := true
	tr.readFilter = func(_ TransportReadProps, b []byte) ([]byte, error) {
		if reject {
			reject = false
			return nil, errors.New("drop packet")
		}
		return b, nil
	}
	messages := make(chan Message, 2)
	done := make(chan error, 1)
	go func() { done <- tr.Serve(server, func(m Message) { messages <- m }) }()
	client, err := net.Dial("udp4", server.LocalAddr().String())
	require.NoError(t, err)
	defer closeTestTransport(t, client)
	for _, id := range []string{"drop", "keep"} {
		_, err = client.Write(testRawOptions(id))
		require.NoError(t, err)
	}
	select {
	case m := <-messages:
		require.Equal(t, "keep", m.CallID().Value())
	case err := <-done:
		t.Fatalf("UDP exited early: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("missing datagram")
	}
	require.NoError(t, server.Close())
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("UDP did not stop")
	}
}

type retryListener struct {
	net.Listener
	failures []error
}

func (l *retryListener) Accept() (net.Conn, error) {
	if len(l.failures) > 0 {
		err := l.failures[0]
		l.failures = l.failures[1:]
		return nil, &net.OpError{Op: "accept", Err: err}
	}
	return l.Listener.Accept()
}

func TestAcceptRetries(t *testing.T) {
	for _, network := range []string{"TCP", "WS"} {
		t.Run(network, func(t *testing.T) {
			raw, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer closeTestTransport(t, raw)
			l := &retryListener{raw, []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS}}
			tcp := &TransportTCP{}
			tcp.init(NewParser())
			defer closeTestTransport(t, tcp)
			serve := tcp.Serve
			if network == "WS" {
				tr := &TransportWS{}
				tr.init(NewParser())
				defer closeTestTransport(t, tr)
				serve = tr.Serve
			}
			done := make(chan error, 1)
			messages := make(chan Message, 1)
			go func() { done <- serve(l, func(m Message) { messages <- m }) }()
			c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
			require.NoError(t, err)
			defer closeTestTransport(t, c)
			require.NoError(t, c.SetDeadline(time.Now().Add(2*time.Second)))
			if network == "WS" {
				d := ws.Dialer{Protocols: []string{"sip"}}
				_, _, err = d.Upgrade(c, &url.URL{Scheme: "ws", Host: l.Addr().String(), Path: "/"})
				require.NoError(t, err)
				err = wsutil.WriteClientText(c, testRawOptions("retry"))
			} else {
				_, err = c.Write(testRawOptions("retry"))
			}
			require.NoError(t, err)
			select {
			case m := <-messages:
				require.Equal(t, "retry", m.CallID().Value())
			case err := <-done:
				t.Fatalf("early exit: %v", err)
			case <-time.After(2 * time.Second):
				t.Fatal("missing message")
			}
			require.NoError(t, l.Close())
			select {
			case err := <-done:
				require.ErrorIs(t, err, net.ErrClosed)
			case <-time.After(time.Second):
				t.Fatal("listener did not stop")
			}
		})
	}
}

func TestRetryDelayAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := &TransportTCP{}
		tr.init(NewParser())
		var delay retryDelay
		for _, ms := range []int{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000} {
			start := time.Now()
			require.True(t, delay.wait(tr.pool.done))
			require.Equal(t, time.Duration(ms)*time.Millisecond, time.Since(start))
		}
		done := make(chan bool, 1)
		go func() { done <- delay.wait(tr.pool.done) }()
		synctest.Wait()
		start := time.Now()
		require.NoError(t, tr.Close())
		require.False(t, <-done)
		require.Zero(t, time.Since(start))
	})
}

func TestTransportTerminalErrorsDoNotRetry(t *testing.T) {
	raw, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer closeTestTransport(t, raw)
	termErr := errors.New("permanent listener failure")
	l := &retryListener{raw, []error{termErr}}
	tcp := &TransportTCP{}
	tcp.init(NewParser())
	defer closeTestTransport(t, tcp)
	err = tcp.Serve(l, func(Message) {})
	require.ErrorIs(t, err, termErr)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer closeTestTransport(t, pc)
	udpServer := &retryPacketConn{pc, []error{os.ErrDeadlineExceeded}}
	udp := &TransportUDP{}
	udp.init(NewParser())
	defer closeTestTransport(t, udp)
	done := make(chan error, 1)
	go func() { done <- udp.Serve(udpServer, func(Message) {}) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("UDP loop retried terminal deadline error")
	}
}
