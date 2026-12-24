package sip

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"sync"
	"time"

	"github.com/gomaja/go-sip/internal/loglimit"
	"golang.org/x/sync/semaphore"
)

// TransportUDP implements the UDP transport.
type TransportUDP struct {
	parseError loglimit.Counter
	// listener *net.UDPConn
	parser          *Parser
	pool            *ConnectionPool
	log             *slog.Logger
	connectionReuse bool
	readFilter      TransportReadFilter
	tracer          SIPTracer
	writePolicy     *outboundPolicy
}

func (t *TransportUDP) init(par *Parser) {
	t.parser = par
	t.pool = newConnectionPool()
	if t.log == nil {
		t.log = DefaultLogger()
	}
}

func (t *TransportUDP) String() string {
	return "transport<UDP>"
}

func (t *TransportUDP) Network() string {
	return "UDP"
}

func (t *TransportUDP) Close() error {
	return t.pool.Clear()
	// Closing listeners is caller thing.
}

// Serve listens for messages on conn.
func (t *TransportUDP) Serve(conn net.PacketConn, handler MessageHandler) error {
	return t.serveWithReady(conn, handler, nil)
}

func (t *TransportUDP) serveWithReady(conn net.PacketConn, handler MessageHandler, ready func()) error {
	t.log.Debug("begin listening", "network", t.Network(), "addr", conn.LocalAddr().String())
	/*
		Multiple readers makes problem, which can delay writing response
	*/
	c := &UDPConnection{
		PacketConn:  conn,
		tracer:      t.tracer,
		writePolicy: t.writePolicy,
		PacketAddr:  conn.LocalAddr().String(),
		Listener:    true,
	}

	t.pool.Add(c.PacketAddr, c)
	if ready != nil {
		ready()
	}
	t.readListenerConnection(c, c.PacketAddr, handler)
	return nil
}

func (t *TransportUDP) ResolveAddr(addr string) (net.Addr, error) {
	return net.ResolveUDPAddr("udp", addr)
}

// GetConnection will return same listener connection
func (t *TransportUDP) GetConnection(addr string) Connection {
	// Single udp connection as listener can only be used as long IP of a packet in same network
	// In case this is not the case we should return error?
	// https://dadrian.io/blog/posts/udp-in-go/
	// Pool consists either of every new packet From addr or client created connection
	return t.pool.Get(addr)
}

// CreateConnection will create new connection
func (t *TransportUDP) CreateConnection(ctx context.Context, laddr Addr, raddr Addr, handler MessageHandler) (Connection, error) {
	return t.createConnection(ctx, laddr, raddr, handler)
}

func (t *TransportUDP) createConnection(ctx context.Context, laddr Addr, raddr Addr, handler MessageHandler) (Connection, error) {
	lc := &net.ListenConfig{}

	protocol := "udp"
	if (laddr.IP == nil || laddr.IP.IsUnspecified()) && raddr.IP != nil {
		// Bind a new wildcard in the destination family so it can also
		// be safely reused on the next request (RFC 7984 §§3–4).
		protocol, laddr.IP = "udp6", net.IPv6zero
		if raddr.IP.To4() != nil {
			protocol, laddr.IP = "udp4", net.IPv4zero
		}
	}
	laddrStr := laddr.String()
	addr := raddr.String()

	conn, err := t.pool.addSingleflightContext(ctx, raddr, laddr, t.connectionReuse, true, func(ctx context.Context) (Connection, error) {
		udpconn, err := lc.ListenPacket(ctx, protocol, laddrStr)
		if err != nil {
			return nil, err
		}

		c := &UDPConnection{
			PacketConn:  udpconn,
			tracer:      t.tracer,
			writePolicy: t.writePolicy,
			PacketAddr:  udpconn.LocalAddr().String(),
			// 1 ref for current return , 2 ref for reader
			refcount: 2 + TransportIdleConnection,
		}
		t.log.Debug("New connection", "raddr", addr)
		go t.readUDPConnection(c, addr, c.PacketAddr, handler)
		return c, nil
	})
	if err != nil {
		return nil, err
	}
	c := conn.(*UDPConnection)
	return c, nil
}

func (t *TransportUDP) readUDPConnection(conn *UDPConnection, raddr string, laddr string, handler MessageHandler) {
	defer t.pool.deleteExact(raddr, conn) // should be closed in previous defer
	t.readListenerConnection(conn, laddr, handler)
}

func (t *TransportUDP) readListenerConnection(conn *UDPConnection, laddr string, handler MessageHandler) {
	buf := make([]byte, udpReceiveBufferSize)
	defer func() {
		if err := t.pool.CloseAndDelete(conn, laddr); err != nil {
			t.log.Warn("connection pool not clean cleanup", "error", err)
		}
	}()
	defer t.log.Debug("Read listener connection stopped", "laddr", laddr)

	var delay retryDelay
	for {
		num, raddr, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
				t.log.Debug("Read connection closed", "laddr", laddr, "error", err)
				return
			}
			// Windows has already discarded an oversized datagram.
			if isRecvMsgSizeErr(err) {
				continue
			}
			if !isTransientTransportError(err) {
				t.log.Error("Read connection error", "laddr", laddr, "error", err)
				return
			}
			t.log.Warn("UDP read failed, retrying", "laddr", laddr, "error", err)
			if !delay.wait(t.pool.done) {
				return
			}
			continue
		}
		delay = 0
		data := buf[:num]
		if len(bytes.Trim(data, "\x00")) == 0 {
			continue
		}
		rastr := raddr.String()
		if t.readFilter != nil {
			filtered, err := t.readFilter(TransportReadProps{
				Transport:  t.Network(),
				LocalAddr:  conn.LocalAddr(),
				RemoteAddr: raddr,
			}, data)
			if err != nil {
				t.log.Error("Read filter error", "laddr", laddr, "raddr", rastr, "error", err)
				continue
			}
			if len(filtered) == 0 {
				continue
			}
			data = filtered
		}

		// A datagram's source is untrusted. Keep the receiving socket on the parsed
		// request rather than growing a persistent per-source pool (RFC 3261 §26.1.5).
		t.parseAndHandle(data, rastr, func(msg Message) {
			if req, ok := msg.(*Request); ok {
				req.receivedConnection = conn
			}
			handler(msg)
		})
	}
}

// This should performe better to avoid any interface allocation
// For now no usage, but leaving here
/* func (t *transportUDP) readUDPConn(conn *net.UDPConn, handler MessageHandler) {
	buf := make([]byte, transportBufferSize)
	defer conn.Close()

	for {
		//ReadFromUDP should make one less allocation
		num, raddr, err := conn.ReadFromUDP(buf)

		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				t.log.Debug().Err(err).Msg("Read connection closed")
				return
			}
			t.log.Error().Err(err).Msg("Read UDP connection error")
			return
		}

		data := buf[:num]
		if len(bytes.Trim(data, "\x00")) == 0 {
			continue
		}

		t.parseAndHandle(data, raddr.String(), handler)
	}
} */

func (t *TransportUDP) parseAndHandle(data []byte, src string, handler MessageHandler) {
	// Check is keep alive
	if len(data) <= 4 {
		//One or 2 CRLF
		if len(bytes.Trim(data, "\r\n")) == 0 {
			t.log.Debug("Keep alive CRLF received")
			return
		}
	}

	msg, err := t.parser.ParseSIP(data) //Very expensive operation
	if err != nil {
		if n := t.parseError.Record(); n > 0 {
			t.log.Debug("failed to parse", "transport", t.Network(), "raddr", src, "bytes", len(data), "error", fmt.Sprintf("%T", err), "count", n)
		}
		return
	}

	msg.SetTransport(t.Network())
	// Current transaction are taking connection but for UDP they can forward on different src address
	msg.SetSource(src) // By default we expect our source is behind NAT. https://datatracker.ietf.org/doc/html/rfc3581#section-6
	handler(msg)
}

type UDPConnection struct {
	PacketConn  net.PacketConn
	PacketAddr  string // For faster matching
	Listener    bool
	tracer      SIPTracer
	writePolicy *outboundPolicy
	closed      bool

	mu        sync.RWMutex
	writeOnce sync.Once
	writers   *semaphore.Weighted
	refcount  int
	closeOnce sync.Once
	closeErr  error
}

func (c *UDPConnection) close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.closeOnce.Do(func() {
		if !c.Listener {
			c.closeErr = c.PacketConn.Close()
		}
	})
	return c.closeErr
}

func (c *UDPConnection) LocalAddr() net.Addr {
	return c.PacketConn.LocalAddr()
}

func (c *UDPConnection) Ref(i int) int {
	c.mu.Lock()
	if c.closed && i > 0 {
		c.mu.Unlock()
		return 0
	}
	c.refcount += i
	if c.refcount < 0 {
		c.refcount = 0
	}
	ref := c.refcount
	c.mu.Unlock()
	return ref
}

func (c *UDPConnection) Close() error {
	return c.close()
}

func (c *UDPConnection) IsClosed() bool { c.mu.RLock(); defer c.mu.RUnlock(); return c.closed }
func (c *UDPConnection) TryClose() (int, error) {
	c.mu.Lock()
	if c.refcount > 0 {
		c.refcount--
	}
	ref := c.refcount
	closeSocket := ref == 0 && !c.Listener && !c.closed
	if closeSocket {
		c.closed = true
	}
	c.mu.Unlock()
	if closeSocket {
		return ref, c.close()
	}
	return ref, nil
}

func (c *UDPConnection) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	// Some debug hook. TODO move to proper way
	n, addr, err = c.PacketConn.ReadFrom(b)
	if tracingEnabled(c.tracer) && err == nil {
		traceSIPRead(c.tracer, "UDP", c.PacketConn.LocalAddr().String(), addr.String(), b[:n])
	}
	return n, addr, err
}

func (c *UDPConnection) WriteTo(b []byte, addr net.Addr) (n int, err error) {
	return c.writeTo(b, addr, 0)
}

func (c *UDPConnection) writeTo(b []byte, addr net.Addr, timeout time.Duration) (int, error) {
	n, err := c.writePacket(b, addr, timeout)
	if tracingEnabled(c.tracer) && err == nil {
		traceSIPWrite(c.tracer, "UDP", c.PacketConn.LocalAddr().String(), addr.String(), b[:n])
	}
	return n, err
}

// A PacketConn deadline applies to every writer on the socket. Ordinary
// writes share the socket. A timed write needs exclusive access, and its
// budget must include waiting for writers already using the listener.
func (c *UDPConnection) writePacket(b []byte, addr net.Addr, timeout time.Duration) (int, error) {
	const exclusive = math.MaxInt64
	c.writeOnce.Do(func() { c.writers = semaphore.NewWeighted(exclusive) })
	if timeout == 0 {
		if err := c.writers.Acquire(context.Background(), 1); err != nil {
			return 0, err
		}
		defer c.writers.Release(1)
	} else {
		deadline := time.Now().Add(timeout)
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		if err := c.writers.Acquire(ctx, exclusive); err != nil {
			return 0, err
		}
		defer c.writers.Release(exclusive)
		if err := c.PacketConn.SetWriteDeadline(deadline); err != nil {
			return 0, err
		}
		defer func() { _ = c.PacketConn.SetWriteDeadline(time.Time{}) }()
	}
	return c.PacketConn.WriteTo(b, addr)
}

func (c *UDPConnection) WriteMsg(msg Message) error {
	return c.writeMsg(msg, 0)
}

func (c *UDPConnection) writeMsg(msg Message, timeout time.Duration) error {
	data, err := msg.Marshal()
	if err != nil {
		return err
	}

	// The TransportLayer selects congestion-controlled fallback before dialing.

	var n int

	a := msg.remoteAddress() // Destination should be already resolved by transport layer
	if a.IP == nil {
		// Do fallback
		host, port, err := ParseAddr(msg.Destination())
		if err != nil {
			return err
		}
		a.IP = net.ParseIP(host)
		a.Port = port
	}

	raddr := net.UDPAddr{
		IP:   a.IP,
		Port: a.Port,
		Zone: a.Zone,
	}
	if raddr.Port == 0 {
		raddr.Port = DefaultUdpPort
	}

	info := TransportWriteProps{Transport: "UDP", LocalAddr: c.LocalAddr(), RemoteAddr: &raddr}
	original := data
	data, err = c.writePolicy.apply(msg, info, data)
	if err != nil {
		c.writePolicy.observe(info, original, err)
		return err
	}
	n, err = c.writeTo(data, &raddr, timeout)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	c.writePolicy.observe(info, data, err)
	if err != nil {
		return fmt.Errorf("udp conn %s err. %w", c.PacketConn.LocalAddr().String(), err)
	}

	if n == 0 {
		return fmt.Errorf("wrote 0 bytes")
	}

	if n != len(data) {
		return fmt.Errorf("fail to write full message")
	}
	return nil
}
