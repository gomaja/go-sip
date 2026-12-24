package sip

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/gomaja/go-sip/internal/loglimit"
)

// TransportTCP implements the TCP transport.
type TransportTCP struct {
	parseError      loglimit.Counter
	readError       loglimit.Counter
	transport       string
	parser          *Parser
	log             *slog.Logger
	connectionReuse bool
	readFilter      TransportReadFilter
	tracer          SIPTracer
	writePolicy     *outboundPolicy
	// BaseDialer is copied for each dial; an explicit local address overrides LocalAddr.
	BaseDialer *net.Dialer
	// RFC 3261 §26.1.5: bound handshakes, incomplete headers and admitted sockets.
	// Zero selects defaults (10 seconds, 10 seconds and 1024 respectively).
	// Negative timeout or connection limits disable the corresponding budget.
	HandshakeTimeout time.Duration
	HeaderTimeout    time.Duration
	// BodyTimeout is an absolute budget from the end of the headers,
	// independent of idle reads. Zero selects 30 seconds, negative disables it.
	BodyTimeout    time.Duration
	MaxConnections int
	// MaxConnectionsPerIP limits inbound sockets per IPv4 /32 or IPv6 /64
	// (default 64). ReservedOutbound keeps a share of MaxConnections for
	// dials (default one eighth, at least one when the limit exceeds one).
	// Negative values disable the respective limit.
	MaxConnectionsPerIP int
	ReservedOutbound    int
	// MaxBadMessages closes the connection after this many malformed SIP
	// messages. Zero selects eight. A negative value disables the budget.
	MaxBadMessages  int
	rejectMalformed func(*Request, string)
	// KeepaliveInterval optionally schedules RFC 5626 §3.5.1 double-CRLF pings.
	KeepaliveInterval time.Duration
	// KeepaliveHandler observes a received ping (true) or pong (false).
	KeepaliveHandler func(Connection, bool)
	admission        streamAdmission

	// ReadTimeout limits how long a TCP or TLS connection may block waiting
	// for data. It is copied when the connection is created. A non-positive
	// value after initialization disables the timeout. Zero initializes to two minutes.
	ReadTimeout time.Duration

	// WriteTimeout limits how long a TCP or TLS connection may block writing
	// data. It is copied when the connection is created. Zero selects the
	// ten-second default; a negative value disables the timeout. Zero initializes to ten seconds.
	WriteTimeout time.Duration

	pool *ConnectionPool

	DialerCreate func(laddr net.Addr) net.Dialer

	onConnClose func(conn Connection)
}

func (t *TransportTCP) newConnection(conn net.Conn, refcount int) *TCPConnection {
	c := &TCPConnection{
		Conn:         conn,
		tracer:       t.tracer,
		readTimeout:  t.ReadTimeout,
		writeTimeout: t.WriteTimeout,
		refcount:     refcount,
		pool:         t.pool, transport: t.Network(), writePolicy: t.writePolicy,
		done: make(chan struct{}),
	}
	if t.KeepaliveInterval > 0 {
		go c.keepalive(t.KeepaliveInterval)
	}
	return c
}

func (t *TransportTCP) init(par *Parser) {
	t.parser = par
	t.pool = newConnectionPool()
	t.transport = "TCP"
	if t.ReadTimeout == 0 {
		t.ReadTimeout = 2 * time.Minute
	}
	if t.WriteTimeout == 0 {
		t.WriteTimeout = 10 * time.Second
	}
	if t.HandshakeTimeout == 0 {
		t.HandshakeTimeout = 10 * time.Second
	}
	if t.HeaderTimeout == 0 {
		t.HeaderTimeout = 10 * time.Second
	}
	if t.BodyTimeout == 0 {
		t.BodyTimeout = 30 * time.Second
	}
	if t.MaxConnections == 0 {
		t.MaxConnections = 1024
	}
	if t.MaxConnectionsPerIP == 0 {
		t.MaxConnectionsPerIP = 64
	}
	if t.ReservedOutbound == 0 && t.MaxConnections > 1 {
		t.ReservedOutbound = max(1, t.MaxConnections/8)
	}
	if t.MaxBadMessages == 0 {
		t.MaxBadMessages = 8
	}
	if t.log == nil {
		t.log = DefaultLogger()
	}
	if t.DialerCreate == nil {
		t.DialerCreate = func(laddr net.Addr) net.Dialer {
			d := net.Dialer{Timeout: time.Minute}
			if t.BaseDialer != nil {
				d = *t.BaseDialer
			}
			if laddr != nil {
				d.LocalAddr = laddr
			}
			return d
		}
	}
}

func (t *TransportTCP) String() string {
	return "Transport<TCP>"
}

func (t *TransportTCP) Network() string {
	// return "tcp"
	return t.transport
}

func (t *TransportTCP) Close() error {
	// return t.connections.Done()
	return t.pool.Clear()
}

// Serve is direct way to provide conn on which this worker will listen
func (t *TransportTCP) Serve(l net.Listener, handler MessageHandler) error {
	t.log.Debug("begin listening on", "network", t.Network(), "laddr", l.Addr().String())
	for {
		conn, err := acceptWithRetry(l.Accept, t.pool.done, t.log)
		if err != nil {
			return err
		}
		release, ok := t.reserveInbound(conn.RemoteAddr())
		if !ok {
			_ = conn.Close()
			continue
		}
		go func() {
			raw := conn
			conn = &admittedConn{Conn: raw, release: release}
			if secure, ok := raw.(*tls.Conn); ok {
				ctx := context.Background()
				cancel := func() {}
				if t.HandshakeTimeout > 0 {
					ctx, cancel = context.WithTimeout(ctx, t.HandshakeTimeout)
				}
				err := secure.HandshakeContext(ctx)
				cancel()
				if err != nil {
					_ = conn.Close()
					return
				}
			}
			t.initConnection(conn, conn.RemoteAddr().String(), handler)
		}()
	}
}

func (t *TransportTCP) GetConnection(addr string) Connection {
	c := t.pool.Get(addr)
	return c
}

func (t *TransportTCP) CreateConnection(ctx context.Context, laddr Addr, raddr Addr, handler MessageHandler) (Connection, error) {
	// We are letting transport layer to resolve our address
	// raddr, err := net.ResolveTCPAddr("tcp", addr)
	// if err != nil {
	// 	return nil, err
	// }
	// We do singleflight if laddr is required or connection reuse
	conn, err := t.pool.addSingleflightContext(ctx, raddr, laddr, t.connectionReuse, false, func(ctx context.Context) (Connection, error) {
		release, ok := t.reserveDial(raddr)
		if !ok {
			return nil, ErrStreamAdmission
		}
		owned := false
		defer func() {
			if !owned {
				release()
			}
		}()
		var tladdr *net.TCPAddr = nil
		if laddr.IP != nil {
			tladdr = &net.TCPAddr{
				IP:   laddr.IP,
				Port: laddr.Port, Zone: laddr.Zone,
			}
		}

		traddr := &net.TCPAddr{
			IP:   raddr.IP,
			Port: raddr.Port, Zone: raddr.Zone,
		}

		addr := traddr.String()
		t.log.Debug("Dialing new connection", "raddr", addr)

		d := t.DialerCreate(optionalTCPAddr(tladdr))

		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("%s dial err=%w", t, err)
		}

		// if err := conn.SetKeepAlive(true); err != nil {
		// 	return nil, fmt.Errorf("%s keepalive err=%w", t, err)
		// }

		// if err := conn.SetKeepAlivePeriod(30 * time.Second); err != nil {
		// 	return nil, fmt.Errorf("%s keepalive period err=%w", t, err)
		// }

		t.log.Debug("New connection", "raddr", raddr)
		owned = true
		c := t.newConnection(&admittedConn{Conn: conn, release: release}, 2+TransportIdleConnection) // 1 returning + 1 reading + Idle

		go t.readConnection(c, c.LocalAddr().String(), c.RemoteAddr().String(), handler)
		return c, nil
	})
	if err != nil {
		return nil, err
	}

	c := conn.(*TCPConnection)
	return c, nil
}

func (t *TransportTCP) initConnection(conn net.Conn, raddr string, handler MessageHandler) Connection {
	// // conn.SetKeepAlive(true)
	// conn.SetKeepAlivePeriod(3 * time.Second)
	laddr := conn.LocalAddr().String()
	t.log.Debug("New connection", "raddr", raddr)
	c := t.newConnection(conn, 1+TransportIdleConnection)
	t.pool.Add(raddr, c)
	go t.readConnection(c, laddr, raddr, handler)
	return c
}

// This should performe better to avoid any interface allocation
func (t *TransportTCP) readConnection(conn *TCPConnection, laddr string, raddr string, handler MessageHandler) {
	buf := make([]byte, TransportBufferReadSize)
	defer func() {
		if err := t.pool.CloseAndDelete(conn, raddr); err != nil {
			t.log.Warn("connection pool cleanup failed")
		}
		if t.onConnClose != nil {
			t.onConnClose(conn)
		}
	}()

	// Create stream parser context
	par := t.parser.NewSIPStream()
	defer par.Close()
	var headerStart time.Time

	for {
		conn.absoluteReadDeadline = time.Time{}
		if conn.frame.size > 0 {
			conn.absoluteReadDeadline = conn.frame.deadline
		} else if !headerStart.IsZero() && t.HeaderTimeout > 0 {
			conn.absoluteReadDeadline = headerStart.Add(t.HeaderTimeout)
		}
		num, err := conn.Read(buf)
		if err != nil && num == 0 {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				t.log.Debug("connection was closed", "error", err)
				return
			}

			if n := t.readError.Record(); n > 0 {
				t.log.Error("Read error", "error", fmt.Sprintf("%T", err), "count", n)
			}
			return
		}

		data := buf[:num]

		if t.readFilter != nil {
			filtered, err := t.readFilter(TransportReadProps{
				Transport:  t.Network(),
				LocalAddr:  conn.LocalAddr(),
				RemoteAddr: conn.RemoteAddr(),
			}, data)
			if err != nil {
				t.log.Error("Read filter error", "laddr", laddr, "raddr", raddr, "error", fmt.Sprintf("%T", err))
				return
			}
			if len(filtered) == 0 {
				continue
			}
			data = filtered
		}

		readAt := time.Now()
		if len(data) > 0 && headerStart.IsZero() {
			headerStart = readAt
		}
		if err := t.consumeStream(par, data, conn, raddr, handler); err != nil {
			return
		}
		pending := par.Buffer().Bytes()
		switch {
		case conn.frame.size > 0, len(pending) == 0, bytes.Equal(pending, []byte("\r\n")), bytes.Equal(pending, []byte("\r\n\r")):
			headerStart = time.Time{}
		case len(pending) <= len(data):
			// RFC 3261 §7.5. A pipelined header begins in this read.
			headerStart = readAt
		}
		if err != nil {
			return
		}

	}
}

func (t *TransportTCP) parseStream(par *ParserStream, data []byte, src string, handler MessageHandler) error {
	err := par.ParseSIPStream(data, func(msg Message) {
		msg.SetTransport(t.Network())
		msg.SetSource(src)
		handler(msg)
	})

	if err != nil {
		if errors.Is(err, ErrParseSipPartial) {
			return nil
		}
		if n := t.parseError.Record(); n > 0 {
			t.log.Debug("failed to parse", "transport", t.Network(), "raddr", src, "bytes", len(data), "error", fmt.Sprintf("%T", err), "count", n)
		}
		return err
	}
	return nil
}

// ErrStreamAdmission reports exhaustion of the configured descriptor budget.
var ErrStreamAdmission = errors.New("stream connection budget exhausted")

type streamAdmission struct {
	mu              sync.Mutex
	active, inbound int
	byIP            map[netip.Addr]int
	warning         loglimit.Counter
}

func (a *streamAdmission) reserve(limit, perIP, reserved int, peer net.Addr) (func(), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if limit > 0 && a.active >= limit {
		return nil, false
	}
	var ip netip.Addr
	if peer != nil {
		ip = sourceIP(peer.String())
		if limit > 0 && a.inbound >= limit-max(0, reserved) || perIP > 0 && a.byIP[ip] >= perIP {
			return nil, false
		}
		if a.byIP == nil {
			a.byIP = make(map[netip.Addr]int)
		}
		a.inbound++
		a.byIP[ip]++
	}
	a.active++
	return sync.OnceFunc(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.active--
		if peer != nil {
			a.inbound--
			a.byIP[ip]--
			if a.byIP[ip] == 0 {
				delete(a.byIP, ip)
			}
		}
	}), true
}
func (t *TransportTCP) reserve() (func(), bool) {
	return t.admission.reserve(t.MaxConnections, 0, 0, nil)
}

func (t *TransportTCP) reserveDial(raddr Addr) (func(), bool) {
	if raddr.chargeTo != nil {
		return t.reserveInbound(raddr.chargeTo)
	}
	return t.reserve()
}

func (t *TransportTCP) reserveInbound(peer net.Addr) (func(), bool) {
	release, ok := t.admission.reserve(t.MaxConnections, t.MaxConnectionsPerIP, t.ReservedOutbound, peer)
	if !ok {
		t.admission.warn(t.log, t.Network())
	}
	return release, ok
}

func (a *streamAdmission) warn(log *slog.Logger, network string) {
	if count := a.warning.Record(); count > 0 {
		if log == nil {
			log = DefaultLogger()
		}
		log.Warn("SIP inbound connection limit reached", "transport", network, "count", count)
	}
}

type admittedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *admittedConn) Unwrap() net.Conn { return c.Conn }

func (c *admittedConn) ConnectionState() tls.ConnectionState {
	if c, ok := c.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		return c.ConnectionState()
	}
	return tls.ConnectionState{}
}

func (c *admittedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }

// consumeStream recognizes RFC 5626 §3.5.1 keepalives only between SIP messages.
func (t *TransportTCP) consumeStream(par *ParserStream, data []byte, c *TCPConnection, src string, handler MessageHandler) error {
	if _, err := par.Write(data); err != nil {
		return err
	}
	for par.Buffer().Len() > 0 {
		if c.frame.size == 0 {
			b := par.Buffer().Bytes()
			if b[0] == '\r' {
				if len(b) < 2 {
					return nil
				}
				if bytes.HasPrefix(b, []byte("\r\n")) {
					if len(b) == 2 && !c.awaitingPong() {
						return nil
					}
					if len(b) == 3 && b[2] == '\r' {
						return nil
					}
					ping := bytes.HasPrefix(b, []byte("\r\n\r\n"))
					n := 2
					if ping {
						n = 4
					}
					par.Discard(n)
					if !ping {
						c.setAwaitingPong(false)
					}
					if t.KeepaliveHandler != nil {
						t.KeepaliveHandler(c, ping)
					}
					if ping {
						if _, err := c.Write([]byte("\r\n")); err != nil {
							return err
						}
					}
					continue
				}
			}
		}
		frame, err := c.frame.next(par.Buffer().Bytes(), par.p, t.BodyTimeout)
		if err != nil || frame == nil {
			return err
		}
		// Only header bytes belong to the parser's header budget, even
		// when a syntax error occurs before a large, complete body.
		msg, _, err := par.p.ParseHeaders(frame[:c.frame.headerEnd], true)
		bad := err != nil || invalidTransactionMessage(msg, t.rejectMalformed != nil)
		if errors.Is(err, ErrHeaderBudget) || errors.Is(err, ErrMessageTooLarge) {
			return err
		}
		if err != nil {
			rejectFrame(frame, par.p, t.Network(), src, c, t.rejectMalformed)
		} else {
			if len(frame) > c.frame.headerEnd {
				msg.SetBody(frame[c.frame.headerEnd:])
			}
			msg.SetTransport(t.Network())
			msg.SetSource(src)
			if req, ok := msg.(*Request); ok {
				req.receivedConnection = c
			}
			handler(msg)
		}
		par.Discard(len(frame))
		c.frame = tcpFrame{}
		if bad {
			c.badMessages++
			if t.MaxBadMessages > 0 && c.badMessages >= t.MaxBadMessages {
				return errBadMessageLimit
			}
		}
	}
	return nil
}

type TCPConnection struct {
	net.Conn
	tracer               SIPTracer
	transport            string
	pool                 *ConnectionPool
	writePolicy          *outboundPolicy
	readTimeout          time.Duration
	writeTimeout         time.Duration
	frame                tcpFrame
	badMessages          int
	absoluteReadDeadline time.Time
	readDeadlineSet      bool
	mu                   sync.RWMutex
	refcount             int
	closed               bool
	done                 chan struct{}
	writeMu              sync.Mutex
	pendingPong          bool
}

func (c *TCPConnection) IsClosed() bool { c.mu.RLock(); defer c.mu.RUnlock(); return c.closed }
func (c *TCPConnection) Ref(i int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed && i > 0 {
		return 0
	}
	c.refcount += i
	if c.refcount < 0 {
		c.refcount = 0
	}
	return c.refcount
}
func (c *TCPConnection) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.done != nil {
		close(c.done)
	}
	c.mu.Unlock()
	return c.Conn.Close()
}
func (c *TCPConnection) TryClose() (int, error) {
	c.mu.Lock()
	if c.refcount > 0 {
		c.refcount--
	}
	n := c.refcount
	closeSocket := n == 0 && !c.closed
	if closeSocket {
		c.closed = true
		if c.done != nil {
			close(c.done)
		}
	}
	c.mu.Unlock()
	if closeSocket {
		return n, c.Conn.Close()
	}
	return n, nil
}
func (c *TCPConnection) invalidate() {
	if c.pool != nil {
		_ = c.pool.Invalidate(c)
	} else {
		_ = c.Close()
	}
}
func (c *TCPConnection) Read(b []byte) (int, error) {
	deadline := c.absoluteReadDeadline
	if c.readTimeout > 0 {
		idle := time.Now().Add(c.readTimeout)
		if deadline.IsZero() || idle.Before(deadline) {
			deadline = idle
		}
	}
	if !deadline.IsZero() || c.readDeadlineSet {
		if err := c.SetReadDeadline(deadline); err != nil {
			return 0, err
		}
		c.readDeadlineSet = !deadline.IsZero()
	}
	n, err := c.Conn.Read(b)
	if tracingEnabled(c.tracer) {
		traceSIPRead(c.tracer, c.transport, c.LocalAddr().String(), c.RemoteAddr().String(), b[:n])
	}
	return n, err
}
func (c *TCPConnection) Write(b []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	defer func() {
		if err != nil {
			c.invalidate()
		}
	}()
	if c.IsClosed() {
		return 0, net.ErrClosed
	}
	if c.writeTimeout > 0 {
		if err := c.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
			return 0, err
		}
	}
	n, err = c.Conn.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if tracingEnabled(c.tracer) {
		traceSIPWrite(c.tracer, c.transport, c.LocalAddr().String(), c.RemoteAddr().String(), b[:n])
	}
	return n, err
}
func (c *TCPConnection) WriteMsg(msg Message) error {
	data, err := msg.Marshal()
	if err != nil {
		return err
	}
	info := TransportWriteProps{Transport: c.transport, LocalAddr: c.LocalAddr(), RemoteAddr: c.RemoteAddr()}
	original := data
	data, err = c.writePolicy.apply(msg, info, data)
	if err != nil {
		c.writePolicy.observe(info, original, err)
		return err
	}
	_, err = c.Write(data)
	c.writePolicy.observe(info, data, err)
	return err
}
func (c *TCPConnection) awaitingPong() bool     { c.mu.RLock(); defer c.mu.RUnlock(); return c.pendingPong }
func (c *TCPConnection) setAwaitingPong(v bool) { c.mu.Lock(); c.pendingPong = v; c.mu.Unlock() }
func (c *TCPConnection) keepalive(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			c.setAwaitingPong(true)
			if _, err := c.Write([]byte("\r\n\r\n")); err != nil {
				return
			}
		}
	}
}
