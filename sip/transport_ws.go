package sip

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/gomaja/go-sip/internal/loglimit"
)

var (
	// WebSocketProtocols is used in setting websocket header
	// By default clients must accept protocol sip
	WebSocketProtocols = []string{"sip"}
)

// TransportWS implements the WebSocket transport.
type TransportWS struct {
	parseError   loglimit.Counter
	readError    loglimit.Counter
	upgradeError loglimit.Counter
	parser       *Parser
	log          *slog.Logger
	transport    string
	readFilter   TransportReadFilter
	tracer       SIPTracer
	writePolicy  *outboundPolicy
	// BaseDialer is copied for every outbound TCP connection.
	BaseDialer *net.Dialer
	// RFC 3261 §26.1.5: zero initializes to 10-second handshake/message budgets
	// and a 1024-connection admission limit; negative values disable time/connection limits.
	HandshakeTimeout time.Duration
	HeaderTimeout    time.Duration
	MaxConnections   int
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
	// MaxMessageSize caps aggregate fragmented payloads (RFC 7118 §5).
	MaxMessageSize int
	// HandshakePath restricts inbound HTTP paths and sets the default outbound path.
	HandshakePath string
	// CheckOrigin optionally authorizes an incoming WS or WSS upgrade. The
	// origin is empty when omitted. A nil hook permits all origins. Configure
	// before serving and expect concurrent calls from different connections.
	CheckOrigin func(origin string, raddr net.Addr) bool
	// PingInterval enables RFC 6455 §5.5.2 pings; PongTimeout defaults to ten seconds.
	PingInterval time.Duration
	PongTimeout  time.Duration
	// KeepaliveInterval optionally schedules RFC 5626 §3.5.1 CRLF pings.
	KeepaliveInterval time.Duration
	// KeepaliveHandler observes received CRLF ping (true) and pong (false) messages.
	KeepaliveHandler func(Connection, bool)
	admission        streamAdmission

	// ReadTimeout limits how long a WS or WSS connection may block waiting for
	// a frame. It is copied when the connection is created. Zero selects
	// the two-minute default; a negative value disables the timeout.
	ReadTimeout time.Duration

	// WriteTimeout limits how long a WS or WSS connection may block writing a
	// frame. It is copied when the connection is created. Zero selects the
	// ten-second default; a negative value disables the timeout.
	WriteTimeout time.Duration

	connectionReuse bool

	pool   *ConnectionPool
	dialer ws.Dialer

	DialerCreate func(laddr net.Addr) ws.Dialer

	// DialURI sets default path to use for connecting
	// Experimental
	DialURI func(host string) string

	onConnClose func(conn Connection)
}

func (t *TransportWS) newConnection(conn net.Conn, refcount int, clientSide bool) *WSConnection {
	c := &WSConnection{
		Conn:         conn,
		tracer:       t.tracer,
		clientSide:   clientSide,
		readTimeout:  t.ReadTimeout,
		writeTimeout: t.WriteTimeout,
		refcount:     refcount,
		pool:         t.pool, transport: t.Network(), writePolicy: t.writePolicy, maxMessageSize: t.MaxMessageSize, messageTimeout: t.HeaderTimeout,
		done: make(chan struct{}), pongTimeout: t.PongTimeout,
	}
	if t.PingInterval > 0 {
		go c.keepalive(t.PingInterval)
	}
	if t.KeepaliveInterval > 0 {
		go c.crlfKeepalive(t.KeepaliveInterval)
	}
	return c
}

func (t *TransportWS) init(par *Parser) {
	t.parser = par
	t.pool = newConnectionPool()
	t.transport = "WS"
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
	if t.MaxMessageSize == 0 {
		t.MaxMessageSize = ParseMaxMessageLength
		if par != nil && par.MaxMessageLength > 0 {
			t.MaxMessageSize = par.MaxMessageLength
		}
	}
	if t.PongTimeout == 0 {
		t.PongTimeout = 10 * time.Second
	}
	t.dialer = ws.DefaultDialer
	t.dialer.Protocols = WebSocketProtocols
	t.dialer.Timeout = t.HandshakeTimeout

	if t.log == nil {
		t.log = DefaultLogger()
	}

	if t.DialerCreate == nil {
		t.DialerCreate = t.dialerCreate
	}

	if t.DialURI == nil {
		t.DialURI = func(addr string) string { return "ws://" + addr + t.HandshakePath }
	}
}

func (t *TransportWS) dialerCreate(laddr net.Addr) ws.Dialer {
	netDialer := net.Dialer{}
	if t.BaseDialer != nil {
		netDialer = *t.BaseDialer
	}
	if laddr != nil {
		netDialer.LocalAddr = laddr
	}

	dialer := t.dialer
	dialer.NetDial = netDialer.DialContext
	dialer.Protocols = WebSocketProtocols
	return dialer
}

func (t *TransportWS) String() string {
	return "transport<WS>"
}

func (t *TransportWS) Network() string {
	return t.transport
}

func (t *TransportWS) Close() error {
	return t.pool.Clear()
}

// Serve is direct way to provide conn on which this worker will listen
func (t *TransportWS) Serve(l net.Listener, handler MessageHandler) error {
	log := t.log
	log.Debug("begin listening on", "network", t.Network(), "laddr", l.Addr().String())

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
		conn = &admittedConn{Conn: conn, release: release}
		raddr := conn.RemoteAddr().String()

		log.Debug("New connection accept", "addr", raddr)

		// A slow TLS or WebSocket handshake must not block further accepts.
		go func() {
			deadline := time.Time{}
			if t.HandshakeTimeout > 0 {
				deadline = time.Now().Add(t.HandshakeTimeout)
			}
			err := conn.SetDeadline(deadline)
			if err == nil {
				upgrader := t.upgrader(conn.RemoteAddr())
				_, err = upgrader.Upgrade(conn)
			}
			if err == nil {
				// Established connections use their own frame timeouts.
				err = conn.SetDeadline(time.Time{})
			}
			if err != nil {
				if n := t.upgradeError.Record(); n > 0 {
					log.Error("Fail to upgrade", "error", fmt.Sprintf("%T", err), "count", n)
				}
				if err := conn.Close(); err != nil {
					log.Error("Closing connection failed", "error", err)
				}
				return
			}

			t.initConnection(conn, raddr, false, handler)
		}()
	}
}

// A panic in the application's policy rejects that peer only.
func (t *TransportWS) originAllowed(origin string, raddr net.Addr) (ok bool) {
	_ = callHandler(t.log, "WebSocket origin", func() { ok = t.CheckOrigin(origin, raddr) })
	return ok
}

// RFC 7118 §4.1 requires negotiating the case-sensitive "sip" subprotocol.
func (t *TransportWS) upgrader(raddr net.Addr) ws.Upgrader {
	selected := false
	var origin string
	var seenOrigin, duplicateOrigin bool
	return ws.Upgrader{
		Protocol: func(protocol []byte) bool {
			if bytes.Equal(protocol, []byte("sip")) {
				selected = true
				return true
			}
			return false
		},
		OnRequest: func(uri []byte) error {
			if t.HandshakePath == "" {
				return nil
			}
			u, err := url.ParseRequestURI(string(uri))
			if err != nil {
				return err
			}
			if u.Path != t.HandshakePath {
				return ws.RejectConnectionError(ws.RejectionStatus(http.StatusNotFound), ws.RejectionReason("unexpected WebSocket path"))
			}
			return nil
		},
		OnHeader: func(key, value []byte) error {
			if t.CheckOrigin != nil && bytes.EqualFold(key, []byte("Origin")) {
				// RFC 6454 §7.3 permits at most one Origin field.
				duplicateOrigin = seenOrigin
				seenOrigin = true
				origin = string(value)
			}
			return nil
		},
		OnBeforeUpgrade: func() (ws.HandshakeHeader, error) {
			// RFC 6455 §§4.2.2, 10.2. Check before sending the 101 response.
			if t.CheckOrigin != nil && (duplicateOrigin || !t.originAllowed(origin, raddr)) {
				return nil, ws.RejectConnectionError(ws.RejectionStatus(http.StatusForbidden), ws.RejectionReason("Forbidden"))
			}
			if !selected {
				return nil, ws.RejectConnectionError(ws.RejectionStatus(http.StatusBadRequest), ws.RejectionReason("SIP WebSocket subprotocol required"))
			}
			return nil, nil
		},
	}
}

func (t *TransportWS) initConnection(conn net.Conn, raddr string, clientSide bool, handler MessageHandler) Connection {
	// // conn.SetKeepAlive(true)
	// conn.SetKeepAlivePeriod(3 * time.Second)
	laddr := conn.LocalAddr().String()
	t.log.Debug("New WS connection", "raddr", raddr)
	c := t.newConnection(conn, 1+TransportIdleConnection, clientSide)
	t.pool.Add(raddr, c)
	t.readConnection(c, laddr, raddr, handler)
	return c
}

// This should performe better to avoid any interface allocation
func (t *TransportWS) readConnection(conn *WSConnection, laddr string, raddr string, handler MessageHandler) {
	log := t.log
	limit := t.MaxMessageSize
	if limit <= 0 {
		limit = ParseMaxMessageLength
	}
	buf := make([]byte, limit)
	// defer conn.Close()
	// defer t.pool.Del(raddr)
	defer func() {
		if err := t.pool.CloseAndDelete(conn, raddr); err != nil {
			t.log.Warn("connection pool not clean cleanup", "error", err)
		}
	}()
	defer func() {
		if t.onConnClose != nil {
			t.onConnClose(conn)
		}
	}()
	defer log.Debug("Websocket read connection stopped", "raddr", raddr)
	badMessages := 0

	for {
		num, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				t.log.Debug("Read connection closed", "error", err)
				return
			}

			if n := t.readError.Record(); n > 0 {
				t.log.Error("Got TCP error", "error", fmt.Sprintf("%T", err), "count", n)
			}
			return
		}

		data := buf[:num]

		if num > 0 && t.readFilter != nil {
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

		// One or two CRLFs (RFC 5626 §3.5.1).
		if bytes.Equal(data, []byte("\r\n")) || bytes.Equal(data, []byte("\r\n\r\n")) {
			log.Debug("Keep alive CRLF received")
			if t.KeepaliveHandler != nil {
				t.KeepaliveHandler(conn, len(data) == 4)
			}
			if bytes.Equal(data, []byte("\r\n\r\n")) {
				if _, err := conn.Write(data[:2]); err != nil {
					log.Error("Failed to pong keep alive", "error", err)
					return
				}
			}
			continue
		}

		bad := false
		if err := t.parseMessage(data, raddr, func(msg Message) {
			bad = invalidTransactionMessage(msg, t.rejectMalformed != nil)
			if req, ok := msg.(*Request); ok {
				req.receivedConnection = conn
			}
			handler(msg)
		}); err != nil {
			// RFC 7118 §5. The next message has its own boundary.
			rejectFrame(data, t.parser, t.Network(), raddr, conn, t.rejectMalformed)
			bad = true
		}
		if bad {
			badMessages++
			if t.MaxBadMessages > 0 && badMessages >= t.MaxBadMessages {
				return
			}
		}
	}

}

func (t *TransportWS) parseMessage(data []byte, src string, handler MessageHandler) error {
	// RFC 7118 §5 and RFC 3261 §18.3. Discard any bytes beyond the
	// declared body within this WebSocket message.
	msg, _, err := t.parser.Parse(data, false)
	if err != nil {
		if n := t.parseError.Record(); n > 0 {
			t.log.Debug("failed to parse", "transport", t.Network(), "raddr", src, "bytes", len(data), "error", fmt.Sprintf("%T", err), "count", n)
		}
		return err
	}

	msg.SetTransport(t.transport)
	msg.SetSource(src)
	handler(msg)
	return nil
}

func (t *TransportWS) ResolveAddr(addr string) (net.Addr, error) {
	return net.ResolveTCPAddr("tcp", addr)
}

func (t *TransportWS) GetConnection(addr string) Connection {
	return t.pool.Get(addr)
}

func (t *TransportWS) CreateConnection(ctx context.Context, laddr Addr, raddr Addr, handler MessageHandler) (Connection, error) {
	conn, err := t.pool.addSingleflightContext(ctx, raddr, laddr, t.connectionReuse, false, func(ctx context.Context) (Connection, error) {
		release, ok := t.reserve()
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

		log := t.log
		addr := traddr.String()
		if raddr.Hostname != "" {
			addr = net.JoinHostPort(raddr.Hostname, strconv.Itoa(raddr.Port))
		}
		log.Debug("Dialing new connection", "raddr", addr)

		dialer := t.DialerCreate(optionalTCPAddr(tladdr))
		originalDial := dialer.NetDial
		dialer.NetDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			if originalDial != nil {
				return originalDial(ctx, network, traddr.String())
			}
			d := net.Dialer{}
			return d.DialContext(ctx, network, traddr.String())
		}
		// How to define local interface
		if tladdr != nil {
			log.Debug("Dialing with local IP is not supported on ws", "laddr", tladdr.String())
		}

		conn, br, hs, err := dialer.Dial(ctx, t.DialURI(addr))
		if err != nil {
			return nil, fmt.Errorf("%s dial err=%w", t, err)
		}

		if hs.Protocol != "sip" {
			if br != nil {
				ws.PutReader(br)
			}
			_ = conn.Close()
			return nil, fmt.Errorf("SIP WebSocket subprotocol was not negotiated")
		}
		conn = wrapWSBuffered(conn, br)
		t.log.Debug("New WS connection", "raddr", raddr)
		owned = true
		c := t.newConnection(&admittedConn{Conn: conn, release: release}, 2+TransportIdleConnection, true)
		go t.readConnection(c, c.LocalAddr().String(), c.RemoteAddr().String(), handler)
		return c, nil
	})
	if err != nil {
		return nil, err
	}
	c := conn.(*WSConnection)
	return c, nil
}

func (t *TransportWS) reserve() (func(), bool) {
	return t.admission.reserve(t.MaxConnections, 0, 0, nil)
}
func (t *TransportWS) reserveInbound(peer net.Addr) (func(), bool) {
	release, ok := t.admission.reserve(t.MaxConnections, t.MaxConnectionsPerIP, t.ReservedOutbound, peer)
	if !ok {
		t.admission.warn(t.log, t.Network())
	}
	return release, ok
}

// ErrWSMessageTooLarge indicates that aggregate fragmented payload exceeded its budget.
var ErrWSMessageTooLarge = errors.New("WebSocket message exceeds configured size")

type WSConnection struct {
	net.Conn
	tracer               SIPTracer
	transport            string
	pool                 *ConnectionPool
	writePolicy          *outboundPolicy
	clientSide           bool
	readTimeout          time.Duration
	writeTimeout         time.Duration
	maxMessageSize       int
	messageTimeout       time.Duration
	pongTimeout          time.Duration
	mu                   sync.RWMutex
	refcount             int
	closed               bool
	done                 chan struct{}
	pongDeadline         time.Time
	absoluteReadDeadline time.Time
	pingToken            string
	writeMu              sync.Mutex
}

func (c *WSConnection) IsClosed() bool { c.mu.RLock(); defer c.mu.RUnlock(); return c.closed }
func (c *WSConnection) Ref(i int) int {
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
func (c *WSConnection) Close() error {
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
func (c *WSConnection) TryClose() (int, error) {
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
func (c *WSConnection) invalidate() {
	if c.pool != nil {
		_ = c.pool.Invalidate(c)
	} else {
		_ = c.Close()
	}
}

// Read assembles a complete message, bounded across all fragments (RFC 7118 §5).
// A buffer too small for the complete payload is an explicit overflow error.
func (c *WSConnection) Read(b []byte) (int, error) {
	if err := c.refreshReadDeadline(); err != nil {
		return 0, err
	}
	defer func() { c.mu.Lock(); c.absoluteReadDeadline = time.Time{}; c.mu.Unlock() }()

	state := ws.StateServerSide
	if c.clientSide {
		state = ws.StateClientSide
	}
	reader := wsutil.NewReader(c.Conn, state)
	limit := c.maxMessageSize
	if limit <= 0 {
		limit = ParseMaxMessageLength
	}
	reader.MaxFrameSize = int64(limit)
	reader.CheckUTF8 = true
	control := func(h ws.Header, src io.Reader) error {
		if h.OpCode == ws.OpClose {
			return net.ErrClosed
		}
		data := make([]byte, h.Length)
		if _, err := io.ReadFull(src, data); err != nil {
			return err
		}
		switch h.OpCode {
		case ws.OpPing:
			_, err := c.writeFrame(ws.OpPong, data)
			return err
		case ws.OpPong:
			c.mu.Lock()
			if string(data) == c.pingToken {
				c.pongDeadline = time.Time{}
				c.pingToken = ""
			}
			c.mu.Unlock()
			if err := c.refreshReadDeadline(); err != nil {
				return err
			}
		}
		return nil
	}
	reader.OnIntermediate = control
	for {
		h, err := reader.NextFrame()
		if err != nil {
			return 0, err
		}
		if h.OpCode.IsControl() {
			if err := control(h, reader); err != nil {
				return 0, err
			}
			continue
		}
		if h.OpCode != ws.OpText && h.OpCode != ws.OpBinary {
			return 0, fmt.Errorf("unexpected WebSocket opcode %d", h.OpCode)
		}
		// RFC 6455 §5.4 and RFC 7118 §5. Only the initial data frame
		// starts the absolute budget, which covers all continuations.
		if c.messageTimeout > 0 {
			c.mu.Lock()
			c.absoluteReadDeadline = time.Now().Add(c.messageTimeout)
			c.mu.Unlock()
			if err := c.refreshReadDeadline(); err != nil {
				return 0, err
			}
		}
		data, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
		if err != nil {
			return 0, err
		}
		if len(data) > limit || len(data) > len(b) {
			return 0, ErrWSMessageTooLarge
		}
		if tracingEnabled(c.tracer) {
			traceSIPRead(c.tracer, c.transport, c.LocalAddr().String(), c.RemoteAddr().String(), data)
		}
		return copy(b, data), nil
	}
}
func (c *WSConnection) Write(b []byte) (int, error) {
	op := ws.OpText
	if !utf8.Valid(b) {
		op = ws.OpBinary
	}
	return c.writeFrame(op, b)
}
func (c *WSConnection) writeFrame(op ws.OpCode, b []byte) (n int, err error) {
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
	// RFC 7118 §4.2: SIP bodies can require Binary rather than UTF-8 Text framing.
	frame := ws.NewFrame(op, true, bytes.Clone(b))
	if c.clientSide {
		frame = ws.MaskFrameInPlace(frame)
	}
	writer := shortWriteDetector{Writer: c.Conn}
	if err = ws.WriteFrame(writer, frame); err != nil {
		return 0, err
	}
	if tracingEnabled(c.tracer) && op.IsData() {
		traceSIPWrite(c.tracer, c.transport, c.LocalAddr().String(), c.RemoteAddr().String(), b)
	}
	return len(b), nil
}

type shortWriteDetector struct{ io.Writer }

func (w shortWriteDetector) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return n, err
}
func (c *WSConnection) WriteMsg(msg Message) error {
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

// RFC 6455 §§5.5.2–5.5.3: match Pong payload to the outstanding Ping.
func (c *WSConnection) keepalive(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-ticker.C:
			c.mu.Lock()
			expired := !c.pongDeadline.IsZero() && !now.Before(c.pongDeadline)
			pending := !c.pongDeadline.IsZero()
			if !expired && !pending {
				c.pingToken = strconv.FormatInt(now.UnixNano(), 10)
				c.pongDeadline = now.Add(c.pongTimeout)
			}
			token := c.pingToken
			c.mu.Unlock()
			if expired {
				c.invalidate()
				return
			}
			if !pending {
				if err := c.refreshReadDeadline(); err != nil {
					c.invalidate()
					return
				}
				if _, err := c.writeFrame(ws.OpPing, []byte(token)); err != nil {
					return
				}
			}
		}
	}
}

func (c *WSConnection) refreshReadDeadline() error {
	deadline := time.Time{}
	if c.readTimeout > 0 {
		deadline = time.Now().Add(c.readTimeout)
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	pong := c.pongDeadline
	absolute := c.absoluteReadDeadline
	if !absolute.IsZero() && (deadline.IsZero() || absolute.Before(deadline)) {
		deadline = absolute
	}
	if !pong.IsZero() && (deadline.IsZero() || pong.Before(deadline)) {
		deadline = pong
	}
	if deadline.IsZero() && c.readTimeout <= 0 && c.messageTimeout <= 0 && c.pongTimeout <= 0 {
		return nil
	}
	return c.SetReadDeadline(deadline)
}

func (c *WSConnection) crlfKeepalive(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			if _, err := c.Write([]byte("\r\n\r\n")); err != nil {
				return
			}
		}
	}
}

// Preserve frames that arrived in the same read as the HTTP upgrade response.
func wrapWSBuffered(conn net.Conn, br *bufio.Reader) net.Conn {
	if br == nil {
		return conn
	}
	if br.Buffered() == 0 {
		ws.PutReader(br)
		return conn
	}
	data := make([]byte, br.Buffered())
	n, _ := br.Read(data)
	ws.PutReader(br)
	return &wsBufferedConn{Conn: conn, reader: io.MultiReader(bytes.NewReader(data[:n]), conn)}
}

type wsBufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *wsBufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (c *wsBufferedConn) Unwrap() net.Conn           { return c.Conn }
