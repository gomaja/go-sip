package sip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-sctp"
)

// ErrSCTPUnsupported is returned on platforms without SCTP sockets.
var ErrSCTPUnsupported = errors.New("SCTP transport is unsupported on this platform")

// SCTPConfig controls associations. Configure it before starting the transport.
type SCTPConfig struct {
	InitMsg sctp.InitMsg
	// NoDelay defaults to true, preventing delay of individual SIP messages.
	NoDelay *bool
	// LocalAddr and RemoteAddr preserve all paths of a multihomed association.
	// A nonzero address here takes precedence over the corresponding Addr argument.
	LocalAddr  *sctp.Addr
	RemoteAddr *sctp.Addr
	// StreamSelector is called concurrently by writers. The default is stream zero.
	StreamSelector func(Message) uint16
	// Ordered disables the unordered service recommended by RFC 4168 §5.1.
	Ordered             bool
	MaxMessageSize      int
	HandshakeTimeout    time.Duration
	ReadTimeout         time.Duration
	WriteTimeout        time.Duration
	MaxConnections      int
	NotificationHandler sctp.NotificationHandler
}

// TransportSCTP transports each SIP message in one SCTP user message
// (RFC 4168 §§5-5.1), and accepts SIP messages on every stream.
type TransportSCTP struct {
	Config          SCTPConfig
	parser          *Parser
	pool            *ConnectionPool
	log             *slog.Logger
	connectionReuse bool
	readFilter      TransportReadFilter
	tracer          SIPTracer
	writePolicy     *outboundPolicy
	active          atomic.Int64
	onConnClose     func(Connection)
}

func (t *TransportSCTP) init(par *Parser) {
	if par == nil {
		par = NewParser()
	}
	parser := *par
	t.parser = &parser
	t.pool = newConnectionPool()
	if t.log == nil {
		t.log = DefaultLogger()
	}
	if t.Config.MaxMessageSize == 0 {
		t.Config.MaxMessageSize = par.MaxMessageLength
	}
	if t.Config.MaxMessageSize > 0 {
		t.parser.MaxMessageLength = t.Config.MaxMessageSize
	}
	// RFC 3261 §26.1.5: bound resources retained by idle or stalled peers.
	if t.Config.HandshakeTimeout == 0 {
		t.Config.HandshakeTimeout = 10 * time.Second
	}
	if t.Config.ReadTimeout == 0 {
		t.Config.ReadTimeout = 2 * time.Minute
	}
	if t.Config.WriteTimeout == 0 {
		t.Config.WriteTimeout = 10 * time.Second
	}
	if t.Config.MaxConnections == 0 {
		t.Config.MaxConnections = 1024
	}
}

func (*TransportSCTP) Network() string                        { return "SCTP" }
func (*TransportSCTP) String() string                         { return "Transport<SCTP>" }
func (t *TransportSCTP) Close() error                         { return t.pool.Clear() }
func (t *TransportSCTP) GetConnection(addr string) Connection { return t.pool.Get(addr) }

func (t *TransportSCTP) socketConfig() (*sctp.Config, error) {
	if t.Config.MaxMessageSize <= 0 {
		return nil, errors.New("SCTP MaxMessageSize must be positive")
	}
	if t.Config.MaxConnections < 0 {
		return nil, errors.New("SCTP MaxConnections must not be negative")
	}
	noDelay := true
	if t.Config.NoDelay != nil {
		noDelay = *t.Config.NoDelay
	}
	conf := &sctp.Config{InitMsg: t.Config.InitMsg, NoDelay: &noDelay, Notifications: []sctp.EventType{sctp.EventAssocChange}}
	conf.NotificationHandler = func(n sctp.Notification) error {
		if t.Config.NotificationHandler != nil {
			if err := t.Config.NotificationHandler(n); err != nil {
				return err
			}
		}
		if change, ok := n.(*sctp.AssocChange); ok {
			switch change.State {
			case sctp.AssocCommLost, sctp.AssocShutdownComplete, sctp.AssocCantStart:
				return net.ErrClosed
			}
		}
		return nil
	}
	return conf, nil
}

// LocalAddr replaces the request bind, including its port. Use a matching
// path for family checks and pool lookup. Dial still uses every configured IP.
func (t *TransportSCTP) localBind(fallback Addr, remote net.IP) Addr {
	configured := t.Config.LocalAddr
	if configured == nil {
		return fallback
	}
	local := Addr{Port: int(configured.Port)}
	for _, ip := range configured.IPs {
		local.IP, local.Zone = net.IP(ip.AsSlice()), ip.Zone()
		if matchesFamily(local.IP, remote) {
			break
		}
	}
	return local
}

func sctpTransportAddr(a Addr, configured *sctp.Addr) (*sctp.Addr, error) {
	if configured != nil {
		return &sctp.Addr{IPs: append([]netip.Addr(nil), configured.IPs...), Port: configured.Port}, nil
	}
	if a.Port < 0 || a.Port > 65535 {
		return nil, fmt.Errorf("invalid SCTP port %d", a.Port)
	}
	result := &sctp.Addr{Port: uint16(a.Port)}
	if a.IP != nil {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return nil, errors.New("invalid SCTP IP address")
		}
		ip = ip.Unmap()
		if a.Zone != "" {
			ip = ip.WithZone(a.Zone)
		}
		result.IPs = []netip.Addr{ip}
	}
	return result, nil
}

func (t *TransportSCTP) sendInfo(msg Message) sctp.SndInfo {
	// RFC 4168 §5 requires PPID zero; §5.1 recommends stream zero unordered.
	info := sctp.SndInfo{}
	if !t.Config.Ordered {
		info.Flags = sctp.SendUnordered
	}
	if t.Config.StreamSelector != nil {
		info.Stream = t.Config.StreamSelector(msg)
	}
	return info
}

func (t *TransportSCTP) acquire() bool {
	for {
		n := t.active.Load()
		if t.Config.MaxConnections > 0 && n >= int64(t.Config.MaxConnections) {
			return false
		}
		if t.active.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

type sctpMessageConn interface {
	net.Conn
	ReadMsg(int) ([]byte, sctp.RcvInfo, error)
	SendMsgContext(context.Context, []byte, sctp.SendOptions) (int, error)
}

// SCTPConnection owns one association. Socket closure and reference accounting
// are independent, so a retained transaction may safely release after failure.
type SCTPConnection struct {
	conn      sctpMessageConn
	transport *TransportSCTP
	mu        sync.Mutex
	refcount  int
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

func (c *SCTPConnection) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *SCTPConnection) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// SCTPConn exposes the association for path inspection and socket options.
func (c *SCTPConnection) SCTPConn() *sctp.Conn {
	conn, _ := c.conn.(*sctp.Conn)
	return conn
}

func sctpPrimaryAddress(addr net.Addr) string {
	if a, ok := addr.(*sctp.Addr); ok && len(a.IPs) > 0 {
		return net.JoinHostPort(a.IPs[0].String(), strconv.Itoa(int(a.Port)))
	}
	return addr.String()
}
func (c *SCTPConnection) IsClosed() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.closed }
func (c *SCTPConnection) Ref(delta int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed && delta > 0 {
		return 0
	}
	c.refcount += delta
	if c.refcount < 0 {
		c.refcount = 0
	}
	return c.refcount
}
func (c *SCTPConnection) TryClose() (int, error) {
	c.mu.Lock()
	if c.refcount > 0 {
		c.refcount--
	}
	n := c.refcount
	if n == 0 {
		c.closed = true
	}
	c.mu.Unlock()
	if n == 0 {
		return 0, c.Close()
	}
	return n, nil
}
func (c *SCTPConnection) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.closeErr = c.conn.Close()
		c.transport.active.Add(-1)
	})
	return c.closeErr
}
func (c *SCTPConnection) WriteMsg(msg Message) error {
	return c.WriteMsgContext(context.Background(), msg)
}

// WriteMsgContext sends exactly one complete SCTP user message.
func (c *SCTPConnection) WriteMsgContext(ctx context.Context, msg Message) error {
	if c.IsClosed() {
		return net.ErrClosed
	}
	data, err := msg.Marshal()
	if err != nil {
		return err
	}
	t := c.transport
	info := TransportWriteProps{Transport: "SCTP", LocalAddr: c.LocalAddr(), RemoteAddr: c.RemoteAddr()}
	original := data
	data, err = t.writePolicy.apply(msg, info, data)
	if err != nil {
		t.writePolicy.observe(info, original, err)
		return err
	}
	if len(data) > t.Config.MaxMessageSize {
		t.writePolicy.observe(info, data, ErrMessageTooLarge)
		return ErrMessageTooLarge
	}
	// RFC 4168 §5: the association is shared across transactions.
	// A local cancellation before sending is not an association failure.
	if err := ctx.Err(); err != nil {
		t.writePolicy.observe(info, data, err)
		return err
	}
	caller := ctx
	if t.Config.WriteTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.Config.WriteTimeout)
		defer cancel()
	}
	sendInfo := t.sendInfo(msg)
	n, err := c.conn.SendMsgContext(ctx, data, sctp.SendOptions{Info: &sendInfo})
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	t.writePolicy.observe(info, data, err)
	if tracingEnabled(t.tracer) && n > 0 {
		traceSIPWrite(t.tracer, "SCTP", c.LocalAddr().String(), c.RemoteAddr().String(), data[:n])
	}
	if err != nil {
		// An atomic send canceled by the caller while waiting for the writer
		// transferred no bytes; preserve the association for other users.
		// An expired WriteTimeout indicates a stalled peer and must evict it.
		if cause := caller.Err(); n != 0 || cause == nil || !errors.Is(err, cause) {
			_ = t.pool.Invalidate(c)
		}
		return fmt.Errorf("SCTP write: %w", err)
	}
	return nil
}

func (t *TransportSCTP) readConnection(c *SCTPConnection, handler MessageHandler) {
	defer func() {
		if t.onConnClose != nil {
			t.onConnClose(c)
		} // RFC 3261 §17.1.4: association loss wakes pending transactions.
		if err := t.pool.Invalidate(c); err != nil {
			t.log.Debug("close SCTP association", "error", err)
		}
	}()
	for {
		if t.Config.ReadTimeout > 0 {
			if err := c.conn.SetReadDeadline(time.Now().Add(t.Config.ReadTimeout)); err != nil {
				return
			}
		}
		// ReadMsg reassembles to MSG_EOR and refuses an oversized record rather
		// than handing a truncated SIP message to the parser (RFC 4168 §5).
		data, _, err := c.conn.ReadMsg(t.Config.MaxMessageSize)
		if err != nil {
			return
		}
		if tracingEnabled(t.tracer) {
			traceSIPRead(t.tracer, "SCTP", c.LocalAddr().String(), c.RemoteAddr().String(), data)
		}
		if t.readFilter != nil {
			data, err = t.readFilter(TransportReadProps{Transport: "SCTP", LocalAddr: c.LocalAddr(), RemoteAddr: c.RemoteAddr()}, data)
			if err != nil {
				return
			}
			if len(data) == 0 {
				continue
			}
		}
		msg, consumed, err := t.parser.Parse(data, false)
		if err != nil || consumed != len(data) {
			return
		}
		msg.SetTransport("SCTP")
		msg.SetSource(sctpPrimaryAddress(c.RemoteAddr()))
		switch m := msg.(type) {
		case *Request:
			m.receivedConnection = c
		case *Response:
			m.receivedConnection = c
		}
		handler(msg)
	}
}
