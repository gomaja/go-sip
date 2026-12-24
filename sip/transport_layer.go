package sip

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-sctp"
)

var (
	tlsEmptyConf tls.Config

	// Errors
	ErrTransportNotSuported = errors.New("protocol not supported")

	// No need yet to expose
	errTransportConnectionDoesNotExists = errors.New("connection does not exists")
)

// TransportLayer implementation.
type TransportLayer struct {
	lifecycle     context.Context
	cancel        context.CancelFunc
	udp           *TransportUDP
	tcp           *TransportTCP
	tls           *TransportTLS
	ws            *TransportWS
	wss           *TransportWSS
	sctp          *TransportSCTP
	resolver      Resolver
	writePolicy   outboundPolicy
	baseDialer    *net.Dialer
	wsPath        string
	udpMTU        int
	allowLargeUDP bool
	udpFallback   string
	natSourcePort bool
	statelessKey  [32]byte

	listenPorts   map[string][]int
	listenPortsMu sync.RWMutex
	dnsResolver   *net.Resolver

	handlers []MessageHandler

	log *slog.Logger

	// connectionReuse will force connection reuse when passing request
	connectionReuse bool
	readFilter      TransportReadFilter
	tracer          SIPTracer

	// dnsPreferSRV does always SRV lookup first
	dnsPreferSRV bool
	dnsPreferIP  int // 0 - no preference , 1 -ip4, 2 - ip6
}

type TransportLayerOption func(l *TransportLayer)

func WithTransportLayerLogger(logger *slog.Logger) TransportLayerOption {
	return func(l *TransportLayer) {
		if logger != nil {
			l.log = logger.With("caller", "TransportLayer")
		}
	}
}

// WithTransportLayerTracer sets a tracer for this layer and enables tracing for it.
// The tracer must support concurrent calls from transport readers and writers.
func WithTransportLayerTracer(tracer SIPTracer) TransportLayerOption {
	return func(l *TransportLayer) { l.tracer = tracer }
}

func WithTransportLayerConnectionReuse(f bool) TransportLayerOption {
	return func(l *TransportLayer) {
		l.connectionReuse = f
	}
}

func WithTransportLayerDNSLookupSRV(preferSRV bool) TransportLayerOption {
	return func(l *TransportLayer) {
		l.dnsPreferSRV = preferSRV
	}
}

func WithTransportLayerReadFilter(f TransportReadFilter) TransportLayerOption {
	return func(l *TransportLayer) {
		l.readFilter = f
	}
}

type TransportsConfig struct {
	UDP  *TransportUDP
	TCP  *TransportTCP
	TLS  *TransportTLS
	WS   *TransportWS
	WSS  *TransportWSS
	SCTP *TransportSCTP
}

func WithTransportLayerTransports(conf TransportsConfig) TransportLayerOption {
	return func(l *TransportLayer) {
		l.withTransports(conf)
	}
}

// NewTransportLayer creates a transport layer.
// dns Resolver
// sip parser
// tls config - can be nil to use default tls
func NewTransportLayer(
	dnsResolver *net.Resolver,
	sipparser *Parser,
	tlsConfig *tls.Config,
	option ...TransportLayerOption,
) *TransportLayer {
	if sipparser == nil {
		sipparser = NewParser()
	}
	l := &TransportLayer{
		listenPorts:     make(map[string][]int),
		dnsResolver:     dnsResolver,
		connectionReuse: true,
		log:             DefaultLogger().With("caller", "TransportLayer"),
		dnsPreferIP:     0, // Preserve host address ordering (RFC 7984).
		udpMTU:          1300,
		udpFallback:     "TCP",
	}
	l.lifecycle, l.cancel = context.WithCancel(context.Background())
	rand.Read(l.statelessKey[:])

	for _, o := range option {
		o(l)
	}

	if l.udpFallback != "TCP" && l.udpFallback != "SCTP" {
		panic("UDP fallback must be TCP or SCTP")
	}
	if dnsResolver == nil {
		l.dnsResolver = net.DefaultResolver
	}
	if tlsConfig == nil {
		// Use empty tls config
		tlsConfig = &tlsEmptyConf
	}

	// Create our default transports settings
	transports := TransportsConfig{
		UDP: &TransportUDP{
			log:             l.log.With("caller", "Transport<UDP>"),
			connectionReuse: l.connectionReuse,
			readFilter:      l.readFilter,
		},
		TCP: &TransportTCP{
			log:             l.log.With("caller", "Transport<TCP>"),
			connectionReuse: l.connectionReuse,
			readFilter:      l.readFilter,
		},
		TLS: &TransportTLS{
			TransportTCP: &TransportTCP{
				log:             l.log.With("caller", "Transport<TLS>"),
				connectionReuse: l.connectionReuse,
				readFilter:      l.readFilter,
			},
		},
		WS: &TransportWS{
			log:        l.log.With("caller", "Transport<WS>"),
			readFilter: l.readFilter,
		},
		// TODO. Using default dial tls, but it needs to configurable via client
		WSS: &TransportWSS{
			TransportWS: &TransportWS{
				log:             l.log.With("caller", "Transport<WSS>"),
				connectionReuse: l.connectionReuse,
				readFilter:      l.readFilter,
			},
		},
	}

	l.withTransports(transports)
	if l.sctp == nil {
		l.sctp = &TransportSCTP{}
	}
	l.sctp.connectionReuse = l.connectionReuse
	l.sctp.readFilter = l.readFilter
	l.sctp.tracer = l.tracer
	l.sctp.writePolicy = &l.writePolicy
	l.sctp.init(sipparser)

	// Apply the final tracer option to custom transports regardless of option order.
	l.udp.tracer = l.tracer
	l.tcp.tracer = l.tracer
	l.tls.tracer = l.tracer
	l.ws.tracer = l.tracer
	l.wss.tracer = l.tracer

	l.udp.writePolicy = &l.writePolicy
	l.tcp.writePolicy = &l.writePolicy
	l.tls.writePolicy = &l.writePolicy
	l.ws.writePolicy = &l.writePolicy
	l.wss.writePolicy = &l.writePolicy
	if l.baseDialer != nil {
		l.tcp.BaseDialer = l.baseDialer
		l.tls.BaseDialer = l.baseDialer
		l.ws.BaseDialer = l.baseDialer
		l.wss.BaseDialer = l.baseDialer
	}

	if l.wsPath != "" {
		l.ws.HandshakePath = l.wsPath
		l.wss.HandshakePath = l.wsPath
	}
	l.udp.init(sipparser)
	l.tcp.init(sipparser)
	l.tls.init(sipparser, tlsConfig)
	l.ws.init(sipparser)
	l.wss.init(sipparser, tlsConfig)

	return l
}

func (l *TransportLayer) withTransports(conf TransportsConfig) {
	if conf.SCTP != nil && l.sctp == nil {
		l.sctp = conf.SCTP
	}
	if conf.UDP != nil && l.udp == nil {
		l.udp = conf.UDP
		l.udp.connectionReuse = l.connectionReuse
		l.udp.readFilter = l.readFilter
		l.udp.tracer = l.tracer
	}
	if conf.TCP != nil && l.tcp == nil {
		l.tcp = conf.TCP
		l.tcp.connectionReuse = l.connectionReuse
		l.tcp.readFilter = l.readFilter
		l.tcp.tracer = l.tracer
	}
	if conf.TLS != nil && l.tls == nil {
		if conf.TLS.TransportTCP == nil {
			conf.TLS.TransportTCP = &TransportTCP{}
		}
		l.tls = conf.TLS
		l.tls.connectionReuse = l.connectionReuse
		l.tls.readFilter = l.readFilter
		l.tls.tracer = l.tracer
	}
	if conf.WS != nil && l.ws == nil {
		l.ws = conf.WS
		l.ws.connectionReuse = l.connectionReuse
		l.ws.readFilter = l.readFilter
		l.ws.tracer = l.tracer
	}
	if conf.WSS != nil && l.wss == nil {
		if conf.WSS.TransportWS == nil {
			conf.WSS.TransportWS = &TransportWS{}
		}
		l.wss = conf.WSS
		l.wss.connectionReuse = l.connectionReuse
		l.wss.readFilter = l.readFilter
		l.wss.tracer = l.tracer
	}
}

// OnMessage registers a synchronous reader callback. Keep it short so the
// reader can continue processing messages on the connection.
func (l *TransportLayer) OnMessage(h MessageHandler) {
	l.handlers = append(l.handlers, func(msg Message) {
		_ = callHandler(l.log, "transport message", func() { h(msg) })
	})
}

// handleMessage is transport layer for handling messages
func (l *TransportLayer) handleMessage(msg Message) {
	if req, ok := msg.(*Request); ok {
		l.normalizeRequestVia(req)
	}
	for _, h := range l.handlers {
		h(msg)
	}
}

// ServeUDP listens on a UDP connection.
func (l *TransportLayer) ServeUDP(c net.PacketConn) error { return l.ServeUDPWithReady(c, nil) }

// ServeUDPWithReady calls ready after registering the listener and its port.
func (l *TransportLayer) ServeUDPWithReady(c net.PacketConn, ready func()) error {
	_, port, err := ParseAddr(c.LocalAddr().String())
	if err != nil {
		return err
	}
	l.addListenPort("udp", port)
	return l.udp.serveWithReady(c, l.handleMessage, ready)
}

// ServeTCP listens on a TCP listener.
func (l *TransportLayer) ServeTCP(c net.Listener) error { return l.ServeTCPWithReady(c, nil) }

// ServeTCPWithReady calls ready after registering the listener port.
func (l *TransportLayer) ServeTCPWithReady(c net.Listener, ready func()) error {
	_, port, err := ParseAddr(c.Addr().String())
	if err != nil {
		return err
	}
	l.addListenPort("tcp", port)
	if ready != nil {
		ready()
	}
	return l.tcp.Serve(c, l.handleMessage)
}

// ServeWS listens on a WS listener.
func (l *TransportLayer) ServeWS(c net.Listener) error { return l.ServeWSWithReady(c, nil) }

// ServeWSWithReady calls ready after registering the listener port.
func (l *TransportLayer) ServeWSWithReady(c net.Listener, ready func()) error {
	_, port, err := ParseAddr(c.Addr().String())
	if err != nil {
		return err
	}
	l.addListenPort("ws", port)
	if ready != nil {
		ready()
	}
	return l.ws.Serve(c, l.handleMessage)
}

// ServeTLS listens on a TLS listener.
func (l *TransportLayer) ServeTLS(c net.Listener) error { return l.ServeTLSWithReady(c, nil) }

// ServeTLSWithReady calls ready after registering the listener port.
func (l *TransportLayer) ServeTLSWithReady(c net.Listener, ready func()) error {
	_, port, err := ParseAddr(c.Addr().String())
	if err != nil {
		return err
	}
	l.addListenPort("tls", port)
	if ready != nil {
		ready()
	}
	return l.tls.Serve(c, l.handleMessage)
}

// ServeWSS listens on a WSS listener.
func (l *TransportLayer) ServeWSS(c net.Listener) error { return l.ServeWSSWithReady(c, nil) }

// ServeWSSWithReady calls ready after registering the listener port.
func (l *TransportLayer) ServeWSSWithReady(c net.Listener, ready func()) error {
	_, port, err := ParseAddr(c.Addr().String())
	if err != nil {
		return err
	}
	l.addListenPort("wss", port)
	if ready != nil {
		ready()
	}
	return l.wss.Serve(c, l.handleMessage)
}

func (l *TransportLayer) addListenPort(network string, port int) {
	l.listenPortsMu.Lock()
	defer l.listenPortsMu.Unlock()

	l.listenPorts[network] = append(l.listenPorts[network], port)
}

func (l *TransportLayer) GetListenPort(network string) int {
	l.listenPortsMu.RLock()
	defer l.listenPortsMu.RUnlock()
	network = NetworkToLower(network)
	ports, _ := l.listenPorts[network]
	if len(ports) > 0 {
		return ports[0]
	}
	return 0
}

func (l *TransportLayer) ListenPorts(network string) []int {
	l.listenPortsMu.RLock()
	defer l.listenPortsMu.RUnlock()

	network = NetworkToLower(network)
	ports, _ := l.listenPorts[network]
	return append(ports[:0:0], ports...) // Faster clone without cloning other slice fields
}

func (l *TransportLayer) WriteMsg(msg Message) error {
	network := msg.Transport()
	addr := msg.Destination()
	return l.WriteMsgTo(msg, addr, network)
}

func (l *TransportLayer) WriteMsgTo(msg Message, addr string, network string) error {
	/*s
	// Client sending request, or we are sending responses
	To consider
		18.2.1
		When the server transport receives a request over any transport, it
		MUST examine the value of the "sent-by" parameter in the top Via
		header field value.
		If the host portion of the "sent-by" parameter
	contains a domain name, or if it contains an IP address that differs
	from the packet source address, the server MUST add a "received"
	parameter to that Via header field value.  This parameter MUST
	contain the source address from which the packet was received.
	*/

	var conn Connection
	var err error

	switch m := msg.(type) {
	// RFC 3261 - 18.1.1.
	// 	TODO
	// 	If a request is within 200 bytes of the path MTU, or if it is larger
	//    than 1300 bytes and the path MTU is unknown, the request MUST be sent
	//    using an RFC 2914 [43] congestion controlled transport protocol, such
	//    as TCP. If this causes a change in the transport protocol from the
	//    one indicated in the top Via, the value in the top Via MUST be
	//    changed.
	case *Request:
		ctx := context.Background()
		if m.IsAck() || m.IsCancel() {
			// Stateless ACKs and CANCELs have no transaction deadline.
			// Share one budget across DNS, candidate selection and dialing.
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
		}
		conn, err = l.ClientRequestConnection(ctx, m)
		if err != nil {
			return err
		}

		// Reference counting should prevent us closing connection too early
		defer func() {
			if _, err := conn.TryClose(); err != nil {
				l.log.Debug("release connection failed", "error", err)
			}
		}()

	case *Response:
		if m.receivedConnection != nil && !connectionClosed(m.receivedConnection) && m.receivedConnection.Ref(1) > 0 {
			conn = m.receivedConnection
		} else {
			conn, err = l.GetConnection(network, addr)
		}
		if err != nil {
			return err
		}

		defer func() {
			if _, err := conn.TryClose(); err != nil {
				l.log.Debug("release connection failed", "error", err)
			}
		}()
		// GetConnection only checks the pool. Streams set their own
		// write deadlines. A detached UDP reply needs one here.
		if udp, ok := conn.(*UDPConnection); ok && m.receivedConnection == nil {
			return udp.writeMsg(m, 10*time.Second)
		}
	}

	if err := conn.WriteMsg(msg); err != nil {
		return err
	}

	return err
}

// ClientRequestConnection resolves a new request once and pins its chosen hop.
// RFC 3261 §18.1.1 and RFC 3263 §§4.1–4.4.
func (l *TransportLayer) ClientRequestConnection(ctx context.Context, req *Request) (Connection, error) {
	routes, err := l.resolve(ctx, req)
	if err != nil {
		return nil, err
	}
	return l.connect(ctx, req, &routePlan{routes: routes, budget: max(len(routes), maxRouteAttempts)})
}

func (l *TransportLayer) resolve(ctx context.Context, req *Request) ([]resolvedRoute, error) {
	via := req.Via()
	if via == nil {
		return nil, fmt.Errorf("missing Via Header")
	}
	// RFC 3263 §4 scopes server selection to one transaction and its
	// CANCEL. A digest retry explicitly retains the challenging branch.
	if req.IsCancel() || req.keepRoute {
		req.route = req.selectedRoute()
	} else {
		req.route, req.routeConn = nil, nil
		if s := req.viaSelection; s.header == via && s.selected == via.Transport {
			via.Transport = s.original
		}
		req.viaSelection = viaTransportSelection{}
	}
	req.attempts, req.keepRoute = nil, false
	if req.route != nil {
		hop := req.NextHop()
		if !req.route.secure && (req.Recipient.IsEncrypted() || hop.IsEncrypted()) {
			return nil, fmt.Errorf("SIPS forbids pinned transport %s", req.route.network)
		}
		route := *req.route
		// RFC 3261 §§18.1.1, 22.2: switch transport on the challenging
		// server's numeric endpoint. Never rediscover a credential recipient.
		if l.needsUDPFallback(req, route.network) {
			route.network = l.udpFallback
		}
		return []resolvedRoute{route}, nil
	}
	return l.resolveTransport(ctx, req, false)
}

func (l *TransportLayer) resolveTransport(ctx context.Context, req *Request, fallback bool) ([]resolvedRoute, error) {
	uri := req.NextHop()
	secure := req.Recipient.IsEncrypted() || uri.IsEncrypted()
	network := NetworkToUpper(req.Transport())
	if secure && req.MessageData.Transport() == "" && !uri.UriParams.Has("transport") {
		if network != "WSS" {
			network = "TLS"
		}
	}
	// RFC 5630 §3: explicit plaintext transport overrides cannot downgrade SIPS.
	if secure {
		if explicit := req.MessageData.Transport(); explicit != "" && NetworkToUpper(explicit) != "TLS" && NetworkToUpper(explicit) != "WSS" {
			return nil, fmt.Errorf("SIPS forbids transport %s", explicit)
		}
		if explicit, ok := uri.UriParams.Get("transport"); ok && NetworkToUpper(explicit) != "TLS" && NetworkToUpper(explicit) != "WSS" && NetworkToUpper(explicit) != "TCP" && NetworkToUpper(explicit) != "WS" {
			return nil, fmt.Errorf("SIPS forbids transport %s", explicit)
		}
		if network != "TLS" && network != "WSS" {
			return nil, fmt.Errorf("SIPS forbids transport %s", network)
		}
	}
	via := req.Via()
	fallback = fallback || l.needsUDPFallback(req, network)
	if fallback {
		network = l.udpFallback
	}
	host, port, explicit := strings.Trim(uri.Host, "[]"), uri.Port, uri.Port > 0
	if maddr, ok := uri.UriParams.Get("maddr"); ok && maddr != "" {
		host = strings.Trim(maddr, "[]")
	}
	if destination := req.MessageData.Destination(); destination != "" {
		var err error
		host, port, err = ParseAddr(destination)
		if err != nil {
			return nil, fmt.Errorf("parse destination: %w", err)
		}
		explicit = true
	}
	peerName := strings.Trim(uri.Host, "[]")
	if req.TLSPeerName != "" {
		peerName = req.TLSPeerName
	}
	if req.Flow != "" {
		return []resolvedRoute{{network: network, flow: req.Flow, peerName: peerName, secure: secure || network == "TLS" || network == "WSS"}}, nil
	}
	resolver := l.resolver
	if resolver == nil {
		resolver = &DNSResolver{DNS: l.dnsResolver, PreferIP: l.dnsPreferIP}
	}
	discoveryTransport := network
	// An explicit Via or URI transport constrains discovery. Otherwise permit NAPTR.
	if !fallback && req.MessageData.Transport() == "" && (via.Transport == "" || req.TransportDiscovery) && !uri.UriParams.Has("transport") {
		discoveryTransport = ""
	}
	candidates, err := resolver.Resolve(ctx, ResolveTarget{Host: host, Transport: discoveryTransport, Port: port, ExplicitPort: explicit, Secure: secure})
	if err != nil {
		return nil, wrapTransportError(err)
	}
	routes := make([]resolvedRoute, 0, len(candidates))
	var bindErr error
	for _, candidate := range candidates {
		network = NetworkToUpper(candidate.Transport)
		if fallback && network != l.udpFallback {
			continue
		}
		// RFC 7984 §3.1: unusable address families do not count as
		// attempts against the RFC 3263 §4.3 failover budget.
		if _, err := l.routeBind(req.Laddr, network, candidate.IP); err != nil {
			bindErr = err
			continue
		}
		remote := Addr{IP: slices.Clone(candidate.IP), Port: candidate.Port, Zone: candidate.Zone, Hostname: peerName}
		if network == "TLS" || network == "WSS" {
			remote.poolDomain = peerName
		}
		routes = append(routes, resolvedRoute{network: network, peerName: peerName, remote: remote, secure: secure || network == "TLS" || network == "WSS"})
	}
	if len(routes) == 0 {
		if bindErr != nil {
			return nil, wrapTransportError(bindErr)
		}
		if fallback {
			return nil, fmt.Errorf("resolver returned no %s MTU fallback destinations", l.udpFallback)
		}
		return nil, fmt.Errorf("resolver returned no SIP destinations")
	}
	return routes, nil
}

const maxRouteAttempts = 4

// A late MTU fallback replaces the destinations, never the remaining budget.
// Every candidate consumes one attempt, including a failed dial or write.
type routePlan struct {
	routes []resolvedRoute
	budget int
}

func (p *routePlan) more() bool { return p.budget > 0 && len(p.routes) > 0 }

func (l *TransportLayer) connect(ctx context.Context, req *Request, plan *routePlan) (Connection, error) {
	var failures error
	for plan.more() {
		route := plan.routes[0]
		plan.routes = plan.routes[1:]
		plan.budget--
		if err := ctx.Err(); err != nil {
			return nil, wrapTransportError(err)
		}
		if route.secure && route.network != "TLS" && route.network != "WSS" {
			return nil, fmt.Errorf("SIPS resolver returned insecure transport %s", route.network)
		}
		c, err := l.routeConnection(ctx, req, route)
		if err != nil {
			// RFC 3261 §16.9 applies to failure to obtain a usable
			// transport, including an incompatible local bind.
			failures = errors.Join(failures, wrapTransportError(err))
			continue
		}
		via := req.Via()
		sentHost, sentPort := via.Host, via.Port
		req.selectViaTransport(via, route.network)
		if err := l.overrideSentBy(c, via); err != nil {
			_, _ = c.TryClose()
			return nil, err
		}
		// A final sent-by can push a near-threshold datagram over budget.
		if l.needsUDPFallback(req, route.network) {
			_, _ = c.TryClose()
			via.Host, via.Port = sentHost, sentPort
			if plan.budget == 0 {
				return nil, fmt.Errorf("MTU fallback exhausted route attempts")
			}
			if req.route != nil {
				route.network = l.udpFallback
				plan.routes = []resolvedRoute{route}
			} else {
				plan.routes, err = l.resolveTransport(ctx, req, true)
				if err != nil {
					return nil, err
				}
			}
			continue
		}
		if req.route == nil && route.flow != "" {
			route.remote = flowPeer(c, route)
		}
		// Keep the selected transport separate from an explicit SetTransport
		// so a subsequent transaction can perform fresh NAPTR discovery.
		req.route = &route
		req.raddr = req.route.remote
		if req.IsInvite() {
			req.routeConn = c
		}
		return c, nil
	}
	return nil, failures
}

// A flow ID can be rebound. Pin its numeric peer for CANCEL if the
// connection later closes (RFC 3261 §9.1).
func flowPeer(c Connection, route resolvedRoute) Addr {
	stream, ok := c.(interface{ RemoteAddr() net.Addr })
	if !ok {
		return Addr{}
	}
	addr := stream.RemoteAddr()
	if addr == nil {
		return Addr{}
	}
	host, port, err := ParseAddr(sctpPrimaryAddress(addr))
	if err != nil {
		return Addr{}
	}
	ip, zone, _ := strings.Cut(host, "%")
	remote := Addr{IP: net.ParseIP(ip), Zone: zone, Port: port, Hostname: route.peerName}
	if route.network == "TLS" || route.network == "WSS" {
		remote.poolDomain = route.peerName
	}
	return remote
}

func (l *TransportLayer) routeConnection(ctx context.Context, req *Request, route resolvedRoute) (Connection, error) {
	// Take a reference only at send time. An abandoned CANCEL owns no socket.
	if c := req.routeConn; req.IsCancel() && !connectionClosed(c) && c.Ref(1) > 0 {
		return c, nil
	}
	network, remote := route.network, route.remote
	encrypted := network == "TLS" || network == "WSS"
	if route.flow != "" && req.IsCancel() && (remote.IP == nil || remote.Port <= 0) {
		return nil, fmt.Errorf("cannot recover original CANCEL flow peer")
	}
	if route.flow != "" && !req.IsCancel() {
		c, err := l.getConnection(NetworkToLower(network), "flow:"+route.flow)
		if err != nil {
			return nil, err
		}
		if encrypted && !secureConnectionAuthorized(c, route.peerName) {
			_, _ = c.TryClose()
			return nil, fmt.Errorf("flow is not authorized for SIP domain %s", route.peerName)
		}
		// RFC 3261 §§9.1, 22.2: a rebound flow ID cannot redirect a
		// challenge response or separate it from the eventual CANCEL.
		if req.route != nil {
			peer := flowPeer(c, route)
			if remote.IP == nil || remote.Port <= 0 || !remote.IP.Equal(peer.IP) || remote.Zone != peer.Zone || remote.Port != peer.Port {
				_, _ = c.TryClose()
				return nil, fmt.Errorf("flow peer does not match pinned destination")
			}
		}
		return c, nil
	}
	transport := l.getTransport(NetworkToLower(network))
	if transport == nil {
		return nil, fmt.Errorf("transport %s is not supported", network)
	}
	local, err := l.routeBind(req.Laddr, network, remote.IP)
	if err != nil {
		return nil, err
	}
	var c Connection
	fixed := local.Port > 0
	if fixed && network == "UDP" {
		if listener := l.udp.pool.udpLocal(local, remote); listener != nil && listener.Ref(1) > 0 {
			return listener, nil
		}
	}
	if fixed || l.connectionReuse {
		c = transport.GetConnection(remote.poolKey())
	}
	if c != nil {
		if matchesSocket(local, remote, c.LocalAddr()) && (!encrypted || secureConnectionAuthorized(c, route.peerName)) {
			return c, nil
		}
		_, _ = c.TryClose()
	}
	return transport.CreateConnection(ctx, local, remote, l.handleMessage)
}

// Recheck pinned routes at dial time in case the local bind has changed.
func (l *TransportLayer) routeBind(local Addr, network string, remote net.IP) (Addr, error) {
	if network == "SCTP" {
		if peer := l.sctp.Config.RemoteAddr; peer != nil && len(peer.IPs) != 0 {
			remote = net.IP(peer.IPs[0].AsSlice())
		}
		local = l.sctp.localBind(local, remote)
	}
	if !matchesFamily(local.IP, remote) {
		return Addr{}, fmt.Errorf("candidate %s does not match local IP family %s", remote, local.IP)
	}
	return local, nil
}

func matchesFamily(local, remote net.IP) bool {
	return len(local) == 0 || local.IsUnspecified() || len(remote) == 0 || (local.To4() != nil) == (remote.To4() != nil)
}

// serverRequestConnection implements serving connection when response needs to be returned
// Based on: https://datatracker.ietf.org/doc/html/rfc3261#section-18.2.2
//
// NOTE: this normally should be called one time for request transaction
func (l *TransportLayer) serverRequestConnection(ctx context.Context, req *Request) (c Connection, err error) {
	network := NetworkToLower(req.Transport())
	l.normalizeRequestVia(req)
	transport := l.getTransport(network)
	if transport == nil {
		return nil, fmt.Errorf("transport %s is not supported", network)
	}

	sourceAddr := req.MessageData.Source()
	if req.receivedConnection != nil && !connectionClosed(req.receivedConnection) {
		if network == "udp" {
			h, p := req.sourceViaHostPort()
			req.raddr = Addr{IP: net.ParseIP(h), Port: p, Hostname: h}
		}
		if req.receivedConnection.Ref(1) > 0 {
			return req.receivedConnection, nil
		}
	}
	if IsReliable(network) && sourceAddr != "" {
		// If the "sent-protocol" is a reliable transport protocol such as
		//  TCP or SCTP, or TLS over those, the response MUST be sent using
		//  the existing connection to the source of the original request

		// connection can be matched by source(remote) addr
		conn := transport.GetConnection(req.MessageData.Source())
		if conn != nil {
			return conn, nil
		}
	}

	viaHop := req.Via()
	if viaHop == nil {
		return nil, fmt.Errorf("no Via Header present")
	}

	// TODO: refactor bellow to remove duplicate code

	viaHost, viaPort := req.sourceViaHostPort()
	if sourceAddr != "" {
		// https://datatracker.ietf.org/doc/html/rfc3263#section-5
		// 		for unreliable transport protocols, to the source
		//    address of the request, and the port in the Via header field

		// Use source host and port
		sourceHost, sourcePort, err := ParseAddr(sourceAddr)
		if err != nil {
			return nil, err
		}
		// Use source address and via port
		raddr := Addr{
			IP:       net.ParseIP(sourceHost),
			Port:     viaPort,
			Hostname: sourceHost,
		}

		// https://datatracker.ietf.org/doc/html/rfc3581#section-4
		// If rport is set then we must use sourcePort instead
		if viaHop.Params != nil {
			if rport, ok := viaHop.Params.Get("rport"); ok && rport == "" {
				raddr.Port = sourcePort
			}
		}

		// Should never be case but for safety
		if raddr.Port == 0 {
			// Use default port for transport
			raddr.Port = DefaultPort(network)
		}

		/// Set request addr here which is used for response build and setting received and rport if needed
		req.raddr = raddr

		// Check by source
		if c := transport.GetConnection(sourceAddr); c != nil {
			return c, nil
		}
		if c := transport.GetConnection(raddr.String()); c != nil {
			return c, nil
		}

		// Fail with via host
		// NOTE: This can happen at any point when server sending response and we are not handling those cases.
		// Generally this may have issue with setups where connections are closed after each response
	}

	raddr := Addr{
		// IP:       net.ParseIP(uriNetIP(viaHost)),
	}

	if err := l.resolveRemoteAddr(ctx, network, uriNetIP(viaHost), viaPort, req.Recipient.Scheme, &raddr); err != nil {
		return nil, err
	}

	// Set request remote address to be used for further responses
	// NOTE: for race reasons this should not be exposed
	req.raddr = raddr

	// Check by source
	if sourceAddr != "" {
		if c := transport.GetConnection(sourceAddr); c != nil {
			return c, nil
		}
	}

	// Check is there some connection to be reused
	addr := raddr.String()
	if c := transport.GetConnection(addr); c != nil {
		return c, nil
	}

	// Fail with new connection :(
	// What about local Addr? It has usage for client
	laddr := Addr{}
	if l.log.Enabled(ctx, slog.LevelDebug) {
		// printing laddr adds some execution
		l.log.Debug("Creating server connection", "laddr", laddr.String(), "raddr", raddr.String(), "network", network)
	}
	c, err = transport.CreateConnection(ctx, laddr, raddr, l.handleMessage)
	return c, err
}

func (l *TransportLayer) resolveRemoteAddr(ctx context.Context, network, host string, port int, sipScheme string, raddr *Addr) error {
	resolver := l.resolver
	if resolver == nil {
		resolver = &DNSResolver{DNS: l.dnsResolver, PreferIP: l.dnsPreferIP}
	}
	candidates, err := resolver.Resolve(ctx, ResolveTarget{Host: host, Transport: network, Port: port, ExplicitPort: port > 0, Secure: strings.EqualFold(sipScheme, "sips")})
	if err != nil {
		return err
	}
	if len(candidates) == 0 {
		return fmt.Errorf("no resolved SIP destinations")
	}
	candidate := candidates[0]
	*raddr = Addr{Hostname: host, IP: candidate.IP, Port: candidate.Port, Zone: candidate.Zone}
	return nil
}

func (l *TransportLayer) overrideSentBy(c Connection, viaHop *ViaHeader) error {
	if viaHop.Host != "" && viaHop.Port > 0 {
		// avoids underhood parsing
		return nil
	}

	// TODO: can we have non string LAddr to avoid parsing
	la := c.LocalAddr()
	laStr := sctpPrimaryAddress(la)

	host, port, err := ParseAddr(laStr)
	if err != nil {
		return fmt.Errorf("fail to parse local connection address network=%s addr=%s: %w", la.Network(), laStr, err)
	}

	// https://datatracker.ietf.org/doc/html/rfc3261#section-18
	// Before a request is sent, the client transport MUST insert a value of
	// the "sent-by" field into the Via header field.  This field contains
	// an IP address or host name, and port.  The usage of an FQDN is
	// RECOMMENDED.
	// We are overriding only if client did not set this
	if viaHop.Host == "" {
		viaHop.Host = host
	}

	if viaHop.Port == 0 {
		viaHop.Port = port
	}
	return nil
}

func (l *TransportLayer) resolveAddr(ctx context.Context, network string, host string, sipScheme string, addr *Addr) error {
	log := l.log
	defer func(start time.Time) {
		if dur := time.Since(start); dur > 50*time.Millisecond {
			l.log.Warn("DNS resolution is slow", "dur", dur)
		}
	}(time.Now())

	if l.dnsPreferSRV {
		err := l.resolveAddrSRV(ctx, network, host, sipScheme, addr)
		if err == nil {
			return nil
		}
		log.Warn("Doing SRV lookup failed.", "host", host, "error", err)
		return l.resolveAddrIP(ctx, host, addr)
	}

	err := l.resolveAddrIP(ctx, host, addr)
	if err == nil {
		return nil
	}

	log.Info("IP addr resolving failed, doing via dns SRV resolver...", "error", err)
	return l.resolveAddrSRV(ctx, network, host, sipScheme, addr)
}

func (l *TransportLayer) resolveAddrIP(ctx context.Context, hostname string, addr *Addr) error {
	l.log.Debug("DNS Resolving", "host", hostname)

	// Do local resolving
	ips, err := l.dnsResolver.LookupIPAddr(ctx, hostname)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		// Should not happen
		return fmt.Errorf("lookup ip addr did not return any ip addr")
	}

	// Prefer IPV4
	if l.dnsPreferIP > 0 {
		checkIp := func(ip net.IP) bool {
			// This is only correct way to check is ipv4.
			if l.dnsPreferIP == 1 {
				return ip.To4() != nil
			}
			return ip.To4() == nil
		}

		for _, ip := range ips {
			if checkIp(ip.IP) {
				addr.IP = ip.IP
				addr.Zone = ip.Zone
				return nil
			}
		}
	}

	if len(ips) == 0 {
		return fmt.Errorf("no IP records for %s", hostname)
	}
	addr.IP = ips[0].IP
	addr.Zone = ips[0].Zone
	return nil
}

func (l *TransportLayer) resolveAddrSRV(ctx context.Context, network string, hostname string, sipScheme string, addr *Addr) error {
	log := l.log
	service, proto, err := SIPSRVService(network)
	if err != nil {
		return err
	}

	log.Debug("Doing SRV lookup", "scheme", sipScheme, "proto", proto, "host", hostname)

	// The returned records are sorted by priority and randomized
	// by weight within a priority.
	_, addrs, err := l.dnsResolver.LookupSRV(ctx, service, proto, hostname)
	if err != nil {
		return fmt.Errorf("fail to lookup SRV for %q: %w", hostname, err)
	}

	log.Debug("SRV resolved", "addrs", addrs)
	if len(addrs) == 0 {
		return fmt.Errorf("no SRV records for %s", hostname)
	}
	record := addrs[0]

	ips, err := l.dnsResolver.LookupIP(ctx, "ip", record.Target)
	if err != nil {
		return err
	}

	log.Debug("SRV resolved IPS", "ips", ips, "target", record.Target)
	if len(ips) == 0 {
		return fmt.Errorf("no IP records for %s", record.Target)
	}
	addr.IP = ips[0]
	addr.Port = int(record.Port)

	if addr.IP == nil {
		return fmt.Errorf("SRV resolving failed for %q", record.Target)
	}

	return nil
}

// GetConnection gets existing or creates new connection based on addr
func (l *TransportLayer) GetConnection(network, addr string) (Connection, error) {
	network = NetworkToLower(network)
	return l.getConnection(network, addr)
}

// Pool returns the selected transport's live connection pool. Network names
// are case insensitive. It returns nil for an unsupported network. Mutating
// the returned pool affects the active transport.
func (l *TransportLayer) Pool(network string) *ConnectionPool {
	switch NetworkToLower(network) {
	case "udp":
		return l.udp.pool
	case "tcp":
		return l.tcp.pool
	case "tls":
		return l.tls.pool
	case "ws":
		return l.ws.pool
	case "sctp":
		return l.sctp.pool
	case "wss":
		return l.wss.pool
	default:
		return nil
	}
}

func (l *TransportLayer) getConnection(network, addr string) (Connection, error) {
	transport := l.getTransport(network)
	if transport == nil {
		return nil, fmt.Errorf("transport %s is not supported", network)
	}

	l.log.Debug("getting connection", "network", network, "addr", addr)
	c := transport.GetConnection(addr)
	if c == nil {
		return nil, errTransportConnectionDoesNotExists
	}

	return c, nil
}

func (l *TransportLayer) Close() error {
	l.cancel()
	l.log.Debug("Layer is closing")
	var werr error
	for _, t := range l.allTransports() {
		if t == nil {
			continue
		}
		if err := t.Close(); err != nil {
			werr = errors.Join(werr, err)
		}
	}
	if werr != nil {
		l.log.Debug("Layer closed with error", "error", werr)
	}
	return werr
}

func (l *TransportLayer) getTransport(network string) transport {
	switch network {
	case "udp":
		return l.udp
	case "tcp":
		return l.tcp
	case "tls":
		return l.tls
	case "ws":
		return l.ws
	case "sctp":
		return l.sctp
	case "wss":
		return l.wss
	}
	return nil
}

func (l *TransportLayer) allTransports() []transport {
	return []transport{l.udp, l.tcp, l.tls, l.ws, l.wss, l.sctp}
}

func IsReliable(network string) bool {
	switch network {
	case "udp", "UDP":
		return false
	default:
		return true
	}
}

// NetworkToLower is faster function converting UDP, TCP to udp, tcp
func NetworkToLower(network string) string {
	// Switch is faster then lower
	switch network {
	case "UDP":
		return "udp"
	case "TCP":
		return "tcp"
	case "TLS":
		return "tls"
	case "WS":
		return "ws"
	case "WSS":
		return "wss"
	default:
		return ASCIIToLower(network)
	}
}

// NetworkToUpper is faster function converting udp, tcp to UDP, tcp
func NetworkToUpper(network string) string {
	// Switch is faster then lower
	switch network {
	case "udp":
		return "UDP"
	case "tcp":
		return "TCP"
	case "tls":
		return "TLS"
	case "ws":
		return "WS"
	case "wss":
		return "WSS"
	default:
		return ASCIIToUpper(network)
	}
}

// SCTPTransport returns the configured SCTP transport, including on unsupported platforms.
func (l *TransportLayer) SCTPTransport() *TransportSCTP    { return l.sctp }
func (l *TransportLayer) ServeSCTP(c *sctp.Listener) error { return l.ServeSCTPWithReady(c, nil) }
func (l *TransportLayer) ServeSCTPWithReady(c *sctp.Listener, ready func()) error {
	addr, ok := c.Addr().(*sctp.Addr)
	if !ok {
		return fmt.Errorf("invalid SCTP listener address")
	}
	l.addListenPort("sctp", int(addr.Port))
	if ready != nil {
		ready()
	}
	return l.sctp.Serve(c, l.handleMessage)
}

// RFC 3261 §18.2.2 and RFC 6026 §7.1. Snapshot the ingress peer before
// dispatch. Never change the transaction's original connection reference.
// RFC 7118 §5.3 limits WebSocket replies to the existing connection.
func (l *TransportLayer) inviteReconnect(req *Request) func(Message) error {
	network := NetworkToUpper(req.Transport())
	if !req.IsInvite() || (network != "TCP" && network != "TLS") || req.Via() == nil {
		return nil
	}
	peer, err := netip.ParseAddrPort(req.MessageData.Source())
	if err != nil {
		return nil
	}
	via := req.Via()
	// Deliberately omit the RFC 3261 §18.2.2 SHOULD for RFC 3263 §5
	// fallback. An untrusted Via may supply the port and TLS identity,
	// but must never redirect a response dial to another IP.
	observed := Addr{
		Hostname: strings.Trim(via.Host, "[]"),
		IP:       net.IP(peer.Addr().AsSlice()),
		Zone:     peer.Addr().Zone(),
		Port:     via.Port,
		chargeTo: net.TCPAddrFromAddrPort(peer),
	}
	if observed.Port == 0 {
		observed.Port = DefaultPort(network)
	}
	tr := l.getTransport(NetworkToLower(network))
	return func(msg Message) error {
		ctx, cancel := context.WithTimeout(l.lifecycle, 10*time.Second)
		defer cancel()
		conn, err := tr.CreateConnection(ctx, Addr{}, observed, l.handleMessage)
		if err != nil {
			return err
		}
		defer func() { _, _ = conn.TryClose() }()
		return conn.WriteMsg(msg)
	}
}
