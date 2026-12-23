package sip

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

func WithTransportLayerResolver(r Resolver) TransportLayerOption {
	return func(l *TransportLayer) { l.resolver = r }
}
func WithTransportLayerDialer(d *net.Dialer) TransportLayerOption {
	return func(l *TransportLayer) { l.baseDialer = d }
}
func WithTransportLayerWebSocketPath(path string) TransportLayerOption {
	return func(l *TransportLayer) { l.wsPath = path }
}

// WithTransportLayerUDPMTU configures RFC 3261 §18.1.1 congestion-controlled
// fallback. Nonpositive thresholds select the default 1300 bytes. Only TCP and
// SCTP are supported fallback transports.
func WithTransportLayerUDPMTU(threshold int, fallback string) TransportLayerOption {
	return func(l *TransportLayer) {
		if threshold > 0 {
			l.udpMTU = threshold
		}
		if fallback != "" {
			l.udpFallback = NetworkToUpper(fallback)
		}
	}
}
func WithTransportLayerAllowLargeUDP(allow bool) TransportLayerOption {
	return func(l *TransportLayer) { l.allowLargeUDP = allow }
}

// WithTransportLayerNATSourcePort enables source-port fallback for UDP requests
// without rport. The default follows RFC 3261 §18.2.2 and RFC 3581 §4.
func WithTransportLayerNATSourcePort(enable bool) TransportLayerOption {
	return func(l *TransportLayer) { l.natSourcePort = enable }
}

// BindFlow explicitly associates an established connection with an application
// flow identifier. TLS aliases require a verified certificate for domain
// (RFC 5923 §§8.2, 9.2–9.3). Plaintext bindings are an explicit application policy;
// untrusted Via alias parameters never create plaintext bindings automatically.
func (l *TransportLayer) BindFlow(network, id, domain string, c Connection) error {
	network = NetworkToLower(network)
	if network == "udp" || id == "" || c == nil || connectionClosed(c) {
		return fmt.Errorf("invalid established stream flow")
	}
	if (network == "tls" || network == "wss") && !secureConnectionAuthorized(c, domain) {
		return fmt.Errorf("flow does not authenticate SIP domain %s", domain)
	}
	p := l.Pool(network)
	if p == nil {
		return ErrTransportNotSuported
	}
	p.Add("flow:"+id, c)
	return nil
}
func (l *TransportLayer) UnbindFlow(network, id string) {
	if p := l.Pool(network); p != nil {
		p.Delete("flow:" + id)
	}
}

// normalizeRequestVia runs once at ingress, before transactions or application
// handlers see a request. RFC 3261 §18.2.1 and RFC 3581 §4.
func (l *TransportLayer) normalizeRequestVia(req *Request) {
	if req.viaNormalized {
		return
	}
	via := req.Via()
	if via == nil {
		return
	}
	host, port, err := net.SplitHostPort(req.MessageData.Source())
	if err != nil {
		return
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return
	}
	if via.Params == nil {
		via.Params = NewParams()
	}
	sent := net.ParseIP(strings.Trim(via.Host, "[]"))
	if sent == nil || !sent.Equal(ip) || via.Params.Has("received") {
		via.Params.Add("received", ip.String())
	}
	if _, ok := via.Params.Get("rport"); ok {
		via.Params.Add("rport", port)
		via.Params.Add("received", ip.String())
	} else if !ok && l.natSourcePort && NetworkToLower(req.Transport()) == "udp" {
		via.Params.Add("rport", port)
		via.Params.Add("received", ip.String())
	}
	req.viaNormalized = true
}

func numericAddress(host string, port int) string {
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

// RFC 3261 §§9.1, 18.1.1: measure the serialized request, including
// credentials. A pinned CANCEL must use its INVITE's transport.
func (l *TransportLayer) needsUDPFallback(req *Request, network string) bool {
	if network != "UDP" || l.allowLargeUDP || req.IsCancel() && req.route != nil {
		return false
	}
	return len(req.marshal(req.StartLine())) > l.udpMTU
}

func optionalTCPAddr(addr *net.TCPAddr) net.Addr {
	if addr == nil {
		return nil
	}
	return addr
}
