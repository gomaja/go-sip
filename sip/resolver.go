package sip

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Resolver returns the complete ordered destination plan for one transaction.
// RFC 3263 §4: retransmissions use the destination selected for that transaction.
type Resolver interface {
	Resolve(context.Context, ResolveTarget) ([]ResolvedCandidate, error)
}

// ResolveTarget retains the URI's explicit port and transport provenance.
// An empty Transport permits NAPTR discovery; Secure forbids plaintext transports.
type ResolveTarget struct {
	Host         string
	Transport    string
	Port         int
	ExplicitPort bool
	Secure       bool
}

// ResolvedCandidate is one address to try. Target is the SRV target, or Host
// when no SRV applies. SIP domain authentication uses the original URI domain.
type ResolvedCandidate struct {
	Target       string
	Transport    string
	IP           net.IP
	Zone         string
	Port         int
	ExplicitPort bool
}

// DNSClient is implemented by net.Resolver and by application DNS clients.
// LookupIPAddr must return every supported family, ordered for the local host.
type DNSClient interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
	LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error)
}

// NAPTRRecord contains the fields relevant to SIP transport discovery.
type NAPTRRecord struct {
	Order       uint16
	Preference  uint16
	Flags       string
	Service     string
	Regexp      string
	Replacement string
}

// NAPTRResolver supplies the optional RFC 3263 §4.1 NAPTR stage. The standard
// library has no NAPTR lookup; applications can plug in their DNS provider.
type NAPTRResolver interface {
	LookupNAPTR(context.Context, string) ([]NAPTRRecord, error)
}

// DNSResolver implements RFC 3263 §§4.1–4.3 and RFC 7984 §§3.1, 4.
// DNS defaults to net.DefaultResolver. PreferIP is 0 to retain host address
// selection order, 1 to prefer IPv4, or 2 to prefer IPv6 within each SRV target.
// Transports limits discovery to the supplied transports.
// A nil Transports slice permits UDP, TCP, TLS, SCTP, WS and WSS.
// Configure this resolver before sharing it between goroutines.
type DNSResolver struct {
	DNS        DNSClient
	NAPTR      NAPTRResolver
	PreferIP   int
	Transports []string
}

var ErrDNSServiceUnavailable = errors.New("DNS service explicitly unavailable")

// SIPSRVService returns names without leading underscores, as required by
// net.Resolver.LookupSRV. RFC 3263 §4.1 uses _sips._tcp, never _sips._tls.
// RFC 8553 §3.1 and RFC 6335 §5 retain registered service and protocol names.
func SIPSRVService(transport string) (service, proto string, err error) {
	switch NetworkToUpper(transport) {
	case "UDP":
		return "sip", "udp", nil
	case "TCP", "WS":
		return "sip", "tcp", nil
	case "TLS", "WSS":
		return "sips", "tcp", nil
	case "SCTP":
		return "sip", "sctp", nil
	default:
		return "", "", fmt.Errorf("unsupported DNS transport %q", transport)
	}
}

func (r *DNSResolver) Resolve(ctx context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if target.Host == "" || target.Port < 0 || target.Port > 65535 || target.ExplicitPort && target.Port == 0 {
		return nil, fmt.Errorf("invalid SIP DNS target: host=%q port=%d explicit=%t", target.Host, target.Port, target.ExplicitPort)
	}
	if r.PreferIP < 0 || r.PreferIP > 2 {
		return nil, fmt.Errorf("invalid address family preference %d", r.PreferIP)
	}
	target.Transport = NetworkToUpper(target.Transport)
	if target.Transport != "" {
		if _, _, err := SIPSRVService(target.Transport); err != nil {
			return nil, err
		}
		if target.Secure && target.Transport != "TLS" && target.Transport != "WSS" {
			return nil, fmt.Errorf("SIPS requires a secure transport, got %s", target.Transport)
		}
		if !r.supports(target.Transport) {
			return nil, fmt.Errorf("disabled transport %s", target.Transport)
		}
	}
	dns := r.DNS
	if dns == nil {
		dns = net.DefaultResolver
	}
	transport := target.Transport
	if transport == "" {
		transport = "UDP"
		if target.Secure {
			transport = "TLS"
		}
	}
	// RFC 3263 §§4.1–4.2: numeric targets and explicit ports bypass discovery.
	if ip, err := netip.ParseAddr(target.Host); err == nil {
		if !r.supports(transport) {
			return nil, fmt.Errorf("disabled transport %s", transport)
		}
		port := target.Port
		if port == 0 {
			port = DefaultPort(transport)
		}
		return []ResolvedCandidate{{Target: target.Host, Transport: transport, IP: net.IP(ip.AsSlice()), Zone: ip.Zone(), Port: port, ExplicitPort: target.ExplicitPort}}, nil
	}
	if target.ExplicitPort {
		if !r.supports(transport) {
			return nil, fmt.Errorf("disabled transport %s", transport)
		}
		return r.addresses(ctx, dns, target.Host, transport, target.Port, true)
	}
	if target.Transport != "" {
		return r.service(ctx, dns, target.Host, transport, "", false)
	}
	if r.NAPTR != nil {
		records, err := r.NAPTR.LookupNAPTR(ctx, target.Host)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil && !dnsNotFound(err) {
			return nil, fmt.Errorf("NAPTR %s: %w", target.Host, err)
		}
		if err == nil {
			candidates, matched, err := r.naptr(ctx, dns, target, records)
			if matched || err != nil {
				return candidates, err
			}
		}
	}
	// RFC 3263 §4.1: absent usable NAPTR, query the supported fallback services.
	transports := []string{"UDP", "TCP"}
	if target.Secure {
		transports = []string{"TLS"}
	}
	var candidates []ResolvedCandidate
	var failures error
	var srvPresent bool
	for _, tp := range transports {
		if !r.supports(tp) {
			continue
		}
		found, present, err := r.lookupService(ctx, dns, target.Host, tp, "")
		srvPresent = srvPresent || present
		candidates = append(candidates, found...)
		failures = errors.Join(failures, err)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if len(candidates) > 0 {
		return candidates, nil
	}
	if srvPresent {
		return nil, failures
	}
	if failures != nil {
		return nil, failures
	}
	if !r.supports(transport) {
		return nil, fmt.Errorf("disabled default transport %s", transport)
	}
	return r.addresses(ctx, dns, target.Host, transport, DefaultPort(transport), false)
}

func (r *DNSResolver) supports(transport string) bool {
	if r.Transports == nil {
		return true
	}
	for _, tp := range r.Transports {
		if NetworkToUpper(tp) == transport {
			return true
		}
	}
	return false
}

func (r *DNSResolver) naptr(ctx context.Context, dns DNSClient, target ResolveTarget, records []NAPTRRecord) ([]ResolvedCandidate, bool, error) {
	records = append([]NAPTRRecord(nil), records...)
	sort.SliceStable(records, func(i, j int) bool {
		if records[i].Order != records[j].Order {
			return records[i].Order < records[j].Order
		}
		return records[i].Preference < records[j].Preference
	})
	var candidates []ResolvedCandidate
	var failures error
	matched := false
	for _, record := range records {
		if !strings.EqualFold(record.Flags, "s") || record.Regexp != "" || record.Replacement == "" || record.Replacement == "." {
			continue
		}
		tp := ""
		switch strings.ToUpper(record.Service) {
		case "SIP+D2U":
			tp = "UDP"
		case "SIP+D2T":
			tp = "TCP"
		case "SIP+D2S":
			tp = "SCTP"
		// RFC 7118 §5.5. Use the record's exact SRV replacement.
		case "SIP+D2W":
			tp = "WS"
		case "SIPS+D2W":
			tp = "WSS"
		case "SIPS+D2T":
			tp = "TLS"
		}
		if tp == "" || !r.supports(tp) || target.Secure && tp != "TLS" && tp != "WSS" {
			continue
		}
		matched = true
		found, _, err := r.lookupService(ctx, dns, target.Host, tp, record.Replacement)
		candidates = append(candidates, found...)
		failures = errors.Join(failures, err)
		if ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
	}
	if len(candidates) > 0 {
		return candidates, true, nil
	}
	if matched && failures == nil {
		failures = fmt.Errorf("NAPTR records for %s yielded no destinations", target.Host)
	}
	return nil, matched, failures
}

func (r *DNSResolver) service(ctx context.Context, dns DNSClient, host, transport, replacement string, explicit bool) ([]ResolvedCandidate, error) {
	candidates, present, err := r.lookupService(ctx, dns, host, transport, replacement)
	if err != nil || present {
		return candidates, err
	}
	return r.addresses(ctx, dns, host, transport, DefaultPort(transport), explicit)
}

func (r *DNSResolver) lookupService(ctx context.Context, dns DNSClient, host, transport, replacement string) ([]ResolvedCandidate, bool, error) {
	service, proto, err := SIPSRVService(transport)
	if err != nil {
		return nil, false, err
	}
	name := host
	// Passing empty service/proto asks net.Resolver for this exact NAPTR replacement.
	if replacement != "" {
		service = ""
		proto = ""
		name = replacement
	}
	_, records, err := dns.LookupSRV(ctx, service, proto, name)
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	if err != nil {
		if dnsNotFound(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("SRV %s: %w", name, err)
	}
	if len(records) == 0 {
		return nil, false, nil
	}
	if len(records) == 1 && records[0] != nil && records[0].Target == "." {
		return nil, true, fmt.Errorf("%s %s: %w", transport, host, ErrDNSServiceUnavailable)
	}
	var candidates []ResolvedCandidate
	var failures error
	for _, record := range orderSRV(records, rand.IntN) {
		if record.Target == "" || record.Target == "." {
			continue
		}
		found, err := r.addresses(ctx, dns, record.Target, transport, int(record.Port), false)
		candidates = append(candidates, found...)
		failures = errors.Join(failures, err)
		if ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
	}
	if len(candidates) > 0 {
		return candidates, true, nil
	}
	if failures == nil {
		failures = fmt.Errorf("SRV %s yielded no usable destinations", name)
	}
	return nil, true, failures
}

func (r *DNSResolver) addresses(ctx context.Context, dns DNSClient, host, transport string, port int, explicit bool) ([]ResolvedCandidate, error) {
	ips, err := dns.LookupIPAddr(ctx, host)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("address records %s: %w", host, err)
	}
	ips = append([]net.IPAddr(nil), ips...)
	// RFC 7984 §4: never sort addresses across SRV target boundaries. The
	// resolver's host-specific ordering remains intact unless explicitly overridden.
	if r.PreferIP != 0 {
		sort.SliceStable(ips, func(i, j int) bool {
			a := ips[i].IP.To4() != nil
			b := ips[j].IP.To4() != nil
			if r.PreferIP == 2 {
				a = !a
				b = !b
			}
			return a && !b
		})
	}
	var candidates []ResolvedCandidate
	seen := make(map[string]bool)
	for _, ip := range ips {
		if ip.IP.To16() == nil {
			continue
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		candidates = append(candidates, ResolvedCandidate{Target: host, Transport: transport, IP: append(net.IP(nil), ip.IP...), Zone: ip.Zone, Port: port, ExplicitPort: explicit})
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("address records %s yielded no usable addresses", host)
	}
	return candidates, nil
}

func dnsNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// orderSRV implements RFC 2782's Weight algorithm: priority first, then an
// inclusive random draw with zero-weight records preceding positive weights.
func orderSRV(records []*net.SRV, draw func(int) int) []*net.SRV {
	remaining := make([]*net.SRV, 0, len(records))
	for _, record := range records {
		if record != nil {
			remaining = append(remaining, record)
		}
	}
	sort.SliceStable(remaining, func(i, j int) bool {
		if remaining[i].Priority != remaining[j].Priority {
			return remaining[i].Priority < remaining[j].Priority
		}
		return remaining[i].Weight == 0 && remaining[j].Weight != 0
	})
	out := make([]*net.SRV, 0, len(remaining))
	for len(remaining) > 0 {
		limit := 1
		for limit < len(remaining) && remaining[limit].Priority == remaining[0].Priority {
			limit++
		}
		sum := 0
		for _, record := range remaining[:limit] {
			sum += int(record.Weight)
		}
		selected := 0
		if sum == 0 {
			selected = draw(limit)
		} else {
			threshold := draw(sum + 1)
			running := 0
			for i, record := range remaining[:limit] {
				running += int(record.Weight)
				if running >= threshold {
					selected = i
					break
				}
			}
		}
		out = append(out, remaining[selected])
		remaining = append(remaining[:selected], remaining[selected+1:]...)
	}
	return out
}
