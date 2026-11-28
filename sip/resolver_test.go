package sip

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

type resolverDNSStub struct {
	ips   map[string][]net.IPAddr
	srvs  map[string][]*net.SRV
	calls []string
	errs  map[string]error
}

func (s *resolverDNSStub) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	s.calls = append(s.calls, "ip "+host)
	if e := s.errs[host]; e != nil {
		return nil, e
	}
	return s.ips[host], nil
}
func (s *resolverDNSStub) LookupSRV(_ context.Context, service, proto, host string) (string, []*net.SRV, error) {
	key := service + "/" + proto + "/" + host
	s.calls = append(s.calls, "srv "+key)
	if e := s.errs[key]; e != nil {
		return "", nil, e
	}
	return "", s.srvs[key], nil
}
func resolverIPs(values ...string) []net.IPAddr {
	var out []net.IPAddr
	for _, v := range values {
		out = append(out, net.IPAddr{IP: net.ParseIP(v)})
	}
	return out
}
func TestDNSResolverTransportServices(t *testing.T) {
	for _, tc := range []struct {
		transport, query string
		port             int
	}{
		{"UDP", "sip/udp/example.test", 5060}, {"TCP", "sip/tcp/example.test", 5060},
		{"TLS", "sips/tcp/example.test", 5061}, {"SCTP", "sip/sctp/example.test", 5060},
		{"WS", "sip/tcp/example.test", 80}, {"WSS", "sips/tcp/example.test", 443},
	} {
		t.Run(tc.transport, func(t *testing.T) {
			d := &resolverDNSStub{ips: map[string][]net.IPAddr{"example.test": resolverIPs("192.0.2.1")}}
			candidates, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: "example.test", Transport: tc.transport})
			if err != nil {
				t.Fatal(err)
			}
			if len(candidates) != 1 || candidates[0].Port != tc.port || candidates[0].Transport != tc.transport {
				t.Fatalf("candidates=%+v", candidates)
			}
			if !reflect.DeepEqual(d.calls, []string{"srv " + tc.query, "ip example.test"}) {
				t.Fatalf("calls=%v", d.calls)
			}
		})
	}
}
func TestDNSResolverExplicitPortBypassesDiscovery(t *testing.T) {
	d := &resolverDNSStub{ips: map[string][]net.IPAddr{"example.test": resolverIPs("2001:db8::1", "192.0.2.1")}}
	got, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: "example.test", Port: 5070, ExplicitPort: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Port != 5070 || !got[0].ExplicitPort || !got[1].ExplicitPort {
		t.Fatalf("candidates=%+v", got)
	}
	if !reflect.DeepEqual(d.calls, []string{"ip example.test"}) {
		t.Fatalf("calls=%v", d.calls)
	}
}
func TestDNSResolverSRVOrderingPreservesAddressGroups(t *testing.T) {
	d := &resolverDNSStub{srvs: map[string][]*net.SRV{"sip/tcp/example.test": {
		{Priority: 20, Target: "backup.test.", Port: 5071}, {Priority: 10, Target: "main.test.", Port: 5070},
	}}, ips: map[string][]net.IPAddr{"main.test.": resolverIPs("2001:db8::1", "192.0.2.1"), "backup.test.": resolverIPs("192.0.2.2", "2001:db8::2")}}
	got, err := (&DNSResolver{DNS: d, PreferIP: 1}).Resolve(context.Background(), ResolveTarget{Host: "example.test", Transport: "TCP"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("candidates=%+v", got)
	}
	if got[0].Target != "main.test." || got[1].Target != "main.test." || got[2].Target != "backup.test." || got[3].Target != "backup.test." || got[0].IP.To4() == nil || got[0].Port != 5070 || got[2].Port != 5071 {
		t.Fatalf("candidates=%+v", got)
	}
}
func TestDNSResolverSkipsBrokenSRVTarget(t *testing.T) {
	d := &resolverDNSStub{srvs: map[string][]*net.SRV{"sip/tcp/example.test": {
		{Priority: 10, Target: "broken.test.", Port: 5070}, {Priority: 20, Target: "good.test.", Port: 5071},
	}}, ips: map[string][]net.IPAddr{"good.test.": resolverIPs("192.0.2.2")}, errs: map[string]error{"broken.test.": errors.New("no addresses")}}
	got, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: "example.test", Transport: "TCP"})
	if err != nil || len(got) != 1 || got[0].Target != "good.test." {
		t.Fatalf("candidates=%+v error=%v", got, err)
	}
}
func TestDNSResolverRejectsInvalidTargets(t *testing.T) {
	for _, target := range []ResolveTarget{{}, {Host: "example.test", Port: -1}, {Host: "example.test", Port: 65536}, {Host: "example.test", ExplicitPort: true}, {Host: "example.test", Transport: "BOGUS"}, {Host: "example.test", Transport: "UDP", Secure: true}} {
		if _, err := (&DNSResolver{}).Resolve(context.Background(), target); err == nil {
			t.Fatalf("accepted %+v", target)
		}
	}
}
func TestDNSResolverNumericAndZone(t *testing.T) {
	for _, host := range []string{"192.0.2.1", "2001:db8::1", "fe80::1%eth0"} {
		d := &resolverDNSStub{}
		got, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: host, Secure: true})
		if err != nil || len(got) != 1 || got[0].Transport != "TLS" || got[0].Port != 5061 || len(d.calls) != 0 {
			t.Fatalf("%s: candidates=%+v calls=%v error=%v", host, got, d.calls, err)
		}
		if host == "fe80::1%eth0" && got[0].Zone != "eth0" {
			t.Fatal(got)
		}
	}
}
func TestDNSResolverUnavailableAndCancellation(t *testing.T) {
	d := &resolverDNSStub{srvs: map[string][]*net.SRV{"sip/tcp/example.test": {{Target: "."}}}, ips: map[string][]net.IPAddr{"example.test": resolverIPs("192.0.2.1")}}
	if _, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: "example.test", Transport: "TCP"}); !errors.Is(err, ErrDNSServiceUnavailable) {
		t.Fatalf("error=%v", err)
	}
	if len(d.calls) != 1 {
		t.Fatal(d.calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&DNSResolver{DNS: d}).Resolve(ctx, ResolveTarget{Host: "example.test"}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if len(d.calls) != 1 {
		t.Fatal(d.calls)
	}
}
func TestOrderSRVWeightBoundaries(t *testing.T) {
	records := []*net.SRV{{Priority: 10, Weight: 3, Target: "heavy"}, {Priority: 10, Weight: 0, Target: "zero"}, {Priority: 20, Target: "backup"}}
	low := orderSRV(records, func(int) int { return 0 })
	high := orderSRV(records, func(n int) int { return n - 1 })
	if low[0].Target != "zero" || high[0].Target != "heavy" || low[2].Target != "backup" || high[2].Target != "backup" {
		t.Fatalf("low=%v high=%v", low, high)
	}
	if records[0].Target != "heavy" {
		t.Fatal("mutated caller records")
	}
}

type resolverNAPTRStub []NAPTRRecord

func (n resolverNAPTRStub) LookupNAPTR(context.Context, string) ([]NAPTRRecord, error) { return n, nil }
func TestDNSResolverNAPTRSelection(t *testing.T) {
	d := &resolverDNSStub{srvs: map[string][]*net.SRV{"//_sips._tcp.secure.test.": {{Target: "peer.test.", Port: 5061}}, "//_sip._udp.plain.test.": {{Target: "peer.test.", Port: 5060}}}, ips: map[string][]net.IPAddr{"peer.test.": resolverIPs("192.0.2.1")}}
	n := resolverNAPTRStub{{Order: 1, Service: "SIP+D2U", Flags: "S", Replacement: "_sip._udp.plain.test."}, {Order: 2, Service: "SIPS+D2T", Flags: "s", Replacement: "_sips._tcp.secure.test."}, {Order: 0, Service: "SIPS+D2T", Flags: "s", Regexp: "invalid", Replacement: "_sips._tcp.bad.test."}}
	got, err := (&DNSResolver{DNS: d, NAPTR: n}).Resolve(context.Background(), ResolveTarget{Host: "example.test", Secure: true})
	if err != nil || len(got) != 1 || got[0].Transport != "TLS" {
		t.Fatalf("candidates=%+v error=%v", got, err)
	}
	if !reflect.DeepEqual(d.calls, []string{"srv //_sips._tcp.secure.test.", "ip peer.test."}) {
		t.Fatalf("calls=%v", d.calls)
	}
}

func TestDNSResolverAddressValidationAndPreference(t *testing.T) {
	for _, prefer := range []int{0, 1, 2} {
		d := &resolverDNSStub{ips: map[string][]net.IPAddr{"example.test": append(resolverIPs("2001:db8::1", "192.0.2.1", "192.0.2.1"), net.IPAddr{})}}
		got, err := (&DNSResolver{DNS: d, PreferIP: prefer}).Resolve(context.Background(), ResolveTarget{Host: "example.test", Port: 5060, ExplicitPort: true})
		if err != nil || len(got) != 2 {
			t.Fatalf("preference=%d candidates=%+v error=%v", prefer, got, err)
		}
		if prefer == 1 && got[0].IP.To4() == nil || prefer != 1 && got[0].IP.To4() != nil {
			t.Fatalf("preference=%d candidates=%+v", prefer, got)
		}
	}
	if _, err := (&DNSResolver{PreferIP: 3}).Resolve(context.Background(), ResolveTarget{Host: "192.0.2.1"}); err == nil {
		t.Fatal("invalid address preference accepted")
	}
}
func TestDNSResolverLookupFailures(t *testing.T) {
	for _, tc := range []struct {
		name         string
		failure      error
		wantFallback bool
	}{
		{"not-found", &net.DNSError{IsNotFound: true}, true},
		{"temporary", &net.DNSError{IsTemporary: true}, false},
		{"failure", errors.New("DNS unavailable"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &resolverDNSStub{ips: map[string][]net.IPAddr{"example.test": resolverIPs("192.0.2.1")}, errs: map[string]error{"sip/tcp/example.test": tc.failure}}
			got, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: "example.test", Transport: "TCP"})
			if tc.wantFallback {
				if err != nil || len(got) != 1 {
					t.Fatalf("candidates=%+v error=%v", got, err)
				}
			} else if !errors.Is(err, tc.failure) || len(d.calls) != 1 {
				t.Fatalf("candidates=%+v error=%v calls=%v", got, err, d.calls)
			}
		})
	}
}
func TestDNSResolverDisabledTransports(t *testing.T) {
	for _, target := range []ResolveTarget{{Host: "192.0.2.1", Transport: "TCP"}, {Host: "192.0.2.1"}, {Host: "example.test", Port: 5060, ExplicitPort: true}} {
		if _, err := (&DNSResolver{Transports: []string{}}).Resolve(context.Background(), target); err == nil {
			t.Fatalf("accepted disabled transport %+v", target)
		}
	}
}
func TestDNSResolverDiscoveryFallback(t *testing.T) {
	d := &resolverDNSStub{ips: map[string][]net.IPAddr{"example.test": resolverIPs("192.0.2.1")}}
	got, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: "example.test"})
	if err != nil || len(got) != 1 || got[0].Transport != "UDP" {
		t.Fatalf("candidates=%+v error=%v", got, err)
	}
	if !reflect.DeepEqual(d.calls, []string{"srv sip/udp/example.test", "srv sip/tcp/example.test", "ip example.test"}) {
		t.Fatal(d.calls)
	}
}
func FuzzDNSResolver(f *testing.F) {
	f.Add("example.test", "TCP", 5060, true, false)
	f.Add("2001:db8::1", "TLS", 0, false, true)
	f.Fuzz(func(t *testing.T, host, transport string, port int, explicit, secure bool) {
		d := &resolverDNSStub{ips: map[string][]net.IPAddr{host: resolverIPs("192.0.2.1")}}
		got, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: host, Transport: transport, Port: port, ExplicitPort: explicit, Secure: secure})
		if err != nil {
			return
		}
		if len(got) == 0 {
			t.Fatal("successful resolution returned no candidates")
		}
		for _, candidate := range got {
			if candidate.IP.To16() == nil || candidate.Port < 0 || candidate.Port > 65535 || candidate.ExplicitPort != explicit {
				t.Fatalf("invalid candidate=%+v", candidate)
			}
			if secure && candidate.Transport != "TLS" && candidate.Transport != "WSS" {
				t.Fatalf("plaintext SIPS candidate=%+v", candidate)
			}
		}
	})
}

func TestDNSResolverSecureTransportEnforcement(t *testing.T) {
	for _, transport := range []string{"UDP", "TCP", "WS", "TLS", "WSS"} {
		d := &resolverDNSStub{}
		got, err := (&DNSResolver{DNS: d}).Resolve(context.Background(), ResolveTarget{Host: "192.0.2.1", Transport: transport, Secure: true})
		if transport == "TLS" || transport == "WSS" {
			if err != nil || len(got) != 1 || got[0].Transport != transport {
				t.Fatalf("%s candidates=%+v error=%v", transport, got, err)
			}
		} else if err == nil {
			t.Fatalf("SIPS accepted plaintext transport %s: %+v", transport, got)
		}
		if len(d.calls) != 0 {
			t.Fatalf("unexpected DNS queries=%v", d.calls)
		}
	}
}
