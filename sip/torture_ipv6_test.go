package sip

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// RFC 5118 §§4.1–4.10 exercise the SIP layer; SDP remains opaque body bytes.
// RFC 5954 §3 corrects the IPv6 ABNF discussed in RFC 5118 §4.10: triple
// colons are rejected by strict parsing rather than repaired heuristically.
func TestRFC5118IPv6Torture(t *testing.T) {
	tests := []struct {
		name, section, uri, via, contact, body string
		valid                                  bool
		port                                   int
	}{
		{name: "ipv6-good", section: "4.1", uri: "sip:[2001:db8::10]", via: "SIP/2.0/UDP [2001:db8::9:1];branch=z9hG4bKas3-111", contact: "sip:caller@[2001:db8::1]", valid: true},
		{name: "ipv6-bad", section: "4.2", uri: "sip:2001:db8::10", via: "SIP/2.0/UDP [2001:db8::9:1];branch=z9hG4bKas3-111", valid: false},
		{name: "port-ambiguous", section: "4.3", uri: "sip:[2001:db8::10:5070]", via: "SIP/2.0/UDP [2001:db8::9:1];branch=z9hG4bKas3-111", valid: true, port: 0},
		{name: "port-unambiguous", section: "4.4", uri: "sip:[2001:db8::10]:5070", via: "SIP/2.0/UDP [2001:db8::9:1];branch=z9hG4bKas3-111", valid: true, port: 5070},
		{name: "via-received-param-with-delim", section: "4.5", uri: "sip:[2001:db8::10]", via: "SIP/2.0/UDP [2001:db8::9:1];received=[2001:db8::9:255];branch=z9hG4bKas3-111", valid: true},
		{name: "via-received-param-no-delim", section: "4.5", uri: "sip:[2001:db8::10]", via: "SIP/2.0/UDP [2001:db8::9:1];received=2001:db8::9:255;branch=z9hG4bKas3", valid: true},
		{name: "ipv6-in-sdp", section: "4.6", uri: "sip:user@[2001:db8::10]", via: "SIP/2.0/UDP [2001:db8::20];branch=z9hG4bKas3-111", contact: "sip:caller@[2001:db8::20]", body: "v=0\r\no=user 1 0 IN IP6 2001:db8::20\r\ns=IPv6\r\nc=IN IP6 2001:db8::20\r\nt=0 0\r\nm=audio 6000 RTP/AVP 2\r\n", valid: true},
		{name: "mult-ip-in-header", section: "4.7", uri: "sip:user@host.example.net", via: "SIP/2.0/UDP [2001:db8::9:1]:6050;branch=z9hG4bKas3-111\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKjhja8781hjuaij65144\r\nVia: SIP/2.0/TCP [2001:db8::9:255];branch=z9hG4bK451jj;received=192.0.2.200", valid: true},
		{name: "mult-ip-in-sdp", section: "4.8", uri: "sip:user@[2001:db8::10]", via: "SIP/2.0/UDP [2001:db8::9:1];branch=z9hG4bKas3-111", body: "v=0\r\no=bob 280744730 28977631 IN IP4 host.example.com\r\ns=\r\nt=0 0\r\nm=audio 22334 RTP/AVP 0\r\nc=IN IP4 192.0.2.1\r\nm=video 6024 RTP/AVP 107\r\nc=IN IP6 2001:db8::1\r\na=rtpmap:107 H263-1998/90000\r\n", valid: true},
		{name: "ipv4-mapped-ipv6", section: "4.9", uri: "sip:user@example.com", via: "SIP/2.0/UDP [::ffff:192.0.2.10]:19823;branch=z9hG4bKbh19\r\nVia: SIP/2.0/UDP [::ffff:192.0.2.2];branch=z9hG4bKas3-111", contact: "sip:ted@[::ffff:192.0.2.2]", body: "v=0\r\no=user 1 0 IN IP6 ::ffff:192.0.2.2\r\ns=Mapped IPv6\r\nc=IN IP6 ::ffff:192.0.2.2\r\nt=0 0\r\nm=audio 6000 RTP/AVP 2\r\n", valid: true},
		{name: "ipv6-bug-abnf-3-colons", section: "4.10", uri: "sip:user@[2001:db8:::192.0.2.1]", via: "SIP/2.0/UDP lab1.east.example.com;branch=z9hG4bKas3-111", valid: false},
		{name: "ipv6-corrected-abnf", section: "4.10/RFC5954", uri: "sip:user@[2001:db8::192.0.2.1]", via: "SIP/2.0/UDP lab1.east.example.com;branch=z9hG4bKas3-111", valid: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var headers strings.Builder
			fmt.Fprintf(&headers, "REGISTER %s SIP/2.0\r\nTo: sip:user@example.com\r\nFrom: sip:user@example.com;tag=81x2\r\nVia: %s\r\nCall-ID: ipv6@example.com\r\nMax-Forwards: 70\r\nCSeq: 98176 REGISTER\r\n", tc.uri, tc.via)
			if tc.contact != "" {
				fmt.Fprintf(&headers, "Contact: <%s>\r\n", tc.contact)
			}
			if tc.body != "" {
				headers.WriteString("Content-Type: application/sdp\r\n")
			}
			fmt.Fprintf(&headers, "Content-Length: %d\r\n\r\n%s", len(tc.body), tc.body)
			msg, err := NewParser().ParseSIP([]byte(headers.String()))
			if !tc.valid {
				if err == nil {
					t.Fatalf("RFC 5118 §%s accepted invalid IPv6", tc.section)
				}
				return
			}
			if err != nil {
				t.Fatalf("RFC 5118 §%s: %v", tc.section, err)
			}
			if got := msg.(*Request).Recipient.Port; got != tc.port {
				t.Errorf("RFC 5118 §%s: port %d want %d", tc.section, got, tc.port)
			}
			if string(msg.Body()) != tc.body {
				t.Fatalf("RFC 5118 §%s: changed opaque SDP body", tc.section)
			}
			// RFC 5118 §4.3, Verified Erratum 1311: 5070 is an octet pair,
			// not a transport port and not a single octet.
			if tc.name == "port-ambiguous" {
				a := netip.MustParseAddr(strings.Trim(msg.(*Request).Recipient.Host, "[]")).As16()
				if a[14] != 0x50 || a[15] != 0x70 {
					t.Fatalf("last octet pair: %x", a[14:])
				}
			}
			if tc.name == "mult-ip-in-header" && len(msg.GetHeaders("via")) != 3 {
				t.Fatal("lost mixed IPv4/IPv6 Vias")
			}
		})
	}
}
