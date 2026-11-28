package sip

import "testing"

func FuzzParseIMSHeaders(f *testing.F) {
	for _, s := range []string{
		"P-Asserted-Identity: \"Alice\\\"B, C\" <sip:alice@example.org;user=phone>,<tel:+12025550123>",
		"P-Preferred-Identity: <sips:a@[2001:db8::1]>",
		"P-Served-User: <sip:a@example.org>;orig-cdiv;regstate=reg",
		"P-Charging-Vector: icid-value=x;icid-generated-at=example.org;orig-ioi=origin.example",
		"P-Charging-Function-Addresses: ccf=one.example;ccf=two.example;ecf=event.example",
		"P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=\"001010000000001\";network-provided",
		"P-Visited-Network-ID: \"Example, Inc.\";vendor=Value, network.example",
		"P-Associated-URI: <sip:a@example.org>,<tel:5550123;phone-context=example.org>",
		"P-Called-Party-ID: <sip:a@example.org>", "Service-Route: <sip:proxy.example.org;lr>", "Path: <sip:proxy.example.org;lr;ob>",
		"Session-Expires: 1800;refresher=uas", "Min-SE: 90", "RSeq: 1", "RAck: 1 12 INVITE", "Reason: Q.850;cause=16;text=\"normal, release\";location=LN",
		"Feature-Caps: *;+sip.example=\"a,b\"", "Session-ID: 00000000000000000000000000000000;remote=0123456789abcdef0123456789abcdef",
		"Content-Disposition: session;handling=required", "Content-ID: <part@example.org>", "Info-Package: example;vendor=\"a;b\"", "Recv-Info: one,two", "Allow: INVITE, ACK", "Supported: timer, 100rel", "Require: timer", "Proxy-Require: foo", "Unsupported: bar", "User-Agent: Example/1.0", "Server: Example/2.0",
		"P-Asserted-Identity: \"unterminated", "P-Asserted-Identity: <sip:a@example.org>,", "P-Visited-Network-ID: \"a\\\"b,c\"", "P-Charging-Vector: icid-value=x\r\nInjected: yes", "P-Served-User: <sip:a@example.org>;sescase=orig-cdiv", "P-Access-Network-Info: \x00",
	} {
		f.Add(s)
	}
	p := HeadersParser(DefaultHeadersParser())
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 65535 {
			return
		}
		out, err := p.ParseHeader(nil, []byte(s))
		if err != nil {
			return
		}
		for _, h := range out {
			if h == nil {
				t.Fatal("nil parsed header")
			}
			c := HeaderClone(h)
			if c == nil || c.Value() != h.Value() {
				t.Fatal("clone changed value")
			}
			wire := h.String()
			if _, err := p.ParseHeader(nil, []byte(wire)); err != nil {
				t.Fatalf("serialization not parseable: %q: %v", wire, err)
			}
		}
	})
}
