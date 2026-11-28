package sip

import (
	"strings"
	"testing"
)

func TestExtensionHeaderParsing(t *testing.T) {
	tests := []struct {
		name, value string
		want        any
	}{
		{"Allow", "INVITE, ACK, X-Foo", &AllowHeader{}},
		{"Supported", "timer, 100rel", &SupportedHeader{}},
		{"Session-Expires", "1800;refresher=uas;vendor=\"a;b\"", &SessionExpiresHeader{}},
		{"RSeq", "2147483647", new(RSeqHeader)},
		{"RAck", "1 10 INVITE", &RAckHeader{}},
		{"Reason", "Q.850;cause=16;text=\"a\\\"b,c\";location=INTL, SIP;cause=200", &ReasonHeader{}},
		{"Content-Disposition", "session;handling=optional", &ContentDispositionHeader{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := DefaultHeadersParser()
			registerExtensionHeaders(p)
			out, err := HeadersParser(p).ParseHeader(nil, []byte(tt.name+": "+tt.value))
			if err != nil {
				t.Fatal(err)
			}
			if len(out) != 1 {
				t.Fatalf("headers=%d", len(out))
			}
			if !strings.EqualFold(out[0].Name(), tt.name) {
				t.Fatalf("name=%s", out[0].Name())
			}
		})
	}
}

func TestExtensionRejectInvalid(t *testing.T) {
	p := DefaultHeadersParser()
	registerExtensionHeaders(p)
	for _, line := range []string{"RSeq: 0", "RSeq: 2147483648", "RAck: 1 2 BAD METHOD", "Session-Expires: -1", "Session-Expires: 90;refresher=proxy", "Allow: INVITE,,ACK", "Reason: Q.850;cause=x", "Session-ID: abc", "Content-ID: no-brackets"} {
		if _, err := HeadersParser(p).ParseHeader(nil, []byte(line)); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func parseExtensionLine(t *testing.T, line string) Header {
	t.Helper()
	out, err := HeadersParser(DefaultHeadersParser()).ParseHeader(nil, []byte(line))
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	if len(out) != 1 {
		t.Fatalf("expected one header for %q", line)
	}
	return out[0]
}

func TestAllExtensionTypesRoundTrip(t *testing.T) {
	lines := []string{
		"Allow: ", "Supported: ", "Require: timer", "Proxy-Require: foo, Bar", "Unsupported: baz",
		"User-Agent: Example/1.0 (one (two) \\) three)", "Server: Example/2.0",
		"Session-Expires: 0", "Session-Expires: 4294967295;refresher=UAC", "Min-SE: 90;foo=Bar",
		"RSeq: 1", "RAck: 2147483647 0 X-Foo", "Reason: SIP;cause=200, SIP;cause=202;text=\"accepted\"",
		"Info-Package: example;mode=\"a;b\"", "Recv-Info: ", "Recv-Info: one;mode=fast, two",
		"Content-Disposition: session;handling=required;filename=\"a;b\"", "Content-ID: <part@example.org>",
		"Feature-Caps: *", "Feature-Caps: *;+g.example=\"foo,bar\";+sip.example, *;+g.other",
		"Session-ID: 00000000000000000000000000000000;remote=0123456789abcdef0123456789abcdef;vendor=Yes",
		"P-Asserted-Identity: \"A\\\"B, C\" <sip:ab,cd@example.org;user=phone>, <tel:+12025550123>",
		"P-Preferred-Identity: <sips:a@example.org>, <tel:5550123;phone-context=example.org>",
		"P-Served-User: <sip:a@example.org>;sescase=orig;regstate=reg", "P-Served-User: <sip:a@example.org>;orig-cdiv;regstate=unreg",
		"P-Charging-Vector: icid-value=\"a;b\";icid-generated-at=[2001:db8::1];orig-ioi=origin.example;term-ioi=term.example;vendor=Value",
		"P-Charging-Function-Addresses: ccf=one.example;ccf=two.example;ecf=event.example, ccf-2=backup.example;vendor=Yes",
		"P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=\"a;b,c\";network-provided, IEEE-802.11;operator-specific-GI=\"x\"",
		"P-Visited-Network-ID: \"Example, Inc\";foo=bar, network.example",
		"P-Associated-URI: <sip:a@example.org>, <tel:+12025550123>", "P-Called-Party-ID: <sip:a@example.org;user=phone>",
		"Service-Route: <sip:a@example.org;lr>, <sips:b@example.org;lr>", "Path: <sip:a@example.org;lr;ob>",
	}
	for _, line := range lines {
		t.Run(strings.SplitN(line, ":", 2)[0], func(t *testing.T) {
			h := parseExtensionLine(t, line)
			if _, ok := h.(*genericHeader); ok {
				t.Fatal("unregistered typed header")
			}
			parsed := parseExtensionLine(t, h.String())
			if h.Value() != parsed.Value() {
				t.Fatalf("unstable serialization: %q => %q", h.Value(), parsed.Value())
			}
			cloned := HeaderClone(h)
			if cloned == h || cloned.Value() != h.Value() {
				t.Fatal("clone identity/value")
			}
			if err := h.(interface{ Validate() error }).Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStrictExtensionParameterGrammar(t *testing.T) {
	lines := []string{
		"Session-Expires: 90;refresher=\"uac\"", "Session-Expires: 90;refresher=uas;REFRESHER=uac",
		"Reason: SIP;cause=\"200\"", "Reason: SIP;text=unquoted", "Reason: Q.850;cause=16;location=INT",
		"Reason: Q.850;cause=16;location=\"LN\"", "Content-Disposition: session;handling=\"required\"",
		"Min-SE: 4294967296", "Min-SE: 90;foo=bad value", "Info-Package: one, two", "Recv-Info: one,,two",
		"User-Agent: Example/1/2", "User-Agent: Example (unclosed", "Server: A(B)",
		"Feature-Caps: *;foo", "Feature-Caps: *;+", "Feature-Caps: *;+g.foo=unquoted",
		"Session-ID: 0123456789ABCDEF0123456789abcdef", "Session-ID: 0123456789abcdef0123456789abcdef;remote=bad",
		"P-Asserted-Identity: *", "P-Asserted-Identity: <urn:example:x>", "P-Preferred-Identity: <sip:a@example.org>,",
		"P-Served-User: <sip:a@example.org>;sescase=orig-cdiv", "P-Served-User: <sip:a@example.org>;orig-cdiv=value", "P-Served-User: <sip:a@example.org>;sescase=orig;orig-cdiv",
		"P-Served-User: <sip:a@example.org>;regstate=other", "P-Charging-Vector: orig-ioi=first;icid-value=second",
		"P-Charging-Vector: icid-value=", "P-Charging-Vector: icid-value=x;icid-generated-at=host:5060",
		"P-Charging-Function-Addresses: ccf=", "P-Access-Network-Info: ;foo=bar", "P-Visited-Network-ID: \"unterminated",
		"P-Associated-URI: sip:a@example.org", "P-Called-Party-ID: <sip:a@example.org>,<sip:b@example.org>",
		"Service-Route: sip:a@example.org", "Path: <sip:a@example.org>;bad=unquoted value",
	}
	for _, line := range lines {
		if _, err := HeadersParser(DefaultHeadersParser()).ParseHeader(nil, []byte(line)); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestExtensionTypedFields(t *testing.T) {
	h := parseExtensionLine(t, "Session-Expires: 1800;refresher=uas;vendor=Mixed").(*SessionExpiresHeader)
	if h.DeltaSeconds != 1800 || h.Refresher != "uas" || h.Params.GetOr("vendor", "") != "Mixed" {
		t.Fatalf("%+v", h)
	}
	r := parseExtensionLine(t, "Reason: Q.850;cause=16;text=\"a\\\"b,c\";location=INTL, SIP;cause=200").(*ReasonHeader)
	if len(r.Values) != 2 || r.Values[0].Cause != 16 || r.Values[0].Text != "a\"b,c" || r.Values[0].Location != "INTL" {
		t.Fatalf("%+v", r)
	}
	served := parseExtensionLine(t, "P-Served-User: <sip:a@example.org>;orig-cdiv;regstate=reg").(*PServedUserHeader)
	if served.SessionCase != "orig-cdiv" || served.RegistrationState != "reg" || strings.Contains(served.Value(), "sescase=orig-cdiv") {
		t.Fatalf("%+v", served)
	}
	charge := parseExtensionLine(t, "P-Charging-Vector: icid-value=id;icid-generated-at=example.org;orig-ioi=origin;term-ioi=term").(*PChargingVectorHeader)
	if charge.ICIDValue != "id" || charge.ICIDGeneratedAt != "example.org" || charge.OrigIOI != "origin" || charge.TermIOI != "term" {
		t.Fatalf("%+v", charge)
	}
	c := parseExtensionLine(t, "P-Charging-Function-Addresses: ccf=a;ccf=b;ecf=c").(*PChargingFunctionAddressesHeader)
	if len(c.Values) != 1 || len(c.Values[0].CCF) != 2 || c.Values[0].CCF[1] != "b" {
		t.Fatalf("%+v", c)
	}
	cloned := HeaderClone(c).(*PChargingFunctionAddressesHeader)
	cloned.Values[0].CCF[0] = "other"
	if c.Values[0].CCF[0] != "a" {
		t.Fatal("clone aliases CCF")
	}
	identities := parseExtensionLine(t, "P-Asserted-Identity: <sip:a@example.org;user=phone>,<tel:+12025550123>").(*PAssertedIdentityHeader)
	ic := HeaderClone(identities).(*PAssertedIdentityHeader)
	ic.Identities[0].Address.UriParams.Add("user", "ip")
	if identities.Identities[0].Address.UriParams.GetOr("user", "") != "phone" {
		t.Fatal("clone aliases URI params")
	}
}

func TestConstructedExtensionHeaderValidation(t *testing.T) {
	badRSeq := RSeqHeader(0)
	headers := []Header{&badRSeq, &SessionExpiresHeader{DeltaSeconds: 90, Refresher: "proxy"}, &RAckHeader{RSeq: 1, CSeq: 1, Method: "BAD METHOD"}, &ReasonHeader{Values: []ReasonValue{{Protocol: "Q.850", Location: "INT"}}}, &PChargingVectorHeader{}, &SessionIDHeader{LocalUUID: "bad"}, &PServedUserHeader{Address: Uri{Host: "example.org"}, SessionCase: "other"}, &ContentDispositionHeader{Type: "bad type"}, &PVisitedNetworkIDHeader{Values: []VisitedNetworkID{{ID: "evil\r\nInjected: yes"}}}}
	for _, h := range headers {
		if err := h.(interface{ Validate() error }).Validate(); err == nil {
			t.Errorf("accepted constructed %T", h)
		}
		req := NewRequest(OPTIONS, Uri{Host: "example.org"})
		req.AppendHeader(h)
		if _, err := req.Marshal(); err == nil {
			t.Errorf("Marshal accepted constructed %T", h)
		}
	}
}

func TestExtensionReviewRegressions(t *testing.T) {
	valid := []string{"Feature-Caps: *;+g.foo=\"#>=1.5\"", "Feature-Caps: *;+g.foo=\"#-1:2.\"", "Feature-Caps: *;+g.foo=\"<a\\>b>\"", "Reason: SIP;text=\"\"", "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;local-time-zone=\"UTC\""}
	for _, line := range valid {
		h := parseExtensionLine(t, line)
		again := parseExtensionLine(t, h.String())
		if h.Value() != again.Value() {
			t.Fatalf("roundtrip %q => %q", h.Value(), again.Value())
		}
	}
	for _, line := range []string{
		"Session-ID: 00000000000000000000000000000000;remote=\"00000000000000000000000000000000\"",
		"P-Served-User: <sip:a@example.org>;sescase=\"orig\"", "P-Served-User: <sip:a@example.org>;regstate=\"reg\"",
		"P-Served-User: <sip:a@example.org>;orig-cdiv=\"\"", "Feature-Caps: *;+g.foo=\"\"", "Feature-Caps: *;+1foo", "Feature-Caps: *;+-", "Feature-Caps: *;+g.foo=\"#>=bad\"", "Feature-Caps: *;+g.foo=\"a,,b\"", "Feature-Caps: *;+g.foo=\"<a>b>\"", "P-Access-Network-Info: ADSL;local-time-zone=UTC",
	} {
		if _, err := HeadersParser(DefaultHeadersParser()).ParseHeader(nil, []byte(line)); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestReasonProtocolExtensionLocationPreserved(t *testing.T) {
	h := parseExtensionLine(t, "Reason: SIP;cause=200;location=custom").(*ReasonHeader)
	if h.Values[0].Location != "" || h.Values[0].Params.GetOr("location", "") != "custom" {
		t.Fatal("non-Q.850 location interpreted")
	}
	if !strings.Contains(h.Value(), "location=custom") {
		t.Fatal("generic location lost")
	}
}

func TestChargingGeneratedAtRequiresHost(t *testing.T) {
	for _, line := range []string{"P-Charging-Vector: icid-value=x;icid-generated-at=\"example.org\"", "P-Charging-Vector: icid-value=x;icid-generated-at=\"[2001:db8::1]\""} {
		if _, err := HeadersParser(DefaultHeadersParser()).ParseHeader(nil, []byte(line)); err == nil {
			t.Errorf("accepted quoted host %q", line)
		}
	}
}
