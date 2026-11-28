package sip

import (
	"errors"
	"strings"
	"testing"
)

func TestM2QuotedParams(t *testing.T) {
	var p HeaderParams
	_, err := UnmarshalHeaderParams(`foo="a\";b\\c";bar=X`, ';', 0, &p)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.GetOr("FOO", "missing"); got != "a\";b\\c" {
		t.Fatalf("quoted value = %q; params=%#v", got, p)
	}
	if p.GetOr("bar", "") != "X" {
		t.Fatal(p)
	}
	for _, raw := range []string{`foo="abc`, `foo="abc\`, `foo="abc"junk`} {
		var bad HeaderParams
		if _, err := UnmarshalHeaderParams(raw, ';', 0, &bad); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestM2ParamsCaseInsensitive(t *testing.T) {
	p := HeaderParams{{K: "Transport", V: "UDP"}}
	if !p.Has("TRANSPORT") || p.GetOr("transport", "") != "UDP" {
		t.Fatal(p)
	}
	p.Add("transport", "TCP")
	if len(p) != 1 || p[0].V != "TCP" {
		t.Fatal(p)
	}
	p.Remove("TRANSPORT")
	if len(p) != 0 {
		t.Fatal(p)
	}
}

func TestM2CanonicalHeaderMutations(t *testing.T) {
	var hs headers
	first, second, third := &ContactHeader{DisplayName: "first"}, &ContactHeader{DisplayName: "second"}, &ContactHeader{DisplayName: "third"}
	hs.AppendHeader(first)
	hs.AppendHeader(second)
	if hs.Contact() != first {
		t.Fatal("append changed first cached header")
	}
	hs.PrependHeader(third, second)
	if hs.Contact() != third {
		t.Fatal("prepend cache does not match first wire header")
	}
	if hs.GetHeader("M") != third || len(hs.GetHeaders("m")) != 4 {
		t.Fatal("compact identity differs")
	}
	if !hs.RemoveHeader("m") || hs.Contact() != second {
		t.Fatal("remove did not promote next header")
	}
	hs.ReplaceHeader(third)
	if hs.Contact() != third {
		t.Fatal("replace cache mismatch")
	}
	hs.AppendHeaderAfter(first, "M")
	if hs.Contact() != third {
		t.Fatal("insert changed first cache")
	}
	hs.PrependHeader(NewHeader("m", "<sip:generic@example.com>"))
	if hs.Contact().Address.Host != "example.com" {
		t.Fatal("generic first wire occurrence hidden by typed cache")
	}
}

func TestM2ViaStrict(t *testing.T) {
	for _, raw := range []string{"SIP/2.0/UDP example.com:abc", "SIP/2.0/UDP example.com:65536", "SIP/2.0/UDP example.com:0", "SIP/2.0/UDP [::1]junk", "SIP/2.0/UDP [not-ipv6]", "SIP/2.0/UDP host garbage", "SIP/2.0/UDP host:5060garbage"} {
		var h ViaHeader
		if err := parseViaHeader(raw, &h); err == nil {
			t.Errorf("accepted malformed Via %q: %#v", raw, h)
		}
	}
	var h ViaHeader
	if err := parseViaHeader("SIP/2.0/UDP host:5060 \t;branch=abc", &h); err != nil || h.Port != 5060 {
		t.Fatalf("SWS port: %#v %v", h, err)
	}
	out, err := HeadersParser(DefaultHeadersParser()).ParseHeader(nil, []byte("Via: SIP/2.0/UDP first.example.com, SIP/2.0/TCP [::1]"))
	if err != nil || len(out) != 2 {
		t.Fatalf("parameterless Via list: %v %#v", err, out)
	}
}

func TestM2EscapedContactList(t *testing.T) {
	out, err := HeadersParser(DefaultHeadersParser()).ParseHeader(nil, []byte(`Contact: "A\", B" <sip:a@example.com>, <sip:b@example.com>`))
	if err != nil || len(out) != 2 {
		t.Fatalf("escaped contact list: %#v %v", out, err)
	}
	out, err = HeadersParser(DefaultHeadersParser()).ParseHeader(nil, []byte(`Route: "A\", B" <sip:a@example.com;lr>, <sip:b@example.com;lr>`))
	if err != nil || len(out) != 2 {
		t.Fatalf("escaped route list: %#v %v", out, err)
	}
}

func TestM2AddressParameterLimit(t *testing.T) {
	var u Uri
	var p HeaderParams
	_, err := ParseAddressValue("<sip:a@example.com>;"+strings.Repeat("x=v;", 65), &u, &p)
	if !errors.Is(err, ErrTooManyHeaderParams) {
		t.Fatalf("address params did not enforce budget: %v", err)
	}
}

func TestM2AllCompactIdentities(t *testing.T) {
	pairs := [][2]string{{"f", "From"}, {"t", "To"}, {"v", "Via"}, {"i", "Call-ID"}, {"m", "Contact"}, {"c", "Content-Type"}, {"l", "Content-Length"}, {"e", "Content-Encoding"}, {"s", "Subject"}, {"k", "Supported"}, {"u", "Allow-Events"}, {"o", "Event"}, {"r", "Refer-To"}, {"x", "Session-Expires"}, {"y", "Identity"}, {"b", "Referred-By"}, {"j", "Reject-Contact"}, {"a", "Accept-Contact"}, {"d", "Request-Disposition"}}
	for _, pair := range pairs {
		t.Run(pair[1], func(t *testing.T) {
			var hs headers
			first := NewHeader(pair[0], "first")
			hs.AppendHeader(first)
			if hs.GetHeader(strings.ToUpper(pair[1])) != first || len(hs.GetHeaders(pair[1])) != 1 {
				t.Fatal("lookup identity")
			}
			second := NewHeader(pair[1], "second")
			hs.ReplaceHeader(second)
			if hs.GetHeader(pair[0]) != second {
				t.Fatal("replace identity")
			}
			third := NewHeader("X-Test", "third")
			hs.PrependHeader(NewHeader("X-Start", "start"))
			hs.AppendHeaderAfter(third, strings.ToUpper(pair[0]))
			if hs.Headers()[2] != third {
				t.Fatal("insert identity")
			}
			if !hs.RemoveHeader(strings.ToUpper(pair[1])) || hs.GetHeader(pair[0]) != nil {
				t.Fatal("remove identity")
			}
			if compactHeaderName(strings.ToUpper(pair[1])) != pair[0] {
				t.Fatal("serialization identity")
			}
		})
	}
}

func TestM2QuotedRoundTrip(t *testing.T) {
	for _, value := range []string{"a\";b\\c", "has space", "a,b", "a=b", "", "日本語"} {
		var p HeaderParams
		p.Add("Example", value)
		var decoded HeaderParams
		if _, err := UnmarshalHeaderParams(p.ToString(';'), ';', 0, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.GetOr("example", "missing") != value {
			t.Fatalf("round trip %q: %q", value, decoded)
		}
	}
	for _, raw := range []string{`"A\", B" <sip:a@example.com>, <sip:b@example.com>`, `"A\\", <sip:a@example.com>`, `<sip:a@example.com>, "unterminated`} {
		values, err := splitQuoted(raw, ',')
		if strings.HasSuffix(raw, "unterminated") {
			if err == nil {
				t.Fatal("unterminated quote accepted")
			}
			continue
		}
		if err != nil || len(values) != 2 {
			t.Fatalf("split %q: %#v %v", raw, values, err)
		}
	}
}

func TestM2DisplayNameSerialization(t *testing.T) {
	original := &ContactHeader{DisplayName: "A\", B\\C", Address: Uri{Scheme: "sip", User: "a", Host: "example.com"}}
	var parsed ContactHeader
	if err := parseContactHeader(original.Value(), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.DisplayName != original.DisplayName {
		t.Fatalf("display round trip: %q != %q", parsed.DisplayName, original.DisplayName)
	}
	if parsed.Value() != original.Value() {
		t.Fatalf("unstable wire value: %q != %q", parsed.Value(), original.Value())
	}
}

func TestM2NameAddrStrictBoundaries(t *testing.T) {
	// RFC 4475 §§3.1.2.13, 3.1.2.14 and RFC 8217 §3.
	for _, raw := range []string{`"Watson, Thomas" < sip:t.watson@example.org >`, `sip:user@example.com?Route=%3Csip:sip.example.com%3E`} {
		var uri Uri
		if _, err := ParseAddressValue(raw, &uri, nil); err == nil {
			t.Errorf("accepted invalid name-addr %q", raw)
		}
	}
}

func TestM2GenericParameterGrammar(t *testing.T) {
	for _, raw := range []string{`p=x>y`, `p=x<y`, `p=x?y`, `p=x,y`, `p=x\y`, `p=x y`, `a:b=x`, `a=1;A=2`} {
		var p HeaderParams
		if _, err := UnmarshalHeaderParams(raw, ';', 0, &p); err == nil {
			t.Errorf("accepted invalid generic-param %q", raw)
		}
	}
}

func TestM2UnquotedDisplayNameTokens(t *testing.T) {
	for _, raw := range []string{`Bell, Alexander <sip:a@example.com>`, `François <sip:a@example.com>`, `a@b <sip:a@example.com>`, "A\u00a0B <sip:a@example.com>"} {
		var uri Uri
		if _, err := ParseAddressValue(raw, &uri, nil); err == nil {
			t.Errorf("accepted non-token display-name %q", raw)
		}
	}
	for _, raw := range []string{`Bell Alexander <sip:a@example.com>`, `"Bell, Alexander" <sip:a@example.com>`, `"François" <sip:a@example.com>`} {
		var uri Uri
		if _, err := ParseAddressValue(raw, &uri, nil); err != nil {
			t.Errorf("rejected valid display-name %q: %v", raw, err)
		}
	}
}

func TestM2GenericParameterQuoting(t *testing.T) {
	for _, value := range []string{":", "/", "[", "::1", "[::1]"} {
		p := HeaderParams{{K: "x", V: value}}
		wire := p.ToString(';')
		if value != "[::1]" && wire != "x="+QuoteString(value) {
			t.Errorf("non-token non-host value lost quoting: %q", wire)
		}
	}
	via := &ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "UDP", Host: "example.com", Params: HeaderParams{{K: "received", V: "2001:db8::1"}}}
	if !strings.Contains(via.Value(), ";received=2001:db8::1") {
		t.Fatalf("Via received IPv6 incorrectly quoted: %s", via.Value())
	}
}

func TestM2GenericValuesStrictByContext(t *testing.T) {
	for _, raw := range []string{`p=:`, `p=/`, `p=[`, `p=host:5060`, `received=2001:db8::1`, `p=`} {
		var p HeaderParams
		if _, err := UnmarshalHeaderParams(raw, ';', 0, &p); err == nil {
			t.Errorf("accepted invalid generic value %q", raw)
		}
		var u Uri
		if _, err := ParseAddressValue("<sip:a@example.com>;"+raw, &u, &p); err == nil {
			t.Errorf("accepted invalid address parameter %q", raw)
		}
	}
	for _, raw := range []string{`p=[2001:db8::1]`, `p="host:5060"`, `lr`, `p=""`} {
		var p HeaderParams
		if _, err := UnmarshalHeaderParams(raw, ';', 0, &p); err != nil {
			t.Errorf("rejected valid generic value %q: %v", raw, err)
		}
	}
	var h ViaHeader
	if err := parseViaHeader("SIP/2.0/UDP host.example.com;received=2001:db8::1", &h); err != nil {
		t.Fatal(err)
	}
}
