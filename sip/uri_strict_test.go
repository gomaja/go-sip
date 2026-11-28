package sip

import "testing"

func TestURIStrictBoundaries(t *testing.T) {
	for _, input := range []string{"sip:a@host:0", "sip:a@host:65536", "sip:a@host:-1", "sip:a@host:+5060", "sip:a@host%20", "sip:a@host?subject=<x>", "sip:a@host?subject=%GG", "sip:a@host?subject=%", "sip:host?", "sip:host;lr?", "sip:host;p=", "sip:a@b@host", "sip:[::1]garbage", "sip:[1:2:3]", "sip:host\x00", "sip:host\r\nX: y", "sip:a@", "1sip:host", "sip:host;lr;LR"} {
		t.Run(input, func(t *testing.T) {
			var u Uri
			if err := ParseUri(input, &u); err == nil {
				t.Fatalf("accepted malformed URI %q: %#v", input, u)
			}
		})
	}
	for _, input := range []string{"sip:a%40b@host", "sip:alice;day=tuesday@host", "sip:a?b@host", "sip:[::ffff:192.0.2.1]", "sip:[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]", "sip:host:65535", "sip:host?subject=%3Cx%3E"} {
		var u Uri
		if err := ParseUri(input, &u); err != nil {
			t.Errorf("rejected valid URI %q: %v", input, err)
		}
	}
}

func TestURIReuseClearsState(t *testing.T) {
	var u Uri
	for _, input := range []string{"urn:service:sos", "sip:a:p@host:5060;transport=tcp?subject=x", "sip:other"} {
		if err := ParseUri(input, &u); err != nil {
			t.Fatal(err)
		}
	}
	if u.Raw() != "" || u.User != "" || u.Password != "" || u.Port != 0 || len(u.UriParams) != 0 || len(u.Headers) != 0 || u.Host != "other" {
		t.Fatalf("stale URI fields: %#v", u)
	}
	if err := ParseUri("", &u); err == nil || u.Host != "" {
		t.Fatalf("failed parse retained fields: %#v, %v", u, err)
	}
}

func TestIPv6MappedLiteralFormatting(t *testing.T) {
	for _, host := range []string{"::ffff:192.0.2.1", "2001:db8::1"} {
		if !isIPV6(host) {
			t.Errorf("not recognized: %s", host)
		}
		if uriIP(host) != "["+host+"]" {
			t.Errorf("unbracketed: %s", uriIP(host))
		}
	}
}

func TestURIEqualRFC3261(t *testing.T) {
	cases := []struct {
		a, b  string
		equal bool
	}{
		{"sip:%61lice@atlanta.com;transport=TCP", "sip:alice@AtLanTa.CoM;Transport=tcp", true},
		{"sip:carol@chicago.com", "sip:carol@chicago.com;newparam=5", true},
		{"sip:carol@chicago.com;security=on", "sip:carol@chicago.com;security=off", false},
		{"sip:alice@atlanta.com?subject=project%20x&priority=urgent", "sip:alice@atlanta.com?priority=urgent&subject=project%20x", true},
		{"sip:ALICE@atlanta.com", "sip:alice@atlanta.com", false},
		{"sip:a:p@host", "sip:a:P@host", false},
		{"sip:a@host", "sip:a:@host", false},
		{"sip:a@host;method=invite", "sip:a@host;method=INVITE", false},
		{"sip:a@host?to=sip:Alice%40host", "sip:a@host?to=sip:alice%40host", false},
		{"sip:a@host?subject=x&subject=y", "sip:a@host?Subject=y&Subject=x", true},
		{"sip:bob@biloxi.com", "sip:bob@biloxi.com:5060", false},
		{"sips:bob@biloxi.com", "sips:bob@biloxi.com:5061", false},
		{"sip:bob@biloxi.com", "sip:bob@biloxi.com;transport=udp", false},
		{"sip:bob@biloxi.com", "sip:bob@biloxi.com;user=ip", false},
		{"sip:bob@biloxi.com", "sip:bob@biloxi.com;ttl=1", false},
		{"sip:bob@biloxi.com", "sip:bob@biloxi.com;method=INVITE", false},
		{"sip:bob@biloxi.com", "sip:bob@biloxi.com;maddr=192.0.2.1", false},
		{"sip:a@[2001:db8::1]", "SIP:a@[2001:0db8:0:0:0:0:0:1]", true},
		{"sip:a@[::ffff:192.0.2.1]", "sip:a@[0:0:0:0:0:ffff:c000:201]", true},
		{"sip:a@host", "sips:a@host", false},
		{"sip:a%2Fb@host", "sip:a/b@host", false},
		{"sip:a@host?call-id=ABC", "sip:a@host?call-id=abc", false},
		{"sip:a@host?body=ABC", "sip:a@host?body=abc", false},
	}
	for _, tc := range cases {
		var a, b Uri
		if err := ParseUri(tc.a, &a); err != nil {
			t.Fatal(err)
		}
		if err := ParseUri(tc.b, &b); err != nil {
			t.Fatal(err)
		}
		if got := a.Equal(b); got != tc.equal {
			t.Errorf("Equal(%q,%q)=%v", tc.a, tc.b, got)
		}
		if b.Equal(a) != tc.equal {
			t.Errorf("asymmetric equality: %q %q", tc.a, tc.b)
		}
	}
}

func TestTelURI(t *testing.T) {
	for _, s := range []string{"tel:+1-201-555-0123", "tel:7042;phone-context=example.com", "tel:863-1234;phone-context=+1-914-555", "tel:+1(201)5550123;ext=7-8", "tel:ABCD*#;phone-context=example.com", "tel:+123;isub=ABC;custom=x", "tel:+123;isub=ABC?x@domain"} {
		u, err := ParseTelURI(s)
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		v, err := ParseTelURI(u.String())
		if err != nil || !u.Equal(v) {
			t.Errorf("tel roundtrip %q: %#v %v", s, v, err)
		}
	}
	for _, s := range []string{"tel:7042", "tel:+", "tel:+ABC", "tel:+1 23", "tel:---;phone-context=example.com", "tel:+123;ext=", "tel:+123;ext=1;isub=2", "tel:123;phone-context=", "tel:+123;a=1;A=2", "tel:+123;ext=1A", "tel:+123;p=%xz", "tel:123;phone-context=192.0.2.1"} {
		if _, err := ParseTelURI(s); err == nil {
			t.Errorf("accepted invalid tel: %q", s)
		}
	}
	a, _ := ParseTelURI("tel:+1-201-555-0123;ext=4-2;foo=BAR")
	b, _ := ParseTelURI("tel:+12015550123;ext=42;FOO=bar")
	if !a.Equal(b) {
		t.Fatal("visual separator/case tel comparison")
	}
	b.Params.Add("extra", "x")
	if a.Equal(b) {
		t.Fatal("ignored additional tel parameter")
	}
	c, _ := ParseTelURI("tel:123;phone-context=+1-914")
	d, _ := ParseTelURI("tel:1-23;phone-context=+1914")
	if !c.Equal(d) {
		t.Fatal("numeric context separators")
	}
}

func TestURIRegistryAndOptions(t *testing.T) {
	err := RegisterURIParser("custom", func(s string) (Uri, error) { return Uri{Scheme: "custom", raw: "normalized"}, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = RegisterURIParser("custom", nil) })
	var u Uri
	if err := ParseUri("CUSTOM:original", &u); err != nil || u.Raw() != "normalized" {
		t.Fatalf("registered parser: %#v %v", u, err)
	}
	if err := RegisterURIParser("sip", nil); err == nil {
		t.Fatal("replaced built-in parser")
	}
	if err := ParseUriWithOptions("sip:a@b@host", &u, WithURIPermissiveUserinfo(true)); err != nil || u.User != "a@b" {
		t.Fatalf("permissive userinfo: %#v %v", u, err)
	}
	if err := ParseUriWithOptions("sip:host;a=1;b=2", &u, WithURIParameterLimit(1)); err == nil {
		t.Fatal("parameter budget ignored")
	}
	if err := ParseUriWithOptions("sip:host?a=1&b=2", &u, WithURIParameterLimit(1)); err == nil {
		t.Fatal("header budget ignored")
	}
}

func FuzzParseURI(f *testing.F) {
	for _, s := range []string{"*", "sip:a@host", "sips:a:p@[::1]:5061;transport=tcp?subject=a%20b", "sip:[::ffff:192.0.2.1]", "sip:[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]", "sip:a@b@host", "sip:host:65536", "sip:host?subject=%", "tel:+123;ext=4", "tel:12;phone-context=example.com", "urn:service:sos", "sip:host;lr;LR"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var u Uri
		if ParseUri(s, &u) != nil {
			return
		}
		var v Uri
		if err := ParseUri(u.String(), &v); err != nil {
			t.Fatalf("accepted URI fails roundtrip: %q => %q: %v", s, u.String(), err)
		}
		if !u.Equal(v) {
			t.Fatalf("unequal URI roundtrip: %q => %q", s, u.String())
		}
	})
}
