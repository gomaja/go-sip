package sip

import (
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestM2DuplicateLength(t *testing.T) {
	for _, headers := range []string{"Content-Length: 0\r\nContent-Length: 0", "Content-Length: 0\r\nl: 1", "l: 0\r\nL: 0"} {
		data := []byte("OPTIONS sip:example.com SIP/2.0\r\n" + headers + "\r\n\r\n")
		if _, err := NewParser().ParseSIP(data); err == nil {
			t.Errorf("accepted duplicate: %q", headers)
		}
		stream := NewParser().NewSIPStream()
		_, err := stream.parseSIPStreamFull(data)
		stream.Close()
		if err == nil {
			t.Errorf("stream accepted duplicate: %q", headers)
		}
	}
}

func TestM2FoldPartitions(t *testing.T) {
	raw := "OPTIONS sip:example.com SIP/2.0\r\nX-Long: alpha\r\n beta\r\n\tgamma\r\nContent-Length: 4\r\n\r\nbody"
	for step := 1; step <= len(raw); step++ {
		s := NewParser().NewSIPStream()
		var got []Message
		for start := 0; start < len(raw); start += step {
			end := min(start+step, len(raw))
			err := s.ParseSIPStream([]byte(raw[start:end]), func(m Message) { got = append(got, m) })
			if err != nil && !errors.Is(err, ErrParseSipPartial) {
				t.Fatalf("step %d offset %d: %v", step, start, err)
			}
		}
		s.Close()
		if len(got) != 1 {
			t.Fatalf("step %d got %d messages", step, len(got))
		}
		if hs := got[0].GetHeaders("X-Long"); len(hs) != 1 || hs[0].Value() != "alpha beta gamma" {
			t.Fatalf("step %d headers %v", step, hs)
		}
		if string(got[0].Body()) != "body" {
			t.Fatalf("step %d body %q", step, got[0].Body())
		}
	}
}

func TestM2Lexical(t *testing.T) {
	bad := []string{
		"OPTIONS sip:example.com SIP/2.0\nContent-Length: 0\r\n\r\n",
		"OPTIONS sip:example.com SIP/9.0\r\n\r\n",
		"SIP/2.0 099 nope\r\n\r\n", "SIP/2.0 700 nope\r\n\r\n", "SIP/2.0 0200 nope\r\n\r\n",
		"OPTIONS sip:example.com SIP/2.0\r\nBad Name: v\r\n\r\n",
		"OPTIONS sip:example.com SIP/2.0\r\nX-Test: a\x00b\r\n\r\n",
	}
	for _, raw := range bad {
		if _, err := NewParser().ParseSIP([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	m, err := NewParser().ParseSIP([]byte("custom sip:example.com sip/2.0\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.(*Request).Method != "custom" {
		t.Fatal("method case changed")
	}
}

func TestM2SafeSerialization(t *testing.T) {
	r := NewRequest(OPTIONS, Uri{Host: "example.com"})
	body := []byte("abc")
	r.SetBody(body)
	body[0] = 'z'
	if string(r.Body()) != "abc" {
		t.Fatal("SetBody aliases input")
	}
	view := r.Body()
	view[0] = 'z'
	if string(r.Body()) != "abc" {
		t.Fatal("Body exposes mutable storage")
	}
	data, err := io.ReadAll(r.BodyReader())
	if err != nil || string(data) != "abc" {
		t.Fatalf("reader %q: %v", data, err)
	}
	length := ContentLengthHeader(999)
	r.ReplaceHeader(&length)
	wire, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wire), "Content-Length: 3\r\n") {
		t.Fatalf("bad framing %q", wire)
	}
	r.AppendHeader(NewHeader("X-Test", "ok\r\nInjected: yes"))
	if _, err = r.Marshal(); err == nil {
		t.Fatal("header injection accepted")
	}
	if r.String() != "" {
		t.Fatal("unsafe String serialization")
	}
	res := NewResponse(200, "OK\r\nInjected: yes")
	if _, err = res.Marshal(); err == nil {
		t.Fatal("reason injection accepted")
	}
}

func TestM2Budgets(t *testing.T) {
	raw := []byte("OPTIONS sip:example.com SIP/2.0\r\nFrom: <sip:a@example.com>;a=1;b=2\r\nContent-Length: 0\r\n\r\n")
	for _, opt := range []ParserOption{WithMaxMessageSize(16), WithMaxHeaderBytes(16), WithMaxHeaders(1), WithMaxHeaderParams(1)} {
		p := NewParser(opt)
		if _, err := p.ParseSIP(raw); err == nil {
			t.Fatal("datagram ignored budget")
		}
		s := p.NewSIPStream()
		_, err := s.parseSIPStreamFull(raw)
		s.Close()
		if err == nil {
			t.Fatal("stream ignored budget")
		}
	}
}

func TestM2CustomMapFraming(t *testing.T) {
	p := NewParser(WithHeadersParsers(map[string]HeaderParser{}))
	raw := []byte("OPTIONS sip:example.com SIP/2.0\r\nContent-Length: 0\r\nl: 0\r\n\r\n")
	if _, err := p.ParseSIP(raw); !errors.Is(err, ErrDuplicateContentLength) {
		t.Fatalf("duplicate length with custom map: %v", err)
	}
	s := p.NewSIPStream()
	defer s.Close()
	if _, err := s.parseSIPStreamFull(raw); !errors.Is(err, ErrDuplicateContentLength) {
		t.Fatalf("duplicate length in stream with custom map: %v", err)
	}
}

func TestM2ParameterOnlyBudget(t *testing.T) {
	for _, header := range []string{"P-Charging-Vector: icid-value=a;foo=1;bar=2", "P-Charging-Function-Addresses: ccf=a;ecf=b;foo=c"} {
		raw := []byte("OPTIONS sip:example.com SIP/2.0\r\n" + header + "\r\nContent-Length: 0\r\n\r\n")
		if _, err := NewParser(WithMaxHeaderParams(2)).ParseSIP(raw); !errors.Is(err, ErrTooManyHeaderParams) {
			t.Fatalf("%s: %v", header, err)
		}
	}
}

func TestM2SerializerSyntax(t *testing.T) {
	r := NewResponse(200, "OK")
	r.SipVersion = "ſIP/2.0"
	if _, err := r.Marshal(); err == nil {
		t.Fatal("Unicode SIP token accepted")
	}
	req := NewRequest(OPTIONS, Uri{Host: "example.com", Headers: HeaderParams{{K: "Subject", V: "foo"}}})
	if _, err := req.Marshal(); err == nil {
		t.Fatal("Request-URI headers accepted")
	}
	req = NewRequest(OPTIONS, Uri{Host: "example.com"})
	req.AppendHeader(NewHeader("Via", "SIP/2.0/UDP first.example.com, SIP/2.0/TCP second.example.com"))
	if _, err := req.Marshal(); err != nil {
		t.Fatal(err)
	}
}

func TestM2LargerParameterBudget(t *testing.T) {
	var params strings.Builder
	for i := 0; i < 70; i++ {
		params.WriteString(";p")
		params.WriteString(strconv.Itoa(i))
		params.WriteString("=x")
	}
	for _, line := range []string{"From: <sip:a@example.com>" + params.String(), "P-Associated-URI: <sip:a@example.com>" + params.String(), "Via: SIP/2.0/UDP example.com" + params.String()} {
		raw := []byte("OPTIONS sip:example.com SIP/2.0\r\n" + line + "\r\nContent-Length: 0\r\n\r\n")
		if _, err := NewParser().ParseSIP(raw); !errors.Is(err, ErrTooManyHeaderParams) {
			t.Fatalf("default budget accepted %q: %v", line, err)
		}
		if _, err := NewParser(WithMaxHeaderParams(80)).ParseSIP(raw); err != nil {
			t.Fatalf("configured budget rejected %q: %v", line, err)
		}
	}
}

func TestM2ParameterSectionBudgets(t *testing.T) {
	raw := []byte("OPTIONS sip:a;b;c@example.com SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	if _, err := NewParser(WithMaxHeaderParams(1)).ParseSIP(raw); err != nil {
		t.Fatalf("user delimiters mistaken for params: %v", err)
	}
	raw = []byte("OPTIONS sip:example.com SIP/2.0\r\nFrom: <sip:a@example.com;foo=1;bar=2?x=3&y=4>;tag=t;custom=u\r\nContent-Length: 0\r\n\r\n")
	if _, err := NewParser(WithMaxHeaderParams(2)).ParseSIP(raw); err != nil {
		t.Fatalf("independent sections summed: %v", err)
	}
}

func TestM2RegistryConcurrency(t *testing.T) {
	const scheme = "m2-concurrent"
	parser := func(string) (Uri, error) { return Uri{Scheme: scheme, Host: "example.com"}, nil }
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				if err := RegisterURIParser(scheme, parser); err != nil {
					t.Error(err)
				}
				var uri Uri
				if err := ParseUri(scheme+":opaque", &uri); err != nil {
					t.Error(err)
				}
				if err := RegisterURIParser(scheme, nil); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
}

func TestM2NonParameterSemicolons(t *testing.T) {
	for _, header := range []string{"Subject: a;b;c", "User-Agent: Product/1 (a;b;c)"} {
		raw := []byte("OPTIONS sip:example.com SIP/2.0\r\n" + header + "\r\nContent-Length: 0\r\n\r\n")
		if _, err := NewParser(WithMaxHeaderParams(1)).ParseSIP(raw); err != nil {
			t.Fatalf("non-parameter text rejected: %v", err)
		}
	}
}

func TestM2SWSIsASCII(t *testing.T) {
	for _, header := range []string{
		"Via: \u00a0SIP/2.0/UDP example.com",
		"Via: SIP/2.0/UDP example.com:5060\u00a0",
		"From: \u00a0<sip:a@example.com>",
		"From: <sip:a@example.com>;\u00a0tag=x",
		"Session-Expires: \u00a090",
		"RAck: 1\u00a02 INVITE",
	} {
		raw := []byte("OPTIONS sip:example.com SIP/2.0\r\n" + header + "\r\nContent-Length: 0\r\n\r\n")
		if _, err := NewParser().ParseSIP(raw); err == nil {
			t.Errorf("Unicode whitespace accepted as SWS: %q", header)
		}
	}
	raw := []byte("OPTIONS sip:example.com SIP/2.0\r\nSubject: \u00a0text\u00a0\r\nFrom: \"\u00a0Alice\u00a0\" <sip:a@example.com>\r\nContent-Length: 0\r\n\r\n")
	m, err := NewParser().ParseSIP(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.GetHeaders("Subject")[0].Value() != "\u00a0text\u00a0" {
		t.Fatal("changed UTF-8 header data")
	}
	if m.From().DisplayName != "\u00a0Alice\u00a0" {
		t.Fatal("changed quoted UTF-8 display name")
	}
}

func TestM2SIPSlashesAreUserData(t *testing.T) {
	var uri Uri
	if err := ParseUri("sip://example.com", &uri); err == nil {
		t.Fatal("SIP authority slashes accepted without userinfo")
	}
	if err := ParseUri("sip://alice@example.com", &uri); err != nil {
		t.Fatal(err)
	}
	if uri.User != "//alice" || uri.HierarhicalSlashes {
		t.Fatalf("changed user identity: %+v", uri)
	}
	var other Uri
	if err := ParseUri("sip:alice@example.com", &other); err != nil {
		t.Fatal(err)
	}
	if uri.Equal(other) {
		t.Fatal("different case-sensitive users matched")
	}
}
