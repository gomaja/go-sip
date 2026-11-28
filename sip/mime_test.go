package sip

import (
	"bytes"
	"mime"
	"net/textproto"
	"strings"
	"testing"
)

func TestMultipartRoundTripAndBudgets(t *testing.T) {
	m := &MultipartBody{MediaType: "multipart/mixed", Boundary: "example-boundary", Parts: []MIMEPart{{Headers: textproto.MIMEHeader{"Content-Type": {"application/sdp"}, "Content-ID": {"<part@example.com>"}}, Body: []byte("v=0\r\n")}, {Headers: textproto.MIMEHeader{"Content-Type": {"text/plain"}}, Body: []byte("hello")}}}
	ct, wire, err := MarshalMultipart(m)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseMultipart(ct, wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Parts) != 2 || !bytes.Equal(parsed.Parts[0].Body, m.Parts[0].Body) {
		t.Fatal("multipart round trip")
	}
	if _, err := ParseMultipart(ct, wire, WithMultipartMaxParts(1)); err == nil {
		t.Fatal("parts budget bypass")
	}
	if _, err := ParseMultipart(ct, wire, WithMultipartMaxBytes(len(wire)-1)); err == nil {
		t.Fatal("bytes budget bypass")
	}
	if _, _, err := MarshalMultipart(m, WithMultipartMaxBytes(len(wire)-1)); err == nil {
		t.Fatal("marshal bytes budget bypass")
	}
	nested := &MultipartBody{MediaType: "multipart/mixed", Boundary: "outer", Parts: []MIMEPart{{Multipart: m}}}
	nct, nwire, err := MarshalMultipart(nested)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMultipart(nct, nwire, WithMultipartMaxDepth(1)); err == nil {
		t.Fatal("depth budget bypass")
	}
	if _, _, err := MarshalMultipart(nested, WithMultipartMaxDepth(1)); err == nil {
		t.Fatal("marshal depth budget bypass")
	}
	m.Parts[0].Headers.Set("X-Test", "ok\r\nInjected: yes")
	if _, _, err := MarshalMultipart(m); err == nil {
		t.Fatal("header injection accepted")
	}
}

func TestMultipartRejectBoundaryCollisions(t *testing.T) {
	for _, body := range []string{"--fixed\r\nevil", "first\r\n--fixed\r\nContent-Type: text/plain\r\n\r\nsecond", "x\n--fixed-suffix"} {
		m := &MultipartBody{Boundary: "fixed", Parts: []MIMEPart{{Body: []byte(body)}}}
		if _, _, err := MarshalMultipart(m, WithMultipartMaxParts(1)); err == nil {
			t.Fatalf("accepted delimiter prefix %q", body)
		}
	}
	nested := &MultipartBody{Boundary: "fixed", Parts: []MIMEPart{{Multipart: &MultipartBody{Boundary: "fixed", Parts: []MIMEPart{{Body: []byte("x")}}}}}}
	if _, _, err := MarshalMultipart(nested); err == nil {
		t.Fatal("accepted equal ancestor boundary")
	}
}

func TestMultipartBoundaryAndEmptyGrammar(t *testing.T) {
	for _, boundary := range []string{"", strings.Repeat("x", 71), "unicode-π", "trailing "} {
		ct := mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": boundary})
		if _, err := ParseMultipart(ct, []byte("--"+boundary+"--\r\n")); err == nil {
			t.Errorf("accepted boundary %q", boundary)
		}
	}
	if _, err := ParseMultipart("multipart/mixed;boundary=fixed", []byte("--fixed--\r\n")); err == nil {
		t.Fatal("accepted no parts")
	}
	if _, _, err := MarshalMultipart(&MultipartBody{}); err == nil {
		t.Fatal("marshaled no parts")
	}
}

func TestMultipartExactBudgetsAndOwnership(t *testing.T) {
	m := &MultipartBody{Boundary: "fixed", Parts: []MIMEPart{{Headers: textproto.MIMEHeader{"Content-Type": {"text/plain"}}, Body: []byte("hello")}}}
	ct, wire, err := MarshalMultipart(m, WithMultipartMaxParts(1), WithMultipartMaxDepth(1))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseMultipart(ct, wire, WithMultipartMaxParts(1), WithMultipartMaxDepth(1), WithMultipartMaxBytes(len(wire)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := MarshalMultipart(m, WithMultipartMaxBytes(len(wire))); err != nil {
		t.Fatal(err)
	}
	for i := range wire {
		wire[i] = 0
	}
	if string(parsed.Parts[0].Body) != "hello" {
		t.Fatal("parsed body aliases input")
	}
	nested := &MultipartBody{Boundary: "outer", Parts: []MIMEPart{{Multipart: m}}}
	nct, nwire, err := MarshalMultipart(nested, WithMultipartMaxParts(2), WithMultipartMaxDepth(2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMultipart(nct, nwire, WithMultipartMaxParts(2), WithMultipartMaxDepth(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMultipart(nct, nwire, WithMultipartMaxParts(1)); err == nil {
		t.Fatal("nested count escaped root budget")
	}
	if _, _, err := MarshalMultipart(nested, WithMultipartMaxParts(1)); err == nil {
		t.Fatal("marshal nested count escaped root budget")
	}
	for _, opt := range []MultipartOption{WithMultipartMaxParts(0), WithMultipartMaxDepth(-1), WithMultipartMaxBytes(0)} {
		if _, err := ParseMultipart(ct, nil, opt); err == nil {
			t.Fatal("accepted invalid parser limits")
		}
		if _, _, err := MarshalMultipart(m, opt); err == nil {
			t.Fatal("accepted invalid marshal limits")
		}
	}
}
