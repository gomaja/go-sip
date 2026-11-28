package sip

import (
	"reflect"
	"testing"
)

func TestMessageCloneScalarHeadersIndependent(t *testing.T) {
	for _, response := range []bool{false, true} {
		t.Run(map[bool]string{false: "request", true: "response"}[response], func(t *testing.T) {
			callID := CallIDHeader("original")
			max := MaxForwardsHeader(70)
			length := ContentLengthHeader(12)
			content := ContentTypeHeader("application/sdp")
			expires := ExpiresHeader(100)
			hs := []Header{&callID, &max, &length, &content, &expires, NewHeader("X-Test", "original")}
			var original, cloned interface{ GetHeader(string) Header }
			if response {
				r := NewResponse(200, "OK")
				original = r
				for _, h := range hs {
					r.AppendHeader(h)
				}
				cloned = r.Clone()
			} else {
				r := NewRequest(OPTIONS, Uri{Host: "example.com"})
				original = r
				for _, h := range hs {
					r.AppendHeader(h)
				}
				cloned = r.Clone()
			}
			for _, h := range hs {
				before := h.Value()
				c := cloned.GetHeader(h.Name())
				reflect.ValueOf(c).Elem().SetZero()
				if got := original.GetHeader(h.Name()).Value(); got != before {
					t.Errorf("%s clone mutated original: got %q want %q", h.Name(), got, before)
				}
			}
		})
	}
}

func TestDefaultHeadersParserIndependent(t *testing.T) {
	first := DefaultHeadersParser()
	delete(first, "via")
	if DefaultHeadersParser()["via"] == nil {
		t.Fatal("default parsers share mutable map")
	}
}

func TestParserCopiesCallerHeaderMap(t *testing.T) {
	m := DefaultHeadersParser()
	p := NewParser(WithHeadersParsers(m))
	delete(m, "via")
	if p.headersParsers["via"] == nil {
		t.Fatal("parser aliases caller map")
	}
	m = DefaultHeadersParser()
	opt := WithHeadersParsers(m)
	a, b := NewParser(opt), NewParser(opt)
	delete(a.headersParsers, "via")
	if b.headersParsers["via"] == nil {
		t.Fatal("parsers created with one option share map")
	}
}

func TestHeaderCloneScalarHeadersIndependent(t *testing.T) {
	callID := CallIDHeader("call-id")
	max := MaxForwardsHeader(70)
	length := ContentLengthHeader(12)
	content := ContentTypeHeader("text/plain")
	expires := ExpiresHeader(100)
	for _, h := range []Header{&callID, &max, &length, &content, &expires, NewHeader("X-Test", "original")} {
		before := h.Value()
		c := HeaderClone(h)
		reflect.ValueOf(c).Elem().SetZero()
		if h.Value() != before {
			t.Errorf("%s clone aliases original", h.Name())
		}
	}
}
