package sip

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func routeListMessage(n int) []byte {
	return []byte("OPTIONS sip:x SIP/2.0\r\nRoute: " + strings.Repeat("<sip:x>,", n-1) + "<sip:x>\r\nContent-Length: 0\r\n\r\n")
}

func TestHeaderListBudgets(t *testing.T) {
	data := routeListMessage(4000)
	for _, p := range []*Parser{NewParser(), NewParser(WithMaxHeaderBytes(65535), WithMaxHeaders(3))} {
		_, err := p.ParseSIP(data)
		require.ErrorIs(t, err, ErrHeaderBudget)
		stream := p.NewSIPStream()
		defer stream.Close()
		require.ErrorIs(t, stream.ParseSIPStream(data, func(Message) { t.Fatal("oversized message delivered") }), ErrHeaderBudget)
		// Neither the overlong line nor the tail past the count cap should
		// allocate a URI or a header for each of the 4,000 entries.
		allocs := testing.AllocsPerRun(5, func() { _, _ = p.ParseSIP(data) })
		require.Less(t, allocs, 100.0)
	}
	p := NewParser(WithMaxHeaders(3))
	_, err := p.ParseSIP(routeListMessage(2))
	require.NoError(t, err)
	for _, line := range []string{"Route: <sip:x>,<sip:y>,<bad", "Via: SIP/2.0/TCP x,SIP/2.0/TCP y,broken", "Contact: <sip:x>,<sip:y>,<bad"} {
		_, err = p.ParseSIP([]byte("OPTIONS sip:x SIP/2.0\r\nX: 1\r\n" + line + "\r\n\r\n"))
		require.ErrorIs(t, err, ErrHeaderBudget)
	}
	p = NewParser(WithMaxHeaderBytes(16), WithHeadersParsers(map[string]HeaderParser{"x": func([]byte, string) (Header, error) { t.Fatal("parsed over-budget line"); return nil, nil }}))
	for _, line := range []string{"X: 123456789012345", "X: 1\r\n               2"} {
		_, err = p.ParseSIP([]byte("OPTIONS sip:x SIP/2.0\r\n" + line + "\r\n\r\n"))
		require.ErrorIs(t, err, ErrHeaderBudget)
	}
}

func BenchmarkRouteList(b *testing.B) {
	for _, n := range []int{1000, 2000, 4000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			data := routeListMessage(n)
			p := NewParser(WithMaxHeaders(n+1), WithMaxHeaderBytes(65535))
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := p.ParseSIP(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestAddressBracketContext(t *testing.T) {
	// RFC 3261 §§20.10, 25.1 and RFC 8217 §3. Quoted parameters are
	// independent of the addr-spec / name-addr choice.
	wire := []byte("OPTIONS sip:example.org SIP/2.0\r\nm: sip:a@[2001:db8::1];\r\n\tx=\"<one,two>\"\r\nl: 0\r\n\r\n")
	msg, err := NewParser().ParseSIP(wire)
	require.NoError(t, err)
	require.Equal(t, "<one,two>", msg.(*Request).Contact().Params.GetOr("x", ""))
	require.Equal(t, "[2001:db8::1]", msg.(*Request).Contact().Address.Host)
	stream := NewParser().NewSIPStream()
	defer stream.Close()
	var got []Message
	for _, b := range wire {
		err := stream.ParseSIPStream([]byte{b}, func(m Message) { got = append(got, m) })
		if !errors.Is(err, ErrParseSipPartial) {
			require.NoError(t, err)
		}
	}
	require.Len(t, got, 1)
	require.Equal(t, msg.(*Request).Contact(), got[0].(*Request).Contact())
}

func TestRouteNameAddrRequired(t *testing.T) {
	p := HeadersParser(DefaultHeadersParser())
	for _, name := range []string{"Route", "Record-Route", "Path", "Service-Route"} {
		for _, raw := range []string{"sip:a.example", `sip:a.example;x="<quoted>"`, "<sip:a.example>, sip:b.example", "<*>"} {
			_, err := p.ParseHeader(nil, []byte(name+": "+raw))
			require.Error(t, err, "%s accepted %s", name, raw)
		}
		_, err := p.ParseHeader(nil, []byte(name+`: "A, <B>" <sip:proxy.example;lr>`))
		require.NoError(t, err)
	}
	for _, name := range []string{"Refer-To", "r"} {
		_, err := p.ParseHeader(nil, []byte(name+": sip:a.example"))
		require.NoError(t, err)
	}
}

func TestFirstHeaderAfterMutations(t *testing.T) {
	var h headers
	h.CompactHeaders = true
	h.AppendHeader(NewHeader("V", "SIP/2.0/TCP first.example"))
	second := &ViaHeader{Host: "second.example"}
	h.AppendHeader(second)
	for range 200 {
		h.AppendHeader(NewHeader("X-Example", "value"))
	}
	require.Equal(t, "first.example", h.Via().Host)
	require.True(t, h.RemoveHeader("via"))
	require.Same(t, second, h.Via())
	h.PrependHeader(NewHeader("v", "SIP/2.0/TLS new.example"))
	h.AppendHeaderAfter(NewHeader("v", "SIP/2.0/TCP last.example"), "via")
	require.Equal(t, "new.example", h.Via().Host)
	h.ReplaceHeader(NewHeader("Via", "SIP/2.0/UDP replaced.example"))
	require.Equal(t, "replaced.example", h.Via().Host)
	require.True(t, h.CompactHeaders)
}

func TestParameterNamesAndOwnership(t *testing.T) {
	var u Uri
	require.Error(t, ParseUri("sip:example.org;transport=tcp;%54ransport=udp", &u))
	require.NoError(t, ParseUri("sip:example.org;transport=tcp?x=one&x=two", &u))
	require.Len(t, u.Headers, 2)
	params := HeaderParams{{K: "Tag", V: "old"}}
	_, err := UnmarshalHeaderParams(`TAG=overwritten;b="unfinished`, ';', 0, &params)
	require.Error(t, err)
	require.Equal(t, "old", params.GetOr("tag", ""))
	_, err = UnmarshalHeaderParams(`a=1;b="two;three";TAG=new;c=4`, ';', 0, &params)
	require.NoError(t, err)
	require.Equal(t, `Tag=new;a=1;b="two;three";c=4`, params.ToString(';'))
	params = append(params, HeaderKV{K: "TAG", V: "other"})
	params.Remove("tag")
	require.Equal(t, `a=1&b="two;three"&c=4`, params.ToString('&'))
	for _, host := range []string{"example.org.", "a-b.example", "192.0.2.1"} {
		require.NoError(t, ParseUri("sip:"+host, &u))
		require.NoError(t, parseViaHeader("SIP/2.0/TCP "+host, &ViaHeader{}))
	}
	for _, host := range []string{".", "a..b", "-a.org", "a-.org", "a.123", "300.1.1.1"} {
		require.Error(t, ParseUri("sip:"+host, &u))
		require.Error(t, parseViaHeader("SIP/2.0/TCP "+host, &ViaHeader{}))
	}
}

func TestWildcardContact(t *testing.T) {
	p := HeadersParser(DefaultHeadersParser())
	for _, value := range []string{"<*>", "*;expires=0", "*, <sip:a.example>", "<sip:a.example>, *", "*, *"} {
		_, err := p.ParseHeader(nil, []byte("m: "+value))
		require.Error(t, err, value)
	}
	r := NewRequest(REGISTER, Uri{Host: "example.org"})
	r.AppendHeader(NewHeader("m", "*"))
	require.Error(t, r.Validate())
	r.AppendHeader(NewHeader("Expires", "60"))
	require.Error(t, r.Validate())
	r.ReplaceHeader(NewHeader("Expires", "00"))
	require.NoError(t, r.Validate())
	wire, err := r.Marshal()
	require.NoError(t, err)
	parsed, err := ParseMessage(wire)
	require.NoError(t, err)
	require.True(t, parsed.(*Request).Contact().Address.Wildcard)
	r.Method = INVITE
	require.Error(t, r.Validate())
	r.Method = REGISTER
	r.PrependHeader(NewHeader("Contact", "<sip:a.example>"))
	require.Error(t, r.Validate())
	res := NewResponse(200, "OK")
	res.AppendHeader(&ContactHeader{Address: Uri{Wildcard: true}})
	require.Error(t, res.Validate())
}

func TestForwardedMinSEIsNotRejected(t *testing.T) {
	for _, code := range []int{180, 200, 400, 422, 486} {
		res := NewResponse(code, "Test")
		res.AppendHeader(NewHeader("Min-SE", "120"))
		_, err := res.Marshal()
		require.NoError(t, err, "peer response %d with Min-SE should be relayable", code)
	}
	parsed, err := ParseMessage([]byte("OPTIONS sip:b SIP/2.0\r\nMin-SE: 60\r\nContent-Length: 0\r\n\r\n"))
	require.NoError(t, err)
	require.EqualValues(t, 60, parsed.(*Request).MinSE().DeltaSeconds)
}

func TestValidationRegistryIsolation(t *testing.T) {
	for range 8 {
		t.Run("headers", func(t *testing.T) {
			t.Parallel()
			delete(DefaultHeadersParser(), "min-se")
			req := NewRequest(INVITE, Uri{Host: "example.org"})
			req.AppendHeader(NewHeader("Min-SE", "not-a-number"))
			_, err := req.Marshal()
			require.Error(t, err)
			req.ReplaceHeader(&MinSEHeader{DeltaSeconds: 90})
			_, err = req.Marshal()
			require.NoError(t, err)
		})
	}
}
