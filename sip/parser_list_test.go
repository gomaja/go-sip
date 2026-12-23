package sip

import (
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
