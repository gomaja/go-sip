package sip

import "testing"

type httpHeader map[string][]string

func (h httpHeader) Add(key, val string) {
	h[key] = append(h[key], val)
}

func (h httpHeader) Get(key string) string {
	v := h[key]
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

type header struct {
	key   string
	value string
}

type newStyleHeader []header

func (h *newStyleHeader) Add(key, val string) {
	*h = append(*h, header{key, val})
}

func (h newStyleHeader) Get(key string) string {
	for _, v := range h {
		if v.key == key {
			return v.value
		}
	}
	return ""
}

func BenchmarkSIPHeader(b *testing.B) {
	keys := []string{"Via", "Via", "Route", "Route", "Record-Route4", "Max-Forwards5", "Content6", "Content-Type7", "Contact8", "From10", "To11", "X-Custom-Header", "PAI"}

	b.ResetTimer()
	b.Run("httpAdd", func(b *testing.B) {
		// Be more relasti
		for i := 0; i < b.N; i++ {
			h := httpHeader{}
			for _, v := range keys {
				h.Add(v, v)
			}
		}
	})

	b.Run("httpGet", func(b *testing.B) {
		// Be more relasti
		h := httpHeader{}
		for _, v := range keys {
			h.Add(v, v)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			str := keys[i%len(keys)]
			if h.Get(str) == "" {
				b.Fatal("key empty")
			}
		}
	})

	b.Run("newAdd", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			h := newStyleHeader{}
			for _, v := range keys {
				h.Add(v, v)
			}
		}
	})

	b.Run("newAddOptimized", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			h := make(newStyleHeader, 0, 10)
			for _, v := range keys {
				h.Add(v, v)
			}
		}
	})

	b.Run("newGet", func(b *testing.B) {
		// Be more relasti
		h := newStyleHeader{}
		for _, v := range keys {
			h.Add(v, v)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			str := keys[i%len(keys)]
			if h.Get(str) == "" {
				b.Fatal("key empty")
			}
		}
	})

}

// Exercise the actual parser and validation registry as used by a sender.
func BenchmarkMarshalExtensions(b *testing.B) {
	req := NewRequest(OPTIONS, Uri{Host: "example.org"})
	p := HeadersParser(DefaultHeadersParser())
	for _, line := range []string{
		`P-Access-Network-Info: WLAN;local-time-zone="UTC";vendor="a;b";network-provided, IEEE-802.11;vendor=other`,
		`Feature-Caps: *;+g.example="foo,bar";+sip.example, *;+g.other`,
		`Supported: timer, 100rel`,
	} {
		h, err := p.ParseHeader(nil, []byte(line))
		if err != nil {
			b.Fatal(err)
		}
		req.AppendHeader(h[0])
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := req.Marshal(); err != nil {
			b.Fatal(err)
		}
	}
}
