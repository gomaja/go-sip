package sip

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExplicitEmptyAndFlag(t *testing.T) {
	var p HeaderParams
	const wire = `foo="";flag`
	_, err := UnmarshalHeaderParams(wire, ';', 0, &p)
	require.NoError(t, err)
	require.Equal(t, map[string]string{"foo": "", "flag": ""}, p.Items())
	require.Equal(t, wire, p.Clone().ToString(';'))
	flags := HeaderParams{{"foo", ""}, {"flag", ""}}
	require.False(t, p.Equals(flags))
	require.False(t, flags.Equals(p))
	p.Add("Foo", "")
	require.True(t, p.Equals(flags))
	require.Equal(t, "foo;flag", p.ToString(';'))
	p.AddQuoted("foo", "")
	require.Equal(t, wire, p.ToString(';'))
	p.Add("foo", `""`)
	require.Equal(t, `foo="\"\"";flag`, p.ToString(';'))
	require.Equal(t, `""`, p.GetOr("foo", "missing"))
}

func TestChargingVectorConstructedParams(t *testing.T) {
	h := &PChargingVectorHeader{ICIDValue: "id"}
	h.Params.Add("orig-ioi", "origin")
	h.Params.AddQuoted("term-ioi", "")
	require.Equal(t, `icid-value=id;orig-ioi=origin;term-ioi=""`, h.Value())
	h.TermIOI = "peer"
	require.Equal(t, "icid-value=id;orig-ioi=origin;term-ioi=peer", h.Value())
}

func TestIMSParameterRoundTrip(t *testing.T) {
	for _, wire := range []string{
		`P-Access-Network-Info: WLAN;vendor="";network-provided`,
		`P-Charging-Vector: icid-value=id;orig-ioi="";term-ioi="";vendor="";flag`,
		`P-Charging-Vector: icid-value=id;orig-ioi="";term-ioi=abc;vendor="";flag`,
		`P-Charging-Vector: icid-value="";vendor="";flag`,
		`P-Charging-Function-Addresses: ccf=example.org;ecf="";vendor="";flag`,
		`P-Visited-Network-ID: example.org;vendor="";flag`,
		`Contact: <sip:a@example.org>;vendor="";flag`,
		`Via: SIP/2.0/UDP example.org;vendor="";rport`,
	} {
		t.Run(wire, func(t *testing.T) {
			h := parseExtensionLine(t, wire)
			clone := HeaderClone(h)
			require.Equal(t, wire, clone.String())
			again := parseExtensionLine(t, clone.String())
			require.Equal(t, h, again)
			var params HeaderParams
			switch v := again.(type) {
			case *PAccessNetworkInfoHeader:
				params = v.Values[0].Params
			case *PChargingVectorHeader:
				params = v.Params
			case *PChargingFunctionAddressesHeader:
				params = v.Values[0].Params
			case *PVisitedNetworkIDHeader:
				params = v.Values[0].Params
			case *ContactHeader:
				params = v.Params
			case *ViaHeader:
				params = v.Params
			}
			value, ok := params.Get("vendor")
			require.True(t, ok)
			require.Empty(t, value)
			require.True(t, params.HasValue("vendor"))
			flag := params[len(params)-1]
			require.False(t, flag.HasValue())
			require.True(t, params.Has(flag.K))
			if strings.Contains(wire, `orig-ioi=""`) {
				require.True(t, params.Has("orig-ioi"))
			}
			if strings.Contains(wire, `term-ioi=""`) {
				require.True(t, params.Has("term-ioi"))
			}
		})
	}
}

func FuzzParamQuoting(f *testing.F) {
	for _, s := range []string{"", "token", `a;"b\c`, `""`, "a,b", "[::1]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 2048 || strings.ContainsAny(s, "\x00\r\n") {
			return
		}
		wire := "x=" + QuoteString(s) + ";flag"
		var p, q HeaderParams
		if _, err := UnmarshalHeaderParams(wire, ';', 0, &p); err != nil {
			t.Fatal(err)
		}
		encoded := p.ToString(';')
		if encoded != wire {
			t.Fatalf("lost parameter form: %q", encoded)
		}
		if _, err := UnmarshalHeaderParams(encoded, ';', 0, &q); err != nil {
			t.Fatal(err)
		}
		if !p.Equals(q) || q.GetOr("x", "missing") != s {
			t.Fatalf("parameter changed: %q", encoded)
		}
	})
}
