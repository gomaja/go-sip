package sip

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every archived fixture has an explicit parser-layer expectation. RFC 4475
// §3.3 application semantics are deliberately distinct from wire syntax.
func TestTorture(t *testing.T) {
	valid := map[string]string{
		"wsinv": "3.1.1.1", "esc01": "3.1.1.3", "escnull": "3.1.1.4", "esc02": "3.1.1.5", "lwsdisp": "3.1.1.6", "longreq": "3.1.1.7", "dblreq": "3.1.1.8", "semiuri": "3.1.1.9", "transports": "3.1.1.10", "mpart01": "3.1.1.11", "unreason": "3.1.1.12", "noreason": "3.1.1.13",
	}
	invalid := map[string]string{
		// RFC 4475 §3.1.1.2 allows quoted-pair NUL; this strict security
		// profile rejects raw NUL bytes even when preceded by a backslash.
		"intmeth":  "3.1.1.2 (strict NUL security policy)",
		"badinv01": "3.1.2.1", "clerr": "3.1.2.2", "ncl": "3.1.2.3", "scalar02": "3.1.2.4", "scalarlg": "3.1.2.5", "quotbal": "3.1.2.6", "ltgtruri": "3.1.2.7", "lwsruri": "3.1.2.8", "lwsstart": "3.1.2.9", "trws": "3.1.2.10", "escruri": "3.1.2.11", "baddate": "3.1.2.12", "regbadct": "3.1.2.13", "badaspec": "3.1.2.14", "baddn": "3.1.2.15", "badvers": "3.1.2.16", "bigcode": "3.1.2.19", "mcl01": "3.3.9", "test": "non-RFC truncated start line",
	}
	semantic := map[string]string{
		"mismatch01": "3.1.2.17 CSeq mismatch", "mismatch02": "3.1.2.18 unknown method/CSeq mismatch", "badbranch": "3.2.1 missing transaction identifier", "insuf": "3.3.1 required fields missing", "unkscm": "3.3.2 unknown URI scheme", "novelsc": "3.3.3 atypical URI scheme", "unksm2": "3.3.4 unknown address schemes", "bext01": "3.3.5 unsupported required extension", "invut": "3.3.6 unknown content type", "regaut01": "3.3.7 unknown authentication", "multi01": "3.3.8 duplicate single-value fields", "bcast": "3.3.10 broadcast Via", "zeromf": "3.3.11 exhausted hop count", "cparam01": "3.3.12 unknown Contact parameter", "cparam02": "3.3.13 unknown URI parameter", "regescrt": "3.3.14 escaped registration URI headers", "sdp01": "3.3.15 unacceptable offering", "inv2543": "3.4.1 backward-compatible syntax",
	}
	for _, dir := range []string{"valid", "invalid"} {
		files, err := filepath.Glob("testdata/torture/" + dir + "/*.dat")
		require.NoError(t, err)
		for _, file := range files {
			name := strings.TrimSuffix(filepath.Base(file), ".dat")
			t.Run(name, func(t *testing.T) {
				data, err := os.ReadFile(file)
				require.NoError(t, err)
				// The archived baddn fixture lost its final empty line. Restore
				// framing so §3.1.2.15 exercises the invalid display name.
				if name == "baddn" {
					data = append(data, '\r', '\n')
				}
				msg, err := NewParser().ParseSIP(data)
				if section, ok := invalid[name]; ok {
					require.Error(t, err, "RFC 4475 §%s", section)
					if name == "baddn" {
						require.False(t, errors.Is(err, ErrParseEOF), "must reject display-name grammar, not truncated framing")
					}
					return
				}
				section, ok := valid[name]
				if !ok {
					section, ok = semantic[name]
				}
				require.True(t, ok, "fixture missing RFC classification")
				require.NoError(t, err, "RFC 4475 §%s: parser must preserve syntax for higher layers", section)
				require.NotNil(t, msg)
				if _, higher := semantic[name]; higher {
					assertTortureSemantics(t, name, msg)
				}
			})
		}
	}
}

func assertTortureSemantics(t *testing.T, name string, msg Message) {
	t.Helper()
	req, request := msg.(*Request)
	switch name {
	case "mismatch01", "mismatch02":
		require.NotEqual(t, req.Method, req.CSeq().MethodName)
	case "zeromf":
		require.Zero(t, int(*req.MaxForwards()))
	case "unkscm":
		require.Equal(t, "nobodyknowsthisscheme", req.Recipient.Scheme)
	case "novelsc":
		require.Equal(t, "soap.beep", req.Recipient.Scheme)
	case "unksm2":
		require.Equal(t, "isbn", msg.To().Address.Scheme)
	case "bcast":
		require.Len(t, msg.GetHeaders("Via"), 2)
		require.Contains(t, msg.GetHeaders("Via")[1].Value(), "255.255.255.255")
	case "multi01":
		require.Len(t, msg.GetHeaders("Call-ID"), 2)
		require.Len(t, msg.GetHeaders("CSeq"), 2)
	case "insuf":
		require.Nil(t, msg.To())
		require.Nil(t, msg.From())
	case "badbranch":
		require.Equal(t, "z9hG4bK", msg.Via().Params.GetOr("branch", ""))
	case "cparam01":
		require.True(t, req.Contact().Params.Has("unknownparam"))
	case "cparam02":
		require.True(t, req.Contact().Address.UriParams.Has("unknownparam"))
	case "inv2543":
		require.False(t, msg.From().Params.Has("tag"))
	default:
		require.True(t, request)
	}
}
