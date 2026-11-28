package gosip

import (
	"testing"

	"github.com/gomaja/go-sip/sip"
	"github.com/icholy/digest"
)

// Challenge and credential values cross a trust boundary independently of the
// message parser. Rejected and accepted inputs must both remain safe to inspect.
func FuzzDigestChallengeAndCredentials(f *testing.F) {
	for _, seed := range []string{
		`Digest realm="test", nonce="n", algorithm=SHA-256, qop="auth"`,
		`Digest realm="test", nonce="n", algorithm=SHA-512-256, qop="auth-int"`,
		`Digest realm="test", realm="other", nonce="n"`,
		`Digest username="u", realm="test", nonce="n", uri="sip:peer@example.test", response="00", nc=ffffffff, qop=auth, cnonce="c"`,
		"Digest realm=bad\x00, nonce=n",
		"Digest realm=\"unterminated",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		request := sip.NewRequest(sip.BYE, sip.Uri{Host: "peer.example.test", UriParams: sip.HeaderParams{{K: "transport", V: "tcp"}}})
		request.SetBody([]byte("body"))
		response := sip.NewResponse(401, "Unauthorized")
		response.AppendHeader(sip.NewHeader("WWW-Authenticate", value))
		client := new(DigestClient)
		if _, err := client.Apply(request, response, DigestAuth{Username: "u", Password: "p"}); err == nil {
			header := request.GetHeader("Authorization")
			if header == nil {
				t.Fatal("successful authentication did not emit credentials")
			}
			credentials, err := digest.ParseCredentials(header.Value())
			if err != nil {
				t.Fatalf("generated invalid credentials: %v", err)
			}
			if credentials.URI != request.Recipient.String() {
				t.Fatal("generated credentials changed the wire URI")
			}
		}
		verifier, err := NewDigestVerifier(DigestVerifierConfig{Realm: "test"})
		if err != nil {
			t.Fatal(err)
		}
		request.RemoveHeader("Authorization")
		request.AppendHeader(sip.NewHeader("Authorization", value))
		_ = verifier.Verify(request, func(string) (string, bool) { return "p", true })
	})
}
