package gosip

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/icholy/digest"
)

func digestFixture(t *testing.T, config DigestVerifierConfig) (*DigestVerifier, *sip.Request, *sip.Response) {
	t.Helper()
	v, err := NewDigestVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	uri := sip.Uri{Scheme: "sip", User: "bob", Host: "example.com", Port: 5060, UriParams: sip.HeaderParams{{K: "transport", V: "tcp"}}}
	req := sip.NewRequest(sip.BYE, uri)
	req.SetBody([]byte("immutable body"))
	res := sip.NewResponseFromRequest(req, 401, "Unauthorized", nil)
	headers, err := v.Challenge(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range headers {
		res.AppendHeader(h)
	}
	return v, req, res
}

func TestDigestAlgorithmsAndIntegrity(t *testing.T) {
	for _, a := range []string{"SHA-512-256", "SHA-256", "MD5"} {
		for _, q := range []string{"auth", "auth-int"} {
			t.Run(a+"/"+q, func(t *testing.T) {
				v, req, res := digestFixture(t, DigestVerifierConfig{Realm: "realm", Algorithms: []string{a}, QOP: []string{q}, AllowMD5: a == "MD5"})
				d := &DigestClient{}
				stale, err := d.Apply(req, res, DigestAuth{Username: "alice", Password: "secret", AllowMD5: a == "MD5"})
				if stale || err != nil {
					t.Fatalf("apply stale=%v err=%v", stale, err)
				}
				c, err := digest.ParseCredentials(req.GetHeader("Authorization").Value())
				if err != nil {
					t.Fatal(err)
				}
				if c.URI != req.Recipient.String() || c.Algorithm != a || c.Nc != 1 || c.QOP != q {
					t.Fatalf("credentials: %+v", c)
				}
				lookup := func(user string) (string, bool) { return "secret", user == "alice" }
				if err := v.Verify(req, lookup); err != nil {
					t.Fatal(err)
				}
				if !errors.Is(v.Verify(req, lookup), ErrAuthReplay) {
					t.Fatal("replay accepted")
				}
				if _, err := d.Apply(req, res, DigestAuth{Username: "alice", Password: "secret", AllowMD5: a == "MD5"}); err != nil {
					t.Fatal(err)
				}
				if err := v.Verify(req, lookup); err != nil {
					t.Fatal(err)
				}
				if q == "auth-int" {
					if _, err := d.Apply(req, res, DigestAuth{Username: "alice", Password: "secret", AllowMD5: a == "MD5"}); err != nil {
						t.Fatal(err)
					}
					req.SetBody([]byte("tampered"))
					if !errors.Is(v.Verify(req, lookup), ErrAuthRejected) {
						t.Fatal("tampered body accepted")
					}
				}
			})
		}
	}
}

func TestDigestStrongestChallengeAndMD5Policy(t *testing.T) {
	_, req, res := digestFixture(t, DigestVerifierConfig{Realm: "realm", Algorithms: []string{"MD5", "SHA-256", "SHA-512-256"}, AllowMD5: true})
	d := &DigestClient{}
	if _, err := d.Apply(req, res, DigestAuth{Username: "alice", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	c, err := digest.ParseCredentials(req.GetHeader("Authorization").Value())
	if err != nil {
		t.Fatal(err)
	}
	if c.Algorithm != "SHA-512-256" {
		t.Fatalf("selected %s", c.Algorithm)
	}
	_, req, res = digestFixture(t, DigestVerifierConfig{Realm: "realm", Algorithms: []string{"MD5"}, AllowMD5: true})
	if _, err := d.Apply(req, res, DigestAuth{Username: "alice"}); !errors.Is(err, ErrAuthUnsupportedAlgorithm) {
		t.Fatalf("MD5 policy %v", err)
	}
	if _, err := d.Apply(req, res, DigestAuth{}); !errors.Is(err, ErrAuthMissingCredentials) {
		t.Fatalf("credentials %v", err)
	}
}

func TestDigestNonceCountConcurrent(t *testing.T) {
	v, req, res := digestFixture(t, DigestVerifierConfig{Realm: "realm"})
	d := &DigestClient{}
	var wg sync.WaitGroup
	counts := make(chan int, 64)
	for range 64 {
		wg.Go(func() {
			copyReq := req.Clone()
			if _, err := d.Apply(copyReq, res, DigestAuth{Username: "alice", Password: "secret"}); err != nil {
				t.Error(err)
				return
			}
			c, err := digest.ParseCredentials(copyReq.GetHeader("Authorization").Value())
			if err != nil {
				t.Error(err)
				return
			}
			counts <- c.Nc
		})
	}
	wg.Wait()
	close(counts)
	seen := map[int]bool{}
	for n := range counts {
		if seen[n] {
			t.Fatalf("duplicate count %d", n)
		}
		seen[n] = true
	}
	if len(seen) != 64 {
		t.Fatalf("counts %d", len(seen))
	}
	// Concurrent verification of the same signed request must have one winner.
	if _, err := d.Apply(req, res, DigestAuth{Username: "alice", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	outcomes := make(chan error, 2)
	for range 2 {
		wg.Go(func() { outcomes <- v.Verify(req, func(string) (string, bool) { return "secret", true }) })
	}
	wg.Wait()
	close(outcomes)
	successes := 0
	for err := range outcomes {
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrAuthReplay) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("verification winners %d", successes)
	}
}

func TestDigestVerifierExpiryBoundsAndTampering(t *testing.T) {
	now := time.Unix(1000, 0)
	v, req, res := digestFixture(t, DigestVerifierConfig{Realm: "realm", NonceTTL: time.Second, MaxNonces: 2, Now: func() time.Time { return now }})
	for range 5000 {
		if _, err := v.Challenge(false); err != nil {
			t.Fatal(err)
		}
	}
	if len(v.nonces) != 0 {
		t.Fatal("unauthenticated challenges allocated replay entries")
	}
	d := &DigestClient{}
	if _, err := d.Apply(req, res, DigestAuth{Username: "alice", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	lookup := func(string) (string, bool) { return "secret", true }
	badURI := req.Clone()
	auth := badURI.GetHeader("Authorization").Value()
	badURI.RemoveHeader("Authorization")
	badURI.AppendHeader(sip.NewHeader("Authorization", strings.Replace(auth, req.Recipient.String(), "sip:wrong@example.com", 1)))
	if !errors.Is(v.Verify(badURI, lookup), ErrAuthRejected) {
		t.Fatal("mismatched digest URI accepted")
	}
	bad := req.Clone()
	bad.Method = sip.INVITE
	if !errors.Is(v.Verify(bad, lookup), ErrAuthRejected) {
		t.Fatal("wrong method accepted")
	}
	bad = req.Clone()
	bad.Recipient.UriParams.Add("x", "y")
	if !errors.Is(v.Verify(bad, lookup), ErrAuthRejected) {
		t.Fatal("wrong URI accepted")
	}
	if !errors.Is(v.Verify(req, func(string) (string, bool) { return "bad", true }), ErrAuthRejected) {
		t.Fatal("bad password accepted")
	}
	if len(v.nonces) != 0 {
		t.Fatal("failed verification allocated replay state")
	}
	if err := v.Verify(req, lookup); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if !errors.Is(v.Verify(req, lookup), ErrAuthStaleNonce) {
		t.Fatal("expired nonce accepted")
	}
	if _, err := v.Challenge(true); err != nil {
		t.Fatal(err)
	}
}

func TestDigestMalformedChallenges(t *testing.T) {
	for _, s := range []string{"Digest realm=\"r\", nonce=\"n\", nonce=\"evil\"", "Digest realm=\"r\", nonce=\"n", "Digest realm=\"r\", nonce=\"n\"\r\n", "Digest realm=\"r\", nonce=\"\"", "Basic realm=\"r\"", "Digest realm=\"r\", nonce=n\x00", "Digest re\x01alm=\"r\", nonce=n", "Digest realm=\"r\", nonce=n\x7f"} {
		t.Run(fmt.Sprintf("%q", s), func(t *testing.T) {
			req := sip.NewRequest(sip.INVITE, sip.Uri{Host: "example.com"})
			res := sip.NewResponseFromRequest(req, 401, "Unauthorized", nil)
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", s))
			if _, err := (&DigestClient{}).Apply(req, res, DigestAuth{Username: "alice"}); !errors.Is(err, ErrAuthMalformedChallenge) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestDigestProxyAndStale(t *testing.T) {
	_, req, res := digestFixture(t, DigestVerifierConfig{Realm: "realm", Proxy: true})
	res.StatusCode = 407
	res.RemoveHeader("Proxy-Authenticate")
	v, err := NewDigestVerifier(DigestVerifierConfig{Realm: "realm", Proxy: true})
	if err != nil {
		t.Fatal(err)
	}
	hs, err := v.Challenge(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		res.AppendHeader(h)
	}
	stale, err := (&DigestClient{}).Apply(req, res, DigestAuth{Username: "alice", Password: "secret"})
	if !stale || err != nil {
		t.Fatalf("stale %v err %v", stale, err)
	}
	if req.GetHeader("Proxy-Authorization") == nil || req.GetHeader("Authorization") != nil {
		t.Fatal("wrong credential header")
	}
	if err := v.Verify(req, func(string) (string, bool) { return "secret", true }); err != nil {
		t.Fatal(err)
	}
}

func TestOutboundProxyPreservesDialogRoute(t *testing.T) {
	c := &Client{}
	if err := WithClientOutboundProxy(sip.Uri{Host: "proxy.example.com"})(c); err != nil {
		t.Fatal(err)
	}
	req := sip.NewRequest(sip.INVITE, sip.Uri{Host: "target.example.com"})
	c.applyOutboundProxy(req)
	c.applyOutboundProxy(req)
	if len(req.GetHeaders("Route")) != 1 || !req.Route().Address.UriParams.Has("lr") {
		t.Fatal("proxy route missing or duplicated")
	}
	req = sip.NewRequest(sip.BYE, sip.Uri{Host: "target.example.com"})
	req.AppendHeader(&sip.ToHeader{Params: sip.HeaderParams{{K: "tag", V: "remote"}}})
	req.AppendHeader(&sip.RouteHeader{Address: sip.Uri{Host: "dialog.example.com"}})
	c.applyOutboundProxy(req)
	if req.Route().Address.Host != "dialog.example.com" || len(req.GetHeaders("Route")) != 1 {
		t.Fatal("dialog route overwritten")
	}
}

func FuzzDigestChallengeValidation(f *testing.F) {
	f.Add("Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256, qop=\"auth\"")
	f.Fuzz(func(t *testing.T, s string) {
		req := sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "example.com"})
		res := sip.NewResponseFromRequest(req, 401, "Unauthorized", nil)
		res.AppendHeader(sip.NewHeader("WWW-Authenticate", s))
		_, _ = (&DigestClient{}).Apply(req, res, DigestAuth{Username: "user"})
	})
}

// The literal response was calculated independently with SHA-256 over the
// RFC 7616 §3.4.1 colon-separated inputs, rather than the signing implementation.
func TestDigestIndependentSHA256Vector(t *testing.T) {
	v, req, _ := digestFixture(t, DigestVerifierConfig{Realm: "realm", Algorithms: []string{"SHA-256"}, Now: func() time.Time { return time.Unix(1000, 0) }})
	// Independent HMAC vector with an all-zero test key, expiry 1001 and random bytes 00..0f.
	v.nonceKey = [32]byte{}
	const nonce = "000000e9103fda0002000102030405060708090a0b0c0d0e0f0a29857d615e57a8c9e9a08549054ba05ca5d1b54bb96168e95e1ead9f14ee3d"
	req.AppendHeader(sip.NewHeader("Authorization", `Digest Username="alice", Realm="realm", Nonce="`+nonce+`", URI="sip:bob@example.com:5060;transport=tcp", Algorithm=SHA-256, QOP=auth, NC=00000001, CNonce="fixedcnonce", Response="3d07c923256eda4184de920ccf3de70d82c46ef2e7fe7ebdb2bea4e122b8466f"`))
	if err := v.Verify(req, func(string) (string, bool) { return "secret", true }); err != nil {
		t.Fatal(err)
	}
}

func TestDigestUnsignedNonceCount(t *testing.T) {
	for _, nc := range []string{"7fffffff", "80000000", "ffffffff"} {
		value := `Digest username="alice", realm="r", nonce="n", uri="sip:x", response="x", qop=auth, cnonce="c", nc=` + nc
		c, err := parseDigestCredentials(value)
		if err != nil || fmt.Sprintf("%08x", c.Nc) != nc {
			t.Fatalf("nc=%s c=%+v err=%v", nc, c, err)
		}
	}
	for _, nc := range []string{"1", "000000000", "-0000001", "0000000g", "\"00000001\""} {
		if _, err := parseDigestCredentials(`Digest nc=` + nc); err == nil {
			t.Fatalf("accepted %s", nc)
		}
	}
}

func TestClientDigestRetryPolicy(t *testing.T) {
	for _, eventuallySuccess := range []bool{false, true} {
		t.Run(fmt.Sprint(eventuallySuccess), func(t *testing.T) {
			v, req, challenge := digestFixture(t, DigestVerifierConfig{Realm: "realm"})
			ua, err := NewUA()
			if err != nil {
				t.Fatal(err)
			}
			defer testClose(t, ua)
			c, err := NewClient(ua)
			if err != nil {
				t.Fatal(err)
			}
			if err := clientRequestBuildReq(c, req); err != nil {
				t.Fatal(err)
			}
			attempts := 0
			c.TxRequester = &siptest.ClientTxRequester{OnRequest: func(sent *sip.Request) *sip.Response {
				attempts++
				if err := v.Verify(sent, func(string) (string, bool) { return "secret", true }); err != nil {
					t.Error(err)
				}
				if eventuallySuccess && attempts == 4 {
					return sip.NewResponseFromRequest(sent, 200, "OK", nil)
				}
				res := sip.NewResponseFromRequest(sent, 401, "Unauthorized", nil)
				hs, err := v.Challenge(eventuallySuccess)
				if err != nil {
					t.Error(err)
				}
				for _, h := range hs {
					res.AppendHeader(h)
				}
				return res
			}}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			res, err := c.DoDigestAuth(ctx, req, challenge, DigestAuth{Username: "alice", Password: "secret"})
			if eventuallySuccess {
				if err != nil || res.StatusCode != 200 || attempts != 4 {
					t.Fatalf("result=%v err=%v attempts=%d", res, err, attempts)
				}
			} else if !errors.Is(err, ErrAuthRetriesExhausted) || attempts != maxAuthAttempts {
				t.Fatalf("err=%v attempts=%d", err, attempts)
			}
		})
	}
}

func TestDigestAuthenticatedReplayCapacity(t *testing.T) {
	now := time.Unix(1000, 0)
	config := DigestVerifierConfig{Realm: "realm", MaxNonces: 1, NonceTTL: time.Second, Now: func() time.Time { return now }}
	v, req, res := digestFixture(t, config)
	lookup := func(string) (string, bool) { return "secret", true }
	auth := DigestAuth{Username: "alice", Password: "secret"}
	client := &DigestClient{}
	if _, err := client.Apply(req, res, auth); err != nil {
		t.Fatal(err)
	}
	other, err := NewDigestVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Verify(req, lookup); !errors.Is(err, ErrAuthStaleNonce) {
		t.Fatalf("foreign nonce: %v", err)
	}
	creds, err := digest.ParseCredentials(req.GetHeader("Authorization").Value())
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, 16, 18, len(creds.Nonce) - 1} {
		raw := []byte(creds.Nonce)
		if raw[offset] == '0' {
			raw[offset] = '1'
		} else {
			raw[offset] = '0'
		}
		if _, err := v.verifyNonce(string(raw), creds.Algorithm); !errors.Is(err, ErrAuthStaleNonce) {
			t.Fatalf("accepted modified nonce at %d: %v", offset, err)
		}
	}
	bad := req.Clone()
	creds.Algorithm = "SHA-256"
	bad.ReplaceHeader(sip.NewHeader("Authorization", creds.String()))
	if err := v.Verify(bad, func(string) (string, bool) { t.Fatal("algorithm mismatch reached lookup"); return "", false }); !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("algorithm mismatch: %v", err)
	}
	if err := v.Verify(req, lookup); err != nil {
		t.Fatal(err)
	}
	challenge := func(stale bool) *sip.Request {
		headers, err := v.Challenge(stale)
		if err != nil {
			t.Fatal(err)
		}
		res := sip.NewResponseFromRequest(req, 401, "Unauthorized", nil)
		for _, h := range headers {
			res.AppendHeader(h)
		}
		next := req.Clone()
		got, err := client.Apply(next, res, auth)
		if err != nil || got != stale {
			t.Fatalf("stale=%v err=%v", got, err)
		}
		return next
	}
	now = now.Add(time.Millisecond)
	err = v.Verify(challenge(false), lookup)
	if !errors.Is(err, ErrAuthStaleNonce) {
		t.Fatalf("full table: %v", err)
	}
	fresh := challenge(errors.Is(err, ErrAuthStaleNonce))
	if err := v.Verify(req, lookup); !errors.Is(err, ErrAuthReplay) {
		t.Fatalf("evicted live entry: %v", err)
	}
	if _, err := client.Apply(req, res, auth); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(req, lookup); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second - time.Millisecond)
	if err := v.Verify(fresh, lookup); err != nil {
		t.Fatal(err)
	}
}

func TestDigestChallengeRejectsOverflowingExpiry(t *testing.T) {
	v, err := NewDigestVerifier(DigestVerifierConfig{
		Realm:    "realm",
		NonceTTL: time.Hour,
		Now:      func() time.Time { return time.Date(2263, 1, 1, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Challenge(false); !errors.Is(err, ErrAuthMalformedChallenge) {
		t.Fatalf("overflowing expiry: got %v, want ErrAuthMalformedChallenge", err)
	}
}
