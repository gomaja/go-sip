package gosip

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/icholy/digest"
	"github.com/stretchr/testify/require"
)

func TestDigestNonceLRU(t *testing.T) {
	var d DigestClient
	req := sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "example.com"})
	apply := func(i int) int {
		res := sip.NewResponse(401, "Unauthorized")
		res.AppendHeader(sip.NewHeader("WWW-Authenticate", fmt.Sprintf(`Digest realm="one", nonce="n%d", algorithm=SHA-256, qop="auth"`, i)))
		_, err := d.Apply(req, res, DigestAuth{Username: "user", Password: "secret"})
		require.NoError(t, err)
		c, err := digest.ParseCredentials(req.GetHeader("Authorization").Value())
		require.NoError(t, err)
		return c.Nc
	}
	for i := range 4096 {
		require.Equal(t, 1, apply(i))
	}
	require.Equal(t, 2, apply(0))
	require.Equal(t, 1, apply(4096))
	require.LessOrEqual(t, len(d.counts), 4096)
	require.Equal(t, 3, apply(0))
	require.Equal(t, 1, apply(1))
}

func TestDigestMultipleRealms(t *testing.T) {
	for _, proxy := range []bool{false, true} {
		name, authenticate := "Authorization", "WWW-Authenticate"
		if proxy {
			name, authenticate = "Proxy-Authorization", "Proxy-Authenticate"
		}
		t.Run(name, func(t *testing.T) {
			v1, req, a := digestFixture(t, DigestVerifierConfig{Realm: "first", Proxy: proxy})
			v2, _, b := digestFixture(t, DigestVerifierConfig{Realm: "second", Proxy: proxy})
			if proxy {
				a.StatusCode = 407
				b.StatusCode = 407
			}
			auth := DigestAuth{Username: "user", Password: "secret"}
			lookup := func(string) (string, bool) { return "secret", true }
			var d DigestClient
			for _, res := range []*sip.Response{a, b, a} {
				_, err := d.Apply(req, res, auth)
				require.NoError(t, err)
			}
			require.Equal(t, 2, len(req.GetHeaders(name)))
			require.NoError(t, v1.Verify(req, lookup))
			require.NoError(t, v2.Verify(req, lookup))
			for _, h := range b.GetHeaders(authenticate) {
				a.AppendHeader(h)
			}
			for req.RemoveHeader(name) {
			}
			_, err := d.Apply(req, a, auth)
			require.NoError(t, err)
			require.Equal(t, 2, len(req.GetHeaders(name)))
			require.NoError(t, v1.Verify(req, lookup))
			require.NoError(t, v2.Verify(req, lookup))
			req.AppendHeader(sip.HeaderClone(req.GetHeader(name)))
			require.ErrorIs(t, v1.Verify(req, lookup), ErrAuthRejected)
		})
	}
}

func TestStatelessDigestChallenge(t *testing.T) {
	for _, proxy := range []bool{false, true} {
		code := 401
		if proxy {
			code = 407
		}
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			v, err := NewDigestVerifier(DigestVerifierConfig{Realm: "test", Proxy: proxy})
			require.NoError(t, err)
			srv := newLifecycleServer(t, WithStatelessDigest(v, func(user string) (string, bool) { return "secret", user == "alice" }))
			var created, handled atomic.Int32
			srv.tx.SetServerResponseHook(func(req *sip.Request, tx *sip.ServerTx) (func(*sip.Response) error, error) {
				if tx != nil {
					created.Add(1)
				}
				return srv.newResponseHook(req, tx)
			})
			srv.UseResponse(func(_ context.Context, _ *sip.Request, res *sip.Response) error {
				res.AppendHeader(sip.NewHeader("X-Checked", "yes"))
				return nil
			})
			srv.OnOptions(func(_ context.Context, req *sip.Request, tx sip.ServerTransaction) error {
				handled.Add(1)
				return tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
			})
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
			listener, err := net.ListenUDP("udp4", addr)
			require.NoError(t, err)
			done := make(chan error, 1)
			go func() { done <- srv.ServeUDP(listener) }()
			defer func() { testClose(t, listener); require.NoError(t, <-done) }()
			peer, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
			require.NoError(t, err)
			defer testClose(t, peer)
			require.NoError(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
			req := createSimpleRequest(sip.OPTIONS, sip.Uri{Host: "127.0.0.1", Port: peer.LocalAddr().(*net.UDPAddr).Port}, sip.Uri{Host: "example.com"}, "UDP")
			req.From().Params.Add("tag", "one")
			exchange := func() *sip.Response {
				data, err := req.Marshal()
				require.NoError(t, err)
				_, err = peer.Write(data)
				require.NoError(t, err)
				buf := make([]byte, 4096)
				n, err := peer.Read(buf)
				require.NoError(t, err)
				m, err := sip.ParseMessage(buf[:n])
				require.NoError(t, err)
				r := m.(*sip.Response)
				require.NotNil(t, r.GetHeader("X-Checked"))
				return r
			}
			res := exchange()
			require.Equal(t, code, res.StatusCode)
			tag := res.To().Params.GetOr("tag", "")
			require.NotEmpty(t, tag)
			require.Equal(t, tag, exchange().To().Params.GetOr("tag", ""))
			require.Zero(t, created.Load())
			require.Zero(t, handled.Load())
			req.Via().Params.Add("branch", sip.GenerateBranch())
			req.CSeq().SeqNo++
			_, err = new(DigestClient).Apply(req, res, DigestAuth{Username: "alice", Password: "secret"})
			require.NoError(t, err)
			require.Equal(t, 200, exchange().StatusCode)
			require.Equal(t, 200, exchange().StatusCode)
			require.Equal(t, int32(1), created.Load())
			require.Equal(t, int32(1), handled.Load())
		})
	}
}

func TestDigestOtherRealmIndependentPolicy(t *testing.T) {
	v, req, res := digestFixture(t, DigestVerifierConfig{Realm: "here"})
	req.AppendHeader(sip.NewHeader("Authorization", `Digest username="user", realm="other", nonce="old", uri="sip:service.invalid", response="00000000000000000000000000000000", algorithm=MD5`))
	untouched := []string{
		`Digest username="other", realm="here", nonce="a", algorithm=SHA-256, qop=auth, nc=00000003, cnonce="c"`,
		`Digest username="user", realm="legacy", nonce="b", algorithm=MD5, qop=auth, nc=00000003, cnonce="c"`,
		`Digest username="user", realm="no-qop", nonce="c", algorithm=SHA-256`,
		"Bearer opaque",
	}
	for _, value := range untouched {
		req.AppendHeader(sip.NewHeader("Proxy-Authorization", value))
	}
	_, err := new(DigestClient).Apply(req, res, DigestAuth{Username: "user", Password: "secret"})
	require.NoError(t, err)
	require.Equal(t, 2, len(req.GetHeaders("Authorization")))
	retained := req.GetHeaders("Proxy-Authorization")
	require.Len(t, retained, len(untouched))
	for i, value := range untouched {
		require.Equal(t, value, retained[i].Value())
	}
	require.NoError(t, v.Verify(req, func(string) (string, bool) { return "secret", true }))
}

func TestDigestMultiHopRetainedCredentialsIncrementNC(t *testing.T) {
	for _, secondProxy := range []bool{true, false} {
		name := "proxy+UAS"
		if secondProxy {
			name = "proxy+proxy"
		}
		t.Run(name, func(t *testing.T) {
			first, req, a := digestFixture(t, DigestVerifierConfig{Realm: "edge", Proxy: true, QOP: []string{"auth-int"}})
			second, _, b := digestFixture(t, DigestVerifierConfig{Realm: "inner", Proxy: secondProxy})
			a.StatusCode = 407
			if secondProxy {
				b.StatusCode = 407
			}
			req.AppendHeader(&sip.RouteHeader{Address: sip.Uri{Host: "edge.invalid", Port: 5060}})
			auth := DigestAuth{Username: "user", Password: "secret"}
			lookup := func(user string) (string, bool) { return auth.Password, user == auth.Username }
			var d DigestClient
			for i, challenge := range []*sip.Response{a, b, a} {
				req.SetBody(fmt.Appendf(nil, "attempt %d", i+1))
				_, err := d.Apply(req, challenge, auth)
				require.NoError(t, err)
				// The first proxy checks every retry before forwarding it.
				require.NoError(t, first.Verify(req, lookup))
				want := map[string]int{"edge": i + 1}
				if i > 0 {
					require.NoError(t, second.Verify(req, lookup))
					want["inner"] = i
				}
				counts := make(map[string]int)
				for _, header := range []string{"Proxy-Authorization", "Authorization"} {
					for _, h := range req.GetHeaders(header) {
						c, err := digest.ParseCredentials(h.Value())
						require.NoError(t, err)
						counts[c.Realm] = c.Nc
					}
				}
				require.Equal(t, want, counts)
			}
		})
	}
}
