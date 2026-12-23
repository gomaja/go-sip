package gosip

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/require"
)

func TestProxyCancelFailureLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		var log bytes.Buffer
		w.proxy.Client.log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
		w.invite.Recipient.Password = "synthetic-marker"
		w.cancelWrite = func() error { return errors.New(w.invite.Recipient.String()) }
		w.send(w.invite)
		invite := w.downstream(t, sip.INVITE)
		w.send(sip.NewResponseFromRequest(invite, 180, "Ringing", nil))
		w.upstream(t, sip.INVITE, 180)
		w.send(sip.NewCancelRequest(w.invite))
		w.upstream(t, sip.CANCEL, 200)
		w.send(sip.NewResponseFromRequest(invite, 487, "Request Terminated", nil))
		w.upstream(t, sip.INVITE, 487)
		require.False(t, strings.Contains(log.String(), "synthetic-marker"), "CANCEL error exposed URI data")
		require.Contains(t, log.String(), "transport=true")
	})
}

func TestProxyUnmatchedCancelResponseFilter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		w.send(sip.NewCancelRequest(w.invite))
		cancel := w.downstream(t, sip.CANCEL)
		final := sip.NewResponseFromRequest(cancel, 200, "OK", []byte("response body"))
		for _, tc := range []struct {
			name   string
			change func(*sip.Response)
		}{
			{"trying", func(r *sip.Response) { r.StatusCode = 100 }},
			{"stray INVITE success", func(r *sip.Response) { r.CSeq().MethodName = sip.INVITE }},
			{"unrelated method", func(r *sip.Response) { r.CSeq().MethodName = sip.OPTIONS }},
			{"foreign host", func(r *sip.Response) { r.Via().Host = "other.example" }},
			{"foreign port", func(r *sip.Response) { r.Via().Port++ }},
			{"invalid cookie", func(r *sip.Response) { r.Via().Params.Add("branch", "invalid") }},
			{"unrelated branch", func(r *sip.Response) { r.Via().Params.Add("branch", sip.GenerateBranch()) }},
			{"missing return path", func(r *sip.Response) { r.Via().Params.Remove("sip-rpath") }},
			{"malformed next Via", func(r *sip.Response) { r.GetHeaders("Via")[1].(*sip.ViaHeader).ProtocolVersion = "1.0" }},
			{"redirected rport", func(r *sip.Response) { r.GetHeaders("Via")[1].(*sip.ViaHeader).Params.Add("rport", "5070") }},
			{"no next hop", func(r *sip.Response) {
				own := r.Via()
				r.RemoveHeader("Via")
				r.RemoveHeader("Via")
				r.AppendHeader(own)
			}},
			{"changed next hop", func(r *sip.Response) {
				r.GetHeaders("Via")[1].(*sip.ViaHeader).Params.Add("branch", sip.GenerateBranch())
			}},
		} {
			r := final.Clone()
			tc.change(r)
			w.send(r)
			require.Empty(t, w.caller, tc.name)
			require.Empty(t, w.callee, tc.name)
		}
		// An omitted port on UDP is equivalent to our advertised 5060.
		final.Via().Port = 0
		w.send(final)
		got := w.upstream(t, sip.CANCEL, 200)
		require.Equal(t, w.invite.Via(), got.Via())
		require.Equal(t, final.Body(), got.Body())
		require.Empty(t, w.callee)
	})
}

func listenCancelTest(t *testing.T, server *Server, network string, config *tls.Config) string {
	t.Helper()
	ready := make(chan string, 1)
	done := make(chan error, 1)
	ctx, stop := context.WithCancel(t.Context())
	ctx = WithListenReadyFunc(ctx, func(_, addr string) { ready <- addr })
	go func() {
		if network == "tls" {
			done <- server.ListenAndServeTLS(ctx, network, "127.0.0.1:0", config)
		} else {
			done <- server.ListenAndServe(ctx, network, "127.0.0.1:0")
		}
	}()
	select {
	case addr := <-ready:
		t.Cleanup(func() {
			stop()
			if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		})
		return addr
	case err := <-done:
		stop()
		t.Fatalf("listener stopped before ready: %v", err)
	case <-time.After(3 * time.Second):
		stop()
		t.Fatal("listener did not start")
	}
	return ""
}

func TestProxyUnmatchedCancelRoundTrip(t *testing.T) {
	serverTLS, clientTLS := newTestTLSConfigs(t)
	for _, tc := range []struct {
		name, upstream, downstream string
		status                     int
		dual                       bool
	}{
		{"UDP shared", "udp", "udp", 200, false},
		{"UDP dual", "udp", "udp", 481, true},
		{"TCP shared", "tcp", "tcp", 481, false},
		{"TCP dual", "tcp", "udp", 200, true},
		{"TLS dual", "tls", "udp", 481, true},
		{"TLS downstream", "udp", "tls", 481, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uas := newLifecycleServer(t)
			seen := make(chan *sip.Request, 8)
			if tc.status == 200 {
				uas.OnUnmatchedCancel(func(_ context.Context, req *sip.Request, _ sip.ServerTransaction) error {
					seen <- req
					return uas.tp.WriteMsg(sip.NewResponseFromRequest(req, 200, "Downstream final", nil))
				})
			} else {
				// Leave the UAS's automatic 481 handling enabled.
				uas.UseResponse(func(_ context.Context, req *sip.Request, res *sip.Response) error {
					seen <- req
					res.Reason = "Downstream final"
					if tc.downstream == "tls" {
						res.Via().Host, res.Via().Port = "PROXY.Example", 0
					}
					return nil
				})
			}
			uasAddr := listenCancelTest(t, uas, tc.downstream, serverTLS)
			host, port, err := sip.ParseAddr(uasAddr)
			require.NoError(t, err)
			target := sip.Uri{Scheme: "sip", Host: host, Port: port}
			target.UriParams.Add("transport", tc.downstream)

			options := WithUserAgentTransactionLayerOptions(sip.WithSuppressUnhandledResponses(true))
			p, _ := proxyTestSetup(t, options, WithTLSConfig(clientTLS))
			clientUA := p.Server.UserAgent
			if tc.dual {
				clientUA, err = NewUA(options)
				require.NoError(t, err)
				t.Cleanup(func() { testClose(t, clientUA) })
			}
			advertised := routingSocket(t).LocalAddr().String()
			if tc.downstream == "tls" {
				advertised = "proxy.example:5061"
			}
			p.Client, err = NewClient(clientUA, WithClientAddr(advertised))
			require.NoError(t, err)
			p.Route = func(context.Context, *sip.Request) (sip.Uri, error) { return target, nil }
			p.Register()
			proxyAddr := listenCancelTest(t, p.Server, tc.upstream, serverTLS)

			uac, err := NewUA(WithTLSConfig(clientTLS))
			require.NoError(t, err)
			defer testClose(t, uac)
			client, err := NewClient(uac)
			require.NoError(t, err)
			// Deliberately advertise a different host and port. UDP must
			// honor received/rport and streams must reuse the accepted flow.
			invite, _, _ := createTestInvite(t, "sip:peer@127.0.0.1", strings.ToUpper(tc.upstream), "caller.example:5099")
			cancel := sip.NewCancelRequest(invite)
			cancel.SetDestination(proxyAddr)
			if tc.upstream == "udp" {
				cancel.Via().Params.Add("rport", "")
			}
			ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
			defer stop()
			got, err := client.Do(ctx, cancel, func(*Client, *sip.Request) error { return nil })
			require.NotEmpty(t, seen, "CANCEL never reached UAS")
			forwarded := <-seen
			require.Len(t, forwarded.GetHeaders("Via"), 2)
			require.NoError(t, err, "UAC did not receive the downstream final")
			require.Equal(t, tc.status, got.StatusCode)
			require.Equal(t, "Downstream final", got.Reason)
			require.Equal(t, cancel.CallID(), got.CallID())
			require.Equal(t, cancel.CSeq(), got.CSeq())
			require.Len(t, got.GetHeaders("Via"), 1)
			require.Equal(t, forwarded.GetHeaders("Via")[1], got.Via())
			require.Equal(t, "caller.example", got.Via().Host)
			require.Equal(t, cancel.Via().Params.GetOr("branch", ""), got.Via().Params.GetOr("branch", ""))
			require.Equal(t, proxyAddr, got.Source())
		})
	}
}

func TestProxyUnmatchedCancelFailureLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		var log bytes.Buffer
		w.proxy.Server.log = slog.New(slog.NewTextHandler(&log, nil))
		w.invite.Recipient.Password = "synthetic-marker"
		w.proxy.Route = func(_ context.Context, req *sip.Request) (sip.Uri, error) {
			return sip.Uri{}, errors.New(req.Recipient.String())
		}
		w.send(sip.NewCancelRequest(w.invite))
		w.upstream(t, sip.CANCEL, 502)
		require.False(t, strings.Contains(log.String(), "synthetic-marker"), "route error exposed URI data")
	})
}
