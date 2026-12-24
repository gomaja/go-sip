package gosip

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/require"
)

func TestServerPeerDiagnosticsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		srv := newLifecycleServer(t, WithServerLogger(slog.New(slog.NewTextHandler(&logs, nil))))
		req := createSimpleRequest("private-method", sip.Uri{Host: "a.example"}, sip.Uri{Host: "b.example"}, "UDP")
		broken := func(context.Context, *sip.Request, sip.ServerTransaction) error { return errors.New("private-detail") }
		for minute := 1; minute <= 2; minute++ {
			for range 25 {
				tx := newBridgeTestTx()
				require.NoError(t, srv.defaultUnhandledHandler(t.Context(), req, tx))
				require.Equal(t, 405, tx.result()[0].StatusCode)
				srv.dispatchRequest(req, nil, broken)
			}
			for _, event := range []string{"handler not found", "handler failed"} {
				require.Equal(t, minute, strings.Count(logs.String(), event))
			}
			require.NotContains(t, logs.String(), "private-")
			time.Sleep(time.Minute)
		}
	})
}

func TestServerCancelNotification(t *testing.T) {
	for _, proxy := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			w := newProxyWire(t, proxy)
			srv := w.proxy.Server
			notices := make(chan *sip.Request, 2)
			srv.OnCancel(func(_ context.Context, r *sip.Request, tx sip.ServerTransaction) error {
				if tx != nil {
					t.Error("automatic CANCEL response must have a single owner")
				}
				notices <- r
				return nil
			})
			local := make(chan struct{}, 1)
			if !proxy {
				srv.OnInvite(func(_ context.Context, r *sip.Request, tx sip.ServerTransaction) error {
					tx.OnCancel(func(*sip.Request) { local <- struct{}{} })
					if err := tx.Respond(sip.NewResponseFromRequest(r, 180, "Ringing", nil)); err != nil {
						return err
					}
					<-local
					return nil
				})
			}
			w.send(w.invite)
			if proxy {
				out := w.downstream(t, sip.INVITE)
				w.send(sip.NewResponseFromRequest(out, 180, "Ringing", nil))
			}
			w.upstream(t, sip.INVITE, 180)
			cancel := sip.NewCancelRequest(w.invite)
			w.send(cancel)
			require.Len(t, notices, 1)
			require.Equal(t, sip.CANCEL, (<-notices).Method)
			if proxy {
				w.upstream(t, sip.CANCEL, 200)
				w.downstream(t, sip.CANCEL)
			} else {
				got := map[sip.RequestMethod]int{}
				for range 2 {
					r := proxyPacket(t, w.caller).(*sip.Response)
					got[r.CSeq().MethodName] = r.StatusCode
				}
				require.Equal(t, map[sip.RequestMethod]int{sip.CANCEL: 200, sip.INVITE: 487}, got)
			}
			w.send(cancel)
			w.upstream(t, sip.CANCEL, 200)
			require.Empty(t, notices)
			require.Empty(t, w.caller)
			require.Empty(t, w.callee)
		})
	}
}
