package gosip

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func TestProxyRequireValidation(t *testing.T) {
	for _, inDialog := range []bool{false, true} {
		p, r := proxyTestSetup(t)
		if inDialog {
			r.To().Params.Add("tag", "peer")
		}
		r.AppendHeader(&sip.ProxyRequireHeader{"foo", "Bar"})
		r.AppendHeader(sip.NewHeader("Proxy-Require", "FOO, baz"))
		p.Route = func(context.Context, *sip.Request) (sip.Uri, error) {
			t.Error("routed unsupported request")
			return sip.Uri{}, errors.New("route")
		}
		tx := newBridgeTestTx()
		require.NoError(t, p.HandleRequest(t.Context(), r, tx))
		require.Len(t, tx.result(), 1)
		res := tx.result()[0]
		require.Equal(t, 420, res.StatusCode)
		require.Equal(t, "Bad Extension", res.Reason)
		require.Equal(t, &sip.UnsupportedHeader{"foo", "Bar", "baz"}, res.Unsupported())
	}
}

func TestProxyRequireIgnoredForAckAndCancel(t *testing.T) {
	p, ack := proxyTestSetup(t)
	ack.Method = sip.ACK
	ack.CSeq().MethodName = sip.ACK
	ack.AppendHeader(&sip.ProxyRequireHeader{"unknown"})
	noRoute := errors.New("no route")
	p.Route = func(context.Context, *sip.Request) (sip.Uri, error) {
		return sip.Uri{}, noRoute
	}
	require.ErrorIs(t, p.HandleRequest(t.Context(), ack, nil), noRoute)
	tx := newBridgeTestTx()
	require.ErrorIs(t, p.HandleRequest(t.Context(), ack, tx), noRoute)
	require.Empty(t, tx.result())
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		cancel := sip.NewCancelRequest(w.invite)
		cancel.AppendHeader(&sip.ProxyRequireHeader{"unknown"})
		w.send(cancel)
		w.downstream(t, sip.CANCEL)
		require.Empty(t, w.caller)
	})
}

func TestProxyRequireSupportedOptions(t *testing.T) {
	p, req := proxyTestSetup(t)
	p.SupportedOptions = []string{"foo", "BAR"}
	req.AppendHeader(&sip.ProxyRequireHeader{"Foo", "bar"})
	p.Client.TxRequester = &siptest.ClientTxRequesterResponder{OnRequest: func(r *sip.Request, w *siptest.ClientTxResponder) {
		w.Receive(sip.NewResponseFromRequest(r, 200, "OK", nil))
	}}
	tx := newBridgeTestTx()
	require.NoError(t, p.HandleRequest(t.Context(), req, tx))
	require.Equal(t, 200, tx.result()[0].StatusCode)
	req.AppendHeader(&sip.ProxyRequireHeader{"foo", "X-other"})
	tx = newBridgeTestTx()
	require.NoError(t, p.HandleRequest(t.Context(), req, tx))
	require.Equal(t, &sip.UnsupportedHeader{"X-other"}, tx.result()[0].Unsupported())
	hops := sip.MaxForwardsHeader(0)
	req.AppendHeader(&hops)
	tx = newBridgeTestTx()
	require.NoError(t, p.HandleRequest(t.Context(), req, tx))
	require.Equal(t, 483, tx.result()[0].StatusCode)
}

func onlyProxyVia(res *sip.Response) *sip.Response {
	top := res.Via()
	for res.RemoveHeader("Via") {
	}
	res.AppendHeader(top)
	return res
}

func TestProxyDropsLastVia(t *testing.T) {
	for _, tc := range []struct {
		name       string
		method     sip.RequestMethod
		code, want int
	}{
		{"provisional", sip.INVITE, 183, 486},
		{"success", sip.INVITE, 200, 408},
		{"unavailable", sip.INVITE, 503, 408},
		{"non-invite", sip.OPTIONS, 503, 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newProxyWire(t, true)
				w.invite.Method, w.invite.CSeq().MethodName = tc.method, tc.method
				w.send(w.invite)
				out := w.downstream(t, tc.method)
				w.send(onlyProxyVia(sip.NewResponseFromRequest(out, tc.code, "local", nil)))
				if tc.code == 183 {
					require.Empty(t, w.caller)
					w.send(sip.NewResponseFromRequest(out, 486, "Busy Here", nil))
				}
				w.upstream(t, tc.method, tc.want)
				require.Empty(t, w.caller)
			})
		})
	}
	for _, order := range []string{"ringing first", "cancel first"} {
		t.Run(order, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newProxyWire(t, true)
				w.send(w.invite)
				out := w.downstream(t, sip.INVITE)
				ringing := onlyProxyVia(sip.NewResponseFromRequest(out, 180, "Ringing", nil))
				if order == "ringing first" {
					w.send(ringing)
					require.Empty(t, w.caller)
				}
				w.send(sip.NewCancelRequest(w.invite))
				w.upstream(t, sip.CANCEL, 200)
				if order == "cancel first" {
					require.Empty(t, w.callee)
					w.send(ringing)
				}
				cancel := w.downstream(t, sip.CANCEL)
				require.Equal(t, out.Via(), cancel.Via())
				w.send(sip.NewResponseFromRequest(cancel, 200, "OK", nil))
				w.send(onlyProxyVia(sip.NewResponseFromRequest(out, 503, "local", nil)))
				w.upstream(t, sip.INVITE, 487)
				require.Empty(t, w.caller)
			})
		})
	}
}

func TestProxyDropsLastViaOnReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		w.send(w.invite)
		out := w.downstream(t, sip.INVITE)
		res := sip.NewResponseFromRequest(out, 200, "OK", nil)
		w.send(res)
		w.upstream(t, sip.INVITE, 200)
		w.send(onlyProxyVia(res))
		require.Empty(t, w.caller)
	})
}
