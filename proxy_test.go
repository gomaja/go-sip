package gosip

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

// bridgeTestTx is a socket-free transaction TU with synchronous response capture.
type bridgeTestTx struct {
	mu                   sync.Mutex
	responses            []*sip.Response
	onResponse           func(*sip.Response)
	onCancel             sip.FnTxCancel
	terminated           sync.Once
	terminationCallbacks []sip.FnTxTerminate
	done                 chan struct{}
	acks                 chan *sip.Request
}

func newBridgeTestTx() *bridgeTestTx {
	return &bridgeTestTx{done: make(chan struct{}), acks: make(chan *sip.Request, 4)}
}
func (t *bridgeTestTx) Terminate() {
	t.terminated.Do(func() {
		t.mu.Lock()
		callbacks := append([]sip.FnTxTerminate(nil), t.terminationCallbacks...)
		t.mu.Unlock()
		close(t.done)
		for _, fn := range callbacks {
			fn("", nil)
		}
	})
}
func (t *bridgeTestTx) OnTerminate(fn sip.FnTxTerminate) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.terminationCallbacks = append(t.terminationCallbacks, fn)
	return true
}
func (t *bridgeTestTx) Done() <-chan struct{} { return t.done }
func (t *bridgeTestTx) Err() error            { return nil }
func (t *bridgeTestTx) Respond(r *sip.Response) error {
	t.mu.Lock()
	t.responses = append(t.responses, r.Clone())
	fn := t.onResponse
	t.mu.Unlock()
	if fn != nil {
		fn(r)
	}
	return nil
}
func (t *bridgeTestTx) Acks() <-chan *sip.Request { return t.acks }
func (t *bridgeTestTx) DelegateCancel(fn func(*sip.Request)) error {
	t.OnCancel(fn)
	return nil
}
func (t *bridgeTestTx) OnCancel(fn sip.FnTxCancel) bool {
	t.mu.Lock()
	t.onCancel = fn
	t.mu.Unlock()
	return true
}
func (t *bridgeTestTx) result() []*sip.Response {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]*sip.Response(nil), t.responses...)
}
func (t *bridgeTestTx) cancel(r *sip.Request) {
	t.mu.Lock()
	fn := t.onCancel
	t.mu.Unlock()
	if fn != nil {
		fn(r)
	}
}

func proxyTestSetup(t *testing.T, opts ...UserAgentOption) (*StatefulProxy, *sip.Request) {
	t.Helper()
	ua, err := NewUA(opts...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ua.Close() })
	client, err := NewClient(ua, WithClientAddr("127.0.0.2:5060"))
	require.NoError(t, err)
	server, err := NewServer(ua)
	require.NoError(t, err)
	proxy, err := NewStatefulProxy(server, client, func(context.Context, *sip.Request) (sip.Uri, error) {
		return sip.Uri{Scheme: "sip", Host: "127.0.0.3", Port: 5070}, nil
	})
	require.NoError(t, err)
	req, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1:5060")
	return proxy, req
}

func TestStatefulProxyPrepare(t *testing.T) {
	proxy, req := proxyTestSetup(t)
	maxf := sip.MaxForwardsHeader(1)
	req.AppendHeader(&maxf)
	proxy.RecordRoute = &sip.Uri{Scheme: "sip", Host: "127.0.0.2", Port: 5060}
	target := sip.Uri{Scheme: "sip", Host: "127.0.0.3", Port: 5070}
	out, code, err := proxy.prepare(req, target)
	require.NoError(t, err)
	require.Zero(t, code)
	require.EqualValues(t, 0, out.MaxForwards().Val())
	require.EqualValues(t, 1, req.MaxForwards().Val())
	require.Len(t, out.GetHeaders("Via"), 2)
	require.Len(t, req.GetHeaders("Via"), 1)
	rr := out.GetHeader("Record-Route").(*sip.RecordRouteHeader)
	require.True(t, rr.Address.UriParams.Has("lr"))
	require.False(t, proxy.RecordRoute.UriParams.Has("lr"))
	require.Equal(t, "127.0.0.3:5070", out.Destination())
	// A repeat through the same policy is a loop; changing the route is a spiral.
	_, code, err = proxy.prepare(out, target)
	require.Error(t, err)
	require.Equal(t, 483, code)
	*out.MaxForwards() = 10
	_, code, err = proxy.prepare(out, target)
	require.Error(t, err)
	require.Equal(t, 482, code)
	_, code, err = proxy.prepare(out, sip.Uri{Scheme: "sip", Host: "other"})
	require.NoError(t, err)
	require.Zero(t, code)
	*req.MaxForwards() = 0
	tx := newBridgeTestTx()
	require.NoError(t, proxy.HandleRequest(context.Background(), req, tx))
	require.Equal(t, 483, tx.result()[0].StatusCode)
}

func TestStatefulProxyResponseRelay(t *testing.T) {
	proxy, req := proxyTestSetup(t)
	proxy.Client.TxRequester = &siptest.ClientTxRequesterResponder{OnRequest: func(r *sip.Request, w *siptest.ClientTxResponder) {
		w.Receive(sip.NewResponseFromRequest(r, 100, "Trying", nil))
		w.Receive(sip.NewResponseFromRequest(r, 183, "Session Progress", []byte("sdp")))
		w.Receive(sip.NewResponseFromRequest(r, 486, "Busy Here", nil))
	}}
	tx := newBridgeTestTx()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.NoError(t, proxy.HandleRequest(ctx, req, tx))
	results := tx.result()
	require.Len(t, results, 2)
	require.Equal(t, 183, results[0].StatusCode)
	require.Equal(t, "sdp", string(results[0].Body()))
	require.Len(t, results[0].GetHeaders("Via"), 1)
	require.Equal(t, 486, results[1].StatusCode)
}

func TestStatefulProxyCancelBranch(t *testing.T) {
	proxy, req := proxyTestSetup(t)
	upstream := newBridgeTestTx()
	canceled := make(chan *sip.Request, 1)
	proceed := make(chan struct{})
	proxy.Client.TxRequester = &siptest.ClientTxRequesterResponder{OnRequest: func(r *sip.Request, w *siptest.ClientTxResponder) {
		if r.IsCancel() {
			canceled <- r.Clone()
			w.Receive(sip.NewResponseFromRequest(r, 200, "OK", nil))
			return
		}
		<-proceed
		w.Receive(sip.NewResponseFromRequest(r, 180, "Ringing", nil))
		select {
		case cancelReq := <-canceled:
			require.Equal(t, r.Recipient.String(), cancelReq.Recipient.String())
			require.Equal(t, r.CSeq().SeqNo, cancelReq.CSeq().SeqNo)
			require.Equal(t, r.Via().Value(), cancelReq.Via().Value())
			require.Len(t, cancelReq.GetHeaders("Via"), 1)
		case <-time.After(time.Second):
			t.Error("CANCEL not forwarded")
		}
		w.Receive(sip.NewResponseFromRequest(r, 487, "Request Terminated", nil))
	}}
	upstream.onResponse = func(r *sip.Response) {
		if r.StatusCode == 180 {
			upstream.cancel(sip.NewCancelRequest(req))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	close(proceed)
	require.NoError(t, proxy.HandleRequest(ctx, req, upstream))
	require.Equal(t, 487, upstream.result()[1].StatusCode)
}

func TestStatefulProxyCancelBeforeProvisional(t *testing.T) {
	proxy, req := proxyTestSetup(t)
	tx := newBridgeTestTx()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	canceled := make(chan struct{})
	proxy.Client.TxRequester = &siptest.ClientTxRequesterResponder{OnRequest: func(r *sip.Request, w *siptest.ClientTxResponder) {
		if r.IsCancel() {
			close(canceled)
			w.Receive(sip.NewResponseFromRequest(r, 200, "OK", nil))
			return
		}
		cancel()
		// Cancellation precedes the first provisional. The branch must remain
		// alive until CANCEL is allowed, even though the server handler ctx ended.
		w.Receive(sip.NewResponseFromRequest(r, 100, "Trying", nil))
		select {
		case <-canceled:
			w.Receive(sip.NewResponseFromRequest(r, 487, "Request Terminated", nil))
		case <-time.After(time.Second):
			t.Error("CANCEL lost before provisional")
		}
	}}
	require.NoError(t, proxy.HandleRequest(ctx, req, tx))
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("CANCEL not sent")
	}
}

func TestStatefulProxyRequiresStableViaIdentity(t *testing.T) {
	ua, err := NewUA()
	require.NoError(t, err)
	defer func() { _ = ua.Close() }()
	server, err := NewServer(ua)
	require.NoError(t, err)
	route := func(context.Context, *sip.Request) (sip.Uri, error) { return sip.Uri{Host: "peer"}, nil }
	for _, options := range [][]ClientOption{nil, {WithClientHostname("proxy.example")}, {WithClientAddr("127.0.0.2:0")}} {
		client, e := NewClient(ua, options...)
		require.NoError(t, e)
		_, e = NewStatefulProxy(server, client, route)
		require.ErrorContains(t, e, "stable advertised host and port")
	}
}

func TestStatefulProxyRoutePreprocessing(t *testing.T) {
	proxy, req := proxyTestSetup(t)
	req.Method = sip.BYE
	req.CSeq().MethodName = sip.BYE
	self := sip.Uri{Scheme: "sip", Host: "127.0.0.2", Port: 5060, UriParams: sip.HeaderParams{{K: "lr"}}}
	next := sip.Uri{Scheme: "sip", Host: "next.example", UriParams: sip.HeaderParams{{K: "lr"}}}
	target := sip.Uri{Scheme: "sip", User: "peer", Host: "target.example"}
	req.Recipient = target
	req.AppendHeader(&sip.RouteHeader{Address: self})
	req.AppendHeader(&sip.RouteHeader{Address: next})
	normalized := proxy.preprocess(req)
	require.Equal(t, target.String(), normalized.Recipient.String())
	require.Len(t, normalized.GetHeaders("Route"), 1)
	require.Equal(t, next.String(), normalized.GetHeaders("Route")[0].(*sip.RouteHeader).Address.String())
	require.Len(t, req.GetHeaders("Route"), 2)
	proxy.Route = func(_ context.Context, r *sip.Request) (sip.Uri, error) {
		require.Len(t, r.GetHeaders("Route"), 1)
		require.Equal(t, next.String(), r.GetHeaders("Route")[0].(*sip.RouteHeader).Address.String())
		return next, nil
	}
	proxy.Client.TxRequester = &siptest.ClientTxRequester{OnRequest: func(r *sip.Request) *sip.Response {
		require.Len(t, r.GetHeaders("Route"), 1)
		return sip.NewResponseFromRequest(r, 200, "OK", nil)
	}}
	require.NoError(t, proxy.HandleRequest(context.Background(), req, newBridgeTestTx()))
	// An upstream strict router moved our URI into Request-URI and put the
	// actual remote target at the tail of Route. Recover it before policy.
	strict := req.Clone()
	strict.Recipient = self
	for strict.RemoveHeader("Route") {
	}
	strict.AppendHeader(&sip.RouteHeader{Address: next})
	strict.AppendHeader(&sip.RouteHeader{Address: target})
	recovered := proxy.preprocess(strict)
	require.Equal(t, target.String(), recovered.Recipient.String())
	require.Len(t, recovered.GetHeaders("Route"), 1)
	require.Equal(t, next.String(), recovered.GetHeaders("Route")[0].(*sip.RouteHeader).Address.String())
	require.Equal(t, self.String(), strict.Recipient.String())
	require.Len(t, strict.GetHeaders("Route"), 2)
}

func TestStatefulProxyIPv6Route(t *testing.T) {
	p, req := proxyTestSetup(t)
	p.Client.host = "2001:db8::1"
	route := &sip.RouteHeader{Address: sip.Uri{Host: "[2001:0db8:0:0:0:0:0:1]", Port: p.Client.port, UriParams: sip.HeaderParams{{K: "lr"}}}}
	req.AppendHeader(route)
	require.Empty(t, p.preprocess(req).GetHeaders("Route"))
	route.Address.Port++
	require.Len(t, p.preprocess(req).GetHeaders("Route"), 1)
	p.RecordRoute = &sip.Uri{Host: "2001:db8::1", Port: route.Address.Port}
	require.Empty(t, p.preprocess(req).GetHeaders("Route"))
	require.Len(t, req.GetHeaders("Route"), 1)
}
