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

// bridgeReplayRequester exposes real transaction retransmission handling while
// recording direct ACK writes separately from client transactions.
type bridgeReplayRequester struct {
	inner *siptest.ClientTxRequester
	mu    sync.Mutex
	txs   []*sip.ClientTx
}

func (r *bridgeReplayRequester) Request(ctx context.Context, req *sip.Request) (sip.ClientTransaction, error) {
	tx, err := r.inner.Request(ctx, req)
	if err == nil {
		r.mu.Lock()
		r.txs = append(r.txs, tx.(*sip.ClientTx))
		r.mu.Unlock()
	}
	return tx, err
}
func (r *bridgeReplayRequester) WriteRequest(req *sip.Request) error {
	return r.inner.WriteRequest(req)
}
func (r *bridgeReplayRequester) replayInvite() {
	r.mu.Lock()
	var tx *sip.ClientTx
	for i := len(r.txs) - 1; i >= 0; i-- {
		if r.txs[i].Origin().IsInvite() {
			tx = r.txs[i]
			break
		}
	}
	r.mu.Unlock()
	if tx != nil {
		tx.Receive(sip.NewResponseFromRequest(tx.Origin(), 200, "OK", []byte("answer")))
	}
}

func bridgeRequest(inv *sip.Request, res *sip.Response, method sip.RequestMethod, sequence uint32, fromCaller bool) *sip.Request {
	req := sip.NewRequest(method, sip.Uri{Scheme: "sip", Host: "bridge"})
	req.AppendHeader(sip.HeaderClone(inv.CallID()))
	if fromCaller {
		req.AppendHeader(sip.HeaderClone(inv.From()))
		req.AppendHeader(sip.HeaderClone(res.To()))
	} else {
		req.AppendHeader(&sip.FromHeader{Address: res.To().Address, Params: res.To().Params.Clone()})
		req.AppendHeader(&sip.ToHeader{Address: inv.From().Address, Params: inv.From().Params.Clone()})
	}
	req.AppendHeader(&sip.CSeqHeader{SeqNo: sequence, MethodName: method})
	return req
}

func TestB2BUATwoLegCall(t *testing.T) {
	for _, byeFromA := range []bool{true, false} {
		t.Run(map[bool]string{true: "bye-from-A", false: "bye-from-B"}[byeFromA], func(t *testing.T) {
			proxy, inbound := proxyTestSetup(t)
			inbound.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: 5060}})
			inbound.SetBody([]byte("offer"))
			inbound.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			contact := sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.2", Port: 5060}}
			bridge, err := NewB2BUA(proxy.Server, proxy.Client, contact, proxy.Route)
			require.NoError(t, err)
			var sentMu sync.Mutex
			var sent []*sip.Request
			replayer := &bridgeReplayRequester{inner: &siptest.ClientTxRequester{OnRequest: func(r *sip.Request) *sip.Response {
				sentMu.Lock()
				sent = append(sent, r.Clone())
				sentMu.Unlock()
				if r.IsAck() {
					return nil
				}
				res := sip.NewResponseFromRequest(r, 200, "OK", []byte("answer"))
				if r.IsInvite() || r.Method == sip.UPDATE {
					res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.3", Port: 5070}})
				}
				res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
				return res
			}}}
			proxy.Client.TxRequester = replayer
			serverTx := newBridgeTestTx()
			serverTx.onResponse = func(res *sip.Response) {
				if res.IsSuccess() {
					require.NoError(t, bridge.HandleRequest(context.Background(), bridgeRequest(inbound, res, sip.ACK, inbound.CSeq().SeqNo, true), nil))
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			require.NoError(t, bridge.HandleRequest(ctx, inbound, serverTx))
			initial := serverTx.result()[0]
			call, fromA := bridge.FindCall(bridgeRequest(inbound, initial, sip.INFO, 11, true))
			require.NotNil(t, call)
			require.True(t, fromA)
			require.NotEqual(t, inbound.CallID().Value(), call.LegB.InviteRequest.CallID().Value())
			atag, _ := inbound.From().Params.Get("tag")
			btag, _ := call.LegB.InviteRequest.From().Params.Get("tag")
			require.NotEqual(t, atag, btag)
			require.Equal(t, sip.DialogStateConfirmed, call.LegA.LoadState())
			require.Equal(t, sip.DialogStateConfirmed, call.LegB.LoadState())
			require.Equal(t, "answer", string(initial.Body()))
			require.Equal(t, contact.Address.String(), initial.Contact().Address.String())
			require.Equal(t, "offer", string(call.LegB.InviteRequest.Body()))
			for _, direction := range []bool{true, false} {
				for i, method := range []sip.RequestMethod{sip.INFO, sip.UPDATE, sip.INVITE, sip.INVITE} {
					var req *sip.Request
					if direction {
						req = bridgeRequest(inbound, initial, method, uint32(11+i), true)
					} else {
						req = bridgeRequest(call.LegB.InviteRequest, call.LegB.InviteResponse, method, uint32(1+i), false)
					}
					req.SetBody([]byte("mid-dialog"))
					if i == 3 {
						req.SetBody(nil)
					}
					req.AppendHeader(sip.NewHeader("Content-Type", "application/example"))
					if method == sip.INFO {
						req.AppendHeader(sip.NewHeader("Info-Package", "example"))
						req.AppendHeader(sip.NewHeader("Content-Disposition", "Info-Package"))
					}
					if method == sip.UPDATE || method == sip.INVITE {
						req.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "refreshed", Port: 5090}})
					}
					tx := newBridgeTestTx()
					if method == sip.INVITE {
						tx.onResponse = func(res *sip.Response) {
							if res.IsSuccess() {
								ack := req.Clone()
								ack.Method = sip.ACK
								ack.CSeq().MethodName = sip.ACK
								if i == 3 {
									ack.SetBody([]byte("late-answer"))
									for ack.RemoveHeader("Content-Type") {
									}
									ack.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
								}
								require.NoError(t, bridge.HandleRequest(ctx, ack, nil))
							}
						}
					}
					require.NoError(t, bridge.HandleRequest(ctx, req, tx))
					require.Equal(t, 200, tx.result()[0].StatusCode)
					sentMu.Lock()
					var latest *sip.Request
					for j := len(sent) - 1; j >= 0; j-- {
						if sent[j].Method == method {
							latest = sent[j]
							break
						}
					}
					sentMu.Unlock()
					require.NotNil(t, latest)
					if i == 3 {
						require.Empty(t, latest.Body())
						sentMu.Lock()
						var ack *sip.Request
						for j := len(sent) - 1; j >= 0; j-- {
							if sent[j].IsAck() {
								ack = sent[j]
								break
							}
						}
						sentMu.Unlock()
						require.NotNil(t, ack)
						require.Equal(t, "late-answer", string(ack.Body()))
						require.Equal(t, "application/sdp", ack.GetHeader("Content-Type").Value())
						before := 0
						sentMu.Lock()
						before = len(sent)
						sentMu.Unlock()
						replayer.replayInvite()
						require.Eventually(t, func() bool { sentMu.Lock(); defer sentMu.Unlock(); return len(sent) > before }, time.Second, time.Millisecond)
						sentMu.Lock()
						replayed := sent[len(sent)-1].Clone()
						sentMu.Unlock()
						require.Equal(t, ack.String(), replayed.String(), "retransmitted final must replay the identical answered ACK")
					} else {
						require.Equal(t, "mid-dialog", string(latest.Body()))
					}
					if direction {
						require.Equal(t, call.LegB.InviteRequest.CallID().Value(), latest.CallID().Value())
					} else {
						require.Equal(t, inbound.CallID().Value(), latest.CallID().Value())
					}
					if method == sip.INFO {
						require.Nil(t, latest.Contact())
						require.Equal(t, "example", latest.GetHeader("Info-Package").Value())
					}
				}
			}
			for _, direction := range []bool{true, false} {
				var mid *sip.Request
				if direction {
					mid = bridgeRequest(inbound, initial, sip.INVITE, 15, true)
				} else {
					mid = bridgeRequest(call.LegB.InviteRequest, call.LegB.InviteResponse, sip.INVITE, 5, false)
				}
				mid.SetBody([]byte("canceled-offer"))
				mid.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "refreshed", Port: 5090}})
				upstream := newBridgeTestTx()
				cancelSeen := make(chan struct{})
				originalRequester := proxy.Client.TxRequester
				proxy.Client.TxRequester = &siptest.ClientTxRequesterResponder{OnRequest: func(r *sip.Request, w *siptest.ClientTxResponder) {
					if r.IsCancel() {
						close(cancelSeen)
						w.Receive(sip.NewResponseFromRequest(r, 200, "OK", nil))
						return
					}
					w.Receive(sip.NewResponseFromRequest(r, 180, "Ringing", nil))
					select {
					case <-cancelSeen:
						w.Receive(sip.NewResponseFromRequest(r, 487, "Request Terminated", nil))
					case <-time.After(time.Second):
						t.Error("mid-dialog CANCEL not forwarded")
					}
				}}
				upstream.onResponse = func(res *sip.Response) {
					if res.StatusCode == 180 {
						upstream.cancel(mid)
					}
				}
				require.ErrorIs(t, bridge.HandleRequest(ctx, mid, upstream), context.Canceled)
				upstream.Terminate()
				select {
				case <-cancelSeen:
				case <-time.After(time.Second):
					t.Fatal("missing mid-dialog CANCEL")
				}
				proxy.Client.TxRequester = originalRequester
				require.Equal(t, sip.DialogStateConfirmed, call.LegA.LoadState())
				require.Equal(t, sip.DialogStateConfirmed, call.LegB.LoadState())
			}

			for _, direction := range []bool{true, false} {
				for i, failure := range []error{sip.ErrTransactionTimeout, sip.ErrTransactionTransport} {
					var mid *sip.Request
					if direction {
						mid = bridgeRequest(inbound, initial, sip.INVITE, uint32(16+i), true)
					} else {
						mid = bridgeRequest(call.LegB.InviteRequest, call.LegB.InviteResponse, sip.INVITE, uint32(6+i), false)
					}
					upstream := newBridgeTestTx()
					upstream.onResponse = func(res *sip.Response) {
						if !res.IsProvisional() {
							upstream.acks <- mid.Clone()
						}
					}
					originalRequester := proxy.Client.TxRequester
					proxy.Client.TxRequester = bridgeFailedRequester{err: failure}
					require.ErrorIs(t, bridge.HandleRequest(ctx, mid, upstream), failure)
					want := 408
					if i == 1 {
						want = 502
					}
					require.Equal(t, want, upstream.result()[0].StatusCode)
					proxy.Client.TxRequester = originalRequester
					upstream.Terminate()
				}
			}

			var bye *sip.Request
			if byeFromA {
				bye = bridgeRequest(inbound, initial, sip.BYE, 18, true)
			} else {
				bye = bridgeRequest(call.LegB.InviteRequest, call.LegB.InviteResponse, sip.BYE, 8, false)
			}
			tx := newBridgeTestTx()
			require.NoError(t, bridge.HandleRequest(ctx, bye, tx))
			require.Equal(t, 200, tx.result()[0].StatusCode)
			require.Equal(t, sip.DialogStateEnded, call.LegA.LoadState())
			require.Equal(t, sip.DialogStateEnded, call.LegB.LoadState())
			missing, _ := bridge.FindCall(bye)
			require.Nil(t, missing)
		})
	}
}

func TestB2BUAProvisionalAndCancel(t *testing.T) {
	proxy, inbound := proxyTestSetup(t)
	inbound.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: 5060}})
	bridge, err := NewB2BUA(proxy.Server, proxy.Client, sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.2", Port: 5060}}, proxy.Route)
	require.NoError(t, err)
	tx := newBridgeTestTx()
	canceled := make(chan struct{})
	proxy.Client.TxRequester = &siptest.ClientTxRequesterResponder{OnRequest: func(r *sip.Request, w *siptest.ClientTxResponder) {
		if r.IsCancel() {
			close(canceled)
			w.Receive(sip.NewResponseFromRequest(r, 200, "OK", nil))
			return
		}
		if r.IsAck() {
			return
		}
		for _, code := range []int{180, 183} {
			res := sip.NewResponseFromRequest(r, code, "Progress", []byte("early-sdp"))
			res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.3", Port: 5070}})
			w.Receive(res)
		}
		select {
		case <-canceled:
			w.Receive(sip.NewResponseFromRequest(r, 487, "Request Terminated", nil))
		case <-time.After(time.Second):
			t.Error("missing downstream CANCEL")
		}
	}}
	tx.onResponse = func(res *sip.Response) {
		if res.StatusCode == 183 {
			tx.cancel(sip.NewCancelRequest(inbound))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.Error(t, bridge.HandleRequest(ctx, inbound, tx))
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("missing CANCEL")
	}
	responses := tx.result()
	require.GreaterOrEqual(t, len(responses), 2)
	require.Equal(t, 180, responses[0].StatusCode)
	require.Equal(t, 183, responses[1].StatusCode)
	require.Equal(t, "early-sdp", string(responses[1].Body()))
	bridge.mu.RLock()
	require.Empty(t, bridge.calls)
	bridge.mu.RUnlock()
}

func TestB2BUAOfferlessACK(t *testing.T) {
	proxy, inbound := proxyTestSetup(t)
	inbound.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: 5060}})
	bridge, err := NewB2BUA(proxy.Server, proxy.Client, sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.2", Port: 5060}}, proxy.Route)
	require.NoError(t, err)
	var ackBody []byte
	proxy.Client.TxRequester = &siptest.ClientTxRequester{OnRequest: func(r *sip.Request) *sip.Response {
		if r.IsAck() {
			ackBody = append([]byte(nil), r.Body()...)
			require.Equal(t, "application/sdp", r.GetHeader("Content-Type").Value())
			return nil
		}
		res := sip.NewResponseFromRequest(r, 200, "OK", []byte("offer"))
		res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.3", Port: 5070}})
		return res
	}}
	tx := newBridgeTestTx()
	tx.onResponse = func(res *sip.Response) {
		if res.IsSuccess() {
			ack := bridgeRequest(inbound, res, sip.ACK, inbound.CSeq().SeqNo, true)
			ack.SetBody([]byte("answer"))
			ack.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			require.NoError(t, bridge.HandleRequest(context.Background(), ack, nil))
		}
	}
	require.NoError(t, bridge.HandleRequest(context.Background(), inbound, tx))
	require.Equal(t, "answer", string(ackBody))
	call, _ := bridge.FindCall(bridgeRequest(inbound, tx.result()[0], sip.INFO, 11, true))
	require.NotNil(t, call)
	call.close()
}

type bridgeFailedRequester struct{ err error }

func (r bridgeFailedRequester) Request(context.Context, *sip.Request) (sip.ClientTransaction, error) {
	done := make(chan struct{})
	close(done)
	return &bridgeFailedTx{done: done, responses: make(chan *sip.Response), err: r.err}, nil
}

type bridgeFailedTx struct {
	done      chan struct{}
	responses chan *sip.Response
	err       error
}

func (t *bridgeFailedTx) Release()                               {}
func (t *bridgeFailedTx) Terminate()                             {}
func (t *bridgeFailedTx) OnTerminate(sip.FnTxTerminate) bool     { return false }
func (t *bridgeFailedTx) Done() <-chan struct{}                  { return t.done }
func (t *bridgeFailedTx) Err() error                             { return t.err }
func (t *bridgeFailedTx) Responses() <-chan *sip.Response        { return t.responses }
func (t *bridgeFailedTx) OnRetransmission(sip.FnTxResponse) bool { return false }

func TestB2BUAReinviteAlreadyCanceled(t *testing.T) {
	p, invite := proxyTestSetup(t)
	calls := 0
	p.Client.TxRequester = dialogM5ARequester(func(context.Context, *sip.Request) (sip.ClientTransaction, error) {
		calls++
		return nil, sip.ErrTransactionTransport
	})
	leg := &DialogClientSession{UA: &DialogUA{Client: p.Client}, Dialog: Dialog{InviteRequest: invite, InviteResponse: sip.NewResponseFromRequest(invite, 200, "OK", nil)}}
	leg.Init()
	call := &B2BUACall{LegB: leg}
	tx := rejectCancelTx{newBridgeTestTx()}
	err := call.forwardInvite(t.Context(), invite, tx, sip.NewRequest(sip.INVITE, sip.Uri{}), true)
	require.Zero(t, calls)
	require.ErrorIs(t, err, sip.ErrTransactionCanceled)
	require.Empty(t, tx.result())
}
