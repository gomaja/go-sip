package gosip

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/require"
)

func confirmedServer(t *testing.T, client *Client) (*DialogServerSession, *DialogServerCache, *bridgeTestTx) {
	t.Helper()
	cache := NewDialogServerCache(client, sip.ContactHeader{Address: sip.Uri{Host: "local"}})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "original"}})
	tx := newBridgeTestTx()
	s, err := cache.ReadInvite(inv, tx)
	require.NoError(t, err)
	s.InviteResponse = sip.NewResponseFromRequest(s.InviteRequest, 200, "OK", nil)
	s.setState(sip.DialogStateConfirmed)
	t.Cleanup(tx.Terminate)
	return s, cache, tx
}

func TestDialogFailureByeDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, _, _ := forkedDialog(t, AnswerOptions{}, "")
		blocked := newDialogM5ATx()
		s.UA.Client.TxRequester = dialogM5ARequester(func(_ context.Context, req *sip.Request) (sip.ClientTransaction, error) {
			if req.Method == sip.BYE {
				return blocked, nil
			}
			tx := newDialogM5ATx()
			tx.responses <- sip.NewResponseFromRequest(req, 481, "No Dialog", nil)
			return tx, nil
		})
		start := time.Now()
		_, err := s.Do(t.Context(), sip.NewRequest(sip.INFO, sip.Uri{}))
		require.NoError(t, err)
		require.Equal(t, sip.DialogStateEnded, s.LoadState())
		require.Equal(t, start, time.Now(), "Do waited for BYE")
		select {
		case <-blocked.Done():
			require.Equal(t, 64*s.UA.Client.Timers().T1, time.Since(start))
		case <-time.After(time.Second):
			t.Fatal("unanswered failure BYE was not terminated")
		}
	})
}

func TestDialogRequestTermination(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		for _, method := range []sip.RequestMethod{sip.BYE, sip.INFO, sip.UPDATE, sip.INVITE, sip.NOTIFY, sip.SUBSCRIBE} {
			for _, code := range []int{481, 408, 0, 500, 202, 401, -1} {
				if method != sip.BYE && (code == 401 || code == 202) {
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/%d", side, method, code), func(t *testing.T) {
					p, inv := proxyTestSetup(t)
					client := p.Client
					inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "caller", Port: 5060}})
					var d *Dialog
					var do func(context.Context, *sip.Request, ...DialogRequestOption) (*sip.Response, error)
					var bye func(context.Context, ...DialogRequestOption) error
					var cached func() bool
					var initial *bridgeTestTx
					if side == "client" {
						tx := newDialogM5ATx()
						client.TxRequester = dialogM5ARequester(func(context.Context, *sip.Request) (sip.ClientTransaction, error) { return tx, nil })
						cache := NewDialogClientCache(client, sip.ContactHeader{})
						s, err := cache.WriteInvite(t.Context(), inv)
						require.NoError(t, err)
						tx.responses <- sip.NewResponseFromRequest(inv, 200, "OK", nil)
						require.NoError(t, s.WaitAnswer(t.Context(), AnswerOptions{}))
						s.setState(sip.DialogStateConfirmed)
						d, do, bye = &s.Dialog, s.Do, s.Bye
						cached = func() bool { return cache.loadDialog(s.ID) == s }
						t.Cleanup(tx.Terminate)
					} else {
						s, cache, tx := confirmedServer(t, client)
						d, do, bye = &s.Dialog, s.Do, s.Bye
						initial = tx
						cached = func() bool { return cache.loadDialog(s.ID) == s }
					}
					require.True(t, cached())
					controller, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 180 * time.Second, Refresher: "uas"}, "uac", nil, func(context.Context) error { return nil })
					require.NoError(t, err)
					defer controller.Stop()
					byes := make(chan *sip.Request, 2)
					client.TxRequester = dialogM5ARequester(func(ctx context.Context, r *sip.Request) (sip.ClientTransaction, error) {
						if r.Method == sip.BYE && method != sip.BYE {
							byes <- r.Clone()
						}
						if code < 0 {
							return nil, sip.ErrTransactionTransport
						}
						if code == 0 {
							return bridgeFailedRequester{err: sip.ErrTransactionTimeout}.Request(ctx, r)
						}
						tx := newDialogM5ATx()
						tx.responses <- sip.NewResponseFromRequest(r, code, "result", nil)
						return tx, nil
					})
					if method == sip.BYE {
						err = bye(t.Context())
					} else {
						_, err = do(t.Context(), sip.NewRequest(method, sip.Uri{}))
					}
					if code < 0 || (code == 500 && method != sip.BYE) || method == sip.NOTIFY || method == sip.SUBSCRIBE {
						if code < 0 {
							require.ErrorIs(t, err, sip.ErrTransactionTransport)
						}
						require.True(t, cached())
						require.Empty(t, byes)
						require.NoError(t, d.Context().Err())
						require.Equal(t, sip.DialogStateConfirmed, d.LoadState())
						if initial != nil {
							select {
							case <-initial.Done():
								t.Fatal("unsent request ended INVITE")
							default:
							}
						}
						return
					}
					require.Equal(t, sip.DialogStateEnded, d.LoadState())
					require.False(t, cached())
					if method != sip.BYE {
						select {
						case req := <-byes:
							require.Equal(t, d.InviteRequest.CallID().Value(), req.CallID().Value())
							require.Equal(t, sip.BYE, req.CSeq().MethodName)
						case <-time.After(time.Second):
							t.Fatal("terminal failure did not send BYE")
						}
					}
					waitTimerDone(t, controller)
					if initial != nil {
						select {
						case <-initial.Done():
						default:
							t.Fatal("INVITE still live")
						}
					}
					switch code {
					case 0:
						require.ErrorIs(t, err, sip.ErrTransactionTimeout)
						require.ErrorIs(t, d.err(), sip.ErrTransactionTimeout)
					case 202:
						require.NoError(t, err)
					case 401:
						require.ErrorIs(t, err, ErrAuthMissingCredentials)
					default:
						var failure *ErrDialogResponse
						require.ErrorAs(t, d.err(), &failure)
						require.Equal(t, code, failure.Res.StatusCode)
						if method == sip.BYE {
							require.ErrorAs(t, err, &failure)
						}
					}
				})
			}
		}
	}
}

type failingByeResponse struct{ *bridgeTestTx }

func (f failingByeResponse) Respond(*sip.Response) error { return sip.ErrTransactionTransport }

func TestDialogReadByeFailureAndACKTimeout(t *testing.T) {
	p, _ := proxyTestSetup(t)
	for _, timeout := range []bool{false, true} {
		s, cache, tx := confirmedServer(t, p.Client)
		if timeout {
			p.Client.TxRequester = bridgeFailedRequester{err: sip.ErrTransactionTimeout}
			require.Error(t, s.terminateUnacknowledgedInvite(p.Client.Timers()))
		} else {
			req := bridgeRequest(s.InviteRequest, s.InviteResponse, sip.BYE, 11, true)
			require.ErrorIs(t, s.ReadBye(req, failingByeResponse{newBridgeTestTx()}), sip.ErrTransactionTransport)
		}
		require.Nil(t, cache.loadDialog(s.ID))
		require.Equal(t, sip.DialogStateEnded, s.LoadState())
		select {
		case <-tx.Done():
		default:
			t.Fatal("initial transaction was not terminated")
		}
		require.NoError(t, s.Close())
	}
}

func TestDialogServerByeWithoutResponse(t *testing.T) {
	p, _ := proxyTestSetup(t)
	s, cache, _ := confirmedServer(t, p.Client)
	s.InviteResponse = nil
	require.NotPanics(t, func() { require.Error(t, s.Bye(t.Context())) })
	require.Same(t, s, cache.loadDialog(s.ID))
}

func TestDialogRemoteZeroSequence(t *testing.T) {
	_, inv := proxyTestSetup(t)
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}}
	s.Init()
	req := inv.Clone()
	req.Method = sip.INFO
	req.CSeq().MethodName = sip.INFO
	req.CSeq().SeqNo = 0
	require.NoError(t, s.ReadRequest(req, nil))
	require.ErrorIs(t, s.ReadRequest(req, nil), ErrDialogInvalidCseq)
	req.CSeq().SeqNo = 1
	require.NoError(t, s.ReadRequest(req, nil))
}

func TestDialogLocalSequence(t *testing.T) {
	p, _ := proxyTestSetup(t)
	for range 4 {
		first := sip.NewRequest(sip.INVITE, sip.Uri{Host: "peer"})
		require.NoError(t, ClientRequestBuild(p.Client, first))
		require.Equal(t, uint32(1), first.CSeq().SeqNo)
	}
}

func TestDialogConcurrentReinviteRetryAfter(t *testing.T) {
	p, _ := proxyTestSetup(t)
	s, _, _ := confirmedServer(t, p.Client)
	req := s.InviteRequest.Clone()
	req.CSeq().SeqNo++
	require.NoError(t, s.ReadInvite(req, newBridgeTestTx()))
	for range 20 {
		req.CSeq().SeqNo++
		tx := newBridgeTestTx()
		require.ErrorIs(t, s.ReadInvite(req, tx), ErrDialogRequestPending)
		res := tx.result()[0]
		require.Equal(t, 500, res.StatusCode)
		h := res.GetHeader("Retry-After")
		require.NotNil(t, h)
		n, err := strconv.Atoi(h.Value())
		require.NoError(t, err)
		require.GreaterOrEqual(t, n, 0)
		require.LessOrEqual(t, n, 10)
	}
}

func TestDialogGlareRetryGranularity(t *testing.T) {
	for _, owner := range []bool{false, true} {
		lo, hi := time.Duration(0), 2*time.Second
		if owner {
			lo, hi = 2100*time.Millisecond, 4*time.Second
		}
		for range 100 {
			delay := GlareRetryDelay(owner, 1)
			require.GreaterOrEqual(t, delay, lo)
			require.LessOrEqual(t, delay, hi)
			require.Zero(t, delay%(10*time.Millisecond))
		}
	}
}

func TestDialogAuthenticatedACKReplay(t *testing.T) {
	p, inv := proxyTestSetup(t)
	var sent []*sip.Request
	tx := newDialogM5ATx()
	var res *sip.Response
	p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
		if r.IsAck() {
			sent = append(sent, r.Clone())
			return newDialogM5ATx(), nil
		}
		res = sip.NewResponseFromRequest(r, 200, "OK", nil)
		tx.responses <- res
		return tx, nil
	})
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: sip.NewResponseFromRequest(inv, 200, "OK", nil)}, UA: &DialogUA{Client: p.Client}}
	s.Init()
	mid := sip.NewRequest(sip.INVITE, sip.Uri{})
	for _, name := range []string{"Authorization", "Proxy-Authorization"} {
		mid.AppendHeader(sip.NewHeader(name, "first"))
		mid.AppendHeader(sip.NewHeader(name, "second"))
	}
	_, err := s.Do(t.Context(), mid)
	require.NoError(t, err)
	tx.hook(res.Clone())
	require.Len(t, sent, 2)
	for _, ack := range sent {
		for _, name := range []string{"Authorization", "Proxy-Authorization"} {
			require.Len(t, ack.GetHeaders(name), 2)
			require.Equal(t, "first", ack.GetHeaders(name)[0].Value())
			require.Equal(t, "second", ack.GetHeaders(name)[1].Value())
		}
	}
}

func TestDialogTransactionRequestEndsOnFailure(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		p, _ := proxyTestSetup(t)
		s, cache, _ := confirmedServer(t, p.Client)
		if timeout {
			p.Client.TxRequester = bridgeFailedRequester{err: sip.ErrTransactionTimeout}
		} else {
			p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
				tx := newDialogM5ATx()
				tx.responses <- sip.NewResponseFromRequest(r, 481, "No Dialog", nil)
				return tx, nil
			})
		}
		tx, err := s.TransactionRequest(t.Context(), sip.NewRequest(sip.INFO, sip.Uri{}))
		require.NoError(t, err)
		defer tx.Terminate()
		if !timeout {
			require.Equal(t, 481, (<-tx.Responses()).StatusCode)
		}
		require.Eventually(t, func() bool { return s.LoadState() == sip.DialogStateEnded && cache.loadDialog(s.ID) == nil }, time.Second, time.Millisecond)
	}
}

func TestDialogReadByeClientResponseFailure(t *testing.T) {
	s, _, _, cache := forkedDialog(t, AnswerOptions{}, "")
	bye := bridgeRequest(s.InviteRequest, s.InviteResponse, sip.BYE, 0, false)
	require.ErrorIs(t, s.ReadBye(bye, failingByeResponse{newBridgeTestTx()}), sip.ErrTransactionTransport)
	require.ErrorIs(t, s.err(), sip.ErrTransactionTransport)
	require.Nil(t, cache.loadDialog(s.ID))
}

func TestDialogFailedAnswerDropsEarlyCacheKeys(t *testing.T) {
	p, inv := proxyTestSetup(t)
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "local", Port: 5060}})
	tx := newDialogM5ATx()
	defer tx.Terminate()
	p.Client.TxRequester = dialogM5ARequester(func(context.Context, *sip.Request) (sip.ClientTransaction, error) { return tx, nil })
	cache := NewDialogClientCache(p.Client, sip.ContactHeader{})
	s, err := cache.WriteInvite(t.Context(), inv)
	require.NoError(t, err)
	tx.responses <- sip.NewResponseFromRequest(inv, 180, "Ringing", nil)
	tx.responses <- sip.NewResponseFromRequest(inv, 486, "Busy Here", nil)
	var failure *ErrDialogResponse
	require.ErrorAs(t, s.WaitAnswer(t.Context(), AnswerOptions{}), &failure)
	require.Zero(t, cache.dialogsLen())
	require.Equal(t, sip.DialogStateEnded, s.LoadState())
}

func TestDialogSessionExpiryCauseSurvivesBye(t *testing.T) {
	p, _ := proxyTestSetup(t)
	s, _, _ := confirmedServer(t, p.Client)
	p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
		tx := newDialogM5ATx()
		tx.responses <- sip.NewResponseFromRequest(r, 200, "OK", nil)
		return tx, nil
	})
	timer, err := s.StartSessionTimer(SessionTimerNegotiation{Enabled: true, SessionExpires: 10 * time.Millisecond, MinSE: time.Millisecond, Refresher: "uac"})
	require.NoError(t, err)
	waitTimerDone(t, timer)
	require.ErrorIs(t, s.err(), ErrSessionExpired)
}

func TestDialogCanceledByeNeverSubmitted(t *testing.T) {
	p, inv := proxyTestSetup(t)
	server, _, _ := confirmedServer(t, p.Client)
	client := &DialogClientSession{UA: server.ua, Dialog: Dialog{InviteRequest: inv, InviteResponse: sip.NewResponseFromRequest(inv, 200, "OK", nil)}}
	client.Init()
	client.setState(sip.DialogStateConfirmed)
	submits := 0
	p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
		submits++
		tx := newDialogM5ATx()
		tx.responses <- sip.NewResponseFromRequest(r, 200, "OK", nil)
		return tx, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	clientErr, serverErr := client.Bye(ctx), server.Bye(ctx)
	require.Zero(t, submits)
	require.ErrorIs(t, clientErr, context.Canceled)
	require.ErrorIs(t, serverErr, context.Canceled)
	require.Equal(t, sip.DialogStateConfirmed, client.LoadState())
	require.Equal(t, sip.DialogStateConfirmed, server.LoadState())
}
