package gosip

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/require"
)

func forkResponse(inv *sip.Request, tag string) *sip.Response {
	res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	res.To().Params.Add("tag", tag)
	res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: tag}})
	res.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "proxy-" + tag, UriParams: sip.HeaderParams{{K: "lr"}}}})
	return res
}

func forkedDialog(t *testing.T, opts AnswerOptions, fail sip.RequestMethod) (*DialogClientSession, *dialogM5ATx, chan *sip.Request, *DialogClientCache) {
	t.Helper()
	p, inv := proxyTestSetup(t, WithUserAgentTimers(sip.NewTimers(time.Millisecond, 4*time.Millisecond, time.Millisecond)))
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "local", Port: 5060}})
	inv.AppendHeader(sip.NewHeader("Authorization", "synthetic"))
	inv.AppendHeader(sip.NewHeader("Proxy-Authorization", "synthetic"))
	tx := newDialogM5ATx()
	t.Cleanup(tx.Terminate)
	sent := make(chan *sip.Request, 100)
	p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
		if r.IsInvite() {
			return tx, nil
		}
		sent <- r.Clone()
		if r.Method == fail && r.Recipient.Host != "winner" {
			return nil, sip.ErrTransactionTransport
		}
		reply := newDialogM5ATx()
		code := 200
		if r.Method == sip.BYE {
			code = 481
		}
		reply.responses <- sip.NewResponseFromRequest(r, code, "result", nil)
		return reply, nil
	})
	cache := NewDialogClientCache(p.Client, sip.ContactHeader{})
	s, err := cache.WriteInvite(t.Context(), inv)
	require.NoError(t, err)
	tx.responses <- forkResponse(inv, "winner")
	require.NoError(t, s.WaitAnswer(t.Context(), opts))
	require.NoError(t, s.Ack(t.Context()))
	require.True(t, (<-sent).IsAck())
	_, err = s.Do(t.Context(), sip.NewRequest(sip.INFO, sip.Uri{}))
	require.NoError(t, err)
	require.Equal(t, uint32(11), (<-sent).CSeq().SeqNo)
	return s, tx, sent, cache
}

func TestDialogForkWinnerIsolation(t *testing.T) {
	for _, fail := range []sip.RequestMethod{"", sip.ACK, sip.BYE} {
		t.Run("fail-"+string(fail), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, tx, sent, cache := forkedDialog(t, AnswerOptions{}, fail)
				other := forkResponse(s.InviteRequest, "loser")
				tx.hook(other)
				synctest.Wait()
				require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
				require.Same(t, s, cache.loadDialog(s.ID))
				require.NoError(t, s.Context().Err())
				require.Equal(t, uint32(11), s.CSEQ())
				if fail == sip.ACK {
					return
				}
				require.Len(t, sent, 2)
				ack, bye := <-sent, <-sent
				require.Equal(t, sip.ACK, ack.Method)
				require.Equal(t, sip.BYE, bye.Method)
				require.Equal(t, uint32(10), ack.CSeq().SeqNo)
				require.Equal(t, uint32(11), bye.CSeq().SeqNo)
				for _, req := range []*sip.Request{ack, bye} {
					require.Equal(t, "loser", req.Recipient.Host)
					require.Equal(t, "proxy-loser", req.Route().Address.Host)
				}
				require.NotNil(t, ack.GetHeader("Authorization"))
				require.NotNil(t, ack.GetHeader("Proxy-Authorization"))
				tx.hook(other.Clone())
				synctest.Wait()
				require.Len(t, sent, 1)
				require.Equal(t, ack.Via().Value(), (<-sent).Via().Value())
				require.NoError(t, s.Context().Err())
			})
		})
	}
}

func TestDialogForkDefaultLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, tx, sent, _ := forkedDialog(t, AnswerOptions{}, "")
		for i := range 18 {
			tx.hook(forkResponse(s.InviteRequest, fmt.Sprintf("extra%d", i)))
			synctest.Wait()
		}
		require.Len(t, s.Legs(), 16)
		require.Len(t, sent, 36)
		require.Equal(t, uint32(11), s.CSEQ())
	})
}

func TestDialogForkKeepAllAndLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opts := AnswerOptions{ForkPolicy: ForkPolicy{MaxLegs: 2, KeepAll: true, LoserACK: func(*sip.Response) (string, []byte) { return "application/sdp", []byte("answer") }}}
		s, tx, sent, cache := forkedDialog(t, opts, "")
		second := forkResponse(s.InviteRequest, "second")
		tx.hook(second)
		synctest.Wait()
		require.Len(t, sent, 1)
		require.True(t, (<-sent).IsAck())
		req := bridgeRequest(s.InviteRequest, second, sip.BYE, 0, false)
		other, err := cache.MatchRequestDialog(req)
		require.NoError(t, err)
		require.NotSame(t, s, other)
		require.Equal(t, sip.DialogStateConfirmed, other.LoadState())
		tx.hook(forkResponse(s.InviteRequest, "overflow"))
		synctest.Wait()
		require.Len(t, s.Legs(), 2)
		require.Len(t, sent, 2)
		ack, bye := <-sent, <-sent
		require.Equal(t, "application/sdp", ack.GetHeader("Content-Type").Value())
		require.Equal(t, "answer", string(ack.Body()))
		require.Equal(t, sip.BYE, bye.Method)
		require.NoError(t, cache.ReadBye(req, newBridgeTestTx()))
		require.Equal(t, sip.DialogStateEnded, other.LoadState())
		require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
		require.Equal(t, 1, cache.dialogsLen())
	})
}

func TestDialogForkBlockedByeAndDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, tx, sent, _ := forkedDialog(t, AnswerOptions{}, "")
		blocked := newDialogM5ATx()
		s.UA.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
			sent <- r.Clone()
			if r.IsAck() {
				return newDialogM5ATx(), nil
			}
			return blocked, nil
		})
		losing := forkResponse(s.InviteRequest, "other")
		tx.hook(losing)
		synctest.Wait()
		require.Len(t, sent, 2)
		tx.hook(losing.Clone())
		synctest.Wait()
		require.Len(t, sent, 3)
		require.True(t, (<-sent).IsAck())
		require.Equal(t, sip.BYE, (<-sent).Method)
		require.True(t, (<-sent).IsAck())
		time.Sleep(64 * time.Millisecond)
		synctest.Wait()
		select {
		case <-blocked.Done():
		default:
			t.Fatal("losing BYE exceeded 64*T1")
		}
		tx.hook(losing.Clone())
		synctest.Wait()
		require.Empty(t, sent)
		require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
	})
}

func TestDialogForkCustomACKReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, tx, sent, _ := forkedDialog(t, AnswerOptions{}, "")
		ack := sip.NewRequest(sip.ACK, sip.Uri{})
		ack.SetBody([]byte("answer"))
		require.NoError(t, s.WriteAck(t.Context(), ack))
		tx.hook(s.InviteResponse.Clone())
		synctest.Wait()
		require.Len(t, sent, 2)
		for range 2 {
			outgoing := <-sent
			require.Len(t, outgoing.GetHeaders("Authorization"), 1)
			require.Len(t, outgoing.GetHeaders("Proxy-Authorization"), 1)
			require.Equal(t, "answer", string(outgoing.Body()))
			require.Equal(t, uint32(10), outgoing.CSeq().SeqNo)
		}
	})
}

func TestDialogForkRemoteByeStaysOnItsLeg(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, tx, _, cache := forkedDialog(t, AnswerOptions{ForkPolicy: ForkPolicy{KeepAll: true}}, "")
		second := forkResponse(s.InviteRequest, "second")
		tx.hook(second)
		synctest.Wait()
		id, err := sip.DialogIDFromResponse(second)
		require.NoError(t, err)
		other := s.Leg(id)
		require.NotNil(t, other)
		require.Same(t, s, s.Leg(s.ID))
		req := bridgeRequest(s.InviteRequest, second, sip.BYE, 0, false)
		require.NoError(t, s.ReadBye(req, newBridgeTestTx()))
		require.Equal(t, sip.DialogStateEnded, other.LoadState())
		require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
		require.Same(t, s, cache.loadDialog(s.ID))
	})
}

func TestDialogForkOverflowBound(t *testing.T) {
	for _, answered := range []bool{false, true} {
		t.Run(fmt.Sprintf("answered=%t", answered), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, tx, _, _ := forkedDialog(t, AnswerOptions{ForkPolicy: ForkPolicy{MaxLegs: 1}}, "")
				defer tx.Terminate()
				acks := make(chan string, 100)
				byes := make(chan *dialogM5ATx, 100)
				s.UA.Client.TxRequester = dialogM5ARequester(func(_ context.Context, req *sip.Request) (sip.ClientTransaction, error) {
					reply := newDialogM5ATx()
					if req.IsAck() {
						acks <- req.Recipient.Host
					} else if req.Method == sip.BYE {
						byes <- reply
						if answered {
							reply.responses <- sip.NewResponseFromRequest(req, 200, "OK", nil)
						}
					}
					return reply, nil
				})
				// Even a prompt final leaves a UDP transaction alive for Timer K.
				for i := range 80 {
					tx.hook(forkResponse(s.InviteRequest, fmt.Sprintf("extra%d", i)))
				}
				tx.hook(s.InviteResponse.Clone())
				synctest.Wait()
				require.Len(t, s.Legs(), 1)
				require.Len(t, byes, 64)
				require.Len(t, acks, 65)
				for range 64 {
					require.NotEqual(t, "winner", <-acks)
					(<-byes).Terminate()
				}
				require.Equal(t, "winner", <-acks)
				synctest.Wait()
				time.Sleep(s.UA.Client.Timers().T4)
				synctest.Wait()
				tx.hook(forkResponse(s.InviteRequest, "extra79"))
				synctest.Wait()
				require.Len(t, byes, 1)
				require.Equal(t, "extra79", <-acks)
			})
		})
	}
}

func TestDialogForkLoserACKPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s *DialogClientSession
		var calls int
		policy := ForkPolicy{LoserACK: func(*sip.Response) (string, []byte) {
			calls++
			_ = s.Legs() // the callback may inspect its own dialog
			panic("answer unavailable")
		}}
		s, tx, sent, _ := forkedDialog(t, AnswerOptions{ForkPolicy: policy}, "")
		tx.hook(forkResponse(s.InviteRequest, "loser"))
		synctest.Wait()
		require.Equal(t, 1, calls)
		require.Len(t, sent, 2)
		require.True(t, (<-sent).IsAck())
		require.Equal(t, sip.BYE, (<-sent).Method)
		tx.hook(s.InviteResponse.Clone())
		synctest.Wait()
		require.Len(t, sent, 1)
		require.Equal(t, "winner", (<-sent).Recipient.Host)
		require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
	})
}

func TestDialogForkOfferlessACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, inv := proxyTestSetup(t)
		tx := newDialogM5ATx()
		defer tx.Terminate()
		sent := make(chan *sip.Request, 8)
		p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
			if r.IsInvite() {
				return tx, nil
			}
			sent <- r.Clone()
			reply := newDialogM5ATx()
			reply.responses <- sip.NewResponseFromRequest(r, 200, "OK", nil)
			return reply, nil
		})
		cache := NewDialogClientCache(p.Client, sip.ContactHeader{Address: sip.Uri{Host: "local"}})
		s, err := cache.WriteInvite(t.Context(), inv)
		require.NoError(t, err)
		offer := func(tag string) *sip.Response {
			res := forkResponse(inv, tag)
			res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
			res.SetBody([]byte("v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 9000 RTP/AVP 0\r\nm=video 9002 RTP/AVP 31\r\n"))
			return res
		}
		tx.responses <- offer("winner")
		require.NoError(t, s.WaitAnswer(t.Context(), AnswerOptions{ForkPolicy: ForkPolicy{KeepAll: true}}))
		tx.hook(offer("winner"))
		synctest.Wait()
		require.Empty(t, sent)
		ack := newAckRequestUAC(inv, s.InviteResponse, []byte("winner's answer"))
		require.NoError(t, s.WriteAck(t.Context(), ack))
		tx.hook(offer("winner"))
		tx.hook(offer("other"))
		synctest.Wait()
		require.Len(t, sent, 4)
		for range 2 {
			require.Equal(t, "winner's answer", string((<-sent).Body()))
		}
		other := <-sent
		require.True(t, other.IsAck())
		require.Equal(t, "other", other.Recipient.Host)
		require.Equal(t, "application/sdp", other.GetHeader("Content-Type").Value())
		require.Contains(t, string(other.Body()), "m=audio 0 RTP/AVP 0\r\nm=video 0 RTP/AVP 31\r\n")
		require.Equal(t, sip.BYE, (<-sent).Method)
		require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
	})
}

func TestDialogForkEarlyLegCannotAffectWinner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, inv := proxyTestSetup(t)
		tx, info := newDialogM5ATx(), newDialogM5ATx()
		defer tx.Terminate()
		defer info.Terminate()
		sent := make(chan *sip.Request, 6)
		p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
			if r.IsInvite() {
				return tx, nil
			}
			sent <- r.Clone()
			if r.Method == sip.INFO {
				return info, nil
			}
			return newDialogM5ATx(), nil
		})
		cache := NewDialogClientCache(p.Client, sip.ContactHeader{Address: sip.Uri{Host: "local"}})
		s, err := cache.WriteInvite(t.Context(), inv)
		require.NoError(t, err)
		early := forkResponse(inv, "early")
		early.StatusCode = 183
		tx.responses <- early
		tx.responses <- forkResponse(inv, "winner")
		var pending sip.ClientTransaction
		require.NoError(t, s.WaitAnswer(t.Context(), AnswerOptions{OnResponse: func(r *sip.Response) error {
			if !r.IsProvisional() {
				return nil
			}
			update := bridgeRequest(inv, r, sip.UPDATE, 500, false)
			update.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "early-target"}})
			require.NoError(t, cache.ReadUpdate(update, newBridgeTestTx()))
			var err error
			pending, err = s.TransactionRequest(t.Context(), sip.NewRequest(sip.INFO, sip.Uri{}))
			require.NoError(t, err)
			bye := newBridgeTestTx()
			require.NoError(t, cache.ReadBye(bridgeRequest(inv, r, sip.BYE, 501, false), bye))
			require.Equal(t, 200, bye.result()[0].StatusCode)
			return s.Context().Err()
		}}))
		require.NoError(t, s.Ack(t.Context()))
		require.Len(t, sent, 2)
		request, ack := <-sent, <-sent
		require.Equal(t, "early-target", request.Recipient.Host)
		require.Equal(t, "winner", ack.Recipient.Host)
		info.responses <- sip.NewResponseFromRequest(request, 481, "No Dialog", nil)
		require.Equal(t, 481, (<-pending.Responses()).StatusCode)
		pending.Terminate()
		synctest.Wait()
		require.Empty(t, sent)
		require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
		bye := newBridgeTestTx()
		require.NoError(t, cache.ReadBye(bridgeRequest(inv, s.InviteResponse, sip.BYE, 1, false), bye))
		require.Equal(t, 200, bye.result()[0].StatusCode)
	})
}

func TestEarlyForkLimitAndFinish(t *testing.T) {
	p, inv := proxyTestSetup(t)
	tx := newDialogM5ATx()
	defer tx.Terminate()
	p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
		if r.IsInvite() {
			return tx, nil
		}
		reply := newDialogM5ATx()
		reply.responses <- sip.NewResponseFromRequest(r, 200, "OK", nil)
		return reply, nil
	})
	cache := NewDialogClientCache(p.Client, sip.ContactHeader{Address: sip.Uri{Host: "local"}})
	s, err := cache.WriteInvite(t.Context(), inv)
	require.NoError(t, err)
	s.forkPolicy.MaxLegs = 4
	var r *sip.Response
	for i := range 1000 {
		r = forkResponse(inv, fmt.Sprintf("early%d", i))
		r.StatusCode = 180
		r.AppendHeader(sip.NewHeader("Require", "100rel"))
		seq := sip.RSeqHeader(1)
		r.AppendHeader(&seq)
		_, err = s.Prack(t.Context(), r, nil)
		if i < 4 {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, ErrReliableProvisional)
		}
	}
	require.Len(t, s.Legs(), 4)
	require.Equal(t, 4, cache.dialogsLen())
	require.Len(t, s.prackSequences, 4)
	require.NoError(t, s.Close())
	require.Zero(t, cache.dialogsLen())
	require.Empty(t, s.Legs())
	require.Empty(t, s.prackSequences)
	require.Nil(t, s.recordLeg(r))
}

func TestForkFinishRetainsOnlyTransactionACK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, tx, sent, cache := forkedDialog(t, AnswerOptions{}, "")
		ack := sip.NewRequest(sip.ACK, sip.Uri{})
		ack.SetBody([]byte("answer"))
		require.NoError(t, s.WriteAck(t.Context(), ack))
		first := <-sent
		require.NoError(t, s.Close())
		require.Empty(t, s.Legs())
		require.Zero(t, cache.dialogsLen())
		tx.hook(s.InviteResponse.Clone())
		synctest.Wait()
		require.Len(t, sent, 1)
		replay := <-sent
		require.Equal(t, first.Body(), replay.Body())
		require.Equal(t, first.Via().Value(), replay.Via().Value())
		require.Empty(t, s.Legs())
	})
}

func TestLateForkAfterPrimaryClosedDeduplicatesACKAndBYE(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var loserCalls atomic.Int32
		opts := AnswerOptions{
			ForkPolicy: ForkPolicy{
				LoserACK: func(*sip.Response) (string, []byte) {
					n := loserCalls.Add(1)
					return "application/sdp", fmt.Appendf(nil, "answer-%d", n)
				},
			},
		}
		s, tx, sent, cache := forkedDialog(t, opts, "")
		require.NoError(t, s.WriteAck(t.Context(), sip.NewRequest(sip.ACK, sip.Uri{})))
		<-sent
		require.NoError(t, s.Close())
		require.Empty(t, s.Legs())
		require.Zero(t, cache.dialogsLen())

		late := forkResponse(s.InviteRequest, "late")
		late.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		late.SetBody([]byte("v=0\r\n"))

		for range 3 {
			tx.hook(late.Clone())
			synctest.Wait()
		}

		var acks, byes []*sip.Request
		for len(sent) > 0 {
			req := <-sent
			switch req.Method {
			case sip.ACK:
				acks = append(acks, req)
			case sip.BYE:
				byes = append(byes, req)
			}
		}
		require.Equal(t, int32(1), loserCalls.Load())
		require.Len(t, acks, 3)
		for _, ack := range acks {
			require.Equal(t, "answer-1", string(ack.Body()))
			require.Equal(t, "late", ack.Recipient.Host)
		}
		require.Len(t, byes, 1)
		require.Empty(t, s.Legs())
	})
}
