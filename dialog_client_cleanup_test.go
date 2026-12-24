package gosip

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func TestProceedingInviteCleanup(t *testing.T) {
	for _, mode := range []string{"callback", "PRACK", "Close"} {
		t.Run(mode, func(t *testing.T) {
			p, _ := proxyTestSetup(t)
			prack := newDialogM5ATx()
			defer prack.Terminate()
			p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
				prack.responses <- sip.NewResponseFromRequest(r, 481, "No matching dialog", nil)
				return prack, nil
			})
			inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
			proceeding := make(chan struct{})
			requester := siptest.ClientTxRequesterResponder{OnRequest: func(req *sip.Request, w *siptest.ClientTxResponder) {
				r := sip.NewResponseFromRequest(req, 183, "Progress", nil)
				r.AppendHeader(sip.NewHeader("Require", "100rel"))
				seq := sip.RSeqHeader(1)
				r.AppendHeader(&seq)
				w.Receive(r)
				close(proceeding)
			}}
			tx, err := requester.Request(t.Context(), inv)
			require.NoError(t, err)
			defer tx.Terminate()
			<-proceeding
			s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: p.Client}, inviteTx: tx}
			s.Init()
			switch mode {
			case "callback":
				rejected := errors.New("callback rejected provisional")
				require.ErrorIs(t, s.WaitAnswer(t.Context(), AnswerOptions{OnResponse: func(*sip.Response) error { return rejected }}), rejected)
			case "PRACK":
				// A rejected PRACK ends only its own branch. The INVITE waits
				// for another answer, or until the caller gives up.
				ctx, giveUp := context.WithCancelCause(t.Context())
				stopped := make(chan error, 1)
				go func() { stopped <- s.WaitAnswer(ctx, AnswerOptions{AutoPrack: true}) }()
				select {
				case err := <-stopped:
					t.Fatalf("a rejected PRACK ended the INVITE: %v", err)
				case <-prack.released:
				case <-time.After(time.Second):
					t.Fatal("PRACK response was not processed")
				}
				giveUp(ErrWaitAnswerForceCancel)
				require.ErrorIs(t, <-stopped, context.Canceled)
			case "Close":
				require.NoError(t, s.Close())
			}
			select {
			case <-tx.Done():
			case <-time.After(time.Second):
				t.Fatal("INVITE still in Proceeding")
			}
		})
	}
}

func TestClientDoRetainsCompletedTransaction(t *testing.T) {
	for _, method := range []sip.RequestMethod{sip.INVITE, sip.OPTIONS} {
		t.Run(string(method), func(t *testing.T) {
			client := testClient(t, func(req *sip.Request) *sip.Response {
				return sip.NewResponseFromRequest(req, 486, "Busy Here", nil)
			})
			requester := client.TxRequester
			var tx sip.ClientTransaction
			client.TxRequester = dialogM5ARequester(func(ctx context.Context, r *sip.Request) (sip.ClientTransaction, error) {
				var err error
				tx, err = requester.Request(ctx, r)
				return tx, err
			})
			req := sip.NewRequest(method, sip.Uri{User: "peer", Host: "example.test"})
			res, err := client.Do(t.Context(), req)
			require.NoError(t, err)
			require.Equal(t, 486, res.StatusCode)
			defer tx.Terminate()
			// Terminate closes the FSM synchronously, before Done is published.
			require.True(t, tx.OnTerminate(func(string, error) {}), "Do aborted completed transaction")
		})
	}
}

func TestDialogRejectedAnswerCleanup(t *testing.T) {
	p, inv := proxyTestSetup(t)
	inv.SetBody([]byte("offer"))
	tx := newDialogM5ATx()
	defer tx.Terminate()
	sent := make(chan sip.RequestMethod, 4)
	p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, req *sip.Request) (sip.ClientTransaction, error) {
		sent <- req.Method
		reply := newDialogM5ATx()
		reply.responses <- sip.NewResponseFromRequest(req, 200, "OK", nil)
		return reply, nil
	})
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: p.Client}, inviteTx: tx}
	s.Init()
	tx.responses <- forkResponse(inv, "callee")
	rejected := errors.New("unusable answer")
	err := s.WaitAnswer(t.Context(), AnswerOptions{OnResponse: func(*sip.Response) error { return rejected }})
	require.ErrorIs(t, err, rejected)
	require.ErrorIs(t, s.err(), rejected)
	require.Eventually(t, func() bool { return len(sent) == 2 }, time.Second, time.Millisecond)
	require.Equal(t, sip.ACK, <-sent)
	require.Equal(t, sip.BYE, <-sent)
}

func TestDialogReleasedByeEndsSession(t *testing.T) {
	s, _, sent, cache := forkedDialog(t, AnswerOptions{}, "")
	tx, err := s.TransactionRequest(t.Context(), sip.NewRequest(sip.BYE, sip.Uri{}))
	require.NoError(t, err)
	tx.Release()
	require.Equal(t, sip.BYE, (<-sent).Method)
	require.Equal(t, sip.DialogStateEnded, s.LoadState())
	require.Nil(t, cache.loadDialog(s.ID))
}
