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
			client := testClient(t, func(r *sip.Request) *sip.Response {
				return sip.NewResponseFromRequest(r, 481, "No matching dialog", nil)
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
			s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: client}, inviteTx: tx}
			s.Init()
			switch mode {
			case "callback":
				rejected := errors.New("callback rejected provisional")
				require.ErrorIs(t, s.WaitAnswer(t.Context(), AnswerOptions{OnResponse: func(*sip.Response) error { return rejected }}), rejected)
			case "PRACK":
				var failure *ErrDialogResponse
				require.ErrorAs(t, s.WaitAnswer(t.Context(), AnswerOptions{AutoPrack: true}), &failure)
				require.Equal(t, 481, failure.Res.StatusCode)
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
