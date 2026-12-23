package gosip

import (
	"context"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func TestM5BUpdateGlareRetriesWithNewSequence(t *testing.T) {
	var requests []*sip.Request
	client := testClient(t, func(req *sip.Request) *sip.Response {
		requests = append(requests, req.Clone())
		status := 491
		if len(requests) == 2 {
			status = 200
		}
		res := sip.NewResponseFromRequest(req, status, "test", nil)
		res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "refreshed.example"}})
		return res
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	initial := sip.NewResponseFromRequest(inv, 183, "Session Progress", nil)
	initial.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "early.example"}})
	session := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: initial}, UA: &DialogUA{Client: client, GlareRetryScale: 0.00001}}
	session.Init()
	res, err := session.Do(context.Background(), sip.NewRequest(sip.UPDATE, sip.Uri{}))
	require.NoError(t, err)
	require.Equal(t, 200, res.StatusCode)
	require.Len(t, requests, 2)
	require.Equal(t, requests[0].CSeq().SeqNo+1, requests[1].CSeq().SeqNo)
	require.NotEqual(t, requests[0].Via().Value(), requests[1].Via().Value())
	require.Equal(t, "early.example", requests[1].Recipient.Host, "491 must not commit target refresh")
	require.Equal(t, "refreshed.example", session.remoteTarget.Host)
	bye := sip.NewRequest(sip.BYE, sip.Uri{})
	session.buildReq(bye)
	require.Equal(t, "refreshed.example", bye.NextHop().Host)
	require.Empty(t, bye.MessageData.Transport())
}

func TestM5BRejectedUpdatePreservesRemoteTarget(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	d := Dialog{InviteRequest: inv, remoteTarget: &sip.Uri{Host: "original.example"}}
	d.Init()
	req := inv.Clone()
	req.Method = sip.UPDATE
	req.CSeq().MethodName = sip.UPDATE
	req.CSeq().SeqNo++
	req.RemoveHeader("Contact")
	req.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "malicious.example"}})
	tx := siptest.NewServerTxRecorder(req)
	defer tx.Terminate()
	require.NoError(t, d.ReadRequest(req, tx))
	require.NoError(t, d.RespondRequest(req, tx, sip.NewResponseFromRequest(req, 488, "Not Acceptable Here", nil)))
	require.Equal(t, "original.example", d.remoteTarget.Host)
}

func TestM5BCancelCarriesMandatoryHeadersAndOwnsURI(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com;transport=tcp", "tcp", "127.0.0.1")
	inv.SetBody([]byte("offer"))
	inv.Flow = "flow-id"
	maxf := sip.MaxForwardsHeader(25)
	inv.AppendHeader(&maxf)
	cancel := sip.NewCancelRequest(inv)
	require.NotNil(t, cancel.MaxForwards())
	require.EqualValues(t, 25, cancel.MaxForwards().Val())
	require.NotNil(t, cancel.ContentLength())
	require.EqualValues(t, 0, *cancel.ContentLength())
	require.Empty(t, cancel.Body())
	require.Equal(t, inv.Flow, cancel.Flow)
	cancel.Recipient.UriParams.Add("transport", "udp")
	require.Equal(t, "tcp", inv.Recipient.UriParams.GetOr("transport", ""))
	*cancel.MaxForwards() = 0
	require.EqualValues(t, 25, inv.MaxForwards().Val())
}

func TestDialogPartialCancel(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "TCP", "127.0.0.1")
	res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	client := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: res}, UA: &DialogUA{}}
	server := &DialogServerSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: res}, ua: &DialogUA{}}
	client.Init()
	server.Init()
	for side, build := range map[string]func(*sip.Request){"client": client.buildReq, "server": server.buildReq} {
		reinvite := sip.NewRequest(sip.INVITE, inv.Recipient)
		build(reinvite)
		reinvite.AppendHeader(inv.Via().Clone())
		reinvite.CSeq().SeqNo = 42
		for _, missing := range []string{"From", "To", "Call-ID"} {
			t.Run(side+"/"+missing, func(t *testing.T) {
				cancel := sip.NewCancelRequest(reinvite)
				require.True(t, cancel.RemoveHeader(missing))
				build(cancel)
				require.Equal(t, reinvite.From(), cancel.From())
				require.Equal(t, reinvite.To(), cancel.To())
				require.Equal(t, reinvite.CallID(), cancel.CallID())
				require.Equal(t, reinvite.Via(), cancel.Via())
				require.Equal(t, &sip.CSeqHeader{SeqNo: 42, MethodName: sip.CANCEL}, cancel.CSeq())
			})
		}
	}
}

func TestM5BInfoAdvertisementCommitsAfterAcceptance(t *testing.T) {
	for _, status := range []int{200, 469} {
		t.Run(sip.NewResponse(status, "test").StartLine(), func(t *testing.T) {
			inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
			client := testClient(t, func(req *sip.Request) *sip.Response {
				res := sip.NewResponseFromRequest(req, status, "test", nil)
				res.AppendHeader(sip.NewHeader("Recv-Info", "next-package"))
				return res
			})
			res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
			session := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: res}, UA: &DialogUA{Client: client}}
			session.Init()
			session.ReadRecvInfo([]sip.Header{sip.NewHeader("Recv-Info", "old-package")})
			_, err := session.Do(context.Background(), sip.NewRequest(sip.INFO, sip.Uri{}))
			require.NoError(t, err)
			_, err = session.infoRequest("next-package", "text/plain", nil, nil)
			if status == 200 {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestM5BReliableResponseAllowsSynchronousPrack(t *testing.T) {
	client := testClient(t, func(req *sip.Request) *sip.Response { return sip.NewResponseFromRequest(req, 200, "OK", nil) })
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "peer.example"}})
	inv.AppendHeader(sip.NewHeader("Supported", "100rel"))
	tx := newBridgeTestTx()
	dua := DialogUA{Client: client, ContactHDR: sip.ContactHeader{Address: sip.Uri{Host: "local.example"}}}
	session, err := dua.ReadInvite(inv, tx)
	require.NoError(t, err)
	tx.onResponse = func(res *sip.Response) {
		if res.RSeq() == nil {
			return
		}
		req := session.InviteRequest.Clone()
		req.Method = sip.PRACK
		req.CSeq().MethodName = sip.PRACK
		req.CSeq().SeqNo++
		req.AppendHeader(&sip.RAckHeader{RSeq: uint32(*res.RSeq()), CSeq: inv.CSeq().SeqNo, Method: sip.INVITE})
		if err := session.ReadPrack(req, newBridgeTestTx()); err != nil {
			t.Error(err)
		}
	}
	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() { done <- session.RespondReliable(ctx, 183, "Session Progress", nil) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("synchronous PRACK deadlocked response writer")
	}
}

func TestM5BEarlyUpdateFromResponseCallback(t *testing.T) {
	var update *sip.Request
	client := testClientResponder(t, func(req *sip.Request, w *siptest.ClientTxResponder) {
		if req.IsInvite() {
			early := sip.NewResponseFromRequest(req, 183, "Session Progress", nil)
			early.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "early-target.example"}})
			early.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "proxy.example", UriParams: sip.HeaderParams{{K: "lr"}}}})
			early.AppendHeader(sip.NewHeader("Recv-Info", "dtmf"))
			w.Receive(early)
			final := sip.NewResponseFromRequest(req, 200, "OK", nil)
			final.To().Params = early.To().Params.Clone()
			final.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "confirmed.example"}})
			w.Receive(final)
			return
		}
		update = req.Clone()
		w.Receive(sip.NewResponseFromRequest(req, 200, "OK", nil))
	})
	dua := DialogUA{Client: client, ContactHDR: sip.ContactHeader{Address: sip.Uri{Host: "local.example"}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	session, err := dua.Invite(ctx, sip.Uri{Host: "original.example"}, nil)
	require.NoError(t, err)
	defer session.inviteTx.Terminate()
	require.NoError(t, session.WaitAnswer(ctx, AnswerOptions{OnResponse: func(res *sip.Response) error {
		if res.StatusCode != 183 {
			return nil
		}
		_, infoErr := session.infoRequest("dtmf", "text/plain", nil, nil)
		require.NoError(t, infoErr)
		_, err := session.Update(ctx, nil)
		require.NoError(t, err)
		require.Equal(t, res.To().Params.GetOr("tag", ""), update.To().Params.GetOr("tag", ""))
		require.Equal(t, "early-target.example", update.Recipient.Host)
		require.Equal(t, "proxy.example", update.Route().Address.Host)
		return nil
	}}))
}
