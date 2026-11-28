package gosip

import (
	"context"
	"github.com/icholy/digest"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

type m5aResponseTimeline struct {
	sip.ServerTransaction
	mu                 sync.Mutex
	times              []time.Time
	firstResponseDelay time.Duration
}

func (tx *m5aResponseTimeline) Respond(res *sip.Response) error {
	first := false
	if res.IsSuccess() {
		tx.mu.Lock()
		tx.times = append(tx.times, time.Now())
		first = len(tx.times) == 1
		tx.mu.Unlock()
	}
	err := tx.ServerTransaction.Respond(res)
	if first && err == nil && tx.firstResponseDelay > 0 {
		time.Sleep(tx.firstResponseDelay)
	}
	return err
}

func TestM5AAcceptanceUASAbsoluteDeadlineAndBackoff(t *testing.T) {
	t.Run("normal", func(t *testing.T) { testM5AUASDeadline(t, 0) })
	t.Run("transaction-deadline-precedes-TU-deadline", func(t *testing.T) { testM5AUASDeadline(t, 20*time.Millisecond) })
}

func testM5AUASDeadline(t *testing.T, firstDelay time.Duration) {
	t.Helper()
	timers := sip.NewTimers(2*time.Millisecond, 8*time.Millisecond, time.Millisecond)
	ua, err := NewUA(WithUserAgentTimers(timers))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ua.Close()) })
	client, err := NewClient(ua)
	require.NoError(t, err)
	byes := make(chan *sip.Request, 1)
	client.TxRequester = &siptest.ClientTxRequester{OnRequest: func(req *sip.Request) *sip.Response {
		if req.Method == sip.BYE {
			byes <- req.Clone()
		}
		return sip.NewResponseFromRequest(req, 200, "OK", nil)
	}}
	invite, _, _ := createTestInvite(t, "sip:peer@example.test", "UDP", "127.0.0.1:5060")
	invite.AppendHeader(&sip.ContactHeader{Address: sip.Uri{User: "caller", Host: "caller.example.test"}})
	recorderTimers := timers
	if firstDelay == 0 {
		recorderTimers.TimerL = 128 * timers.T1
	}
	recorder := siptest.NewServerTxRecorder(invite, recorderTimers)
	defer recorder.Terminate()
	timeline := &m5aResponseTimeline{ServerTransaction: recorder, firstResponseDelay: firstDelay}
	dialogUA := DialogUA{Client: client, ContactHDR: sip.ContactHeader{Address: sip.Uri{Host: "callee.example.test"}}}
	session, err := dialogUA.ReadInvite(invite, timeline)
	require.NoError(t, err)
	response := sip.NewResponseFromRequest(session.InviteRequest, 200, "OK", nil)
	finished := make(chan error, 1)
	start := time.Now()
	go func() { finished <- session.WriteResponse(response) }()
	select {
	case err = <-finished:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("UAS retransmission failed to stop at its absolute deadline")
	}
	require.GreaterOrEqual(t, time.Since(start), 64*timers.T1)
	require.Less(t, time.Since(start), 64*timers.T1+50*time.Millisecond)
	require.Equal(t, sip.DialogStateEnded, session.LoadState())
	select {
	case bye := <-byes:
		require.Equal(t, "caller.example.test", bye.Recipient.Host)
		require.Equal(t, sip.BYE, bye.CSeq().MethodName)
	case <-time.After(time.Second):
		t.Fatal("unacknowledged UAS did not send BYE")
	}
	timeline.mu.Lock()
	observed := append([]time.Time(nil), timeline.times...)
	timeline.mu.Unlock()
	require.GreaterOrEqual(t, len(observed), 4)
	for i, want := range []time.Duration{timers.T1, 2 * timers.T1, timers.T2} {
		require.GreaterOrEqual(t, observed[i+1].Sub(observed[i]), want)
	}
	for i := 4; i < len(observed); i++ {
		require.GreaterOrEqual(t, observed[i].Sub(observed[i-1]), timers.T2)
	}
	// A late ACK must leave the timed-out session terminal.
	ack := invite.Clone()
	ack.Method = sip.ACK
	ack.CSeq().MethodName = sip.ACK
	require.NoError(t, session.ReadAck(ack, nil))
	require.Equal(t, sip.DialogStateEnded, session.LoadState())
}

func TestM5AAcceptanceAuthAfterTargetRefresh(t *testing.T) {
	var session *DialogClientSession
	calls := 0
	client := testClient(t, func(req *sip.Request) *sip.Response {
		calls++
		if calls == 1 {
			session.targetMu.Lock()
			session.remoteTarget = &sip.Uri{Host: "refreshed.example.test"}
			session.targetMu.Unlock()
			res := sip.NewResponseFromRequest(req, 401, "Unauthorized", nil)
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="test", nonce="nonce", algorithm=SHA-256, qop="auth"`))
			return res
		}
		header := req.GetHeader("Authorization")
		require.NotNil(t, header)
		credentials, err := digest.ParseCredentials(header.Value())
		require.NoError(t, err)
		require.Equal(t, req.Recipient.String(), credentials.URI, "authentication must follow the final route plan")
		require.Equal(t, "refreshed.example.test", req.Recipient.Host)
		return sip.NewResponseFromRequest(req, 200, "OK", nil)
	})
	invite, _, _ := createTestInvite(t, "sip:peer@example.test", "UDP", "127.0.0.1:5060")
	answer := sip.NewResponseFromRequest(invite, 200, "OK", nil)
	answer.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "initial.example.test"}})
	session = &DialogClientSession{Dialog: Dialog{InviteRequest: invite, InviteResponse: answer}, UA: &DialogUA{Client: client}, auth: DigestAuth{Username: "user", Password: "password"}}
	session.Init()
	_, err := session.Do(context.Background(), sip.NewRequest(sip.BYE, sip.Uri{}))
	require.NoError(t, err)
	require.Equal(t, 2, calls)
}

func TestM5AAcceptanceCacheGlarePreservesSession(t *testing.T) {
	client := testClient(t, func(req *sip.Request) *sip.Response { return sip.NewResponseFromRequest(req, 200, "OK", nil) })
	cache := NewDialogServerCache(client, sip.ContactHeader{Address: sip.Uri{Host: "local.example.test"}})
	invite, _, _ := createTestInvite(t, "sip:peer@example.test", "UDP", "127.0.0.1:5060")
	invite.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "remote.example.test"}})
	initial := siptest.NewServerTxRecorder(invite)
	defer initial.Terminate()
	session, err := cache.ReadInvite(invite, initial)
	require.NoError(t, err)
	session.setState(sip.DialogStateConfirmed)
	outgoing := sip.NewRequest(sip.INVITE, sip.Uri{Host: "remote.example.test"})
	require.NoError(t, session.beginLocalInvite(outgoing))
	defer session.finishLocalInvite(outgoing)
	incoming := session.InviteRequest.Clone()
	incoming.CSeq().SeqNo++
	transaction := siptest.NewServerTxRecorder(incoming)
	defer transaction.Terminate()
	_, err = cache.ReadInvite(incoming, transaction)
	require.ErrorIs(t, err, ErrDialogRequestPending)
	responses := transaction.Result()
	require.Len(t, responses, 1)
	require.Equal(t, 491, responses[0].StatusCode)
	matched, err := cache.MatchDialogRequest(incoming)
	require.NoError(t, err)
	require.Same(t, session, matched)
	require.Equal(t, sip.DialogStateConfirmed, session.LoadState())
}
