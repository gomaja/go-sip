package gosip

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func TestM5BPrackOrderDuplicatesAndForks(t *testing.T) {
	var sent []*sip.Request
	client := testClient(t, func(r *sip.Request) *sip.Response {
		sent = append(sent, r.Clone())
		return sip.NewResponseFromRequest(r, 200, "OK", nil)
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: client}}
	s.Init()
	makeResponse := func(tag string, n uint32) *sip.Response {
		r := sip.NewResponseFromRequest(inv, 183, "Progress", nil)
		r.To().Params.Add("tag", tag)
		r.AppendHeader(sip.NewHeader("Require", "100rel"))
		v := sip.RSeqHeader(n)
		r.AppendHeader(&v)
		r.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: tag}})
		return r
	}
	for _, n := range []uint32{10, 10, 12, 11, 12, 11} {
		_, err := s.Prack(context.Background(), makeResponse("one", n), nil)
		require.NoError(t, err)
	}
	require.Len(t, sent, 3)
	for i, r := range sent {
		require.Equal(t, uint32(10+i), r.RAck().RSeq)
		require.Equal(t, "one", r.Recipient.Host)
		require.Nil(t, r.Contact())
		require.Equal(t, inv.CSeq().SeqNo, r.RAck().CSeq)
	}
	_, err := s.Prack(context.Background(), makeResponse("two", 40), nil)
	require.NoError(t, err)
	require.Len(t, sent, 4)
	require.Equal(t, "two", sent[3].Recipient.Host)
}
func TestM5BReliableResponsePrackAndUnmatched(t *testing.T) {
	timers := sip.NewTimers(2*time.Millisecond, 8*time.Millisecond, time.Millisecond)
	ua, err := NewUA(WithUserAgentTimers(timers))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ua.Close()) })
	client, err := NewClient(ua)
	require.NoError(t, err)
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	inv.AppendHeader(sip.NewHeader("Supported", "100rel"))
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "peer"}})
	tx := siptest.NewServerTxRecorder(inv)
	defer tx.Terminate()
	dua := DialogUA{Client: client, ContactHDR: sip.ContactHeader{Address: sip.Uri{Host: "local"}}}
	s, err := dua.ReadInvite(inv, tx)
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() { result <- s.RespondReliable(context.Background(), 183, "Progress", []byte("sdp")) }()
	require.Eventually(t, func() bool { return len(tx.Result()) >= 2 }, time.Second, time.Millisecond)
	responses := tx.Result()
	require.Equal(t, responses[0].RSeq(), responses[1].RSeq())
	req := s.InviteRequest.Clone()
	req.Method = sip.PRACK
	req.CSeq().MethodName = sip.PRACK
	req.CSeq().SeqNo++
	req.AppendHeader(&sip.RAckHeader{RSeq: uint32(*responses[0].RSeq()), CSeq: inv.CSeq().SeqNo, Method: sip.INVITE})
	ptx := siptest.NewServerTxRecorder(req)
	defer ptx.Terminate()
	require.NoError(t, s.ReadPrack(req, ptx))
	require.Equal(t, 200, ptx.Result()[0].StatusCode)
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("reliable response did not stop")
	}
	bad := siptest.NewServerTxRecorder(req)
	defer bad.Terminate()
	require.Error(t, s.ReadPrack(req, bad))
	require.Equal(t, 481, bad.Result()[0].StatusCode)
}
func TestM5BPrackConcurrentDuplicate(t *testing.T) {
	var mu sync.Mutex
	var count int
	client := testClient(t, func(r *sip.Request) *sip.Response {
		mu.Lock()
		count++
		mu.Unlock()
		return sip.NewResponseFromRequest(r, 200, "OK", nil)
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: client}}
	s.Init()
	res := sip.NewResponseFromRequest(inv, 180, "Ringing", nil)
	res.AppendHeader(sip.NewHeader("Require", "100rel"))
	n := sip.RSeqHeader(20)
	res.AppendHeader(&n)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			_, err := s.Prack(context.Background(), res, nil)
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, 1, count)
}

func TestM5BAutoPrackEarlyDialog(t *testing.T) {
	sent := make(chan *sip.Request, 8)
	client := testClient(t, func(r *sip.Request) *sip.Response {
		sent <- r.Clone()
		return sip.NewResponseFromRequest(r, 200, "OK", nil)
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	tx := newDialogM5ATx()
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: client}, inviteTx: tx}
	s.Init()
	provisional := sip.NewResponseFromRequest(inv, 183, "Progress", nil)
	provisional.AppendHeader(sip.NewHeader("Require", "100rel"))
	n := sip.RSeqHeader(4)
	provisional.AppendHeader(&n)
	provisional.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "early"}})
	tx.responses <- provisional
	tx.responses <- provisional.Clone()
	tx.responses <- sip.NewResponseFromRequest(inv, 200, "OK", nil)
	require.NoError(t, s.WaitAnswer(context.Background(), AnswerOptions{AutoPrack: true}))
	require.Len(t, sent, 1)
	req := <-sent
	require.Equal(t, sip.PRACK, req.Method)
	require.Equal(t, "early", req.Recipient.Host)
}

func newM5BReliableSession(t *testing.T) (*DialogServerSession, *siptest.ServerTxRecorder) {
	t.Helper()
	ua, err := NewUA(WithUserAgentTimers(sip.NewTimers(time.Millisecond, 4*time.Millisecond, time.Millisecond)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ua.Close()) })
	client, err := NewClient(ua)
	require.NoError(t, err)
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	inv.AppendHeader(sip.NewHeader("Supported", "100rel"))
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "peer"}})
	tx := siptest.NewServerTxRecorder(inv)
	t.Cleanup(tx.Terminate)
	dua := DialogUA{Client: client, ContactHDR: sip.ContactHeader{Address: sip.Uri{Host: "local"}}}
	s, err := dua.ReadInvite(inv, tx)
	require.NoError(t, err)
	return s, tx
}
func TestM5BReliableDeadlineAndValidation(t *testing.T) {
	s, tx := newM5BReliableSession(t)
	for _, status := range []int{100, 200, -1} {
		require.ErrorIs(t, s.RespondReliable(context.Background(), status, "test", nil), ErrReliableProvisional)
	}
	start := time.Now()
	require.ErrorIs(t, s.RespondReliable(context.Background(), 183, "Progress", nil), ErrReliableProvisional)
	require.GreaterOrEqual(t, time.Since(start), 60*time.Millisecond)
	require.Less(t, time.Since(start), time.Second)
	require.Greater(t, len(tx.Result()), 4)
	s.InviteRequest.RemoveHeader("Supported")
	require.ErrorIs(t, s.RespondReliable(context.Background(), 180, "Ringing", nil), ErrReliableProvisional)
}
func TestM5BReliableWaitCancellationAndClose(t *testing.T) {
	s, tx := newM5BReliableSession(t)
	result := make(chan error, 1)
	go func() { result <- s.RespondReliable(context.Background(), 180, "Ringing", nil) }()
	require.Eventually(t, func() bool { return len(tx.Result()) > 0 }, time.Second, time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, s.RespondReliable(ctx, 183, "Progress", nil), context.DeadlineExceeded)
	require.NoError(t, s.Close())
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("Close did not stop reliable retransmission")
	}
	require.ErrorIs(t, s.RespondReliable(context.Background(), 180, "Ringing", nil), context.Canceled)
}

func TestM5BPrackFailureStillSuppressesDuplicate(t *testing.T) {
	var sends int
	client := testClient(t, func(r *sip.Request) *sip.Response { return sip.NewResponseFromRequest(r, 200, "OK", nil) })
	client.TxRequester = dialogM5ARequester(func(context.Context, *sip.Request) (sip.ClientTransaction, error) {
		sends++
		return nil, errors.New("transport failed")
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: client}}
	s.Init()
	res := sip.NewResponseFromRequest(inv, 180, "Ringing", nil)
	res.AppendHeader(sip.NewHeader("Require", "100rel"))
	n := sip.RSeqHeader(8)
	res.AppendHeader(&n)
	_, err := s.Prack(context.Background(), res, nil)
	require.Error(t, err)
	ignored, err := s.Prack(context.Background(), res, nil)
	require.NoError(t, err)
	require.Nil(t, ignored)
	require.Equal(t, 1, sends)
}

func TestM5BReliableFinalResponseOrdering(t *testing.T) {
	t.Run("unacknowledged SDP blocks final success", func(t *testing.T) {
		s, tx := newM5BReliableSession(t)
		done := make(chan error, 1)
		go func() {
			done <- s.RespondReliable(context.Background(), 183, "Progress", []byte("offer"), sip.NewHeader("Content-Type", "application/sdp"))
		}()
		require.Eventually(t, func() bool { return len(tx.Result()) > 0 }, time.Second, time.Millisecond)
		require.ErrorIs(t, s.Respond(200, "OK", nil), ErrReliableProvisional)
		s.prepareMu.Lock()
		status := s.InviteResponse.StatusCode
		s.prepareMu.Unlock()
		require.Equal(t, 183, status)
		require.NoError(t, s.Close())
		require.ErrorIs(t, <-done, context.Canceled)
	})
	t.Run("final success stops bodyless provisional", func(t *testing.T) {
		s, tx := newM5BReliableSession(t)
		done := make(chan error, 1)
		go func() { done <- s.RespondReliable(context.Background(), 180, "Ringing", nil) }()
		require.Eventually(t, func() bool { return len(tx.Result()) > 0 }, time.Second, time.Millisecond)
		final := make(chan error, 1)
		go func() { final <- s.Respond(200, "OK", nil) }()
		require.Eventually(t, func() bool {
			for _, r := range tx.Result() {
				if r.StatusCode == 200 {
					return true
				}
			}
			return false
		}, time.Second, time.Millisecond)
		require.NoError(t, <-done)
		ack := s.InviteRequest.Clone()
		ack.Method = sip.ACK
		ack.CSeq().MethodName = sip.ACK
		require.NoError(t, s.ReadAck(ack, nil))
		require.NoError(t, <-final)
		require.Equal(t, 200, s.InviteResponse.StatusCode)
		require.ErrorIs(t, s.RespondReliable(context.Background(), 183, "Progress", nil), ErrReliableProvisional)
		responses := tx.Result()
		seenFinal := false
		for _, r := range responses {
			if r.StatusCode == 200 {
				seenFinal = true
			}
			if seenFinal {
				require.False(t, r.IsProvisional())
			}
		}
	})
}
