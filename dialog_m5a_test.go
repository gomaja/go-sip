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

func TestM5ADialogRoutePlanner(t *testing.T) {
	target := sip.Uri{User: "peer", Host: "target", UriParams: sip.HeaderParams{{K: "transport", V: "tcp"}}}
	for _, tc := range []struct {
		name   string
		set    []sip.Uri
		uri    string
		routes []string
	}{
		{"direct", nil, "sip:peer@target;transport=tcp", nil},
		{"loose", []sip.Uri{{Host: "proxy", UriParams: sip.HeaderParams{{K: "lr"}}}}, "sip:peer@target;transport=tcp", []string{"sip:proxy;lr"}},
		{"strict", []sip.Uri{{Host: "strict", UriParams: sip.HeaderParams{{K: "method", V: "INVITE"}}, Headers: sip.HeaderParams{{K: "Subject", V: "x"}}}, {Host: "next"}}, "sip:strict", []string{"sip:next", "sip:peer@target;transport=tcp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uri, routes, _ := sip.PlanRoute(target, tc.set)
			require.Equal(t, tc.uri, uri.String())
			require.Len(t, routes, len(tc.routes))
			for i := range routes {
				require.Equal(t, tc.routes[i], routes[i].String())
				routes[i].UriParams.Add("mutated", "yes")
			}
			require.False(t, target.UriParams.Has("mutated"))
			if len(tc.set) > 0 {
				require.False(t, tc.set[0].UriParams.Has("mutated"))
			}
		})
	}
}

func TestM5AEndedStateAndUnsubscribe(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	d := Dialog{InviteRequest: inv}
	d.Init()
	watch, unsubscribe := d.WatchState()
	unsubscribe()
	unsubscribe()
	_, ok := <-watch
	require.False(t, ok)
	watch, _ = d.WatchState()
	d.setState(sip.DialogStateEstablished)
	d.setState(sip.DialogStateEnded)
	d.setState(sip.DialogStateConfirmed)
	require.Equal(t, sip.DialogStateEstablished, <-watch)
	require.Equal(t, sip.DialogStateEnded, <-watch)
	_, ok = <-watch
	require.False(t, ok)
	require.Equal(t, sip.DialogStateEnded, d.LoadState())
	require.ErrorIs(t, d.Context().Err(), context.Canceled)
	ended, _ := d.WatchState()
	_, ok = <-ended
	require.False(t, ok)
}

func TestM5AAtomicCSeqAndReferencedACK(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: res}, UA: &DialogUA{}}
	s.Init()
	const workers = 64
	seqs := make(chan uint32, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() { req := sip.NewRequest(sip.INFO, sip.Uri{}); s.buildReq(req); seqs <- req.CSeq().SeqNo })
	}
	wg.Wait()
	close(seqs)
	seen := map[uint32]bool{}
	for n := range seqs {
		require.False(t, seen[n])
		seen[n] = true
		require.Greater(t, n, inv.CSeq().SeqNo)
	}
	ack := newAckRequestUAC(inv, res, nil)
	s.buildReq(ack)
	require.Equal(t, inv.CSeq().SeqNo, ack.CSeq().SeqNo)
	cancel := sip.NewCancelRequest(inv)
	s.buildReq(cancel)
	require.Equal(t, inv.CSeq().SeqNo, cancel.CSeq().SeqNo)
	require.Equal(t, sip.CANCEL, cancel.CSeq().MethodName)
	require.Equal(t, inv.CSeq().SeqNo+workers, s.CSEQ())
}

func TestM5ARemoteOrderingAndACK(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	s := &DialogServerSession{Dialog: Dialog{InviteRequest: inv}}
	s.Init()
	req := inv.Clone()
	req.Method = sip.INFO
	req.CSeq().MethodName = sip.INFO
	for _, seq := range []uint32{inv.CSeq().SeqNo - 1, inv.CSeq().SeqNo} {
		req.CSeq().SeqNo = seq
		tx := siptest.NewServerTxRecorder(req)
		require.ErrorIs(t, s.ReadRequest(req, tx), ErrDialogInvalidCseq)
		require.Equal(t, 500, tx.Result()[0].StatusCode)
		tx.Terminate()
	}
	req.CSeq().SeqNo = inv.CSeq().SeqNo + 2
	require.NoError(t, s.ReadRequest(req, nil))
	ack := inv.Clone()
	ack.Method = sip.ACK
	ack.CSeq().MethodName = sip.ACK
	require.NoError(t, s.ReadAck(ack, nil))
	s.setState(sip.DialogStateEnded)
	require.NoError(t, s.ReadAck(ack, nil))
	require.Equal(t, sip.DialogStateEnded, s.LoadState())
}

func TestM5AForkLegIsolation(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}}
	for _, tag := range []string{"first", "second"} {
		res := sip.NewResponseFromRequest(inv, 180, "Ringing", nil)
		res.To().Params.Add("tag", tag)
		res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: tag}})
		res.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "proxy-" + tag}})
		require.NotNil(t, s.recordLeg(res))
		res.StatusCode = 200
		s.recordLeg(res)
	}
	legs := s.Legs()
	require.Len(t, legs, 2)
	for i := range legs {
		leg := legs[i]
		tag, _ := leg.Response.To().Params.Get("tag")
		require.Equal(t, tag, leg.RemoteTarget.Host)
		require.Equal(t, "proxy-"+tag, leg.RouteSet[0].Host)
		require.True(t, leg.Confirmed)
		leg.Response.To().Params.Add("tag", "mutated")
		leg.RouteSet[0].Host = "mutated"
	}
	for _, leg := range s.Legs() {
		tag, _ := leg.Response.To().Params.Get("tag")
		require.NotEqual(t, "mutated", tag)
		require.NotEqual(t, "mutated", leg.RouteSet[0].Host)
	}
}

type dialogM5ATx struct {
	mu          sync.Mutex
	responses   chan *sip.Response
	done        chan struct{}
	once        sync.Once
	hook        sip.FnTxResponse
	terminated  []sip.FnTxTerminate
	released    chan struct{}
	releaseOnce sync.Once
}

func newDialogM5ATx() *dialogM5ATx {
	return &dialogM5ATx{released: make(chan struct{}), responses: make(chan *sip.Response, 64), done: make(chan struct{})}
}
func (tx *dialogM5ATx) Release() { tx.releaseOnce.Do(func() { close(tx.released) }) }
func (tx *dialogM5ATx) Terminate() {
	tx.once.Do(func() {
		close(tx.done)
		tx.mu.Lock()
		callbacks := append([]sip.FnTxTerminate(nil), tx.terminated...)
		tx.mu.Unlock()
		for _, f := range callbacks {
			f("test", nil)
		}
	})
}
func (tx *dialogM5ATx) OnTerminate(f sip.FnTxTerminate) bool {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	tx.terminated = append(tx.terminated, f)
	return true
}
func (tx *dialogM5ATx) Done() <-chan struct{}           { return tx.done }
func (tx *dialogM5ATx) Err() error                      { return nil }
func (tx *dialogM5ATx) Responses() <-chan *sip.Response { return tx.responses }
func (tx *dialogM5ATx) OnRetransmission(f sip.FnTxResponse) bool {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	tx.hook = f
	return true
}

type dialogM5ARequester func(context.Context, *sip.Request) (sip.ClientTransaction, error)

func (f dialogM5ARequester) Request(ctx context.Context, r *sip.Request) (sip.ClientTransaction, error) {
	return f(ctx, r)
}

func TestM5APreProvisionalCancelAndRacingSuccess(t *testing.T) {
	timers := sip.NewTimers(time.Millisecond, 4*time.Millisecond, time.Millisecond)
	ua, err := NewUA(WithUserAgentTimers(timers))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ua.Close()) })
	client, err := NewClient(ua)
	require.NoError(t, err)
	sent := make(chan *sip.Request, 20)
	client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
		sent <- r.Clone()
		tx := newDialogM5ATx()
		status := 200
		if r.IsCancel() {
			status = 481
		}
		tx.responses <- sip.NewResponseFromRequest(r, status, "test", nil)
		return tx, nil
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	tx := newDialogM5ATx()
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: client}, inviteTx: tx}
	s.Init()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	require.ErrorIs(t, s.WaitAnswer(ctx, AnswerOptions{}), context.Canceled)
	require.Less(t, time.Since(start), 20*time.Millisecond)
	select {
	case r := <-sent:
		t.Fatalf("sent %s before provisional", r.Method)
	default:
	}
	provisional := sip.NewResponseFromRequest(inv, 180, "Ringing", nil)
	tx.responses <- provisional
	select {
	case r := <-sent:
		require.True(t, r.IsCancel())
		require.Equal(t, inv.CSeq().SeqNo, r.CSeq().SeqNo)
	case <-time.After(time.Second):
		t.Fatal("missing CANCEL")
	}
	for _, tag := range []string{"fork1", "fork2"} {
		success := sip.NewResponseFromRequest(inv, 200, "OK", nil)
		success.To().Params.Add("tag", tag)
		success.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: tag}})
		tx.responses <- success
	}
	counts := map[sip.RequestMethod]int{}
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for counts[sip.ACK] < 2 || counts[sip.BYE] < 2 {
		select {
		case r := <-sent:
			counts[r.Method]++
			tag, _ := r.To().Params.Get("tag")
			require.Equal(t, tag, r.Recipient.Host)
		case <-deadline.C:
			t.Fatalf("missing ACK/BYE: %v", counts)
		}
	}
	select {
	case <-tx.released:
	case <-time.After(time.Second):
		t.Fatal("cleanup did not release the accepted INVITE")
	}
	require.Equal(t, sip.DialogStateEnded, s.LoadState())
}

func TestM5AIncomingGlareAndRefresh(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	d := Dialog{InviteRequest: inv}
	d.Init()
	out := sip.NewRequest(sip.INVITE, sip.Uri{})
	require.NoError(t, d.beginLocalInvite(out))
	incoming := inv.Clone()
	incoming.CSeq().SeqNo++
	tx := siptest.NewServerTxRecorder(incoming)
	defer tx.Terminate()
	require.ErrorIs(t, d.ReadRequest(incoming, tx), ErrDialogRequestPending)
	require.Equal(t, 491, tx.Result()[0].StatusCode)
	d.finishLocalInvite(out)
	require.NoError(t, d.ReadRequest(incoming, nil))
	incoming.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "refreshed"}})
	res := sip.NewResponseFromRequest(incoming, 200, "OK", nil)
	reply := siptest.NewServerTxRecorder(incoming)
	defer reply.Terminate()
	require.NoError(t, d.RespondRequest(incoming, reply, res))
	require.Equal(t, "refreshed", d.remoteTarget.Host)
	require.NoError(t, d.beginLocalInvite(out))
	d.finishLocalInvite(out)
	for range 20 {
		require.GreaterOrEqual(t, GlareRetryDelay(true, 1), 2100*time.Millisecond)
		require.LessOrEqual(t, GlareRetryDelay(true, 1), 4*time.Second)
		require.LessOrEqual(t, GlareRetryDelay(false, 1), 2*time.Second)
	}
}

func TestM5ADialogMidRequestAuthAndFlow(t *testing.T) {
	var calls int
	client := testClient(t, func(r *sip.Request) *sip.Response {
		calls++
		if calls == 1 {
			res := sip.NewResponseFromRequest(r, 407, "Proxy Authentication Required", nil)
			res.AppendHeader(sip.NewHeader("Proxy-Authenticate", `Digest realm="test", nonce="n", algorithm=SHA-256, qop="auth"`))
			return res
		}
		require.NotNil(t, r.GetHeader("Proxy-Authorization"))
		require.Equal(t, "TCP", r.Transport())
		require.Equal(t, "flow", r.Flow)
		return sip.NewResponseFromRequest(r, 200, "OK", nil)
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: res}, UA: &DialogUA{Client: client}, auth: DigestAuth{Username: "u", Password: "p"}}
	s.Init()
	answer, err := s.Do(context.Background(), sip.NewRequest(sip.BYE, sip.Uri{}), WithDialogTransport("TCP"), WithDialogFlow("flow"))
	require.NoError(t, err)
	require.Equal(t, 200, answer.StatusCode)
	require.Equal(t, 2, calls)
}

func TestM5AWaitAnswerTypedMissingAuth(t *testing.T) {
	client := testClient(t, func(r *sip.Request) *sip.Response {
		res := sip.NewResponseFromRequest(r, 401, "Unauthorized", nil)
		res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="test", nonce="n", algorithm=SHA-256`))
		return res
	})
	ua := DialogUA{Client: client}
	s, err := ua.Invite(context.Background(), sip.Uri{Host: "peer"}, nil)
	require.NoError(t, err)
	require.ErrorIs(t, s.WaitAnswer(context.Background(), AnswerOptions{}), ErrAuthMissingCredentials)
	var peer *ErrDialogResponse
	require.False(t, errors.As(ErrAuthMissingCredentials, &peer))
}

func TestM5AReInviteGlareAndStrictACK(t *testing.T) {
	sent := make(chan *sip.Request, 16)
	var invites int
	var accepted *dialogM5ATx
	var acceptedResponse *sip.Response
	client := testClient(t, func(r *sip.Request) *sip.Response { return sip.NewResponseFromRequest(r, 200, "OK", nil) })
	client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
		sent <- r.Clone()
		tx := newDialogM5ATx()
		if r.IsInvite() {
			invites++
			status := 491
			if invites == 2 {
				status = 200
			}
			res := sip.NewResponseFromRequest(r, status, "test", nil)
			if status == 200 {
				res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "new-target"}})
				res.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "untrusted-new-route"}})
				accepted = tx
				acceptedResponse = res.Clone()
			}
			tx.responses <- res
		}
		return tx, nil
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	initial := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	initial.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "old-target"}})
	initial.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "strict-proxy"}})
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: initial}, UA: &DialogUA{Client: client, GlareRetryScale: 0.0001}}
	s.Init()
	req := sip.NewRequest(sip.INVITE, sip.Uri{})
	res, err := s.Do(context.Background(), req, WithDialogFlow("bound"))
	require.NoError(t, err)
	require.Equal(t, 200, res.StatusCode)
	require.Equal(t, 2, invites)
	first, second, ack := <-sent, <-sent, <-sent
	require.Equal(t, first.CSeq().SeqNo+1, second.CSeq().SeqNo)
	require.True(t, ack.IsAck())
	require.Equal(t, second.CSeq().SeqNo, ack.CSeq().SeqNo)
	require.Equal(t, "strict-proxy", ack.Recipient.Host)
	require.Equal(t, "new-target", ack.Route().Address.Host)
	require.Equal(t, "bound", ack.Flow)
	accepted.mu.Lock()
	hook := accepted.hook
	accepted.mu.Unlock()
	require.NotNil(t, hook)
	malformed := acceptedResponse.Clone()
	require.True(t, malformed.RemoveHeader("To"))
	require.NotPanics(t, func() { hook(malformed) })
	require.Empty(t, sent, "malformed 200 must not trigger an ACK")
	hook(acceptedResponse)
	replay := <-sent
	require.Equal(t, ack.String(), replay.String())
	bye := sip.NewRequest(sip.BYE, sip.Uri{})
	s.buildReq(bye)
	require.Equal(t, "strict-proxy", bye.Recipient.Host)
	require.Equal(t, "new-target", bye.Route().Address.Host)
}

func TestM5ALocalInviteOwnershipAndIndependentRemoteCSeq(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	inv.CSeq().SeqNo = 100
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}}
	s.Init()
	remote := inv.Clone()
	remote.Method = sip.INFO
	remote.CSeq().MethodName = sip.INFO
	remote.CSeq().SeqNo = 1
	require.NoError(t, s.ReadRequest(remote, nil))
	first := sip.NewRequest(sip.INVITE, sip.Uri{})
	first.AppendHeader(&sip.CSeqHeader{SeqNo: 101, MethodName: sip.INVITE})
	require.NoError(t, s.beginLocalInvite(first))
	sequence := s.ownLocalInvite(first)
	s.finishLocalInviteSequence(sequence)
	second := sip.NewRequest(sip.INVITE, sip.Uri{})
	second.AppendHeader(&sip.CSeqHeader{SeqNo: 102, MethodName: sip.INVITE})
	require.NoError(t, s.beginLocalInvite(second))
	s.ownLocalInvite(second)
	s.finishLocalInviteSequence(sequence)
	require.ErrorIs(t, s.beginLocalInvite(first), ErrDialogRequestPending)
	s.finishLocalInviteSequence(102)
	require.NoError(t, s.beginLocalInvite(first))
}

func TestM5AStaleAfterCredentialRetryLimit(t *testing.T) {
	calls := 0
	client := testClient(t, func(r *sip.Request) *sip.Response {
		calls++
		if calls == 4 {
			return sip.NewResponseFromRequest(r, 200, "OK", nil)
		}
		res := sip.NewResponseFromRequest(r, 401, "Unauthorized", nil)
		stale := ""
		if calls == 3 {
			stale = ", stale=true"
		}
		res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="test", nonce="n", algorithm=SHA-256, qop="auth"`+stale))
		return res
	})
	dua := DialogUA{Client: client}
	session, err := dua.Invite(context.Background(), sip.Uri{Host: "peer"}, nil)
	require.NoError(t, err)
	require.NoError(t, session.WaitAnswer(context.Background(), AnswerOptions{Username: "u", Password: "p"}))
	require.Equal(t, 4, calls)
}

func TestM5AServerMidDialogAuth(t *testing.T) {
	calls := 0
	client := testClient(t, func(r *sip.Request) *sip.Response {
		calls++
		if calls == 1 {
			res := sip.NewResponseFromRequest(r, 401, "Unauthorized", nil)
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="test", nonce="n", algorithm=SHA-256, qop="auth"`))
			return res
		}
		require.NotNil(t, r.GetHeader("Authorization"))
		return sip.NewResponseFromRequest(r, 200, "OK", nil)
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "peer"}})
	res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	s := &DialogServerSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: res}, ua: &DialogUA{Client: client, DigestAuth: DigestAuth{Username: "u", Password: "p"}}}
	s.Init()
	answer, err := s.Do(context.Background(), sip.NewRequest(sip.BYE, sip.Uri{}))
	require.NoError(t, err)
	require.Equal(t, 200, answer.StatusCode)
	require.Equal(t, 2, calls)
}

func TestM5AServerCacheReInviteRetainsExchangeState(t *testing.T) {
	client := testClient(t, func(r *sip.Request) *sip.Response { return sip.NewResponseFromRequest(r, 200, "OK", nil) })
	cache := NewDialogServerCache(client, sip.ContactHeader{Address: sip.Uri{Host: "local"}})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "original-target"}})
	inv.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "original-route"}})
	firstTx := siptest.NewServerTxRecorder(inv)
	defer firstTx.Terminate()
	original, err := cache.ReadInvite(inv, firstTx)
	require.NoError(t, err)
	original.setState(sip.DialogStateConfirmed)
	original.InviteResponse = sip.NewResponseFromRequest(original.InviteRequest, 200, "OK", nil)
	incoming := inv.Clone()
	incoming.To().Params.Add("tag", original.InviteRequest.To().Params.GetOr("tag", ""))
	incoming.CSeq().SeqNo++
	incoming.Contact().Address.Host = "refreshed-target"
	for incoming.RemoveHeader("Record-Route") {
	}
	incoming.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "changed-route"}})
	tx := siptest.NewServerTxRecorder(incoming)
	defer tx.Terminate()
	session, err := cache.ReadInvite(incoming, tx)
	require.NoError(t, err)
	require.Same(t, original, session)
	answered := make(chan error, 1)
	go func() { answered <- session.Respond(200, "OK", nil) }()
	require.Eventually(t, func() bool { return len(tx.Result()) > 0 }, time.Second, time.Millisecond)
	ack := incoming.Clone()
	ack.Method = sip.ACK
	ack.CSeq().MethodName = sip.ACK
	require.NoError(t, session.ReadAck(ack, nil))
	select {
	case err := <-answered:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("re-INVITE did not observe its ACK")
	}
	require.Equal(t, sip.DialogStateConfirmed, session.LoadState())
	require.Equal(t, "original-route", session.InviteRequest.RecordRoute().Address.Host)
	bye := sip.NewRequest(sip.BYE, sip.Uri{})
	session.buildReq(bye)
	require.Equal(t, "original-route", bye.Recipient.Host)
	require.Equal(t, "refreshed-target", bye.Route().Address.Host)
	oldACK := inv.Clone()
	oldACK.Method = sip.ACK
	oldACK.CSeq().MethodName = sip.ACK
	require.NoError(t, session.ReadAck(oldACK, nil))
	require.NoError(t, session.beginLocalInvite(sip.NewRequest(sip.INVITE, sip.Uri{})))
}

func TestM5ACanceledForkReusesACKAndAuthenticatesBYE(t *testing.T) {
	var requests []*sip.Request
	byeAttempts := 0
	client := testClient(t, func(r *sip.Request) *sip.Response { return sip.NewResponseFromRequest(r, 200, "OK", nil) })
	client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
		requests = append(requests, r.Clone())
		tx := newDialogM5ATx()
		status := 200
		if r.Method == sip.BYE {
			byeAttempts++
			if byeAttempts == 1 {
				status = 401
			}
		}
		res := sip.NewResponseFromRequest(r, status, "test", nil)
		if status == 401 {
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="test", nonce="n", algorithm=SHA-256, qop="auth"`))
		}
		tx.responses <- res
		return tx, nil
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "fork-target", UriParams: sip.HeaderParams{{K: "transport", V: "tcp"}}}})
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv}, UA: &DialogUA{Client: client}, auth: DigestAuth{Username: "u", Password: "p"}}
	s.Init()
	s.cleanupLeg(context.Background(), res)
	s.cleanupLeg(context.Background(), res)
	require.Equal(t, 2, byeAttempts)
	require.Len(t, requests, 4)
	require.True(t, requests[0].IsAck())
	require.True(t, requests[3].IsAck())
	require.Equal(t, requests[0].String(), requests[3].String())
	require.NotNil(t, requests[2].GetHeader("Authorization"))
	require.Contains(t, requests[2].GetHeader("Authorization").Value(), `uri="sip:fork-target;transport=tcp"`)
}
