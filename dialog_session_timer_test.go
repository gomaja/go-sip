package gosip

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func timerInvite(t *testing.T) *sip.Request {
	t.Helper()
	req, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	return req
}

func TestSessionTimerNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		interval uint32
		support  bool
		role     string
		wantCode int
		wantRole string
	}{
		{"default", 180, true, "", 0, "uac"},
		{"too small", 89, true, "", 422, ""},
		{"boundary", 90, true, "", 0, "uac"},
		{"uas requested", 180, true, "uas", 0, "uas"},
		{"unsupported uac", 180, false, "", 0, "uas"},
		{"unsupported uac requested", 180, false, "uac", 400, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := timerInvite(t)
			if tc.support {
				req.AppendHeader(sip.NewHeader("Supported", "other, timer"))
			}
			req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: tc.interval, Refresher: tc.role})
			n, res := NegotiateSessionTimer(req, SessionTimerConfig{})
			if tc.wantCode != 0 {
				require.NotNil(t, res)
				require.Equal(t, tc.wantCode, res.StatusCode)
				if tc.wantCode == 422 {
					require.Equal(t, uint32(90), res.MinSE().DeltaSeconds)
				}
				return
			}
			require.Nil(t, res)
			require.True(t, n.Enabled)
			require.Equal(t, tc.wantRole, n.Refresher)
			require.Equal(t, time.Duration(tc.interval)*time.Second, n.SessionExpires)
			out := sip.NewResponseFromRequest(req, 200, "OK", nil)
			n.Apply(out)
			require.Equal(t, tc.wantRole, out.SessionExpires().Refresher)
		})
	}
	req := timerInvite(t)
	req.AppendHeader(sip.NewHeader("Supported", "timer"))
	n, res := NegotiateSessionTimer(req, SessionTimerConfig{})
	require.Nil(t, res)
	require.True(t, n.PeerSupportsTimer)
	require.False(t, n.Enabled)
	n, res = NegotiateSessionTimer(req, SessionTimerConfig{SessionExpires: 180 * time.Second, Refresher: "uas"})
	require.Nil(t, res)
	require.True(t, n.Enabled)
	require.Equal(t, "uas", n.Refresher)
	req.AppendHeader(&sip.MinSEHeader{DeltaSeconds: 200})
	n, res = NegotiateSessionTimer(req, SessionTimerConfig{SessionExpires: 180 * time.Second})
	require.Nil(t, res)
	require.Equal(t, 200*time.Second, n.SessionExpires)
}

func TestSessionTimerMalformedNegotiation(t *testing.T) {
	for _, h := range []sip.Header{sip.NewHeader("Session-Expires", "bad"), sip.NewHeader("Min-SE", "bad"), &sip.SessionExpiresHeader{DeltaSeconds: 0}, &sip.SessionExpiresHeader{DeltaSeconds: 180, Refresher: "wrong"}} {
		req := timerInvite(t)
		req.AppendHeader(h)
		_, res := NegotiateSessionTimer(req, SessionTimerConfig{})
		require.NotNil(t, res)
		require.Equal(t, 400, res.StatusCode)
	}
	req := timerInvite(t)
	req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 180})
	req.AppendHeader(&sip.MinSEHeader{DeltaSeconds: 200})
	_, res := NegotiateSessionTimer(req, SessionTimerConfig{})
	require.Equal(t, 422, res.StatusCode)
	require.Equal(t, uint32(200), res.MinSE().DeltaSeconds)
}

func TestSessionTimer422Retry(t *testing.T) {
	req := timerInvite(t)
	req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 60})
	oldTag, _ := req.From().Params.Get("tag")
	res := sip.NewResponseFromRequest(req, 422, "Session Interval Too Small", nil)
	res.AppendHeader(&sip.MinSEHeader{DeltaSeconds: 120})
	retry, err := RetrySessionTimer(req, res)
	require.NoError(t, err)
	require.Equal(t, uint32(120), retry.MinSE().DeltaSeconds)
	require.Equal(t, uint32(120), retry.SessionExpires().DeltaSeconds)
	tag, _ := retry.From().Params.Get("tag")
	require.NotEqual(t, oldTag, tag)
	require.Equal(t, req.CSeq().SeqNo+1, retry.CSeq().SeqNo)
	require.Nil(t, retry.Via())
	require.Equal(t, uint32(60), req.SessionExpires().DeltaSeconds)
	require.Equal(t, oldTag, func() string { v, _ := req.From().Params.Get("tag"); return v }())
	res.RemoveHeader("Min-SE")
	_, err = RetrySessionTimer(req, res)
	require.Error(t, err)
}

func testTimerDialog(t *testing.T) *Dialog {
	t.Helper()
	d := &Dialog{InviteRequest: timerInvite(t)}
	d.InitWithState(sip.DialogStateConfirmed)
	return d
}
func waitTimerDone(t *testing.T, c *SessionTimerController) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("controller did not terminate")
	}
}

func TestSessionTimerLocalRefresh(t *testing.T) {
	d := testTimerDialog(t)
	refreshed := make(chan sip.RequestMethod, 4)
	var byes atomic.Int32
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 80 * time.Millisecond, MinSE: time.Millisecond, Refresher: "uac", UseUpdate: true}, "uac", func(ctx context.Context, method sip.RequestMethod, headers ...sip.Header) (*sip.Response, error) {
		require.NotNil(t, headers)
		refreshed <- method
		return sip.NewResponseFromRequest(d.InviteRequest, 200, "OK", nil), nil
	}, func(context.Context) error { byes.Add(1); return nil })
	require.NoError(t, err)
	select {
	case method := <-refreshed:
		require.Equal(t, sip.UPDATE, method)
	case <-time.After(time.Second):
		t.Fatal("no refresh")
	}
	c.Stop()
	waitTimerDone(t, c)
	require.Zero(t, byes.Load())
}

func TestSessionTimerExpiryAndStop(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(map[bool]string{false: "remote", true: "failed refresh"}[local], func(t *testing.T) {
			d := testTimerDialog(t)
			var byes atomic.Int32
			role := "uas"
			if local {
				role = "uac"
			}
			c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 40 * time.Millisecond, MinSE: time.Millisecond, Refresher: role}, "uac", func(context.Context, sip.RequestMethod, ...sip.Header) (*sip.Response, error) {
				return nil, errors.New("refresh failed")
			}, func(context.Context) error { byes.Add(1); return nil })
			require.NoError(t, err)
			waitTimerDone(t, c)
			require.Equal(t, int32(1), byes.Load())
			require.Equal(t, sip.DialogStateEnded, d.LoadState())
			require.ErrorIs(t, context.Cause(d.Context()), ErrSessionExpired)
		})
	}
	d := testTimerDialog(t)
	var byes atomic.Int32
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: time.Hour, Refresher: "uas"}, "uac", nil, func(context.Context) error { byes.Add(1); return nil })
	require.NoError(t, err)
	d.finish(nil)
	waitTimerDone(t, c)
	require.Zero(t, byes.Load())
}

func TestSessionTimerRemoteRefreshAndClose(t *testing.T) {
	d := testTimerDialog(t)
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 60 * time.Millisecond, MinSE: time.Millisecond, Refresher: "uas"}, "uac", nil, func(context.Context) error { return nil })
	require.NoError(t, err)
	req := timerInvite(t)
	req.Method = sip.UPDATE
	req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 180, Refresher: "uac"})
	res := sip.NewResponseFromRequest(req, 200, "OK", nil)
	res.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 180, Refresher: "uac"})
	d.observeSessionTimer(req, res, true)
	time.Sleep(85 * time.Millisecond)
	require.NotEqual(t, sip.DialogStateEnded, d.LoadState())
	d.stopSessionTimer()
	waitTimerDone(t, c)
}

func TestSessionTimerBlockedRefreshExpires(t *testing.T) {
	d := testTimerDialog(t)
	var byes atomic.Int32
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 40 * time.Millisecond, MinSE: time.Millisecond, Refresher: "uac"}, "uac", func(ctx context.Context, _ sip.RequestMethod, _ ...sip.Header) (*sip.Response, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, func(context.Context) error { byes.Add(1); return nil })
	require.NoError(t, err)
	waitTimerDone(t, c)
	require.Equal(t, int32(1), byes.Load())
}

func TestSessionTimerRoleMapping(t *testing.T) {
	for _, tc := range []struct {
		local, stable, wire string
		incoming            bool
	}{
		{"uac", "uac", "uac", false}, {"uac", "uas", "uas", false},
		{"uas", "uas", "uac", false}, {"uas", "uac", "uas", false},
		{"uac", "uas", "uac", true}, {"uac", "uac", "uas", true},
		{"uas", "uac", "uac", true}, {"uas", "uas", "uas", true},
	} {
		require.Equal(t, tc.stable, sessionTimerStableRole(tc.wire, tc.local, tc.incoming))
		if !tc.incoming {
			require.Equal(t, tc.wire, sessionTimerWireRole(tc.stable, tc.local))
		}
	}
}

func TestSessionTimerUASOriginatesRefreshAsUAC(t *testing.T) {
	d := testTimerDialog(t)
	sent := make(chan string, 1)
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 80 * time.Millisecond, MinSE: time.Millisecond, Refresher: "uas"}, "uas", func(_ context.Context, method sip.RequestMethod, headers ...sip.Header) (*sip.Response, error) {
		require.Equal(t, sip.INVITE, method)
		h, ok := headers[0].(*sip.SessionExpiresHeader)
		require.True(t, ok)
		sent <- h.Refresher
		res := sip.NewResponseFromRequest(d.InviteRequest, 200, "OK", nil)
		res.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 180, Refresher: "uac"})
		return res, nil
	}, func(context.Context) error { return nil })
	require.NoError(t, err)
	select {
	case role := <-sent:
		require.Equal(t, "uac", role)
	case <-time.After(time.Second):
		t.Fatal("no refresh")
	}
	require.Eventually(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.interval == 180*time.Second && c.role == "uas" }, time.Second, time.Millisecond)
	c.Stop()
	waitTimerDone(t, c)
}

func TestSessionTimerIncomingNegotiatesBeforeAccept(t *testing.T) {
	d := testTimerDialog(t)
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 180 * time.Second, MinSE: 90 * time.Second, Refresher: "uas"}, "uac", func(context.Context, sip.RequestMethod, ...sip.Header) (*sip.Response, error) {
		return nil, errors.New("unused")
	}, func(context.Context) error { return nil })
	require.NoError(t, err)
	defer func() { c.Stop(); waitTimerDone(t, c) }()
	req := timerInvite(t)
	req.Method = sip.UPDATE
	req.AppendHeader(sip.NewHeader("Supported", "timer"))
	req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 89, Refresher: "uac"})
	res, err := d.prepareSessionTimerResponse(req, sip.NewResponseFromRequest(req, 200, "OK", nil))
	require.Error(t, err)
	require.Equal(t, 422, res.StatusCode)
	require.Equal(t, uint32(90), res.MinSE().DeltaSeconds)
	req.RemoveHeader("Session-Expires")
	req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 120, Refresher: "uac"})
	res, err = d.prepareSessionTimerResponse(req, sip.NewResponseFromRequest(req, 200, "OK", nil))
	require.NoError(t, err)
	require.Equal(t, uint32(120), res.SessionExpires().DeltaSeconds)
	require.Equal(t, "uac", res.SessionExpires().Refresher)
	d.observeSessionTimer(req, res, true)
	require.Eventually(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.interval == 120*time.Second && c.role == "uas" }, time.Second, time.Millisecond)
}

func TestSessionTimerRefreshWithoutSessionExpiresDisables(t *testing.T) {
	d := testTimerDialog(t)
	var byes atomic.Int32
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 40 * time.Millisecond, MinSE: time.Millisecond, Refresher: "uac"}, "uac", func(context.Context, sip.RequestMethod, ...sip.Header) (*sip.Response, error) {
		return sip.NewResponseFromRequest(d.InviteRequest, 200, "OK", nil), nil
	}, func(context.Context) error { byes.Add(1); return nil })
	require.NoError(t, err)
	waitTimerDone(t, c)
	require.Zero(t, byes.Load())
	require.Equal(t, sip.DialogStateConfirmed, d.LoadState())
}

func TestSessionTimerStaleRefreshDoesNotOverrideRemoteRefresh(t *testing.T) {
	d := testTimerDialog(t)
	started := make(chan struct{})
	release := make(chan struct{})
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 80 * time.Millisecond, MinSE: time.Millisecond, Refresher: "uac"}, "uac", func(context.Context, sip.RequestMethod, ...sip.Header) (*sip.Response, error) {
		close(started)
		<-release
		// A late 2xx without Session-Expires must not disable the newer timer.
		return sip.NewResponseFromRequest(d.InviteRequest, 200, "OK", nil), nil
	}, func(context.Context) error { return nil })
	require.NoError(t, err)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no refresh")
	}
	require.NoError(t, c.Refresh(time.Hour, "uas"))
	require.Eventually(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.interval == time.Hour }, time.Second, time.Millisecond)
	close(release)
	time.Sleep(10 * time.Millisecond)
	select {
	case <-c.Done():
		t.Fatal("stale result disabled timer")
	default:
	}
	c.Stop()
	waitTimerDone(t, c)
}

func FuzzSessionTimerNegotiation(f *testing.F) {
	for _, seed := range []string{"90;refresher=uac", "180;refresher=uas", "0", "bad", "4294967295", "90;refresher=proxy", "90;refresher=uac;refresher=uas"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		req := sip.NewRequest(sip.INVITE, sip.Uri{Host: "example.test"})
		req.AppendHeader(sip.NewHeader("Session-Expires", value))
		req.AppendHeader(sip.NewHeader("Supported", "timer"))
		n, res := NegotiateSessionTimer(req, SessionTimerConfig{})
		if res == nil && n.Enabled {
			require.GreaterOrEqual(t, n.SessionExpires, 90*time.Second)
			require.Contains(t, []string{"uac", "uas"}, n.Refresher)
		}
	})
}

func TestSessionTimerRejectsShortOrLateRefresh(t *testing.T) {
	d := testTimerDialog(t)
	n := SessionTimerNegotiation{Enabled: true, SessionExpires: time.Hour, MinSE: 90 * time.Second, Refresher: "uac"}
	c, err := NewSessionTimerController(d, n, "uac", func(context.Context, sip.RequestMethod, ...sip.Header) (*sip.Response, error) {
		res := sip.NewResponseFromRequest(d.InviteRequest, 200, "OK", nil)
		res.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 89, Refresher: "uac"})
		return res, nil
	}, func(context.Context) error { return nil })
	require.NoError(t, err)
	defer func() { c.Stop(); waitTimerDone(t, c) }()
	require.Error(t, c.Refresh(89*time.Second, "uas"))
	c.sendRefresh(context.Background(), sip.UPDATE, nil, "uac", 0)
	c.mu.Lock()
	require.Equal(t, time.Hour, c.interval)
	c.mu.Unlock()
	req := timerInvite(t)
	req.Method = sip.UPDATE
	res := sip.NewResponseFromRequest(req, 200, "OK", nil)
	res.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 89, Refresher: "uac"})
	d.observeSessionTimer(req, res, false)
	c.mu.Lock()
	require.Equal(t, time.Hour, c.interval)
	c.mu.Unlock()
	require.NoError(t, c.Refresh(90*time.Second, "uas"))
	require.Error(t, c.commitRefresh(time.Hour, "uac", 0, true))
	c.mu.Lock()
	require.Equal(t, 90*time.Second, c.interval)
	c.deadline = time.Now().Add(-time.Second)
	c.mu.Unlock()
	require.ErrorIs(t, c.Refresh(time.Hour, "uas"), ErrSessionExpired)
	c.mu.Lock()
	require.Equal(t, 90*time.Second, c.interval)
	c.mu.Unlock()
}

func TestSessionTimerCompletedRefreshSurvivesQueuedExpiry(t *testing.T) {
	d := testTimerDialog(t)
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 60 * time.Millisecond, MinSE: time.Millisecond, Refresher: "uas"}, "uac", nil, func(context.Context) error { return nil })
	require.NoError(t, err)
	defer func() { c.Stop(); waitTimerDone(t, c) }()
	require.NoError(t, c.Refresh(time.Hour, "uas"))
	// Waiting past the old deadline exercises the controller's authoritative
	// snapshot even when its notification and the previous timer are both ready.
	time.Sleep(90 * time.Millisecond)
	require.Equal(t, sip.DialogStateConfirmed, d.LoadState())
	c.mu.Lock()
	require.Equal(t, time.Hour, c.interval)
	require.True(t, time.Now().Before(c.deadline))
	c.mu.Unlock()
}

func TestSessionTimerExtensionGrammar(t *testing.T) {
	req := timerInvite(t)
	req.AppendHeader(sip.NewHeader("Supported", "timer"))
	req.AppendHeader(sip.NewHeader("Session-Expires", `180;vendor="a;refresher=uas";refresher=uac`))
	n, res := NegotiateSessionTimer(req, SessionTimerConfig{})
	require.Nil(t, res)
	require.Equal(t, "uac", n.Refresher)
	req.RemoveHeader("Session-Expires")
	req.AppendHeader(sip.NewHeader("Session-Expires", "180\r\nX: injected"))
	_, res = NegotiateSessionTimer(req, SessionTimerConfig{})
	require.Equal(t, 400, res.StatusCode)
}

func TestSessionTimerRespondRequestRejectsBeforeTargetRefresh(t *testing.T) {
	d := testTimerDialog(t)
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 180 * time.Second, MinSE: 90 * time.Second, Refresher: "uas"}, "uac", nil, func(context.Context) error { return nil })
	require.NoError(t, err)
	defer func() { c.Stop(); waitTimerDone(t, c) }()
	for i, seconds := range []uint32{89, 120} {
		req := timerInvite(t)
		req.Method = sip.UPDATE
		req.CSeq().MethodName = sip.UPDATE
		req.CSeq().SeqNo += uint32(i + 1)
		req.AppendHeader(sip.NewHeader("Supported", "timer"))
		req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: seconds, Refresher: "uac"})
		for req.RemoveHeader("Contact") {
		}
		req.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "new-target"}})
		tx := siptest.NewServerTxRecorder(req)
		require.NoError(t, d.ReadRequest(req, tx))
		err = d.RespondRequest(req, tx, sip.NewResponseFromRequest(req, 200, "OK", nil))
		if seconds == 89 {
			require.Error(t, err)
			require.Equal(t, 422, tx.Result()[0].StatusCode)
			require.Nil(t, d.remoteTarget)
		} else {
			require.NoError(t, err)
			require.Equal(t, 200, tx.Result()[0].StatusCode)
			require.Equal(t, seconds, tx.Result()[0].SessionExpires().DeltaSeconds)
			require.Equal(t, "new-target", d.remoteTarget.Host)
		}
		tx.Terminate()
	}
}

func TestSessionTimerControllerMinimumConfiguration(t *testing.T) {
	d := testTimerDialog(t)
	bye := func(context.Context) error { return nil }
	_, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 89 * time.Second, Refresher: "uas"}, "uac", nil, bye)
	require.Error(t, err)
	_, err = NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 89 * time.Second, MinSE: 90 * time.Second, Refresher: "uas"}, "uac", nil, bye)
	require.Error(t, err)
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 90 * time.Second, Refresher: "uas"}, "uac", nil, bye)
	require.NoError(t, err)
	require.Equal(t, 90*time.Second, c.negotiation.MinSE)
	c.Stop()
	waitTimerDone(t, c)
	c, err = NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: time.Millisecond, MinSE: time.Millisecond, Refresher: "uas"}, "uac", nil, bye)
	require.NoError(t, err)
	c.Stop()
	waitTimerDone(t, c)
}

func TestSessionTimerRejectRefreshOnArrival(t *testing.T) {
	for _, method := range []sip.RequestMethod{sip.UPDATE, sip.INVITE} {
		t.Run(string(method), func(t *testing.T) {
			p, _ := proxyTestSetup(t)
			s, cache, _ := confirmedServer(t, p.Client)
			called := false
			s.ua.UpdateHandler = func(req *sip.Request) (*sip.Response, error) {
				called = true
				return sip.NewResponseFromRequest(req, 200, "OK", nil), nil
			}
			c, err := s.StartSessionTimer(SessionTimerNegotiation{Enabled: true, SessionExpires: 180 * time.Second, MinSE: 90 * time.Second, Refresher: "uac"})
			require.NoError(t, err)
			defer c.Stop()
			req := shortRefresh(s, method)
			tx := newBridgeTestTx()
			defer tx.Terminate()
			if method == sip.INVITE {
				err = s.ReadInvite(req, tx)
			} else {
				err = s.ReadUpdate(req, tx)
			}
			var failure *ErrDialogResponse
			require.ErrorAs(t, err, &failure)
			require.False(t, called)
			require.Len(t, tx.result(), 1)
			require.Equal(t, 422, tx.result()[0].StatusCode)
			require.Equal(t, "90", tx.result()[0].GetHeader("Min-SE").Value())
			require.Same(t, s, cache.loadDialog(s.ID))
			require.Same(t, s.InviteRequest, s.responseRequest())
			require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
			require.NoError(t, s.Context().Err())
			require.Nil(t, s.remoteTarget)
			require.NoError(t, s.beginLocalInvite(sip.NewRequest(sip.INVITE, sip.Uri{})))
			c.mu.Lock()
			defer c.mu.Unlock()
			require.Zero(t, c.generation)
		})
	}
}

func shortRefresh(s *DialogServerSession, method sip.RequestMethod) *sip.Request {
	req := bridgeRequest(s.InviteRequest, s.InviteResponse, method, 11, true)
	req.AppendHeader(sip.NewHeader("Supported", "timer"))
	req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 89})
	req.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "changed"}})
	req.SetBody([]byte("new offer"))
	return req
}

func TestSessionTimerReinviteRejectedAtRespond(t *testing.T) {
	p, _ := proxyTestSetup(t)
	s, cache, _ := confirmedServer(t, p.Client)
	tx := newBridgeTestTx()
	defer tx.Terminate()
	req := shortRefresh(s, sip.INVITE)
	require.NoError(t, s.ReadInvite(req, tx))
	// The application enables the timer between arrival and Respond.
	c, err := s.StartSessionTimer(SessionTimerNegotiation{Enabled: true, SessionExpires: 180 * time.Second, MinSE: 90 * time.Second, Refresher: "uac"})
	require.NoError(t, err)
	defer c.Stop()
	var failure *ErrDialogResponse
	require.ErrorAs(t, s.Respond(200, "OK", nil), &failure)
	require.Equal(t, 422, tx.result()[0].StatusCode)
	require.Same(t, s.InviteRequest, s.responseRequest())
	require.Same(t, s, cache.loadDialog(s.ID))
	require.NoError(t, s.Context().Err())
	require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
}

func TestSessionTimerWireMinimum(t *testing.T) {
	req := timerInvite(t)
	req.AppendHeader(sip.NewHeader("Supported", "timer"))
	req.AppendHeader(sip.NewHeader("x", "60"))
	cfg := SessionTimerConfig{MinSE: time.Millisecond, SessionExpires: time.Second}
	_, res := NegotiateSessionTimer(req, cfg)
	require.NotNil(t, res)
	require.Equal(t, 422, res.StatusCode)
	require.EqualValues(t, 90, res.MinSE().DeltaSeconds)
	res.ReplaceHeader(sip.NewHeader("Min-SE", "89"))
	retry, err := RetrySessionTimer(req, res)
	require.NoError(t, err)
	require.EqualValues(t, 90, retry.MinSE().DeltaSeconds)
	require.EqualValues(t, 90, retry.SessionExpires().DeltaSeconds)
	req.RemoveHeader("x")
	n, rejected := NegotiateSessionTimer(req, cfg)
	require.Nil(t, rejected)
	require.Equal(t, 90*time.Second, n.SessionExpires)
	ok := sip.NewResponseFromRequest(req, 200, "OK", nil)
	ok.AppendHeader(sip.NewHeader("Min-SE", "120"))
	n.Apply(ok)
	require.Nil(t, ok.GetHeader("Min-SE"))
	require.EqualValues(t, 90, ok.SessionExpires().DeltaSeconds)
	req.AppendHeader(sip.NewHeader("Min-SE", "89"))
	n, rejected = NegotiateSessionTimer(req, cfg)
	require.Nil(t, rejected)
	require.Equal(t, 90*time.Second, n.MinSE)
	require.Equal(t, 90*time.Second, n.SessionExpires)
}

func TestSessionTimerResponseRefresherChoice(t *testing.T) {
	d := testTimerDialog(t)
	c, err := NewSessionTimerController(d, SessionTimerNegotiation{Enabled: true, SessionExpires: 180 * time.Second, Refresher: "uas"}, "uac", nil, func(context.Context) error { return nil })
	require.NoError(t, err)
	defer func() { c.Stop(); waitTimerDone(t, c) }()
	for _, tc := range []struct {
		support           bool
		request, response string
		allowed           bool
	}{
		{true, "uac", "uas", false}, {true, "uas", "uac", false},
		{false, "", "uac", false}, {true, "", "uas", true},
		{true, "", "uac", true}, {true, "uac", "uac", true},
	} {
		req := timerInvite(t)
		req.Method = sip.UPDATE
		if tc.support {
			req.AppendHeader(sip.NewHeader("Supported", "timer"))
		}
		req.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 180, Refresher: tc.request})
		res := sip.NewResponseFromRequest(req, 200, "OK", nil)
		res.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 120, Refresher: tc.response})
		got, err := d.prepareSessionTimerResponse(req, res)
		if !tc.allowed {
			require.Error(t, err, "%+v", tc)
			require.Nil(t, got)
			continue
		}
		require.NoError(t, err)
		require.Equal(t, tc.response, got.SessionExpires().Refresher)
	}
}
