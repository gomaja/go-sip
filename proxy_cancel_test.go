package gosip

import (
	"bytes"
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

// Only the UDP socket is in memory. Both directions go through the parser,
// transaction layer, server middleware and transaction writers.
type proxyWire struct {
	net.PacketConn
	proxy          *StatefulProxy
	in             chan sip.Message
	caller, callee chan []byte
	invite         *sip.Request
	timers         sip.TimerConfig
	cancelWrite    func() error
	holdProgress   <-chan struct{}
}

func (*proxyWire) Close() error                     { return nil }
func (*proxyWire) SetWriteDeadline(time.Time) error { return nil }
func (w *proxyWire) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 5060}
}

func (w *proxyWire) ReadFrom(buf []byte) (int, net.Addr, error) {
	m, ok := <-w.in
	if !ok {
		return 0, nil, net.ErrClosed
	}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060}
	if _, ok := m.(*sip.Response); ok {
		peer = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 5070}
	}
	return copy(buf, m.String()), peer, nil
}

func (w *proxyWire) WriteTo(buf []byte, addr net.Addr) (int, error) {
	switch addr.String() {
	case "127.0.0.1:5060":
		if w.holdProgress != nil && bytes.HasPrefix(buf, []byte("SIP/2.0 183 ")) {
			<-w.holdProgress
		}
		w.caller <- append([]byte(nil), buf...)
	case "127.0.0.3:5070":
		if w.cancelWrite != nil && bytes.HasPrefix(buf, []byte("CANCEL ")) {
			if err := w.cancelWrite(); err != nil {
				return 0, err
			}
		}
		w.callee <- append([]byte(nil), buf...)
	default:
		return 0, &net.AddrError{Err: "unexpected proxy destination", Addr: addr.String()}
	}
	return len(buf), nil
}

func newProxyWire(t *testing.T, proxy bool) *proxyWire {
	t.Helper()
	timers := sip.NewTimers(100*time.Millisecond, 4*time.Second, 5*time.Second)
	// Isolate the cancellation deadline from retransmissions and auto-Trying.
	timers.TimerA, timers.Timer1xx = time.Hour, time.Hour
	return startProxyWire(t, timers, proxy)
}

func startProxyWire(t *testing.T, timers sip.TimerConfig, proxy bool, opts ...UserAgentOption) *proxyWire {
	t.Helper()
	p, invite := proxyTestSetup(t, append(opts, WithUserAgentTimers(timers))...)
	w := &proxyWire{proxy: p, in: make(chan sip.Message), caller: make(chan []byte, 16), callee: make(chan []byte, 16), invite: invite, timers: timers}
	if proxy {
		p.Register()
		p.Server.UseRequest(func(_ context.Context, req *sip.Request) error {
			req.Laddr = sip.Addr{IP: net.IPv4(127, 0, 0, 2), Port: 5060}
			return nil
		})
	}
	go testServe(t, func() error { return p.Server.ServeUDP(w) })
	t.Cleanup(func() { close(w.in); synctest.Wait() })
	return w
}

func (w *proxyWire) send(m sip.Message) {
	w.in <- m
	synctest.Wait()
}

func proxyPacket(t *testing.T, packets <-chan []byte) sip.Message {
	t.Helper()
	synctest.Wait()
	require.NotEmpty(t, packets, "missing SIP packet")
	m, err := sip.NewParser().ParseSIP(<-packets)
	require.NoError(t, err)
	return m
}

func (w *proxyWire) downstream(t *testing.T, method sip.RequestMethod) *sip.Request {
	t.Helper()
	r := proxyPacket(t, w.callee).(*sip.Request)
	require.Equal(t, method, r.Method)
	return r
}

func (w *proxyWire) upstream(t *testing.T, method sip.RequestMethod, status int) *sip.Response {
	t.Helper()
	r := proxyPacket(t, w.caller).(*sip.Response)
	require.Equal(t, method, r.CSeq().MethodName)
	require.Equal(t, status, r.StatusCode)
	require.Len(t, r.GetHeaders("Via"), 1)
	return r
}

func TestProxyCancelRacingFinal(t *testing.T) {
	for _, tc := range []struct {
		name          string
		timerC, early bool
		final         int
	}{
		{"cancel then success", false, false, 200},
		{"timer C then success", true, false, 200},
		{"early cancel then terminated", false, true, 487},
		{"cancel then busy", false, false, 486},
		{"cancel then unavailable", false, false, 503},
		{"timer C then unavailable", true, false, 503},
		{"cancel then decline", false, false, 603},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newProxyWire(t, true)
				w.send(w.invite)
				invite := w.downstream(t, sip.INVITE)
				if !tc.early {
					w.send(sip.NewResponseFromRequest(invite, 180, "Ringing", nil))
					w.upstream(t, sip.INVITE, 180)
				}
				if tc.timerC {
					time.Sleep(w.timers.TimerC)
				} else {
					w.send(sip.NewCancelRequest(w.invite))
					w.upstream(t, sip.CANCEL, 200)
				}
				if tc.early {
					require.Empty(t, w.callee)
					w.send(sip.NewResponseFromRequest(invite, 100, "Trying", nil))
				}
				cancel := w.downstream(t, sip.CANCEL)
				require.Equal(t, invite.Via(), cancel.Via())
				w.send(sip.NewResponseFromRequest(cancel, 200, "OK", nil))
				final := sip.NewResponseFromRequest(invite, tc.final, "From callee", []byte("answer"))
				if tc.final == 503 {
					final.AppendHeader(sip.NewHeader("Retry-After", "3600"))
				}
				w.send(final)
				if tc.final == 503 {
					got := w.upstream(t, sip.INVITE, 500)
					require.Equal(t, "Server Internal Error", got.Reason)
					require.Nil(t, got.GetHeader("Retry-After"))
					require.Empty(t, got.Body())
				} else {
					got := w.upstream(t, sip.INVITE, tc.final)
					require.Equal(t, "From callee", got.Reason)
					require.Equal(t, "answer", string(got.Body()))
				}
				require.Empty(t, w.caller)
				if tc.final >= 300 {
					w.downstream(t, sip.ACK)
				}
				require.Empty(t, w.callee)
			})
		})
	}
}

func TestProxyCancelWriteDoesNotBlockFinal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		resume := make(chan struct{})
		defer close(resume)
		w.cancelWrite = func() error { <-resume; return net.ErrClosed }
		w.send(w.invite)
		invite := w.downstream(t, sip.INVITE)
		w.send(sip.NewResponseFromRequest(invite, 180, "Ringing", nil))
		w.upstream(t, sip.INVITE, 180)
		w.send(sip.NewCancelRequest(w.invite))
		w.upstream(t, sip.CANCEL, 200)
		w.send(sip.NewResponseFromRequest(invite, 200, "OK", nil))
		w.upstream(t, sip.INVITE, 200)
	})
}

func TestProxyCancelDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                string
		timerC, provisional bool
		status              int
	}{
		{"cancel silent", false, false, 487},
		{"cancel ringing", false, true, 487},
		{"timer C silent", true, false, 408},
		{"timer C ringing", true, true, 408},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				timers := sip.NewTimers(100*time.Millisecond, 4*time.Second, 5*time.Second)
				timers.TimerA, timers.Timer1xx = time.Hour, time.Hour
				if tc.timerC {
					timers.TimerB = time.Hour // Allow Timer C to expire even for a silent peer.
				}
				w := startProxyWire(t, timers, true)
				w.send(w.invite)
				invite := w.downstream(t, sip.INVITE)
				var tag string
				if tc.provisional {
					w.send(sip.NewResponseFromRequest(invite, 180, "Ringing", nil))
					tag = w.upstream(t, sip.INVITE, 180).To().Params.GetOr("tag", "")
				}
				if tc.timerC {
					time.Sleep(w.timers.TimerC)
				} else {
					time.Sleep(w.timers.T1) // Timer B now precedes the CANCEL deadline.
					w.send(sip.NewCancelRequest(w.invite))
					tag = w.upstream(t, sip.CANCEL, 200).To().Params.GetOr("tag", "")
				}
				if tc.provisional {
					cancel := w.downstream(t, sip.CANCEL)
					w.send(sip.NewResponseFromRequest(cancel, 200, "OK", nil))
					w.send(sip.NewResponseFromRequest(invite, 100, "Trying", nil))
				}
				var wait time.Duration
				if tc.provisional {
					wait = 64 * w.timers.T1
				} else if !tc.timerC {
					wait = w.timers.TimerB - w.timers.T1
				}
				if wait > 0 {
					time.Sleep(wait - time.Nanosecond)
					synctest.Wait()
					require.Empty(t, w.caller, "premature INVITE final")
					time.Sleep(time.Nanosecond)
				}
				final := w.upstream(t, sip.INVITE, tc.status)
				if tag != "" {
					require.Equal(t, tag, final.To().Params.GetOr("tag", ""))
				}
				require.Empty(t, w.callee)
				require.Empty(t, w.caller)
			})
		})
	}
}

func TestProxySilentInviteTimerB(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		w.send(w.invite)
		w.downstream(t, sip.INVITE)
		time.Sleep(w.timers.TimerB)
		w.upstream(t, sip.INVITE, 408)
		require.Empty(t, w.callee)
		require.Empty(t, w.caller)
	})
}

// Stall before connect so neither the network nor the kernel's TCP timeout
// determines when the dial returns.
func stalledProxyDialer(started chan<- struct{}) *net.Dialer {
	return &net.Dialer{ControlContext: func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
		started <- struct{}{}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Second):
			return errors.New("dial outlived the proxy deadline")
		}
	}}
}

func TestProxyCancelDuringFailoverDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{}, 1)
		resolver := routingResolver(func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
			return []sip.ResolvedCandidate{
				{Transport: "UDP", IP: net.IPv4(127, 0, 0, 3), Port: 5070},
				{Transport: "TCP", IP: net.IPv4(127, 0, 0, 1), Port: 5071},
			}, nil
		})
		timers := sip.NewTimers(100*time.Millisecond, 4*time.Second, 5*time.Second)
		w := startProxyWire(t, timers, true, WithUserAgentTransportLayerOptions(
			sip.WithTransportLayerResolver(resolver),
			sip.WithTransportLayerDialer(stalledProxyDialer(started)),
		))
		w.send(w.invite)
		invite := w.downstream(t, sip.INVITE)
		w.send(sip.NewResponseFromRequest(invite, 503, "Unavailable", nil))
		w.downstream(t, sip.ACK)
		require.Len(t, started, 1, "second branch must be dialing")
		w.send(sip.NewCancelRequest(w.invite))
		// The two transactions can write their responses in either order.
		require.Len(t, w.caller, 2, "no live branch remains to wait for")
		got := make(map[sip.RequestMethod]int)
		for range 2 {
			res := proxyPacket(t, w.caller).(*sip.Response)
			got[res.CSeq().MethodName] = res.StatusCode
		}
		require.Equal(t, map[sip.RequestMethod]int{sip.CANCEL: 200, sip.INVITE: 487}, got)
		require.Empty(t, w.callee)
	})
}

func TestProxyCancelFinalQueuedBeforeDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		resume := make(chan struct{})
		w.holdProgress = resume
		w.send(w.invite)
		invite := w.downstream(t, sip.INVITE)
		w.send(sip.NewResponseFromRequest(invite, 100, "Trying", nil))
		w.send(sip.NewCancelRequest(w.invite))
		w.upstream(t, sip.CANCEL, 200)
		cancel := w.downstream(t, sip.CANCEL)
		w.send(sip.NewResponseFromRequest(cancel, 200, "OK", nil))
		// Hold the TU in Respond while the client FSM accepts the 200
		// behind another provisional. The deadline must not discard it.
		w.send(sip.NewResponseFromRequest(invite, 183, "Session Progress", nil))
		w.send(sip.NewResponseFromRequest(invite, 100, "Trying", nil))
		w.send(sip.NewResponseFromRequest(invite, 200, "OK", nil))
		time.Sleep(64 * w.timers.T1)
		close(resume)
		w.upstream(t, sip.INVITE, 183)
		w.upstream(t, sip.INVITE, 200)
		require.Empty(t, w.caller)
	})
}

func TestProxyUnmatchedCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, true)
		cancel := sip.NewCancelRequest(w.invite)
		w.send(cancel)
		first := w.downstream(t, sip.CANCEL)
		require.Len(t, first.GetHeaders("Via"), 2)
		require.EqualValues(t, 69, first.MaxForwards().Val())
		require.NotEqual(t, cancel.Via().Params.GetOr("branch", ""), first.Via().Params.GetOr("branch", ""))
		time.Sleep(2 * w.timers.T1)
		synctest.Wait()
		require.Empty(t, w.callee, "proxy retransmitted a stateless request")
		w.send(cancel)
		require.Equal(t, first.String(), w.downstream(t, sip.CANCEL).String())
		require.Empty(t, w.caller)
	})
}

func TestProxyUnmatchedCancelErrorsUDP(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
	}{
		{"max forwards", 483},
		{"loop", 482},
		{"no route", 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, invite := proxyTestSetup(t)
			listener, caller := routingSocket(t), routingSocket(t)
			cancel := sip.NewCancelRequest(invite)
			cancel.Via().Port = caller.LocalAddr().(*net.UDPAddr).Port
			switch tc.code {
			case 483:
				*cancel.MaxForwards() = 0
			case 482:
				target, err := p.Route(t.Context(), cancel)
				require.NoError(t, err)
				forwarded, _, err := p.prepare(cancel, target)
				require.NoError(t, err)
				cancel.AppendHeader(forwarded.Via())
			case 502:
				p.Route = func(context.Context, *sip.Request) (sip.Uri, error) {
					return sip.Uri{}, errors.New("no route")
				}
			}
			p.Register()
			p.Server.UseResponse(func(_ context.Context, req *sip.Request, res *sip.Response) error {
				if req == nil || !req.IsCancel() {
					return errors.New("missing CANCEL in response middleware")
				}
				res.AppendHeader(sip.NewHeader("X-Proxy", "handled"))
				return nil
			})
			go testServe(t, func() error { return p.Server.ServeUDP(listener) })
			_, err := caller.WriteToUDP([]byte(cancel.String()), listener.LocalAddr().(*net.UDPAddr))
			require.NoError(t, err)
			require.NoError(t, caller.SetReadDeadline(time.Now().Add(2*time.Second)))
			buf := make([]byte, 4096)
			n, from, err := caller.ReadFromUDP(buf)
			require.NoError(t, err)
			require.Equal(t, listener.LocalAddr().String(), from.String())
			msg, err := sip.NewParser().ParseSIP(buf[:n])
			require.NoError(t, err)
			res := msg.(*sip.Response)
			require.Equal(t, tc.code, res.StatusCode)
			require.Equal(t, sip.CANCEL, res.CSeq().MethodName)
			require.Equal(t, cancel.CallID(), res.CallID())
			require.Len(t, res.GetHeaders("X-Proxy"), 1)
		})
	}
}

func TestProxyUnmatchedCancelDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{}, 1)
		resolver := routingResolver(func(ctx context.Context, _ sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
			deadline, ok := ctx.Deadline()
			require.True(t, ok)
			require.Equal(t, 10*time.Second, time.Until(deadline))
			time.Sleep(2 * time.Second) // DNS consumes part of the shared budget.
			return []sip.ResolvedCandidate{{Transport: "TCP", IP: net.IPv4(127, 0, 0, 1), Port: 5070}}, nil
		})
		p, invite := proxyTestSetup(t, WithUserAgentTransportLayerOptions(
			sip.WithTransportLayerResolver(resolver),
			sip.WithTransportLayerDialer(stalledProxyDialer(started)),
		))
		start := time.Now()
		err := p.HandleRequest(t.Context(), sip.NewCancelRequest(invite), nil)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Len(t, started, 1)
		require.Equal(t, 10*time.Second, time.Since(start))
	})
}

func TestProxyUnmatchedCancelValidatesBeforeRouting(t *testing.T) {
	p, invite := proxyTestSetup(t)
	cancel := sip.NewCancelRequest(invite)
	*cancel.MaxForwards() = 0
	p.Route = func(context.Context, *sip.Request) (sip.Uri, error) {
		t.Error("attempted to route a CANCEL with zero Max-Forwards")
		return sip.Uri{}, errors.New("no route")
	}
	rejected := errors.New("response rejected")
	p.Server.UseResponse(func(_ context.Context, req *sip.Request, res *sip.Response) error {
		require.Same(t, cancel, req)
		require.Equal(t, 483, res.StatusCode)
		return rejected
	})
	err := p.HandleRequest(t.Context(), cancel, nil)
	require.ErrorIs(t, err, sip.ErrTooManyHops)
	require.ErrorIs(t, err, rejected)
}

func TestUASUnmatchedCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newProxyWire(t, false)
		w.send(sip.NewCancelRequest(w.invite))
		w.upstream(t, sip.CANCEL, 481)
		require.Empty(t, w.callee)
	})
}

func TestProxyAlreadyCanceled(t *testing.T) {
	p, invite := proxyTestSetup(t)
	tx := siptest.NewServerTxRecorder(invite)
	defer tx.Terminate()
	require.NoError(t, tx.Receive(sip.NewCancelRequest(invite)))
	p.Client.TxRequester = &siptest.ClientTxRequester{OnRequest: func(r *sip.Request) *sip.Response {
		t.Error("forwarded an already canceled INVITE")
		return sip.NewResponseFromRequest(r, 200, "OK", nil)
	}}
	require.ErrorIs(t, p.HandleRequest(t.Context(), invite, tx), sip.ErrTransactionCanceled)
}
