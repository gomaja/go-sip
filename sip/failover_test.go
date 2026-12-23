package sip

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type branchWire struct {
	*routingWire
	holdRef, holdWrite func()
}

func (w *branchWire) Ref(n int) int {
	if n > 0 && w.holdRef != nil {
		w.holdRef()
	}
	return w.routingWire.Ref(n)
}

func (w *branchWire) WriteMsg(m Message) error {
	if m.(*Request).IsInvite() && w.holdWrite != nil {
		w.holdWrite()
	}
	return w.routingWire.WriteMsg(m)
}

type branchPair struct {
	layer  *TransactionLayer
	wires  [2]*branchWire
	invite *Request
}

func newBranchPair(t *testing.T) *branchPair {
	t.Helper()
	p := &branchPair{invite: testCreateNonInvite(t, "INVITE", "TCP", "branches")}
	var routes []ResolvedCandidate
	l := NewTransportLayer(nil, nil, nil, WithTransportLayerResolver(m3ResolverFunc(func(context.Context, ResolveTarget) ([]ResolvedCandidate, error) {
		return routes, nil
	})))
	for i := range p.wires {
		w := &branchWire{routingWire: &routingWire{routingConn: &routingConn{Connection: hardeningConnection()}, writes: make(chan *Request, 4)}}
		p.wires[i] = w
		ip := net.IPv4(192, 0, 2, byte(i+1))
		l.tcp.pool.Add(ip.String()+":5060", w)
		routes = append(routes, ResolvedCandidate{Transport: "TCP", IP: ip, Port: 5060})
	}
	p.layer = NewTransactionLayer(l)
	t.Cleanup(func() { p.layer.Close(); _ = l.Close() })
	return p
}

func (p *branchPair) start(t *testing.T, ctx context.Context) ClientTransaction {
	t.Helper()
	tx, err := p.layer.RequestWithFailover(ctx, p.invite, nil)
	require.NoError(t, err)
	t.Cleanup(tx.Terminate)
	return tx
}

func awaitRouting[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for transaction")
	}
	var zero T
	return zero
}

func (p *branchPair) respond(t *testing.T, r *Request, status int) {
	t.Helper()
	require.NoError(t, p.layer.handleResponse(NewResponseFromRequest(r, status, "test", nil)))
}

func (p *branchPair) checkReleased(t *testing.T) {
	t.Helper()
	for _, w := range p.wires {
		require.Eventually(t, func() bool { return w.Ref(0) == 2 }, time.Second, time.Millisecond, "transaction leaked or double-released its connection")
	}
}

func TestFailoverCancellationHandoff(t *testing.T) {
	for _, stage := range []string{"acquire", "init", "context", "release", "terminate"} {
		t.Run(stage, func(t *testing.T) {
			p := newBranchPair(t)
			entered, resume := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(resume) })
			defer unblock()
			hold := sync.OnceFunc(func() { close(entered); <-resume })
			if stage == "acquire" {
				p.wires[1].holdRef = hold
			} else {
				p.wires[1].holdWrite = hold
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tx := p.start(t, ctx)
			p.respond(t, awaitRouting(t, p.wires[0].writes), 503)
			awaitRouting(t, entered)
			stop := p.invite.StopFailover
			switch stage {
			case "context":
				stop = cancel
			case "release":
				stop = tx.Release
			case "terminate":
				stop = tx.Terminate
			}
			stopped := make(chan struct{})
			go func() { stop(); close(stopped) }()
			awaitRouting(t, stopped)
			unblock()
			switch stage {
			case "acquire":
				awaitRouting(t, tx.Done())
				require.Empty(t, p.wires[1].writes)
			case "init", "context":
				// A successful write leaves the branch available for CANCEL.
				second := awaitRouting(t, p.wires[1].writes)
				require.Equal(t, second.Via(), NewCancelRequest(p.invite).Via())
				p.respond(t, second, 100)
				require.Equal(t, 100, awaitRouting(t, tx.Responses()).StatusCode)
				tx.Terminate()
				awaitRouting(t, tx.Done())
			default:
				awaitRouting(t, p.wires[1].writes)
				awaitRouting(t, tx.Done())
				require.ErrorIs(t, tx.Err(), ErrTransactionTerminated)
				require.Equal(t, "192.0.2.1:5060", p.invite.Destination())
			}
			p.checkReleased(t)
		})
	}
}

func TestFailoverCancelReferences(t *testing.T) {
	p := newBranchPair(t)
	tx := p.start(t, t.Context())
	first := awaitRouting(t, p.wires[0].writes)
	p.respond(t, first, 100)
	require.Equal(t, 100, awaitRouting(t, tx.Responses()).StatusCode)
	p.respond(t, first, 503)
	next := awaitRouting(t, p.wires[1].writes)
	p.invite.StopFailover()
	require.False(t, p.invite.CanCancel(true), "A's 100 cannot authorize B's CANCEL")
	p.respond(t, next, 100)
	require.Equal(t, 100, awaitRouting(t, tx.Responses()).StatusCode)
	require.True(t, p.invite.CanCancel(false))
	w := p.wires[1]
	require.Equal(t, 3, w.Ref(0))
	abandoned := NewCancelRequest(p.invite)
	require.Equal(t, next.Via(), abandoned.Via())
	require.Equal(t, 3, w.Ref(0))
	cancel := NewCancelRequest(p.invite)
	ct, err := p.layer.RequestWithFailover(t.Context(), cancel, nil)
	require.NoError(t, err)
	defer ct.Terminate()
	require.Same(t, w, ct.(*ClientTx).Connection())
	require.Equal(t, 4, w.Ref(0))
	_, err = p.layer.RequestWithFailover(t.Context(), cancel.Clone(), nil)
	require.ErrorContains(t, err, "already exists")
	require.Equal(t, 4, w.Ref(0))
	p.respond(t, awaitRouting(t, w.writes), 200)
	require.Equal(t, 200, awaitRouting(t, ct.Responses()).StatusCode)
	ct.Release()
	awaitRouting(t, ct.Done())
	require.Equal(t, 3, w.Ref(0))
	p.respond(t, next, 487)
	require.Equal(t, 487, awaitRouting(t, tx.Responses()).StatusCode)
	require.False(t, p.invite.CanCancel(true))
	tx.Release()
	awaitRouting(t, tx.Done())
	p.checkReleased(t)
}

func TestFailoverUnreadProvisional(t *testing.T) {
	for _, mode := range []string{"transport", "context", "503", "tagged"} {
		t.Run(mode, func(t *testing.T) {
			p := newBranchPair(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			tx := p.start(t, ctx)
			terminated := make(chan error, 1)
			require.True(t, tx.OnTerminate(func(_ string, err error) { terminated <- err }))
			first := awaitRouting(t, p.wires[0].writes)
			if mode == "tagged" {
				p.respond(t, first, 180)
			} else {
				p.respond(t, first, 100)
			}
			// Leave Responses unread and let the delivery worker reach its send.
			key, err := ClientTxKeyMake(first)
			require.NoError(t, err)
			branch, ok := p.layer.getClientTx(key)
			require.True(t, ok)
			require.Eventually(t, func() bool { return len(branch.delivery) == 0 }, time.Second, time.Millisecond)
			switch mode {
			case "context":
				cancel()
				require.Equal(t, 100, awaitRouting(t, tx.Responses()).StatusCode)
				p.layer.OnConnectionClose(p.wires[0])
			case "503":
				p.respond(t, first, 503)
			default:
				p.layer.OnConnectionClose(p.wires[0])
			}
			if mode == "transport" || mode == "503" {
				next := awaitRouting(t, p.wires[1].writes)
				p.respond(t, next, 100)
				p.layer.OnConnectionClose(p.wires[1])
			}
			awaitRouting(t, tx.Done())
			require.ErrorIs(t, tx.Err(), ErrTransactionTransport)
			require.ErrorIs(t, awaitRouting(t, terminated), ErrTransactionTransport)
			require.Empty(t, p.wires[1].writes)
			p.checkReleased(t)
		})
	}
}

func TestFailoverConcurrentTermination(t *testing.T) {
	p := newBranchPair(t)
	tx := p.start(t, t.Context())
	first := awaitRouting(t, p.wires[0].writes)
	p.respond(t, first, 503)
	awaitRouting(t, p.wires[1].writes)
	terminated := make(chan struct{}, 2)
	require.True(t, tx.OnTerminate(func(string, error) { terminated <- struct{}{} }))
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(tx.Terminate)
		wg.Go(tx.Release)
		wg.Go(p.invite.StopFailover)
	}
	wg.Wait()
	awaitRouting(t, tx.Done())
	awaitRouting(t, terminated)
	require.Empty(t, terminated)
	p.checkReleased(t)
}

func TestFailoverLateMTUExpansion(t *testing.T) {
	p := newBranchPair(t)
	req := p.invite
	req.Via().Host, req.Via().Port, req.Via().Transport = "advertised.test", 0, "UDP"
	req.SetTransport("UDP")
	l := p.layer.Transport()
	l.udpMTU = len(req.String()) + 1
	reliable := l.resolver
	l.resolver = m3ResolverFunc(func(ctx context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
		if target.Transport == "UDP" {
			return []ResolvedCandidate{{Transport: "UDP", IP: net.IPv4(127, 0, 0, 1), Port: 5060}}, nil
		}
		return reliable.Resolve(ctx, target)
	})
	tx := p.start(t, t.Context())
	first := awaitRouting(t, p.wires[0].writes)
	require.Equal(t, "TCP", first.Via().Transport)
	p.respond(t, first, 503)
	next := awaitRouting(t, p.wires[1].writes)
	require.Equal(t, "advertised.test", next.Via().Host)
	require.Equal(t, 5100, next.Via().Port)
	p.respond(t, next, 503)
	require.Equal(t, 503, awaitRouting(t, tx.Responses()).StatusCode)
	awaitRouting(t, tx.Done())
	p.checkReleased(t)
}

func TestFailoverWriteCallbackRoute(t *testing.T) {
	p := newBranchPair(t)
	observed := make(chan string, 1)
	p.wires[1].holdWrite = func() {
		// Bound the callback even if the caller holds the handoff lock.
		read := make(chan string, 1)
		go func() { read <- p.invite.Transport() + " " + p.invite.Destination() }()
		select {
		case route := <-read:
			observed <- route
		case <-time.After(time.Second):
			observed <- "blocked"
		}
	}
	tx := p.start(t, t.Context())
	p.respond(t, awaitRouting(t, p.wires[0].writes), 503)
	require.Equal(t, "TCP 192.0.2.2:5060", awaitRouting(t, observed))
	p.respond(t, awaitRouting(t, p.wires[1].writes), 200)
	require.Equal(t, 200, awaitRouting(t, tx.Responses()).StatusCode)
}

func TestFailoverFinalDuringWrite(t *testing.T) {
	for _, code := range []int{200, 486} {
		for _, failWrite := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/writeError=%t", code, failWrite), func(t *testing.T) {
				p := newBranchPair(t)
				key, err := ClientTxKeyMake(p.invite)
				require.NoError(t, err)
				p.wires[0].fail = failWrite
				p.wires[0].holdWrite = func() {
					branch, ok := p.layer.getClientTx(key)
					if !ok {
						t.Error("initial branch missing")
						return
					}
					branch.Receive(m4Response(branch, code))
					// Deliver the close notification before WriteMsg returns.
					branch.spinFsmWithError(client_input_transport_err, ErrTransactionTransport)
				}
				tx := p.start(t, t.Context())
				select {
				case res := <-tx.Responses():
					require.Equal(t, code, res.StatusCode)
				case <-p.wires[1].writes:
					t.Fatal("sent a duplicate INVITE after receiving a final")
				case <-tx.Done():
					t.Fatal("lost the final on close")
				case <-time.After(time.Second):
					t.Fatal("final stuck during initialization")
				}
				require.Empty(t, p.wires[1].writes)
				tx.Terminate()
				awaitRouting(t, tx.Done())
				p.checkReleased(t)
			})
		}
	}
}

func TestFailoverForksBehindFullQueue(t *testing.T) {
	for _, hook := range []bool{false, true} {
		t.Run(fmt.Sprintf("hook=%t", hook), func(t *testing.T) {
			p := newBranchPair(t)
			tx := p.start(t, t.Context())
			first := awaitRouting(t, p.wires[0].writes)
			for range 64 {
				p.respond(t, first, 100)
			}
			// The first final has its own slot. Overflow must leave the
			// oldest 64 pending forks intact and in arrival order.
			const forks = 65
			for i := range forks + 1 {
				res := NewResponseFromRequest(first, 200, "OK", nil)
				res.To().Params.Add("tag", strconv.Itoa(i))
				require.NoError(t, p.layer.handleResponse(res))
			}
			for range 64 {
				require.Equal(t, 100, awaitRouting(t, tx.Responses()).StatusCode)
			}
			require.Equal(t, "0", awaitRouting(t, tx.Responses()).To().Params.GetOr("tag", ""))
			responses := tx.Responses()
			if hook {
				replays := make(chan *Response, forks)
				require.True(t, tx.OnRetransmission(func(res *Response) { replays <- res }))
				tx.Release()
				responses = replays
			}
			for i := 1; i < forks; i++ {
				require.Equal(t, strconv.Itoa(i), awaitRouting(t, responses).To().Params.GetOr("tag", ""))
			}
			// A later arrival should follow the original 65 directly.
			last := NewResponseFromRequest(first, 200, "OK", nil)
			last.To().Params.Add("tag", "retry")
			require.NoError(t, p.layer.handleResponse(last))
			require.Equal(t, "retry", awaitRouting(t, responses).To().Params.GetOr("tag", ""))
		})
	}
}

func TestFailoverFinalBetweenRegistrationAndInit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newBranchPair(t)
		tx, err := p.layer.NewClientTransaction(t.Context(), p.invite)
		require.NoError(t, err)
		defer tx.Terminate()
		final := m4Response(tx, 200)
		tx.Receive(final)
		repeat := m4Response(tx, 200)
		tx.Receive(repeat)
		for range 100 {
			tx.Receive(m4Response(tx, 200))
		}
		require.Len(t, tx.earlyResponses, 1)
		require.Len(t, tx.forks, 1)
		p.layer.OnConnectionClose(tx.Connection())
		synctest.Wait()
		require.NoError(t, tx.Init())
		require.Same(t, final, awaitRouting(t, tx.Responses()))
		require.Same(t, repeat, awaitRouting(t, tx.Responses()))
		require.Empty(t, p.wires[0].writes)
	})
}

func TestFailoverCloneRetainsDiscovery(t *testing.T) {
	p := newBranchPair(t)
	p.invite.Recipient = Uri{Host: "peer.test"}
	p.invite.TransportDiscovery = true
	tx := p.start(t, t.Context())
	p.respond(t, awaitRouting(t, p.wires[0].writes), 503)
	p.respond(t, awaitRouting(t, p.wires[1].writes), 486)
	require.Equal(t, 486, awaitRouting(t, tx.Responses()).StatusCode)
	awaitRouting(t, tx.Done())

	retry := p.invite.Clone()
	require.Empty(t, retry.MessageData.Transport())
	l := p.layer.Transport()
	l.resolver = m3ResolverFunc(func(_ context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
		require.Equal(t, ResolveTarget{Host: "peer.test"}, target)
		return []ResolvedCandidate{{Transport: "UDP", IP: net.IPv4(192, 0, 2, 3), Port: 5060}}, nil
	})
	routes, err := l.resolve(t.Context(), retry)
	require.NoError(t, err)
	require.Equal(t, "UDP", routes[0].network)
	require.Equal(t, "TCP", p.invite.Transport())
}

func TestFailoverEarlyFinalLimit(t *testing.T) {
	for _, status := range []int{200, 486} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn := &m4Connection{}
				tx := NewClientTx("early", testCreateNonInvite(t, "INVITE", "UDP", "early"), conn, DefaultLogger(), m4Timers())
				defer tx.Terminate()
				for range 65 {
					tx.Receive(m4Response(tx, 100))
				}
				first := m4Response(tx, status)
				tx.Receive(first)
				for i := range 256 {
					res := m4Response(tx, status)
					res.To().Params.Add("tag", strconv.Itoa(i/2))
					tx.Receive(res)
				}
				require.Equal(t, 65, len(tx.earlyResponses), "64 provisionals and the first final")
				require.NoError(t, tx.Init())
				for range 64 {
					require.Equal(t, 100, awaitRouting(t, tx.Responses()).StatusCode)
				}
				require.Same(t, first, awaitRouting(t, tx.Responses()))
				if status == 200 {
					for i := range 64 {
						require.Equal(t, strconv.Itoa(i), toTag(awaitRouting(t, tx.Responses())))
					}
					require.Empty(t, conn.snapshot())
				} else {
					synctest.Wait()
					writes := conn.snapshot()
					require.Len(t, writes, 65, "first ACK plus 64 retransmissions")
					for _, msg := range writes {
						require.True(t, msg.(*Request).IsAck())
						require.Equal(t, first.To(), msg.To())
					}
				}
				tx.Receive(m4Response(tx, status))
				if status == 200 {
					require.Equal(t, toTag(first), toTag(awaitRouting(t, tx.Responses())))
				} else {
					synctest.Wait()
					require.Len(t, conn.snapshot(), 66)
				}
			})
		})
	}
}
