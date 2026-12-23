package sip

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// RequestWithFailover runs the RFC 3263 §4.3 policy above independent client
// transactions. prepare can fill the initial Contact after connection selection.
// Retries keep that Contact, CSeq, Call-ID and body. Only the branch and
// transport-specific routing information change.
func (txl *TransactionLayer) RequestWithFailover(ctx context.Context, req *Request, prepare func(Connection) error) (ClientTransaction, error) {
	if req.IsAck() {
		return nil, fmt.Errorf("ACK request must be sent directly through transport")
	}
	if txl.stopping.Load() {
		return nil, ErrTransactionTerminated
	}
	routes, err := txl.tpl.resolve(ctx, req)
	if err != nil {
		return nil, err
	}
	// A CANCEL is tied to exactly one transaction, even for an unpinned request.
	limit := maxRouteAttempts
	if req.IsCancel() {
		limit = 1
	}
	f := &failoverTransaction{layer: txl, plan: routePlan{routes: routes, budget: limit}}
	f.sentHost, f.sentPort = req.Via().Host, req.Via().Port
	if err = f.start(ctx, req, prepare); err != nil {
		if f.cancel != nil {
			f.cancel()
		}
		return nil, err
	}
	if f.responses == nil {
		return f.active, nil
	}
	// The caller observes an immutable branch snapshot through the wrapper.
	// Never rewrite a live FSM's request when the next branch takes over.
	req.route, req.routeConn, req.attempts = nil, nil, f
	go f.run(ctx)
	return f, nil
}

// Only run advances the candidate list. mu serializes handoff to a new
// branch with cancellation, release and hook registration.
type failoverTransaction struct {
	layer     *TransactionLayer
	plan      routePlan
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	sentHost  string
	sentPort  int
	responses chan *Response

	mu                 sync.Mutex
	active             *ClientTx
	initializing       *ClientTx
	released, finished bool
	err                error
	onTerminate        []FnTxTerminate
	onRetransmission   []FnTxResponse
	timerC             func(ProxyTimerCAction)
}

func (f *failoverTransaction) start(ctx context.Context, req *Request, prepare func(Connection) error) error {
	for {
		key, err := ClientTxKeyMake(req)
		if err != nil {
			return err
		}
		setupCtx := ctx
		if f.ctx != nil {
			setupCtx = f.ctx
		}
		conn, err := f.layer.tpl.connect(setupCtx, req, &f.plan)
		if err != nil {
			return err
		}
		// A single UDP candidate can expand into several reliable destinations
		// after sent-by is filled. Decide whether to wrap only after connect.
		if f.responses == nil && f.plan.more() {
			f.done = make(chan struct{})
			f.responses = make(chan *Response)
			f.ctx, f.cancel = context.WithCancel(ctx)
		}
		if prepare != nil {
			if err = prepare(conn); err != nil {
				_, _ = conn.TryClose()
				return err
			}
			prepare = nil
		}
		if f.responses != nil && f.active == nil {
			// Isolate the first branch too: authentication may reuse req while
			// the original transaction still owns its non-2xx ACK.
			wire := req.Clone()
			wire.route, wire.routeConn = req.route, req.routeConn
			wire.SetSource(req.MessageData.Source())
			req = wire
		}
		var branch *failoverBranch
		if f.responses != nil {
			// The FSM may receive a final during the write. Only deliver to
			// the shared TU channel after the handoff has succeeded.
			branch = &failoverBranch{ctx: f.ctx, responses: f.responses, started: make(chan struct{})}
			if f.plan.more() {
				branch.retry = make(chan struct{})
			}
		}
		tx, err := f.layer.registerClient(req, key, conn, branch)
		if err != nil {
			return err
		}
		f.mu.Lock()
		if setupCtx.Err() != nil {
			f.mu.Unlock()
			tx.Terminate()
			return ErrTransactionTerminated
		}
		for _, hook := range f.onRetransmission {
			tx.OnRetransmission(hook)
		}
		if f.timerC != nil {
			// A final can win the race with registration. It needs no Timer C.
			if _, err = tx.StartProxyTimerC(f.timerC); err != nil && !errors.Is(err, ErrTransactionTerminated) {
				f.mu.Unlock()
				tx.Terminate()
				return err
			}
		}
		// Reserve the branch for route inspection and hook registration.
		// Synchronous transport callbacks may re-enter through the caller's
		// request, so the write must run outside the handoff lock.
		f.initializing = tx
		f.mu.Unlock()
		err = tx.Init()
		f.mu.Lock()
		f.initializing = nil
		// A successful INVITE write commits this branch even if setup was
		// canceled during the write. Its owner still needs the provisional
		// for CANCEL or a racing 2xx for ACK (RFC 3261 §§9.1, 13.2.2.4, 16.10).
		if f.released || ctx.Err() != nil && (err != nil || !req.IsInvite()) {
			f.mu.Unlock()
			tx.Terminate()
			return ErrTransactionTerminated
		}
		if err == nil {
			f.active = tx
			if branch != nil {
				close(branch.started)
			}
		}
		f.mu.Unlock()
		if err == nil {
			return nil
		}
		tx.Terminate()
		if !f.plan.more() || !errors.Is(err, ErrTransactionTransport) {
			return err
		}
		req = f.nextAttempt(req)
	}
}

func (f *failoverTransaction) nextAttempt(prev *Request) *Request {
	req := prev.Clone()
	req.SetSource(prev.MessageData.Source())
	via := req.Via()
	// RFC 3261 §18.1.1: only configured sent-by components survive redial.
	via.Host, via.Port = f.sentHost, f.sentPort
	branch := GenerateBranch()
	// Preserve a proxy's routing-input token (RFC 5393 §4.2.4).
	old := strings.TrimPrefix(via.Params.GetOr("branch", ""), RFC3261BranchMagicCookie+".")
	if _, token, ok := strings.Cut(old, "."); ok {
		branch += "." + token
	}
	via.Params.Add("branch", branch)
	return req
}

// The client FSM owns this state under tx.mu. Deciding on a 503 here
// allows a queued provisional to be abandoned even with no TU reader.
type failoverBranch struct {
	responses chan *Response
	started   chan struct{}
	ctx       context.Context
	retry     chan struct{}
	committed bool
}

// observeFailover runs before the FSM queues the response. A tagged 100
// does not commit a branch (RFC 3263 §4.3, RFC 3261 §12.1).
func (tx *ClientTx) observeFailover(res *Response) {
	b := tx.branch
	if b == nil || b.committed {
		return
	}
	if res.IsProvisional() {
		to := res.To()
		b.committed = res.StatusCode > 100 && to != nil && to.Params.GetOr("tag", "") != ""
		return
	}
	b.committed = true
	if res.StatusCode == 503 && b.retry != nil && b.ctx.Err() == nil {
		tx.released = true
		tx.wakeDelivery()
		close(b.retry)
	}
}

func (f *failoverTransaction) run(ctx context.Context) {
	defer f.cancel()
	for {
		tx := f.active
		err, retry := f.follow(tx)
		if !retry {
			f.finish(err)
			return
		}
		// Keep the old FSM alive for retransmissions, including non-2xx ACKs.
		tx.Release()
		if err = f.start(ctx, f.nextAttempt(tx.Origin()), nil); err != nil {
			f.finish(err)
			return
		}
	}
}

// The setup context gates new attempts only. Once handed off, the active
// transaction runs until protocol completion or explicit termination.
func (f *failoverTransaction) follow(tx *ClientTx) (error, bool) {
	select {
	case <-tx.branch.retry:
		return nil, true
	case <-tx.Done():
	}
	// A reliable transaction can terminate immediately after its 503.
	select {
	case <-tx.branch.retry:
		return nil, true
	default:
	}
	err := tx.Err()
	tx.mu.Lock()
	silent := !tx.provisionalReceived && !tx.finalReceived
	committed := tx.branch.committed
	tx.mu.Unlock()
	retry := errors.Is(err, ErrTransactionTransport) || silent && errors.Is(err, ErrTransactionTimeout)
	return err, !committed && retry && f.plan.more() && f.ctx.Err() == nil
}

func (f *failoverTransaction) finish(err error) {
	f.mu.Lock()
	f.err, f.finished = err, true
	close(f.done)
	hooks, key := f.onTerminate, f.active.Key()
	f.mu.Unlock()
	for _, fn := range hooks {
		_ = callHandler(f.layer.log, "termination", func() { fn(key, err) })
	}
}

func (f *failoverTransaction) Responses() <-chan *Response { return f.responses }
func (f *failoverTransaction) Done() <-chan struct{}       { return f.done }
func (f *failoverTransaction) Err() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.err
}

// currentLocked includes the reserved write, which has its own immutable
// route and connection even before Init returns.
func (f *failoverTransaction) currentLocked() *ClientTx {
	if f.initializing != nil {
		return f.initializing
	}
	return f.active
}

func (f *failoverTransaction) Connection() Connection {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.currentLocked().Connection()
}

func (f *failoverTransaction) FinalReceived() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.currentLocked().FinalReceived()
}

func (f *failoverTransaction) OnTerminate(fn FnTxTerminate) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finished {
		return false
	}
	f.onTerminate = append(f.onTerminate, fn)
	return true
}

func (f *failoverTransaction) OnRetransmission(fn FnTxResponse) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finished {
		return false
	}
	f.onRetransmission = append(f.onRetransmission, fn)
	return f.currentLocked().OnRetransmission(fn)
}

func (f *failoverTransaction) StartProxyTimerC(fn func(ProxyTimerCAction)) (*ProxyTimerC, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.timerC = fn
	return f.currentLocked().StartProxyTimerC(fn)
}

func (f *failoverTransaction) stop(release bool) *ClientTx {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.released = f.released || release
	f.cancel()
	return f.currentLocked()
}
func (f *failoverTransaction) Release()   { f.stop(true).Release() }
func (f *failoverTransaction) Terminate() { f.stop(true).Terminate() }

// StopFailover prevents another INVITE attempt while waiting for the
// provisional response required before sending CANCEL (RFC 3261 §9.1).
func (req *Request) StopFailover() {
	if f := req.attempts; f != nil {
		f.stop(false)
	}
}

// CanCancel reports whether the active branch has received a provisional
// but no final (RFC 3261 §9.1). For single transactions the caller supplies
// its observed provisional state. Call StopFailover first to freeze the branch.
func (req *Request) CanCancel(provisional bool) bool {
	f := req.attempts
	if f == nil {
		return provisional
	}
	f.mu.Lock()
	tx := f.currentLocked()
	f.mu.Unlock()
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return tx.provisionalReceived && !tx.finalReceived && !tx.closed
}

// selectedRoute is immutable once published. Reads do not mutate a caller's
// request while another goroutine may be constructing an ACK or CANCEL.
func (req *Request) selectedRoute() *resolvedRoute {
	if f := req.attempts; f != nil {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.currentLocked().Origin().route
	}
	return req.route
}
