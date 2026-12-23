package sip

import (
	"errors"
	"log/slog"
	"slices"
	"time"
)

type ClientTx struct {
	baseTx
	branch              *failoverBranch
	responses           chan *Response
	delivery            chan responseDelivery
	deliverySlots       chan struct{}
	forks               []*Response
	deliveryAbort       chan struct{}
	deliveryAborted     bool
	released            bool
	doneClosed          bool
	pendingTerminate    FnTxTerminate
	cleanupComplete     bool
	deliveryChanged     chan struct{}
	earlyResponses      []*Response
	earlyACKs           int
	provisionalReceived bool
	finalReceived       bool
	timer_a_time        time.Duration // Current duration of timer A.
	timer_a             *time.Timer
	timer_b             *time.Timer
	timer_d_time        time.Duration // Current duration of timer D.
	timer_d             *time.Timer
	timer_m             *time.Timer

	onRetransmission FnTxResponse
	proxyTimerC      *ProxyTimerC
}

func NewClientTx(key string, origin *Request, conn Connection, logger *slog.Logger, timers ...TimerConfig) *ClientTx {
	return newClientTx(key, origin, conn, logger, nil, timers...)
}

func newClientTx(key string, origin *Request, conn Connection, logger *slog.Logger, branch *failoverBranch, timers ...TimerConfig) *ClientTx {
	tx := &ClientTx{branch: branch}
	tx.key = key
	tx.conn = conn
	if branch != nil {
		tx.responses = branch.responses
	} else {
		tx.responses = make(chan *Response)
	}
	// Reserve one entry each for the first final, the pending Accepted
	// responses and the terminal marker, even with a full provisional queue.
	tx.deliverySlots = make(chan struct{}, 64)
	tx.delivery = make(chan responseDelivery, cap(tx.deliverySlots)+3)
	tx.deliveryAbort = make(chan struct{})
	tx.timers = DefaultTimers()
	if len(timers) > 0 {
		tx.timers = timers[0]
	}
	tx.done = make(chan struct{})
	tx.deliveryChanged = make(chan struct{}, 1)
	tx.initIO()
	tx.log = logger

	tx.origin = origin
	if !IsReliable(origin.Transport()) {
		tx.timer_d_time = tx.timers.TimerK
		if origin.IsInvite() {
			tx.timer_d_time = tx.timers.TimerD
		}
	}
	tx.initFSM()
	go tx.deliverResponses()
	return tx
}

// Init installs timers under the same owner used by received events, before I/O.
func (tx *ClientTx) Init() error {
	if !tx.reserveIO() {
		return ErrTransactionTerminated
	}
	tx.mu.Lock()
	tx.ioReserved = true
	tx.awaitWrite = true
	if tx.closed {
		<-tx.ioSlots
		tx.ioReserved = false
		tx.mu.Unlock()
		return ErrTransactionTerminated
	}
	if tx.initialized {
		<-tx.ioSlots
		tx.ioReserved = false
		tx.mu.Unlock()
		return nil
	}
	tx.initialized = true
	// RFC 3261 §§17.1.1.2,17.1.2.2: INVITE uses A/B; non-INVITE uses E/F.
	reliable := IsReliable(tx.origin.Transport())
	if !reliable {
		if tx.origin.IsInvite() {
			tx.timer_d_time = tx.timers.TimerD
		} else {
			tx.timer_d_time = tx.timers.TimerK
		}
	}
	if !tx.finalReceived && (!tx.origin.IsInvite() || !tx.provisionalReceived) {
		if !reliable {
			tx.timer_a_time = tx.timers.TimerA
			if !tx.origin.IsInvite() {
				tx.timer_a_time = tx.timers.TimerE
			}
			tx.timer_a = time.AfterFunc(tx.timer_a_time, func() { tx.spinFsm(client_input_timer_a) })
		}
		timeout := tx.timers.TimerB
		if !tx.origin.IsInvite() {
			timeout = tx.timers.TimerF
		}
		tx.timer_b = time.AfterFunc(timeout, func() { tx.spinFsmWithError(client_input_timer_b, ErrTransactionTimeout) })
	}
	if !tx.finalReceived {
		tx.deferWrite(tx.origin, func(err error) { tx.spinFsmWithError(client_input_transport_err, err) })
	} else {
		// No request write. The first ACK has its own control slot.
		<-tx.ioSlots
		tx.ioReserved = false
	}
	// Once the request is queued, any non-2xx ACK will follow it on the
	// same writer. Process responses now, even while WriteMsg is running:
	// a subsequent connection close must see the final state (RFC 6026 §8.4,
	// verified erratum 2539).
	for _, res := range tx.earlyResponses {
		if tx.closed {
			break
		}
		tx.receiveUnsafe(res)
	}
	tx.earlyResponses = nil
	for range tx.earlyACKs {
		tx.ack()
	}
	tx.earlyACKs = 0
	if len(tx.forks) > 0 {
		tx.delivery <- responseDelivery{retransmission: true}
	}
	if err := tx.finishEffects(); err != nil {
		tx.mu.Lock()
		final := tx.finalReceived
		tx.mu.Unlock()
		// A final proves the request reached the peer even if the local
		// writer subsequently reports a transport error.
		if !final {
			return err
		}
	}
	return nil
}

// Initialises the correct kind of FSM based on request method.
func (tx *ClientTx) initFSM() {
	if tx.origin.IsInvite() {
		tx.baseTx.initFSM(tx.inviteStateCalling)
	} else {
		tx.baseTx.initFSM(tx.stateCalling)
	}
}

func (tx *ClientTx) Responses() <-chan *Response {
	return tx.responses
}

// FinalReceived includes a final accepted by the FSM but still queued for
// delivery to the TU (RFC 6026 §8.4, verified erratum 2539).
func (tx *ClientTx) FinalReceived() bool {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return tx.finalReceived
}

func (tx *ClientTx) OnRetransmission(f FnTxResponse) bool {
	tx.mu.Lock()
	if tx.closed {
		tx.mu.Unlock()
		return false
	}
	tx.registerOnResponse(f)
	tx.wakeDelivery()
	tx.mu.Unlock()
	return true
}

func (tx *ClientTx) wakeDelivery() {
	select {
	case tx.deliveryChanged <- struct{}{}:
	default:
	}
}

func (tx *ClientTx) registerOnResponse(f FnTxResponse) {
	prev := tx.onRetransmission
	tx.onRetransmission = func(r *Response) {
		if prev != nil {
			prev(r)
		}
		_ = callHandler(tx.log, "retransmission", func() { f(r) })
	}
}

// Release ends application delivery without stopping retransmission handling
// or timers D, K and M (RFC 3261 §§17.1.1.2, 17.1.2.2, RFC 6026 §8.4,
// Errata 2539). It is safe to call repeatedly, including from a hook.
func (tx *ClientTx) Release() {
	tx.mu.Lock()
	if !tx.released {
		tx.released = true
		// Wake delivery even if it is waiting on an unread response.
		tx.wakeDelivery()
	}
	tx.mu.Unlock()
}

// Terminate aborts both application delivery and the protocol transaction.
func (tx *ClientTx) Terminate() {
	tx.mu.Lock()
	if !tx.deliveryAborted {
		close(tx.deliveryAbort)
		tx.deliveryAborted = true
	}
	if !tx.closed {
		tx.delete(ErrTransactionTerminated)
	}
	if tx.cleanupComplete {
		tx.closeDone()
	}
	if callback := tx.pendingTerminate; callback != nil && tx.cleanupComplete {
		tx.pendingTerminate = nil
		err := tx.fsmErr
		tx.callbacks = append(tx.callbacks, func() error { callback(tx.key, err); return nil })
	}
	_ = tx.finishEffects()
}

// Receive never waits for the application or the writer.
func (tx *ClientTx) Receive(res *Response) {
	tx.mu.Lock()
	if tx.closed {
		tx.mu.Unlock()
		return
	}
	tx.observeFailover(res)
	if !tx.initialized {
		// Registration precedes Init. Preserve ordering until the request
		// has a place in the write queue. After the first success, only
		// further INVITE successes are relevant (RFC 6026 §8.4).
		if !tx.finalReceived {
			if !res.IsProvisional() || len(tx.earlyResponses) < cap(tx.deliverySlots) {
				tx.finalReceived = !res.IsProvisional()
				tx.earlyResponses = append(tx.earlyResponses, res)
			}
		} else if tx.origin.IsInvite() && !res.IsProvisional() {
			last := tx.earlyResponses[len(tx.earlyResponses)-1]
			switch {
			case last.IsSuccess() && res.IsSuccess():
				tx.queueFork(res)
			case !last.IsSuccess() && !res.IsSuccess() && tx.earlyACKs < cap(tx.ioSlots):
				// RFC 6026 §8.4 (verified erratum 2539): resend the same
				// ACK. Count pending writes up to the normal writer limit
				// without retaining another copy of the response.
				tx.earlyACKs++
			}
		}
		tx.mu.Unlock()
		return
	}
	if !res.IsProvisional() {
		tx.finalReceived = true
	}
	tx.receiveUnsafe(res)
	_ = tx.finishEffects()
}

// A final admitted between registration and Init already owns the branch.
// Let Init process it without sending the request again (RFC 3263 §4.3).
func (tx *ClientTx) connectionClosed(err error) {
	tx.mu.Lock()
	if !tx.closed && (tx.initialized || !tx.finalReceived) {
		tx.fsmErr = err
		tx.spinFsmUnsafe(client_input_transport_err)
	}
	_ = tx.finishEffects()
}

// receiveUnsafe runs under mu after initial write ordering has been settled.
func (tx *ClientTx) receiveUnsafe(res *Response) {
	tx.awaitWrite = false
	var input fsmInput
	switch {
	case res.IsProvisional():
		input = client_input_1xx
		tx.provisionalReceived = true
	case res.IsSuccess():
		input = client_input_2xx
	default:
		input = client_input_300_plus
	}
	if tx.proxyTimerC != nil {
		tx.proxyTimerC.observeUnsafe(res)
	}
	tx.fsmResp = res
	tx.spinFsmUnsafe(input)
}

func (tx *ClientTx) Connection() Connection {
	return tx.conn
}

func (tx *ClientTx) ack() {
	if tx.fsmResp == nil {
		return
	}
	// RFC 3261 §17.1.1.2: resend the original ACK. The application may
	// already have reused the INVITE for an authentication retry.
	if tx.fsmAck == nil {
		tx.fsmAck = newAckRequestNon2xx(tx.origin, tx.fsmResp, nil)
		// The first ACK has dedicated capacity even if prior writes stalled.
		tx.controlWrite = true
	} else if !tx.ioReserved {
		if !tx.tryReserveIO() {
			return
		}
		tx.ioReserved = true
	}
	tx.deferWrite(tx.fsmAck.Clone(), func(err error) { tx.spinFsmWithError(client_input_transport_err, err) })
}

func (tx *ClientTx) resend() {
	// A queued retry can outlive delivery of the final response.
	tx.deferWrite(tx.origin.Clone(), func(err error) { tx.spinFsmWithError(client_input_transport_err, err) })
}

// delete is called only by the state owner. Protocol termination publishes
// Done after queued TU deliveries; explicit Terminate can abort backpressure.
func (tx *ClientTx) delete(err error) bool {
	if tx.closed {
		return false
	}
	tx.closed = true
	close(tx.protocolDone)
	tx.fsmErr = err
	if tx.proxyTimerC != nil {
		tx.proxyTimerC.stopUnsafe()
	}
	for _, p := range []**time.Timer{&tx.timer_a, &tx.timer_b, &tx.timer_d, &tx.timer_m} {
		stopTxTimer(p)
	}
	tx.pendingTerminate = tx.onTerminate
	tx.onTerminate = nil
	ready := make(chan struct{})
	tx.deferCleanup(func() {
		close(ready)
		tx.mu.Lock()
		tx.cleanupComplete = true
		var callback FnTxTerminate
		if tx.deliveryAborted {
			tx.closeDone()
			callback = tx.pendingTerminate
			tx.pendingTerminate = nil
		}
		currentErr := tx.fsmErr
		tx.mu.Unlock()
		if callback != nil {
			callback(tx.key, currentErr)
		}
	})
	if !tx.deliveryAborted {
		select {
		case tx.delivery <- responseDelivery{terminal: true, ready: ready}:
		default:
			panic("transaction terminal capacity invariant")
		}
	}
	return true
}

func (tx *ClientTx) closeDone() {
	if !tx.doneClosed {
		close(tx.done)
		tx.doneClosed = true
	}
}

type responseDelivery struct {
	response       *Response
	retransmission bool
	terminal       bool
	ready          <-chan struct{}
}

func (tx *ClientTx) deliverResponses() {
	if tx.branch != nil {
		select {
		case <-tx.branch.started:
		case <-tx.deliveryAbort:
			return
		}
	}
	for {
		select {
		case item := <-tx.delivery:
			if item.terminal {
				<-item.ready
				tx.mu.Lock()
				tx.closeDone()
				err := tx.fsmErr
				callback := tx.pendingTerminate
				tx.pendingTerminate = nil
				tx.mu.Unlock()
				if callback != nil {
					callback(tx.key, err)
				}
				return
			}
			if item.retransmission {
				// Leave unread entries in the bounded queue while a hook or
				// the application is blocked. Only one response is in flight.
				for more := true; more; {
					tx.mu.Lock()
					response := tx.forks[0]
					tx.forks = slices.Delete(tx.forks, 0, 1)
					more = len(tx.forks) > 0
					tx.mu.Unlock()
					if !tx.deliverResponse(response, true) {
						return
					}
				}
				continue
			}
			provisional := item.response.IsProvisional()
			if !tx.deliverResponse(item.response, false) {
				return
			}
			if provisional {
				<-tx.deliverySlots
			}
		case <-tx.deliveryAbort:
			return
		}
	}
}

// A late hook or Release can take over a blocked application delivery.
func (tx *ClientTx) deliverResponse(res *Response, retransmission bool) bool {
	for {
		tx.mu.Lock()
		hook := tx.onRetransmission
		released, aborted := tx.released, tx.deliveryAborted
		skip := tx.closed && tx.fsmErr != nil && !errors.Is(tx.fsmErr, ErrTransactionTerminated) && res.IsProvisional()
		tx.mu.Unlock()
		if aborted {
			return false
		}
		if skip {
			return true
		}
		if retransmission && hook != nil {
			hook(res)
			return true
		}
		if released {
			return true
		}
		select {
		case tx.responses <- res:
			return true
		case <-tx.deliveryChanged:
		case <-tx.deliveryAbort:
			return false
		}
	}
}
