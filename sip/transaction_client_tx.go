package sip

import (
	"errors"
	"log/slog"
	"time"
)

type ClientTx struct {
	baseTx
	responses           chan *Response
	delivery            chan responseDelivery
	deliverySlots       chan struct{}
	deliveryReserved    bool
	deliveryAbort       chan struct{}
	deliveryAborted     bool
	doneClosed          bool
	pendingTerminate    FnTxTerminate
	cleanupComplete     bool
	hookChanged         chan struct{}
	ready               bool
	earlyResponses      []*Response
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
	tx := &ClientTx{}
	tx.key = key
	// tx.conn = tpl
	tx.conn = conn
	// buffer chan - about ~10 retransmit responses
	tx.responses = make(chan *Response)
	tx.delivery = make(chan responseDelivery, 65)
	tx.deliverySlots = make(chan struct{}, 64)
	tx.deliveryAbort = make(chan struct{})
	tx.timers = DefaultTimers()
	if len(timers) > 0 {
		tx.timers = timers[0]
	}
	tx.done = make(chan struct{})
	tx.hookChanged = make(chan struct{}, 1)
	tx.initIO()
	tx.log = logger

	tx.origin = origin // TODO:Due to subsequent request like ack we need to use clone to avoid races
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
	tx.deferWrite(tx.origin, func(err error) { tx.spinFsmWithError(client_input_transport_err, err) })
	err := tx.finishEffects()
	if err != nil {
		return err
	}
	// Drain staged responses only after the initial request has been transmitted.
	for {
		tx.mu.Lock()
		if len(tx.earlyResponses) == 0 || tx.closed {
			tx.ready = true
			tx.mu.Unlock()
			break
		}
		res := tx.earlyResponses[0]
		tx.earlyResponses = tx.earlyResponses[1:]
		tx.mu.Unlock()
		tx.receiveReady(res)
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

func (tx *ClientTx) OnRetransmission(f FnTxResponse) bool {
	tx.mu.Lock()
	if tx.closed {
		tx.mu.Unlock()
		return false
	}
	tx.registerOnResponse(f)
	select {
	case tx.hookChanged <- struct{}{}:
	default:
	}
	tx.mu.Unlock()
	return true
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

// Cancel cancels client transaction by sending CANCEL request
// func (tx *ClientTx) Cancel() error {
// 	tx.spinFsm(client_input_cancel)
// 	return nil
// }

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

// Receive applies events in the transport's arrival order. The bounded queue
// exerts backpressure outside the state mutex; one worker delivers all responses.
func (tx *ClientTx) Receive(res *Response) {
	select {
	case tx.deliverySlots <- struct{}{}:
	case <-tx.protocolDone:
		return
	case <-tx.deliveryAbort:
		return
	}
	tx.mu.Lock()
	if tx.closed {
		tx.mu.Unlock()
		<-tx.deliverySlots
		return
	}
	if !tx.ready {
		tx.earlyResponses = append(tx.earlyResponses, res)
		tx.mu.Unlock()
		return
	}
	tx.mu.Unlock()
	tx.receiveReady(res)
}

func (tx *ClientTx) receiveReady(res *Response) {
	if !tx.reserveIO() {
		<-tx.deliverySlots
		return
	}
	tx.mu.Lock()
	tx.ioReserved = true
	tx.awaitWrite = false
	if tx.closed {
		<-tx.deliverySlots
		_ = tx.finishEffects()
		return
	}
	tx.deliveryReserved = true
	var input fsmInput
	switch {
	case res.IsProvisional():
		input = client_input_1xx
		tx.provisionalReceived = true
	case res.IsSuccess():
		input = client_input_2xx
		tx.finalReceived = true
	default:
		input = client_input_300_plus
		tx.finalReceived = true
	}
	if tx.proxyTimerC != nil {
		tx.proxyTimerC.observeUnsafe(res)
	}
	tx.fsmResp = res
	tx.spinFsmUnsafe(input)
	if tx.deliveryReserved {
		<-tx.deliverySlots
		tx.deliveryReserved = false
	}
	_ = tx.finishEffects()
}

func (tx *ClientTx) Connection() Connection {
	return tx.conn
}

func (tx *ClientTx) ack() {
	if tx.fsmResp == nil {
		return
	}
	ack := newAckRequestNon2xx(tx.origin, tx.fsmResp, nil)
	ack.raddr = tx.origin.raddr
	tx.fsmAck = ack
	tx.deferWrite(ack, func(err error) { tx.spinFsmWithError(client_input_transport_err, err) })
}

func (tx *ClientTx) resend() {
	tx.deferWrite(tx.origin, func(err error) { tx.spinFsmWithError(client_input_transport_err, err) })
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
			delivered := false
			for !delivered {
				tx.mu.Lock()
				hook := tx.onRetransmission
				skip := tx.closed && tx.fsmErr != nil && !errors.Is(tx.fsmErr, ErrTransactionTerminated) && item.response.IsProvisional()
				tx.mu.Unlock()
				if skip {
					break
				}
				if item.retransmission && hook != nil {
					hook(item.response)
					break
				}
				select {
				case tx.responses <- item.response:
					delivered = true
				case <-tx.hookChanged:
				case <-tx.deliveryAbort:
					return
				}
			}
			<-tx.deliverySlots
		case <-tx.deliveryAbort:
			return
		}
	}
}
