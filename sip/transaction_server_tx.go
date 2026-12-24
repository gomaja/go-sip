package sip

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

type ServerTx struct {
	hookMu               sync.RWMutex
	responseHook         func(*Response) error
	responsePrepared     bool
	responseTemplate     *Response
	lastResponseTemplate *Response
	baseTx
	acks                      chan *Request
	onCancel                  func(r *Request)
	cancelDelegated           bool
	cancelProcessed           bool
	cancelReplyPending        atomic.Bool
	timer_g                   *time.Timer
	timer_g_time              time.Duration
	timer_h                   *time.Timer
	timer_i                   *time.Timer
	timer_i_time              time.Duration
	timer_j                   *time.Timer
	timer_j_time              time.Duration
	timer_1xx                 *time.Timer
	timer_l                   *time.Timer
	reliable                  bool
	allowNonInviteProvisional bool
	finalResponse             bool
	bareFinal                 bool
	accepted                  bool
	acceptedAcks              map[ackKey]struct{}
	ackIndex                  *ackIndex
	lastResponse              *Response
	created                   time.Time
}

func NewServerTx(key string, origin *Request, conn Connection, logger *slog.Logger, timers ...TimerConfig) *ServerTx {
	tx := new(ServerTx)
	tx.key = key
	tx.prepareWrite = func(msg Message) (Message, error) {
		if response, ok := msg.(*Response); ok {
			return tx.prepareResponse(response)
		}
		return msg, nil
	}
	tx.conn = conn

	// about ~10 retransmits
	tx.acks = make(chan *Request, 64)
	tx.timers = DefaultTimers()
	if len(timers) > 0 {
		tx.timers = timers[0]
	}
	tx.created = time.Now()
	tx.done = make(chan struct{})
	tx.initIO()
	tx.log = logger
	tx.origin = origin // NOTE: user may do some changes on this request which creates RACE
	tx.reliable = IsReliable(origin.Transport())
	if !tx.reliable {
		tx.timer_g_time = tx.timers.TimerG
		tx.timer_i_time = tx.timers.TimerI
		tx.timer_j_time = tx.timers.TimerJ
	}
	tx.initFSM()
	return tx
}

func (tx *ServerTx) Init() error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.closed {
		return ErrTransactionTerminated
	}
	if tx.initialized {
		return nil
	}
	tx.initialized = true
	if !tx.reliable {
		tx.timer_g_time = tx.timers.TimerG
		tx.timer_i_time = tx.timers.TimerI
		tx.timer_j_time = tx.timers.TimerJ
	}
	if !tx.finalResponse && tx.lastResponse == nil {
		delay := tx.timers.Timer1xx
		if !tx.origin.IsInvite() {
			delay = nonInviteTryingDelay(tx.timers)
		}
		tx.timer_1xx = time.AfterFunc(delay, tx.autoTrying)
	}
	return nil
}

func (tx *ServerTx) Connection() Connection {
	return tx.conn
}

// Receive is endpoint for handling received server requests.
func (tx *ServerTx) Receive(req *Request) error {
	var input fsmInput
	switch {
	case req.Method == tx.origin.Method:
		input = server_input_request
	case req.IsAck(): // ACK for non-2xx response
		input = server_input_ack
	case req.IsCancel():
		input = server_input_cancel
	default:
		return fmt.Errorf("unexpected message error")
	}

	tx.spinFsmWithRequest(input, req)
	return nil
}

// RFC 3261 §§9.2, 17.2.2 (Errata 1470). Publish the automatic final
// before another CANCEL can arrive. The transaction's bounded I/O worker
// runs response middleware and writes it, including on retransmission.
func (tx *ServerTx) respondCancel(res *Response) error {
	if err := res.Validate(); err != nil {
		return err
	}
	tx.mu.Lock()
	if tx.closed {
		tx.mu.Unlock()
		return ErrTransactionTerminated
	}
	stopTxTimer(&tx.timer_1xx)
	tx.awaitWrite = false
	tx.controlWrite = true
	tx.fsmResp = res
	input := server_input_user_300_plus
	if res.IsSuccess() {
		input = server_input_user_2xx
	}
	tx.spinFsmUnsafe(input)
	return tx.finishEffects()
}

func (tx *ServerTx) Respond(res *Response) error {
	return tx.respond(res, false)
}

// RespondInternalError completes an unfinished request after a handler
// failure (RFC 3261 §§8.2.6, 21.5.1). Never overwrite a final, including
// an automatic 487. A broken response hook cannot suppress the minimal 500.
func (tx *ServerTx) RespondInternalError() error {
	tx.mu.Lock()
	finished := tx.closed || tx.finalResponse
	tx.mu.Unlock()
	if finished || tx.origin.IsAck() {
		return nil
	}
	return tx.respond(NewResponseFromRequest(tx.origin, 500, "Server Internal Error", nil), true)
}

func (tx *ServerTx) respond(res *Response, fallback bool) error {
	tx.mu.Lock()
	closed := tx.closed
	tx.mu.Unlock()
	if closed {
		return ErrTransactionTerminated
	}
	original := res.Clone()
	prepared, err := tx.prepareResponse(res)
	if err == nil {
		err = prepared.Validate()
	}
	bare := false
	if fallback && (err != nil || prepared.StatusCode != 500) {
		prepared = original
		bare = true
		err = prepared.Validate()
	}
	if err != nil {
		return err
	}
	res = prepared
	// RFC 4320 §§4.1–4.2: no non-INVITE 408 or provisional except 100.
	if !tx.origin.IsInvite() {
		if res.StatusCode == 408 {
			return fmt.Errorf("RFC 4320 §4.2 forbids non-INVITE 408")
		}
		if res.StatusCode == 100 && !tx.reliable && !tx.allowNonInviteProvisional && time.Since(tx.created) < nonInviteTryingDelay(tx.timers) {
			return fmt.Errorf("RFC 4320 §4.1 forbids early non-INVITE Trying on unreliable transport")
		}
		if res.IsProvisional() && res.StatusCode != 100 && !tx.allowNonInviteProvisional {
			return fmt.Errorf("RFC 4320 §4.1 forbids non-INVITE provisional %d", res.StatusCode)
		}
	}
	if !tx.reserveIO() {
		return ErrTransactionTerminated
	}
	tx.mu.Lock()
	tx.ioReserved = true
	tx.awaitWrite = true
	if tx.closed || fallback && tx.finalResponse {
		<-tx.ioSlots
		tx.ioReserved = false
		tx.mu.Unlock()
		return ErrTransactionTerminated
	}
	stopTxTimer(&tx.timer_1xx)
	var input fsmInput
	switch {
	case res.IsProvisional():
		input = server_input_user_1xx
	case res.IsSuccess():
		input = server_input_user_2xx
	default:
		input = server_input_user_300_plus
	}
	if bare {
		tx.bareFinal = true
	}
	tx.fsmResp = res
	tx.responseTemplate = original
	tx.responsePrepared = true
	tx.spinFsmUnsafe(input)
	tx.responsePrepared = false
	tx.responseTemplate = nil
	// passResp records this exact prepared clone only when the FSM accepted
	// the write. Accepted can still send further 2xx (RFC 6026 §7.1).
	if !res.IsProvisional() && tx.lastResponse != res {
		return errors.Join(fmt.Errorf("transaction ignored final response %d", res.StatusCode), tx.finishEffects())
	}
	return tx.finishEffects()
}

// Acks makes channel for sending acks. Channel is created on demand
func (tx *ServerTx) Acks() <-chan *Request {
	return tx.acks
}

func (tx *ServerTx) ackSend(r *Request) {
	select {
	case tx.acks <- r:
	default:
	}
}

func (tx *ServerTx) Terminate() {
	tx.mu.Lock()
	tx.delete(ErrTransactionTerminated)
	_ = tx.finishEffects()
}

// TerminateGracefully abandons unfinished handlers while preserving final response
// absorption on every transport (RFC 6026 §7.1).
func (tx *ServerTx) TerminateGracefully() {
	tx.mu.Lock()
	if !tx.finalResponse {
		tx.delete(ErrTransactionTerminated)
	}
	_ = tx.finishEffects()
}

// DelegateCancel gives the TU responsibility for the INVITE final response.
// The layer still answers the matching CANCEL with 200 (RFC 3261 §§9.2, 16.10).
// Register once before forwarding. The callback runs outside transaction locks.
func (tx *ServerTx) DelegateCancel(fn func(*Request)) error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.closed || tx.cancelProcessed || tx.finalResponse {
		return ErrTransactionCanceled
	}
	if !tx.origin.IsInvite() || fn == nil || tx.cancelDelegated {
		return errors.New("CANCEL delegation requires an INVITE and a single handler")
	}
	tx.cancelDelegated = true
	tx.registerOnCancel(fn)
	return nil
}

func (tx *ServerTx) OnCancel(f FnTxCancel) bool {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.closed || tx.cancelProcessed {
		return false
	}
	tx.registerOnCancel(f)
	return true
}

func (tx *ServerTx) registerOnCancel(f FnTxCancel) {
	prev := tx.onCancel
	tx.onCancel = func(r *Request) {
		if prev != nil {
			prev(r)
		}
		_ = callHandler(tx.log, "cancel", func() { f(r) })
	}
}

// Choose the right FSM init function depending on request method.
func (tx *ServerTx) initFSM() {
	if tx.Origin().IsInvite() {
		tx.baseTx.initFSM(tx.inviteStateProcceeding)
	} else {
		tx.baseTx.initFSM(tx.stateTrying)
	}
}

// delete is called only by the state owner.
func (tx *ServerTx) delete(err error) bool {
	if tx.closed {
		return false
	}
	tx.closed = true
	tx.removeDialogs()
	close(tx.protocolDone)
	tx.fsmErr = err
	for _, p := range []**time.Timer{&tx.timer_g, &tx.timer_h, &tx.timer_i, &tx.timer_j, &tx.timer_l, &tx.timer_1xx} {
		stopTxTimer(p)
	}
	callback := tx.onTerminate
	tx.onTerminate = nil
	tx.deferCleanup(func() {
		close(tx.done)
		if callback != nil {
			callback(tx.key, tx.Err())
		}
	})
	return true
}

// receiveAck atomically chooses transaction consumption or TU delivery.
func (tx *ServerTx) receiveAck(req *Request) bool {
	tx.mu.Lock()
	consumed := true
	if !tx.closed {
		if tx.accepted {
			consumed = !tx.matchesAcceptedAckUnsafe(req)
		} else {
			tx.fsmAck = req
			tx.spinFsmUnsafe(server_input_ack)
		}
	}
	_ = tx.finishEffects()
	return consumed
}

func (tx *ServerTx) matchesAcceptedAckUnsafe(req *Request) bool {
	if !tx.accepted || tx.closed {
		return false
	}
	k, ok := dialogAckKey(req)
	_, found := tx.acceptedAcks[k]
	return ok && found
}

// nonInviteTryingDelay is when Timer E is first reset to T2 (RFC 4320 §4.1).
func nonInviteTryingDelay(t TimerConfig) time.Duration {
	if t.TimerE <= 0 || t.T2 <= 0 {
		return 0
	}
	if t.TimerE >= t.T2 {
		return t.TimerE
	}
	interval, delay := t.TimerE, time.Duration(0)
	for interval < t.T2 {
		delay += interval
		if interval >= t.T2-interval {
			break
		}
		interval *= 2
	}
	return delay
}

func (tx *ServerTx) autoTrying() {
	if !tx.reserveIO() {
		return
	}
	tx.mu.Lock()
	tx.ioReserved = true
	tx.awaitWrite = false
	if !tx.closed && tx.lastResponse == nil {
		tx.fsmResp = NewResponseFromRequest(tx.origin, 100, "Trying", nil)
		tx.spinFsmUnsafe(server_input_user_1xx)
	}
	_ = tx.finishEffects()
}

// claimCancel makes matching and target state changes atomic before network I/O.
func (tx *ServerTx) claimCancel(req *Request) (func() error, bool, string) {
	tx.mu.Lock()
	if tx.closed {
		tx.mu.Unlock()
		return nil, false, ""
	}
	tx.awaitWrite = false
	tx.controlWrite = true // Dedicated capacity for the single target CANCEL transition.
	tx.fsmCancel = req
	tx.spinFsmUnsafe(server_input_cancel)
	tag := ""
	if tx.lastResponse != nil && tx.lastResponse.To() != nil {
		tag, _ = tx.lastResponse.To().Params.Get("tag")
	}
	if tag == "" && tx.cancelDelegated {
		// RFC 3261 §9.2: share the local tag with a later fallback 487.
		tag = tx.origin.LocalToTag()
	}
	for i, callback := range tx.callbacks {
		tx.callbacks[i] = func() error { go func() { _ = callback() }(); return nil }
	}
	return tx.releaseEffects(), true, tag
}

// SetResponseHook installs response preparation before Init. Hooks run without
// transaction mutex ownership and receive a fresh response clone. Automatic
// response hooks must return promptly and must not synchronously send requests
// or responses on this transaction's connection.
func (tx *ServerTx) SetResponseHook(hook func(*Response) error) {
	tx.hookMu.Lock()
	tx.responseHook = hook
	tx.hookMu.Unlock()
}
func (tx *ServerTx) HasResponseHook() bool {
	tx.hookMu.RLock()
	defer tx.hookMu.RUnlock()
	return tx.responseHook != nil
}
func (tx *ServerTx) prepareResponse(res *Response) (*Response, error) {
	prepared := res.Clone()
	tx.hookMu.RLock()
	hook := tx.responseHook
	tx.hookMu.RUnlock()
	if hook != nil {
		if err := callResponseHook(tx.log, hook, prepared); err != nil {
			return nil, err
		}
	}
	return prepared, nil
}
