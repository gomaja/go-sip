package sip

import (
	"errors"
	"time"
)

// invite state machine https://datatracker.ietf.org/doc/html/rfc3261#section-17.2.1
func (tx *ServerTx) inviteStateProcceeding(s fsmInput) fsmInput {
	var spinfn fsmState
	switch s {
	case server_input_request:
		tx.fsmResp = tx.lastResponse
		tx.fsmState, spinfn = tx.inviteStateProcceeding, tx.actRespond
	case server_input_cancel:
		tx.fsmState, spinfn = tx.inviteStateProcceeding, tx.actCancel
	case server_input_user_1xx:
		tx.fsmState, spinfn = tx.inviteStateProcceeding, tx.actRespond
	case server_input_user_2xx:
		// https://www.rfc-editor.org/rfc/rfc6026#section-7.1
		tx.fsmState, spinfn = tx.inviteStateAccepted, tx.actRespondAccept
	case server_input_user_300_plus:
		tx.fsmState, spinfn = tx.inviteStateCompleted, tx.actRespondComplete
	case server_input_transport_err:
		return FsmInputNone // RFC 6026 §7.1, Figure 2: retain Proceeding on errors.
	default:
		return FsmInputNone
	}

	return spinfn()
}

func (tx *ServerTx) inviteStateCompleted(s fsmInput) fsmInput {
	var spinfn fsmState
	switch s {
	case server_input_request:
		tx.fsmResp = tx.lastResponse
		tx.fsmState, spinfn = tx.inviteStateCompleted, tx.actRespond
	case server_input_ack:
		tx.fsmState, spinfn = tx.inviteStateConfirmed, tx.actConfirm
	case server_input_timer_g:
		tx.fsmResp = tx.lastResponse
		tx.fsmState, spinfn = tx.inviteStateCompleted, tx.actRespondComplete
	case server_input_timer_h:
		tx.fsmErr = errors.Join(tx.fsmErr, ErrTransactionTimeout) // RFC 3261 §17.2.1: ACK timeout reports failure.
		tx.fsmState, spinfn = tx.inviteStateTerminated, tx.actDelete
	case server_input_transport_err:
		return FsmInputNone
	default:
		// No changes
		return FsmInputNone
	}

	return spinfn()
}

func (tx *ServerTx) inviteStateConfirmed(s fsmInput) fsmInput {
	var spinfn fsmState
	switch s {
	case server_input_timer_i:
		tx.fsmState, spinfn = tx.inviteStateTerminated, tx.actDelete
	default:
		// No changes
		return FsmInputNone
	}
	return spinfn()
}

func (tx *ServerTx) inviteStateAccepted(s fsmInput) fsmInput {
	// https://www.rfc-editor.org/rfc/rfc6026#section-7.1
	var spinfn fsmState
	switch s {
	case server_input_ack:
		tx.fsmState, spinfn = tx.inviteStateAccepted, tx.actPassupAck
	case server_input_user_2xx:
		// The server transaction MUST NOT generate 2xx retransmissions on its
		// own.  Any retransmission of the 2xx response passed from the TU to
		// the transaction while in the "Accepted" state MUST be passed to the
		// transport layer for transmission.
		tx.fsmState, spinfn = tx.inviteStateAccepted, tx.actRespond
	case server_input_timer_l:
		tx.fsmState, spinfn = tx.inviteStateTerminated, tx.actDelete
	default:
		return FsmInputNone
	}
	return spinfn()
}

func (tx *ServerTx) inviteStateTerminated(s fsmInput) fsmInput {
	var spinfn fsmState
	// Terminated
	switch s {
	case server_input_delete:
		tx.fsmState, spinfn = tx.inviteStateTerminated, tx.actDelete
	default:
		// No changes
		return FsmInputNone
	}
	return spinfn()
}

func (tx *ServerTx) stateTrying(s fsmInput) fsmInput {
	var spinfn fsmState
	switch s {
	case server_input_user_1xx:
		tx.fsmState, spinfn = tx.stateProceeding, tx.actRespond
	case server_input_user_2xx:
		// RFC 3261 §17.2.2, Verified Errata 1470: Trying -> Completed.
		tx.fsmState, spinfn = tx.stateCompleted, tx.actFinal
	case server_input_user_300_plus:
		tx.fsmState, spinfn = tx.stateCompleted, tx.actFinal
	case server_input_transport_err:
		tx.fsmState, spinfn = tx.stateTerminated, tx.actTransErr
	default:
		// No changes
		return FsmInputNone
	}
	return spinfn()
}

// Proceeding
func (tx *ServerTx) stateProceeding(s fsmInput) fsmInput {
	var spinfn fsmState
	switch s {
	case server_input_request:
		tx.fsmResp = tx.lastResponse
		tx.fsmState, spinfn = tx.stateProceeding, tx.actRespond
	case server_input_user_1xx:
		tx.fsmState, spinfn = tx.stateProceeding, tx.actRespond
	case server_input_user_2xx:
		// RFC 3261 §17.2.2, Verified Errata 1470: Trying -> Completed.
		tx.fsmState, spinfn = tx.stateCompleted, tx.actFinal
	case server_input_user_300_plus:
		tx.fsmState, spinfn = tx.stateCompleted, tx.actFinal
	case server_input_transport_err:
		tx.fsmState, spinfn = tx.stateTerminated, tx.actTransErr
	default:
		// No changes
		return FsmInputNone
	}
	return spinfn()
}

// Completed
func (tx *ServerTx) stateCompleted(s fsmInput) fsmInput {
	var spinfn fsmState
	switch s {
	case server_input_request:
		tx.fsmResp = tx.lastResponse
		tx.fsmState, spinfn = tx.stateCompleted, tx.actRespond
	case server_input_timer_j:
		tx.fsmState, spinfn = tx.stateTerminated, tx.actDelete
	case server_input_transport_err:
		tx.fsmState, spinfn = tx.stateTerminated, tx.actTransErr
	default:
		// No changes
		return FsmInputNone
	}
	return spinfn()
}

// Terminated
func (tx *ServerTx) stateTerminated(s fsmInput) fsmInput {
	var spinfn fsmState
	switch s {
	case server_input_delete:
		tx.fsmState, spinfn = tx.stateTerminated, tx.actDelete
	default:
		// No changes
		return FsmInputNone
	}
	return spinfn()
}

func (tx *ServerTx) actRespond() fsmInput {
	tx.passResp()

	return FsmInputNone
}

func (tx *ServerTx) actRespondComplete() fsmInput {
	tx.finalResponse = true
	tx.passResp()

	if !tx.reliable {
		if tx.timer_g == nil {

			tx.timer_g = time.AfterFunc(tx.timer_g_time, func() {
				tx.spinFsm(server_input_timer_g)
			})
		} else {
			tx.timer_g_time *= 2
			if tx.timer_g_time > tx.timers.T2 {
				tx.timer_g_time = tx.timers.T2
			}

			tx.timer_g.Reset(tx.timer_g_time)
		}
	}

	if tx.timer_h == nil {
		tx.timer_h = time.AfterFunc(tx.timers.TimerH, func() {
			tx.spinFsm(server_input_timer_h)
		})
	}

	return FsmInputNone
}

func (tx *ServerTx) actRespondAccept() fsmInput {
	if tx.closed {
		return FsmInputNone
	}
	tx.finalResponse = true
	tx.accepted = true
	// RFC 6026 §7.1, Verified Errata 2538: Timer L precedes write effects.
	tx.passResp()

	// Teardown may race a response already inside its FSM action.
	if tx.closed {
		return FsmInputNone
	}
	// RFC 6026 §7.1.
	tx.timer_l = time.AfterFunc(tx.timers.TimerL, func() {
		tx.spinFsm(server_input_timer_l)
	})

	return FsmInputNone
}

func (tx *ServerTx) actPassupAck() fsmInput {
	tx.passAck()
	return FsmInputNone
}

// Send final response
func (tx *ServerTx) actFinal() fsmInput {
	tx.finalResponse = true
	tx.passResp()

	// https://datatracker.ietf.org/doc/html/rfc3261#section-17.2.2
	//  When the server transaction enters the "Completed" state, it MUST set
	//    Timer J to fire in 64*T1 seconds for unreliable transports, and zero
	//    seconds for reliable transports.
	if tx.timer_j_time == 0 {
		tx.deferEffect(func() error { tx.spinFsm(server_input_timer_j); return nil })
	} else {
		tx.timer_j = time.AfterFunc(tx.timer_j_time, func() { tx.spinFsm(server_input_timer_j) })
	}

	return FsmInputNone
}

// Inform user of transport error
func (tx *ServerTx) actTransErr() fsmInput {
	tx.log.Debug("Transport error. Transaction will terminate", "fsmError", tx.fsmErr, "tx", tx.Key())
	return server_input_delete
}

// Just delete the transaction.
func (tx *ServerTx) actDelete() fsmInput {
	if tx.fsmErr == nil {
		tx.fsmErr = ErrTransactionTerminated
	}
	tx.delete(tx.fsmErr)
	return FsmInputNone
}

func (tx *ServerTx) actConfirm() fsmInput {

	if tx.timer_g != nil {
		tx.timer_g.Stop()
		tx.timer_g = nil
	}

	if tx.timer_h != nil {
		tx.timer_h.Stop()
		tx.timer_h = nil
	}

	// If transport is reliable this will be 0 and fire immediately
	tx.timer_i = time.AfterFunc(tx.timer_i_time, func() {
		tx.spinFsm(server_input_timer_i)
	})

	// RFC 3261 §17.2.1: the transaction consumes non-2xx ACK.
	return FsmInputNone
}

func (tx *ServerTx) actCancel() fsmInput {
	r := tx.fsmCancel
	if r == nil || tx.cancelProcessed {
		return FsmInputNone
	}
	tx.cancelProcessed = true
	if onCancel := tx.onCancel; onCancel != nil {
		tx.callbacks = append(tx.callbacks, func() error { onCancel(r); return nil })
	}
	// RFC 3261 §§16.7, 16.10: a proxy still needs the INVITE in
	// Proceeding to forward a final that crossed the downstream CANCEL.
	if tx.cancelDelegated {
		return FsmInputNone
	}

	tx.log.Debug("Passing 487 on CANCEL", "tx", tx.Key())
	cancelled := NewResponseFromRequest(tx.origin, StatusRequestTerminated, "Request Terminated", nil)
	if tx.lastResponse != nil && tx.lastResponse.StatusCode != 100 && tx.lastResponse.To() != nil {
		if tag, ok := tx.lastResponse.To().Params.Get("tag"); ok {
			cancelled.To().Params.Add("tag", tag)
		}
	}
	tx.fsmResp = cancelled
	tx.fsmErr = ErrTransactionCanceled

	return server_input_user_300_plus
}

func (tx *ServerTx) passAck() {
	r := tx.fsmAck
	if r == nil {
		return
	}

	tx.deferEffect(func() error { tx.ackSend(r); return nil })
}

func (tx *ServerTx) passResp() {
	lastResp := tx.fsmResp
	if lastResp == nil {
		return
	}
	wireResp := lastResp
	if tx.responsePrepared {
		tx.lastResponseTemplate = tx.responseTemplate
	} else if lastResp == tx.lastResponse && tx.lastResponseTemplate != nil {
		wireResp = tx.lastResponseTemplate
	} else {
		tx.lastResponseTemplate = lastResp
	}
	tx.lastResponse = lastResp
	if tx.accepted && lastResp.IsSuccess() && lastResp.To() != nil {
		if tx.acceptedResponses == nil {
			tx.acceptedResponses = make(map[string]*Response)
		}
		tag, _ := lastResp.To().Params.Get("tag")
		tx.acceptedResponses[tag] = lastResp.Clone()
	}
	tx.deferWrite(wireResp, func(err error) { tx.spinFsmWithError(server_input_transport_err, err) }, tx.responsePrepared)
}
