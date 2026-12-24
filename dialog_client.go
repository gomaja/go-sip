package gosip

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/gomaja/go-sip/sip"
)

type DialogClientSession struct {
	Dialog
	// prepareMu protects the current INVITE across digest retries and Close.
	inviteTx    sip.ClientTransaction
	inviteFinal bool
	closed      bool
	UA          *DialogUA

	cache          *DialogClientCache
	legsMu         sync.Mutex
	legs           map[string]*clientLeg
	forkPolicy     ForkPolicy
	loserSlots     chan struct{}
	auth           DigestAuth
	canceled       atomic.Bool
	prackSequences map[string]prackSequence // protected by legsMu
	forkReplay     map[string]*sip.Request  // owned by the INVITE until Timer M
}

func (s *DialogClientSession) ReadBye(req *sip.Request, tx sip.ServerTransaction) error {
	// RFC 3261 §§12.2.2, 15.1.2: dispatch by the complete dialog ID
	// before advancing the remote sequence or ending any session.
	s.prepareMu.Lock()
	primary := s.ID
	s.prepareMu.Unlock()
	if primary != "" {
		id, err := sip.DialogIDFromRequestUAC(req)
		if err != nil {
			return errors.Join(ErrDialogOutsideDialog, err)
		}
		if id != primary {
			if other := s.Leg(id); other != nil {
				return other.ReadBye(req, tx)
			}
			return ErrDialogDoesNotExists
		}
	} else if s.isEarlyLeg(req) {
		// RFC 3261 §15 forbids the callee's BYE here. Another branch may
		// still answer, so the INVITE's own final response decides.
		return tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
	}
	if err := s.ReadRequest(req, tx); err != nil {
		return err
	}
	// RFC 3261 §15.1.2: receiving BYE ends the session even if the 200 fails.
	err := tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
	s.finish(err)
	return err
}

// Do sends request and waits final response using Dialog rules
// For more control use TransactionRequest
//
// NOTE:
// It does not provide INVITE CANCEL as it could be REINVITE
// Use WaitAnswer when creating initial INVITE to have CANCEL sending.
func (s *DialogClientSession) Do(ctx context.Context, req *sip.Request, options ...DialogRequestOption) (*sip.Response, error) {
	return s.doRequest(ctx, req, s.UA.Client, s.auth, true, s.UA.GlareRetryScale, func(ctx context.Context, req *sip.Request, challenge *sip.Response) (sip.ClientTransaction, error) {
		return s.transactionRequest(ctx, req, challenge, options...)
	}, s.buildDialogACK)
}

// TransactionRequest is doing subsequent client DIALOG request based on RFC after initial session (INVITE) setup
// https://www.rfc-editor.org/rfc/rfc3261#section-12.2.1
// This ensures that you have proper request done within dialog. You should avoid setting any Dialog header (cseq, from, to, callid)
func (s *DialogClientSession) TransactionRequest(ctx context.Context, req *sip.Request, options ...DialogRequestOption) (sip.ClientTransaction, error) {
	tx, err := s.transactionRequest(ctx, req, nil, options...)
	if err != nil {
		return nil, err
	}
	return s.observeTransaction(req, tx), nil
}

func (s *DialogClientSession) transactionRequest(ctx context.Context, req *sip.Request, challenge *sip.Response, options ...DialogRequestOption) (sip.ClientTransaction, error) {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if err := s.beginLocalInvite(req); err != nil {
		return nil, err
	}
	s.buildReq(req)
	sequence := s.ownLocalInvite(req)
	s.applyRequestOptions(req, options)
	if err := ctx.Err(); err != nil {
		s.finishLocalInvite(req)
		return nil, err
	}
	if challenge != nil {
		if _, err := s.UA.Client.Digest.Apply(req, challenge, s.auth); err != nil {
			s.finishLocalInvite(req)
			return nil, err
		}
	}

	// Passing option to avoid CSEQ apply
	tx, err := s.UA.Client.TransactionRequest(ctx, req, s.requestValidate)
	if err != nil {
		s.finishLocalInvite(req)
		return nil, err
	}
	if req.IsInvite() {
		tx.OnTerminate(func(_ string, _ error) { s.finishLocalInviteSequence(sequence) })
	}
	return tx, nil
}

func (s *DialogClientSession) WriteRequest(req *sip.Request, options ...DialogRequestOption) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	s.buildReq(req)
	s.applyRequestOptions(req, options)
	return s.UA.Client.WriteRequest(req, s.requestValidate)
}

func (s *DialogClientSession) requestValidate(c *Client, req *sip.Request) error {
	if req.Via() == nil {
		if err := ClientRequestAddVia(c, req); err != nil {
			return err
		}
	}
	// Makes sure Content-Length is present
	if req.Body() == nil {
		req.SetBody(nil)
	}
	return nil
}

func (s *DialogClientSession) buildReq(req *sip.Request) {
	if preparedCancel(req) {
		return
	}
	if (req.IsInvite() || req.Method == sip.UPDATE || req.Method == sip.PRACK || req.Method == sip.INFO) && req.GetHeader("Recv-Info") == nil {
		req.AppendHeader(s.RecvInfo())
	}
	s.prepareMu.Lock()
	defer s.prepareMu.Unlock()
	// Keep any request inside dialog
	// var mustHaveHeaders []sip.Header = nil
	mustHaveHeaders := make([]sip.Header, 0, 5)
	if h, invH := req.From(), s.InviteRequest.From(); h == nil {
		mustHaveHeaders = append(mustHaveHeaders, sip.HeaderClone(invH))
	}

	if req.To() == nil {
		invH := s.InviteRequest.To()
		if s.InviteResponse != nil {
			invH = s.InviteResponse.To()
		}
		if invH != nil {
			mustHaveHeaders = append(mustHaveHeaders, sip.HeaderClone(invH))
		}
	}

	if h, invH := req.CallID(), s.InviteRequest.CallID(); h == nil {
		mustHaveHeaders = append(mustHaveHeaders, sip.HeaderClone(invH))
	}

	if h := req.MaxForwards(); h == nil {
		maxFwd := sip.MaxForwardsHeader(70)
		mustHaveHeaders = append(mustHaveHeaders, &maxFwd)
	}

	cseq := req.CSeq()
	if cseq == nil {
		cseq = &sip.CSeqHeader{
			SeqNo:      s.InviteRequest.CSeq().SeqNo,
			MethodName: req.Method,
		}
		mustHaveHeaders = append(mustHaveHeaders, cseq)
	}
	if len(mustHaveHeaders) > 0 {
		req.PrependHeader(mustHaveHeaders...)
	}

	// RFC 3261 §§9.1,12.2.1.1: ACK/CANCEL reference their INVITE,
	// whereas every other request atomically allocates a new local CSeq.
	if !req.IsAck() && !req.IsCancel() {
		cseq.SeqNo = s.nextLocalSeq(req)
	} else if cseq.SeqNo == 0 {
		cseq.SeqNo = s.InviteRequest.CSeq().SeqNo
	}
	cseq.MethodName = req.Method
	if req.Flow == "" {
		req.Flow = s.InviteRequest.Flow
	}
	if s.InviteResponse != nil && req != s.InviteRequest {
		target := s.InviteRequest.Recipient
		if h := s.InviteResponse.Contact(); h != nil {
			target = h.Address
		}
		s.targetMu.Lock()
		if s.remoteTarget != nil {
			target = *s.remoteTarget.Clone()
		}
		s.targetMu.Unlock()
		routes := dialogRouteSet(s.InviteResponse.GetHeaders("Record-Route"), true)
		applyDialogRoute(req, target, routes)
		if len(routes) == 0 && s.UA.RewriteContact {
			req.SetDestination(s.InviteResponse.Source())
		}
	}

	if h := req.Contact(); h == nil && dialogMethodWantsDefaultContact(req.Method) {
		contact := &s.UA.ContactHDR
		if contact.Address.Host == "" && s.InviteRequest != nil {
			if invContact := s.InviteRequest.Contact(); invContact != nil && invContact.Address.Host != "" {
				contact = invContact
			}
		}
		if contact.Address.Host != "" {
			localContact := sip.HeaderClone(contact).(*sip.ContactHeader)
			s.targetMu.Lock()
			if s.localTarget != nil {
				localContact.Address = *s.localTarget.Clone()
			}
			s.targetMu.Unlock()
			req.AppendHeader(localContact)
		}
	}

	// A route may select a different transport from the original INVITE.
	if req.MessageData.Transport() == "" {
		inheritDialogTransport(req, s.InviteRequest)
	}
}

// Close frees dialog resources and aborts a pending INVITE. After a final
// response the protocol timers continue. Close sends neither BYE nor CANCEL.
func (s *DialogClientSession) Close() error {
	s.finish(nil)
	return nil
}

func (s *DialogClientSession) releaseInvite(_ sip.DialogState) {
	s.prepareMu.Lock()
	tx, final := s.inviteTx, s.inviteFinal
	s.closed = true
	s.prepareMu.Unlock()
	// When WaitAnswer was canceled, its bounded cleanup owns the INVITE.
	if tx != nil && !s.canceled.Load() {
		if final {
			tx.Release()
		} else {
			tx.Terminate()
		}
	}
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	if s.cache != nil {
		s.cache.dialogs.CompareAndDelete(s.ID, s)
	}
	for id, leg := range s.legs {
		if s.cache != nil {
			s.cache.dialogs.CompareAndDelete(id, s)
		}
		// RFC 3261 §13.2.2.4. Only the transaction needs an ACK
		// template once the dialog has ended.
		if s.forkReplay != nil && leg.ack != nil {
			s.forkReplay[id] = leg.ack
		}
	}
	s.legs = nil
	s.prackSequences = nil
	s.forkReplay = nil
}

func (s *DialogClientSession) setInviteTx(tx sip.ClientTransaction) error {
	s.prepareMu.Lock()
	if s.closed {
		s.prepareMu.Unlock()
		tx.Terminate()
		return sip.ErrTransactionTerminated
	}
	s.inviteTx, s.inviteFinal = tx, false
	s.prepareMu.Unlock()
	return nil
}

// Invite creates transaction and sends invite.
func (s *DialogClientSession) Invite(ctx context.Context, options ...ClientRequestOption) error {
	cli := s.UA.Client
	inviteReq := s.InviteRequest

	tx, err := func() (sip.ClientTransaction, error) {
		// Try overriding contact header with via or local connection host port
		if cont := inviteReq.Contact(); cont.Address.Port == 0 {
			return cli.newTransaction(ctx, inviteReq, func(conn sip.Connection) error {
				// Using via instead connection to avoid double parsing
				// host, port, err = sip.ParseAddr(conn.LocalAddr().String())
				via := inviteReq.Via()
				if cont.Address.Host == "" {
					cont.Address.Host = via.Host
					cont.Address.Port = via.Port
					return nil
				}

				// In case host is FQDN we will not override
				if via.Host == cont.Address.Host {
					cont.Address.Port = via.Port
				}
				return nil
			}, options...)
		}

		return cli.TransactionRequest(ctx, inviteReq, options...)
	}()

	if err == nil {
		s.lastCSeqNo.Store(inviteReq.CSeq().SeqNo)
		return s.setInviteTx(tx)
	}

	return err
}

// ForkPolicy controls additional accepted dialogs (RFC 3261 §13.2.2.4).
type ForkPolicy struct {
	// MaxLegs bounds retained dialogs including the primary. Zero means 16.
	MaxLegs int
	// KeepAll retains additional accepted dialogs up to MaxLegs.
	// A new offer requiring its own answer is rejected on that leg.
	KeepAll bool
	// LoserACK supplies an answer for an unwanted leg of an offerless INVITE.
	// A panic or missing answer falls back to rejecting the offered media.
	LoserACK func(*sip.Response) (contentType string, body []byte)
}

type AnswerOptions struct {
	ForkPolicy ForkPolicy
	OnResponse func(res *sip.Response) error
	// AutoPrack acknowledges reliable provisional responses (RFC 3262 §4).
	AutoPrack bool

	// For digest authentication
	Username string
	Password string
	AllowMD5 bool
}

var (
	ErrWaitAnswerForceCancel = errors.New("context cancel forced")
)

// Retry stale digest nonces; see issue #329.
const maxAuthAttempts = 2

// WaitAnswer waits for success response or returns ErrDialogResponse in case non 2xx
// Canceling context returns promptly while bounded cleanup waits for 1xx before CANCEL.
// If Canceling succesfull context.Canceled error is returned
// Returns errors:
// - ErrDialogResponse in case non 2xx response
// - any internal in case waiting answer failed for different reasons
func (s *DialogClientSession) WaitAnswer(ctx context.Context, opts AnswerOptions) (resultErr error) {
	defer func() {
		if resultErr != nil && !s.canceled.Load() {
			s.finish(resultErr)
		}
	}()
	s.prepareMu.Lock()
	tx, invite := s.inviteTx, s.InviteRequest
	s.prepareMu.Unlock()
	s.auth = DigestAuth{Username: opts.Username, Password: opts.Password, AllowMD5: opts.AllowMD5}
	if s.auth.Username == "" {
		s.auth = s.UA.DigestAuth
	}
	attempts, staleAttempts := 0, 0
	s.forkPolicy = opts.ForkPolicy
	s.loserSlots = make(chan struct{}, 64) // concurrent loser BYEs, Timer K included
	pracks := newPrackGroup(ctx)
	defer func() { pracks.stop() }()
	for {
		select {
		case <-ctx.Done():
			invite.StopFailover()
			s.canceled.Store(true)
			s.installForkHandler(tx, "")
			if !errors.Is(context.Cause(ctx), ErrWaitAnswerForceCancel) {
				s.prepareMu.Lock()
				hasProvisional := s.InviteResponse != nil && s.InviteResponse.IsProvisional()
				s.prepareMu.Unlock()
				if invite.CanCancel(hasProvisional) {
					// RFC 3261 §9.1: a provisional response was already received,
					// so send CANCEL and collect the 487 (or clean up a racing 2xx).
					s.cleanupCanceledInvite(context.WithoutCancel(ctx), tx)
				} else {
					go s.cleanupCanceledInvite(context.WithoutCancel(ctx), tx)
				}
			} else {
				tx.Terminate()
				s.finish(ctx.Err())
			}
			return ctx.Err()
		case <-tx.Done():
			return errors.Join(errors.New("transaction terminated"), tx.Err())
		case r, ok := <-tx.Responses():
			if !ok || r == nil {
				tx.Terminate()
				return errors.New("transaction response stream closed")
			}
			if !r.IsProvisional() {
				// No PRACK outlives the INVITE it belongs to (RFC 3262 §3).
				pracks.stop()
				// Install the hook before Release can discard a queued fork. The
				// first final fixes the winner even if OnResponse blocks.
				if r.IsSuccess() {
					if leg := s.recordLeg(r); leg != nil {
						s.selectPrimary(leg, r)
						s.installForkHandler(tx, leg.id)
					}
				}
				s.prepareMu.Lock()
				s.inviteFinal = true
				s.prepareMu.Unlock()
				tx.Release()
			}
			// RFC 3261 §§12.1.2,13.2.2.1: a tagged provisional response
			// establishes its early dialog before the application can send UPDATE
			// or INFO from OnResponse. Publish the route, target and capabilities
			// together before exposing the response to that callback.
			if r.IsProvisional() && r.StatusCode > 100 {
				if s.recordLeg(r) == nil && r.To() != nil && r.To().Params.Has("tag") {
					// A full early-dialog set must not abort the INVITE. A
					// subsequent 2xx is still eligible for selection and ACK.
					continue
				}
				s.prepareMu.Lock()
				s.InviteResponse = r
				s.prepareMu.Unlock()
			}
			s.ReadRecvInfo(r.GetHeaders("Recv-Info"))
			if opts.OnResponse != nil {
				if err := opts.OnResponse(r); err != nil {
					if r.IsProvisional() {
						tx.Terminate()
					} else if r.IsSuccess() && s.ID != "" {
						// RFC 3261 §13.2.2.4: rejecting an accepted answer
						// still requires ACK followed by BYE.
						ack := s.unwantedACK(r)
						if ackErr := s.WriteAck(ctx, ack); ackErr != nil {
							return errors.Join(err, ackErr)
						}
						s.hangupLeg(s.ID, err)
					}
					return err
				}
			}
			if r.IsProvisional() {
				if opts.AutoPrack && r.StatusCode > 100 && headerHasToken(r.GetHeaders("Require"), "100rel") {
					pracks.send(s, r)
				}
				s.prepareMu.Lock()
				// A late/retransmitted 100 cannot erase an existing early dialog.
				if r.StatusCode > 100 || s.InviteResponse == nil {
					s.InviteResponse = r
				}
				s.prepareMu.Unlock()
				continue
			}
			if r.StatusCode == 401 || r.StatusCode == 407 {
				stale, err := s.UA.Client.Digest.Apply(invite, r, s.auth)
				if err != nil {
					return err
				}
				if stale {
					staleAttempts++
					if staleAttempts > 16 {
						return ErrAuthRetriesExhausted
					}
				} else {
					if attempts >= maxAuthAttempts {
						return ErrAuthRetriesExhausted
					}
					attempts++
				}
				invite.RemoveHeader("Via")
				s.prepareMu.Lock()
				s.InviteResponse = nil
				s.prepareMu.Unlock()
				tx, err = s.TransactionRequest(ctx, invite)
				if err != nil {
					return err
				}
				if err := s.setInviteTx(tx); err != nil {
					return err
				}
				pracks = newPrackGroup(ctx)
				continue
			}
			if !r.IsSuccess() {
				return &ErrDialogResponse{Res: r}
			}
			if s.ID == "" {
				return errors.New("successful response has no dialog identity")
			}
			s.setState(sip.DialogStateEstablished)
			return nil
		}
	}
}

// RFC 3261 §§9.1,13.2.2.4: cancellation returns immediately; this bounded
// worker owns the INVITE until a final response or one absolute 64*T1 deadline.
func (s *DialogClientSession) cleanupCanceledInvite(parent context.Context, tx sip.ClientTransaction) {
	ctx, cancel := context.WithTimeout(parent, 64*s.UA.Client.Timers().T1)
	defer cancel()
	finalReceived := false
	defer func() {
		s.finish(context.Canceled)
		if finalReceived {
			tx.Release()
		} else {
			tx.Terminate()
		}
	}()
	provisional := false
	s.prepareMu.Lock()
	if s.InviteResponse != nil {
		provisional = s.InviteResponse.IsProvisional()
	}
	s.prepareMu.Unlock()
	sentCancel := false
	sendCancel := func() {
		if sentCancel || !s.InviteRequest.CanCancel(provisional) {
			return
		}
		sentCancel = true
		go func() { _, _ = s.UA.Client.Do(ctx, sip.NewCancelRequest(s.InviteRequest), s.requestValidate) }()
	}
	sendCancel()
	for {
		select {
		case <-ctx.Done():
			s.finish(ctx.Err())
			return
		case <-tx.Done():
			for {
				select {
				case r, ok := <-tx.Responses():
					if !ok || r == nil {
						return
					}
					if r.IsSuccess() {
						s.cleanupLeg(ctx, r)
					}
				default:
					return
				}
			}
		case r, ok := <-tx.Responses():
			if !ok || r == nil {
				return
			}
			if r.IsProvisional() {
				provisional = true
				sendCancel()
				continue
			}
			finalReceived = true
			if r.IsSuccess() {
				s.cleanupLeg(ctx, r)
				// Other forked final responses remain eligible until the absolute deadline.
				continue
			}
			s.prepareMu.Lock()
			s.InviteResponse = r
			s.prepareMu.Unlock()
			s.finish(nil)
			return
		}
	}
}

// Ack sends ack. Use WriteAck for more customizing
func (s *DialogClientSession) Ack(ctx context.Context, options ...DialogRequestOption) error {
	ack := newAckRequestUAC(s.InviteRequest, s.InviteResponse, nil)
	return s.WriteAck(ctx, ack, options...)
}

func (s *DialogClientSession) WriteAck(ctx context.Context, ack *sip.Request, options ...DialogRequestOption) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	// RFC 3261 §§13.2.2.4, 22.1 also apply to caller-built ACKs.
	for _, name := range []string{"Authorization", "Proxy-Authorization"} {
		if ack.GetHeader(name) == nil {
			sip.CopyHeaders(name, s.InviteRequest, ack)
		}
	}
	s.buildReq(ack)
	s.applyRequestOptions(ack, options)
	if err := s.requestValidate(s.UA.Client, ack); err != nil {
		return err
	}
	// Snapshot the fully routed ACK once; Clone pins the current destination.
	// Replay fresh copies without rebuilding dialog headers to avoid races and header accumulation.
	ackTemplate := ack.Clone()
	s.legsMu.Lock()
	if id, err := sip.DialogIDFromResponse(s.InviteResponse); err == nil {
		if leg := s.legs[id]; leg != nil {
			leg.ack = ackTemplate
		}
	}
	s.legsMu.Unlock()

	if err := s.UA.Client.WriteRequest(ack, s.requestValidate); err != nil {
		return err
	}
	s.setState(sip.DialogStateConfirmed)
	return nil
}

// RFC 3261 §12.2.1.2: terminating a confirmed dialog consists of sending a
// BYE. A failed early leg ends neither the INVITE nor any other leg.
func (s *DialogClientSession) hangupLeg(leg string, cause error) {
	if s.LoadState() != sip.DialogStateConfirmed {
		return
	}
	id := s.ID
	if id == "" && s.InviteResponse != nil {
		id, _ = sip.DialogIDFromResponse(s.InviteResponse)
	}
	if leg == "" || leg != id || !s.finish(cause) {
		return
	}
	bye := newByeRequestUAC(s.InviteRequest, s.InviteResponse, nil)
	go sendFailureBye(s.UA.Client.Timers(), func(ctx context.Context) { _, _ = s.Do(ctx, bye) })
}

// Bye sends bye and terminates session. Use WriteBye if you want to customize bye request
func (s *DialogClientSession) Bye(ctx context.Context, options ...DialogRequestOption) error {
	if s.InviteResponse == nil {
		return fmt.Errorf("bye: can not send as no invite response present")
	}
	bye := newByeRequestUAC(s.InviteRequest, s.InviteResponse, nil)
	return s.WriteBye(ctx, bye, options...)
}

func (s *DialogClientSession) WriteBye(ctx context.Context, bye *sip.Request, options ...DialogRequestOption) error {
	state := s.state.Load()
	// In case dialog terminated
	if sip.DialogState(state) == sip.DialogStateEnded {
		return nil
	}

	// 	The caller's UA MAY send a BYE for either
	//    confirmed or early dialog
	if sip.DialogState(state) != sip.DialogStateConfirmed && !s.isEarlyDialog() {
		return fmt.Errorf("Dialog not confirmed or did not receive yet any response")
	}

	return byeResult(s.Do(ctx, bye, options...))
}

func (s *DialogClientSession) isEarlyDialog() bool {
	return s.InviteResponse != nil && s.InviteResponse.IsProvisional() && s.InviteResponse.StatusCode != 100
}

// newAckRequestUAC creates ACK request for 2xx INVITE
// https://tools.ietf.org/html/rfc3261#section-13.2.2.4
// NOTE: it does not copy Via header. This is left to transport or caller to enforce
func newAckRequestUAC(inviteRequest *sip.Request, inviteResponse *sip.Response, body []byte) *sip.Request {
	Recipient := &inviteRequest.Recipient
	if contact := inviteResponse.Contact(); contact != nil {
		Recipient = &contact.Address
	}
	ackRequest := sip.NewRequest(
		sip.ACK,
		*Recipient.Clone(),
	)
	ackRequest.SipVersion = inviteRequest.SipVersion

	// ACK to 2xx response should not copy over Route header(s) from original INVITE request.
	// Instead the ACK should include Route header(s) derived from reversing the order of
	// Record-Route header(s) in the 2xx response.
	// https://datatracker.ietf.org/doc/html/rfc3261#section-12.1.2
	// https://datatracker.ietf.org/doc/html/rfc3261#section-12.2.1.1

	if h := inviteRequest.From(); h != nil {
		ackRequest.AppendHeader(sip.HeaderClone(h))
	}

	if h := inviteResponse.To(); h != nil {
		ackRequest.AppendHeader(sip.HeaderClone(h))
	}

	if h := inviteRequest.CallID(); h != nil {
		ackRequest.AppendHeader(sip.HeaderClone(h))
	}

	if h := inviteRequest.CSeq(); h != nil {
		ackRequest.AppendHeader(sip.HeaderClone(h))
	}

	cseq := ackRequest.CSeq()
	cseq.MethodName = sip.ACK

	// RFC 3261 §§13.2.2.4, 22.1: retain every credential on ACK and replay.
	sip.CopyHeaders("Authorization", inviteRequest, ackRequest)
	sip.CopyHeaders("Proxy-Authorization", inviteRequest, ackRequest)

	maxForwardsHeader := sip.MaxForwardsHeader(70)
	ackRequest.AppendHeader(&maxForwardsHeader)
	/*
	   A UAC SHOULD include a Contact header field in any target refresh
	   requests within a dialog, and unless there is a need to change it,
	   the URI SHOULD be the same as used in previous requests within the
	   dialog.  If the "secure" flag is true, that URI MUST be a SIPS URI.
	   As discussed in Section 12.2.2, a Contact header field in a target
	   refresh request updates the remote target URI.  This allows a UA to
	   provide a new contact address, should its address change during the
	   duration of the dialog.
	*/

	if h := inviteRequest.Contact(); h != nil {
		ackRequest.AppendHeader(sip.HeaderClone(h))
	}

	ackRequest.SetBody(body)
	ackRequest.SetSource(inviteRequest.Source())
	ackRequest.Laddr = inviteRequest.Laddr
	ackRequest.Flow = inviteRequest.Flow
	return ackRequest
}

// newByeRequestUAC creates bye request from established dialog
// https://datatracker.ietf.org/doc/html/rfc3261#section-15.1.1
// NOTE: it does not copy Via header neither increases CSEQ. This is left to dialog transaction request
func newByeRequestUAC(inviteRequest *sip.Request, inviteResponse *sip.Response, body []byte) *sip.Request {
	recipient := &inviteRequest.Recipient
	cont := inviteResponse.Contact()
	if cont != nil {
		// BYE is subsequent request
		recipient = &cont.Address
	}

	byeRequest := sip.NewRequest(
		sip.BYE,
		*recipient.Clone(),
	)
	byeRequest.SipVersion = inviteRequest.SipVersion

	// For the UAC side, the Route header field(s) in the BYE request are constructed from reversing the order
	// of Record-Route header field(s) in the dialogue-establishing INVITE response such as a 2xx response.
	// For the UAS side, the dialog route set is the list of Record-Route header fields from the
	// dialogue-establishing INVITE request, taken in the same order.
	// https://datatracker.ietf.org/doc/html/rfc3261#section-12.1.1
	// https://datatracker.ietf.org/doc/html/rfc3261#section-12.1.2

	maxForwardsHeader := sip.MaxForwardsHeader(70)
	byeRequest.AppendHeader(&maxForwardsHeader)
	if h := inviteRequest.From(); h != nil {
		byeRequest.AppendHeader(sip.HeaderClone(h))
	}

	if h := inviteResponse.To(); h != nil {
		byeRequest.AppendHeader(sip.HeaderClone(h))
	}

	if h := inviteRequest.CallID(); h != nil {
		byeRequest.AppendHeader(sip.HeaderClone(h))
	}

	if h := inviteRequest.CSeq(); h != nil {
		byeRequest.AppendHeader(sip.HeaderClone(h))
	}

	cseq := byeRequest.CSeq()
	cseq.MethodName = sip.BYE

	byeRequest.SetBody(body)
	byeRequest.SetSource(inviteRequest.Source())
	byeRequest.Flow = inviteRequest.Flow
	return byeRequest
}

type DialogClientCache struct {
	c       *Client
	dialogs sync.Map // TODO replace with typed version
	ua      DialogUA
}

// NewDialogClientCache provides simple cache layer for managing UAC dialogs.
// It is generally recommended to build your own cache layer
// Contact hdr is default to be provided for correct invite. It is not used if you provided hdr as part of request,
// but contact hdr must be present so this makes sure correct dialog is established.
// In case handling different transports you should have multiple instances per transport
func NewDialogClientCache(client *Client, contactHDR sip.ContactHeader) *DialogClientCache {
	s := &DialogClientCache{
		c:       client,
		dialogs: sync.Map{},
		ua: DialogUA{
			Client:     client,
			ContactHDR: contactHDR,
		},
	}
	return s
}

func (c *DialogClientCache) dialogsLen() int {
	leftItems := 0
	c.dialogs.Range(func(key, value any) bool {
		leftItems++
		return true
	})
	return leftItems
}

func (c *DialogClientCache) loadDialog(id string) *DialogClientSession {
	val, ok := c.dialogs.Load(id)
	if !ok || val == nil {
		return nil
	}

	t := val.(*DialogClientSession)
	return t
}

func (c *DialogClientCache) MatchRequestDialog(req *sip.Request) (*DialogClientSession, error) {
	id, err := sip.DialogIDFromRequestUAC(req)
	if err != nil {
		return nil, errors.Join(err, ErrDialogOutsideDialog)
	}

	dt := c.loadDialog(id)
	if dt == nil {
		return nil, ErrDialogDoesNotExists
	}
	return dt, nil
}

// Invite sends INVITE request and creates early dialog session.
// This is actually not yet dialog (ID is empty)
// You need to call WaitAnswer after for establishing dialog
// For passing custom Invite request use WriteInvite
func (c *DialogClientCache) Invite(ctx context.Context, recipient sip.Uri, body []byte, headers ...sip.Header) (*DialogClientSession, error) {
	dt, err := c.ua.Invite(ctx, recipient, body, headers...)
	if err != nil {
		return nil, err
	}

	dt.cache = c
	return dt, err
}

func (c *DialogClientCache) WriteInvite(ctx context.Context, inviteRequest *sip.Request) (*DialogClientSession, error) {
	dt, err := c.ua.WriteInvite(ctx, inviteRequest)
	if err != nil {
		return nil, err
	}

	dt.cache = c
	return dt, err
}

func (c *DialogClientCache) ReadBye(req *sip.Request, tx sip.ServerTransaction) error {
	dt, err := c.MatchRequestDialog(req)
	if err != nil {
		return err
	}
	return dt.ReadBye(req, tx)
}

// Init initializes the UAC's independent local and remote sequence spaces.
func (s *DialogClientSession) Init() {
	s.Dialog.Init()
	s.hangup = s.hangupLeg
	s.onFinish = s.releaseInvite
	s.remoteCSeqNo.Store(0)
}
func (s *DialogClientSession) buildDialogACK(inv *sip.Request, res *sip.Response) *sip.Request {
	ack := newAckRequestUAC(inv, res, nil)
	target := ack.Recipient
	s.targetMu.Lock()
	if res.Contact() == nil && s.remoteTarget != nil {
		target = *s.remoteTarget.Clone()
	}
	s.targetMu.Unlock()
	s.prepareMu.Lock()
	routes := dialogRouteSet(s.InviteResponse.GetHeaders("Record-Route"), true)
	s.prepareMu.Unlock()
	applyDialogRoute(ack, target, routes)
	inheritDialogTransport(ack, inv)
	return ack
}
