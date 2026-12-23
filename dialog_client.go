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

	// onClose triggers when user calls Close
	onClose        func()
	legsMu         sync.Mutex
	legs           map[string]*DialogLeg
	auth           DigestAuth
	canceled       atomic.Bool
	prackMu        sync.Mutex
	prackSequences map[string]uint32
	onEarlyDialog  func(string)
}

func (s *DialogClientSession) ReadBye(req *sip.Request, tx sip.ServerTransaction) error {
	if err := s.ReadRequest(req, tx); err != nil {
		return err
	}
	s.setState(sip.DialogStateEnded)

	res := sip.NewResponseFromRequest(req, 200, "OK", nil)
	if err := tx.Respond(res); err != nil {
		return err
	}
	defer func() { _ = s.Close() }() // Delete our dialog always

	// select {
	// case <-tx.Done():
	// 	return tx.Err()
	// }
	return nil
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
	return s.transactionRequest(ctx, req, nil, options...)
}

func (s *DialogClientSession) transactionRequest(ctx context.Context, req *sip.Request, challenge *sip.Response, options ...DialogRequestOption) (sip.ClientTransaction, error) {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if err := s.beginLocalInvite(req); err != nil {
		return nil, err
	}
	s.buildReq(req)
	sequence := s.ownLocalInvite(req)
	for _, option := range options {
		option(req)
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
	for _, option := range options {
		option(req)
	}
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
		cseq.SeqNo = s.lastCSeqNo.Add(1)
	} else if cseq.SeqNo == 0 {
		cseq.SeqNo = s.InviteRequest.CSeq().SeqNo
	}
	cseq.MethodName = req.Method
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

	// Make sure transport matches original invite
	if req.MessageData.Transport() == "" {
		req.SetTransport(s.InviteRequest.Transport())
	}
	if req.Flow == "" {
		req.Flow = s.InviteRequest.Flow
	}
}

// Close frees dialog resources and aborts a pending INVITE. After a final
// response the protocol timers continue. Close sends neither BYE nor CANCEL.
func (s *DialogClientSession) Close() error {
	s.stopSessionTimer()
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
	if s.onClose != nil {
		s.onClose()
	}
	return nil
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

type AnswerOptions struct {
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
func (s *DialogClientSession) WaitAnswer(ctx context.Context, opts AnswerOptions) error {
	s.prepareMu.Lock()
	tx, invite := s.inviteTx, s.InviteRequest
	s.prepareMu.Unlock()
	s.auth = DigestAuth{Username: opts.Username, Password: opts.Password, AllowMD5: opts.AllowMD5}
	if s.auth.Username == "" {
		s.auth = s.UA.DigestAuth
	}
	attempts, staleAttempts := 0, 0
	s.installForkHandler(tx)
	for {
		select {
		case <-ctx.Done():
			s.canceled.Store(true)
			if !errors.Is(context.Cause(ctx), ErrWaitAnswerForceCancel) {
				s.prepareMu.Lock()
				hasProvisional := s.InviteResponse != nil && s.InviteResponse.IsProvisional()
				s.prepareMu.Unlock()
				if hasProvisional {
					// RFC 3261 §9.1: a provisional response was already received,
					// so send CANCEL and collect the 487 (or clean up a racing 2xx).
					s.cleanupCanceledInvite(context.WithoutCancel(ctx), tx)
				} else {
					go s.cleanupCanceledInvite(context.WithoutCancel(ctx), tx)
				}
			} else {
				tx.Terminate()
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
				s.prepareMu.Lock()
				s.inviteFinal = true
				s.prepareMu.Unlock()
				tx.Release()
			}
			// RFC 3261 §§12.1.2,13.2.2.1: a tagged provisional response
			// establishes its early dialog before the application can send UPDATE
			// or INFO from OnResponse. Publish the route, target and capabilities
			// together before exposing the response to that callback.
			s.ReadRecvInfo(r.GetHeaders("Recv-Info"))
			if r.IsProvisional() && r.StatusCode > 100 {
				s.prepareMu.Lock()
				s.InviteResponse = r
				s.prepareMu.Unlock()
				s.recordLeg(r)
			}
			if opts.OnResponse != nil {
				if err := opts.OnResponse(r); err != nil {
					if r.IsProvisional() {
						tx.Terminate()
					}
					return err
				}
			}
			if r.IsProvisional() {
				if r.StatusCode > 100 {
					if opts.AutoPrack && headerHasToken(r.GetHeaders("Require"), "100rel") {
						if _, err := s.Prack(ctx, r, nil); err != nil {
							tx.Terminate()
							return err
						}
					}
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
				tx, err = s.TransactionRequest(ctx, invite)
				if err != nil {
					return err
				}
				if err := s.setInviteTx(tx); err != nil {
					return err
				}
				s.installForkHandler(tx)
				continue
			}
			if !r.IsSuccess() {
				return &ErrDialogResponse{Res: r}
			}
			leg := s.recordLeg(r)
			if leg == nil {
				return errors.New("successful response has no dialog identity")
			}
			s.prepareMu.Lock()
			s.InviteResponse = r
			s.ID = leg.ID
			s.prepareMu.Unlock()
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
		if sentCancel {
			return
		}
		sentCancel = true
		go func() { _, _ = s.UA.Client.Do(ctx, newCancelRequest(s.InviteRequest), s.requestValidate) }()
	}
	if provisional {
		sendCancel()
	}
	for {
		select {
		case <-ctx.Done():
			s.endWithCause(ctx.Err())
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
			s.setState(sip.DialogStateEnded)
			return
		}
	}
}

// DialogLeg is an independent early or confirmed fork (RFC 3261 §12.1.2).
// Snapshot access through Legs avoids sharing mutable SIP header storage.
type DialogLeg struct {
	ID           string
	Response     *sip.Response
	RemoteTarget sip.Uri
	RouteSet     []sip.Uri
	ACK          *sip.Request
	Confirmed    bool
	Cleaned      bool
}

func (s *DialogClientSession) recordLeg(r *sip.Response) *DialogLeg {
	id, err := sip.DialogIDFromResponse(r)
	if err != nil {
		return nil
	}
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	if s.legs == nil {
		s.legs = make(map[string]*DialogLeg)
	}
	if s.onEarlyDialog != nil && r.IsProvisional() {
		s.onEarlyDialog(id)
	}
	leg := s.legs[id]
	if leg == nil {
		leg = &DialogLeg{ID: id}
		s.legs[id] = leg
	}
	leg.Response = r.Clone()
	if h := r.Contact(); h != nil {
		leg.RemoteTarget = *h.Address.Clone()
	} else {
		leg.RemoteTarget = *s.InviteRequest.Recipient.Clone()
	}
	leg.RouteSet = dialogRouteSet(r.GetHeaders("Record-Route"), true)
	leg.Confirmed = r.IsSuccess()
	snapshot := *leg
	snapshot.Response = leg.Response.Clone()
	snapshot.RemoteTarget = *leg.RemoteTarget.Clone()
	snapshot.RouteSet = make([]sip.Uri, len(leg.RouteSet))
	for i := range leg.RouteSet {
		snapshot.RouteSet[i] = *leg.RouteSet[i].Clone()
	}
	if leg.ACK != nil {
		snapshot.ACK = leg.ACK.Clone()
	}
	return &snapshot
}

func (s *DialogClientSession) Legs() []DialogLeg {
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	result := make([]DialogLeg, 0, len(s.legs))
	for _, leg := range s.legs {
		copyLeg := *leg
		copyLeg.Response = leg.Response.Clone()
		copyLeg.RemoteTarget = *leg.RemoteTarget.Clone()
		copyLeg.RouteSet = make([]sip.Uri, len(leg.RouteSet))
		for i := range leg.RouteSet {
			copyLeg.RouteSet[i] = *leg.RouteSet[i].Clone()
		}
		if leg.ACK != nil {
			copyLeg.ACK = leg.ACK.Clone()
		}
		result = append(result, copyLeg)
	}
	return result
}

func (s *DialogClientSession) installForkHandler(tx sip.ClientTransaction) {
	tx.OnRetransmission(func(r *sip.Response) {
		if !r.IsSuccess() {
			return
		}
		leg := s.recordLeg(r)
		if leg == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 64*s.UA.Client.Timers().T1)
		defer cancel()
		if s.canceled.Load() {
			s.cleanupLeg(ctx, r)
			return
		}
		var ack *sip.Request
		if leg.ACK != nil {
			ack = leg.ACK.Clone()
		} else {
			ack = newAckRequestUAC(s.InviteRequest, r, nil)
			applyDialogRoute(ack, leg.RemoteTarget, leg.RouteSet)
		}
		if err := s.UA.Client.WriteRequest(ack, s.requestValidate); err != nil {
			s.endWithCause(err)
		}
		s.legsMu.Lock()
		if id, err := sip.DialogIDFromResponse(r); err == nil {
			if leg := s.legs[id]; leg != nil {
				leg.ACK = ack.Clone()
			}
		}
		s.legsMu.Unlock()
	})
}

func (s *DialogClientSession) cleanupLeg(ctx context.Context, r *sip.Response) {
	leg := s.recordLeg(r)
	if leg == nil {
		return
	}
	s.legsMu.Lock()
	var ack *sip.Request
	if live := s.legs[leg.ID]; live != nil && live.ACK != nil {
		ack = live.ACK.Clone()
	} else {
		ack = newAckRequestUAC(s.InviteRequest, r, nil)
		applyDialogRoute(ack, leg.RemoteTarget, leg.RouteSet)
		if err := s.requestValidate(s.UA.Client, ack); err != nil {
			s.legsMu.Unlock()
			s.endWithCause(err)
			return
		}
		if live := s.legs[leg.ID]; live != nil {
			live.ACK = ack.Clone()
		}
	}
	s.legsMu.Unlock()
	if err := s.UA.Client.WriteRequest(ack, s.requestValidate); err != nil {
		s.endWithCause(err)
		return
	}
	s.legsMu.Lock()
	if live := s.legs[leg.ID]; live != nil {
		if live.Cleaned {
			s.legsMu.Unlock()
			return
		}
		live.Cleaned = true
		live.ACK = ack.Clone()
	}
	s.legsMu.Unlock()
	bye := newByeRequestUAC(s.InviteRequest, r, nil)
	bye.CSeq().SeqNo = s.lastCSeqNo.Add(1)
	applyDialogRoute(bye, leg.RemoteTarget, leg.RouteSet)
	response, err := s.UA.Client.Do(ctx, bye, s.requestValidate)
	if err == nil && response != nil && (response.StatusCode == 401 || response.StatusCode == 407) {
		response, err = s.UA.Client.DoDigestAuth(ctx, bye, response, s.auth)
	}
	if err != nil {
		s.endWithCause(err)
		return
	}
	if response != nil && !response.IsSuccess() {
		s.endWithCause(&ErrDialogResponse{Res: response})
		return
	}
	s.setState(sip.DialogStateEnded)
}

// Ack sends ack. Use WriteAck for more customizing
func (s *DialogClientSession) Ack(ctx context.Context, options ...DialogRequestOption) error {
	ack := newAckRequestUAC(s.InviteRequest, s.InviteResponse, nil)
	return s.WriteAck(ctx, ack, options...)
}

func (s *DialogClientSession) WriteAck(ctx context.Context, ack *sip.Request, options ...DialogRequestOption) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	// https://datatracker.ietf.org/doc/html/rfc3261#section-13.2.2.4
	//
	// Once the ACK has been constructed, the procedures of [4] are used to
	// determine the destination address, port and transport.  However, the
	// request is passed to the transport layer directly for transmission,
	// rather than a client transaction.  This is because the UAC core
	// handles retransmissions of the ACK, not the transaction layer.
	s.buildReq(ack)
	for _, option := range options {
		option(ack)
	}
	if err := s.requestValidate(s.UA.Client, ack); err != nil {
		return err
	}
	// Snapshot the fully routed ACK once; Clone pins the current destination.
	// Replay fresh copies without rebuilding dialog headers to avoid races and header accumulation.
	ackTemplate := ack.Clone()
	s.legsMu.Lock()
	if id, err := sip.DialogIDFromResponse(s.InviteResponse); err == nil {
		if leg := s.legs[id]; leg != nil {
			leg.ACK = ackTemplate
		}
	}
	s.legsMu.Unlock()

	if err := s.UA.Client.WriteRequest(ack, s.requestValidate); err != nil {
		// Make sure we close our error
		// s.Close()
		return err
	}
	s.setState(sip.DialogStateConfirmed)
	return nil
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
	defer func() { _ = s.Close() }()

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

	res, err := s.Do(ctx, bye, options...)
	if err != nil {
		return err
	}
	if res.StatusCode != 200 {
		return &ErrDialogResponse{Res: res}
	}
	s.setState(sip.DialogStateEnded)
	return nil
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
	ackRequest.SetTransport(inviteRequest.Transport())
	ackRequest.SetSource(inviteRequest.Source())
	ackRequest.Laddr = inviteRequest.Laddr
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
	byeRequest.SetTransport(inviteRequest.Transport())
	byeRequest.SetSource(inviteRequest.Source())
	return byeRequest
}

func newCancelRequest(inviteRequest *sip.Request) *sip.Request {
	cancelReq := sip.NewRequest(sip.CANCEL, *inviteRequest.Recipient.Clone())
	cancelReq.AppendHeader(sip.HeaderClone(inviteRequest.Via())) // Cancel request must match invite TOP via and only have that Via
	cancelReq.AppendHeader(sip.HeaderClone(inviteRequest.From()))
	cancelReq.AppendHeader(sip.HeaderClone(inviteRequest.To()))
	cancelReq.AppendHeader(sip.HeaderClone(inviteRequest.CallID()))
	// RFC 3261 §§8.1.1,9.1: CANCEL is a new request with the INVITE's
	// transaction identifiers, route set and next hop, and no message body.
	if h := inviteRequest.MaxForwards(); h != nil {
		cancelReq.AppendHeader(sip.HeaderClone(h))
	} else {
		maxForwards := sip.MaxForwardsHeader(70)
		cancelReq.AppendHeader(&maxForwards)
	}
	sip.CopyHeaders("Route", inviteRequest, cancelReq)
	if h := inviteRequest.CSeq(); h != nil {
		cancelReq.AppendHeader(&sip.CSeqHeader{SeqNo: h.SeqNo, MethodName: sip.CANCEL})
	}
	cancelReq.SetTransport(inviteRequest.Transport())
	cancelReq.SetDestination(inviteRequest.Destination())
	cancelReq.SetSource(inviteRequest.Source())
	cancelReq.Laddr = inviteRequest.Laddr
	cancelReq.Flow = inviteRequest.Flow
	cancelReq.SetBody(nil)
	return cancelReq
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

	dt.onEarlyDialog = func(id string) { c.dialogs.Store(id, dt) }
	dt.onClose = func() {
		c.dialogs.Delete(dt.ID)
		for _, leg := range dt.Legs() {
			c.dialogs.Delete(leg.ID)
		}
	}

	dt.OnState(func(s sip.DialogState) {
		if s == sip.DialogStateEstablished {
			// Change of state is called after populating ID
			if dt.ID == "" {
				panic("id of dialog is empty")
			}
			c.dialogs.Store(dt.ID, dt)
		}
	})
	return dt, err
}

func (c *DialogClientCache) WriteInvite(ctx context.Context, inviteRequest *sip.Request) (*DialogClientSession, error) {
	dt, err := c.ua.WriteInvite(ctx, inviteRequest)
	if err != nil {
		return nil, err
	}

	dt.onEarlyDialog = func(id string) { c.dialogs.Store(id, dt) }
	dt.onClose = func() {
		c.dialogs.Delete(dt.ID)
		for _, leg := range dt.Legs() {
			c.dialogs.Delete(leg.ID)
		}
	}

	dt.OnState(func(s sip.DialogState) {
		if s == sip.DialogStateEstablished {
			// Change of state is called after populating ID
			if dt.ID == "" {
				panic("id of dialog is empty")
			}
			c.dialogs.Store(dt.ID, dt)
		}
	})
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
func (s *DialogClientSession) Init() { s.Dialog.Init(); s.remoteCSeqNo.Store(0) }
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
	ack.Flow = inv.Flow
	ack.SetTransport(inv.Transport())
	return ack
}
