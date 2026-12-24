package gosip

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gomaja/go-sip/sip"
)

type DialogServerSession struct {
	Dialog
	inviteTx sip.ServerTransaction
	// s        *DialogServer
	ua *DialogUA

	onClose          func()
	exchangeMu       sync.Mutex
	pendingRequest   *sip.Request
	pendingTx        sip.ServerTransaction
	ackMu            sync.Mutex
	ackWaiters       map[uint32]chan struct{}
	reliableMu       sync.Mutex
	reliableWriteMu  sync.Mutex
	reliableSequence uint32
	reliablePending  map[uint32]*reliableProvisional
	reliableGate     chan struct{}
	reliableStop     chan struct{}
	reliableClosed   bool
	reliableFinal    map[uint32]bool
}

// ReadAck changes dialog state to confiremed
func (s *DialogServerSession) ReadAck(req *sip.Request, tx sip.ServerTransaction) error {
	// cseq must match to our last dialog cseq
	if req.CSeq() == nil {
		return ErrDialogInvalidCseq
	}
	s.pendingMu.Lock()
	_, ok := s.ackSequences[req.CSeq().SeqNo]
	s.pendingMu.Unlock()
	if !ok && req.CSeq().SeqNo != s.InviteRequest.CSeq().SeqNo {
		return ErrDialogInvalidCseq
	}
	s.ackMu.Lock()
	if ch := s.ackWaiters[req.CSeq().SeqNo]; ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.ackMu.Unlock()
	s.setState(sip.DialogStateConfirmed)
	return nil
}

func (s *DialogServerSession) ReadBye(req *sip.Request, tx sip.ServerTransaction) error {
	// Make sure this is bye for this dialog
	if err := s.ReadRequest(req, tx); err != nil {
		return err
	}

	// RFC 3261 §15.1.2: a failed reply cannot keep a received BYE live, and
	// an INVITE it leaves pending is answered with 487.
	// The 487 goes first: finish cancels the context the handler waits on.
	err := tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
	if s.LoadState() < sip.DialogStateEstablished {
		seq := s.InviteRequest.CSeq().SeqNo
		s.reliableWriteMu.Lock()
		s.reliableMu.Lock()
		final := s.reliableFinal[seq]
		if !final {
			s.markFinal(seq, context.Canceled)
		}
		s.reliableMu.Unlock()
		s.reliableWriteMu.Unlock()
		if !final {
			err = errors.Join(err, s.inviteTx.Respond(sip.NewResponseFromRequest(s.InviteRequest, 487, "Request Terminated", nil)))
		}
	}
	s.finish(err)
	return err
}

// Do does request response pattern. For more control over transaction use TransactionRequest
func (s *DialogServerSession) Do(ctx context.Context, req *sip.Request, options ...DialogRequestOption) (*sip.Response, error) {
	return s.doRequest(ctx, req, s.ua.Client, s.ua.DigestAuth, false, s.ua.GlareRetryScale, func(ctx context.Context, req *sip.Request, challenge *sip.Response) (sip.ClientTransaction, error) {
		return s.transactionRequest(ctx, req, challenge, options...)
	}, s.buildDialogACK)
}

// TransactionRequest is doing client DIALOG request based on RFC
// https://www.rfc-editor.org/rfc/rfc3261#section-12.2.1
// This ensures that you have proper request done within dialog
func (s *DialogServerSession) TransactionRequest(ctx context.Context, req *sip.Request, options ...DialogRequestOption) (sip.ClientTransaction, error) {
	tx, err := s.transactionRequest(ctx, req, nil, options...)
	if err != nil {
		return nil, err
	}
	return s.observeTransaction(req, tx), nil
}

func (s *DialogServerSession) transactionRequest(ctx context.Context, req *sip.Request, challenge *sip.Response, options ...DialogRequestOption) (sip.ClientTransaction, error) {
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
		if _, err := s.ua.Client.Digest.Apply(req, challenge, s.ua.DigestAuth); err != nil {
			s.finishLocalInvite(req)
			return nil, err
		}
	}
	// Passing option to avoid CSEQ apply
	tx, err := s.ua.Client.TransactionRequest(ctx, req, func(c *Client, req *sip.Request) error {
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
	})
	if err != nil {
		s.finishLocalInvite(req)
		return nil, err
	}
	if req.IsInvite() {
		tx.OnTerminate(func(_ string, _ error) { s.finishLocalInviteSequence(sequence) })
	}
	return tx, nil
}

func (s *DialogServerSession) WriteRequest(req *sip.Request, options ...DialogRequestOption) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	s.buildReq(req)
	s.applyRequestOptions(req, options)
	return s.ua.Client.WriteRequest(req)
}

func (s *DialogServerSession) buildReq(req *sip.Request) {
	if preparedCancel(req) {
		return
	}
	if (req.IsInvite() || req.Method == sip.UPDATE || req.Method == sip.PRACK || req.Method == sip.INFO) && req.GetHeader("Recv-Info") == nil {
		req.AppendHeader(s.RecvInfo())
	}
	s.prepareMu.Lock()
	defer s.prepareMu.Unlock()
	// Keep any request inside dialog
	mustHaveHeaders := make([]sip.Header, 0, 5)
	if h, invH := req.From(), s.InviteResponse; h == nil && invH != nil {
		hh := invH.To().AsFrom()
		mustHaveHeaders = append(mustHaveHeaders, &hh)
	}

	if h, invH := req.To(), s.InviteRequest.From(); h == nil {
		hh := invH.AsTo()
		mustHaveHeaders = append(mustHaveHeaders, &hh)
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

	if !req.IsAck() && !req.IsCancel() {
		cseq.SeqNo = s.lastCSeqNo.Add(1)
	} else if cseq.SeqNo == 0 {
		cseq.SeqNo = s.InviteRequest.CSeq().SeqNo
	}
	cseq.MethodName = req.Method
	if req.Flow == "" {
		req.Flow = s.InviteRequest.Flow
	}
	rrs := s.InviteRequest.GetHeaders("Record-Route")
	target := req.Recipient
	if h := s.InviteRequest.Contact(); h != nil {
		target = h.Address
	}
	s.targetMu.Lock()
	if s.remoteTarget != nil {
		target = *s.remoteTarget.Clone()
	}
	s.targetMu.Unlock()
	applyDialogRoute(req, target, dialogRouteSet(rrs, false))

	if h := req.Contact(); h == nil && dialogMethodWantsDefaultContact(req.Method) && s.ua.ContactHDR.Address.Host != "" {
		localContact := s.ua.ContactHDR.Clone()
		s.targetMu.Lock()
		if s.localTarget != nil {
			localContact.Address = *s.localTarget.Clone()
		}
		s.targetMu.Unlock()
		req.AppendHeader(localContact)
	}

	if s.ua.RewriteContact && len(rrs) == 0 {
		req.SetDestination(s.InviteRequest.Source())
	}

	if req.MessageData.Transport() == "" {
		inheritDialogTransport(req, s.InviteRequest)
	}
}

func (s *DialogServerSession) Init() {
	s.Dialog.Init()
	s.onFinish = s.releaseInvite
	s.hangup = s.hangupDialog
}

func (s *DialogServerSession) releaseInvite(old sip.DialogState) {
	s.stopReliable()
	if s.onClose != nil {
		// RFC 3262 §3: CANCEL may end the dialog before a PRACK in
		// flight arrives. Keep its RAck match until the INVITE retires.
		s.reliableMu.Lock()
		outstanding := old < sip.DialogStateEstablished && s.reliablePending[s.InviteRequest.CSeq().SeqNo] != nil
		s.reliableMu.Unlock()
		if !outstanding || !s.inviteTx.OnTerminate(func(string, error) { s.onClose() }) {
			s.onClose()
		}
	}
	// Before establishment the INVITE transaction still owns CANCEL and
	// non-2xx ACK processing (RFC 3261 §§9.2, 17.2.1).
	if old >= sip.DialogStateEstablished && s.inviteTx != nil {
		s.inviteTx.Terminate()
	}
}

func (s *DialogServerSession) Close() error {
	s.finish(nil)
	return nil
}

// Respond should be called for Invite request, you may want to call this multiple times like
// 100 Progress or 180 Ringing
// 2xx for creating dialog or other code in case failure
//
// In case Cancel request received: ErrDialogCanceled is responded
func (s *DialogServerSession) Respond(statusCode int, reason string, body []byte, headers ...sip.Header) error {
	// Must copy Record-Route headers. Done by this command
	req := s.responseRequest()
	res := sip.NewResponseFromRequest(req, statusCode, reason, body)

	for _, h := range headers {
		res.AppendHeader(h)
	}

	return s.WriteResponse(res)
}

// RespondSDP is just wrapper to call 200 with SDP.
// It is better to use this when answering as it provide correct headers
func (s *DialogServerSession) RespondSDP(sdp []byte) error {
	if sdp == nil {
		return fmt.Errorf("sdp not provided")
	}
	res := sip.NewSDPResponseFromRequest(s.responseRequest(), sdp)
	return s.WriteResponse(res)
}

// WriteResponse allows passing you custom response
// NOTE: Make sure you have built response based on dialog.InviteRequest which makes sure
// that dialog ID do match
func (s *DialogServerSession) WriteResponse(res *sip.Response) error {
	if res == nil || res.CSeq() == nil {
		return ErrDialogInvalidCseq
	}
	if res.IsProvisional() {
		return s.writeProvisional(res, nil)
	}
	if res.IsSuccess() {
		id, err := sip.DialogIDFromResponse(res)
		if err != nil {
			return err
		}
		if id != s.ID {
			return errors.New("response dialog identity changed")
		}
		if s.LoadState() == sip.DialogStateEnded {
			return errors.Join(sip.ErrTransactionCanceled, s.err())
		}
	}
	// A final refused locally was never sent and leaves the INVITE open.
	if _, err := res.Marshal(); err != nil {
		return err
	}
	if req, _, reinvite := s.responseExchange(res); reinvite && res.IsSuccess() {
		if prepared, err := s.prepareSessionTimerResponse(req, res.Clone()); prepared == nil {
			return err
		}
	}
	// Serialize the final decision against retransmissions, but release
	// the write lock before waiting for ACK.
	seq := res.CSeq().SeqNo
	s.reliableWriteMu.Lock()
	s.reliableMu.Lock()
	pending := s.reliablePending[seq]
	var err error
	switch {
	case s.reliableFinal[seq]:
		err = ErrReliableSuperseded
	case res.IsSuccess() && pending != nil && pending.hasSDP:
		err = fmt.Errorf("%w: reliable SDP requires PRACK before final 2xx", ErrReliableProvisional)
	default:
		var cause error
		if pending != nil {
			cause = &ReliableSupersededError{CSeq: seq, RSeq: pending.rseq}
		}
		s.markFinal(seq, cause)
	}
	s.reliableMu.Unlock()
	s.reliableWriteMu.Unlock()
	if err != nil {
		return err
	}
	return s.writeResponse(res)
}

// Caller holds reliableMu. A final ends retransmissions, not RAck matching.
func (s *DialogServerSession) markFinal(seq uint32, cause error) {
	if s.reliableFinal == nil {
		s.reliableFinal = make(map[uint32]bool)
	}
	s.reliableFinal[seq] = true
	if p := s.reliablePending[seq]; p != nil {
		p.complete(cause)
	}
}

func (s *DialogServerSession) writeProvisional(res *sip.Response, pending *reliableProvisional) error {
	s.reliableWriteMu.Lock()
	defer s.reliableWriteMu.Unlock()
	seq := res.CSeq().SeqNo
	s.reliableMu.Lock()
	closed, final := s.reliableClosed, s.reliableFinal[seq]
	s.reliableMu.Unlock()
	if pending != nil {
		select {
		case <-pending.done:
			return pending.result
		default:
		}
	}
	if closed || s.LoadState() == sip.DialogStateEnded {
		return context.Canceled
	}
	if final {
		return ErrReliableSuperseded
	}
	// RFC 3262 §3: 100 Trying is exempt. All other required responses
	// must go through RespondReliable so that the RSeq is tracked.
	req, _, _ := s.responseExchange(res)
	if pending == nil && res.StatusCode > 100 && req != nil && headerHasToken(req.GetHeaders("Require"), "100rel") {
		return fmt.Errorf("%w: use RespondReliable for required 100rel", ErrReliableProvisional)
	}
	return s.writeResponse(res)
}

func (s *DialogServerSession) writeResponse(res *sip.Response) error {
	if res.StatusCode > 100 && res.StatusCode < 300 && res.GetHeader("Recv-Info") == nil {
		res.AppendHeader(s.RecvInfo())
	}
	req, tx, reinvite := s.responseExchange(res)
	if res.StatusCode > 100 && res.To() != nil && req != nil && req.To() != nil {
		if tag, ok := req.To().Params.Get("tag"); ok {
			res.To().Params.Add("tag", tag)
		}
	}
	if res.Contact() == nil {
		contact := s.ua.ContactHDR.Clone()
		s.targetMu.Lock()
		if s.localTarget != nil {
			contact.Address = *s.localTarget.Clone()
		}
		s.targetMu.Unlock()
		res.AppendHeader(contact)
	}
	if !reinvite {
		s.prepareMu.Lock()
		s.InviteResponse = res
		s.prepareMu.Unlock()
	}
	select {
	case <-tx.Done():
		return tx.Err()
	default:
	}
	if !res.IsSuccess() {
		if res.IsProvisional() {
			return tx.Respond(res)
		}
		if err := s.RespondRequest(req, tx, res); err != nil {
			return err
		}
		if reinvite {
			s.clearExchange(req.CSeq().SeqNo)
		}
		select {
		case <-tx.Acks():
		case <-tx.Done():
		}
		if !reinvite {
			// RFC 3262 §3: keep the early dialog reachable for a late
			// PRACK until OnTerminate retires this INVITE.
			s.reliableMu.Lock()
			outstanding := s.reliablePending[req.CSeq().SeqNo] != nil
			s.reliableMu.Unlock()
			if !outstanding {
				s.finish(nil)
			}
		}
		return nil
	}
	id, err := sip.DialogIDFromResponse(res)
	if err != nil {
		return err
	}
	if id != s.ID {
		return errors.New("response dialog identity changed")
	}
	if !reinvite {
		s.setState(sip.DialogStateEstablished)
	}
	sequence := req.CSeq().SeqNo
	ack := make(chan struct{}, 1)
	s.ackMu.Lock()
	if s.ackWaiters == nil {
		s.ackWaiters = make(map[uint32]chan struct{})
	}
	s.ackWaiters[sequence] = ack
	s.ackMu.Unlock()
	defer func() { s.ackMu.Lock(); delete(s.ackWaiters, sequence); s.ackMu.Unlock() }()
	if err := s.RespondRequest(req, tx, res); err != nil {
		if reinvite {
			s.clearExchange(sequence)
			return err
		}
		s.finish(err)
		return err
	}
	if reinvite {
		s.clearExchange(sequence)
	}
	// RFC 3261 §13.3.1.4, RFC 6026 §8.7: TU-owned retransmission is
	// exponential, capped at T2, with one absolute 64*T1 deadline.
	timers := s.ua.Client.Timers()
	interval := timers.T1
	timer := time.NewTimer(interval)
	deadline := time.NewTimer(64 * timers.T1)
	defer timer.Stop()
	defer deadline.Stop()
	for {
		select {
		case <-ack:
			return nil
		default:
		}
		select {
		case <-ack:
			return nil
		case <-tx.Done():
			select {
			case <-ack:
				return nil
			default:
			}
			return s.terminateUnacknowledgedInvite(timers)
		case <-s.Context().Done():
			return s.err()
		case <-timer.C:
			if err := tx.Respond(res); err != nil {
				select {
				case <-ack:
					return nil
				default:
				}
				return errors.Join(err, s.terminateUnacknowledgedInvite(timers))
			}
			interval = min(2*interval, timers.T2)
			timer.Reset(interval)
		case <-deadline.C:
			select {
			case <-ack:
				return nil
			default:
			}
			return s.terminateUnacknowledgedInvite(timers)
		}
	}
}

func (s *DialogServerSession) responseRequest() *sip.Request {
	s.exchangeMu.Lock()
	defer s.exchangeMu.Unlock()
	if s.pendingRequest != nil {
		return s.pendingRequest
	}
	return s.InviteRequest
}
func (s *DialogServerSession) responseExchange(res *sip.Response) (*sip.Request, sip.ServerTransaction, bool) {
	s.exchangeMu.Lock()
	defer s.exchangeMu.Unlock()
	if res.CSeq() != nil && s.pendingRequest != nil && res.CSeq().SeqNo == s.pendingRequest.CSeq().SeqNo {
		return s.pendingRequest, s.pendingTx, true
	}
	return s.InviteRequest, s.inviteTx, false
}
func (s *DialogServerSession) clearExchange(sequence uint32) {
	s.exchangeMu.Lock()
	defer s.exchangeMu.Unlock()
	if s.pendingRequest != nil && s.pendingRequest.CSeq().SeqNo == sequence {
		s.pendingRequest = nil
		s.pendingTx = nil
	}
}

// ReadInvite accepts a new exchange within this dialog while retaining its
// original route set, local sequence space, and existing ACK exchanges.
func (s *DialogServerSession) ReadInvite(req *sip.Request, tx sip.ServerTransaction) error {
	// The initial INVITE predates ReadRequest's remoteInvite tracking.
	if s.LoadState() < sip.DialogStateEstablished && req.CSeq() != nil && req.CSeq().SeqNo > s.InviteRequest.CSeq().SeqNo {
		s.reliableMu.Lock()
		final := s.reliableFinal[s.InviteRequest.CSeq().SeqNo]
		s.reliableMu.Unlock()
		if !final {
			return rejectOverlappingInvite(req, tx)
		}
	}
	if err := s.readRefresh(req, tx); err != nil {
		return err
	}
	s.exchangeMu.Lock()
	s.pendingRequest = req.Clone()
	s.pendingTx = tx
	s.exchangeMu.Unlock()
	sequence := req.CSeq().SeqNo
	tx.OnTerminate(func(_ string, _ error) {
		s.forgetReliable(sequence)
		s.clearExchange(sequence)
	})
	return nil
}

func (s *DialogServerSession) Bye(ctx context.Context, options ...DialogRequestOption) error {
	cont := s.InviteRequest.Contact()
	bye := sip.NewRequest(sip.BYE, cont.Address)

	return s.WriteBye(ctx, bye, options...)
}

func (s *DialogServerSession) WriteBye(ctx context.Context, bye *sip.Request, options ...DialogRequestOption) error {
	state := s.state.Load()
	// In case dialog terminated
	if sip.DialogState(state) == sip.DialogStateEnded {
		return nil
	}

	// RFC 3261 §15.1.1: the callee waits for ACK or transaction timeout.
	s.prepareMu.Lock()
	res := s.InviteResponse
	s.prepareMu.Unlock()
	if res == nil || !res.IsSuccess() {
		return errors.New("cannot send BYE before a successful INVITE response")
	}

	for {
		state = s.state.Load()
		if sip.DialogState(state) == sip.DialogStateEnded {
			return nil
		}
		if sip.DialogState(state) < sip.DialogStateConfirmed {
			select {
			case <-s.inviteTx.Done():
				// Wait until we timeout
			case <-time.After(s.ua.Client.Timers().T1):
				// Recheck state
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		break
	}

	return byeResult(s.Do(ctx, bye, options...))
}

// DialogServerCache serves as quick way to start building dialog server
// It is not optimized version and it is recommended that you build own dialog caching
type DialogServerCache struct {
	dialogs sync.Map
	ua      DialogUA
}

func (s *DialogServerCache) loadDialog(id string) *DialogServerSession {
	val, ok := s.dialogs.Load(id)
	if !ok || val == nil {
		return nil
	}

	t := val.(*DialogServerSession)
	return t
}

func (s *DialogServerCache) MatchDialogRequest(req *sip.Request) (*DialogServerSession, error) {
	id, err := sip.DialogIDFromRequestUAS(req)
	if err != nil {
		return nil, errors.Join(ErrDialogOutsideDialog, err)
	}

	dt := s.loadDialog(id)
	if dt == nil {
		return nil, ErrDialogDoesNotExists
	}
	return dt, nil
}

// NewDialogServerCache provides simple cache layer for managing UAS dialog
// Contact hdr is default that is provided for responses.
// Client is needed for termination dialog session
// In case handling different transports you should have multiple instances per transport
//
// Using DialogUA is now better way for genereting dialogs without caching and giving you as caller whole control of dialog
func NewDialogServerCache(client *Client, contactHDR sip.ContactHeader) *DialogServerCache {
	s := &DialogServerCache{
		dialogs: sync.Map{},
		ua: DialogUA{
			Client:     client,
			ContactHDR: contactHDR,
		},
	}
	return s
}

// ReadInvite should read from your OnInvite handler for which it creates dialog context
// You need to use DialogServerSession for all further responses
// Do not forget to add ReadAck and ReadBye for confirming dialog and terminating
func (s *DialogServerCache) ReadInvite(req *sip.Request, tx sip.ServerTransaction) (*DialogServerSession, error) {
	if to := req.To(); to != nil && to.Params.Has("tag") {
		existing, err := s.MatchDialogRequest(req)
		if err != nil {
			return nil, err
		}
		if err := existing.ReadInvite(req, tx); err != nil {
			return nil, err
		}
		return existing, nil
	}
	dtx, err := s.ua.ReadInvite(req, tx)
	if err != nil {
		return nil, err
	}

	id := dtx.ID
	// CANCEL or transaction completion can race cache registration.
	dtx.stateMu.Lock()
	if dtx.LoadState() != sip.DialogStateEnded {
		dtx.onClose = func() { s.dialogs.CompareAndDelete(id, dtx) }
		s.dialogs.Store(id, dtx)
	}
	dtx.stateMu.Unlock()
	return dtx, nil
}

// ReadAck should read from your OnAck handler
func (s *DialogServerCache) ReadAck(req *sip.Request, tx sip.ServerTransaction) error {
	dt, err := s.MatchDialogRequest(req)
	if err != nil {
		return err
	}
	return dt.ReadAck(req, tx)
}

// ReadBye should read from your OnBye handler. Returns error if it fails
func (s *DialogServerCache) ReadBye(req *sip.Request, tx sip.ServerTransaction) error {
	dt, err := s.MatchDialogRequest(req)
	if err != nil {
		return err
	}
	return dt.ReadBye(req, tx)
}

func (s *DialogServerSession) buildDialogACK(inv *sip.Request, res *sip.Response) *sip.Request {
	ack := newAckRequestUAC(inv, res, nil)
	target := ack.Recipient
	s.targetMu.Lock()
	if res.Contact() == nil && s.remoteTarget != nil {
		target = *s.remoteTarget.Clone()
	}
	s.targetMu.Unlock()
	applyDialogRoute(ack, target, dialogRouteSet(s.InviteRequest.GetHeaders("Record-Route"), false))
	inheritDialogTransport(ack, inv)
	return ack
}

// RFC 3261 §§12.2.1.2, 15: only a confirmed UAS dialog may send BYE. Before
// that the INVITE is still unanswered and stays with the application.
func (s *DialogServerSession) hangupDialog(leg string, cause error) {
	if s.LoadState() != sip.DialogStateConfirmed {
		return
	}
	// Outgoing requests on the UAS leg reverse the initial INVITE's tags.
	id, err := sip.DialogIDFromRequestUAC(s.InviteRequest)
	if err != nil || leg != id || !s.finish(cause) {
		return
	}
	bye := sip.NewRequest(sip.BYE, s.InviteRequest.Contact().Address)
	go sendFailureBye(s.ua.Client.Timers(), func(ctx context.Context) { _, _ = s.Do(ctx, bye) })
}

func sendFailureBye(timers sip.TimerConfig, send func(context.Context)) {
	ctx, cancel := context.WithTimeout(context.Background(), 64*timers.T1)
	defer cancel()
	send(ctx)
}

func (s *DialogServerSession) terminateUnacknowledgedInvite(timers sip.TimerConfig) error {
	cause := errors.New("no ACK received before 64*T1")
	s.finish(cause)
	ctx, cancel := context.WithTimeout(context.Background(), 64*timers.T1)
	defer cancel()
	bye := sip.NewRequest(sip.BYE, s.InviteRequest.Contact().Address)
	_, err := s.Do(ctx, bye)
	return errors.Join(cause, err)
}
