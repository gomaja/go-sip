package gosip

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-sip/sip"
)

var (
	ErrReliableProvisional = errors.New("invalid reliable provisional response")
	ErrReliableSuperseded  = fmt.Errorf("%w: superseded by final response", ErrReliableProvisional)
	ErrReliableTimeout     = fmt.Errorf("%w: PRACK timeout", ErrReliableProvisional)
)

// ReliableSupersededError identifies the outstanding response when a
// final response stopped its retransmissions before PRACK (RFC 3262 §3).
type ReliableSupersededError struct{ CSeq, RSeq uint32 }

func (*ReliableSupersededError) Error() string { return ErrReliableSuperseded.Error() }
func (*ReliableSupersededError) Unwrap() error { return ErrReliableSuperseded }

// ReliableTimeoutError identifies the response still awaiting PRACK at 64*T1.
type ReliableTimeoutError struct{ CSeq, RSeq uint32 }

func (*ReliableTimeoutError) Error() string { return ErrReliableTimeout.Error() }
func (*ReliableTimeoutError) Unwrap() error { return ErrReliableTimeout }

func headerHasToken(headers []sip.Header, token string) bool {
	for _, h := range headers {
		for _, v := range strings.Split(h.Value(), ",") {
			if strings.EqualFold(strings.TrimSpace(v), token) {
				return true
			}
		}
	}
	return false
}

type reliableProvisional struct {
	rseq, cseq uint32
	hasSDP     bool
	done       chan struct{}
	result     error // immutable after done closes
}

// Under reliableMu, stop retransmissions without discarding the RAck match.
func (p *reliableProvisional) complete(err error) {
	select {
	case <-p.done:
	default:
		p.result = err
		close(p.done)
	}
}

// RFC 3262 §3: an outstanding response can still be acknowledged after
// the final response, until its own INVITE transaction ends.
func (s *DialogServerSession) forgetReliable(seq uint32) {
	s.reliableMu.Lock()
	defer s.reliableMu.Unlock()
	if p := s.reliablePending[seq]; p != nil {
		p.complete(sip.ErrTransactionTerminated)
		delete(s.reliablePending, seq)
	}
	delete(s.reliableFinal, seq)
}

// RespondReliable sends one reliable 101..199 and waits for PRACK. Only one
// reliable response is outstanding at a time (RFC 3262 §3, Errata 4600-4602).
func (s *DialogServerSession) RespondReliable(ctx context.Context, statusCode int, reason string, body []byte, headers ...sip.Header) error {
	if statusCode < 101 || statusCode > 199 {
		return ErrReliableProvisional
	}
	req := s.responseRequest()
	if !headerHasToken(req.GetHeaders("Supported"), "100rel") && !headerHasToken(req.GetHeaders("Require"), "100rel") {
		return fmt.Errorf("%w: peer does not support 100rel", ErrReliableProvisional)
	}
	s.reliableMu.Lock()
	if s.reliableClosed {
		s.reliableMu.Unlock()
		return context.Canceled
	}
	if s.reliableFinal[req.CSeq().SeqNo] || (req.CSeq().SeqNo == s.InviteRequest.CSeq().SeqNo && s.LoadState() >= sip.DialogStateEstablished) {
		s.reliableMu.Unlock()
		return ErrReliableProvisional
	}
	if s.reliableGate == nil {
		s.reliableGate = make(chan struct{}, 1)
		s.reliableStop = make(chan struct{})
	}
	gate, stop := s.reliableGate, s.reliableStop
	s.reliableMu.Unlock()
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	case <-ctx.Done():
		return ctx.Err()
	case <-stop:
		return context.Canceled
	}
	select {
	case <-stop:
		return context.Canceled
	default:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A queued response belongs to the INVITE exchange that was current when
	// it was requested, not a newer re-INVITE accepted while it waited.
	if current := s.responseRequest(); current.CSeq().SeqNo != req.CSeq().SeqNo {
		return ErrReliableProvisional
	}
	s.reliableMu.Lock()
	if s.reliableFinal[req.CSeq().SeqNo] || s.reliablePending[req.CSeq().SeqNo] != nil {
		s.reliableMu.Unlock()
		return ErrReliableProvisional
	}
	switch s.reliableSequence {
	case 0:
		s.reliableSequence = uint32(rand.IntN(1<<31-1)) + 1
	case 1<<31 - 1:
		s.reliableMu.Unlock()
		return fmt.Errorf("%w: RSeq exhausted", ErrReliableProvisional)
	default:
		s.reliableSequence++
	}
	hasSDP := len(body) > 0
	for _, h := range headers {
		if strings.EqualFold(h.Name(), "Content-Type") && !strings.EqualFold(strings.TrimSpace(strings.SplitN(h.Value(), ";", 2)[0]), "application/sdp") {
			hasSDP = false
		}
	}
	pending := &reliableProvisional{hasSDP: hasSDP, rseq: s.reliableSequence, cseq: req.CSeq().SeqNo, done: make(chan struct{})}
	if s.reliablePending == nil {
		s.reliablePending = make(map[uint32]*reliableProvisional)
	}
	s.reliablePending[pending.cseq] = pending
	s.reliableMu.Unlock()
	res := sip.NewResponseFromRequest(req, statusCode, reason, body)
	for _, h := range headers {
		res.AppendHeader(sip.HeaderClone(h))
	}
	for res.RemoveHeader("RSeq") {
	}
	rseq := sip.RSeqHeader(pending.rseq)
	res.AppendHeader(&rseq)
	if !headerHasToken(res.GetHeaders("Require"), "100rel") {
		res.AppendHeader(sip.NewHeader("Require", "100rel"))
	}
	timers := s.ua.Client.Timers()
	deadline := time.NewTimer(64 * timers.T1)
	defer deadline.Stop()
	if err := s.writeProvisional(res, pending); err != nil {
		s.reliableMu.Lock()
		if s.reliablePending[pending.cseq] == pending {
			delete(s.reliablePending, pending.cseq)
		}
		s.reliableMu.Unlock()
		return err
	}
	interval := timers.T1
	retransmit := time.NewTimer(interval)
	defer retransmit.Stop()
	for {
		select {
		case <-pending.done:
			return pending.result
		case <-ctx.Done():
			return ctx.Err()
		case <-stop:
			select {
			case <-pending.done:
				return pending.result
			default:
				return context.Canceled
			}
		case <-deadline.C:
			return s.timeoutReliable(req, pending)
		case <-retransmit.C:
			if err := s.writeProvisional(res.Clone(), pending); err != nil {
				return err
			}
			// RFC 3262 §3: unlike 2xx, the interval is not capped at T2.
			interval *= 2
			retransmit.Reset(interval)
		}
	}
}

// RFC 3262 §3: reject the INVITE at 64*T1. The server transaction owns
// retransmissions of the 504 and the non-2xx ACK, so do not wait for it.
func (s *DialogServerSession) timeoutReliable(req *sip.Request, p *reliableProvisional) error {
	res := sip.NewResponseFromRequest(req, 504, "Server Time-out", nil)
	s.reliableWriteMu.Lock()
	s.reliableMu.Lock()
	select {
	case <-p.done:
		s.reliableMu.Unlock()
		s.reliableWriteMu.Unlock()
		return p.result
	default:
	}
	timeout := &ReliableTimeoutError{CSeq: p.cseq, RSeq: p.rseq}
	s.markFinal(p.cseq, timeout)
	s.reliableMu.Unlock()
	s.reliableWriteMu.Unlock()
	_, tx, reinvite := s.responseExchange(res)
	if !reinvite {
		if req != s.InviteRequest {
			return timeout
		}
		s.prepareMu.Lock()
		s.InviteResponse = res
		s.prepareMu.Unlock()
	} else {
		defer s.clearExchange(p.cseq)
	}
	return errors.Join(timeout, s.RespondRequest(req, tx, res))
}

// ReadPrack matches the complete RAck triple on this dialog (RFC 3262 §3).
func (s *DialogServerSession) ReadPrack(req *sip.Request, tx sip.ServerTransaction) error {
	id, err := sip.DialogIDFromRequestUAS(req)
	if req.Method != sip.PRACK || err != nil || id != s.ID {
		return rejectPrack(req, tx)
	}
	rack := req.RAck()
	if len(req.GetHeaders("RAck")) != 1 || rack == nil || rack.Validate() != nil {
		return rejectPrack(req, tx)
	}
	s.reliableMu.Lock()
	p := s.reliablePending[rack.CSeq]
	matched := p != nil && rack.RSeq == p.rseq && rack.Method == sip.INVITE
	s.reliableMu.Unlock()
	if !matched {
		return rejectPrack(req, tx)
	}
	if err := s.ReadRequest(req, tx); err != nil {
		return err
	}
	s.reliableMu.Lock()
	if s.reliablePending[rack.CSeq] != p {
		s.reliableMu.Unlock()
		return rejectPrack(req, tx)
	}
	delete(s.reliablePending, rack.CSeq)
	p.complete(nil)
	s.reliableMu.Unlock()
	res := sip.NewResponseFromRequest(req, 200, "OK", nil)
	res.AppendHeader(s.RecvInfo())
	if err := tx.Respond(res); err != nil {
		return err
	}
	s.ReadRecvInfo(req.GetHeaders("Recv-Info"))
	return nil
}
func rejectPrack(req *sip.Request, tx sip.ServerTransaction) error {
	return errors.Join(ErrReliableProvisional, tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil)))
}
func (s *DialogServerCache) ReadPrack(req *sip.Request, tx sip.ServerTransaction) error {
	session, err := s.MatchDialogRequest(req)
	if err != nil {
		return rejectPrack(req, tx)
	}
	return session.ReadPrack(req, tx)
}

// Prack suppresses duplicate (DialogID,CSeq,RSeq) responses and acknowledges
// strictly consecutive RSeqs (RFC 3262 §4, Errata 315,4603,4604). Ignored
// duplicates and out-of-order responses return (nil,nil).
func (s *DialogClientSession) Prack(ctx context.Context, res *sip.Response, body []byte, headers ...sip.Header) (*sip.Response, error) {
	return s.prack(ctx, res, body, func() {}, headers...)
}

// prackGroup runs the automatic PRACKs of one INVITE attempt. Each belongs to
// one early dialog, so neither its failure nor its silence may hold or end the
// INVITE that another branch can still answer (RFC 3261 §13.2.2.4).
type prackGroup struct {
	ctx    context.Context
	cancel context.CancelFunc
	slots  chan struct{}
	wg     sync.WaitGroup
}

func newPrackGroup(ctx context.Context) *prackGroup {
	g := &prackGroup{slots: make(chan struct{}, 64)}
	g.ctx, g.cancel = context.WithCancel(ctx)
	return g
}

// send returns once the PRACK is on the wire. With every slot taken, the
// callee's own retransmission of the provisional response retries it.
func (g *prackGroup) send(s *DialogClientSession, res *sip.Response) {
	select {
	case g.slots <- struct{}{}:
	default:
		return
	}
	sent := make(chan struct{})
	onSent := sync.OnceFunc(func() { close(sent) })
	g.wg.Go(func() {
		defer func() { <-g.slots }()
		defer onSent()
		_, _ = s.prack(g.ctx, res, nil, onSent)
	})
	<-sent
}

func (g *prackGroup) stop() {
	g.cancel()
	g.wg.Wait()
}

type prackSequence struct{ invite, rseq uint32 }

func (s *DialogClientSession) prack(ctx context.Context, res *sip.Response, body []byte, onSent func(), headers ...sip.Header) (*sip.Response, error) {
	if res == nil || res.StatusCode < 101 || res.StatusCode > 199 || !headerHasToken(res.GetHeaders("Require"), "100rel") || res.RSeq() == nil || *res.RSeq() == 0 || res.CSeq() == nil || res.CSeq().MethodName != sip.INVITE {
		return nil, ErrReliableProvisional
	}
	id, err := sip.DialogIDFromResponse(res)
	if err != nil {
		return nil, err
	}
	s.pendingMu.Lock()
	currentInvite := s.localInviteCSeq
	s.pendingMu.Unlock()
	if len(res.GetHeaders("RSeq")) != 1 || res.RSeq().Validate() != nil {
		return nil, ErrReliableProvisional
	}
	if res.From() == nil || s.InviteRequest.From() == nil || res.From().Params.GetOr("tag", "") != s.InviteRequest.From().Params.GetOr("tag", "") || res.CallID() == nil || s.InviteRequest.CallID() == nil || res.CallID().Value() != s.InviteRequest.CallID().Value() || (res.CSeq().SeqNo != s.InviteRequest.CSeq().SeqNo && (currentInvite == 0 || res.CSeq().SeqNo != currentInvite)) {
		return nil, ErrReliableProvisional
	}
	// RFC 3262 §§3–4, verified errata 4600, 4603, 4604. Forks
	// sequence their reliable responses and their PRACKs independently.
	if res.CSeq().SeqNo == s.InviteRequest.CSeq().SeqNo && s.recordLeg(res) == nil {
		return nil, ErrReliableProvisional
	}
	seq, n := res.CSeq().SeqNo, uint32(*res.RSeq())
	s.legsMu.Lock()
	// Initial forks must still be retained. An in-dialog re-INVITE
	// cannot create another dialog or a new sequence map per CSeq.
	initial := seq == s.InviteRequest.CSeq().SeqNo
	if s.LoadState() == sip.DialogStateEnded || initial && s.legs[id] == nil || !initial && id != s.ID {
		s.legsMu.Unlock()
		return nil, ErrReliableProvisional
	}
	last, seen := s.prackSequences[id]
	if seen && (seq < last.invite || seq == last.invite && n != last.rseq+1) {
		s.legsMu.Unlock()
		return nil, nil
	}
	if s.prackSequences == nil {
		s.prackSequences = make(map[string]prackSequence)
	}
	s.prackSequences[id] = prackSequence{seq, n} // Remember receipt even if PRACK fails.
	s.legsMu.Unlock()
	req := sip.NewRequest(sip.PRACK, s.InviteRequest.Recipient)
	req.SetBody(body)
	req.AppendHeader(sip.HeaderClone(s.InviteRequest.From()))
	req.AppendHeader(sip.HeaderClone(res.To()))
	req.AppendHeader(sip.HeaderClone(s.InviteRequest.CallID()))
	for _, h := range headers {
		req.AppendHeader(sip.HeaderClone(h))
	}
	for req.RemoveHeader("RAck") {
	}
	req.AppendHeader(&sip.RAckHeader{RSeq: n, CSeq: res.CSeq().SeqNo, Method: sip.INVITE})
	target := s.InviteRequest.Recipient
	if h := res.Contact(); h != nil {
		target = h.Address
	}
	routes := dialogRouteSet(res.GetHeaders("Record-Route"), true)
	response, err := s.doRequest(ctx, req, s.UA.Client, s.auth, true, s.UA.GlareRetryScale, func(ctx context.Context, req *sip.Request, challenge *sip.Response) (sip.ClientTransaction, error) {
		defer onSent()
		return s.transactionRequest(ctx, req, challenge, func(r *sip.Request) { applyDialogRoute(r, target, routes) })
	}, s.buildDialogACK)
	if err != nil {
		return response, err
	}
	if !response.IsSuccess() {
		return response, &ErrDialogResponse{Res: response}
	}
	s.ReadRecvInfo(response.GetHeaders("Recv-Info"))
	return response, nil
}

func (s *DialogServerSession) stopReliable() {
	s.reliableMu.Lock()
	defer s.reliableMu.Unlock()
	if !s.reliableClosed {
		s.reliableClosed = true
		for _, p := range s.reliablePending {
			p.complete(context.Canceled)
		}
		if s.reliableStop != nil {
			close(s.reliableStop)
		}
	}
}
