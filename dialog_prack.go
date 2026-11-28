package gosip

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/gomaja/go-sip/sip"
)

var ErrReliableProvisional = errors.New("invalid reliable provisional response")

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
	rseq, cseq   uint32
	hasSDP       bool
	acknowledged chan struct{}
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
	if s.reliableFinal[req.CSeq().SeqNo] {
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
	pending := &reliableProvisional{hasSDP: hasSDP, rseq: s.reliableSequence, cseq: req.CSeq().SeqNo, acknowledged: make(chan struct{})}
	s.reliablePending = pending
	s.reliableMu.Unlock()
	defer func() {
		s.reliableMu.Lock()
		if s.reliablePending == pending {
			s.reliablePending = nil
		}
		s.reliableMu.Unlock()
	}()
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
	if err := s.WriteResponse(res); err != nil {
		return err
	}
	interval := timers.T1
	retransmit := time.NewTimer(interval)
	defer retransmit.Stop()
	for {
		select {
		case <-pending.acknowledged:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-stop:
			return context.Canceled
		case <-s.Context().Done():
			return context.Cause(s.Context())
		case <-deadline.C:
			return fmt.Errorf("%w: PRACK timeout", ErrReliableProvisional)
		case <-retransmit.C:
			select {
			case <-pending.acknowledged:
				return nil
			default:
			}
			if err := s.WriteResponse(res.Clone()); err != nil {
				select {
				case <-pending.acknowledged:
					return nil
				default:
					return err
				}
			}
			interval = min(2*interval, timers.T2)
			retransmit.Reset(interval)
		}
	}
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
	p := s.reliablePending
	matched := !s.reliableClosed && p != nil && rack.RSeq == p.rseq && rack.CSeq == p.cseq && rack.Method == sip.INVITE
	s.reliableMu.Unlock()
	if !matched {
		return rejectPrack(req, tx)
	}
	if err := s.ReadRequest(req, tx); err != nil {
		return err
	}
	s.reliableMu.Lock()
	if s.reliablePending != p {
		s.reliableMu.Unlock()
		return rejectPrack(req, tx)
	}
	s.reliablePending = nil
	close(p.acknowledged)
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
	key := fmt.Sprintf("%s/%d", id, res.CSeq().SeqNo)
	s.prackMu.Lock()
	defer s.prackMu.Unlock()
	n := uint32(*res.RSeq())
	last, seen := s.prackSequences[key]
	if seen && (n <= last || n != last+1) {
		return nil, nil
	}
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
	if s.prackSequences == nil {
		s.prackSequences = make(map[string]uint32)
	}
	s.prackSequences[key] = n // RFC 3262 §4: receipt is remembered even if PRACK fails.
	response, err := s.Do(ctx, req, func(r *sip.Request) { applyDialogRoute(r, target, routes) })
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
		if s.reliableStop != nil {
			close(s.reliableStop)
		}
	}
}
