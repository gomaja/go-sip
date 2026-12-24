package gosip

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-sip/sip"
)

// DialogLeg is a snapshot of an early or confirmed dialog (RFC 3261 §12.1.2).
type DialogLeg struct {
	ID           string
	Response     *sip.Response
	RemoteTarget sip.Uri
	RouteSet     []sip.Uri
	ACK          *sip.Request
	Confirmed    bool
	Cleaned      bool
}

// legsMu protects early sequencing, promotion and snapshots. Once accepted,
// the target and routes for the original ACK never change.
type clientLeg struct {
	id       string
	localSeq uint32
	target   sip.Uri
	routes   []sip.Uri
	response *sip.Response
	ack      *sip.Request
	session  *DialogClientSession
	end      sync.Once
	cleaned  bool
}

func (s *DialogClientSession) maxLegs() int {
	if s.forkPolicy.MaxLegs > 0 {
		return s.forkPolicy.MaxLegs
	}
	return 16
}

// Called with prepareMu held. A PRACK or early UPDATE advances only its
// own leg. Promotion transfers that sequence to the confirmed session.
func (s *DialogClientSession) nextLocalSeq(req *sip.Request) uint32 {
	if s.ID == "" && req != s.InviteRequest {
		if id, err := sip.DialogIDFromRequestUAS(req); err == nil {
			s.legsMu.Lock()
			defer s.legsMu.Unlock()
			if leg := s.legs[id]; leg != nil {
				leg.localSeq++
				return leg.localSeq
			}
		}
	}
	return s.lastCSeqNo.Add(1)
}

// RFC 3261 §§12.1.2, 13.2.2.4 and verified erratum 4084: recompute the
// route set on confirmation. A retransmission must not replace the ACK.
func (s *DialogClientSession) recordLeg(r *sip.Response) *clientLeg {
	id, err := sip.DialogIDFromResponse(r)
	if err != nil {
		return nil
	}
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	ended := s.LoadState() == sip.DialogStateEnded
	if ended && r.IsProvisional() {
		return nil
	}
	if !ended && s.legs == nil {
		s.legs = make(map[string]*clientLeg)
	}
	leg := s.legs[id]
	if leg != nil && leg.response.IsSuccess() {
		return leg
	}
	if leg == nil {
		if len(s.legs) >= s.maxLegs() && r.IsProvisional() {
			return nil
		}
		leg = &clientLeg{id: id, localSeq: s.InviteRequest.CSeq().SeqNo}
		if !ended && len(s.legs) < s.maxLegs() {
			s.legs[id] = leg
		}
	}
	leg.response = r.Clone()
	leg.target = *s.InviteRequest.Recipient.Clone()
	if h := r.Contact(); h != nil {
		leg.target = *h.Address.Clone()
	}
	leg.routes = dialogRouteSet(r.GetHeaders("Record-Route"), true)
	if r.IsProvisional() && s.cache != nil && s.LoadState() != sip.DialogStateEnded {
		s.cache.dialogs.Store(id, s)
	}
	return leg
}

// isEarlyLeg reports whether the peer's request belongs to a branch of an
// INVITE that no 2xx has answered yet.
func (s *DialogClientSession) isEarlyLeg(req *sip.Request) bool {
	id, err := sip.DialogIDFromRequestUAC(req)
	if err != nil {
		return false
	}
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	return s.legs[id] != nil
}

func (s *DialogClientSession) selectPrimary(leg *clientLeg, r *sip.Response) {
	s.prepareMu.Lock()
	defer s.prepareMu.Unlock()
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	if s.LoadState() == sip.DialogStateEnded {
		return
	}
	// Even a full set of provisional dialogs cannot displace the first 2xx.
	if s.legs[leg.id] == nil {
		for id := range s.legs {
			if s.cache != nil {
				s.cache.dialogs.CompareAndDelete(id, s)
			}
			delete(s.legs, id)
			delete(s.prackSequences, id)
			break
		}
		s.legs[leg.id] = leg
	}
	s.ID, s.InviteResponse = leg.id, r
	s.lastCSeqNo.Store(leg.localSeq)
	// RFC 3261 §12.1.2: target and remote sequence are per dialog, so
	// nothing learned from another early leg survives promotion.
	s.targetMu.Lock()
	s.remoteTarget = nil
	s.targetMu.Unlock()
	s.remoteCSeqNo.Store(0)
	if s.cache != nil && s.LoadState() != sip.DialogStateEnded {
		for id := range s.legs {
			if id != leg.id {
				s.cache.dialogs.CompareAndDelete(id, s)
			}
		}
		s.cache.dialogs.Store(leg.id, s)
	}
}

// Leg returns the confirmed session for a retained fork. Each kept session
// has its own request sequence, context, timer and BYE lifecycle.
func (s *DialogClientSession) Leg(id string) *DialogClientSession {
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	if leg := s.legs[id]; leg != nil {
		if id == s.ID {
			return s
		}
		return leg.session
	}
	return nil
}

func (s *DialogClientSession) Legs() []DialogLeg {
	s.legsMu.Lock()
	defer s.legsMu.Unlock()
	out := make([]DialogLeg, 0, len(s.legs))
	for _, leg := range s.legs {
		snap := DialogLeg{ID: leg.id, Response: leg.response.Clone(), RemoteTarget: *leg.target.Clone(), Confirmed: leg.response.IsSuccess(), Cleaned: leg.cleaned}
		for _, route := range leg.routes {
			snap.RouteSet = append(snap.RouteSet, *route.Clone())
		}
		if leg.ack != nil {
			snap.ACK = leg.ack.Clone()
		}
		out = append(out, snap)
	}
	return out
}

// RFC 3261 §13.2.2.4, RFC 6026 §8.4 (verified erratum 2539). Timer M
// outlives the primary dialog. Use one bounded queue and one ACK writer
// for this INVITE, independent of the application's call context.
func (s *DialogClientSession) installForkHandler(tx sip.ClientTransaction, primary string) {
	ctx, cancel := context.WithTimeout(context.Background(), 64*s.UA.Client.Timers().T1)
	replay := make(map[string]*sip.Request)
	s.legsMu.Lock()
	if s.LoadState() != sip.DialogStateEnded {
		s.forkReplay = replay
	}
	s.legsMu.Unlock()
	context.AfterFunc(ctx, func() {
		s.legsMu.Lock()
		clear(replay)
		s.forkReplay = nil
		s.legsMu.Unlock()
	})
	var start sync.Once
	queue := make(chan *sip.Response, 16)
	if !tx.OnRetransmission(func(r *sip.Response) {
		if r == nil || !r.IsSuccess() || ctx.Err() != nil {
			return
		}
		start.Do(func() {
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case res := <-queue:
						if ctx.Err() != nil {
							return
						}
						id, err := sip.DialogIDFromResponse(res)
						if err != nil {
							continue
						}
						s.legsMu.Lock()
						ack := replay[id]
						s.legsMu.Unlock()
						if ack != nil {
							_ = s.UA.Client.WriteRequest(ack.Clone(), s.requestValidate)
							continue
						}
						s.handleFork(ctx, res, primary, true, replay)
					}
				}
			}()
		})
		select {
		case queue <- r.Clone():
		case <-ctx.Done():
		}
	}) {
		cancel()
		return
	}
	if !tx.OnTerminate(func(string, error) { cancel() }) {
		cancel()
	}
}

func (s *DialogClientSession) cleanupLeg(ctx context.Context, r *sip.Response) {
	s.handleFork(ctx, r, "", false, nil)
}

// Run application code outside the dialog locks. A panic must not stop
// the ACK worker or expose application data in the transport log.
func (p ForkPolicy) loserAnswer(r *sip.Response) (string, []byte) {
	if p.LoserACK == nil {
		return "", nil
	}
	offer := r.Clone()
	defer func() { _ = recover() }()
	return p.LoserACK(offer)
}

func (s *DialogClientSession) offeredSDP(r *sip.Response) bool {
	h := r.GetHeader("Content-Type")
	if len(s.InviteRequest.Body()) != 0 || len(r.Body()) == 0 || h == nil {
		return false
	}
	mediaType, _, _ := strings.Cut(h.Value(), ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), "application/sdp")
}

// RFC 6337 §5.2.4, RFC 3264 §6 and RFC 9143 §7.3.3: decline every
// stream in order. Never copy the winning leg's answer, peer addresses,
// attributes or BUNDLE group into an unrelated dialog.
func rejectSDPOffer(offer []byte) []byte {
	timing := "0 0"
	var media strings.Builder
	for line := range strings.Lines(string(offer)) {
		switch {
		case strings.HasPrefix(line, "t="):
			if fields := strings.Fields(line[2:]); len(fields) == 2 {
				timing = strings.Join(fields, " ")
			}
		case strings.HasPrefix(line, "m="):
			if fields := strings.Fields(line[2:]); len(fields) >= 4 {
				fmt.Fprintf(&media, "m=%s 0 %s %s\r\n", fields[0], fields[2], fields[3])
			}
		}
	}
	id := strconv.FormatInt(time.Now().UnixNano(), 10)
	return []byte("v=0\r\no=- " + id + " 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=" + timing + "\r\n" + media.String())
}

func (s *DialogClientSession) unwantedACK(r *sip.Response) *sip.Request {
	var contentType string
	var body []byte
	if len(s.InviteRequest.Body()) == 0 {
		contentType, body = s.forkPolicy.loserAnswer(r)
		if len(body) == 0 && s.offeredSDP(r) {
			contentType, body = "application/sdp", rejectSDPOffer(r.Body())
		}
	}
	ack := newAckRequestUAC(s.InviteRequest, r, body)
	if contentType != "" {
		ack.AppendHeader(sip.NewHeader("Content-Type", contentType))
	}
	return ack
}

func (s *DialogClientSession) handleFork(ctx context.Context, r *sip.Response, primary string, async bool, replay map[string]*sip.Request) {
	leg := s.recordLeg(r)
	if leg == nil {
		return
	}
	s.legsMu.Lock()
	retained := s.legs[leg.id] == leg
	ack, localSeq := leg.ack, leg.localSeq
	s.legsMu.Unlock()
	winner := leg.id == primary
	keep := winner || (primary != "" && s.forkPolicy.KeepAll && retained && !s.offeredSDP(leg.response))
	if winner && ack == nil && len(s.InviteRequest.Body()) == 0 {
		// RFC 3261 §13.2.2.4: only the application can answer this offer.
		return
	}
	started := false
	if !keep && async {
		// A loser needs a slot before its ACK. Without one its 2xx is left
		// unacknowledged and the callee's own retransmission retries it.
		select {
		case s.loserSlots <- struct{}{}:
		default:
			return
		}
		defer func() {
			if !started {
				<-s.loserSlots
			}
		}()
	}
	if ack == nil {
		var built *sip.Request
		if keep {
			built = newAckRequestUAC(s.InviteRequest, leg.response, nil)
		} else {
			built = s.unwantedACK(leg.response)
		}
		applyDialogRoute(built, leg.target, leg.routes)
		inheritDialogTransport(built, s.InviteRequest)
		if err := s.requestValidate(s.UA.Client, built); err != nil {
			return
		}
		s.legsMu.Lock()
		if leg.ack == nil {
			leg.ack = built
		}
		ack = leg.ack
		s.legsMu.Unlock()
	}
	if err := s.UA.Client.WriteRequest(ack.Clone(), s.requestValidate); err != nil {
		if winner {
			s.finish(err)
		}
		return
	}
	if replay != nil && !retained && ctx.Err() == nil {
		s.legsMu.Lock()
		if ctx.Err() == nil && len(replay) < s.maxLegs() {
			replay[leg.id] = ack.Clone()
		}
		s.legsMu.Unlock()
	}
	if winner {
		return
	}
	leg.end.Do(func() {
		other := &DialogClientSession{
			Dialog: Dialog{ID: leg.id, InviteRequest: s.InviteRequest.Clone(), InviteResponse: leg.response.Clone()},
			UA:     s.UA, auth: s.auth, cache: s.cache,
		}
		other.Init()
		other.lastCSeqNo.Store(localSeq)
		other.SetInfoPackages(s.UA.InfoPackages)
		other.ReadRecvInfo(leg.response.GetHeaders("Recv-Info"))
		other.setState(sip.DialogStateConfirmed)
		if retained {
			s.legsMu.Lock()
			leg.session = other
			leg.cleaned = !keep
			if s.cache != nil && s.legs[leg.id] == leg && s.LoadState() != sip.DialogStateEnded {
				s.cache.dialogs.Store(leg.id, other)
			}
			s.legsMu.Unlock()
		}
		if keep {
			return
		}
		end := func() {
			err := other.Bye(ctx)
			other.finish(err)
		}
		if !async {
			end()
			return
		}
		started = true
		go func() {
			end()
			// The BYE transaction absorbs retransmissions for Timer K.
			time.AfterFunc(s.UA.Client.Timers().T4, func() { <-s.loserSlots })
		}()
	})
}
