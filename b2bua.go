package gosip

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-sip/sip"
)

// B2BUA owns independent UAS and UAC dialogs. Route chooses the outbound peer;
// Contact is the address peers use to reach either dialog leg. Configure before Register.
type B2BUA struct {
	Server  *Server
	Client  *Client
	Contact sip.ContactHeader
	Route   ProxyRoute
	mu      sync.RWMutex
	calls   map[string]*B2BUACall
}

// B2BUACall exposes the two independently sequenced legs of one bridged call.
// LegB becomes available after the outbound INVITE is created. Applications
// should inspect established calls through FindCall after receiving a dialog response.
type bridgeACKKey struct {
	fromA    bool
	sequence uint32
}

type B2BUACall struct {
	LegA              *DialogServerSession
	LegB              *DialogClientSession
	mu                sync.Mutex
	ackWaiters        map[uint32]chan struct{}
	pendingACKs       map[bridgeACKKey]func(context.Context, *sip.Request) error
	initialAckPending bool
	cancel            context.CancelFunc
	closeOnce         sync.Once
	bridge            *B2BUA
}

func NewB2BUA(server *Server, client *Client, contact sip.ContactHeader, route ProxyRoute) (*B2BUA, error) {
	if server == nil || client == nil || route == nil || contact.Address.Host == "" {
		return nil, errors.New("B2BUA requires server, client, contact and route")
	}
	return &B2BUA{Server: server, Client: client, Contact: contact, Route: route, calls: make(map[string]*B2BUACall)}, nil
}

// Register handles dialog methods in both directions; unrelated methods keep
// their existing server handlers. No inbound identity or routing headers cross legs.
func (b *B2BUA) Register() {
	for _, method := range []sip.RequestMethod{sip.INVITE, sip.ACK, sip.BYE, sip.INFO, sip.UPDATE} {
		b.Server.OnRequest(method, b.HandleRequest)
	}
}

func (b *B2BUA) FindCall(req *sip.Request) (*B2BUACall, bool) {
	a, ae := sip.DialogIDFromRequestUAS(req)
	z, ze := sip.DialogIDFromRequestUAC(req)
	b.mu.RLock()
	defer b.mu.RUnlock()
	if ae == nil {
		if call := b.calls[a]; call != nil {
			return call, true
		}
	}
	if ze == nil {
		if call := b.calls[z]; call != nil {
			return call, false
		}
	}
	return nil, false
}

func (c *B2BUACall) close() {
	c.closeOnce.Do(func() {
		c.cancel()
		c.LegA.finish(context.Canceled)
		if c.LegB != nil {
			c.LegB.finish(context.Canceled)
		}
		c.bridge.mu.Lock()
		for id, call := range c.bridge.calls {
			if call == c {
				delete(c.bridge.calls, id)
			}
		}
		c.bridge.mu.Unlock()
	})
}

// HandleRequest creates a new call or dispatches a request by its complete
// dialog identity (RFC 3261 §§12–15). Unknown dialogs receive 481.
func (b *B2BUA) HandleRequest(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
	if tx == nil || req.IsAck() {
		return b.handleRequest(ctx, req, tx)
	}
	upstream := &bridgeTransaction{ServerTransaction: tx}
	err := b.handleRequest(ctx, req, upstream)
	if err == nil || upstream.final.Load() || errors.Is(tx.Err(), sip.ErrTransactionCanceled) {
		return err
	}
	// RFC 3261 §§9.2, 21.4.1, 21.5.3. Failures before a final
	// must also answer when the bridge is used directly as a handler.
	code, reason := 502, "Bad Gateway"
	switch {
	case errors.Is(err, ErrDialogInviteNoContact), errors.Is(err, ErrDialogInvalidCseq):
		code, reason = 400, "Bad Request"
	case req.IsInvite() && (errors.Is(err, context.Canceled) || errors.Is(err, sip.ErrTransactionCanceled)):
		code, reason = 487, "Request Terminated"
	}
	return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, code, reason, nil)))
}

// Dialog operations can return an error after answering (for example
// a rejected session refresh or a failed BYE on the opposite leg).
type bridgeTransaction struct {
	sip.ServerTransaction
	final atomic.Bool
}

func (tx *bridgeTransaction) Respond(res *sip.Response) error {
	err := tx.ServerTransaction.Respond(res)
	if err == nil && !res.IsProvisional() {
		tx.final.Store(true)
	}
	return err
}

func (b *B2BUA) handleRequest(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
	if req.IsInvite() && (req.To() == nil || !req.To().Params.Has("tag")) {
		return b.invite(ctx, req, tx)
	}
	call, fromA := b.FindCall(req)
	if call == nil {
		if tx == nil || req.IsAck() {
			return ErrDialogDoesNotExists
		}
		return tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil))
	}
	if req.IsAck() {
		if req.CSeq() == nil {
			return ErrDialogInvalidCseq
		}
		call.mu.Lock()
		key := bridgeACKKey{fromA: fromA, sequence: req.CSeq().SeqNo}
		pendingACK := call.pendingACKs[key]
		call.mu.Unlock()
		if pendingACK != nil {
			if e := pendingACK(ctx, req); e != nil {
				call.close()
				return e
			}
		}
		if fromA {
			call.mu.Lock()
			pending := call.initialAckPending && req.CSeq().SeqNo == call.LegA.InviteRequest.CSeq().SeqNo
			if pending {
				call.initialAckPending = false
			}
			call.mu.Unlock()
			if pending {
				ack := newAckRequestUAC(call.LegB.InviteRequest, call.LegB.InviteResponse, append([]byte(nil), req.Body()...))
				copyBridgeHeaders(req, ack)
				if e := call.LegB.WriteAck(ctx, ack); e != nil {
					call.close()
					return e
				}
			}
			return call.LegA.ReadAck(req, tx)
		}
		call.mu.Lock()
		ch := call.ackWaiters[req.CSeq().SeqNo]
		if ch != nil {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
		call.mu.Unlock()
		return nil
	}
	return call.forward(ctx, req, tx, fromA)
}

func (b *B2BUA) invite(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
	if tx == nil {
		return errors.New("B2BUA INVITE requires server transaction")
	}
	// RFC 3262 §3, RFC 3261 §8.2.2.3: PRACK is not bridged, so an INVITE
	// that requires reliable provisional responses is refused.
	if headerHasToken(req.GetHeaders("Require"), "100rel") {
		res := sip.NewResponseFromRequest(req, 420, "Bad Extension", nil)
		res.AppendHeader(sip.NewHeader("Unsupported", "100rel"))
		return tx.Respond(res)
	}
	target, err := b.Route(ctx, req)
	if err != nil {
		return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, 502, "Bad Gateway", nil)))
	}
	ua := &DialogUA{Client: b.Client, ContactHDR: b.Contact}
	a, err := ua.ReadInvite(req, tx)
	if err != nil {
		return err
	}
	callCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	call := &B2BUACall{LegA: a, cancel: cancel, bridge: b, ackWaiters: make(map[uint32]chan struct{})}
	// Cancel the outbound INVITE if Leg A cancels before its final response.
	stop := context.AfterFunc(a.Context(), cancel)
	defer stop()
	outbound := sip.NewRequest(sip.INVITE, target)
	outbound.SetBody(append([]byte(nil), req.Body()...))
	copyBridgeHeaders(req, outbound)
	leg, err := ua.WriteInvite(callCtx, outbound)
	if err != nil {
		call.close()
		return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, 502, "Bad Gateway", nil)))
	}
	call.LegB = leg
	b.mu.Lock()
	b.calls[a.ID] = call
	b.mu.Unlock()
	// Initial handler cancellation (shutdown/transaction cancellation) applies
	// during setup only; established call lifetime is independent of its INVITE.
	stopSetup := context.AfterFunc(ctx, cancel)
	err = leg.WaitAnswer(callCtx, AnswerOptions{OnResponse: func(res *sip.Response) error {
		if res.StatusCode > 100 && res.IsProvisional() {
			// Publish the early dialog before the UAS exposes it to either peer.
			if id, e := sip.DialogIDFromResponse(res); e == nil {
				b.mu.Lock()
				b.calls[id] = call
				b.mu.Unlock()
			}
			leg.prepareMu.Lock()
			leg.InviteResponse = res
			leg.prepareMu.Unlock()
			if e := a.Respond(res.StatusCode, res.Reason, res.Body(), bridgeResponseHeaders(res)...); e != nil {
				// Let WaitAnswer's cancellation path send CANCEL and absorb a
				// racing successful final response instead of abandoning it.
				cancel()
			}
		}
		return nil
	}})
	stopSetup()
	if err != nil {
		var rejected *ErrDialogResponse
		if errors.As(err, &rejected) {
			err = errors.Join(err, a.Respond(rejected.Res.StatusCode, rejected.Res.Reason, rejected.Res.Body(), bridgeResponseHeaders(rejected.Res)...))
		} else if callCtx.Err() == nil {
			err = errors.Join(err, a.Respond(502, "Bad Gateway", nil))
		}
		call.close()
		return err
	}
	// An offer in the final response needs the answer from Leg A's ACK
	// (RFC 3261 §13.2.1). Other calls can acknowledge Leg B immediately.
	if len(req.Body()) == 0 && len(leg.InviteResponse.Body()) > 0 {
		call.mu.Lock()
		call.initialAckPending = true
		call.mu.Unlock()
	} else if err = leg.Ack(callCtx); err != nil {
		call.close()
		return err
	}
	// RFC 3261 §13.2.2.4: a later BYE on an unselected early
	// branch must never be bridged to the caller.
	b.mu.Lock()
	for id, registered := range b.calls {
		if registered == call && id != a.ID && id != leg.ID {
			delete(b.calls, id)
		}
	}
	b.calls[leg.ID] = call
	b.mu.Unlock()
	res := leg.InviteResponse
	if err = a.Respond(res.StatusCode, res.Reason, res.Body(), bridgeResponseHeaders(res)...); err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 64*b.Client.Timers().T1)
		defer cleanupCancel()
		call.mu.Lock()
		pending := call.initialAckPending
		call.initialAckPending = false
		call.mu.Unlock()
		var ackErr error
		if pending {
			ackErr = leg.Ack(cleanupCtx)
		}
		byeErr := errors.Join(ackErr, leg.Bye(cleanupCtx))
		call.close()
		return errors.Join(err, byeErr)
	}
	return nil
}

// Only end-to-end representation and package fields cross the bridge. Each leg
// independently supplies Contact, Route, identity, Via and sequence headers.
func copyBridgeHeaders(src sip.Message, dst sip.Message) {
	for _, name := range []string{"Content-Type", "Content-Disposition", "Info-Package", "Recv-Info", "Accept"} {
		for _, h := range src.GetHeaders(name) {
			dst.AppendHeader(sip.HeaderClone(h))
		}
	}
}
func bridgeResponseHeaders(res *sip.Response) []sip.Header {
	headers := []sip.Header{}
	for _, name := range []string{"Content-Type", "Content-Disposition", "Info-Package", "Recv-Info", "Accept", "Warning", "Retry-After"} {
		for _, h := range res.GetHeaders(name) {
			headers = append(headers, sip.HeaderClone(h))
		}
	}
	return headers
}

func (c *B2BUACall) forward(ctx context.Context, req *sip.Request, tx sip.ServerTransaction, fromA bool) error {
	if tx == nil {
		return errors.New("B2BUA request requires transaction")
	}
	if req.CSeq() == nil {
		return ErrDialogInvalidCseq
	}
	if req.Method == sip.BYE {
		if !fromA && c.LegB.LoadState() < sip.DialogStateEstablished {
			return c.LegB.ReadBye(req, tx) // one early branch cannot end the call
		}
		var readErr, byeErr error
		if fromA {
			readErr = c.LegA.ReadBye(req, tx)
		} else {
			readErr = c.LegB.ReadBye(req, tx)
		}
		if readErr != nil {
			return readErr
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 64*c.bridge.Client.Timers().T1)
		defer cancel()
		if fromA {
			byeErr = c.LegB.Bye(cleanupCtx)
		} else {
			byeErr = c.LegA.Bye(cleanupCtx)
		}
		c.close()
		return byeErr
	}
	var incoming *Dialog
	if fromA {
		incoming = &c.LegA.Dialog
	} else {
		incoming = &c.LegB.Dialog
	}
	if req.IsInvite() && fromA {
		if err := c.LegA.ReadInvite(req, tx); err != nil {
			return err
		}
	} else {
		if err := incoming.readRefresh(req, tx); err != nil {
			return err
		}
	}
	// Both directions use the same terminal response policy. Relay the
	// failure before removing the call's two lookup keys.
	defer func() {
		endedA, endedB := c.LegA.LoadState() == sip.DialogStateEnded, c.LegB.LoadState() == sip.DialogStateEnded
		if !endedA && !endedB {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 64*c.bridge.Client.Timers().T1)
		defer cancel()
		if !endedA {
			_ = c.LegA.Bye(cleanupCtx)
		} else if !endedB {
			_ = c.LegB.Bye(cleanupCtx)
		}
		c.close()
	}()
	outbound := sip.NewRequest(req.Method, sip.Uri{})
	outbound.SetBody(append([]byte(nil), req.Body()...))
	copyBridgeHeaders(req, outbound)
	if req.IsInvite() {
		return c.forwardInvite(ctx, req, tx, outbound, fromA)
	}
	var response *sip.Response
	var err error
	if fromA {
		response, err = c.LegB.Do(ctx, outbound)
	} else {
		response, err = c.LegA.Do(ctx, outbound)
	}
	if err != nil {
		return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, 502, "Bad Gateway", nil)))
	}
	relayed := sip.NewResponseFromRequest(req, response.StatusCode, response.Reason, response.Body())
	for _, h := range bridgeResponseHeaders(response) {
		relayed.AppendHeader(h)
	}
	if req.Method == sip.UPDATE && response.IsSuccess() {
		relayed.AppendHeader(c.bridge.Contact.Clone())
	}
	return incoming.RespondRequest(req, tx, relayed)
}

// RFC 3261 §13.3.1.4 and RFC 6026 §8.7 apply to an INVITE received
// on either dialog leg, irrespective of which side originally created it.
func (c *B2BUACall) respondClientInvite(ctx context.Context, req *sip.Request, tx sip.ServerTransaction, res *sip.Response) error {
	ack := make(chan struct{}, 1)
	seq := req.CSeq().SeqNo
	c.mu.Lock()
	c.ackWaiters[seq] = ack
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.ackWaiters, seq); c.mu.Unlock() }()
	if err := c.LegB.RespondRequest(req, tx, res); err != nil {
		return err
	}
	timers := c.bridge.Client.Timers()
	interval := timers.T1
	timer := time.NewTimer(interval)
	defer timer.Stop()
	deadline := time.NewTimer(64 * timers.T1)
	defer deadline.Stop()
	for {
		select {
		case <-ack:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("B2BUA re-INVITE ACK timeout")
		case <-timer.C:
			if err := tx.Respond(res); err != nil {
				return err
			}
			interval = min(2*interval, timers.T2)
			timer.Reset(interval)
		}
	}
}

// forwardInvite keeps the final-response ACK exchange on both legs. In
// particular an offer in the 2xx is answered by the opposite ACK's body
// (RFC 3261 §§13.2.1,14). Each transaction still owns its own sequence and routes.
func (c *B2BUACall) forwardInvite(ctx context.Context, incoming *sip.Request, upstream sip.ServerTransaction, outgoing *sip.Request, fromA bool) error {
	var peer *Dialog
	var send func(context.Context, *sip.Request, *sip.Response) (sip.ClientTransaction, error)
	var auth DigestAuth
	var owner bool
	var scale float64
	if fromA {
		peer = &c.LegB.Dialog
		auth = c.LegB.auth
		owner = true
		scale = c.LegB.UA.GlareRetryScale
		send = func(ctx context.Context, r *sip.Request, challenge *sip.Response) (sip.ClientTransaction, error) {
			return c.LegB.transactionRequest(ctx, r, challenge)
		}
	} else {
		peer = &c.LegA.Dialog
		auth = c.LegA.ua.DigestAuth
		scale = c.LegA.ua.GlareRetryScale
		send = func(ctx context.Context, r *sip.Request, challenge *sip.Response) (sip.ClientTransaction, error) {
			return c.LegA.transactionRequest(ctx, r, challenge)
		}
	}
	waitCtx, cancelWait := context.WithCancel(ctx)
	defer cancelWait()
	// RFC 3261 §9.2: an earlier CANCEL may already have ended this exchange.
	if !upstream.OnCancel(func(_ *sip.Request) { cancelWait() }) {
		return errors.Join(sip.ErrTransactionCanceled, upstream.Err())
	}
	ctx = waitCtx
	var challenge *sip.Response
	authAttempts, glareAttempts := 0, 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		downstream, err := send(ctx, outgoing, challenge)
		if err != nil {
			if ctx.Err() != nil {
				return errors.Join(ctx.Err(), err)
			}
			return errors.Join(err, upstream.Respond(sip.NewResponseFromRequest(incoming, 502, "Bad Gateway", nil)))
		}
		final, finalSeen, err := c.waitInviteResponse(ctx, incoming, outgoing, upstream, downstream, fromA)
		peer.finishLocalInvite(outgoing)
		peer.requestResult(outgoing.Method, requestLeg(outgoing), final, err)
		if err != nil {
			if finalSeen {
				downstream.Release()
			} else {
				downstream.Terminate()
			}
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return err
			}
			select {
			case <-upstream.Done():
				return err
			default:
			}
			code, reason := 502, "Bad Gateway"
			if errors.Is(err, sip.ErrTransactionTimeout) {
				code, reason = 408, "Request Timeout"
			}
			failure := sip.NewResponseFromRequest(incoming, code, reason, nil)
			return errors.Join(err, c.respondInviteFinal(ctx, incoming, upstream, failure, fromA))
		}
		// Release keeps Timer D alive to ACK repeated non-2xx finals, even
		// across retries (RFC 3261 §17.1.1.2, RFC 6026 §8.4, Errata 2539).
		if final.StatusCode == 401 || final.StatusCode == 407 {
			downstream.Release()
			if auth.Username == "" || authAttempts >= maxAuthAttempts {
				return c.respondInviteFinal(ctx, incoming, upstream, final, fromA)
			}
			authAttempts++
			challenge = final
			outgoing.RemoveHeader("Via")
			continue
		}
		if final.StatusCode == 491 && glareAttempts < 2 {
			downstream.Release()
			glareAttempts++
			timer := time.NewTimer(GlareRetryDelay(owner, scale))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			outgoing.RemoveHeader("Via")
			continue
		}
		if !final.IsSuccess() {
			downstream.Release()
			return c.respondInviteFinal(ctx, incoming, upstream, final, fromA)
		}
		peer.targetMu.Lock()
		if h := final.Contact(); h != nil {
			peer.remoteTarget = h.Address.Clone()
		}
		if h := outgoing.Contact(); h != nil {
			peer.localTarget = h.Address.Clone()
		}
		peer.targetMu.Unlock()
		peer.ReadRecvInfo(final.GetHeaders("Recv-Info"))
		peer.observeSessionTimerWithContext(ctx, outgoing, final, false)
		pending := c.inviteACKSender(downstream, outgoing, final, fromA)
		key := bridgeACKKey{fromA: fromA, sequence: incoming.CSeq().SeqNo}
		c.mu.Lock()
		if c.pendingACKs == nil {
			c.pendingACKs = make(map[bridgeACKKey]func(context.Context, *sip.Request) error)
		}
		c.pendingACKs[key] = pending
		c.mu.Unlock()
		err = c.respondInviteFinal(ctx, incoming, upstream, final, fromA)
		c.mu.Lock()
		delete(c.pendingACKs, key)
		c.mu.Unlock()
		if err != nil {
			// Even a peer that never ACKs cannot leave the opposite accepted INVITE
			// unacknowledged. Complete its exchange before synchronized teardown.
			_ = pending(context.WithoutCancel(ctx), sip.NewRequest(sip.ACK, sip.Uri{}))
			downstream.Release()
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 64*c.bridge.Client.Timers().T1)
			defer cancel()
			left := c.LegA.Bye(cleanupCtx)
			right := c.LegB.Bye(cleanupCtx)
			c.close()
			return errors.Join(err, left, right)
		}
		downstream.Release()
		return nil
	}
}

// inviteACKSender installs replay before the first write, including when a
// 2xx crosses CANCEL (RFC 6141 §3.8). Keep the fully prepared ACK through
// Timer M (RFC 3261 §13.2.2.4, RFC 6026 §8.4, Errata 2539).
func (c *B2BUACall) inviteACKSender(downstream sip.ClientTransaction, outgoing *sip.Request, final *sip.Response, fromA bool) func(context.Context, *sip.Request) error {
	var client *Client
	var makeACK func(*sip.Request, *sip.Response) *sip.Request
	var writeACK func(*sip.Request, ...DialogRequestOption) error
	if fromA {
		client = c.LegB.UA.Client
		makeACK = c.LegB.buildDialogACK
		writeACK = c.LegB.WriteRequest
	} else {
		client = c.LegA.ua.Client
		makeACK = c.LegA.buildDialogACK
		writeACK = c.LegA.WriteRequest
	}
	var ackMu sync.Mutex
	var template *sip.Request
	downstream.OnRetransmission(func(res *sip.Response) {
		if !res.IsSuccess() {
			return
		}
		ackMu.Lock()
		var replay *sip.Request
		if template != nil {
			replay = template.Clone()
		}
		ackMu.Unlock()
		if replay != nil {
			_ = client.WriteRequest(replay, func(_ *Client, _ *sip.Request) error { return nil })
		}
	})
	return func(_ context.Context, originACK *sip.Request) error {
		ackMu.Lock()
		defer ackMu.Unlock()
		if template != nil {
			return nil
		}
		ack := makeACK(outgoing, final)
		if originACK != nil && len(outgoing.Body()) == 0 && len(final.Body()) > 0 {
			ack.SetBody(append([]byte(nil), originACK.Body()...))
			copyBridgeHeaders(originACK, ack)
		}
		if err := writeACK(ack); err != nil {
			return err
		}
		template = ack.Clone()
		return nil
	}
}

// A canceled exchange can have a final response even when there is no
// response to relay. The caller must retain that transaction for replay.
func (c *B2BUACall) waitInviteResponse(ctx context.Context, req, outgoing *sip.Request, upstream sip.ServerTransaction, downstream sip.ClientTransaction, fromA bool) (final *sip.Response, finalSeen bool, err error) {
	provisional := false
	for {
		if ctx.Err() != nil {
			finalSeen, err = c.cancelInviteBranch(ctx, outgoing, downstream, fromA, provisional)
			return nil, finalSeen, err
		}
		var res *sip.Response
		var ok bool
		select {
		case res, ok = <-downstream.Responses():
		default:
			select {
			case <-ctx.Done():
				continue
			case <-downstream.Done():
				select {
				case res, ok = <-downstream.Responses():
				default:
					return nil, false, errors.Join(errors.New("B2BUA INVITE transaction terminated"), downstream.Err())
				}
			case res, ok = <-downstream.Responses():
			}
		}
		if !ok || res == nil {
			return nil, false, errors.New("B2BUA INVITE response stream closed")
		}
		if !res.IsProvisional() {
			return res, true, nil
		}
		provisional = true
		if res.StatusCode == 100 {
			continue
		}
		relayed := sip.NewResponseFromRequest(req, res.StatusCode, res.Reason, res.Body())
		for _, h := range bridgeResponseHeaders(res) {
			relayed.AppendHeader(h)
		}
		if fromA {
			err = c.LegA.WriteResponse(relayed)
		} else {
			err = upstream.Respond(relayed)
		}
		if err != nil {
			cancelCtx, cancel := context.WithCancel(ctx)
			cancel()
			finalSeen, cancelErr := c.cancelInviteBranch(cancelCtx, outgoing, downstream, fromA, provisional)
			return nil, finalSeen, errors.Join(err, cancelErr)
		}
	}
}

func (c *B2BUACall) respondInviteFinal(ctx context.Context, req *sip.Request, tx sip.ServerTransaction, res *sip.Response, fromA bool) error {
	relayed := sip.NewResponseFromRequest(req, res.StatusCode, res.Reason, res.Body())
	for _, h := range bridgeResponseHeaders(res) {
		relayed.AppendHeader(h)
	}
	if fromA {
		return c.LegA.WriteResponse(relayed)
	}
	if res.IsSuccess() {
		relayed.AppendHeader(c.bridge.Contact.Clone())
		return c.respondClientInvite(ctx, req, tx, relayed)
	}
	return c.LegB.RespondRequest(req, tx, relayed)
}

// RFC 3261 §9.1: an INVITE's CANCEL waits for a provisional response and
// reuses that INVITE's branch, sequence and routes. Cleanup survives cancellation
// of the server handler and is bounded by one absolute 64*T1 deadline.
func (c *B2BUACall) cancelInviteBranch(ctx context.Context, outgoing *sip.Request, downstream sip.ClientTransaction, fromA, provisional bool) (finalSeen bool, err error) {
	outgoing.StopFailover()
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 64*c.bridge.Client.Timers().T1)
	defer cancel()
	client := c.bridge.Client
	var cancelTx sip.ClientTransaction
	defer func() {
		if cancelTx != nil {
			cancelTx.Release() // Keep Timer K for CANCEL (RFC 3261 §17.1.2.2).
		}
	}()
	sendCancel := func() error {
		if cancelTx != nil || !outgoing.CanCancel(provisional) {
			return nil
		}
		var err error
		cancelTx, err = client.TransactionRequest(cleanupCtx, sip.NewCancelRequest(outgoing), func(_ *Client, _ *sip.Request) error { return nil })
		return err
	}
	if err := sendCancel(); err != nil {
		return false, errors.Join(ctx.Err(), err)
	}
	for {
		var res *sip.Response
		var ok bool
		select {
		case res, ok = <-downstream.Responses():
		default:
			select {
			case <-cleanupCtx.Done():
				return false, errors.Join(ctx.Err(), cleanupCtx.Err())
			case <-downstream.Done():
				select {
				case res, ok = <-downstream.Responses():
				default:
					return false, errors.Join(ctx.Err(), downstream.Err())
				}
			case res, ok = <-downstream.Responses():
			}
		}
		if !ok || res == nil {
			return false, errors.Join(ctx.Err(), errors.New("canceled INVITE response stream closed"))
		}
		if res.IsProvisional() {
			provisional = true
			if err := sendCancel(); err != nil {
				return false, errors.Join(ctx.Err(), err)
			}
			continue
		}
		if !res.IsSuccess() {
			return true, ctx.Err()
		}
		// A crossed 2xx must be ACKed even after CANCEL. Complete both dialogs
		// with BYE because the originating transaction already canceled its offer.
		sendACK := c.inviteACKSender(downstream, outgoing, res, fromA)
		ackErr := sendACK(cleanupCtx, nil)
		left := c.LegA.Bye(cleanupCtx)
		right := c.LegB.Bye(cleanupCtx)
		c.close()
		return true, errors.Join(ctx.Err(), ackErr, left, right)
	}
}
