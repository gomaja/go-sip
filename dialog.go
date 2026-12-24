package gosip

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-sip/sip"
)

var (
	ErrDialogOutsideDialog   = errors.New("Call/Transaction Outside Dialog")
	ErrDialogDoesNotExists   = errors.New("Call/Transaction Does Not Exist")
	ErrDialogInviteNoContact = errors.New("no Contact header")
	ErrDialogInvalidCseq     = errors.New("invalid CSEQ number")
)

type ErrDialogResponse struct {
	Res *sip.Response
}

func (e ErrDialogResponse) Error() string {
	return fmt.Sprintf("Invite failed with response: %s", e.Res.StartLine())
}

// dialogMethodWantsDefaultContact reports whether a mid-dialog request should
// receive an automatic Contact header when the caller did not set one.
// Per RFC 3261 Table 2, RFC 3262 §7.1, RFC 3428 §4, and RFC 6086 §4.2.2,
// BYE, CANCEL, MESSAGE, PRACK, INFO, and ACK are not target-refresh requests
// and do not receive a default Contact header.
func dialogMethodWantsDefaultContact(method sip.RequestMethod) bool {
	switch method {
	case sip.BYE, sip.CANCEL, sip.MESSAGE, sip.PRACK, sip.INFO, sip.ACK:
		return false
	default:
		return true
	}
}

type DialogStateFn func(s sip.DialogState)
type Dialog struct {
	ID string

	// InviteRequest is set when dialog is created. It is not thread safe!
	// Use it only as read only and use methods to change headers
	InviteRequest *sip.Request

	// lastCSeqNo is set for every request within dialog except ACK CANCEL
	lastCSeqNo   atomic.Uint32
	remoteCSeqNo atomic.Uint64
	onFinish     func(sip.DialogState)
	hangup       func(leg string, cause error) // finish plus BYE

	// InviteResponse is last response received or sent. It is not thread safe!
	// Use it only as read only and do not change values
	InviteResponse *sip.Response

	state atomic.Int32

	ctx    context.Context
	cancel context.CancelCauseFunc

	onStatePointer  atomic.Pointer[DialogStateFn]
	prepareMu       sync.Mutex
	sendMu          sync.Mutex
	stateMu         sync.Mutex
	watchers        map[chan sip.DialogState]struct{}
	inviteCSeq      atomic.Uint32
	pendingMu       sync.Mutex
	ackSequences    map[uint32]struct{}
	localInvite     bool
	localInviteCSeq uint32
	remoteInvite    bool
	targetMu        sync.Mutex
	remoteTarget    *sip.Uri
	localTarget     *sip.Uri
	infoMu          sync.Mutex
	infoPackages    *InfoPackageRegistry
	remoteInfo      map[string]struct{}
	timerMu         sync.Mutex
	sessionTimer    *SessionTimerController
}

// RFC 3261 §§12.1.2, 12.2.2: an unset sequence is distinct from CSeq 0.
const remoteCSeqSet uint64 = 1 << 32

// Init setups dialog state
func (d *Dialog) Init() {
	d.ctx, d.cancel = context.WithCancelCause(context.Background())
	d.state = atomic.Int32{}
	d.lastCSeqNo = atomic.Uint32{}

	// We may have sequence number initialized
	if cseq := d.InviteRequest.CSeq(); cseq != nil {
		d.lastCSeqNo.Store(cseq.SeqNo)
		d.remoteCSeqNo.Store(remoteCSeqSet | uint64(cseq.SeqNo))
		d.inviteCSeq.Store(cseq.SeqNo)
		d.ackSequences = map[uint32]struct{}{cseq.SeqNo: {}}
	}
	d.onStatePointer = atomic.Pointer[DialogStateFn]{}
}

// OnState registers a compatibility callback retained until termination.
// Prefer WatchState when the observer can finish before the dialog.
func (d *Dialog) OnState(f DialogStateFn) {
	if f == nil {
		return
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if d.LoadState() == sip.DialogStateEnded {
		return
	}
	previous := d.onStatePointer.Load()
	callback := f
	if previous != nil {
		callback = func(state sip.DialogState) { f(state); (*previous)(state) }
	}
	d.onStatePointer.Store(&callback)
}

func (d *Dialog) OnStateReplay(f DialogStateFn) sip.DialogState {
	d.OnState(f)
	state := d.LoadState()
	f(state)
	return state
}

func (d *Dialog) InitWithState(s sip.DialogState) {
	d.Init()
	d.state.Store(int32(s))
}

func (d *Dialog) setState(s sip.DialogState) { d.transition(s, nil) }

// RFC 3261 §§12,15: termination is irreversible, including for delayed ACKs.
func (d *Dialog) transition(s sip.DialogState, cause error) bool {
	d.stateMu.Lock()
	old := sip.DialogState(d.state.Load())
	if old == sip.DialogStateEnded || old == s {
		d.stateMu.Unlock()
		return false
	}
	d.state.Store(int32(s))
	for ch := range d.watchers {
		select {
		case ch <- s:
		default:
		}
		if s == sip.DialogStateEnded {
			close(ch)
			delete(d.watchers, ch)
		}
	}
	callback := d.onStatePointer.Load()
	if s == sip.DialogStateEnded {
		if d.cancel != nil {
			d.cancel(cause)
		}
		d.onStatePointer.Store(nil)
	}
	d.stateMu.Unlock()
	// Transaction cleanup may synchronously re-enter finish via OnTerminate.
	if s == sip.DialogStateEnded {
		d.stopSessionTimer()
		if d.onFinish != nil {
			d.onFinish(old)
		}
	}
	if callback != nil {
		(*callback)(s)
	}
	return true
}

// finish is idempotent. The first terminal transition owns cleanup and the cause.
func (d *Dialog) finish(cause error) bool { return d.transition(sip.DialogStateEnded, cause) }

// WatchState returns future state transitions. The idempotent unsubscribe closes
// the channel; ending the dialog closes every outstanding watch.
func (d *Dialog) WatchState() (<-chan sip.DialogState, func()) {
	ch := make(chan sip.DialogState, 8)
	d.stateMu.Lock()
	if d.LoadState() == sip.DialogStateEnded {
		close(ch)
	} else {
		if d.watchers == nil {
			d.watchers = make(map[chan sip.DialogState]struct{})
		}
		d.watchers[ch] = struct{}{}
	}
	d.stateMu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			d.stateMu.Lock()
			defer d.stateMu.Unlock()
			if _, ok := d.watchers[ch]; ok {
				delete(d.watchers, ch)
				close(ch)
			}
		})
	}
}

// Err returns error that caused dialog termination
func (d *Dialog) err() error {
	return context.Cause(d.Context())
}

func (d *Dialog) LoadState() sip.DialogState {
	return sip.DialogState(d.state.Load())
}

// StateRead is retained for compatibility. Use WatchState to unsubscribe early.
func (d *Dialog) StateRead() <-chan sip.DialogState { ch, _ := d.WatchState(); return ch }

func (d *Dialog) CSEQ() uint32 {
	return d.lastCSeqNo.Load()
}

func (d *Dialog) Context() context.Context {
	return d.ctx
}

// ReadRequest applies RFC 3261 §12.2.2 remote ordering and §14.2 glare.
func (d *Dialog) ReadRequest(req *sip.Request, tx sip.ServerTransaction) error {
	if req.CSeq() == nil {
		return ErrDialogInvalidCseq
	}
	if req.IsAck() || req.IsCancel() {
		return nil
	}
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	if req.IsInvite() && d.localInvite {
		if tx != nil {
			return errors.Join(ErrDialogRequestPending, tx.Respond(sip.NewResponseFromRequest(req, 491, "Request Pending", nil)))
		}
		return ErrDialogRequestPending
	}
	for {
		old := d.remoteCSeqNo.Load()
		if old&remoteCSeqSet != 0 && req.CSeq().SeqNo <= uint32(old) {
			if tx != nil {
				if err := tx.Respond(sip.NewResponseFromRequest(req, 500, "Server Internal Error", nil)); err != nil {
					return errors.Join(ErrDialogInvalidCseq, err)
				}
			}
			return ErrDialogInvalidCseq
		}
		if d.remoteCSeqNo.CompareAndSwap(old, remoteCSeqSet|uint64(req.CSeq().SeqNo)) {
			break
		}
	}
	if req.IsInvite() && d.remoteInvite {
		return rejectOverlappingInvite(req, tx)
	}
	if req.IsInvite() {
		d.remoteInvite = true
		d.inviteCSeq.Store(req.CSeq().SeqNo)
		if d.ackSequences == nil {
			d.ackSequences = make(map[uint32]struct{})
		}
		d.ackSequences[req.CSeq().SeqNo] = struct{}{}
		if tx != nil {
			sequence := req.CSeq().SeqNo
			tx.OnTerminate(func(_ string, _ error) {
				d.pendingMu.Lock()
				if d.inviteCSeq.Load() == sequence {
					d.remoteInvite = false
				}
				// An ACK exchange survives while its INVITE transaction can still receive
				// retransmissions. Keep only the initial sequence beyond that lifetime.
				if d.InviteRequest == nil || d.InviteRequest.CSeq() == nil || sequence != d.InviteRequest.CSeq().SeqNo {
					delete(d.ackSequences, sequence)
				}
				d.pendingMu.Unlock()
			})
		}
	}
	return nil
}

var ErrDialogRequestPending = errors.New("dialog INVITE already pending")

// RFC 3261 §14.2: overlapping incoming INVITEs differ from glare.
func rejectOverlappingInvite(req *sip.Request, tx sip.ServerTransaction) error {
	if tx == nil {
		return ErrDialogRequestPending
	}
	res := sip.NewResponseFromRequest(req, 500, "Server Internal Error", nil)
	res.AppendHeader(sip.NewHeader("Retry-After", strconv.Itoa(rand.IntN(11))))
	return errors.Join(ErrDialogRequestPending, tx.Respond(res))
}

// DialogRequestOption selects the transport or an existing flow for one request.
type DialogRequestOption func(*sip.Request)

func WithDialogTransport(transport string) DialogRequestOption {
	return func(r *sip.Request) { r.SetTransport(transport) }
}
func WithDialogFlow(flow string) DialogRequestOption { return func(r *sip.Request) { r.Flow = flow } }

func dialogRouteSet(headers []sip.Header, reverse bool) []sip.Uri {
	routes := make([]sip.Uri, 0, len(headers))
	for _, header := range headers {
		switch h := header.(type) {
		case *sip.RecordRouteHeader:
			routes = append(routes, *h.Address.Clone())
		case *sip.RouteHeader:
			routes = append(routes, *h.Address.Clone())
		default:
			// Reuse the SIP parser to preserve comma-separated field values and quoted
			// display names rather than splitting URI syntax by hand.
			msg, _, err := sip.NewParser().ParseHeaders([]byte("OPTIONS sip:route SIP/2.0\r\nRecord-Route: "+h.Value()+"\r\nContent-Length: 0\r\n\r\n"), false)
			if err == nil {
				for _, parsed := range msg.GetHeaders("Record-Route") {
					if rr, ok := parsed.(*sip.RecordRouteHeader); ok {
						routes = append(routes, *rr.Address.Clone())
					}
				}
			}
		}
	}
	if reverse {
		for i, j := 0, len(routes)-1; i < j; i, j = i+1, j-1 {
			routes[i], routes[j] = routes[j], routes[i]
		}
	}
	return routes
}

// RFC 3261 §9.1: only a complete CANCEL can bypass dialog construction
// and retain its INVITE's routing across a target refresh.
func preparedCancel(req *sip.Request) bool {
	return req.IsCancel() && req.Via() != nil && req.From() != nil &&
		req.To() != nil && req.CallID() != nil && req.CSeq() != nil
}

// Resolve the current next hop, including after a target refresh (RFC 3261
// §12.2.1.1, RFC 6141 §§4.6–4.7). A bound flow already has a transport
// (RFC 5626 §4.3).
func inheritDialogTransport(req, invite *sip.Request) {
	hop := req.NextHop()
	if hop.IsEncrypted() || hop.UriParams.Has("transport") {
		return
	}
	if req.Flow != "" {
		req.SetTransport(invite.Transport())
		return
	}
	if req.Route() != nil {
		return
	}
	// RFC 3263 §§4–4.1: a domain without a port can discover its own
	// transport. Preserve direct-peer compatibility where NAPTR cannot
	// apply, including an explicit destination supplied by RewriteContact.
	host := hop.UriParams.GetOr("maddr", hop.Host)
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err == nil || hop.Port > 0 || req.MessageData.Destination() != "" {
		req.SetTransport(invite.Transport())
	}
}

func (d *Dialog) applyRequestOptions(req *sip.Request, options []DialogRequestOption) {
	for _, option := range options {
		option(req)
	}
	// WithDialogFlow can select a flow after the route set was built.
	if req.Flow != "" && req.MessageData.Transport() == "" {
		inheritDialogTransport(req, d.InviteRequest)
	}
}

func applyDialogRoute(req *sip.Request, target sip.Uri, routes []sip.Uri) {
	var hop sip.Uri
	req.Recipient, routes, hop = sip.PlanRoute(target, routes)
	req.SetNextHop(hop)
	for req.RemoveHeader("Route") {
	}
	for _, uri := range routes {
		req.AppendHeader(&sip.RouteHeader{Address: uri})
	}
}

// GlareRetryDelay follows RFC 3261 §14.1; scale permits deterministic short tests.
func GlareRetryDelay(owner bool, scale float64) time.Duration {
	if scale <= 0 {
		scale = 1
	}
	steps := rand.IntN(201)
	if owner {
		steps = 210 + rand.IntN(191)
	}
	return time.Duration(float64(time.Duration(steps)*10*time.Millisecond) * scale)
}

func (d *Dialog) beginLocalInvite(req *sip.Request) error {
	if !req.IsInvite() || req == d.InviteRequest {
		return nil
	}
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	if d.localInvite || d.remoteInvite {
		return ErrDialogRequestPending
	}
	d.localInvite = true
	return nil
}
func (d *Dialog) finishLocalInvite(req *sip.Request) {
	if !req.IsInvite() || req == d.InviteRequest {
		return
	}
	d.pendingMu.Lock()
	if req.CSeq() == nil || d.localInviteCSeq == 0 || d.localInviteCSeq == req.CSeq().SeqNo {
		d.localInvite = false
		d.localInviteCSeq = 0
	}
	d.pendingMu.Unlock()
}
func (d *Dialog) ownLocalInvite(req *sip.Request) uint32 {
	if !req.IsInvite() || req == d.InviteRequest {
		return 0
	}
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	d.localInviteCSeq = req.CSeq().SeqNo
	return d.localInviteCSeq
}
func (d *Dialog) finishLocalInviteSequence(sequence uint32) {
	if sequence == 0 {
		return
	}
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	if d.localInviteCSeq == sequence {
		d.localInvite = false
		d.localInviteCSeq = 0
	}
}

// RFC 3261 §§12.2.1.2, 14.1, 15.1.1. A BYE ends the session once
// submitted. Authentication retries are part of the same operation.
func (d *Dialog) requestResult(method sip.RequestMethod, leg string, res *sip.Response, err error) {
	switch method {
	case sip.CANCEL, sip.ACK:
		return
	case sip.NOTIFY, sip.SUBSCRIBE:
		// RFC 6665 §4.2.2, RFC 5057 §§5.1-5.2: only the subscription ends.
		return
	}
	if method != sip.BYE && !errors.Is(err, sip.ErrTransactionTimeout) &&
		(res == nil || res.StatusCode != 408 && res.StatusCode != 481) {
		return
	}
	if res != nil && !res.IsSuccess() {
		err = errors.Join(err, &ErrDialogResponse{Res: res})
	}
	if method != sip.BYE && d.hangup != nil {
		d.hangup(leg, err)
		return
	}
	d.finish(err)
}

// requestLeg names the dialog an outgoing request belongs to. Early forks
// share one client session, so the session ID is not enough.
func requestLeg(req *sip.Request) string {
	id, _ := sip.DialogIDFromRequestUAS(req)
	return id
}

func byeResult(res *sip.Response, err error) error {
	if err != nil {
		return err
	}
	if res == nil {
		return sip.ErrTransactionTerminated
	}
	if !res.IsSuccess() {
		return &ErrDialogResponse{Res: res}
	}
	return nil
}

// TransactionRequest exposes the response stream to the application. Observe
// the same terminal outcomes as Do, without consuming the caller's final or
// stopping transaction-owned retransmissions (RFC 3261 §12.2.1.2).
type dialogTransaction struct {
	sip.ClientTransaction
	responses chan *sip.Response
	done      chan struct{}
	stop      chan struct{}
	once      sync.Once
}

func (tx *dialogTransaction) Done() <-chan struct{}           { return tx.done }
func (tx *dialogTransaction) Responses() <-chan *sip.Response { return tx.responses }
func (tx *dialogTransaction) Release() {
	tx.once.Do(func() { close(tx.stop) })
	tx.ClientTransaction.Release()
}
func (tx *dialogTransaction) Terminate() {
	tx.once.Do(func() { close(tx.stop) })
	tx.ClientTransaction.Terminate()
}

func (d *Dialog) observeTransaction(req *sip.Request, tx sip.ClientTransaction) sip.ClientTransaction {
	if req == d.InviteRequest || req.IsCancel() {
		return tx
	}
	method, leg := req.Method, requestLeg(req)
	if method == sip.BYE {
		// RFC 3261 §15.1.1: the BYE is submitted even if the caller
		// releases the transaction without reading its response.
		d.finish(nil)
		return tx
	}
	out := &dialogTransaction{
		ClientTransaction: tx,
		responses:         make(chan *sip.Response),
		done:              make(chan struct{}),
		stop:              make(chan struct{}),
	}
	go out.deliver(d, method, leg)
	return out
}

// Preserve the transaction layer's delivery ordering. In particular TCP
// may complete immediately after handing us a final. Done cannot overtake
// the response, and Release must still unblock an unread delivery.
func (tx *dialogTransaction) deliver(d *Dialog, method sip.RequestMethod, leg string) {
	defer close(tx.done)
	inner := tx.ClientTransaction
	for {
		select {
		case <-tx.stop:
			<-inner.Done()
			return
		case <-inner.Done():
			d.requestResult(method, leg, nil, inner.Err())
			return
		case res, ok := <-inner.Responses():
			if !ok || res == nil {
				d.requestResult(method, leg, nil, inner.Err())
				return
			}
			if !res.IsProvisional() {
				d.requestResult(method, leg, res, nil)
			}
			select {
			case tx.responses <- res:
			case <-tx.stop:
				<-inner.Done()
				return
			}
		}
	}
}

// doRequest authenticates only after route planning and retries 491 according to
// RFC 3261 §14.1. Target refresh commits only on successful final responses
// (RFC 6141 §§3-4); rejected requests cannot replace a remote target.
func (d *Dialog) doRequest(ctx context.Context, req *sip.Request, client *Client, auth DigestAuth, owner bool, scale float64, send func(context.Context, *sip.Request, *sip.Response) (sip.ClientTransaction, error), makeACK func(*sip.Request, *sip.Response) *sip.Request) (response *sip.Response, resultErr error) {
	sent := false
	defer func() {
		if sent {
			cause := resultErr
			if timer, ok := ctx.Value(sessionTimerContextKey{}).(*SessionTimerController); ok && timer.dialog == d && req.Method == sip.BYE {
				cause = errors.Join(ErrSessionExpired, cause)
			}
			d.requestResult(req.Method, requestLeg(req), response, cause)
		}
	}()
	attempts, staleAttempts, glareRetries := 0, 0, 0
	var challenge *sip.Response
	for {
		tx, err := send(ctx, req, challenge)
		if err != nil {
			return nil, err
		}
		if !sent && req.Method == sip.BYE {
			d.stopSessionTimer()
		}
		sent = true
		var res *sip.Response
		for res == nil {
			var r *sip.Response
			var ok bool
			select {
			case <-ctx.Done():
				tx.Terminate()
				d.finishLocalInvite(req)
				return nil, ctx.Err()
			case <-tx.Done():
				// A buffered final may race transaction completion.
				select {
				case r, ok = <-tx.Responses():
				default:
				}
			case r, ok = <-tx.Responses():
			}
			if !ok || r == nil {
				err := tx.Err()
				tx.Terminate()
				d.finishLocalInvite(req)
				return nil, errors.Join(sip.ErrTransactionTerminated, err)
			}
			if !r.IsProvisional() {
				res = r
			}
		}
		if req.IsInvite() && res.IsSuccess() {
			ack := makeACK(req, res)
			validate := func(c *Client, r *sip.Request) error {
				if r.Via() == nil {
					return ClientRequestAddVia(c, r)
				}
				return nil
			}
			if err := client.WriteRequest(ack, validate); err != nil {
				tx.Release()
				d.finishLocalInvite(req)
				return nil, err
			}
			template := ack.Clone()
			tx.OnRetransmission(func(r *sip.Response) {
				if r == nil || !r.IsSuccess() {
					return
				}
				// RFC 3261 §13.2.2.4 requires a dialog identity for ACK replay.
				originalTo, to := res.To(), r.To()
				if originalTo == nil || to == nil {
					return
				}
				replay := template.Clone()
				originalTag, _ := originalTo.Params.Get("tag")
				tag, _ := to.Params.Get("tag")
				if tag != originalTag {
					replay = makeACK(req, r)
				}
				if err := client.WriteRequest(replay, validate); err != nil && tag == originalTag {
					d.finish(err)
				}
			})
		}
		tx.Release()
		d.finishLocalInvite(req)
		if res.StatusCode == 401 || res.StatusCode == 407 {
			if auth.Username == "" {
				return nil, ErrAuthMissingCredentials
			}
			selected, _, err := selectDigestChallenge(res, auth.AllowMD5)
			if err != nil {
				return nil, err
			}
			challenge = res
			if selected.Stale {
				staleAttempts++
				if staleAttempts > 16 {
					return nil, ErrAuthRetriesExhausted
				}
			} else {
				if attempts >= maxAuthAttempts {
					return nil, ErrAuthRetriesExhausted
				}
				attempts++
			}
			req.RemoveHeader("Via")
			continue
		}
		// RFC 3311 §5.3 applies the RFC 3261 §14.1 glare retry procedure
		// to UPDATE as well as re-INVITE. Each retry builds a new CSeq/Via.
		if (req.IsInvite() || req.Method == sip.UPDATE) && res.StatusCode == 491 && glareRetries < 2 {
			glareRetries++
			timer := time.NewTimer(GlareRetryDelay(owner, scale))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			req.RemoveHeader("Via")
			continue
		}
		if res.IsSuccess() && (req.IsInvite() || req.Method == sip.UPDATE || req.Method == sip.INFO || req.Method == sip.PRACK) {
			d.ReadRecvInfo(res.GetHeaders("Recv-Info"))
		}
		if res.IsSuccess() && (req.IsInvite() || req.Method == sip.UPDATE) {
			d.targetMu.Lock()
			if contact := res.Contact(); contact != nil {
				d.remoteTarget = contact.Address.Clone()
			}
			if contact := req.Contact(); contact != nil {
				d.localTarget = contact.Address.Clone()
			}
			d.targetMu.Unlock()
			d.observeSessionTimerWithContext(ctx, req, res, false)
		}
		return res, nil
	}
}

func (d *Dialog) completeRemoteInvite(req *sip.Request, res *sip.Response) {
	if !req.IsInvite() || res.IsProvisional() {
		return
	}
	d.pendingMu.Lock()
	defer d.pendingMu.Unlock()
	seq := req.CSeq().SeqNo
	if d.inviteCSeq.Load() == seq {
		d.remoteInvite = false
	}
	if !res.IsSuccess() {
		delete(d.ackSequences, seq)
	}
}

// RespondRequest completes an incoming in-dialog request and applies accepted
// target refreshes (RFC 6141 §§3-4). Call ReadRequest before invoking the handler.
func (d *Dialog) RespondRequest(req *sip.Request, tx sip.ServerTransaction, res *sip.Response) error {
	prepared, negotiationErr := d.prepareSessionTimerResponse(req, res)
	if prepared == nil {
		return negotiationErr
	}
	res = prepared
	if err := tx.Respond(res); err != nil {
		return err
	}
	d.completeRemoteInvite(req, res)
	if negotiationErr != nil {
		return negotiationErr
	}
	if res.IsSuccess() && (req.IsInvite() || req.Method == sip.UPDATE || req.Method == sip.INFO || req.Method == sip.PRACK) {
		d.ReadRecvInfo(req.GetHeaders("Recv-Info"))
	}
	if res.IsSuccess() && (req.IsInvite() || req.Method == sip.UPDATE) {
		d.targetMu.Lock()
		if h := req.Contact(); h != nil {
			d.remoteTarget = h.Address.Clone()
		}
		if h := res.Contact(); h != nil {
			d.localTarget = h.Address.Clone()
		}
		d.targetMu.Unlock()
		d.observeSessionTimer(req, res, true)
	}
	return nil
}
