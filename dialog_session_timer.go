package gosip

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-sip/sip"
)

var ErrSessionExpired = errors.New("session timer expired")

// SessionTimerConfig controls RFC 4028 §§4-5,9 negotiation. The wire minimum
// is 90 seconds. A controller can still use shorter local test intervals.
type SessionTimerConfig struct {
	SessionExpires time.Duration
	MinSE          time.Duration
	Refresher      string
	UseUpdate      bool
}

// SessionTimerNegotiation records the roles of the INVITE that establishes
// the dialog. The controller maps those roles to each refresh transaction.
type SessionTimerNegotiation struct {
	Enabled           bool
	PeerSupportsTimer bool
	SessionExpires    time.Duration
	MinSE             time.Duration
	Refresher         string
	UseUpdate         bool
}

func sessionTimerSeconds(d time.Duration) uint32 {
	// RFC 4028 §§5, 7.4, 9. Never advertise a shorter test clock.
	d = max(d, 90*time.Second)
	n := uint64(d / time.Second)
	if d%time.Second != 0 {
		n++
	}
	if n > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}

var sessionTimerParsers = sip.HeadersParser(sip.DefaultHeadersParser())

func sessionTimerHeaderSeconds(headers []sip.Header, name string) (uint32, bool, error) {
	if len(headers) == 0 {
		return 0, false, nil
	}
	if len(headers) != 1 {
		return 0, true, fmt.Errorf("multiple %s headers", name)
	}
	parsed, err := sessionTimerParsers.ParseHeader(nil, []byte(name+": "+headers[0].Value()))
	if err != nil || len(parsed) != 1 {
		return 0, true, fmt.Errorf("invalid %s", name)
	}
	var n uint32
	switch h := parsed[0].(type) {
	case *sip.SessionExpiresHeader:
		n = h.DeltaSeconds
	case *sip.MinSEHeader:
		n = h.DeltaSeconds
	default:
		return 0, true, fmt.Errorf("invalid %s", name)
	}
	if n == 0 {
		return 0, true, fmt.Errorf("invalid %s", name)
	}
	return n, true, nil
}

func sessionTimerHasToken(headers []sip.Header, token string) bool {
	for _, h := range headers {
		for v := range strings.SplitSeq(h.Value(), ",") {
			if strings.EqualFold(strings.TrimSpace(v), token) {
				return true
			}
		}
	}
	return false
}

func sessionTimerRole(h sip.Header) (string, error) {
	if h == nil {
		return "", nil
	}
	parsed, err := sessionTimerParsers.ParseHeader(nil, []byte("Session-Expires: "+h.Value()))
	if err != nil || len(parsed) != 1 {
		return "", errors.New("invalid refresher")
	}
	se, ok := parsed[0].(*sip.SessionExpiresHeader)
	if !ok {
		return "", errors.New("invalid session timer header")
	}
	return strings.ToLower(se.Refresher), nil
}

// NegotiateSessionTimer implements RFC 4028 §9 and Verified Errata 632. A
// Supported: timer alone advertises UAC capability without requesting a timer.
// The returned response is an error response; Apply adds successful negotiation
// headers to the application's final 2xx response.
func NegotiateSessionTimer(req *sip.Request, cfg SessionTimerConfig) (SessionTimerNegotiation, *sip.Response) {
	n := SessionTimerNegotiation{MinSE: cfg.MinSE, UseUpdate: cfg.UseUpdate}
	if req == nil {
		return n, sip.NewResponse(400, "Bad Request")
	}
	fail := func(code int, reason string) (SessionTimerNegotiation, *sip.Response) {
		return n, sip.NewResponseFromRequest(req, code, reason, nil)
	}
	if cfg.MinSE < 0 || cfg.SessionExpires < 0 || (cfg.Refresher != "" && cfg.Refresher != "uac" && cfg.Refresher != "uas") {
		return fail(500, "Invalid Session Timer Configuration")
	}
	n.MinSE = max(n.MinSE, 90*time.Second)
	n.PeerSupportsTimer = sessionTimerHasToken(req.GetHeaders("Supported"), "timer") || sessionTimerHasToken(req.GetHeaders("Require"), "timer")
	minValue, hasMin, err := sessionTimerHeaderSeconds(req.GetHeaders("Min-SE"), "Min-SE")
	if err != nil {
		return fail(400, "Bad Request")
	}
	if hasMin {
		n.MinSE = max(n.MinSE, time.Duration(minValue)*time.Second)
	}
	seconds, hasSE, err := sessionTimerHeaderSeconds(req.GetHeaders("Session-Expires"), "Session-Expires")
	if err != nil {
		return fail(400, "Bad Request")
	}
	role, err := sessionTimerRole(req.GetHeader("Session-Expires"))
	if err != nil {
		return fail(400, "Bad Request")
	}
	if hasSE {
		n.SessionExpires = time.Duration(seconds) * time.Second
		if n.SessionExpires < n.MinSE {
			_, res := fail(422, "Session Interval Too Small")
			res.AppendHeader(&sip.MinSEHeader{DeltaSeconds: sessionTimerSeconds(n.MinSE)})
			return n, res
		}
		if cfg.SessionExpires > 0 {
			n.SessionExpires = min(n.SessionExpires, max(cfg.SessionExpires, n.MinSE))
		}
	} else {
		if cfg.SessionExpires == 0 {
			return n, nil
		}
		n.SessionExpires = max(cfg.SessionExpires, n.MinSE)
	}
	if role == "uac" && !n.PeerSupportsTimer {
		return fail(400, "Bad Request")
	}
	if role == "" {
		role = cfg.Refresher
	}
	if !n.PeerSupportsTimer {
		role = "uas"
	}
	if role == "" {
		role = "uac"
	}
	n.Enabled = true
	n.Refresher = role
	return n, nil
}

// Apply uses structured headers, including the existing name-addr route
// handling required by RFC 4028 Verified Errata 3614.
func (n SessionTimerNegotiation) Apply(res *sip.Response) {
	if !n.Enabled {
		return
	}
	// RFC 4028 §5 permits Min-SE only in a 422 response.
	if res.IsSuccess() {
		for res.RemoveHeader("Min-SE") {
		}
	}
	for res.RemoveHeader("Session-Expires") {
	}
	res.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: sessionTimerSeconds(n.SessionExpires), Refresher: n.Refresher})
	if n.PeerSupportsTimer && !sessionTimerHasToken(res.GetHeaders("Require"), "timer") {
		res.AppendHeader(sip.NewHeader("Require", "timer"))
	}
	if !sessionTimerHasToken(res.GetHeaders("Supported"), "timer") {
		res.AppendHeader(sip.NewHeader("Supported", "timer"))
	}
}

// RetrySessionTimer clones an initial INVITE after a 422. RFC 4028 §7.3 and
// Verified Errata 1681 require a fresh From-tag and incremented CSeq. The
// returned request must be sent as a new INVITE transaction/dialog attempt.
// In-dialog retries preserve their tags and use the dialog's regular CSeq path.
func RetrySessionTimer(req *sip.Request, res *sip.Response) (*sip.Request, error) {
	if req == nil || res == nil || req.Method != sip.INVITE || res.StatusCode != 422 || req.From() == nil || req.CSeq() == nil {
		return nil, errors.New("session timer retry requires an initial INVITE and 422")
	}
	if req.To() != nil && req.To().Params.Has("tag") {
		return nil, errors.New("initial INVITE retry cannot have a To-tag")
	}
	if req.CSeq().SeqNo >= math.MaxInt32 {
		return nil, errors.New("session timer retry CSeq exhausted")
	}
	minimum, present, err := sessionTimerHeaderSeconds(res.GetHeaders("Min-SE"), "Min-SE")
	if err != nil || !present {
		return nil, errors.New("422 response requires a valid Min-SE")
	}
	requested, _, err := sessionTimerHeaderSeconds(req.GetHeaders("Session-Expires"), "Session-Expires")
	if err != nil {
		return nil, err
	}
	previousMin, _, err := sessionTimerHeaderSeconds(req.GetHeaders("Min-SE"), "Min-SE")
	if err != nil {
		return nil, err
	}
	role, err := sessionTimerRole(req.GetHeader("Session-Expires"))
	if err != nil {
		return nil, err
	}
	retry := req.Clone()
	for _, name := range []string{"Via", "Min-SE", "Session-Expires", "Authorization", "Proxy-Authorization"} {
		for retry.RemoveHeader(name) {
		}
	}
	retry.From().Params.Add("tag", sip.GenerateTagN(16))
	retry.CSeq().SeqNo++
	// RFC 4028 §5: never generate a Min-SE below 90 seconds.
	minimum = max(minimum, previousMin, 90)
	retry.AppendHeader(&sip.MinSEHeader{DeltaSeconds: minimum})
	retry.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: max(minimum, requested), Refresher: role})
	if !sessionTimerHasToken(retry.GetHeaders("Supported"), "timer") {
		retry.AppendHeader(sip.NewHeader("Supported", "timer"))
	}
	return retry, nil
}

// SessionRefreshFunc sends one target refresh, respecting context cancellation.
// A successful response without Session-Expires disables the session timer
// as required by RFC 4028 §7.2.
type SessionRefreshFunc func(context.Context, sip.RequestMethod, ...sip.Header) (*sip.Response, error)

// SessionTimerController owns one dialog's RFC 4028 §10 refresh and expiration
// deadlines. Successful incoming/outgoing target refreshes reset the absolute
// deadline. A failed or blocked refresh never postpones expiry.
type SessionTimerController struct {
	dialog      *Dialog
	negotiation SessionTimerNegotiation
	localRole   string
	refresh     SessionRefreshFunc
	bye         func(context.Context) error
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
	updates     chan struct{}
	mu          sync.Mutex
	interval    time.Duration
	role        string
	workers     sync.WaitGroup
	deadline    time.Time
	nextRefresh time.Time
	generation  uint64
	refreshing  bool
	expired     bool
}

func NewSessionTimerController(d *Dialog, n SessionTimerNegotiation, localRole string, refresh SessionRefreshFunc, bye func(context.Context) error) (*SessionTimerController, error) {
	if d == nil || d.Context() == nil || !n.Enabled || n.SessionExpires <= 0 || (n.Refresher != "uac" && n.Refresher != "uas") || (localRole != "uac" && localRole != "uas") || bye == nil {
		return nil, errors.New("invalid session timer controller configuration")
	}
	if n.Refresher == localRole && refresh == nil {
		return nil, errors.New("local refresher requires refresh callback")
	}
	if n.MinSE < 0 {
		return nil, errors.New("invalid minimum session interval")
	}
	if n.MinSE == 0 {
		n.MinSE = 90 * time.Second
	}
	if n.SessionExpires < n.MinSE {
		return nil, errors.New("session interval below Min-SE")
	}
	ctx, cancel := context.WithCancel(d.Context())
	c := &SessionTimerController{dialog: d, negotiation: n, localRole: localRole, refresh: refresh, bye: bye, ctx: ctx, cancel: cancel, done: make(chan struct{}), updates: make(chan struct{}, 1), interval: n.SessionExpires, role: n.Refresher}
	now := time.Now()
	c.deadline = now.Add(n.SessionExpires)
	c.nextRefresh = now.Add(n.SessionExpires / 2)
	d.timerMu.Lock()
	previous := d.sessionTimer
	d.sessionTimer = c
	d.timerMu.Unlock()
	if previous != nil {
		previous.Stop()
	}
	go c.run()
	return c, nil
}

// Stop cancels all scheduled work. Done closes after the controller exits;
// waiting for Done makes teardown deterministic without deadlocking a BYE
// callback that closes its own dialog.
func (c *SessionTimerController) Stop()                 { c.cancel() }
func (c *SessionTimerController) Done() <-chan struct{} { return c.done }

func (d *Dialog) stopSessionTimer() {
	d.timerMu.Lock()
	c := d.sessionTimer
	d.sessionTimer = nil
	d.timerMu.Unlock()
	if c != nil {
		c.Stop()
	}
}

// Refresh records a successful target refresh. Invalid negotiated values leave
// the active deadline intact. It can be called by an application's handler.
func (c *SessionTimerController) Refresh(interval time.Duration, refresher string) error {
	return c.commitRefresh(interval, refresher, 0, false)
}

func (c *SessionTimerController) commitRefresh(interval time.Duration, role string, generation uint64, checkGeneration bool) error {
	if interval < c.negotiation.MinSE || interval <= 0 || (role != "uac" && role != "uas") || (role == c.localRole && c.refresh == nil) {
		return errors.New("invalid session refresh")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return c.ctx.Err()
	}
	now := time.Now()
	if c.expired || !now.Before(c.deadline) {
		return ErrSessionExpired
	}
	if checkGeneration && generation != c.generation {
		return errors.New("superseded session refresh")
	}
	c.interval, c.role = interval, role
	c.deadline = now.Add(interval)
	c.nextRefresh = now.Add(interval / 2)
	c.generation++
	c.refreshing = false
	select {
	case c.updates <- struct{}{}:
	default:
	}
	return nil
}

type sessionTimerContextKey struct{}

func (d *Dialog) observeSessionTimerWithContext(ctx context.Context, req *sip.Request, res *sip.Response, incoming bool) {
	if owner, ok := ctx.Value(sessionTimerContextKey{}).(*SessionTimerController); ok {
		d.timerMu.Lock()
		current := d.sessionTimer
		d.timerMu.Unlock()
		if owner == current {
			return
		}
	}
	d.observeSessionTimer(req, res, incoming)
}

func (d *Dialog) observeSessionTimer(req *sip.Request, res *sip.Response, incoming bool) {
	if req == nil || res == nil || !res.IsSuccess() || (req.Method != sip.INVITE && req.Method != sip.UPDATE) {
		return
	}
	d.timerMu.Lock()
	c := d.sessionTimer
	d.timerMu.Unlock()
	if c == nil {
		return
	}
	c.mu.Lock()
	role := c.role
	c.mu.Unlock()
	var interval time.Duration
	// The response defines the effective interval; the request alone cannot
	// override a successful response that selected a shorter interval (§§7,9).
	if h := res.GetHeader("Session-Expires"); h != nil {
		seconds, _, err := sessionTimerHeaderSeconds(res.GetHeaders("Session-Expires"), "Session-Expires")
		if err != nil {
			return
		}
		interval = time.Duration(seconds) * time.Second
		value, err := sessionTimerRole(h)
		if err != nil {
			return
		}
		if value != "" {
			role = sessionTimerStableRole(value, c.localRole, incoming)
		}
	} else {
		// RFC 4028 §7.2: absent Session-Expires disables the timer.
		c.Stop()
		return
	}
	_ = c.Refresh(interval, role)
}

func (c *SessionTimerController) run() {
	defer close(c.done)
	defer c.workers.Wait()
	defer c.cancel()
	expiry := time.NewTimer(time.Hour)
	defer expiry.Stop()
	refreshTimer := time.NewTimer(time.Hour)
	defer refreshTimer.Stop()
	var activeCancel context.CancelFunc
	var activeGeneration uint64
	defer func() {
		if activeCancel != nil {
			activeCancel()
		}
	}()
	for {
		if c.ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		interval, role, deadline, nextRefresh, generation, refreshing := c.interval, c.role, c.deadline, c.nextRefresh, c.generation, c.refreshing
		c.mu.Unlock()
		if activeCancel != nil && activeGeneration != generation {
			activeCancel()
			activeCancel = nil
		}
		expiry.Reset(time.Until(deadline))
		refreshTimer.Stop()
		var refreshC <-chan time.Time
		if role == c.localRole && !refreshing {
			refreshTimer.Reset(time.Until(nextRefresh))
			refreshC = refreshTimer.C
		}
		select {
		case <-c.ctx.Done():
			return
		case <-c.updates:
			continue
		case <-refreshC:
			c.mu.Lock()
			if generation != c.generation || c.refreshing || !time.Now().Before(c.deadline) {
				c.mu.Unlock()
				continue
			}
			c.refreshing = true
			c.mu.Unlock()
			refreshCtx, cancel := context.WithDeadline(c.ctx, deadline)
			activeCancel, activeGeneration = cancel, generation
			refreshCtx = context.WithValue(refreshCtx, sessionTimerContextKey{}, c)
			headers := []sip.Header{&sip.SessionExpiresHeader{DeltaSeconds: sessionTimerSeconds(interval), Refresher: sessionTimerWireRole(role, c.localRole)}, &sip.MinSEHeader{DeltaSeconds: sessionTimerSeconds(c.negotiation.MinSE)}, sip.NewHeader("Supported", "timer")}
			method := sip.INVITE
			if c.negotiation.UseUpdate {
				method = sip.UPDATE
			}
			c.workers.Go(func() { c.sendRefresh(refreshCtx, method, headers, role, generation) })
		case <-expiry.C:
			if c.ctx.Err() != nil {
				return
			}
			c.mu.Lock()
			// A completed refresh can commit while the timer event is queued. The
			// locked deadline is authoritative, not select's choice of ready channel.
			if time.Now().Before(c.deadline) {
				c.mu.Unlock()
				continue
			}
			c.expired = true
			c.mu.Unlock()
			if activeCancel != nil {
				activeCancel()
			}
			// Send BYE while the dialog remains live, using a bounded transaction.
			byeCtx, cancel := context.WithTimeout(context.WithoutCancel(c.ctx), 5*time.Second)
			// A dialog BYE can finish synchronously before control returns here.
			err := c.bye(context.WithValue(byeCtx, sessionTimerContextKey{}, c))
			cancel()
			c.dialog.finish(errors.Join(ErrSessionExpired, err))
			return
		}
	}
}

func (c *SessionTimerController) sendRefresh(ctx context.Context, method sip.RequestMethod, headers []sip.Header, role string, generation uint64) {
	if ctx.Err() != nil {
		return
	}
	res, err := c.refresh(ctx, method, headers...)
	if err != nil || res == nil || !res.IsSuccess() || ctx.Err() != nil {
		return
	}
	if res.GetHeader("Session-Expires") == nil {
		c.mu.Lock()
		if generation == c.generation && time.Now().Before(c.deadline) {
			c.cancel()
		}
		c.mu.Unlock()
		return
	}
	seconds, _, err := sessionTimerHeaderSeconds(res.GetHeaders("Session-Expires"), "Session-Expires")
	if err != nil {
		return
	}
	value, err := sessionTimerRole(res.GetHeader("Session-Expires"))
	if err != nil {
		return
	}
	if value != "" {
		role = sessionTimerStableRole(value, c.localRole, false)
	}
	_ = c.commitRefresh(time.Duration(seconds)*time.Second, role, generation, true)
}

// StartSessionTimer schedules bodyless target refreshes. UseUpdate avoids
// changing the media offer/answer state. Applications using re-INVITE with SDP
// offers in 2xx responses must use NewSessionTimerController with a refresh
// callback that supplies the corresponding SDP answer in ACK (RFC 3261 §13.2).
func (s *DialogClientSession) StartSessionTimer(n SessionTimerNegotiation) (*SessionTimerController, error) {
	return NewSessionTimerController(&s.Dialog, n, "uac", func(ctx context.Context, method sip.RequestMethod, headers ...sip.Header) (*sip.Response, error) {
		return sessionTimerRequest(ctx, s.Do, method, headers)
	}, func(ctx context.Context) error { return s.Bye(ctx) })
}
func (s *DialogServerSession) StartSessionTimer(n SessionTimerNegotiation) (*SessionTimerController, error) {
	return NewSessionTimerController(&s.Dialog, n, "uas", func(ctx context.Context, method sip.RequestMethod, headers ...sip.Header) (*sip.Response, error) {
		return sessionTimerRequest(ctx, s.Do, method, headers)
	}, func(ctx context.Context) error { return s.Bye(ctx) })
}
func sessionTimerRequest(ctx context.Context, do func(context.Context, *sip.Request, ...DialogRequestOption) (*sip.Response, error), method sip.RequestMethod, headers []sip.Header) (*sip.Response, error) {
	req := sip.NewRequest(method, sip.Uri{})
	for _, h := range headers {
		req.AppendHeader(h)
	}
	return do(ctx, req)
}

// RFC 4028 §4: refresher=uac denotes the sender of this request; a UAS
// originating a refresh becomes the UAC of that transaction.
func sessionTimerWireRole(stableRole, localRole string) string {
	if stableRole == localRole {
		return "uac"
	}
	return "uas"
}
func sessionTimerStableRole(wireRole, localRole string, incoming bool) string {
	sender := localRole
	if incoming {
		if sender == "uac" {
			sender = "uas"
		} else {
			sender = "uac"
		}
	}
	if wireRole == "uac" {
		return sender
	}
	if sender == "uac" {
		return "uas"
	}
	return "uac"
}

// RFC 4028 §9, RFC 6141 §3.3: reject an unacceptable refresh before
// handing the offer to an application or committing it on a bridged dialog.
func (d *Dialog) readRefresh(req *sip.Request, tx sip.ServerTransaction) error {
	if err := d.ReadRequest(req, tx); err != nil {
		return err
	}
	if !req.IsInvite() && req.Method != sip.UPDATE {
		return nil
	}
	_, rejected := d.negotiateRefresh(req)
	if rejected == nil {
		return nil
	}
	d.completeRemoteInvite(req, rejected)
	return errors.Join(&ErrDialogResponse{Res: rejected}, tx.Respond(rejected))
}

func (d *Dialog) negotiateRefresh(req *sip.Request) (SessionTimerNegotiation, *sip.Response) {
	d.timerMu.Lock()
	c := d.sessionTimer
	d.timerMu.Unlock()
	if c == nil || c.ctx.Err() != nil {
		return SessionTimerNegotiation{}, nil
	}
	c.mu.Lock()
	interval, role := c.interval, c.role
	c.mu.Unlock()
	sender := sessionTimerStableRole("uac", c.localRole, true)
	cfg := SessionTimerConfig{SessionExpires: interval, MinSE: c.negotiation.MinSE, Refresher: sessionTimerWireRole(role, sender), UseUpdate: c.negotiation.UseUpdate}
	return NegotiateSessionTimer(req, cfg)
}

// Recheck on acceptance for direct RespondRequest users and timers that
// changed while the application was preparing its response.
func (d *Dialog) prepareSessionTimerResponse(req *sip.Request, res *sip.Response) (*sip.Response, error) {
	if !res.IsSuccess() || (req.Method != sip.INVITE && req.Method != sip.UPDATE) {
		return res, nil
	}
	n, rejected := d.negotiateRefresh(req)
	if rejected != nil {
		return rejected, &ErrDialogResponse{Res: rejected}
	}
	if !n.Enabled {
		return res, nil
	}
	// Respect an explicitly selected shorter interval in the application's 2xx.
	if h := res.SessionExpires(); h != nil {
		requested := time.Duration(h.DeltaSeconds) * time.Second
		if requested < n.MinSE || requested > n.SessionExpires {
			return nil, errors.New("response session interval outside negotiated bounds")
		}
		n.SessionExpires = requested
		// RFC 4028 §9, Table 2: the application may choose the refresher
		// only when the UAC supports timers and left the choice open.
		if h.Refresher != "" {
			role := strings.ToLower(h.Refresher)
			if role != n.Refresher {
				requestedRole, err := sessionTimerRole(req.GetHeader("Session-Expires"))
				if err != nil || requestedRole != "" || !n.PeerSupportsTimer || (role != "uas" && role != "uac") {
					return nil, errors.New("response refresher conflicts with session negotiation")
				}
			}
			n.Refresher = role
		}
	}
	n.Apply(res)
	return res, nil
}
