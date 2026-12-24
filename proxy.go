package gosip

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gomaja/go-sip/sip"
)

// ProxyRoute selects the physical next hop after Route preprocessing.
// Return the first remaining Route to follow it, or a URI with lr to insert
// a known loose proxy ahead of it. A conflicting hop without lr is rejected
// (RFC 3261 §16.6 step 6). The callback must not modify the request.
type ProxyRoute func(context.Context, *sip.Request) (sip.Uri, error)

// StatefulProxy forwards one stateful branch per request except for stateless
// CANCELs. Stray INVITE responses are discarded (RFC 6026 §7.3).
// Configure Client with WithClientAddr using a stable listening host and port so
// its Via identity remains usable for loop detection. Configure before serving
// requests. Route must be safe for concurrent calls and select a stable
// target for retransmitted stateless CANCELs (RFC 3261 §16.11).
type StatefulProxy struct {
	Server      *Server
	Client      *Client
	Route       ProxyRoute
	RecordRoute *sip.Uri
	// SupportedOptions lists the Proxy-Require option-tags this proxy handles.
	// Configure before serving. By default no proxy extensions are supported.
	SupportedOptions []string
}

func NewStatefulProxy(server *Server, client *Client, route ProxyRoute) (*StatefulProxy, error) {
	if server == nil || client == nil || route == nil {
		return nil, errors.New("proxy requires server, client and route")
	}
	if client.host == "" || client.port <= 0 {
		return nil, errors.New("proxy requires a stable advertised host and port; configure WithClientAddr with its listening address")
	}
	return &StatefulProxy{Server: server, Client: client, Route: route}, nil
}

// Register installs the fallback handler and opts into stateless forwarding
// of unmatched CANCELs (RFC 3261 §16.10).
func (p *StatefulProxy) Register() {
	p.Server.OnNoRoute(p.HandleRequest)
	p.Server.OnUnmatchedCancel(p.HandleRequest)
	p.Client.OnUnmatchedCancelResponse(p.handleUnmatchedCancelResponse)
}

// RFC 3261 §§16.10–16.11. Only the stateless leg can return a response
// without a client transaction. Trying is hop-by-hop (§21.1.1) and RFC 4320
// §4.1 disallows other provisional responses to non-INVITE requests.
func (p *StatefulProxy) handleUnmatchedCancelResponse(res *sip.Response) {
	if !res.IsCancel() || res.IsProvisional() {
		return
	}
	// ServerTxKeyMake checks the case-sensitive branch cookie and resolves
	// an omitted sent-by port using the Via transport (§§17.2.3, 18.1.1).
	key, err := sip.ServerTxKeyMake(res)
	if err != nil || !strings.EqualFold(key.Host, p.Client.host) || key.Port != p.Client.port {
		return
	}
	out := proxyResponse(res)
	if out == nil {
		return
	}
	if !p.Server.admit() {
		return
	}
	defer p.Server.release()
	out.SetDestination("")
	out.SetTransport("")
	out.SetSource("")
	if err := p.Server.tp.WriteStatelessResponse(out, res.Via()); err != nil {
		p.Client.log.Debug("Proxy CANCEL response write failed")
	}
}

// RFC 3261 §16.7 step 3. With no remaining hop the response is local,
// including when it arrives as a retransmission.
func proxyResponse(res *sip.Response) *sip.Response {
	out := res.Clone()
	if !out.RemoveHeader("Via") || out.Via() == nil {
		return nil
	}
	return out
}

// RFC 3261 §§7.3.1, 16.3 step 5, 20.29. Combine all rows, preserving
// the first spelling and order of each unsupported option-tag.
func (p *StatefulProxy) unsupportedOptions(req *sip.Request) sip.UnsupportedHeader {
	headers := req.GetHeaders("Proxy-Require")
	if len(headers) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(p.SupportedOptions))
	for _, tag := range p.SupportedOptions {
		seen[strings.ToLower(tag)] = true
	}
	var missing sip.UnsupportedHeader
	for _, h := range headers {
		for value := range strings.SplitSeq(h.Value(), ",") {
			tag := strings.Trim(value, " \t")
			key := strings.ToLower(tag)
			if tag != "" && !seen[key] {
				missing = append(missing, tag)
				seen[key] = true
			}
		}
	}
	return missing
}

// prepare implements RFC 3261 §16.6 and RFC 5393 §§4.2.1–4.2.4.
func (p *StatefulProxy) prepare(req *sip.Request, target sip.Uri) (*sip.Request, int, error) {
	return p.prepareForward(p.preprocess(req), target)
}

// RFC 3261 §16.4: recover from a strict router and consume this proxy's
// top loose route before routing policy and loop fingerprints are evaluated.
func (p *StatefulProxy) preprocess(req *sip.Request) *sip.Request {
	out := req.Clone()
	routes := dialogRouteSet(out.GetHeaders("Route"), false)
	// RFC 5954 §4.2: compare the host components by IP value. Ports
	// follow the proxy's default-port rules below.
	sameHost := func(a, b string) bool {
		return (sip.Uri{Host: a}).Equal(sip.Uri{Host: b})
	}
	own := func(uri sip.Uri) bool {
		port := uri.Port
		if port == 0 {
			port = 5060
			if strings.EqualFold(uri.Scheme, "sips") {
				port = 5061
			}
		}
		if port == p.Client.port && sameHost(uri.Host, p.Client.host) {
			return true
		}
		if p.RecordRoute != nil {
			rrPort := p.RecordRoute.Port
			if rrPort == 0 {
				rrPort = 5060
				if strings.EqualFold(p.RecordRoute.Scheme, "sips") {
					rrPort = 5061
				}
			}
			return port == rrPort && sameHost(uri.Host, p.RecordRoute.Host)
		}
		return false
	}
	strictUser := ""
	if p.RecordRoute != nil {
		strictUser = p.RecordRoute.User
	}
	if len(routes) > 0 && own(out.Recipient) && out.Recipient.User == strictUser {
		out.Recipient = *routes[len(routes)-1].Clone()
		routes = routes[:len(routes)-1]
	}
	if len(routes) > 0 && own(routes[0]) {
		routes = routes[1:]
	}
	for out.RemoveHeader("Route") {
	}
	for _, uri := range routes {
		out.AppendHeader(&sip.RouteHeader{Address: uri})
	}
	return out
}

func (p *StatefulProxy) prepareForward(req *sip.Request, target sip.Uri) (*sip.Request, int, error) {
	forwarded := req.Clone()
	if err := sip.DecrementMaxForwards(forwarded); err != nil {
		if errors.Is(err, sip.ErrTooManyHops) {
			return nil, 483, err
		}
		return nil, 400, err
	}
	loop, err := sip.ProxyLoopDetected(req, p.Client.host, p.Client.port, target.String())
	if err != nil {
		return nil, 400, err
	}
	if loop {
		return nil, 482, errors.New("proxy routing loop")
	}
	branch, err := sip.NewProxyBranch(req, target.String())
	if err != nil {
		return nil, 400, err
	}
	// RFC 3261 §16.6 steps 6–7: insert policy routes before strict routing.
	routes := dialogRouteSet(forwarded.GetHeaders("Route"), false)
	// Compare the policy hop as a URI (RFC 3261 §19.1.4, RFC 5954 §4.2).
	if len(routes) > 0 && !routes[0].Equal(target) {
		if !target.UriParams.Has("lr") {
			return nil, 502, errors.New("proxy policy hop conflicts with Route and is not a known loose router")
		}
		routes = append([]sip.Uri{target}, routes...)
	}
	uri, remaining, hop := sip.PlanRoute(forwarded.Recipient, routes)
	if len(routes) == 0 {
		hop = target
	}
	forwarded.Recipient = uri
	for forwarded.RemoveHeader("Route") {
	}
	for _, u := range remaining {
		forwarded.AppendHeader(&sip.RouteHeader{Address: u})
	}
	forwarded.SetDestination("")
	forwarded.SetTransport("")
	forwarded.SetNextHop(hop)
	// Ignore the inbound Via when selecting the outbound transport.
	via := clientRequestCreateVia(p.Client, forwarded)
	via.Transport = ""
	forwarded.PrependHeader(via)
	via.Transport = forwarded.Transport()
	forwarded.TransportDiscovery = !hop.UriParams.Has("transport")
	via.Params.Add("branch", branch)
	if req.IsCancel() {
		// RFC 3581 §3. The client's UDP socket may be distinct from the
		// advertised server listener, especially with separate UAs.
		via.Params.Add("rport", "")
		p.Server.tp.AddStatelessReturnPath(req, via)
	}
	if p.RecordRoute != nil && req.IsInvite() {
		uri := p.RecordRoute.Clone()
		uri.UriParams.Add("lr", "")
		forwarded.PrependHeader(&sip.RecordRouteHeader{Address: *uri})
	}
	return forwarded, 0, nil
}

// RFC 3261 §§16.3, 16.11 and RFC 5393 §4.2.2: a stateless CANCEL
// still needs an error response when validation or routing fails.
func (p *StatefulProxy) reject(ctx context.Context, req *sip.Request, tx sip.ServerTransaction, code int, cause error) error {
	if req.IsAck() || tx == nil && !req.IsCancel() {
		return cause
	}
	res := sip.NewResponseFromRequest(req, code, proxyReason(code), nil)
	if tx != nil {
		return tx.Respond(res)
	}
	// Keep the receiving UDP socket attached to the original response.
	if err := p.Server.applyResponseMiddleware(ctx, req, res); err != nil {
		return errors.Join(cause, err)
	}
	return errors.Join(cause, p.Server.tp.WriteMsg(res))
}

// HandleRequest forwards unmatched CANCELs without a transaction (RFC 3261 §16.10).
func (p *StatefulProxy) HandleRequest(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
	// RFC 3261 §16.3 step 3 precedes extension checks and routing.
	if hops := req.MaxForwards(); hops != nil && hops.Val() == 0 {
		return p.reject(ctx, req, tx, 483, sip.ErrTooManyHops)
	}
	// RFC 3261 §§8.2.2.3, 16.3 step 5. Ignore Proxy-Require on CANCEL
	// and never answer ACK. Other in-dialog requests still require validation.
	if !req.IsAck() && !req.IsCancel() {
		if tx == nil {
			return errors.New("stateful proxy requires server transaction")
		}
		if missing := p.unsupportedOptions(req); len(missing) > 0 {
			res := sip.NewResponseFromRequest(req, 420, "Bad Extension", nil)
			res.AppendHeader(&missing)
			return tx.Respond(res)
		}
	}
	normalized := p.preprocess(req)
	target, err := p.Route(ctx, normalized)
	if err != nil {
		return p.reject(ctx, req, tx, 502, err)
	}
	forwarded, code, err := p.prepareForward(normalized, target)
	if err != nil {
		return p.reject(ctx, req, tx, code, err)
	}
	preserve := func(_ *Client, _ *sip.Request) error { return nil }
	if req.IsAck() || req.IsCancel() {
		return p.Client.WriteRequest(forwarded, preserve)
	}
	branchCtx := ctx
	if req.IsInvite() {
		// Delegate before DNS or dialing. Cancellation stops setup and further
		// failover attempts, but a successful write commits the active INVITE.
		var stop context.CancelFunc
		branchCtx, stop = context.WithCancel(ctx)
		defer stop()
		if err := delegateCancel(tx, func(*sip.Request) { stop() }); err != nil {
			return err
		}
	}
	downstream, err := p.Client.TransactionRequest(branchCtx, forwarded, preserve)
	if err != nil {
		if req.IsInvite() && branchCtx.Err() != nil {
			// No branch was committed, so there is no final to wait for.
			return errors.Join(sip.ErrTransactionCanceled, err, tx.Respond(sip.NewResponseFromRequest(req, 487, "Request Terminated", nil)))
		}
		if errors.Is(err, sip.ErrTransactionTransport) {
			return proxyUnavailable(req, tx)
		}
		return errors.Join(err, tx.Respond(sip.NewResponseFromRequest(req, 502, "Bad Gateway", nil)))
	}
	finalReceived := false
	defer func() {
		if finalReceived {
			downstream.Release()
		} else {
			downstream.Terminate()
		}
	}()
	var timerC <-chan sip.ProxyTimerCAction
	if req.IsInvite() {
		concrete, ok := downstream.(interface {
			StartProxyTimerC(func(sip.ProxyTimerCAction)) (*sip.ProxyTimerC, error)
		})
		if !ok {
			return errors.New("proxy INVITE requires Timer C capable client transaction")
		}
		expired := make(chan sip.ProxyTimerCAction, 1)
		timerC = expired
		timer, timerErr := concrete.StartProxyTimerC(func(action sip.ProxyTimerCAction) {
			select {
			case expired <- action:
			default:
			}
		})
		if timerErr != nil && !errors.Is(timerErr, sip.ErrTransactionTerminated) {
			return timerErr
		}
		if timer != nil {
			defer timer.Stop()
		}
	}

	// RFC 3261 §§9.1, 16.7, 16.8, 16.10. The first cancellation starts
	// one grace period. Further provisionals can permit CANCEL, but cannot
	// extend the deadline or change the fallback response.
	ctxDone := branchCtx.Done()
	var deadline <-chan time.Time
	var fallback int
	var earlyTag string
	var provisional, cancelSent bool
	respondFallback := func(status int) error {
		local := sip.NewResponseFromRequest(req, status, proxyReason(status), nil)
		if earlyTag != "" {
			// RFC 3261 §§8.2.6.2, 9.2: keep the early dialog's To tag.
			local.To().Params.Add("tag", earlyTag)
		}
		return tx.Respond(local)
	}
	sendCancel := func() {
		if fallback == 0 || cancelSent || !forwarded.CanCancel(provisional) {
			return
		}
		cancelSent = true
		cancel := sip.NewCancelRequest(forwarded)
		// CANCEL has its own transaction. A slow write or failure must not
		// stall delivery of the INVITE final.
		go func() {
			cancelCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 64*p.Client.Timers().T1)
			defer stop()
			if _, err := p.Client.Do(cancelCtx, cancel, preserve); err != nil {
				p.Client.log.Debug("Proxy CANCEL failed",
					"timeout", errors.Is(err, context.DeadlineExceeded),
					"canceled", errors.Is(err, context.Canceled),
					"transport", errors.Is(err, sip.ErrTransactionTransport))
			}
		}()
	}
	beginCancel := func(status int) {
		ctxDone, timerC = nil, nil
		fallback = status
		deadline = time.After(64 * p.Client.Timers().T1)
		forwarded.StopFailover()
		sendCancel()
	}
	for {
		var res *sip.Response
		var ok bool
		select {
		case res, ok = <-downstream.Responses():
		case <-ctxDone:
			if !req.IsInvite() {
				return ctx.Err()
			}
			beginCancel(487)
			continue
		case action := <-timerC:
			if action == sip.ProxyTimerCTimeout {
				return respondFallback(408)
			}
			provisional = true
			beginCancel(408)
			continue
		case <-tx.Done():
			return tx.Err()
		case <-deadline:
			// A final may still be behind provisionals in the delivery queue.
			if branch, ok := downstream.(interface{ FinalReceived() bool }); ok && branch.FinalReceived() {
				deadline = nil
				continue
			}
			return respondFallback(fallback)
		case <-downstream.Done():
			// Delivery precedes termination. Timer B or a canceled failover
			// dial leaves no branch to wait for, even if Done wins the
			// select against the upstream CANCEL (RFC 3261 §§9.1, 17.1.1.2).
			if req.IsInvite() && branchCtx.Err() != nil {
				return respondFallback(487)
			}
			if fallback != 0 {
				return respondFallback(fallback)
			}
			err := downstream.Err()
			if errors.Is(err, sip.ErrTransactionTransport) {
				return proxyUnavailable(req, tx)
			}
			// RFC 4320 §4.2 forbids a 408 for non-INVITE timeouts.
			if !req.IsInvite() {
				return err
			}
			return errors.Join(err, respondFallback(408))
		}
		if !ok || res == nil {
			return errors.New("proxy response stream closed")
		}

		finalReceived = !res.IsProvisional()
		response := proxyResponse(res)
		if !finalReceived {
			// RFC 3261 §9.1. Even a provisional we cannot forward permits CANCEL.
			provisional = true
			sendCancel()
			if response == nil || res.StatusCode == 100 {
				continue
			}
			if to := res.To(); to != nil {
				earlyTag = to.Params.GetOr("tag", earlyTag)
			}
		} else if response == nil {
			// RFC 3261 §16.7 steps 3 and 6. The only branch ended without
			// a forwardable final. Preserve any pending cancellation outcome.
			switch {
			case fallback != 0:
				return respondFallback(fallback)
			case req.IsInvite():
				return respondFallback(408)
			default:
				// RFC 4320 §4.2 forbids 408 here. RFC 3261 §21.5.3 covers an invalid response.
				return respondFallback(502)
			}
		}
		if res.StatusCode == 503 {
			return proxyUnavailable(req, tx)
		}
		response.SetDestination(req.Source())
		if err := tx.Respond(response); err != nil {
			return err
		}
		if !res.IsProvisional() {
			if req.IsInvite() && res.IsSuccess() {
				downstream.OnRetransmission(func(r *sip.Response) {
					if !r.IsSuccess() {
						return
					}
					if replay := proxyResponse(r); replay != nil {
						replay.SetDestination(req.Source())
						_ = tx.Respond(replay)
					}
				})
			}
			return nil
		}
	}
}

// RFC 3261 §§16.7 step 6, 16.9, 21.5.4: a transport failure counts as another
// 503. Exhausting this target alone warrants a fresh 500 without Retry-After.
func proxyUnavailable(req *sip.Request, tx sip.ServerTransaction) error {
	return tx.Respond(sip.NewResponseFromRequest(req, 500, "Server Internal Error", nil))
}

func proxyReason(code int) string {
	switch code {
	case 408:
		return "Request Timeout"
	case 487:
		return "Request Terminated"
	case 502:
		return "Bad Gateway"
	case 483:
		return "Too Many Hops"
	case 482:
		return "Loop Detected"
	default:
		return "Bad Request"
	}
}

// ProxyTimerCMinimum documents the RFC 3261 §16.6 minimum configuration boundary.
const ProxyTimerCMinimum = 3 * time.Minute
