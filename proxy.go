package gosip

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/gomaja/go-sip/sip"
)

// ProxyRoute selects a next hop without changing the received request.
type ProxyRoute func(context.Context, *sip.Request) (sip.Uri, error)

// StatefulProxy forwards one stateful branch per request. The shared transaction
// layer discards unmatched responses, including stray INVITE 2xx (RFC 6026 §7.3).
// Configure Client with WithClientAddr using a stable listening host and port so
// its Via identity remains usable for loop detection. Configure before serving
// requests; Route must be safe for concurrent calls.
type StatefulProxy struct {
	Server      *Server
	Client      *Client
	Route       ProxyRoute
	RecordRoute *sip.Uri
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

// Register installs the proxy as the fallback handler for unhandled methods.
func (p *StatefulProxy) Register() { p.Server.OnNoRoute(p.HandleRequest) }

// prepare implements RFC 3261 §16.6 and RFC 5393 §§4.2.1–4.2.4.
func (p *StatefulProxy) prepare(req *sip.Request, target sip.Uri) (*sip.Request, int, error) {
	return p.prepareForward(p.preprocess(req), target)
}

// RFC 3261 §16.4: recover from a strict router and consume this proxy's
// top loose route before routing policy and loop fingerprints are evaluated.
func (p *StatefulProxy) preprocess(req *sip.Request) *sip.Request {
	out := req.Clone()
	routes := dialogRouteSet(out.GetHeaders("Route"), false)
	own := func(uri sip.Uri) bool {
		port := uri.Port
		if port == 0 {
			port = 5060
			if strings.EqualFold(uri.Scheme, "sips") {
				port = 5061
			}
		}
		if strings.EqualFold(uri.Host, p.Client.host) && port == p.Client.port {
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
			return strings.EqualFold(uri.Host, p.RecordRoute.Host) && port == rrPort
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
	forwarded.SetDestination(target.HostPort())
	if transport, _ := target.UriParams.Get("transport"); transport != "" {
		forwarded.SetTransport(transport)
	}
	via := clientRequestCreateVia(p.Client, forwarded)
	via.Params.Add("branch", branch)
	forwarded.PrependHeader(via)
	if p.RecordRoute != nil && req.IsInvite() {
		uri := p.RecordRoute.Clone()
		uri.UriParams.Add("lr", "")
		forwarded.PrependHeader(&sip.RecordRouteHeader{Address: *uri})
	}
	return forwarded, 0, nil
}

// HandleRequest relays responses only while their downstream transaction exists.
// CANCEL is matched by the transaction layer and forwarded on its INVITE branch.
func (p *StatefulProxy) HandleRequest(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
	if req.IsCancel() {
		if tx != nil {
			return tx.Respond(sip.NewResponseFromRequest(req, 481, "Call/Transaction Does Not Exist", nil))
		}
		return nil
	}
	normalized := p.preprocess(req)
	target, err := p.Route(ctx, normalized)
	if err != nil {
		if tx != nil {
			return tx.Respond(sip.NewResponseFromRequest(req, 502, "Bad Gateway", nil))
		}
		return err
	}
	forwarded, code, err := p.prepareForward(normalized, target)
	if err != nil {
		if tx != nil {
			return tx.Respond(sip.NewResponseFromRequest(req, code, proxyReason(code), nil))
		}
		return err
	}
	preserve := func(_ *Client, _ *sip.Request) error { return nil }
	if req.IsAck() {
		return p.Client.WriteRequest(forwarded, preserve)
	}
	if tx == nil {
		return errors.New("stateful proxy requires server transaction")
	}
	branchCtx := ctx
	if req.IsInvite() {
		branchCtx = context.WithoutCancel(ctx)
	}
	downstream, err := p.Client.TransactionRequest(branchCtx, forwarded, preserve)
	if err != nil {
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
	canceled := make(chan struct{}, 1)
	expired := make(chan sip.ProxyTimerCAction, 1)
	if req.IsInvite() {
		tx.OnCancel(func(_ *sip.Request) {
			select {
			case canceled <- struct{}{}:
			default:
			}
		})
		concrete, ok := downstream.(*sip.ClientTx)
		if !ok {
			return errors.New("proxy INVITE requires Timer C capable client transaction")
		}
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
	provisional, cancelPending, cancelSent := false, false, false
	ctxDone, serverDone := ctx.Done(), tx.Done()
	sendCancel := func() error {
		if cancelSent {
			return nil
		}
		cancelSent = true
		cancel := newCancelRequest(forwarded)
		cancelTx, e := p.Client.TransactionRequest(context.WithoutCancel(ctx), cancel, preserve)
		if e != nil {
			return e
		}
		// Bound cancellation by the client transaction's own Timer F.
		go func() {
			for {
				select {
				case r, ok := <-cancelTx.Responses():
					if !ok || r == nil {
						cancelTx.Terminate()
						return
					}
					if !r.IsProvisional() {
						cancelTx.Release()
						return
					}
				case <-cancelTx.Done():
					return
				}
			}
		}()
		return nil
	}
	for {
		var res *sip.Response
		var ok bool
		select {
		case res, ok = <-downstream.Responses():
		default:
			select {
			case <-canceled:
				cancelPending = true
				if provisional {
					if err := sendCancel(); err != nil {
						return err
					}
				}
				continue
			case action := <-expired:
				if action == sip.ProxyTimerCCancel {
					if err := sendCancel(); err != nil {
						return err
					}
				}
				return tx.Respond(sip.NewResponseFromRequest(req, 408, "Request Timeout", nil))
			case <-ctxDone:
				if !req.IsInvite() {
					return ctx.Err()
				}
				ctxDone = nil
				cancelPending = true
				if provisional {
					if err := sendCancel(); err != nil {
						return err
					}
				}
				continue
			case <-serverDone:
				if !req.IsInvite() || !errors.Is(tx.Err(), sip.ErrTransactionCanceled) {
					return tx.Err()
				}
				serverDone = nil
				cancelPending = true
				if provisional {
					if err := sendCancel(); err != nil {
						return err
					}
				}
				continue
			case <-downstream.Done():
				// Delivery precedes termination; prefer a queued final response.
				select {
				case res, ok = <-downstream.Responses():
				default:
					return errors.Join(downstream.Err(), tx.Respond(sip.NewResponseFromRequest(req, 408, "Request Timeout", nil)))
				}
			case res, ok = <-downstream.Responses():
			}
		}
		if !ok || res == nil {
			return errors.New("proxy response stream closed")
		}

		if res.IsProvisional() {
			provisional = true
			if cancelPending {
				if err := sendCancel(); err != nil {
					return err
				}
			}
			if res.StatusCode == 100 {
				continue
			}
		}
		finalReceived = !res.IsProvisional()
		response := res.Clone()
		response.RemoveHeader("Via")
		response.SetDestination(req.Source())
		if err := tx.Respond(response); err != nil {
			return err
		}
		if !res.IsProvisional() {
			if req.IsInvite() && res.IsSuccess() {
				downstream.OnRetransmission(func(r *sip.Response) {
					if r.IsSuccess() {
						replay := r.Clone()
						replay.RemoveHeader("Via")
						replay.SetDestination(req.Source())
						_ = tx.Respond(replay)
					}
				})
			}
			return nil
		}
	}
}

func proxyReason(code int) string {
	switch code {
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
