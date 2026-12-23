package sip

import "strings"

// PlanRoute implements RFC 3261 §§12.2.1.1, 16.6 step 6 and RFC 5658 §6.
// RFC 3261 §13.2.2.4 (verified erratum 4084) uses §12.2.1.1 for 2xx.
// The physical next hop survives strict routing even when the remaining
// Route set starts with a different proxy. Each result owns its parameters.
func PlanRoute(target Uri, routes []Uri) (requestURI Uri, remaining []Uri, nextHop Uri) {
	requestURI = *target.Clone()
	if len(routes) == 0 {
		return requestURI, nil, *target.Clone()
	}
	// Upgrade before a strict rewrite moves the remote target out of the
	// Request-URI (RFC 5630 §§5.1.1, 5.3). Leave the stored route set intact.
	cloneRoute := func(u Uri) Uri {
		if target.IsEncrypted() && (u.Scheme == "" || strings.EqualFold(u.Scheme, "sip")) {
			u.Scheme = "sips"
		}
		return *u.Clone()
	}
	nextHop = cloneRoute(routes[0])
	remaining = make([]Uri, 0, len(routes))
	strict := !nextHop.UriParams.Has("lr")
	if strict {
		routes = routes[1:]
	}
	for i := range routes {
		remaining = append(remaining, cloneRoute(routes[i]))
	}
	if strict {
		remaining = append(remaining, requestURI)
		requestURI = *nextHop.Clone()
		requestURI.Headers = nil
		requestURI.UriParams.Remove("method")
	}
	return
}

// SetNextHop records the physical hop independently of the serialized Route set.
func (req *Request) SetNextHop(u Uri) {
	// A dialog may replan after a challenge (RFC 3261 §22.2). Keep
	// the selected server if the explicit hop is unchanged.
	if req.nextHop != nil && req.nextHop.String() == u.String() {
		return
	}
	req.nextHop = u.Clone()
	req.route, req.routeConn, req.attempts = nil, nil, nil
	req.keepRoute = false
}

// KeepRoute reuses the selected server for the next transaction only.
// A digest retry uses this to return credentials to the challenging server
// (RFC 3261 §§22.2–22.3).
func (req *Request) KeepRoute() { req.keepRoute = true }

// NextHop returns the planned hop, first Route, or Request-URI in that order.
func (req *Request) NextHop() Uri {
	if req.nextHop != nil {
		return *req.nextHop.Clone()
	}
	if route := req.Route(); route != nil {
		return *route.Address.Clone()
	}
	return *req.Recipient.Clone()
}

// A resolvedRoute is immutable. The SRV endpoint and TLS identity need
// not name the same host (RFC 3263 §4 and RFC 5922 §7.3).
type resolvedRoute struct {
	network, peerName, flow string
	remote                  Addr
	secure                  bool
}

// NewCancelRequest preserves the active INVITE branch, flow and selected
// destination, including SRV and maddr (RFC 3261 §9.1, RFC 3263 §4).
// It returns nil if the INVITE lacks the headers needed to identify the branch.
func NewCancelRequest(invite *Request) *Request {
	if invite == nil {
		return nil
	}
	if f := invite.attempts; f != nil {
		invite = f.stop(false).Origin()
	}
	if invite.Via() == nil || invite.From() == nil || invite.To() == nil || invite.CallID() == nil || invite.CSeq() == nil {
		return nil
	}
	cancel := NewRequest(CANCEL, invite.Recipient)
	cancel.SipVersion = invite.SipVersion
	cancel.AppendHeader(HeaderClone(invite.Via()))
	cancel.AppendHeader(HeaderClone(invite.From()))
	cancel.AppendHeader(HeaderClone(invite.To()))
	cancel.AppendHeader(HeaderClone(invite.CallID()))
	if h := invite.MaxForwards(); h != nil {
		cancel.AppendHeader(HeaderClone(h))
	} else {
		maxForwards := MaxForwardsHeader(70)
		cancel.AppendHeader(&maxForwards)
	}
	CopyHeaders("Route", invite, cancel)
	cancel.AppendHeader(&CSeqHeader{SeqNo: invite.CSeq().SeqNo, MethodName: CANCEL})
	cancel.SetTransport(invite.Transport())
	cancel.SetDestination(invite.MessageData.Destination())
	cancel.SetSource(invite.Source())
	invite.Laddr.Copy(&cancel.Laddr)
	cancel.Flow, cancel.TLSPeerName = invite.Flow, invite.TLSPeerName
	cancel.nextHop, cancel.route, cancel.routeConn = invite.nextHop, invite.route, invite.routeConn
	cancel.raddr = invite.raddr
	cancel.SetBody(nil)
	return cancel
}
