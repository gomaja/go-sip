package sip

import (
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"
)

// Request RFC 3261 - 7.1.
type Request struct {
	localTag     *requestLocalTag
	nextHop      *Uri
	route        *resolvedRoute
	routeConn    Connection
	attempts     *failoverTransaction
	keepRoute    bool
	viaSelection viaTransportSelection
	MessageData
	Method    RequestMethod
	Recipient Uri

	// Laddr is Connection local Addr used to sent request
	Laddr Addr
	// TLSPeerName authorizes an explicitly selected TLS peer independently of the dial IP.
	// It must come from trusted dialog or routing policy, never an untrusted Contact.
	TLSPeerName        string
	receivedConnection Connection
	viaNormalized      bool
	// Flow selects an explicitly bound established flow for this request.
	Flow string
	// TransportDiscovery permits DNS transport discovery when a client generated
	// the provisional Via transport. Explicit SetTransport and URI parameters win.
	TransportDiscovery bool
	// raddr is the wire address for datagrams and response routing.
	raddr Addr
}

// RFC 3261 §18.1.1 requires the wire Via to identify the selected transport.
// Keep the input for the next RFC 3263 §4.1 lookup unless the caller edits
// or replaces that Via. A temporary MTU fallback can override even an explicit Via.
type viaTransportSelection struct {
	header             *ViaHeader
	original, selected string
}

func (req *Request) selectViaTransport(via *ViaHeader, network string) {
	if via.Transport == network {
		return
	}
	s := &req.viaSelection
	if s.header != via || s.selected != via.Transport {
		s.header, s.original = via, via.Transport
	}
	s.selected, via.Transport = network, network
}

// NewRequest creates base for building sip Request
// A Request-Line contains a method name, a Request-URI, and the SIP/2.0 as version
// No headers are added. AppendHeader should be called to add Headers.
// r.SetBody can be called to set proper ContentLength header
func NewRequest(method RequestMethod, recipient Uri) *Request {
	if recipient.UriParams != nil {
		// mostly this are empty
		recipient.UriParams = recipient.UriParams.clone()
	}
	if recipient.Headers != nil {
		recipient.Headers = recipient.Headers.clone()
	}

	req := &Request{localTag: &requestLocalTag{}}
	req.SipVersion = "SIP/2.0"
	// req.headers = newHeaders()
	req.headers = headers{
		headerOrder: make([]Header, 0, 10), // making capacity allows faster appending headers
	}
	req.Method = method
	req.Recipient = recipient
	req.body = nil

	return req
}

// Short summarizes a request for diagnostics. The wire URI can include a
// password or header values, so only its host belongs in the summary.
func (req *Request) Short() string {
	if req == nil {
		return "<nil>"
	}

	return fmt.Sprintf("request method=%s host=%s transport=%s source=%s",
		req.Method,
		req.Recipient.Host,
		req.Transport(),
		req.Source(),
	)
}

// StartLine returns Request Line - RFC 3261 7.1.
func (req *Request) StartLine() string {
	var buffer strings.Builder
	req.StartLineWrite(&buffer)
	return buffer.String()
}

func (req *Request) StartLineWrite(buffer io.StringWriter) {
	_, _ = buffer.WriteString(string(req.Method))
	_, _ = buffer.WriteString(" ")
	_, _ = buffer.WriteString(req.Recipient.String())
	_, _ = buffer.WriteString(" ")
	_, _ = buffer.WriteString(req.SipVersion)
}

func (req *Request) String() string {
	var buffer strings.Builder
	req.StringWrite(&buffer)
	return buffer.String()
}

func (req *Request) StringWrite(buffer io.StringWriter) {
	data, err := req.Marshal()
	if err == nil {
		_, _ = buffer.WriteString(string(data))
	}
}

// Clone performs shallow clone, that is clones everything except Body
// If full clone is needed make sure body is also cloned
func (req *Request) Clone() *Request {
	return cloneRequest(req)
}

func (req *Request) IsInvite() bool {
	return req.Method == INVITE
}

func (req *Request) IsAck() bool {
	return req.Method == ACK
}

func (req *Request) IsCancel() bool {
	return req.Method == CANCEL
}

func (req *Request) Transport() string {
	if route := req.selectedRoute(); route != nil {
		return route.network
	}
	if tp := req.MessageData.Transport(); tp != "" {
		return tp
	}

	var tp string
	if viaHop := req.Via(); viaHop != nil && viaHop.Transport != "" {
		tp = viaHop.Transport
	} else {
		tp = DefaultProtocol
	}

	uri := req.NextHop()
	if uri.UriParams != nil {
		if val, ok := uri.UriParams.Get("transport"); ok && val != "" {
			tp = strings.ToUpper(val)
		}
	}

	if uri.IsEncrypted() || req.Recipient.IsEncrypted() {
		switch tp {
		case "UDP", "TCP":
			tp = "TLS"
		case "WS":
			tp = "WSS"
		}
	}

	//TODO string is expensive
	// if tp == "UDP" && len(req.String()) > int(MTU)-200 {
	// 	tp = "TCP"
	// }

	return tp
}

// Source will return host:port address using what is set by SetSource or based on Via header value
// In case of network parsed request source will be connection remote address
func (req *Request) Source() string {
	if src := req.MessageData.Source(); src != "" {
		return src
	}
	return req.sourceVia()
}

// sourceVia returns addr based on Via Header.
func (req *Request) sourceVia() string {
	host, port := req.sourceViaHostPort()
	return fmt.Sprintf("%s:%d", uriNetIP(host), port)
}

func (req *Request) sourceViaHostPort() (string, int) {
	viaHop := req.Via()
	if viaHop == nil {
		return "", 0
	}

	var (
		host string
		port int
	)

	host = viaHop.Host
	if viaHop.Port > 0 {
		port = viaHop.Port
	} else {
		port = int(DefaultPort(req.Transport()))
	}

	// https://datatracker.ietf.org/doc/html/rfc3581#section-4
	if viaHop.Params != nil {
		if received, ok := viaHop.Params.Get("received"); ok && received != "" {
			host = received
		}
		if rport, ok := viaHop.Params.Get("rport"); ok && rport != "" {
			if p, err := strconv.Atoi(rport); err == nil {
				port = p
			}
		}
	}

	return host, port
}

// Destination returns the destination address for the request.
func (req *Request) Destination() string {
	if route := req.selectedRoute(); route != nil && route.remote.IP != nil {
		return route.remote.String()
	}
	if dest := req.MessageData.Destination(); dest != "" {
		return dest
	}

	uri := req.NextHop()
	host := uri.Host
	if maddr, ok := uri.UriParams.Get("maddr"); ok && maddr != "" {
		host = maddr
	}
	if uri.Port > 0 {
		return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(uri.Port))
	}

	port := DefaultPort(req.Transport())
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

// RFC 3261 §17.1.1.3: a transaction ACK uses only the top Via,
// the full Route set and the original INVITE's transport destination.
func newAckRequestNon2xx(inviteRequest *Request, inviteResponse *Response, body []byte) *Request {
	recipient := &inviteRequest.Recipient
	ackRequest := NewRequest(
		ACK,
		*recipient.Clone(),
	)
	ackRequest.SipVersion = inviteRequest.SipVersion

	if via := inviteRequest.Via(); via != nil {
		ackRequest.AppendHeader(via.Clone())
	}
	CopyHeaders("Route", inviteRequest, ackRequest)

	maxForwardsHeader := MaxForwardsHeader(70)
	ackRequest.AppendHeader(&maxForwardsHeader)
	if h := inviteRequest.From(); h != nil {
		ackRequest.AppendHeader(h.headerClone())
	}

	if h := inviteResponse.To(); h != nil {
		ackRequest.AppendHeader(h.headerClone())
	}

	if h := inviteRequest.CallID(); h != nil {
		ackRequest.AppendHeader(h.headerClone())
	}

	if h := inviteRequest.CSeq(); h != nil {
		ackRequest.AppendHeader(h.headerClone())
	}

	// Seq header field in the ACK MUST contain the same
	//    value for the sequence number as was present in the original request,
	//    but the method parameter MUST be equal to "ACK"
	cseq := ackRequest.CSeq()
	cseq.MethodName = ACK

	// RFC 3261 §22.1 applies to transaction ACKs as well as 2xx ACKs.
	CopyHeaders("Authorization", inviteRequest, ackRequest)
	CopyHeaders("Proxy-Authorization", inviteRequest, ackRequest)

	if h := inviteRequest.Contact(); h != nil {
		ackRequest.AppendHeader(h.headerClone())
	}

	ackRequest.SetBody(body)
	ackRequest.SetTransport(inviteRequest.Transport())
	ackRequest.SetSource(inviteRequest.Source())
	ackRequest.Laddr = inviteRequest.Laddr
	ackRequest.SetDestination(inviteRequest.Destination())
	ackRequest.raddr = inviteRequest.raddr
	ackRequest.nextHop, ackRequest.route = inviteRequest.nextHop, inviteRequest.route
	return ackRequest
}

func (req *Request) remoteAddress() Addr {
	return req.raddr
}

func cloneRequest(req *Request) *Request {
	newReq := NewRequest(
		req.Method,
		*req.Recipient.Clone(),
	)
	newReq.localTag = req.localTagState()
	newReq.nextHop = req.nextHop
	if req.IsCancel() {
		newReq.route, newReq.routeConn = req.route, req.routeConn
	}
	newReq.SipVersion = req.SipVersion

	for _, h := range req.CloneHeaders() {
		newReq.AppendHeader(h)
	}
	newReq.SetBody(slices.Clone(req.Body()))
	newReq.SetTransport(req.MessageData.Transport())
	if s := req.viaSelection; s.header != nil && s.header == req.Via() {
		s.header = newReq.Via()
		newReq.viaSelection = s
	}
	// A live failover branch can differ from the first Via. Its transport
	// is a wire selection, never an explicit SetTransport on the clone.
	if f := req.attempts; f != nil && newReq.Via() != nil {
		f.mu.Lock()
		if !f.finished {
			newReq.selectViaTransport(newReq.Via(), f.currentLocked().Origin().Transport())
		}
		f.mu.Unlock()
	}
	newReq.SetSource(req.Source())
	newReq.SetDestination(req.MessageData.Destination())
	newReq.raddr = req.raddr
	newReq.Laddr = req.Laddr
	newReq.TLSPeerName = req.TLSPeerName
	newReq.Flow = req.Flow
	newReq.TransportDiscovery = req.TransportDiscovery
	newReq.receivedConnection = req.receivedConnection
	newReq.viaNormalized = req.viaNormalized

	return newReq
}

// LocalToTag returns one stable local tag for this request exchange, shared by
// clones and all responses (RFC 3261 §8.2.6.2). It never modifies request headers.
func (req *Request) LocalToTag() string {
	state := req.localTagState()
	state.once.Do(func() {
		if to := req.To(); to != nil {
			state.tag, _ = to.Params.Get("tag")
		}
		if state.tag == "" {
			state.tag = uuid.NewString()
		}
	})
	return state.tag
}

type requestLocalTag struct {
	once sync.Once
	tag  string
}

// Protect lazy initialization for requests constructed with struct literals.
// The per-exchange sync.Once lives behind a pointer and is never copied.
var requestLocalTagMu sync.Mutex

func (req *Request) localTagState() *requestLocalTag {
	requestLocalTagMu.Lock()
	defer requestLocalTagMu.Unlock()
	if req.localTag == nil {
		req.localTag = &requestLocalTag{}
	}
	return req.localTag
}
