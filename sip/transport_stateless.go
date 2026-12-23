package sip

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// AddStatelessReturnPath records the ingress socket in the proxy's own Via
// (RFC 3261 §16.1, RFC 3581 §4). UDP listeners are pooled by local address.
// Reliable connections are pooled by peer, whose source port can differ
// from its Via port even when the request did not ask for rport.
func (l *TransportLayer) AddStatelessReturnPath(req *Request, via *ViaHeader) {
	if req.receivedConnection == nil || !req.hasTransactionHeaders() || !strings.EqualFold(req.Via().Transport, req.Transport()) {
		return
	}
	socket := req.Source()
	if NetworkToLower(req.Transport()) == "udp" {
		socket = req.receivedConnection.LocalAddr().String()
	}
	path := base64.RawURLEncoding.EncodeToString([]byte(socket))
	via.Params.Add("sip-rpath", path+"."+l.returnPathMAC(path, via, req))
}

// Sent-by and the branch cookie are public. Bind the socket to the outgoing
// branch and the next Via so a stray or rewritten reply cannot select a peer.
func (l *TransportLayer) returnPathMAC(path string, via *ViaHeader, msg Message) string {
	mac := hmac.New(sha256.New, l.statelessKey[:])
	_, _ = fmt.Fprintf(mac, "%q %q %q %q %q", path, via.Params.GetOr("branch", ""),
		msg.Via().Value(), msg.CallID().Value(), msg.CSeq().Value())
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// WriteStatelessResponse sends a stripped response using the return path from
// the removed proxy Via. Invalid paths are silently discarded (RFC 3261 §16.11).
func (l *TransportLayer) WriteStatelessResponse(out *Response, via *ViaHeader) error {
	if via == nil || !out.hasTransactionHeaders() || out.receivedConnection != nil {
		return nil
	}
	path, tag, ok := strings.Cut(via.Params.GetOr("sip-rpath", ""), ".")
	if !ok || !hmac.Equal([]byte(tag), []byte(l.returnPathMAC(path, via, out))) {
		return nil
	}
	socket, err := base64.RawURLEncoding.DecodeString(path)
	if err != nil {
		return nil
	}
	// RFC 3261 §18.2.2. WriteMsgTo only looks up an existing socket.
	// UDP takes the remote destination from the remaining Via (§18.2.2,
	// RFC 3581 §4), never from the socket's local pool key.
	return l.WriteMsgTo(out, string(socket), out.Transport())
}
