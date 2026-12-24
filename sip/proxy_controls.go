package sip

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ProxyTimerCAction tells the proxy TU how to dispose of an expired branch.
// RFC 3261 §16.8: CANCEL after provisional; otherwise treat as local 408.
type ProxyTimerCAction uint8

const (
	ProxyTimerCTimeout ProxyTimerCAction = iota
	ProxyTimerCCancel
)

// ProxyTimerC is an INVITE branch controller. The transaction's state mutex
// owns it. The proxy TU performs CANCEL or local timeout processing on expiry.
type ProxyTimerC struct {
	tx          *ClientTx
	timer       *time.Timer
	duration    time.Duration
	generation  uint64
	active      bool
	provisional bool
	onExpire    func(ProxyTimerCAction)
}

// StartProxyTimerC enables RFC 3261 §§16.6 step 11,16.7 step 2,16.8.
// Timer C must exceed three minutes. Call before sending the proxy branch.
func (tx *ClientTx) StartProxyTimerC(onExpire func(ProxyTimerCAction)) (*ProxyTimerC, error) {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if !tx.origin.IsInvite() {
		return nil, fmt.Errorf("timer C requires INVITE")
	}
	if tx.closed || tx.finalReceived {
		return nil, ErrTransactionTerminated
	}
	if tx.proxyTimerC != nil {
		return nil, fmt.Errorf("timer C already configured")
	}
	if onExpire == nil || tx.timers.TimerC <= 180*time.Second {
		return nil, fmt.Errorf("timer C requires a callback and duration greater than three minutes")
	}
	c := &ProxyTimerC{tx: tx, duration: tx.timers.TimerC, onExpire: onExpire, provisional: tx.provisionalReceived}
	tx.proxyTimerC = c
	c.resetUnsafe()
	return c, nil
}

func (c *ProxyTimerC) resetUnsafe() {
	stopTxTimer(&c.timer)
	c.generation++
	generation := c.generation
	c.active = true
	c.timer = time.AfterFunc(c.duration, func() { c.expire(generation) })
}

func (c *ProxyTimerC) observeUnsafe(res *Response) {
	if res.IsProvisional() {
		c.provisional = true
		// RFC 3261 §16.7 step 2 excludes 100 from Timer C resets.
		if res.StatusCode > 100 && c.active {
			c.resetUnsafe()
		}
	} else {
		c.stopUnsafe()
	}
}

func (c *ProxyTimerC) stopUnsafe() {
	c.active = false
	c.generation++
	stopTxTimer(&c.timer)
}

func (c *ProxyTimerC) Stop() {
	c.tx.mu.Lock()
	c.stopUnsafe()
	c.tx.mu.Unlock()
}

// Reset lets the proxy TU extend the branch as allowed by RFC 3261 §16.8.
func (c *ProxyTimerC) Reset(duration time.Duration) error {
	if duration <= 180*time.Second {
		return fmt.Errorf("timer C must exceed three minutes")
	}
	c.tx.mu.Lock()
	defer c.tx.mu.Unlock()
	if c.tx.closed || c.tx.finalReceived {
		return ErrTransactionTerminated
	}
	c.duration = duration
	c.resetUnsafe()
	return nil
}

func (c *ProxyTimerC) expire(generation uint64) {
	c.tx.mu.Lock()
	if !c.active || generation != c.generation || c.tx.closed || c.tx.finalReceived {
		c.tx.mu.Unlock()
		return
	}
	action := ProxyTimerCTimeout
	if c.provisional {
		action = ProxyTimerCCancel
	}
	c.stopUnsafe()
	callback := c.onExpire
	c.tx.mu.Unlock()
	callback(action)
}

var ErrTooManyHops = errors.New("Max-Forwards exhausted")

// DecrementMaxForwards implements RFC 3261 §§16.3 step 3,16.6 step 3.
// A missing field is inserted with 70; an existing zero is never decremented.
func DecrementMaxForwards(req *Request) error {
	h := req.MaxForwards()
	if h == nil {
		value := MaxForwardsHeader(70)
		req.AppendHeader(&value)
		return nil
	}
	if h.Val() == 0 {
		return ErrTooManyHops
	}
	if h.Val() > 255 {
		return fmt.Errorf("Max-Forwards exceeds 255")
	}
	h.Dec()
	return nil
}

// ProxyLoopToken implements the routing-input component of RFC 5393 §§4.2.1,4.2.4.
// Supply every additional input affecting routing (including resolved targets
// and proxy policy); the method is intentionally excluded so CANCEL and ACK
// can reuse the INVITE branch. This helper does not implement Max-Breadth.
func ProxyLoopToken(req *Request, routingInputs ...string) (string, error) {
	if req.CSeq() == nil || req.CallID() == nil || req.From() == nil || req.To() == nil {
		return "", fmt.Errorf("loop token requires CSeq, Call-ID, From and To")
	}
	from, _ := req.From().Params.Get("tag")
	to, _ := req.To().Params.Get("tag")
	fields := []string{req.Recipient.String(), req.CallID().Value(), from, to, strconv.FormatUint(uint64(req.CSeq().SeqNo), 10)}
	for _, route := range req.GetHeaders("Route") {
		fields = append(fields, route.Value())
	}
	fields = append(fields, routingInputs...)
	hash := sha256.New()
	for _, field := range fields {
		_, _ = fmt.Fprintf(hash, "%d:%s", len(field), field)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// NewProxyBranch adds a transaction component to the loop token
// (RFC 5393 §§4.2.1,4.2.4). Matched CANCEL and non-2xx ACK reuse the
// INVITE branch. Only a stateless CANCEL needs a new branch here.
func NewProxyBranch(req *Request, routingInputs ...string) (string, error) {
	token, err := ProxyLoopToken(req, routingInputs...)
	if err != nil {
		return "", err
	}
	if req.IsCancel() {
		// RFC 3261 §16.11: retransmissions must get the same Via. Hash
		// the inbound branch and sent-by independently of the method.
		key, err := ServerTxKeyMake(req)
		if err != nil {
			return "", err
		}
		key.Method = ""
		id := sha256.Sum256([]byte(key.String()))
		return RFC3261BranchMagicCookie + "." + hex.EncodeToString(id[:]) + "." + token, nil
	}
	return GenerateBranch() + "." + token, nil
}

// ProxyLoopDetected compares this proxy's Via routing-input components.
// A changed routing decision is a spiral rather than a loop (RFC 5393 §4.2.2).
func ProxyLoopDetected(req *Request, ownHost string, ownPort int, routingInputs ...string) (bool, error) {
	token, err := ProxyLoopToken(req, routingInputs...)
	if err != nil {
		return false, err
	}
	for _, header := range req.GetHeaders("Via") {
		via, ok := header.(*ViaHeader)
		// RFC 5393 §4.2.2: identify our sent-by even if a peer used
		// another spelling of the same IPv6 address (RFC 5954 §4.2).
		if !ok || !equalURIHost(via.Host, ownHost) {
			continue
		}
		port := via.Port
		if port == 0 {
			port = DefaultPort(via.Transport)
		}
		targetPort := ownPort
		if targetPort == 0 {
			targetPort = DefaultPort(via.Transport)
		}
		if port != targetPort {
			continue
		}
		branch, _ := via.Params.Get("branch")
		if strings.HasPrefix(branch, RFC3261BranchMagicCookie) && strings.HasSuffix(branch, "."+token) {
			return true, nil
		}
	}
	return false, nil
}
