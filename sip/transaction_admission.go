package sip

import (
	"net/netip"
	"sync"
	"time"
)

// WithServerTransactionLimits limits live server transactions, including setup
// in progress. Zero selects the default (8192 total, 512 per IPv4 /32 or IPv6 /64).
// Negative values disable the corresponding limit.
func WithServerTransactionLimits(total, perIP int) TransactionLayerOption {
	return func(txl *TransactionLayer) {
		if total != 0 {
			txl.maxServer = total
		}
		if perIP != 0 {
			txl.maxPerIP = perIP
		}
	}
}

// Only the observed socket address is authoritative. Missing addresses
// share one bucket, independent of the peer's Via and source port.
func sourceIP(source string) netip.Addr {
	peer, _ := netip.ParseAddrPort(source)
	ip := peer.Addr().Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}

// Keep one counter per limit, independent of the number of sources.
// The caller logs outside the admission and counter locks.
type limitWarning struct {
	mu      sync.Mutex
	last    time.Time
	dropped int
}

func (w *limitWarning) record() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dropped++
	now := time.Now()
	if now.Sub(w.last) < time.Minute {
		return 0
	}
	count := w.dropped
	w.last, w.dropped = now, 0
	return count
}

// Caller owns serverTransactions.mu. Both setup and published transactions
// hold a source slot.
func (txl *TransactionLayer) releaseServerSlot(ip netip.Addr) {
	txl.serverByIP[ip]--
	if txl.serverByIP[ip] == 0 {
		delete(txl.serverByIP, ip)
	}
}

// RFC 3261 §§9.2, 21.5.4. At capacity, an existing INVITE still processes
// its CANCEL once. Repeating the 200 needs no additional transaction.
func (txl *TransactionLayer) atCapacity(req *Request, target *ServerTx, perIP bool) error {
	if req.IsCancel() && target != nil {
		finish, ok, tag := target.claimCancel(req)
		if ok {
			defer func() { _ = finish() }()
			res := NewResponseFromRequest(req, 200, "OK", nil)
			if tag != "" && res.To() != nil {
				res.To().Params.Add("tag", tag)
			}
			// One reply in flight per INVITE keeps a stalled writer off
			// the reader without spawning a worker for every duplicate.
			if target.cancelReplyPending.CompareAndSwap(false, true) {
				go func() {
					defer target.cancelReplyPending.Store(false)
					_ = callHandler(txl.log, "stateless CANCEL", func() {
						if err := txl.writeStateless(req, res); err != nil {
							txl.log.Error("Failed to send stateless CANCEL response")
						}
					})
				}()
			}
			return nil
		}
	}
	if perIP {
		if count := txl.sourceWarning.record(); count > 0 {
			txl.log.Warn("SIP source transaction limit reached", "count", count)
		}
		return nil
	}
	res := NewResponseFromRequest(req, 503, "Service Unavailable", nil)
	res.AppendHeader(NewHeader("Retry-After", "1"))
	return txl.writeStateless(req, res)
}

// RFC 3261 §§13.2.2.4, 17.2.3 and RFC 6026 §7.1. A fork can have
// several successful dialogs. Multiple transactions can share an identity.
type ackKey struct {
	callID, from, to string
	seq              uint32
}

func dialogAckKey(m Message) (ackKey, bool) {
	if m.CallID() == nil || m.From() == nil || m.To() == nil || m.CSeq() == nil {
		return ackKey{}, false
	}
	k := ackKey{m.CallID().Value(), m.From().Params.GetOr("tag", ""), m.To().Params.GetOr("tag", ""), m.CSeq().SeqNo}
	return k, k.from != "" && k.to != ""
}

// Independent lock: the store can enter a transaction while matching
// CANCEL. The FSM publishes ACK keys before queuing the 2xx write and
// must never acquire the store lock in the reverse order.
type ackIndex struct {
	mu   sync.RWMutex
	refs map[ackKey]int
}

func (tx *ServerTx) acceptDialog(res *Response) {
	k, ok := dialogAckKey(res)
	if !ok {
		return
	}
	if _, exists := tx.acceptedAcks[k]; exists {
		return
	}
	if tx.acceptedAcks == nil {
		tx.acceptedAcks = make(map[ackKey]struct{})
	}
	tx.acceptedAcks[k] = struct{}{}
	if idx := tx.ackIndex; idx != nil {
		idx.mu.Lock()
		idx.refs[k]++
		idx.mu.Unlock()
	}
}

func (tx *ServerTx) removeDialogs() {
	if idx := tx.ackIndex; idx != nil && len(tx.acceptedAcks) > 0 {
		idx.mu.Lock()
		for k := range tx.acceptedAcks {
			idx.refs[k]--
			if idx.refs[k] == 0 {
				delete(idx.refs, k)
			}
		}
		idx.mu.Unlock()
	}
	tx.acceptedAcks = nil
}

func (txl *TransactionLayer) matchesAcceptedAck(req *Request) bool {
	k, ok := dialogAckKey(req)
	if !ok {
		return false
	}
	txl.acks.mu.RLock()
	found := txl.acks.refs[k] > 0
	txl.acks.mu.RUnlock()
	return found
}
