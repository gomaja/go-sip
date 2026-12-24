package sip

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gomaja/go-sip/internal/loglimit"
)

type TransactionRequestHandler func(req *Request, tx *ServerTx)
type UnhandledResponseHandler func(req *Response)
type ErrorHandler func(err error)

func (txl *TransactionLayer) defaultRequestHandler(r *Request, _ *ServerTx) {
	if n := txl.unhandledRequest.Record(); n > 0 {
		txl.log.Info("Unhandled SIP request", "method", MethodForLog(r.Method), "count", n)
	}
}

func (txl *TransactionLayer) defaultUnhandledRespHandler(r *Response) {
	if n := txl.unhandledResponse.Record(); n > 0 {
		txl.log.Info("Unhandled SIP response", "status", r.StatusCode, "count", n)
	}
}

type TransactionLayer struct {
	responseHookMu      sync.RWMutex
	responseHookFactory func(*Request, *ServerTx) (func(*Response) error, error)
	stopping            atomic.Bool
	tpl                 *TransportLayer
	reqHandler          TransactionRequestHandler
	unRespHandler       UnhandledResponseHandler

	// Admission and the pre-transaction challenge hook share serverTransactions.mu.
	maxServer, maxPerIP int
	pendingServer       map[ServerTxKey]struct{}
	serverByIP          map[netip.Addr]int
	sourceWarning       loglimit.Counter
	challenge           func(*Request) (*Response, error)
	acks                ackIndex

	clientTransactions      *transactionStore[ClientTxKey, *ClientTx]
	serverTransactions      *transactionStore[ServerTxKey, *ServerTx]
	unmatchedCancel         func(*Request)  // protected by serverTransactions.mu
	unmatchedCancelResponse func(*Response) // protected by clientTransactions.mu

	terminateOnConnClose       bool
	timers                     TimerConfig
	suppressUnhandledResponses bool
	allowNonInviteProvisional  bool

	log                *slog.Logger
	requestError       loglimit.Counter
	responseError      loglimit.Counter
	statelessError     loglimit.Counter
	unhandledRequest   loglimit.Counter
	unhandledResponse  loglimit.Counter
	unsupportedMessage loglimit.Counter
}

type TransactionLayerOption func(tpl *TransactionLayer)

// WithTransactionTimers copies the configuration; later caller mutations have no effect.
func WithTransactionTimers(timers TimerConfig) TransactionLayerOption {
	return func(l *TransactionLayer) { l.timers = timers }
}

// WithSuppressUnhandledResponses enables RFC 6026 §7.3 proxy suppression.
func WithSuppressUnhandledResponses(suppress bool) TransactionLayerOption {
	return func(l *TransactionLayer) { l.suppressUnhandledResponses = suppress }
}

// WithNonInviteProvisionalResponses explicitly overrides RFC 4320 §4.1 policy.
func WithNonInviteProvisionalResponses(allow bool) TransactionLayerOption {
	return func(l *TransactionLayer) { l.allowNonInviteProvisional = allow }
}

func WithTransactionLayerLogger(l *slog.Logger) TransactionLayerOption {
	return func(txl *TransactionLayer) {
		if l != nil {
			txl.log = l.With("caller", "TransactionLayer")
		}
	}
}

func WithTransactionLayerUnhandledResponseHandler(f func(r *Response)) TransactionLayerOption {
	return func(txl *TransactionLayer) {
		txl.unRespHandler = f
	}
}

// WithTransactionLayerTerminateOnConnClose enables termination of pending
// client and server transactions when the underlying connection closes,
// instead of waiting for timers to expire.
//
// Experimental
func WithTransactionLayerTerminateOnConnClose() TransactionLayerOption {
	return func(txl *TransactionLayer) {
		txl.terminateOnConnClose = true
	}
}

func NewTransactionLayer(tpl *TransportLayer, options ...TransactionLayerOption) *TransactionLayer {
	txl := &TransactionLayer{
		tpl:                  tpl,
		maxServer:            8192,
		maxPerIP:             512,
		serverByIP:           make(map[netip.Addr]int),
		pendingServer:        make(map[ServerTxKey]struct{}),
		acks:                 ackIndex{refs: make(map[ackKey]int)},
		timers:               DefaultTimers(),
		terminateOnConnClose: true,
		clientTransactions:   newTransactionStore[ClientTxKey, *ClientTx](),
		serverTransactions:   newTransactionStore[ServerTxKey, *ServerTx](),
	}
	txl.reqHandler = txl.defaultRequestHandler
	txl.unRespHandler = txl.defaultUnhandledRespHandler
	txl.log = DefaultLogger().With("caller", "TransactionLayer")

	for _, o := range options {
		o(txl)
	}

	// Internal dispatch must not mask transaction invariant failures.
	tpl.handlers = append(tpl.handlers, txl.handleMessage)

	notify := func(conn Connection) { txl.OnConnectionClose(conn) }
	if tpl.tcp != nil {
		tpl.tcp.onConnClose = notify
		tpl.tcp.rejectMalformed = txl.rejectMalformedRequest
	}
	if tpl.tls != nil {
		tpl.tls.onConnClose = notify
		tpl.tls.rejectMalformed = txl.rejectMalformedRequest
	}
	if tpl.ws != nil {
		tpl.ws.onConnClose = notify
		tpl.ws.rejectMalformed = txl.rejectMalformedRequest
	}
	if tpl.wss != nil {
		tpl.wss.onConnClose = notify
		tpl.wss.rejectMalformed = txl.rejectMalformedRequest
	}
	if tpl.sctp != nil {
		tpl.sctp.onConnClose = notify
	}

	return txl
}

func (txl *TransactionLayer) OnRequest(h TransactionRequestHandler) {
	txl.reqHandler = h
}

// OnUnmatchedCancel opts into stateless CANCEL processing (RFC 3261 §16.10).
// With no hook, the layer answers unmatched CANCELs with 481 (§9.2)
// or ignores them in stateless authentication mode (§8.2.7).
func (txl *TransactionLayer) OnUnmatchedCancel(h func(*Request)) {
	txl.serverTransactions.lock()
	txl.unmatchedCancel = h
	txl.serverTransactions.unlock()
}

// OnUnmatchedCancelResponse opts into proxy mode. The hook runs asynchronously
// even when unhandled responses are suppressed. Other unmatched responses are
// discarded. A nil hook restores normal UA handling.
func (txl *TransactionLayer) OnUnmatchedCancelResponse(h func(*Response)) {
	txl.clientTransactions.lock()
	txl.unmatchedCancelResponse = h
	txl.clientTransactions.unlock()
}

func (txl *TransactionLayer) dispatchUnmatchedCancel(req *Request, h func(*Request)) {
	if !txl.stopping.Load() {
		_ = callHandler(txl.log, "unmatched CANCEL", func() { h(req) })
	}
}

// OnConnectionClose is called when a reliable transport connection (TCP, TLS,
// WS, WSS) is closed by the remote side or due to a read error.
func (txl *TransactionLayer) OnConnectionClose(conn Connection) {
	if txl.terminateOnConnClose {
		txl.terminateClientTransactions(conn)
		txl.terminateServerTransactions(conn)
	}
}

func (txl *TransactionLayer) terminateClientTransactions(conn Connection) {
	txl.clientTransactions.mu.RLock()
	for _, tx := range txl.clientTransactions.items {
		if tx.conn == conn {
			go tx.connectionClosed(fmt.Errorf("connection closed: %w", ErrTransactionTransport))
		}
	}
	txl.clientTransactions.mu.RUnlock()
}

func (txl *TransactionLayer) terminateServerTransactions(conn Connection) {
	txl.serverTransactions.mu.RLock()
	for _, tx := range txl.serverTransactions.items {
		if tx.conn == conn {
			go tx.spinFsmWithError(server_input_transport_err,
				fmt.Errorf("connection closed: %w", ErrTransactionTransport))
		}
	}
	txl.serverTransactions.mu.RUnlock()
}

// handleMessage is entry for handling requests and responses from transport
func (txl *TransactionLayer) handleMessage(msg Message) {
	switch msg := msg.(type) {
	case *Request:
		if !msg.hasTransactionHeaders() {
			if !msg.IsAck() {
				txl.rejectMalformedRequest(msg, "invalid mandatory SIP headers")
			}
			return
		}
		txl.handleRequestBackground(msg)
	case *Response:
		if !msg.hasTransactionHeaders() {
			return
		}
		txl.handleResponseBackground(msg)
	default:
		if n := txl.unsupportedMessage.Record(); n > 0 {
			txl.log.Error("Unsupported SIP message", "count", n)
		}
	}
}

// RFC 3261 §§7.3.1, 7.3.3, 8.1.1 and 8.2.6.2. The accessors return
// only the first occurrence, so count the wire rows including compact aliases.
func (hs *headers) hasTransactionHeaders() bool {
	var from, to, callID, cseq int
	for _, h := range hs.headerOrder {
		switch CanonicalHeaderName(h.Name()) {
		case "from":
			from++
		case "to":
			to++
		case "call-id":
			// Also validate generic fields supplied by custom parsers.
			if !validCallID(h.Value()) {
				return false
			}
			callID++
		case "cseq":
			cseq++
		}
	}
	return from == 1 && to == 1 && callID == 1 && cseq == 1 &&
		hs.From() != nil && hs.To() != nil && hs.CallID() != nil && hs.CSeq() != nil &&
		hs.hasReplyVia()
}

// RFC 3261 §18.2.2 routes responses using the top Via. A missing port
// selects the transport default. A lower Via cannot replace a bad first hop.
func (hs *headers) hasReplyVia() bool {
	via := hs.Via()
	return via != nil && strings.EqualFold(via.ProtocolName, "SIP") && via.ProtocolVersion == "2.0" &&
		via.Host != "" && via.Transport != "" && via.Port >= 0 && via.Port <= 65535
}

func (txl *TransactionLayer) dispatchRequest(req *Request, tx *ServerTx) {
	if err := callHandler(txl.log, "request", func() { txl.reqHandler(req, tx) }); err != nil && tx != nil {
		tx.TerminateGracefully()
	}
}

func (txl *TransactionLayer) handleRequestBackground(req *Request) {
	if err := txl.handleRequest(req); err != nil {
		// Parser and transport errors may include a URI or raw headers.
		if n := txl.requestError.Record(); n > 0 {
			txl.log.Error("Server tx failed to handle request", "method", MethodForLog(req.Method), "count", n)
		}
	}
}

// MethodForLog limits diagnostics to known methods. An extension token may
// contain arbitrary peer-supplied data.
func MethodForLog(method RequestMethod) RequestMethod {
	for _, known := range [...]RequestMethod{
		INVITE, ACK, CANCEL, BYE, REGISTER, OPTIONS, SUBSCRIBE, NOTIFY,
		REFER, INFO, MESSAGE, PRACK, UPDATE, PUBLISH,
	} {
		if known == method {
			return known
		}
	}
	return "unknown"
}

func (txl *TransactionLayer) handleRequest(req *Request) error {
	key, err := makeServerTxKey(req, "")
	if err != nil {
		if !req.IsAck() {
			txl.rejectMalformedRequest(req, "invalid transaction key")
		}
		return err
	}
	// RFC 3261 §§8.2.6,17.2.3: ACK never creates a server transaction.
	if req.IsAck() {
		if tx, ok := txl.getServerTx(key); ok {
			if !tx.receiveAck(req) {
				go txl.dispatchRequest(req, nil)
			}
		} else if txl.matchesAcceptedAck(req) {
			go txl.dispatchRequest(req, nil)
		}
		return nil
	}
	return txl.serverTxRequest(req, key)
}

// RFC 3261 §§8.2.7, 16.3, 21.4.1. As with framing errors (§18.3),
// reject malformed requests statelessly and discard malformed responses.
func (txl *TransactionLayer) rejectMalformedRequest(req *Request, reason string) {
	if !req.hasReplyVia() {
		return
	}
	// A frame rejected before normal ingress still needs Via normalization.
	txl.tpl.normalizeRequestVia(req)
	// Build a minimal 400 response from whatever headers the request has.
	// NewResponseFromRequest safely skips nil CSeq, From, To, Call-ID.
	res := NewResponseFromRequest(req, StatusBadRequest, "Bad Request", nil)

	if err := txl.writeStateless(req, res); err != nil {
		if n := txl.statelessError.Record(); n > 0 {
			txl.log.Error("Failed to send stateless 400 for malformed request", "reason", reason, "method", MethodForLog(req.Method), "count", n)
		}
	}
}

// SetStatelessChallenge installs an optional authentication gate after
// retransmission matching and before server transaction creation. A nil
// response admits the request. The callback runs on the transport reader
// and must return promptly. ACK and CANCEL are never challenged.
func (txl *TransactionLayer) SetStatelessChallenge(f func(*Request) (*Response, error)) {
	txl.serverTransactions.lock()
	txl.challenge = f
	txl.serverTransactions.unlock()
}

func (txl *TransactionLayer) writeStateless(req *Request, res *Response) error {
	// RFC 3261 §§8.2.7, 19.3. Repeated requests get the same opaque tag.
	if res.To() != nil && req.hasTransactionHeaders() && !req.To().Params.Has("tag") && !req.IsCancel() {
		res.To().Params.Add("tag", txl.tpl.returnPathMAC("stateless-tag", req.Via(), req))
	}
	hook, err := txl.newResponseHook(req, nil)
	if err != nil {
		return err
	}
	if hook != nil {
		if err := callResponseHook(txl.log, hook, res); err != nil {
			return err
		}
	}
	if udp, ok := req.receivedConnection.(*UDPConnection); ok {
		return udp.writeMsg(res, 10*time.Second)
	}
	if req.receivedConnection != nil {
		return req.receivedConnection.WriteMsg(res)
	}
	return txl.tpl.WriteMsg(res)
}

func (txl *TransactionLayer) serverTxRequest(req *Request, key ServerTxKey) error {
	// Match retransmissions first, including a CANCEL whose INVITE has
	// since ended. A stateless request needs no connection or transaction.
	store := txl.serverTransactions
	inviteKey := key
	inviteKey.Method = INVITE
	ip := sourceIP(req.MessageData.Source())
	store.lock()
	if existing := store.items[key]; existing != nil {
		store.unlock()
		return existing.Receive(req)
	}
	if txl.stopping.Load() {
		store.unlock()
		return ErrTransactionTerminated
	}
	// A retransmission during setup shares the original response.
	if _, pending := txl.pendingServer[key]; pending {
		store.unlock()
		return nil
	}
	unmatched, challenge := txl.unmatchedCancel, txl.challenge
	target := store.items[inviteKey]
	if req.IsCancel() && target == nil && (unmatched != nil || challenge != nil) {
		store.unlock()
		if unmatched != nil {
			go txl.dispatchUnmatchedCancel(req, unmatched)
		}
		return nil
	}
	perIP := txl.maxPerIP > 0 && txl.serverByIP[ip] >= txl.maxPerIP
	if perIP || txl.maxServer > 0 && len(store.items)+len(txl.pendingServer) >= txl.maxServer {
		store.unlock()
		return txl.atCapacity(req, target, perIP)
	}
	txl.pendingServer[key] = struct{}{}
	txl.serverByIP[ip]++
	store.unlock()
	published := false
	defer func() {
		if !published {
			store.lock()
			delete(txl.pendingServer, key)
			txl.releaseServerSlot(ip)
			store.unlock()
		}
	}()

	if challenge != nil && !req.IsCancel() {
		var res *Response
		var err error
		if failure := callHandler(txl.log, "stateless challenge", func() { res, err = challenge(req) }); failure != nil || err != nil {
			res = NewResponseFromRequest(req, 500, "Server Internal Error", nil)
		}
		if res != nil {
			return txl.writeStateless(req, res)
		}
	}

	// Connections are singleflight operations
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := txl.tpl.serverRequestConnection(ctx, req)
	if err != nil {
		return fmt.Errorf("server tx get connection failed: %w", err)
	}
	if conn == nil {
		return fmt.Errorf("transport returned nil connection")
	}

	if txl.stopping.Load() {
		_, _ = conn.TryClose()
		return ErrTransactionTerminated
	}

	// Application middleware may re-enter the layer. Prepare it without
	// owning the store. The reservation protects the key until publication.
	tx := NewServerTx(key.String(), req, conn, txl.log, txl.timers)
	tx.allowNonInviteProvisional = txl.allowNonInviteProvisional
	tx.retryWrite = txl.tpl.inviteReconnect(req)
	hook, err := txl.newResponseHook(req, tx)
	if err != nil {
		// No handler will own this transaction if middleware setup fails.
		replyErr := tx.RespondInternalError()
		tx.Terminate()
		return errors.Join(err, replyErr)
	}
	tx.SetResponseHook(hook)

	store.lock()
	if txl.stopping.Load() {
		store.unlock()
		tx.Terminate()
		return ErrTransactionTerminated
	}
	// Match again after middleware and publish the CANCEL atomically with
	// the INVITE transition. No application callback runs under the lock.
	var cancelTarget func() error
	var tag string
	if req.IsCancel() {
		if target := store.items[inviteKey]; target != nil {
			cancelTarget, _, tag = target.claimCancel(req)
		}
		if cancelTarget != nil {
			// Run after releasing the store and queuing the CANCEL response.
			defer func() { _ = cancelTarget() }()
		} else if unmatched != nil {
			store.unlock()
			tx.Terminate()
			go txl.dispatchUnmatchedCancel(req, unmatched)
			return nil
		}
	}
	if err := tx.Init(); err != nil {
		store.unlock()
		tx.Terminate()
		return err
	}
	tx.mu.Lock()
	if tx.closed {
		tx.mu.Unlock()
		store.unlock()
		return ErrTransactionTerminated
	}
	tx.onClosed = func() {
		store.lock()
		delete(store.items, key)
		txl.releaseServerSlot(ip)
		store.unlock()
	}
	delete(txl.pendingServer, key)
	store.items[key] = tx
	published = true
	if req.IsInvite() {
		tx.ackIndex = &txl.acks
		// A response hook factory may already have used the transaction.
		if len(tx.acceptedAcks) > 0 {
			txl.acks.mu.Lock()
			for k := range tx.acceptedAcks {
				txl.acks.refs[k]++
			}
			txl.acks.mu.Unlock()
		}
	}
	tx.mu.Unlock()
	store.unlock()

	// RFC 3261 §9.2: a locally answered CANCEL owns a non-INVITE transaction.
	if req.IsCancel() {
		status, reason := 481, "Call/Transaction Does Not Exist"
		if cancelTarget != nil {
			status, reason = 200, "OK"
		}
		response := NewResponseFromRequest(req, status, reason, nil)
		if to := response.To(); to != nil && tag != "" {
			to.Params.Add("tag", tag)
		}
		err := tx.respondCancel(response)
		if err != nil {
			// No request handler owns this CANCEL to clean up a failed response.
			tx.TerminateGracefully()
		}
		return err
	}
	// Keep the ingress headers for transaction-generated responses.
	// The handler's clone shares the local To tag (RFC 3261 §8.2.6.2).
	go txl.dispatchRequest(req.Clone(), tx)
	return nil
}

func (txl *TransactionLayer) handleResponseBackground(res *Response) {
	if err := txl.handleResponse(res); err != nil {
		if n := txl.responseError.Record(); n > 0 {
			txl.log.Error("Client tx failed to handle response", "status", res.StatusCode, "count", n)
		}
	}
}

func (txl *TransactionLayer) handleResponse(res *Response) error {
	key, err := ClientTxKeyMake(res)
	if err != nil {
		return fmt.Errorf("make key failed: %w", err)
	}

	tx, exists := txl.getClientTx(key)
	if !exists {
		// RFC 3261 §§16.10–16.11 and RFC 6026 §§7.3, 8.9. Only a
		// stateless CANCEL can bypass the stateful proxy's discard rule.
		txl.clientTransactions.mu.RLock()
		h := txl.unmatchedCancelResponse
		txl.clientTransactions.mu.RUnlock()
		if h != nil {
			if res.IsCancel() {
				go func() {
					if !txl.stopping.Load() {
						_ = callHandler(txl.log, "unmatched CANCEL response", func() { h(res) })
					}
				}()
			}
			return nil
		}
		if !txl.suppressUnhandledResponses {
			return callHandler(txl.log, "unhandled response", func() { txl.unRespHandler(res) })
		}
		return nil
	}

	tx.Receive(res)
	return nil
}

func (txl *TransactionLayer) Request(ctx context.Context, req *Request) (*ClientTx, error) {
	tx, err := txl.NewClientTransaction(ctx, req)
	if err != nil {
		return nil, err
	}

	if err := tx.Init(); err != nil {
		tx.Terminate()
		return nil, err
	}
	return tx, nil
}

func (txl *TransactionLayer) NewClientTransaction(ctx context.Context, req *Request) (*ClientTx, error) {
	if req.IsAck() {
		return nil, fmt.Errorf("ACK request must be sent directly through transport")
	}

	key, err := ClientTxKeyMake(req)
	if err != nil {
		return nil, err
	}

	tx, err := txl.clientTxRequest(ctx, req, key)
	if err != nil {
		return nil, err
	}
	return tx, nil
}

func (txl *TransactionLayer) clientTxRequest(ctx context.Context, req *Request, key ClientTxKey) (*ClientTx, error) {
	if txl.stopping.Load() {
		return nil, ErrTransactionTerminated
	}
	conn, err := txl.tpl.ClientRequestConnection(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("client transcation failed to request connection: %w", err)
	}

	return txl.registerClient(req, key, conn, nil)
}

func (txl *TransactionLayer) registerClient(req *Request, key ClientTxKey, conn Connection, branch *failoverBranch) (*ClientTx, error) {
	txl.clientTransactions.lock()
	if txl.stopping.Load() {
		txl.clientTransactions.unlock()
		_, _ = conn.TryClose()
		return nil, ErrTransactionTerminated
	}
	_, exists := txl.clientTransactions.items[key]
	if exists {
		txl.clientTransactions.unlock()
		if _, closeErr := conn.TryClose(); closeErr != nil {
			txl.log.Debug("Failed to release connection", "error", closeErr)
		}
		return nil, fmt.Errorf("client transaction %q already exists", key)
	}
	tx := newClientTx(key.String(), req, conn, txl.log, branch, txl.timers)

	txl.clientTransactions.items[key] = tx
	tx.onClosed = func() { txl.clientTransactions.drop(key) }
	txl.clientTransactions.unlock()
	return tx, nil
}

func (txl *TransactionLayer) Respond(res *Response) (*ServerTx, error) {
	key, err := ServerTxKeyMake(res)
	if err != nil {
		return nil, err
	}

	tx, exists := txl.getServerTx(key)
	if !exists {
		return nil, fmt.Errorf("transaction does not exists")
	}

	err = tx.Respond(res)
	if err != nil {
		return nil, err
	}

	return tx, nil
}

// RFC 3261 §§17.1.3,17.2.3.
func (txl *TransactionLayer) getClientTx(key ClientTxKey) (*ClientTx, bool) {
	return txl.clientTransactions.get(key)
}
func (txl *TransactionLayer) getServerTx(key ServerTxKey) (*ServerTx, bool) {
	return txl.serverTransactions.get(key)
}

func (txl *TransactionLayer) Close() {
	txl.stopping.Store(true)
	txl.clientTransactions.terminateAll()
	txl.serverTransactions.terminateAll()
	txl.log.Debug("transaction layer closed")
}

func (txl *TransactionLayer) Transport() *TransportLayer {
	return txl.tpl
}

// Timers returns an independent value copy.
func (txl *TransactionLayer) Timers() TimerConfig { return txl.timers }

// Shutdown prevents new transactions and waits for existing transactions to finish.
// A deadline forces termination of the remaining transactions.
func (txl *TransactionLayer) Shutdown(ctx context.Context) error {
	txl.stopping.Store(true)
	var pending []Transaction
	txl.clientTransactions.mu.RLock()
	for _, tx := range txl.clientTransactions.items {
		pending = append(pending, tx)
	}
	txl.clientTransactions.mu.RUnlock()
	txl.serverTransactions.mu.RLock()
	for _, tx := range txl.serverTransactions.items {
		pending = append(pending, tx)
	}
	txl.serverTransactions.mu.RUnlock()
	for _, tx := range pending {
		select {
		case <-tx.Done():
		case <-ctx.Done():
			txl.Close()
			return ctx.Err()
		}
	}
	return nil
}

// SetServerResponseHook configures a per-transaction hook before Init, including
// automatically generated responses and retransmissions. The transaction is nil
// for stateless responses. A nil factory disables it.
func (txl *TransactionLayer) SetServerResponseHook(factory func(*Request, *ServerTx) (func(*Response) error, error)) {
	txl.responseHookMu.Lock()
	txl.responseHookFactory = factory
	txl.responseHookMu.Unlock()
}

func (txl *TransactionLayer) newResponseHook(req *Request, tx *ServerTx) (func(*Response) error, error) {
	txl.responseHookMu.RLock()
	factory := txl.responseHookFactory
	txl.responseHookMu.RUnlock()
	if factory == nil {
		return nil, nil
	}
	var hook func(*Response) error
	var err error
	if failure := callHandler(txl.log, "response hook factory", func() { hook, err = factory(req, tx) }); failure != nil {
		return nil, failure
	}
	return hook, err
}
