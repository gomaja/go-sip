package sip

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

type TransactionRequestHandler func(req *Request, tx *ServerTx)
type UnhandledResponseHandler func(req *Response)
type ErrorHandler func(err error)

func defaultRequestHandler(r *Request, tx *ServerTx) {
	DefaultLogger().Info("Unhandled sip request. OnRequest handler not added", "caller", "transactionLayer", "msg", r.Short())
}

func defaultUnhandledRespHandler(r *Response) {
	DefaultLogger().Info("TransactionLayer: Unhandled sip response. Possible retransmissions. Set UnhandledResponseHandler", "caller", "transactionLayer", "msg", r.Short())
}

type TransactionLayer struct {
	responseHookMu      sync.RWMutex
	responseHookFactory func(*Request, *ServerTx) (func(*Response) error, error)
	stopping            atomic.Bool
	tpl                 *TransportLayer
	reqHandler          TransactionRequestHandler
	unRespHandler       UnhandledResponseHandler

	clientTransactions *transactionStore[ClientTxKey, *ClientTx]
	serverTransactions *transactionStore[ServerTxKey, *ServerTx]

	terminateOnConnClose       bool
	timers                     TimerConfig
	suppressUnhandledResponses bool
	allowNonInviteProvisional  bool

	log *slog.Logger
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
		timers:               DefaultTimers(),
		terminateOnConnClose: true,
		clientTransactions:   newTransactionStore[ClientTxKey, *ClientTx](),
		serverTransactions:   newTransactionStore[ServerTxKey, *ServerTx](),

		reqHandler:    defaultRequestHandler,
		unRespHandler: defaultUnhandledRespHandler,
	}
	txl.log = DefaultLogger().With("caller", "TransactionLayer")

	for _, o := range options {
		o(txl)
	}

	//Send all transport messages to our transaction layer
	tpl.OnMessage(txl.handleMessage)

	notify := func(conn Connection) { txl.OnConnectionClose(conn) }
	if tpl.tcp != nil {
		tpl.tcp.onConnClose = notify
	}
	if tpl.tls != nil {
		tpl.tls.onConnClose = notify
	}
	if tpl.ws != nil {
		tpl.ws.onConnClose = notify
	}
	if tpl.wss != nil {
		tpl.wss.onConnClose = notify
	}
	if tpl.sctp != nil {
		tpl.sctp.onConnClose = notify
	}

	return txl
}

func (txl *TransactionLayer) OnRequest(h TransactionRequestHandler) {
	txl.reqHandler = h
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
			go tx.spinFsmWithError(client_input_transport_err,
				fmt.Errorf("connection closed: %w", ErrTransactionTransport))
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
	// Having concurency here we increased throghput but also solving deadlock
	// Current client transactions are blocking on passUp and this may block when calling tx.Receive
	// forking here can remove this

	switch msg := msg.(type) {
	case *Request:
		txl.handleRequestBackground(msg)
	case *Response:
		txl.handleResponseBackground(msg)
	default:
		txl.log.Error("unsupported message, skip it")
	}
}

func (txl *TransactionLayer) handleRequestBackground(req *Request) {
	if err := txl.handleRequest(req); err != nil {
		txl.log.Error("Server tx failed to handle request", "error", err, "req", req.StartLine())
	}
}

func (txl *TransactionLayer) handleRequest(req *Request) error {
	key, err := makeServerTxKey(req, "")
	if err != nil {
		if !req.IsAck() {
			txl.rejectMalformedRequest(req, err)
		}
		return err
	}
	// RFC 3261 §§8.2.6,17.2.3: ACK never creates a server transaction.
	if req.IsAck() {
		if tx, ok := txl.getServerTx(key); ok {
			if !tx.receiveAck(req) {
				go txl.reqHandler(req, nil)
			}
		} else if txl.matchesAcceptedAck(req) {
			go txl.reqHandler(req, nil)
		}
		return nil
	}
	return txl.serverTxRequest(req, key)
}

// rejectMalformedRequest sends a stateless 400 Bad Request response when a
// request is too malformed to create a transaction (e.g. missing CSeq or Via).
//
// Per RFC 3261 Section 8.2:
//
//	If a UAS does not understand a header field in a request (that is,
//	the header field is not defined in this specification or in any
//	installed extensions), the server MUST ignore that header field and
//	continue processing the message.
//
// And Section 16.3 (Request Validation):
//
//	If the request contains a malformed header field that the proxy
//	requires, the proxy SHOULD return a 400 (Bad Request) response.
//
// Without this, the sender retransmits indefinitely because it never
// receives any response.
func (txl *TransactionLayer) rejectMalformedRequest(req *Request, reason error) {
	// Build a minimal 400 response from whatever headers the request has.
	// NewResponseFromRequest safely skips nil CSeq, From, To, Call-ID.
	res := NewResponseFromRequest(req, StatusBadRequest, "Bad Request", nil)

	var err error
	txl.responseHookMu.RLock()
	factory := txl.responseHookFactory
	txl.responseHookMu.RUnlock()
	if factory != nil {
		var hook func(*Response) error
		hook, err = factory(req, nil)
		if err == nil && hook != nil {
			err = hook(res)
		}
	}
	if err != nil {
		txl.log.Error("Stateless response middleware failed", "error", err)
		return
	}
	if req.receivedConnection != nil {
		err = req.receivedConnection.WriteMsg(res)
	} else {
		err = txl.tpl.WriteMsg(res)
	}
	if err != nil {
		txl.log.Error("Failed to send stateless 400 for malformed request",
			"error", err,
			"reason", reason.Error(),
			"req", req.StartLine(),
		)
	}
}

func (txl *TransactionLayer) serverTxRequest(req *Request, key ServerTxKey) error {
	txl.serverTransactions.lock()
	tx, exists := txl.serverTransactions.items[key]
	if exists {
		txl.serverTransactions.unlock()
		if err := tx.Receive(req); err != nil {
			return fmt.Errorf("failed to receive req: %w", err)
		}
		return nil
	}
	txl.serverTransactions.unlock()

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

	txl.serverTransactions.lock()
	tx, exists = txl.serverTransactions.items[key]
	if exists {
		txl.serverTransactions.unlock()
		if _, closeErr := conn.TryClose(); closeErr != nil {
			txl.log.Debug("Failed to release connection", "error", closeErr)
		}

		if err := tx.Receive(req); err != nil {
			return fmt.Errorf("failed to receive req: %w", err)
		}
		return nil
	}

	if txl.stopping.Load() {
		txl.serverTransactions.unlock()
		_, _ = conn.TryClose()
		return ErrTransactionTerminated
	}
	tx = NewServerTx(key.String(), req, conn, txl.log, txl.timers)
	tx.allowNonInviteProvisional = txl.allowNonInviteProvisional
	txl.responseHookMu.RLock()
	factory := txl.responseHookFactory
	txl.responseHookMu.RUnlock()
	if factory != nil {
		hook, hookErr := factory(req, tx)
		if hookErr != nil {
			txl.serverTransactions.unlock()
			tx.Terminate()
			return hookErr
		}
		tx.SetResponseHook(hook)
	}
	tx.onClosed = func() { txl.serverTransactions.drop(key) }
	if err := tx.Init(); err != nil {
		txl.serverTransactions.unlock()
		// Init failed: this tx never reaches delete(), so release the connection
		// reference serverRequestConnection took here (mirrors the conn.TryClose
		// the client path does when it discards a transaction).
		if _, closeErr := conn.TryClose(); closeErr != nil {
			txl.log.Debug("Failed to release connection", "error", closeErr)
		}
		return err
	}

	// put tx to store
	txl.serverTransactions.items[key] = tx
	txl.serverTransactions.unlock()

	// RFC 3261 §9.2: CANCEL always owns a dedicated non-INVITE transaction.
	if req.IsCancel() {
		inviteKey := key
		inviteKey.Method = INVITE
		txl.serverTransactions.mu.RLock()
		target, matched := txl.serverTransactions.items[inviteKey]
		var cancelTarget func() error
		tag := ""
		if matched {
			cancelTarget, matched, tag = target.claimCancel(req)
		}
		txl.serverTransactions.mu.RUnlock()
		status, reason := 481, "Call/Transaction Does Not Exist"
		if matched {
			status, reason = 200, "OK"
		}
		response := NewResponseFromRequest(req, status, reason, nil)
		if tag != "" {
			response.To().Params.Add("tag", tag)
		}
		err := tx.Respond(response)
		if cancelTarget != nil {
			_ = cancelTarget()
		}
		return err
	}
	// Request handlers execute outside transaction and store ownership.
	go txl.reqHandler(req, tx)
	return nil
}

func (txl *TransactionLayer) handleResponseBackground(res *Response) {
	if err := txl.handleResponse(res); err != nil {
		txl.log.Error("Client tx failed to handle response", "error", err)
	}
}

func (txl *TransactionLayer) handleResponse(res *Response) error {
	key, err := ClientTxKeyMake(res)
	if err != nil {
		return fmt.Errorf("make key failed: %w", err)
	}

	tx, exists := txl.getClientTx(key)
	if !exists {
		// RFC 3261 - 17.1.1.2.
		// Not matched responses should be passed directly to the UA
		if !txl.suppressUnhandledResponses {
			txl.unRespHandler(res)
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
	tx := NewClientTx(key.String(), req, conn, txl.log, txl.timers)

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

// RFC 3261 §13.2.2.4: a 2xx ACK has a new branch; match its dialog identity.
func (txl *TransactionLayer) matchesAcceptedAck(req *Request) bool {
	txl.serverTransactions.mu.RLock()
	items := make([]*ServerTx, 0, len(txl.serverTransactions.items))
	for _, tx := range txl.serverTransactions.items {
		items = append(items, tx)
	}
	txl.serverTransactions.mu.RUnlock()
	for _, tx := range items {
		tx.mu.Lock()
		matched := tx.matchesAcceptedAckUnsafe(req)
		tx.mu.Unlock()
		if matched {
			return true
		}
	}
	return false
}

func sameAckDialog(req *Request, res *Response) bool {
	if req.CallID() == nil || res.CallID() == nil || req.CSeq() == nil || res.CSeq() == nil || req.To() == nil || res.To() == nil || req.From() == nil || res.From() == nil {
		return false
	}
	to, ok := req.To().Params.Get("tag")
	remote, remoteOK := req.From().Params.Get("tag")
	resTo, _ := res.To().Params.Get("tag")
	resFrom, _ := res.From().Params.Get("tag")
	return ok && remoteOK && to != "" && remote != "" && to == resTo && remote == resFrom && req.CallID().Value() == res.CallID().Value() && req.CSeq().SeqNo == res.CSeq().SeqNo
}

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
// for stateless malformed-request responses. A nil factory disables it.
func (txl *TransactionLayer) SetServerResponseHook(factory func(*Request, *ServerTx) (func(*Response) error, error)) {
	txl.responseHookMu.Lock()
	txl.responseHookFactory = factory
	txl.responseHookMu.Unlock()
}
