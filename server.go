package gosip

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	"github.com/gomaja/go-sctp"
	"github.com/gomaja/go-sip/internal/loglimit"
	"github.com/gomaja/go-sip/sip"
)

type listenReadyKey struct{}

// WithListenReady signals ready after the listener is registered for outbound use.
func WithListenReady(ctx context.Context, ready chan<- struct{}) context.Context {
	return WithListenReadyFunc(ctx, func(_, _ string) {
		select {
		case ready <- struct{}{}:
		case <-ctx.Done():
		}
	})
}

// WithListenReadyFunc calls ready with the application transport and listen address.
func WithListenReadyFunc(ctx context.Context, ready func(network, addr string)) context.Context {
	return context.WithValue(ctx, listenReadyKey{}, ready)
}

func listenReadyCtx(ctx context.Context, network, addr string) {
	if ready, ok := ctx.Value(listenReadyKey{}).(func(string, string)); ok && ready != nil {
		ready(network, addr)
	}
}

// RequestHandler is a callback that will be called on the incoming request
type RequestHandler func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error

// Server is a SIP server
type Server struct {
	*UserAgent

	// requestHandlers map of all registered request handlers
	requestHandlers map[sip.RequestMethod]RequestHandler
	noRouteHandler  RequestHandler

	log             *slog.Logger
	noRouteWarning  loglimit.Counter
	middlewareError loglimit.Counter
	handlerError    loglimit.Counter
	handlerPanic    loglimit.Counter
	finalError      loglimit.Counter

	challenge           func(*sip.Request) (*sip.Response, error)
	requestMiddlewares  []func(context.Context, *sip.Request) error
	responseMiddlewares []func(context.Context, *sip.Request, *sip.Response) error
	allow               []sip.RequestMethod
	supported           []string
	mu                  sync.Mutex
	configMu            sync.RWMutex
	shutdownCtx         context.Context
	shutdownCancel      context.CancelFunc
	stopping            bool
	active              int
	drained             chan struct{}
	listeners           map[io.Closer]bool
}

type ServerOption func(s *Server) error

// WithServerLogger allows customizing server logger
func WithServerLogger(logger *slog.Logger) ServerOption {
	return func(s *Server) error {
		s.log = logger
		return nil
	}
}

// WithStatelessDigest authenticates new requests before allocating server
// transactions (RFC 3261 §§8.2.7, 26.3.2.4). Only accepted requests reach
// request middleware. Response middleware also runs for 401/407 responses.
// The lookup runs on the transport reader and must be fast and concurrent.
// ACK and CANCEL are handled by the transaction layer without a challenge.
func WithStatelessDigest(v *DigestVerifier, lookup func(username string) (password string, ok bool)) ServerOption {
	return func(s *Server) error {
		if v == nil || lookup == nil {
			return errors.New("stateless digest requires a verifier and a credential lookup")
		}
		s.challenge = func(req *sip.Request) (*sip.Response, error) { return v.challengeRequest(req, lookup) }
		return nil
	}
}

// NewServer creates new instance of SIP server handle.
// Allows creating server transaction handlers
// It uses User Agent transport and transaction layer
func NewServer(ua *UserAgent, options ...ServerOption) (*Server, error) {
	s, err := newBaseServer(ua, options...)
	if err != nil {
		return nil, err
	}

	// Handle our transaction layer requests
	s.tx.SetServerResponseHook(s.newResponseHook)
	s.tx.SetStatelessChallenge(s.challenge)
	s.tx.OnRequest(s.handleRequest)
	return s, nil
}

func newBaseServer(ua *UserAgent, options ...ServerOption) (*Server, error) {
	s := &Server{
		UserAgent: ua,
		// userAgent:           "go-sip",
		// dnsResolver:         net.DefaultResolver,
		listeners:       make(map[io.Closer]bool),
		requestHandlers: make(map[sip.RequestMethod]RequestHandler),
		// log:                 log.Logger.With().Str("caller", "Server").Logger(),
		log: sip.DefaultLogger().With("caller", "Server"),
	}
	s.shutdownCtx, s.shutdownCancel = context.WithCancel(context.Background())
	s.drained = make(chan struct{})
	close(s.drained)
	for _, o := range options {
		if err := o(s); err != nil {
			s.shutdownCancel()
			return nil, err
		}
	}

	s.noRouteHandler = s.defaultUnhandledHandler
	ua.mu.Lock()
	if ua.stopping {
		ua.mu.Unlock()
		s.shutdownCancel()
		return nil, ErrServerShutdown
	}
	ua.servers = append(ua.servers, s)
	ua.mu.Unlock()

	return s, nil
}

// ListenAndServe starts an unsecured listener.
// Network supported: udp, tcp, ws, sctp (including their address-family variants).
func (srv *Server) ListenAndServe(ctx context.Context, network string, addr string) error {
	if srv.isStopping() {
		return ErrServerShutdown
	}
	network = strings.ToLower(network)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	switch network {
	case "udp", "udp4", "udp6":
		// resolve local UDP endpoint
		laddr, err := net.ResolveUDPAddr(network, addr)
		if err != nil {
			return fmt.Errorf("fail to resolve address. err=%w", err)
		}

		udpConn, err := net.ListenUDP(network, laddr)
		if err != nil {
			return fmt.Errorf("listen udp error. err=%w", err)
		}

		stopWatch := srv.watchServeContext(ctx, udpConn)
		defer stopWatch()
		return srv.tp.ServeUDPWithReady(udpConn, func() { listenReadyCtx(ctx, "udp", udpConn.LocalAddr().String()) })

	case "sctp", "sctp4", "sctp6":
		listener, err := srv.tp.SCTPTransport().Listen(network, addr)
		if err != nil {
			return fmt.Errorf("listen SCTP: %w", err)
		}
		stopWatch := srv.watchServeContext(ctx, listener)
		defer stopWatch()
		return srv.tp.ServeSCTPWithReady(listener, func() { listenReadyCtx(ctx, "sctp", listener.Addr().String()) })
	case "tcp", "tcp4", "tcp6":
		laddr, err := net.ResolveTCPAddr(network, addr)
		if err != nil {
			return fmt.Errorf("fail to resolve address. err=%w", err)
		}

		conn, err := net.ListenTCP(network, laddr)
		if err != nil {
			return fmt.Errorf("listen tcp error. err=%w", err)
		}

		stopWatch := srv.watchServeContext(ctx, conn)
		defer stopWatch()
		return srv.tp.ServeTCPWithReady(conn, func() { listenReadyCtx(ctx, "tcp", conn.Addr().String()) })
	case "ws", "ws4", "ws6":
		ipv := network[2:]
		network = "tcp" + ipv
		laddr, err := net.ResolveTCPAddr(network, addr)
		if err != nil {
			return fmt.Errorf("fail to resolve address. err=%w", err)
		}

		conn, err := net.ListenTCP(network, laddr)
		if err != nil {
			return fmt.Errorf("listen tcp error. err=%w", err)
		}

		stopWatch := srv.watchServeContext(ctx, conn)
		defer stopWatch()
		return srv.tp.ServeWSWithReady(conn, func() { listenReadyCtx(ctx, "ws", conn.Addr().String()) })
	}
	return sip.ErrTransportNotSuported
}

// ListenAndServeTLS starts a secured listener.
// Network supported: tls, wss, tcp, tcp4, tcp6, ws, ws4, ws6
func (srv *Server) ListenAndServeTLS(ctx context.Context, network string, addr string, conf *tls.Config) error {
	if srv.isStopping() {
		return ErrServerShutdown
	}
	network = strings.ToLower(network)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var err error
	network, tcpNetwork, err := tlsListenNetwork(network)
	if err != nil {
		return err
	}

	switch network {
	case "tls", "wss":
		laddr, err := net.ResolveTCPAddr(tcpNetwork, addr)
		if err != nil {
			return fmt.Errorf("fail to resolve address. err=%w", err)
		}

		listener, err := tls.Listen(tcpNetwork, laddr.String(), listenerTLSConfig(conf))
		if err != nil {
			return fmt.Errorf("listen tls error. err=%w", err)
		}

		stopWatch := srv.watchServeContext(ctx, listener)
		defer stopWatch()
		ready := func() { listenReadyCtx(ctx, network, listener.Addr().String()) }

		if network == "wss" {
			return srv.tp.ServeWSSWithReady(listener, ready)
		}

		return srv.tp.ServeTLSWithReady(listener, ready)
	}

	return sip.ErrTransportNotSuported
}

func listenerTLSConfig(conf *tls.Config) *tls.Config {
	if conf == nil {
		return nil
	}
	conf = conf.Clone()
	// RFC 8996 §3: TLS 1.0 and TLS 1.1 must not be negotiated.
	if conf.MinVersion == 0 {
		conf.MinVersion = tls.VersionTLS12
	}
	return conf
}

// watchServeContext closes the listener on cancellation and joins its watcher on return.
func (srv *Server) watchServeContext(ctx context.Context, closer io.Closer) func() {
	ctx, cancel := context.WithCancel(ctx)
	srv.mu.Lock()
	if srv.stopping {
		_ = closer.Close()
	}
	_, packet := closer.(net.PacketConn)
	if srv.listeners == nil {
		srv.listeners = make(map[io.Closer]bool)
	}
	srv.listeners[closer] = packet
	srv.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			srv.log.Error("Failed to close listener", "error", err)
		}
	}()
	return func() { cancel(); <-done; srv.mu.Lock(); delete(srv.listeners, closer); srv.mu.Unlock() }
}

// tlsListenNetwork separates the application protocol from the TCP address family.
func tlsListenNetwork(network string) (transport, tcpNetwork string, err error) {
	network = strings.ToLower(network)
	family := ""
	if strings.HasSuffix(network, "4") || strings.HasSuffix(network, "6") {
		family = network[len(network)-1:]
		network = network[:len(network)-1]
	}
	switch network {
	case "tcp", "tls":
		transport = "tls"
	case "ws", "wss":
		transport = "wss"
	default:
		return "", "", sip.ErrTransportNotSuported
	}
	return transport, "tcp" + family, nil
}

// ServeUDP starts serving request on UDP type listener.
func (srv *Server) ServeUDP(l net.PacketConn) error {
	if srv.isStopping() {
		return ErrServerShutdown
	}
	stop := srv.watchServeContext(context.Background(), l)
	defer stop()
	return srv.tp.ServeUDP(l)
}

// ServeTCP starts serving request on TCP type listener.
func (srv *Server) ServeTCP(l net.Listener) error {
	if srv.isStopping() {
		return ErrServerShutdown
	}
	stop := srv.watchServeContext(context.Background(), l)
	defer stop()
	return srv.tp.ServeTCP(l)
}

// ServeSCTP starts serving SIP messages on an SCTP association listener.
func (srv *Server) ServeSCTP(l *sctp.Listener) error {
	if srv.isStopping() {
		return ErrServerShutdown
	}
	stop := srv.watchServeContext(context.Background(), l)
	defer stop()
	return srv.tp.ServeSCTP(l)
}

// ServeTLS starts serving request on TLS type listener.
func (srv *Server) ServeTLS(l net.Listener) error {
	if srv.isStopping() {
		return ErrServerShutdown
	}
	stop := srv.watchServeContext(context.Background(), l)
	defer stop()
	return srv.tp.ServeTLS(l)
}

// ServeWS starts serving request on WS type listener.
func (srv *Server) ServeWS(l net.Listener) error {
	if srv.isStopping() {
		return ErrServerShutdown
	}
	stop := srv.watchServeContext(context.Background(), l)
	defer stop()
	return srv.tp.ServeWS(l)
}

// ServeWSS starts serving requests on a WSS listener.
func (srv *Server) ServeWSS(l net.Listener) error {
	if srv.isStopping() {
		return ErrServerShutdown
	}
	stop := srv.watchServeContext(context.Background(), l)
	defer stop()
	return srv.tp.ServeWSS(l)
}

// handleRequest is handling transaction layer
func (srv *Server) handleRequest(req *sip.Request, tx *sip.ServerTx) {
	srv.dispatchRequest(req, tx, nil)
}

func (srv *Server) dispatchRequest(req *sip.Request, tx *sip.ServerTx, handler RequestHandler) {
	if !srv.admit() {
		if tx != nil {
			_ = tx.Respond(sip.NewResponseFromRequest(req, 503, "Service Unavailable", nil))
			tx.TerminateGracefully()
		}
		return
	}
	defer srv.release()
	ctx, cancel := context.WithCancel(srv.shutdownCtx)
	defer cancel()
	var serverTx sip.ServerTransaction
	if tx != nil {
		if tx.HasResponseHook() {
			if !tx.OnTerminate(func(_ string, _ error) { cancel() }) {
				cancel()
			}
		} else {
			srv.admitTransaction()
			if !tx.OnTerminate(func(_ string, _ error) { cancel(); srv.release() }) {
				srv.release()
				cancel()
			}
		}
		defer tx.TerminateGracefully()
		serverTx = &responseTransaction{ServerTransaction: tx, server: srv, ctx: ctx, req: req}
	}
	// Middleware and handlers run outside transaction locks. The FSM
	// decides whether a final (including a racing CANCEL) already won.
	failed := false
	defer func() {
		if recovered := recover(); recovered != nil {
			if n := srv.handlerPanic.Record(); n > 0 {
				srv.log.Error("SIP request handler panicked", "method", sip.MethodForLog(req.Method),
					"panic_type", fmt.Sprintf("%T", recovered), "stack", string(debug.Stack()), "count", n)
			}
			failed = true
		}
		if failed && tx != nil {
			if err := tx.RespondInternalError(); err != nil {
				if n := srv.finalError.Record(); n > 0 {
					srv.log.Error("Failed to send final error response", "count", n)
				}
			}
		}
	}()
	srv.configMu.RLock()
	middlewares := append([]func(context.Context, *sip.Request) error(nil), srv.requestMiddlewares...)
	srv.configMu.RUnlock()
	for _, mid := range middlewares {
		if err := mid(ctx, req); err != nil {
			if n := srv.middlewareError.Record(); n > 0 {
				srv.log.Error("SIP request middleware failed", "method", sip.MethodForLog(req.Method), "error", fmt.Sprintf("%T", err), "count", n)
			}
			failed = true
			return
		}
	}
	if handler == nil {
		handler = srv.getHandler(req.Method)
	}
	if err := handler(ctx, req, serverTx); err != nil {
		if n := srv.handlerError.Record(); n > 0 {
			srv.log.Error("SIP request handler failed", "method", sip.MethodForLog(req.Method), "error", fmt.Sprintf("%T", err), "count", n)
		}
		// RFC 4320 §4.2. A non-INVITE proxy must not send a late
		// final response after the downstream Timer F has expired.
		failed = req.IsInvite() || !errors.Is(err, sip.ErrTransactionTimeout)
	}
}

// WriteResponse will proxy message to transport layer. Use it in stateless mode
func (srv *Server) WriteResponse(r *sip.Response) error {
	prepared := r.Clone()
	if err := srv.applyResponseMiddleware(srv.shutdownCtx, nil, prepared); err != nil {
		return err
	}
	return srv.tp.WriteMsg(prepared)
}

// Close immediately stops the server and closes its shared transaction and transport layers.
func (srv *Server) Close() error {
	srv.beginShutdown()
	srv.tx.Close()
	return srv.tp.Close()
}

// OnRequest registers new request callback. Can be used as generic way to add handler
func (srv *Server) OnRequest(method sip.RequestMethod, handler RequestHandler) {
	srv.configMu.Lock()
	defer srv.configMu.Unlock()
	srv.requestHandlers[method] = handler
}

// OnInvite registers Invite request handler
func (srv *Server) OnInvite(handler RequestHandler) {
	srv.OnRequest(sip.INVITE, handler)
}

// OnAck registers Ack request handler
func (srv *Server) OnAck(handler RequestHandler) {
	srv.OnRequest(sip.ACK, handler)
}

// OnCancel observes the first CANCEL that cancels a pending INVITE. The
// handler receives a request copy and a nil transaction. The transaction
// layer answers CANCEL and handles the INVITE final unless delegated to a
// proxy (RFC 3261 §§9.2, 16.10). See OnUnmatchedCancel for stateless routing.
func (srv *Server) OnCancel(handler RequestHandler) {
	srv.OnRequest(sip.CANCEL, handler)
}

func (srv *Server) notifyCancel(req *sip.Request) {
	srv.configMu.RLock()
	handler := srv.requestHandlers[sip.CANCEL]
	srv.configMu.RUnlock()
	if handler != nil {
		// Never run the fallback route or block the INVITE's other callbacks.
		go srv.dispatchRequest(req.Clone(), nil, handler)
	}
}

// OnUnmatchedCancel handles each unmatched CANCEL without a server
// transaction (RFC 3261 §16.10). A nil handler restores the UAS 481.
func (srv *Server) OnUnmatchedCancel(handler RequestHandler) {
	if handler == nil {
		srv.tx.OnUnmatchedCancel(nil)
		return
	}
	srv.tx.OnUnmatchedCancel(func(req *sip.Request) {
		srv.dispatchRequest(req, nil, handler)
	})
}

// OnBye registers Bye request handler
func (srv *Server) OnBye(handler RequestHandler) {
	srv.OnRequest(sip.BYE, handler)
}

// OnRegister registers Register request handler
func (srv *Server) OnRegister(handler RequestHandler) {
	srv.OnRequest(sip.REGISTER, handler)
}

// OnOptions registers Options request handler
func (srv *Server) OnOptions(handler RequestHandler) {
	srv.OnRequest(sip.OPTIONS, handler)
}

// OnSubscribe registers Subscribe request handler
func (srv *Server) OnSubscribe(handler RequestHandler) {
	srv.OnRequest(sip.SUBSCRIBE, handler)
}

// OnNotify registers Notify request handler
func (srv *Server) OnNotify(handler RequestHandler) {
	srv.OnRequest(sip.NOTIFY, handler)
}

// OnRefer registers Refer request handler
func (srv *Server) OnRefer(handler RequestHandler) {
	srv.OnRequest(sip.REFER, handler)
}

// OnInfo registers Info request handler
func (srv *Server) OnInfo(handler RequestHandler) {
	srv.OnRequest(sip.INFO, handler)
}

// OnMessage registers Message request handler
func (srv *Server) OnMessage(handler RequestHandler) {
	srv.OnRequest(sip.MESSAGE, handler)
}

// OnPrack registers Prack request handler
func (srv *Server) OnPrack(handler RequestHandler) {
	srv.OnRequest(sip.PRACK, handler)
}

// OnUpdate registers Update request handler
func (srv *Server) OnUpdate(handler RequestHandler) {
	srv.OnRequest(sip.UPDATE, handler)
}

// OnPublish registers Publish request handler
func (srv *Server) OnPublish(handler RequestHandler) {
	srv.OnRequest(sip.PUBLISH, handler)
}

// OnNoRoute registers no route handler
// default is handling is responding 405 Method Not allowed
// This allows customizing your response for any non handled message
func (srv *Server) OnNoRoute(handler RequestHandler) {
	srv.configMu.Lock()
	defer srv.configMu.Unlock()
	srv.noRouteHandler = handler
}

// RegisteredMethods returns list of registered handlers.
// Can be used for constructing Allow header
func (srv *Server) RegisteredMethods() []string {
	srv.configMu.RLock()
	defer srv.configMu.RUnlock()
	r := make([]string, 0, len(srv.requestHandlers))
	for k := range srv.requestHandlers {
		r = append(r, k.String())
	}
	return r
}

func (srv *Server) getHandler(method sip.RequestMethod) (handler RequestHandler) {
	srv.configMu.RLock()
	defer srv.configMu.RUnlock()
	handler, ok := srv.requestHandlers[method]
	if !ok {
		return srv.noRouteHandler
	}
	return handler
}

func (srv *Server) defaultUnhandledHandler(_ context.Context, req *sip.Request, tx sip.ServerTransaction) error {
	if req.IsAck() {
		return nil
	} // RFC 3261 §8.2.6: never respond to ACK.
	if n := srv.noRouteWarning.Record(); n > 0 {
		srv.log.Warn("SIP request handler not found", "method", sip.MethodForLog(req.Method), "count", n)
	}
	res := sip.NewResponseFromRequest(req, 405, "Method Not Allowed", nil)
	// RFC 3261 §21.4.6: every 405 response includes Allow.
	res.AppendHeader(sip.NewHeader("Allow", strings.Join(srv.allowedMethods(), ", ")))
	if tx == nil {
		return srv.WriteResponse(res)
	}
	return tx.Respond(res)
}

// serveRequest can be used as middleware for preprocessing message
func (srv *Server) serveRequest(f func(r *sip.Request)) {
	srv.UseRequest(func(_ context.Context, req *sip.Request) error { f(req); return nil })
}

// TransportLayer returns the transport layer of the server
// Can be used for modifying
func (srv *Server) TransportLayer() *sip.TransportLayer {
	return srv.tp
}

// ErrServerShutdown indicates that shutdown has stopped request admission.
var ErrServerShutdown = errors.New("server is shutting down")

func WithServerAllow(methods ...sip.RequestMethod) ServerOption {
	return func(s *Server) error { s.allow = append([]sip.RequestMethod(nil), methods...); return nil }
}
func WithServerSupported(tags ...string) ServerOption {
	return func(s *Server) error { s.supported = append([]string(nil), tags...); return nil }
}
func (srv *Server) UseRequest(f func(context.Context, *sip.Request) error) {
	srv.configMu.Lock()
	defer srv.configMu.Unlock()
	srv.requestMiddlewares = append(srv.requestMiddlewares, f)
}

// UseResponse prepares each outgoing response. req is nil for stateless
// WriteResponse calls. Middleware must return promptly; automatic-response
// middleware must not synchronously send on the same transaction connection.
func (srv *Server) UseResponse(f func(context.Context, *sip.Request, *sip.Response) error) {
	srv.configMu.Lock()
	defer srv.configMu.Unlock()
	srv.responseMiddlewares = append(srv.responseMiddlewares, f)
}
func (srv *Server) allowedMethods() []string {
	if srv.allow == nil {
		methods := srv.RegisteredMethods()
		sort.Strings(methods)
		return methods
	}
	methods := make([]string, len(srv.allow))
	for i, m := range srv.allow {
		methods[i] = m.String()
	}
	return methods
}
func (srv *Server) isStopping() bool { srv.mu.Lock(); defer srv.mu.Unlock(); return srv.stopping }
func (srv *Server) admit() bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.stopping {
		return false
	}
	srv.addActive()
	return true
}
func (srv *Server) addActive() {
	if srv.active == 0 {
		srv.drained = make(chan struct{})
	}
	srv.active++
}
func (srv *Server) admitTransaction() bool {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.addActive()
	return true
}
func (srv *Server) release() {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.active--
	if srv.active == 0 {
		close(srv.drained)
	}
}

func (srv *Server) beginShutdown() <-chan struct{} {
	srv.mu.Lock()
	srv.stopping = true
	srv.shutdownCancel()
	listeners := make([]io.Closer, 0, len(srv.listeners))
	for closer, packet := range srv.listeners {
		if !packet {
			listeners = append(listeners, closer)
		}
	}
	drained := srv.drained
	srv.mu.Unlock()
	for _, closer := range listeners {
		_ = closer.Close()
	}
	return drained
}

// Shutdown stops admission, cancels handler contexts, and drains active handlers
// and transactions. A deadline forces remaining shared resources closed.
func (srv *Server) Shutdown(ctx context.Context) error {
	drained := srv.beginShutdown()
	var listeners []io.Closer
	var err error
	select {
	case <-drained:
	case <-ctx.Done():
		err = ctx.Err()
	}
	srv.mu.Lock()
	listeners = listeners[:0]
	for closer := range srv.listeners {
		listeners = append(listeners, closer)
	}
	srv.mu.Unlock()
	if err != nil {
		srv.tx.Close()
		err = errors.Join(err, srv.tp.Close())
	}
	for _, closer := range listeners {
		_ = closer.Close()
	}
	return err
}

type responseTransaction struct {
	sip.ServerTransaction
	server *Server
	ctx    context.Context
	req    *sip.Request
}

// Keep delegation optional for applications that implement ServerTransaction.
func delegateCancel(tx sip.ServerTransaction, fn func(*sip.Request)) error {
	d, ok := tx.(interface {
		DelegateCancel(func(*sip.Request)) error
	})
	if !ok {
		return errors.New("proxy INVITE requires a server transaction with CANCEL delegation")
	}
	return d.DelegateCancel(fn)
}

func (tx *responseTransaction) DelegateCancel(fn func(*sip.Request)) error {
	return delegateCancel(tx.ServerTransaction, fn)
}

func (tx *responseTransaction) Respond(res *sip.Response) error {
	if hooked, ok := tx.ServerTransaction.(interface{ HasResponseHook() bool }); ok && hooked.HasResponseHook() {
		return tx.ServerTransaction.Respond(res)
	}
	prepared := res.Clone()
	if err := tx.server.applyResponseMiddleware(tx.ctx, tx.req, prepared); err != nil {
		return err
	}
	return tx.ServerTransaction.Respond(prepared)
}

func (srv *Server) newResponseHook(req *sip.Request, tx *sip.ServerTx) (func(*sip.Response) error, error) {
	if tx == nil {
		if srv.isStopping() {
			return nil, ErrServerShutdown
		}
		return func(res *sip.Response) error { return srv.applyResponseMiddleware(srv.shutdownCtx, req, res) }, nil
	}
	if !srv.admit() {
		return nil, ErrServerShutdown
	}
	if req.IsInvite() {
		// Install before the transaction becomes visible to a racing CANCEL.
		// OnCancel composes with the application's callbacks and DelegateCancel.
		tx.OnCancel(srv.notifyCancel)
	}
	ctx, cancel := context.WithCancel(srv.shutdownCtx)
	if !tx.OnTerminate(func(_ string, _ error) { cancel(); srv.release() }) {
		cancel()
		srv.release()
		return nil, sip.ErrTransactionTerminated
	}
	return func(res *sip.Response) error { return srv.applyResponseMiddleware(ctx, req, res) }, nil
}

// applyResponseMiddleware receives nil req for stateless WriteResponse calls.
func (srv *Server) applyResponseMiddleware(ctx context.Context, req *sip.Request, res *sip.Response) error {
	if srv.product != "" && res.GetHeader("Server") == nil {
		res.AppendHeader(sip.NewHeader("Server", srv.product))
	}
	if len(srv.supported) > 0 && res.GetHeader("Supported") == nil {
		res.AppendHeader(sip.NewHeader("Supported", strings.Join(srv.supported, ", ")))
	}
	srv.configMu.RLock()
	middlewares := append([]func(context.Context, *sip.Request, *sip.Response) error(nil), srv.responseMiddlewares...)
	srv.configMu.RUnlock()
	for _, mid := range middlewares {
		if err := mid(ctx, req, res); err != nil {
			return err
		}
	}
	return nil
}
