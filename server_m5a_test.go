package gosip

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func newLifecycleServer(t *testing.T, options ...ServerOption) *Server {
	t.Helper()
	ua, err := NewUA(WithUserAgentProduct("test-product"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ua.Close()) })
	srv, err := NewServer(ua, options...)
	require.NoError(t, err)
	return srv
}

func TestServerMiddlewareCapabilitiesAndStableTag(t *testing.T) {
	srv := newLifecycleServer(t, WithServerSupported("timer"), WithServerAllow(sip.OPTIONS, sip.INVITE))
	req := createSimpleRequest(sip.INVITE, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	rec := siptest.NewServerTxRecorder(req)
	defer rec.Terminate()
	var order []string
	srv.UseRequest(func(ctx context.Context, got *sip.Request) error {
		require.Same(t, req, got)
		require.NoError(t, ctx.Err())
		order = append(order, "request")
		return nil
	})
	srv.UseResponse(func(_ context.Context, got *sip.Request, res *sip.Response) error {
		require.Same(t, req, got)
		order = append(order, "response")
		res.AppendHeader(sip.NewHeader("X-Processed", "yes"))
		return nil
	})
	srv.OnInvite(func(_ context.Context, got *sip.Request, tx sip.ServerTransaction) error {
		order = append(order, "handler")
		require.NoError(t, tx.Respond(sip.NewResponseFromRequest(got, 180, "Ringing", nil)))
		return tx.Respond(sip.NewResponseFromRequest(got, 200, "OK", nil))
	})
	srv.handleRequest(req, rec.ServerTx)
	responses := rec.Result()
	require.Len(t, responses, 2)
	require.Equal(t, []string{"request", "handler", "response", "response"}, order)
	first, _ := responses[0].To().Params.Get("tag")
	second, _ := responses[1].To().Params.Get("tag")
	require.NotEmpty(t, first)
	require.Equal(t, first, second)
	require.Equal(t, "timer", responses[1].GetHeader("Supported").Value())
	require.Equal(t, "test-product", responses[1].GetHeader("Server").Value())
	require.Equal(t, "yes", responses[1].GetHeader("X-Processed").Value())
}

func TestServerDefault405Allow(t *testing.T) {
	srv := newLifecycleServer(t, WithServerAllow(sip.INVITE, sip.ACK, sip.BYE))
	req := createSimpleRequest(sip.OPTIONS, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	rec := siptest.NewServerTxRecorder(req)
	defer rec.Terminate()
	srv.handleRequest(req, rec.ServerTx)
	res := rec.Result()
	require.Len(t, res, 1)
	require.Equal(t, 405, res[0].StatusCode)
	require.Equal(t, "INVITE, ACK, BYE", res[0].GetHeader("Allow").Value())
}

func TestServerMiddlewareErrorStopsChain(t *testing.T) {
	srv := newLifecycleServer(t)
	var calls int
	srv.UseRequest(func(context.Context, *sip.Request) error { return errors.New("request rejected") })
	srv.OnOptions(func(context.Context, *sip.Request, sip.ServerTransaction) error { calls++; return nil })
	srv.handleRequest(sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "bob.invalid"}), nil)
	require.Zero(t, calls)
	req := createSimpleRequest(sip.OPTIONS, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	rec := siptest.NewServerTxRecorder(req)
	defer rec.Terminate()
	srv.UseResponse(func(context.Context, *sip.Request, *sip.Response) error { return errors.New("response rejected") })
	tx := responseTransaction{ServerTransaction: rec, server: srv, ctx: context.Background(), req: req}
	require.Error(t, tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil)))
	require.Empty(t, rec.Result())
}

func TestServerShutdownCancelsAndDrainsHandlers(t *testing.T) {
	srv := newLifecycleServer(t)
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	var calls atomic.Int32
	srv.OnOptions(func(ctx context.Context, _ *sip.Request, _ sip.ServerTransaction) error {
		if calls.Add(1) > 1 {
			return nil
		}
		close(entered)
		<-ctx.Done()
		close(cancelled)
		<-release
		return nil
	})
	req := sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "bob.invalid"})
	go func() { defer close(finished); srv.handleRequest(req, nil) }()
	<-entered
	shutdown := make(chan error, 1)
	go func() { shutdown <- srv.Shutdown(context.Background()) }()
	<-cancelled
	select {
	case err := <-shutdown:
		t.Fatalf("returned before handler finished: %v", err)
	default:
	}
	srv.handleRequest(req, nil)
	require.Equal(t, int32(1), calls.Load())
	close(release)
	<-finished
	require.NoError(t, <-shutdown)
	require.ErrorIs(t, srv.ListenAndServe(context.Background(), "invalid", ""), ErrServerShutdown)
}

func TestServerShutdownDeadlineAndUAGate(t *testing.T) {
	srv := newLifecycleServer(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	srv.OnOptions(func(context.Context, *sip.Request, sip.ServerTransaction) error {
		close(entered)
		<-release
		return nil
	})
	go func() {
		defer close(finished)
		srv.handleRequest(sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "bob.invalid"}), nil)
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	require.ErrorIs(t, srv.UserAgent.Shutdown(ctx), context.DeadlineExceeded)
	_, err := NewServer(srv.UserAgent)
	require.ErrorIs(t, err, ErrServerShutdown)
	close(release)
	<-finished
}

func TestServerTransactionTerminationCancelsHandler(t *testing.T) {
	srv := newLifecycleServer(t)
	req := createSimpleRequest(sip.OPTIONS, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	rec := siptest.NewServerTxRecorder(req)
	defer rec.Terminate()
	srv.OnOptions(func(ctx context.Context, _ *sip.Request, tx sip.ServerTransaction) error {
		tx.Terminate()
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("transaction termination did not cancel context")
		}
		return nil
	})
	srv.handleRequest(req, rec.ServerTx)
	require.NoError(t, srv.Shutdown(context.Background()))
}

func TestServerShutdownDrainsFinalTransaction(t *testing.T) {
	srv := newLifecycleServer(t)
	req := createSimpleRequest(sip.OPTIONS, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	rec := siptest.NewServerTxRecorder(req)
	defer rec.Terminate()
	srv.OnOptions(func(_ context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		return tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
	})
	srv.handleRequest(req, rec.ServerTx)
	done := make(chan error, 1)
	go func() { done <- srv.Shutdown(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("shutdown did not drain final transaction: %v", err)
	case <-time.After(time.Millisecond):
	}
	rec.Terminate()
	require.NoError(t, <-done)
}

func TestUserAgentShutdownStopsAllServersBeforeDrain(t *testing.T) {
	first := newLifecycleServer(t)
	second, err := NewServer(first.UserAgent)
	require.NoError(t, err)
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	first.OnOptions(func(ctx context.Context, _ *sip.Request, _ sip.ServerTransaction) error {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		<-release
		return nil
	})
	req := sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "bob.invalid"})
	go func() { defer close(finished); first.handleRequest(req, nil) }()
	<-entered
	done := make(chan error, 1)
	go func() { done <- first.UserAgent.Shutdown(context.Background()) }()
	<-cancelled
	// beginShutdown visits every server before waiting for the first one. Observe
	// the second context directly so this check does not depend on scheduling.
	select {
	case <-second.shutdownCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("second server continued admitting while first drained")
	}
	require.False(t, second.admit())
	close(release)
	<-finished
	require.NoError(t, <-done)
}

type middlewareConnection struct {
	messages chan *sip.Response
	refs     atomic.Int32
}

func (c *middlewareConnection) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060}
}
func (c *middlewareConnection) WriteMsg(msg sip.Message) error {
	c.messages <- msg.(*sip.Response).Clone()
	return nil
}
func (c *middlewareConnection) Ref(n int) int          { return int(c.refs.Add(int32(n))) }
func (c *middlewareConnection) TryClose() (int, error) { return c.Ref(-1), nil }
func (*middlewareConnection) Close() error             { return nil }

func TestServerMiddlewareAutomaticTryingCancelAndRetransmission(t *testing.T) {
	srv := newLifecycleServer(t)
	req := createSimpleRequest(sip.INVITE, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	conn := &middlewareConnection{messages: make(chan *sip.Response, 16)}
	timers := sip.NewTimers(time.Hour, time.Hour, time.Hour)
	timers.Timer1xx = time.Millisecond
	tx := sip.NewServerTx("auto-hook", req, conn, slog.Default(), timers)
	defer tx.Terminate()
	var calls atomic.Int32
	srv.UseResponse(func(ctx context.Context, got *sip.Request, res *sip.Response) error {
		require.Same(t, req, got)
		require.NoError(t, ctx.Err())
		calls.Add(1)
		res.AppendHeader(sip.NewHeader("X-Middleware", "once"))
		return nil
	})
	hook, err := srv.newResponseHook(req, tx)
	require.NoError(t, err)
	tx.SetResponseHook(hook)
	require.NoError(t, tx.Init())
	receive := func() *sip.Response {
		t.Helper()
		select {
		case res := <-conn.messages:
			return res
		case <-time.After(time.Second):
			t.Fatal("missing response")
			return nil
		}
	}
	require.Equal(t, 100, receive().StatusCode)
	require.NoError(t, tx.Respond(sip.NewResponseFromRequest(req, 180, "Ringing", nil)))
	require.Len(t, receive().GetHeaders("X-Middleware"), 1)
	require.NoError(t, tx.Receive(req))
	require.Len(t, receive().GetHeaders("X-Middleware"), 1)

	cancel := req.Clone()
	cancel.Method = sip.CANCEL
	cancel.CSeq().MethodName = sip.CANCEL
	require.NoError(t, tx.Receive(cancel))
	res := receive()
	require.Equal(t, 487, res.StatusCode)
	require.Len(t, res.GetHeaders("X-Middleware"), 1)
	require.NoError(t, tx.Receive(req))
	retransmitted := receive()
	require.Equal(t, 487, retransmitted.StatusCode)
	require.Len(t, retransmitted.GetHeaders("X-Middleware"), 1)
	require.Equal(t, int32(5), calls.Load())
	tx.Terminate()
	require.NoError(t, srv.Shutdown(context.Background()))
}

func TestCancelResponseMiddlewarePanicDrainsTransaction(t *testing.T) {
	srv := newLifecycleServer(t)
	final := make(chan int, 1)
	srv.UseResponse(func(_ context.Context, req *sip.Request, res *sip.Response) error {
		if req.IsCancel() && !res.IsProvisional() {
			final <- res.StatusCode
			panic("CANCEL response middleware")
		}
		return nil
	})
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		testServe(t, func() error { return srv.ServeUDP(listener) })
	}()
	defer func() {
		testClose(t, listener)
		<-done
	}()
	client, err := net.Dial("udp", listener.LocalAddr().String())
	require.NoError(t, err)
	defer testClose(t, client)
	req := createSimpleRequest(sip.CANCEL, sip.Uri{Host: "127.0.0.1"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	_, err = client.Write([]byte(req.String()))
	require.NoError(t, err)
	select {
	case status := <-final:
		require.Equal(t, 481, status)
	case <-time.After(time.Second):
		t.Fatal("CANCEL response middleware was not called")
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, srv.UserAgent.Shutdown(ctx))
	srv.mu.Lock()
	defer srv.mu.Unlock()
	require.Zero(t, srv.active)
}

func TestServerMiddlewareHookedHandlerContextAndReentrantResponse(t *testing.T) {
	srv := newLifecycleServer(t)
	req := createSimpleRequest(sip.INVITE, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	conn := &middlewareConnection{messages: make(chan *sip.Response, 16)}
	timers := sip.NewTimers(time.Hour, time.Hour, time.Hour)
	timers.Timer1xx = time.Hour
	tx := sip.NewServerTx("handler-hook", req, conn, slog.Default(), timers)
	defer tx.Terminate()
	hook, err := srv.newResponseHook(req, tx)
	require.NoError(t, err)
	tx.SetResponseHook(hook)
	require.NoError(t, tx.Init())
	var nested atomic.Bool
	srv.UseResponse(func(_ context.Context, _ *sip.Request, _ *sip.Response) error {
		if nested.CompareAndSwap(false, true) {
			return tx.Respond(sip.NewResponseFromRequest(req, 183, "Session Progress", nil))
		}
		return nil
	})
	srv.OnInvite(func(ctx context.Context, _ *sip.Request, stx sip.ServerTransaction) error {
		require.NoError(t, stx.Respond(sip.NewResponseFromRequest(req, 180, "Ringing", nil)))
		stx.Terminate()
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("hooked transaction did not cancel handler context")
		}
		return nil
	})
	done := make(chan struct{})
	go func() { defer close(done); srv.handleRequest(req, tx) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reentrant application response deadlocked")
	}
	require.Len(t, conn.messages, 2)
	require.NoError(t, srv.Shutdown(context.Background()))
}

func TestServerStatelessResponseMiddleware(t *testing.T) {
	srv := newLifecycleServer(t)
	sentinel := errors.New("stateless response rejected")
	srv.UseResponse(func(ctx context.Context, req *sip.Request, res *sip.Response) error {
		require.Nil(t, req)
		require.NoError(t, ctx.Err())
		res.AppendHeader(sip.NewHeader("X-Middleware", "processed"))
		return sentinel
	})
	original := sip.NewResponse(200, "OK")
	require.ErrorIs(t, srv.WriteResponse(original), sentinel)
	require.Nil(t, original.GetHeader("X-Middleware"))
}

func TestServerResponseHookErrorPropagatesWithoutMutatingCaller(t *testing.T) {
	srv := newLifecycleServer(t)
	req := createSimpleRequest(sip.INVITE, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
	conn := &middlewareConnection{messages: make(chan *sip.Response, 16)}
	timers := sip.NewTimers(time.Hour, time.Hour, time.Hour)
	timers.Timer1xx = time.Hour
	tx := sip.NewServerTx("hook-error", req, conn, slog.Default(), timers)
	defer tx.Terminate()
	sentinel := errors.New("hook rejected response")
	srv.UseResponse(func(_ context.Context, _ *sip.Request, res *sip.Response) error {
		res.AppendHeader(sip.NewHeader("X-Modified", "yes"))
		return sentinel
	})
	hook, err := srv.newResponseHook(req, tx)
	require.NoError(t, err)
	tx.SetResponseHook(hook)
	require.NoError(t, tx.Init())
	original := sip.NewResponseFromRequest(req, 200, "OK", nil)
	require.ErrorIs(t, tx.Respond(original), sentinel)
	require.Nil(t, original.GetHeader("X-Modified"))
	require.Empty(t, conn.messages)
}
