package sip

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTransactionLayerShutdownDrainsClientAndServer(t *testing.T) {
	tp := NewTransportLayer(net.DefaultResolver, NewParser(), nil)
	t.Cleanup(func() { require.NoError(t, tp.Close()) })
	layer := NewTransactionLayer(tp)
	client, _ := m4Client(t, "OPTIONS", "UDP")
	server, _ := m4Server(t, "INVITE", "UDP")
	layer.clientTransactions.items[ClientTxKey{Branch: "client", Method: OPTIONS}] = client
	layer.serverTransactions.items[ServerTxKey{Branch: "server", Method: INVITE}] = server
	done := make(chan error, 1)
	go func() { done <- layer.Shutdown(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("shutdown returned before drain: %v", err)
	case <-time.After(time.Millisecond):
	}
	client.Terminate()
	select {
	case err := <-done:
		t.Fatalf("shutdown did not drain server transaction: %v", err)
	case <-time.After(time.Millisecond):
	}
	server.Terminate()
	require.NoError(t, <-done)
	_, err := layer.clientTxRequest(context.Background(), client.Origin(), ClientTxKey{})
	require.ErrorIs(t, err, ErrTransactionTerminated)
}

func TestTransactionLayerShutdownDeadlineForcesTransactions(t *testing.T) {
	tp := NewTransportLayer(net.DefaultResolver, NewParser(), nil)
	t.Cleanup(func() { require.NoError(t, tp.Close()) })
	layer := NewTransactionLayer(tp)
	client, _ := m4Client(t, "OPTIONS", "UDP")
	server, _ := m4Server(t, "INVITE", "UDP")
	layer.clientTransactions.items[ClientTxKey{Branch: "client", Method: OPTIONS}] = client
	layer.serverTransactions.items[ServerTxKey{Branch: "server", Method: INVITE}] = server
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, layer.Shutdown(ctx), context.Canceled)
	for _, tx := range []Transaction{client, server} {
		select {
		case <-tx.Done():
		case <-time.After(time.Second):
			t.Fatal("transaction survived forced shutdown")
		}
	}
}

func TestTransactionLayerResponseHookInstalledBeforeInitAndStateless400(t *testing.T) {
	tp := NewTransportLayer(net.DefaultResolver, NewParser(), nil)
	t.Cleanup(func() { require.NoError(t, tp.Close()) })
	timers := m4Timers()
	timers.Timer1xx = time.Millisecond
	layer := NewTransactionLayer(tp, WithTransactionTimers(timers))
	t.Cleanup(layer.Close)
	handled := make(chan *ServerTx, 1)
	layer.OnRequest(func(_ *Request, tx *ServerTx) { handled <- tx })
	var factories atomic.Int32
	layer.SetServerResponseHook(func(req *Request, tx *ServerTx) (func(*Response) error, error) {
		factories.Add(1)
		return func(res *Response) error {
			if tx != nil {
				_ = tx.Err()
			}
			res.AppendHeader(NewHeader("X-Hook", "applied"))
			return nil
		}, nil
	})
	req := testCreateNonInvite(t, "INVITE", "UDP", "hook")
	conn := &m4Connection{}
	conn.Ref(1)
	req.receivedConnection = conn
	require.NoError(t, layer.handleRequest(req))
	tx := <-handled
	require.True(t, tx.HasResponseHook())
	require.Eventually(t, func() bool { return len(conn.snapshot()) > 0 }, time.Second, time.Millisecond)
	messages := conn.snapshot()
	require.Equal(t, 100, messages[0].(*Response).StatusCode)
	require.Equal(t, "applied", messages[0].(*Response).GetHeader("X-Hook").Value())
	malformed := testCreateNonInvite(t, "OPTIONS", "UDP", "malformed")
	require.True(t, malformed.RemoveHeader("CSeq"))
	malformed.receivedConnection = conn
	require.Error(t, layer.handleRequest(malformed))
	messages = conn.snapshot()
	require.Len(t, messages, 2)
	require.Equal(t, 400, messages[1].(*Response).StatusCode)
	require.Equal(t, "applied", messages[1].(*Response).GetHeader("X-Hook").Value())
	require.Equal(t, int32(2), factories.Load())
}
