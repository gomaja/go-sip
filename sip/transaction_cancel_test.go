package sip

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUnmatchedCancelResponseHook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tp := NewTransportLayer(nil, nil, nil)
		defer func() { _ = tp.Close() }()
		unhandled := make(chan *Response, 4)
		layer := NewTransactionLayer(tp, WithTransactionLayerUnhandledResponseHandler(func(r *Response) { unhandled <- r }))
		defer layer.Close()
		stateless := make(chan *Response, 4)
		layer.OnUnmatchedCancelResponse(func(r *Response) { stateless <- r })

		tx, _ := m4Client(t, "CANCEL", "UDP")
		key, err := ClientTxKeyMake(tx.Origin())
		require.NoError(t, err)
		layer.clientTransactions.items[key] = tx
		matched := m4Response(tx, 200)
		layer.handleMessage(matched)
		synctest.Wait()
		require.Empty(t, stateless)
		require.Same(t, matched, <-tx.Responses())

		res := NewResponseFromRequest(testCreateNonInvite(t, "CANCEL", "UDP", "other"), 481, "No match", nil)
		missing := res.Clone()
		missing.RemoveHeader("CSeq")
		layer.handleMessage(missing)
		stray := res.Clone()
		stray.CSeq().MethodName = INVITE
		stray.StatusCode = 200
		layer.handleMessage(stray)
		layer.handleMessage(res)
		synctest.Wait()
		require.Empty(t, unhandled)
		require.Len(t, stateless, 1)
		require.Same(t, res, <-stateless)

		layer.OnUnmatchedCancelResponse(nil)
		layer.handleMessage(res)
		synctest.Wait()
		require.Empty(t, stateless)
		require.Len(t, unhandled, 1)
		require.Same(t, res, <-unhandled)
	})
}

func TestServerTxDelegateCancel(t *testing.T) {
	tx, conn := m4Server(t, "INVITE", "TCP")
	cancel := m4Cancel(tx.Origin())
	calls := make(chan *Request, 2)
	require.NoError(t, tx.DelegateCancel(func(r *Request) { calls <- r }))
	require.NoError(t, tx.Receive(cancel))
	require.NoError(t, tx.Receive(cancel.Clone()))
	require.ErrorIs(t, tx.DelegateCancel(func(*Request) {}), ErrTransactionCanceled)
	require.Len(t, calls, 1)
	require.Same(t, cancel, <-calls)
	require.NoError(t, tx.Err())
	require.Empty(t, conn.snapshot())
	require.NoError(t, tx.Respond(NewResponseFromRequest(tx.Origin(), 200, "OK", nil)))
	require.Len(t, conn.snapshot(), 1)
}

func TestDelegateCancelCanRespond(t *testing.T) {
	tx, _ := m4Server(t, "INVITE", "TCP")
	result := make(chan error, 1)
	require.NoError(t, tx.DelegateCancel(func(*Request) {
		result <- tx.Respond(NewResponseFromRequest(tx.Origin(), 200, "OK", nil))
	}))
	go func() { _ = tx.Receive(m4Cancel(tx.Origin())) }()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("delegated CANCEL blocked Respond")
	}
}

func TestDelegateCancelTooLate(t *testing.T) {
	for _, terminate := range []bool{false, true} {
		tx, _ := m4Server(t, "INVITE", "TCP")
		if terminate {
			tx.Terminate()
		} else {
			require.NoError(t, tx.Receive(m4Cancel(tx.Origin())))
		}
		require.ErrorIs(t, tx.DelegateCancel(func(*Request) {}), ErrTransactionCanceled)
	}
}

func TestServerTxRejectsIgnoredFinal(t *testing.T) {
	for _, method := range []string{"INVITE", "OPTIONS"} {
		tx, conn := m4Server(t, method, "UDP")
		require.NoError(t, tx.Respond(NewResponseFromRequest(tx.Origin(), 487, "Request Terminated", nil)))
		require.Error(t, tx.Respond(NewResponseFromRequest(tx.Origin(), 200, "OK", nil)))
		require.Len(t, conn.snapshot(), 1)
	}
	tx, conn := m4Server(t, "INVITE", "TCP")
	ok := NewResponseFromRequest(tx.Origin(), 200, "OK", nil)
	require.NoError(t, tx.Respond(ok))
	require.NoError(t, tx.Respond(ok))
	require.Error(t, tx.Respond(NewResponseFromRequest(tx.Origin(), 487, "Request Terminated", nil)))
	require.Len(t, conn.snapshot(), 2)
}
