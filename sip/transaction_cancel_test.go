package sip

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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
