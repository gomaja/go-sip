package sip

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReleaseTimerD(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tx, conn := m4Client(t, "INVITE", "UDP")
		final := m4Response(tx, 486)
		tx.Receive(final)
		require.Same(t, final, <-tx.Responses())
		tx.Release()
		tx.Release()
		synctest.Wait()
		m4Alive(t, tx)
		time.Sleep(tx.timers.TimerD - time.Millisecond)
		// The caller can reuse the request for a new authenticated attempt.
		tx.origin.Via().Params.Add("branch", GenerateBranch())
		tx.origin.CSeq().SeqNo++
		tx.Receive(final.Clone())
		synctest.Wait()
		messages := conn.snapshot()
		require.Len(t, messages, 3)
		require.True(t, messages[1].(*Request).IsAck())
		require.Equal(t, messages[1].String(), messages[2].String())
		m4Alive(t, tx)
		time.Sleep(time.Millisecond)
		synctest.Wait()
		m4WaitDone(t, tx)
		require.EqualValues(t, 1, conn.refs.Load())
	})
}

func TestReleaseTimerK(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tx, conn := m4Client(t, "OPTIONS", "UDP")
		final := m4Response(tx, 200)
		tx.Receive(final)
		<-tx.Responses()
		tx.Release()
		time.Sleep(tx.timers.TimerK - time.Millisecond)
		tx.Receive(final.Clone())
		synctest.Wait()
		m4Alive(t, tx)
		require.Len(t, conn.snapshot(), 1)
		select {
		case <-tx.Responses():
			t.Fatal("duplicate final reached application")
		default:
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		m4WaitDone(t, tx)
		require.EqualValues(t, 1, conn.refs.Load())
	})
}

func TestReleaseTimerM(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tx, _ := m4Client(t, "INVITE", "UDP")
		tx.Receive(m4Response(tx, 200))
		<-tx.Responses()
		tx.Receive(m4Response(tx, 200))
		synctest.Wait()
		tx.Release()
		tx.Receive(m4Response(tx, 200))
		synctest.Wait()
		require.Empty(t, tx.deliverySlots)
		got := make(chan *Response, 1)
		require.True(t, tx.OnRetransmission(func(r *Response) { got <- r }))
		fork := m4Response(tx, 202)
		tx.Receive(fork)
		synctest.Wait()
		require.Len(t, got, 1)
		require.Same(t, fork, <-got)
		m4Alive(t, tx)
		time.Sleep(tx.timers.TimerM)
		synctest.Wait()
		m4WaitDone(t, tx)
	})
}

func TestReleaseConcurrentAbort(t *testing.T) {
	tx, conn := m4Client(t, "INVITE", "UDP")
	tx.Receive(m4Response(tx, 200))
	<-tx.Responses()
	res := m4Response(tx, 200)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(tx.Release)
		wg.Go(func() { tx.Receive(res) })
	}
	wg.Go(tx.Terminate)
	wg.Go(func() { tx.spinFsmWithError(client_input_transport_err, ErrTransactionTransport) })
	wg.Go(func() { tx.spinFsm(client_input_timer_m) })
	wg.Wait()
	m4WaitDone(t, tx)
	require.EqualValues(t, 1, conn.refs.Load())
}

func TestTerminateAfterRelease(t *testing.T) {
	tx, conn := m4Client(t, "INVITE", "UDP")
	final := m4Response(tx, 486)
	tx.Receive(final)
	<-tx.Responses()
	tx.Release()
	m4Alive(t, tx)
	tx.Terminate()
	m4WaitDone(t, tx)
	require.ErrorIs(t, tx.Err(), ErrTransactionTerminated)
	tx.Receive(final.Clone())
	require.Len(t, conn.snapshot(), 2)
}
