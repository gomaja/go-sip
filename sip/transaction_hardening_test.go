package sip

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/gomaja/go-sip/fakes"
	"github.com/stretchr/testify/require"
)

func hardeningConnection() *TCPConnection {
	return &TCPConnection{refcount: 2, Conn: &fakes.TCPConn{Reader: bytes.NewBuffer(nil), Writer: io.Discard}}
}

func TestServerTransactionContextLifetime(t *testing.T) {
	for _, terminated := range []bool{false, true} {
		t.Run(map[bool]string{false: "live", true: "terminated"}[terminated], func(t *testing.T) {
			req := testCreateNonInvite(t, "OPTIONS", "TCP", "tag")
			tx := NewServerTx("context", req, hardeningConnection(), slog.Default())
			require.NoError(t, tx.Init())
			t.Cleanup(tx.Terminate)
			if terminated {
				tx.Terminate()
			}
			ctx := ServerTransactionContext(tx)
			if !terminated {
				require.NoError(t, ctx.Err())
				tx.Terminate()
			}
			require.Eventually(t, func() bool { return ctx.Err() == context.Canceled }, time.Second, time.Millisecond)
		})
	}
}

func TestAcceptedTransactionTimersStopOnTermination(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "tag")
	t.Run("server L", func(t *testing.T) {
		tx := NewServerTx("server", req, hardeningConnection(), slog.Default())
		tx.initFSM()
		require.NoError(t, tx.Respond(NewResponseFromRequest(req, StatusOK, "OK", nil)))
		t.Cleanup(tx.Terminate)
		tx.mu.Lock()
		timer := tx.timer_l
		tx.mu.Unlock()
		require.NotNil(t, timer)
		tx.Terminate()
		tx.mu.Lock()
		remaining := tx.timer_l
		tx.mu.Unlock()
		require.Nil(t, remaining, "Timer L must be cleared at teardown")
		require.False(t, timer.Stop(), "Timer L must already be stopped")
	})
	t.Run("client M", func(t *testing.T) {
		tx := NewClientTx("client", req, hardeningConnection(), slog.Default())
		tx.responses = make(chan *Response, 1)
		require.NoError(t, tx.Init())
		tx.Receive(NewResponseFromRequest(req, StatusOK, "OK", nil))
		t.Cleanup(tx.Terminate)
		tx.mu.Lock()
		timer := tx.timer_m
		tx.mu.Unlock()
		require.NotNil(t, timer)
		tx.Terminate()
		tx.mu.Lock()
		remaining := tx.timer_m
		tx.mu.Unlock()
		require.Nil(t, remaining, "Timer M must be cleared at teardown")
		require.False(t, timer.Stop(), "Timer M must already be stopped")
	})
}

func TestTerminatedTransactionIgnoresQueuedTimer(t *testing.T) {
	tx := NewServerTx("queued", testCreateNonInvite(t, "INVITE", "TCP", "tag"), hardeningConnection(), slog.Default())
	calls := 0
	tx.fsmState = func(in fsmInput) fsmInput { calls++; return FsmInputNone }
	tx.Terminate()
	tx.spinFsm(server_input_timer_l)
	require.Zero(t, calls, "a timer queued before teardown must not run its transition")
}

func TestServerTransactionRejectsLegacyBranch(t *testing.T) {
	for _, branch := range []string{"", "legacy-branch", RFC3261BranchMagicCookie, "Z9hG4bKsuffix"} {
		t.Run(branch, func(t *testing.T) {
			req := testCreateNonInvite(t, "OPTIONS", "TCP", "tag")
			req.Via().Params.Add("branch", branch)
			_, err := ServerTxKeyMake(req)
			require.Error(t, err)
		})
	}
	for _, branch := range []string{RFC3261BranchMagicCookie + "x", RFC3261BranchMagicCookie + ".test"} {
		req := testCreateNonInvite(t, "OPTIONS", "TCP", "tag")
		req.Via().Params.Add("branch", branch)
		_, err := ServerTxKeyMake(req)
		require.NoError(t, err)
	}
}

func TestTerminatedTransactionCannotArmAcceptedTimers(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "tag")
	t.Run("server", func(t *testing.T) {
		tx := NewServerTx("server", req, hardeningConnection(), slog.Default())
		tx.fsmResp = NewResponseFromRequest(req, StatusOK, "OK", nil)
		tx.Terminate()
		tx.actRespondAccept()
		require.Nil(t, tx.timer_l)
	})
	t.Run("client", func(t *testing.T) {
		tx := NewClientTx("client", req, hardeningConnection(), slog.Default())
		tx.Terminate()
		tx.actPassupAccept()
		require.Nil(t, tx.timer_m)
	})
}
