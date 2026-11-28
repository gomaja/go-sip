package sip

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestM4AcceptedDeliversForks(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "forks")
	tx := NewClientTx("forks", req, hardeningConnection(), slog.Default())
	tx.responses = make(chan *Response, 8)
	require.NoError(t, tx.Init())
	defer tx.Terminate()
	for _, status := range []int{200, 202, 200} {
		tx.Receive(NewResponseFromRequest(req, status, "Success", nil))
	}
	for _, status := range []int{200, 202, 200} {
		select {
		case res := <-tx.Responses():
			require.Equal(t, status, res.StatusCode)
		case <-time.After(100 * time.Millisecond):
			t.Fatalf("missing Accepted response %d", status)
		}
	}
}

func TestM4OnCancelCanReadError(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "cancel")
	tx := NewServerTx("cancel", req, hardeningConnection(), slog.Default())
	require.NoError(t, tx.Init())
	defer tx.Terminate()
	var readable bool
	require.True(t, tx.OnCancel(func(_ *Request) {
		finished := make(chan struct{})
		go func() { _ = tx.Err(); close(finished) }()
		select {
		case <-finished:
			readable = true
		case <-time.After(100 * time.Millisecond):
		}
	}))
	require.NoError(t, tx.Receive(m4Cancel(req)))
	require.True(t, readable, "OnCancel executes under the state lock")
}

func TestM4ReliableInviteRetainedAfterHandler(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "retained")
	for _, status := range []int{200, 486} {
		tx := NewServerTx("retained", req, hardeningConnection(), slog.Default())
		require.NoError(t, tx.Init())
		require.NoError(t, tx.Respond(NewResponseFromRequest(req, status, "Final", nil)))
		tx.TerminateGracefully()
		select {
		case <-tx.Done():
			t.Errorf("reliable INVITE %d lost absorption state", status)
		default:
		}
		tx.Terminate()
	}
}

func m4Cancel(req *Request) *Request {
	r := req.Clone()
	r.Method = CANCEL
	r.CSeq().MethodName = CANCEL
	return r
}
