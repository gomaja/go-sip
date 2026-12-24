package sip

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProxyTimerC(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "proxy")
	tx := NewClientTx("proxy", req, hardeningConnection(), slog.Default())
	defer tx.Terminate()
	var actions []ProxyTimerCAction
	c, err := tx.StartProxyTimerC(func(action ProxyTimerCAction) { actions = append(actions, action) })
	require.NoError(t, err)
	require.NoError(t, tx.Init())
	old := c.generation
	tx.Receive(NewResponseFromRequest(req, 100, "Trying", nil))
	require.Equal(t, old, c.generation, "100 does not reset C")
	tx.Receive(NewResponseFromRequest(req, 180, "Ringing", nil))
	require.Greater(t, c.generation, old)
	c.expire(old)
	require.Empty(t, actions, "a stale timer must not expire the branch")
	c.expire(c.generation)
	require.Equal(t, []ProxyTimerCAction{ProxyTimerCCancel}, actions)
	require.NoError(t, c.Reset(181*time.Second))
	c.Stop()
	c.expire(c.generation)
	require.Len(t, actions, 1)
	require.Error(t, c.Reset(180*time.Second))
}

func TestProxyLoopAndMaxForwards(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "loop")
	branch, err := NewProxyBranch(req, "route-choice")
	require.NoError(t, err)
	req.Via().Params.Add("branch", branch)
	loop, err := ProxyLoopDetected(req, req.Via().Host, req.Via().Port, "route-choice")
	require.NoError(t, err)
	require.True(t, loop)
	loop, err = ProxyLoopDetected(req, req.Via().Host, req.Via().Port, "other-choice")
	require.NoError(t, err)
	require.False(t, loop)
	cancel := m4Cancel(req)
	loop, err = ProxyLoopDetected(cancel, req.Via().Host, req.Via().Port, "route-choice")
	require.NoError(t, err)
	require.True(t, loop, "method does not change loop token")
	require.NoError(t, DecrementMaxForwards(req))
	require.EqualValues(t, 70, req.MaxForwards().Val())
	require.NoError(t, DecrementMaxForwards(req))
	require.EqualValues(t, 69, req.MaxForwards().Val())
	*req.MaxForwards() = 0
	require.ErrorIs(t, DecrementMaxForwards(req), ErrTooManyHops)
}

func TestProxyLoopIPv6SentBy(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "loop-v6")
	req.Via().Host = "2001:0db8:0:0:0:0:0:1"
	branch, err := NewProxyBranch(req, "target")
	require.NoError(t, err)
	req.Via().Params.Add("branch", branch)
	for _, host := range []string{"2001:db8::1", "[2001:db8::1]", "2001:db8::2"} {
		loop, err := ProxyLoopDetected(req, host, req.Via().Port, "target")
		require.NoError(t, err)
		require.Equal(t, host != "2001:db8::2", loop, host)
	}
}
