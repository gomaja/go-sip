package gosip

import (
	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestUserAgentTimerIsolation(t *testing.T) {
	timers := sip.NewTimers(10*time.Millisecond, 20*time.Millisecond, 30*time.Millisecond)
	a, err := NewUA(WithUserAgentTimers(timers))
	require.NoError(t, err)
	defer testClose(t, a)
	b, err := NewUA()
	require.NoError(t, err)
	defer testClose(t, b)
	timers.TimerE = time.Hour
	require.Equal(t, 10*time.Millisecond, a.Timers().TimerE)
	require.Equal(t, sip.DefaultTimers(), b.Timers())
	copyTimers := a.Timers()
	copyTimers.TimerF = 0
	require.NotEqual(t, copyTimers.TimerF, a.Timers().TimerF)
}
