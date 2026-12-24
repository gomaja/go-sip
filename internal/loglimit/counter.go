// Package loglimit bounds repeated diagnostics without storing peer identities.
package loglimit

import (
	"sync"
	"time"
)

// Counter emits the first event and at most one count per minute thereafter.
// Its zero value is ready for concurrent use. Use one counter per event type.
type Counter struct {
	mu      sync.Mutex
	last    time.Time
	dropped int
}

// Record returns zero when suppressed, otherwise the number of events since the previous report.
func (w *Counter) Record() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.dropped++
	now := time.Now()
	if now.Sub(w.last) < time.Minute {
		return 0
	}
	count := w.dropped
	w.last, w.dropped = now, 0
	return count
}
