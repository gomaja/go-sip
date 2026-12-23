package sip

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"
)

// Follow net/http.Server.Serve's 5 ms to 1 s backoff. Resource errors
// such as ENOBUFS need not implement net.Error.Temporary.
type retryDelay time.Duration

func (delay *retryDelay) wait(done <-chan struct{}) bool {
	if *delay == 0 {
		*delay = retryDelay(5 * time.Millisecond)
	} else {
		*delay = min(*delay*2, retryDelay(time.Second))
	}
	timer := time.NewTimer(time.Duration(*delay))
	defer timer.Stop()
	select {
	case <-done:
		return false
	case <-timer.C:
		return true
	}
}

func acceptWithRetry[C net.Conn](accept func() (C, error), done <-chan struct{}, log *slog.Logger) (C, error) {
	var delay retryDelay
	for {
		conn, err := accept()
		if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
			return conn, err
		}
		log.Warn("Accept failed, retrying", "error", err)
		if !delay.wait(done) {
			return conn, net.ErrClosed
		}
	}
}
