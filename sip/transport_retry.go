package sip

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"syscall"
	"time"
)

// Follow net/http.Server.Serve's 5 ms to 1 s backoff. Resource errors
// such as ENOBUFS need not implement a Temporary method.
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

func isTransientTransportError(err error) bool {
	if err == nil ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	switch {
	case errors.Is(err, syscall.EMFILE),
		errors.Is(err, syscall.ENFILE),
		errors.Is(err, syscall.ENOBUFS),
		errors.Is(err, syscall.ENOMEM),
		errors.Is(err, syscall.EAGAIN),
		errors.Is(err, syscall.EWOULDBLOCK),
		errors.Is(err, syscall.EINTR),
		errors.Is(err, syscall.ECONNABORTED),
		errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, syscall.ECONNREFUSED),
		errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.ENETUNREACH),
		errors.Is(err, syscall.EPIPE):
		return true
	}
	var temp interface{ Temporary() bool }
	return errors.As(err, &temp) && temp.Temporary()
}

func acceptWithRetry[C net.Conn](accept func() (C, error), done <-chan struct{}, log *slog.Logger) (C, error) {
	var delay retryDelay
	for {
		conn, err := accept()
		if err == nil || !isTransientTransportError(err) {
			return conn, err
		}
		log.Warn("Accept failed, retrying", "error", err)
		if !delay.wait(done) {
			return conn, net.ErrClosed
		}
	}
}
