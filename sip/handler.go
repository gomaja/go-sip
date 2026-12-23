package sip

import (
	"fmt"
	"log/slog"
	"runtime/debug"
)

// callHandler recovers panics from one application callback. Dialog callers
// may still hold locks and release them by defer or explicitly on return.
// Never wrap a transaction state transition or worker loop.
func callHandler(log *slog.Logger, name string, fn func()) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%s handler panicked (%T)", name, p)
			if log == nil {
				log = DefaultLogger()
			}
			log.Error("SIP handler panic", "error", err, "stack", string(debug.Stack()))
		}
	}()
	fn()
	return nil
}

func callResponseHook(log *slog.Logger, hook func(*Response) error, res *Response) error {
	var err error
	if failure := callHandler(log, "response", func() { err = hook(res) }); failure != nil {
		return failure
	}
	return err
}
