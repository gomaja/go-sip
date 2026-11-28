//go:build !linux

package sip

import (
	"context"

	"github.com/gomaja/go-sctp"
)

func (*TransportSCTP) Listen(_, _ string) (*sctp.Listener, error) {
	return nil, ErrSCTPUnsupported
}

func (*TransportSCTP) Serve(*sctp.Listener, MessageHandler) error {
	return ErrSCTPUnsupported
}

func (*TransportSCTP) CreateConnection(context.Context, Addr, Addr, MessageHandler) (Connection, error) {
	return nil, ErrSCTPUnsupported
}
