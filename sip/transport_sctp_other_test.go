//go:build !linux

package sip

import (
	"context"
	"errors"
	"testing"
)

func TestSCTPUnsupported(t *testing.T) {
	tr := &TransportSCTP{}
	tr.init(NewParser())
	if _, err := tr.Listen("sctp", "127.0.0.1:0"); !errors.Is(err, ErrSCTPUnsupported) {
		t.Fatalf("Listen: %v", err)
	}
	if err := tr.Serve(nil, nil); !errors.Is(err, ErrSCTPUnsupported) {
		t.Fatalf("Serve: %v", err)
	}
	if _, err := tr.CreateConnection(context.Background(), Addr{}, Addr{}, nil); !errors.Is(err, ErrSCTPUnsupported) {
		t.Fatalf("CreateConnection: %v", err)
	}
}
