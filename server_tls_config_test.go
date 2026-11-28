package gosip

import (
	"crypto/tls"
	"testing"
)

func TestListenerTLSMinimumDoesNotMutateCaller(t *testing.T) {
	if listenerTLSConfig(nil) != nil {
		t.Fatal("nil configuration must retain tls.Listen validation")
	}
	for _, minimum := range []uint16{0, tls.VersionTLS12, tls.VersionTLS13} {
		original := &tls.Config{MinVersion: minimum}
		copy := listenerTLSConfig(original)
		if original.MinVersion != minimum || copy == original {
			t.Fatal("listener changed caller configuration")
		}
		want := minimum
		if want == 0 {
			want = tls.VersionTLS12
		}
		if copy.MinVersion != want {
			t.Fatalf("minimum %x: got %x want %x", minimum, copy.MinVersion, want)
		}
	}
}
