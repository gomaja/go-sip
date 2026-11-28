package smsip

import (
	"bytes"
	"testing"
)

func FuzzUnmarshalRPDU(f *testing.F) {
	for _, seed := range [][]byte{{0, 7, 0, 3, 0x91, 0x21, 0xf3, 1, 0}, {1, 0, 0, 0, 1, 0}, {2, 0}, {3, 0, 0x41, 1, 0}, {4, 0, 1, 22}, {5, 0, 2, 111, 0}, {6, 0}, {7, 0}, {0}, {}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Unmarshal(data)
		if err != nil {
			return
		}
		wire, err := r.Marshal()
		if err != nil {
			t.Fatalf("decoded RPDU cannot marshal: %v", err)
		}
		if !bytes.Equal(wire, data) {
			t.Fatalf("wire changed: %x => %x", data, wire)
		}
	})
}
