package sip

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func addMessageSeeds(f *testing.F) {
	f.Helper()
	for _, dir := range []string{"valid", "invalid"} {
		files, err := filepath.Glob("testdata/torture/" + dir + "/*.dat")
		if err != nil {
			f.Fatal(err)
		}
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(data)
		}
	}
	f.Add([]byte("OPTIONS sip:example.com SIP/2.0\r\nX: a\r\n b\r\nContent-Length: 0\r\n\r\n"))
	f.Add([]byte("SIP/2.0 200 OK\r\nl: 0\r\nContent-Length: 0\r\n\r\n"))
}

func FuzzParseSIP(f *testing.F) {
	addMessageSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		p := NewParser()
		m, err := p.ParseSIP(data)
		if err != nil {
			return
		}
		wire, err := m.Marshal()
		if err != nil {
			return
		}
		again, err := p.ParseSIP(wire)
		if err != nil {
			t.Fatalf("successful parse failed round trip: %v", err)
		}
		if string(m.Body()) != string(again.Body()) {
			t.Fatal("body changed on round trip")
		}
	})
}

func FuzzParseStream(f *testing.F) {
	addMessageSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65535 {
			return
		}
		step := 1
		if len(data) > 0 {
			step = 1 + int(data[0])%31
		}
		s := NewParser().NewSIPStream()
		defer s.Close()
		for start := 0; start < len(data); start += step {
			err := s.ParseSIPStream(data[start:min(start+step, len(data))], func(m Message) {
				if len(m.Body()) > 65535 {
					t.Fatal("unbounded body")
				}
			})
			if err != nil && !errors.Is(err, ErrParseSipPartial) {
				return
			}
		}
	})
}
