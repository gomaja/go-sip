package sip

import (
	"log/slog"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	SIPDebug.Store(os.Getenv("SIP_DEBUG") == "true")
	TransactionFSMDebug = os.Getenv("TRANSACTION_DEBUG") == "true"

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(os.Getenv("LOG_LEVEL"))); err != nil {
		lvl = slog.LevelInfo
	}
	slog.SetLogLoggerLevel(lvl)

	m.Run()
}

func BenchmarkGenerateBranch(b *testing.B) {
	for b.Loop() {
		val := GenerateBranch()
		if len(val) != 16+len(RFC3261BranchMagicCookie)+1 {
			b.Fatal("wrong number of bytes: " + val)
		}
	}
}

func BenchmarkGenerateBranch16(b *testing.B) {
	for b.Loop() {
		val := GenerateBranchN(16)
		if len(val) != 16+len(RFC3261BranchMagicCookie)+1 {
			b.Fatal("wrong number of bytes: " + val)
		}
	}
}

func BenchmarkGenerateBranch32(b *testing.B) {
	const n = 32
	for b.Loop() {
		if len(GenerateBranchN(n)) != n+len(RFC3261BranchMagicCookie)+1 {
			b.Fatal("wrong number of bytes")
		}
	}
}
