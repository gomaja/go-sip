// Package sip implements SIP messages, parsing, transports, and transactions.
package sip

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
)

const (
	RFC3261BranchMagicCookie = "z9hG4bK"
)

var (
	SIPDebug  atomic.Bool
	siptracer atomic.Pointer[tracerState]
)

// SIPTracer receives raw wire data, which may contain credentials. The
// built-in debug output reports only transport metadata and byte counts.
type SIPTracer interface {
	SIPTraceRead(transport string, laddr string, raddr string, sipmsg []byte)
	SIPTraceWrite(transport string, laddr string, raddr string, sipmsg []byte)
}

type tracerState struct{ tracer SIPTracer }

// SIPDebugTracer replaces the package tracer atomically. A nil tracer restores stderr output.
// Tracers must support concurrent calls from transport readers and writers.
func SIPDebugTracer(t SIPTracer) {
	if t == nil {
		siptracer.Store(nil)
		return
	}
	siptracer.Store(&tracerState{tracer: t})
}

func tracingEnabled(t SIPTracer) bool { return t != nil || SIPDebug.Load() }

func logSIPRead(transport string, laddr string, raddr string, sipmsg []byte) {
	traceSIPRead(nil, transport, laddr, raddr, sipmsg)
}

func traceSIPRead(tracer SIPTracer, transport string, laddr string, raddr string, sipmsg []byte) {
	if tracer == nil {
		if state := siptracer.Load(); state != nil {
			tracer = state.tracer
		}
	}
	if tracer != nil {
		tracer.SIPTraceRead(transport, laddr, raddr, sipmsg)
		return
	}
	_, _ = fmt.Fprintf(os.Stderr, "=== %s read from %s <- %s (%d bytes) ===\n", transport, laddr, raddr, len(sipmsg))
}

func logSIPWrite(transport string, laddr string, raddr string, sipmsg []byte) {
	traceSIPWrite(nil, transport, laddr, raddr, sipmsg)
}

func traceSIPWrite(tracer SIPTracer, transport string, laddr string, raddr string, sipmsg []byte) {
	if tracer == nil {
		if state := siptracer.Load(); state != nil {
			tracer = state.tracer
		}
	}
	if tracer != nil {
		tracer.SIPTraceWrite(transport, laddr, raddr, sipmsg)
		return
	}
	_, _ = fmt.Fprintf(os.Stderr, "=== %s write to %s -> %s (%d bytes) ===\n", transport, laddr, raddr, len(sipmsg))
}

// GenerateBranch returns random unique branch ID.
func GenerateBranch() string {
	return GenerateBranchN(16)
}

// GenerateBranchN returns random unique branch ID in format MagicCookie.<n chars>
func GenerateBranchN(n int) string {
	sb := &strings.Builder{}
	generateBranchStringWrite(sb, n)
	return sb.String()
}

func generateBranchStringWrite(sb *strings.Builder, n int) {
	sb.Grow(len(RFC3261BranchMagicCookie) + n + 1)
	sb.WriteString(RFC3261BranchMagicCookie)
	sb.WriteString(".")
	RandStringBytesMask(sb, n)
}

func GenerateTagN(n int) string {
	sb := &strings.Builder{}
	RandStringBytesMask(sb, n)
	return sb.String()
}

// DialogIDFromResponse creates dialog ID of message.
// returns error if callid or to tag or from tag does not exists
func DialogIDFromResponse(msg *Response) (string, error) {
	var callID, toTag, fromTag = "", "", ""
	if err := getDialogIDFromMessage(msg, &callID, &toTag, &fromTag); err != nil {
		return "", err
	}
	return DialogIDMake(callID, toTag, fromTag), nil
}

// DialogIDFromRequestUAS creates dialog ID of message if receiver has UAS role.
// returns error if callid or to tag or from tag does not exists
func DialogIDFromRequestUAS(msg *Request) (string, error) {
	var callID, toTag, fromTag = "", "", ""
	if err := getDialogIDFromMessage(msg, &callID, &toTag, &fromTag); err != nil {
		return "", err
	}
	return DialogIDMake(callID, toTag, fromTag), nil
}

// DialogIDFromRequestUAC creates dialog ID of message if receiver has UAC role.
// returns error if callid or to tag or from tag does not exists
func DialogIDFromRequestUAC(msg *Request) (string, error) {
	var callID, toTag, fromTag = "", "", ""
	if err := getDialogIDFromMessage(msg, &callID, &toTag, &fromTag); err != nil {
		return "", err
	}
	return DialogIDMake(callID, fromTag, toTag), nil
}

func getDialogIDFromMessage(msg Message, callId, toHeaderTag, fromHeaderTag *string) error {
	callID := msg.CallID()
	if callID == nil {
		return fmt.Errorf("missing Call-ID header")
	}
	if !validCallID(string(*callID)) {
		return fmt.Errorf("invalid Call-ID header")
	}

	to := msg.To()
	if to == nil {
		return fmt.Errorf("missing To header")
	}

	toTag, err := addressTag(to.Params)
	if err != nil || toTag == "" {
		return fmt.Errorf("missing or invalid tag param in To header")
	}

	from := msg.From()
	if from == nil {
		return fmt.Errorf("missing From header")
	}

	fromTag, err := addressTag(from.Params)
	if err != nil || fromTag == "" {
		return fmt.Errorf("missing or invalid tag param in From header")
	}
	*callId = string(*callID)
	*toHeaderTag = toTag
	*fromHeaderTag = fromTag
	return nil
}

// DialogIDMake encodes the RFC 3261 §12 dialog tuple without delimiter collisions.
// The returned identifier is opaque; callers must not split it into components.
func DialogIDMake(callID, innerID, externalID string) string {
	return fmt.Sprintf("%q/%q/%q", callID, innerID, externalID)
}
