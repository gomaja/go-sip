package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/icholy/digest"
)

func registerRequest() *sip.Request {
	req := sip.NewRequest(sip.REGISTER, sip.Uri{Host: "example.com"})
	req.AppendHeader(&sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "UDP", Host: "127.0.0.1", Port: 5060, Params: sip.HeaderParams{{K: "branch", V: sip.GenerateBranch()}}})
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: sip.REGISTER})
	return req
}

func sendRegistration(t *testing.T, handler func(context.Context, *sip.Request, sip.ServerTransaction) error, authorization string) *sip.Response {
	t.Helper()
	req := registerRequest()
	if authorization != "" {
		req.AppendHeader(sip.NewHeader("Authorization", authorization))
	}
	recorder := siptest.NewServerTxRecorder(req)
	defer recorder.Terminate()
	if err := handler(context.Background(), req, recorder); err != nil {
		t.Fatal(err)
	}
	responses := recorder.Result()
	if len(responses) != 1 {
		t.Fatalf("got %d responses, want one", len(responses))
	}
	return responses[0]
}

func responseChallenge(t *testing.T, res *sip.Response) *digest.Challenge {
	t.Helper()
	if res.StatusCode != sip.StatusUnauthorized {
		t.Fatalf("got status %d, want401", res.StatusCode)
	}
	h := res.GetHeader("WWW-Authenticate")
	if h == nil {
		t.Fatal("401 response omitted WWW-Authenticate")
	}
	chal, err := digest.ParseChallenge(h.Value())
	if err != nil {
		t.Fatal(err)
	}
	if chal.Algorithm != "SHA-256" || !chal.SupportsQOP("auth") || len(chal.Nonce) != 64 {
		t.Fatalf("unexpected challenge: %s", chal.String())
	}
	return chal
}

func registrationCredentials(t *testing.T, chal *digest.Challenge, username, password string) string {
	t.Helper()
	cred, err := digest.Digest(chal, digest.Options{Method: "REGISTER", URI: "sip:example.com", Username: username, Password: password, Count: 1, Cnonce: "synthetic-client-nonce"})
	if err != nil {
		t.Fatal(err)
	}
	return cred.String()
}

func TestRegistrationHandlerRechallengeAfterConsumedNonce(t *testing.T) {
	store := newNonceStore(8, time.Minute)
	handler := registrationHandler(map[string]string{"alice": "secret"}, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	initial := responseChallenge(t, sendRegistration(t, handler, ""))
	credentials := registrationCredentials(t, initial, "alice", "secret")
	if res := sendRegistration(t, handler, credentials); res.StatusCode != sip.StatusOK {
		t.Fatalf("valid credentials got %d", res.StatusCode)
	}
	fresh := responseChallenge(t, sendRegistration(t, handler, credentials))
	if fresh.Nonce == initial.Nonce {
		t.Fatal("consumed nonce reused in fresh challenge")
	}
	if res := sendRegistration(t, handler, registrationCredentials(t, fresh, "alice", "secret")); res.StatusCode != sip.StatusOK {
		t.Fatalf("fresh challenge could not authenticate: %d", res.StatusCode)
	}
}

func TestRegistrationHandlerChallengesAuthenticationFailures(t *testing.T) {
	for _, failure := range []string{"malformed", "expired", "unknown-user", "wrong-password"} {
		t.Run(failure, func(t *testing.T) {
			store := newNonceStore(8, time.Minute)
			handler := registrationHandler(map[string]string{"alice": "secret"}, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
			initial := responseChallenge(t, sendRegistration(t, handler, ""))
			username, password := "alice", "secret"
			if failure == "unknown-user" {
				username = "unknown"
			}
			if failure == "wrong-password" {
				password = "wrong"
			}
			authorization := registrationCredentials(t, initial, username, password)
			if failure == "malformed" {
				authorization = "not a digest authorization"
			}
			if failure == "expired" {
				store.mu.Lock()
				entry := store.nonces[initial.Nonce]
				entry.expires = time.Now().Add(-time.Second)
				store.nonces[initial.Nonce] = entry
				store.mu.Unlock()
			}
			fresh := responseChallenge(t, sendRegistration(t, handler, authorization))
			if fresh.Nonce == initial.Nonce {
				t.Fatal("authentication failure did not get a fresh nonce")
			}
			if res := sendRegistration(t, handler, registrationCredentials(t, fresh, "alice", "secret")); res.StatusCode != sip.StatusOK {
				t.Fatalf("fresh challenge could not authenticate: %d", res.StatusCode)
			}
		})
	}
}
