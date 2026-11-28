package main

import (
	"sync"
	"testing"
	"time"

	"github.com/icholy/digest"
)

func TestRegistrationChallengesIndependentAndSingleUse(t *testing.T) {
	store := newNonceStore(2, time.Minute)
	first, err := store.challenge()
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.challenge()
	if err != nil {
		t.Fatal(err)
	}
	if first.Nonce == second.Nonce || first.Algorithm != "SHA-256" || len(first.Nonce) != 64 {
		t.Fatal("challenges must use independent random nonces and SHA-256")
	}
	for _, chal := range []digest.Challenge{first, second} {
		cred, err := digest.Digest(&chal, digest.Options{Method: "REGISTER", URI: "sip:example.com", Username: "alice", Password: "secret", Count: 1, Cnonce: "client-nonce"})
		if err != nil {
			t.Fatal(err)
		}
		if !store.authorize(cred, "REGISTER", "sip:example.com", "secret") {
			t.Fatal("valid independent challenge rejected")
		}
		if store.authorize(cred, "REGISTER", "sip:example.com", "secret") {
			t.Fatal("nonce replay accepted")
		}
	}
}

func TestRegistrationRejectsInvalidCredentials(t *testing.T) {
	for _, field := range []string{"algorithm", "realm", "opaque", "uri", "password", "nonce", "cnonce", "qop"} {
		t.Run(field, func(t *testing.T) {
			store := newNonceStore(1, time.Minute)
			chal, err := store.challenge()
			if err != nil {
				t.Fatal(err)
			}
			cred, err := digest.Digest(&chal, digest.Options{Method: "REGISTER", URI: "sip:example.com", Username: "alice", Password: "secret", Count: 1, Cnonce: "client"})
			if err != nil {
				t.Fatal(err)
			}
			password := "secret"
			switch field {
			case "algorithm":
				cred.Algorithm = "MD5"
			case "realm":
				cred.Realm = "wrong"
			case "opaque":
				cred.Opaque = "wrong"
			case "uri":
				cred.URI = "sip:elsewhere"
			case "password":
				password = "wrong"
			case "nonce":
				cred.Nonce = "unknown"
			case "cnonce":
				cred.Cnonce = ""
			case "qop":
				cred.QOP = ""
			}
			if store.authorize(cred, "REGISTER", "sip:example.com", password) {
				t.Fatal("invalid credentials accepted")
			}
		})
	}
}

func TestRegistrationNonceStoreBoundedExpiredAndConcurrent(t *testing.T) {
	store := newNonceStore(8, time.Minute)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 10 {
				if _, err := store.challenge(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if len(store.nonces) > 8 {
		t.Fatalf("nonce store grew to %d", len(store.nonces))
	}
	expired := newNonceStore(1, -time.Second)
	chal, err := expired.challenge()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := digest.Digest(&chal, digest.Options{Method: "REGISTER", URI: "sip:example.com", Username: "alice", Password: "secret", Count: 1, Cnonce: "client"})
	if err != nil {
		t.Fatal(err)
	}
	if expired.authorize(cred, "REGISTER", "sip:example.com", "secret") {
		t.Fatal("expired nonce accepted")
	}
}
