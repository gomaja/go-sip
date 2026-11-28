package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"sync"
	"time"

	"github.com/gomaja/go-sip/sip"

	"github.com/icholy/digest"
)

type nonceEntry struct {
	challenge digest.Challenge
	expires   time.Time
}

type nonceStore struct {
	mu       sync.Mutex
	nonces   map[string]nonceEntry
	limit    int
	lifetime time.Duration
}

func newNonceStore(limit int, lifetime time.Duration) *nonceStore {
	return &nonceStore{nonces: make(map[string]nonceEntry), limit: limit, lifetime: lifetime}
}

// challenge uses SHA-256 as required by RFC 8760 §2.1 and an unpredictable
// nonce with limited lifetime as described in RFC 7616 §3.3 and §5.4.
func (s *nonceStore) challenge() (digest.Challenge, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return digest.Challenge{}, err
	}
	chal := digest.Challenge{Realm: "go-sip-server", Nonce: hex.EncodeToString(random[:]), Opaque: "go-sip", Algorithm: "SHA-256", QOP: []string{"auth"}}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for key, entry := range s.nonces {
		if !entry.expires.After(now) {
			delete(s.nonces, key)
		}
	}
	if len(s.nonces) >= s.limit {
		var oldest string
		var expiry time.Time
		for key, entry := range s.nonces {
			if oldest == "" || entry.expires.Before(expiry) {
				oldest, expiry = key, entry.expires
			}
		}
		delete(s.nonces, oldest)
	}
	s.nonces[chal.Nonce] = nonceEntry{challenge: chal, expires: now.Add(s.lifetime)}
	return chal, nil
}

// authorize binds the credentials to this request and consumes each valid nonce
// once to reject replays (RFC 7616 §3.4 and §5.4; RFC 8760 §2.6).
func (s *nonceStore) authorize(cred *digest.Credentials, method, uri, password string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.nonces[cred.Nonce]
	if !ok {
		return false
	}
	if !entry.expires.After(time.Now()) {
		delete(s.nonces, cred.Nonce)
		return false
	}
	chal := entry.challenge
	if cred.Algorithm != chal.Algorithm || cred.Realm != chal.Realm || cred.Opaque != chal.Opaque || cred.URI != uri || cred.QOP != "auth" || cred.Cnonce == "" || cred.Nc != 1 {
		return false
	}
	expected, err := digest.Digest(&chal, digest.Options{Method: method, URI: uri, Username: cred.Username, Password: password, Count: cred.Nc, Cnonce: cred.Cnonce})
	if err != nil || subtle.ConstantTimeCompare([]byte(cred.Response), []byte(expected.Response)) != 1 {
		return false
	}
	delete(s.nonces, cred.Nonce)
	return true
}

func registrationHandler(registry map[string]string, nonces *nonceStore, log *slog.Logger) func(context.Context, *sip.Request, sip.ServerTransaction) error {
	return func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		respond := func(res *sip.Response) {
			if err := tx.Respond(res); err != nil {
				log.Error("Failed to send registration response", "error", err)
			}
		}
		// RFC 8760 §2.3: every authentication challenge carries
		// WWW-Authenticate; §2.6 requires advertising qop.
		challenge := func() {
			chal, err := nonces.challenge()
			if err != nil {
				log.Error("Failed to create authentication challenge", "error", err)
				respond(sip.NewResponseFromRequest(req, 500, "Internal Server Error", nil))
				return
			}
			res := sip.NewResponseFromRequest(req, 401, "Unauthorized", nil)
			res.AppendHeader(sip.NewHeader("WWW-Authenticate", chal.String()))
			respond(res)
		}
		h := req.GetHeader("Authorization")
		if h == nil {
			challenge()
			return nil
		}
		cred, err := digest.ParseCredentials(h.Value())
		if err != nil {
			challenge()
			return nil
		}
		password, exists := registry[cred.Username]
		if !exists || !nonces.authorize(cred, string(req.Method), req.Recipient.String(), password) {
			challenge()
			return nil
		}
		log.Info("New client registered", "username", cred.Username)
		respond(sip.NewResponseFromRequest(req, 200, "OK", nil))
		return nil
	}
}
