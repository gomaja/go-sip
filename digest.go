package gosip

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/icholy/digest"
)

var (
	ErrAuthMissingCredentials   = errors.New("digest: missing credentials")
	ErrAuthRetriesExhausted     = errors.New("digest: credential retries exhausted")
	ErrAuthUnsupportedAlgorithm = errors.New("digest: unsupported algorithm")
	ErrAuthMalformedChallenge   = errors.New("digest: malformed challenge")
	ErrAuthRejected             = errors.New("digest: credentials rejected")
	ErrAuthStaleNonce           = errors.New("digest: nonce expired or unknown")
	ErrAuthReplay               = errors.New("digest: replayed nonce count")
)

// DigestClient selects challenges and serializes nonce-count allocation. Its zero
// value is ready for use; MD5 requires explicit permission on each credential.
// Counts are retained for this client's lifetime to avoid reuse with long-lived
// server nonces. RFC 8760 §2.4 and RFC 7616 §§3.4, 3.7.
type DigestClient struct {
	mu     sync.Mutex
	counts map[digestScope]uint32
}

type digestScope struct{ authority, realm, nonce, algorithm string }

// Apply authenticates the exact finalized wire Request-URI (RFC 3261 §25.1,
// Errata 316). Route planning must precede this call. The returned flag identifies
// stale challenges, which do not consume a credential-failure retry.
func (d *DigestClient) Apply(req *sip.Request, res *sip.Response, auth DigestAuth) (bool, error) {
	if auth.Username == "" {
		return false, ErrAuthMissingCredentials
	}
	chal, proxy, err := selectDigestChallenge(res, auth.AllowMD5)
	if err != nil {
		return false, err
	}
	authority := req.Recipient.HostPort()
	if proxy && req.Route() != nil {
		authority = req.Route().Address.HostPort()
	}
	key := digestScope{authority, chal.Realm, chal.Nonce, chal.Algorithm}
	d.mu.Lock()
	if d.counts == nil {
		d.counts = make(map[digestScope]uint32)
	}
	count := d.counts[key]
	if count == ^uint32(0) {
		d.mu.Unlock()
		return chal.Stale, fmt.Errorf("%w: nonce-count storage exhausted", ErrAuthRetriesExhausted)
	}
	count++
	d.counts[key] = count
	d.mu.Unlock()
	// Snapshot before handing a repeatable body reader to the hash implementation.
	body := slices.Clone(req.Body())
	cred, err := digest.Digest(chal, digest.Options{Username: auth.Username, Password: auth.Password, Method: req.Method.String(), URI: req.Recipient.String(), Count: int(count), GetBody: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }})
	if err != nil {
		return chal.Stale, fmt.Errorf("%w: %w", ErrAuthMalformedChallenge, err)
	}
	header := "Authorization"
	if proxy {
		header = "Proxy-Authorization"
	}
	for req.RemoveHeader(header) {
	}
	req.AppendHeader(sip.NewHeader(header, cred.String()))
	return chal.Stale, nil
}

func digestRank(algorithm string, allowMD5 bool) int {
	switch strings.ToUpper(algorithm) {
	case "SHA-512-256":
		return 3
	case "SHA-256":
		return 2
	case "", "MD5":
		if allowMD5 {
			return 1
		}
	}
	return 0
}

func selectDigestChallenge(res *sip.Response, allowMD5 bool) (*digest.Challenge, bool, error) {
	proxy := res.StatusCode == sip.StatusProxyAuthRequired
	name := "WWW-Authenticate"
	if proxy {
		name = "Proxy-Authenticate"
	}
	var best *digest.Challenge
	malformed := false
	headers := res.GetHeaders(name)
	for _, h := range headers {
		normalized, valid := normalizeDigestParams(h.Value())
		if !valid {
			malformed = true
			continue
		}
		c, err := digest.ParseChallenge(normalized)
		if err != nil || c.Nonce == "" || c.Realm == "" {
			malformed = true
			continue
		}
		c.Algorithm = strings.ToUpper(c.Algorithm)
		if c.Algorithm == "" {
			c.Algorithm = "MD5"
		}
		for i := range c.QOP {
			c.QOP[i] = strings.TrimSpace(c.QOP[i])
		}
		if digestRank(c.Algorithm, allowMD5) == 0 || !digest.CanDigest(c) {
			continue
		}
		if best == nil || digestRank(c.Algorithm, allowMD5) > digestRank(best.Algorithm, allowMD5) {
			best = c
		}
	}
	if best != nil {
		return best, proxy, nil
	}
	if len(headers) == 0 || malformed {
		return nil, proxy, ErrAuthMalformedChallenge
	}
	return nil, proxy, ErrAuthUnsupportedAlgorithm
}

// Reject duplicate directives and control characters before parsing, so a peer
// cannot make the signer and verifier disagree about the selected directive.
func normalizeDigestParams(value string) (string, bool) {
	parts, ok := digestParams(value)
	return "Digest " + strings.Join(parts, ", "), ok
}

func digestParams(value string) ([]string, bool) {
	for _, r := range value {
		if (r < 32 && r != '\t') || r == 127 {
			return nil, false
		}
	}
	rest, ok := digest.CutPrefix(value)
	if !ok || strings.ContainsAny(value, "\r\n") {
		return nil, false
	}
	seen := make(map[string]bool)
	parts := make([]string, 0, 12)
	for len(rest) > 0 {
		rest = strings.TrimSpace(rest)
		eq := strings.IndexByte(rest, '=')
		if eq < 1 {
			return nil, false
		}
		key := strings.ToLower(strings.TrimSpace(rest[:eq]))
		if seen[key] || strings.ContainsAny(key, ", \t\r\n") {
			return nil, false
		}
		seen[key] = true
		rest = strings.TrimSpace(rest[eq+1:])
		if len(rest) == 0 {
			return nil, false
		}
		val := ""
		if rest[0] == '"' {
			start := rest
			rest = rest[1:]
			closed := false
			for i := 0; i < len(rest); i++ {
				if rest[i] < ' ' || rest[i] == 127 {
					return nil, false
				}
				if rest[i] == '\\' {
					i++
					if i >= len(rest) || rest[i] < ' ' || rest[i] == 127 {
						return nil, false
					}
					continue
				}
				if rest[i] == '"' {
					val = start[:i+2]
					rest = rest[i+1:]
					closed = true
					break
				}
			}
			if !closed {
				return nil, false
			}
			rest = strings.TrimSpace(rest)
			if rest != "" && rest[0] != ',' {
				return nil, false
			}
		} else {
			end := strings.IndexByte(rest, ',')
			if end < 0 {
				end = len(rest)
			}
			val = strings.TrimSpace(rest[:end])
			if val == "" || strings.ContainsAny(val, " \t\r\n\"\\") {
				return nil, false
			}
			rest = rest[end:]
		}
		parts = append(parts, key+"="+val)
		if rest != "" {
			rest = rest[1:]
			if strings.TrimSpace(rest) == "" {
				return nil, false
			}
		}
	}
	return parts, len(seen) > 0
}

func parseDigestCredentials(value string) (*digest.Credentials, error) {
	parts, ok := digestParams(value)
	if !ok {
		return nil, ErrAuthRejected
	}
	// Parse nc independently as the RFC's eight unsigned hexadecimal digits.
	// Feed a bounded placeholder to the general directive parser, then restore nc.
	var count uint64
	found := false
	for i, p := range parts {
		if strings.HasPrefix(p, "nc=") {
			raw := strings.TrimPrefix(p, "nc=")
			if len(raw) != 8 {
				return nil, ErrAuthRejected
			}
			// Parse nc as unsigned 32-bit hex (RFC 7616 §3.4) before delegating to
			// icholy/digest; workaround for https://github.com/icholy/digest/issues/20.
			n, err := strconv.ParseUint(raw, 16, 32)
			if err != nil {
				return nil, ErrAuthRejected
			}
			count = n
			found = true
			parts[i] = "nc=00000001"
		}
	}
	if !found {
		return nil, ErrAuthRejected
	}
	c, err := digest.ParseCredentials("Digest " + strings.Join(parts, ", "))
	if err != nil {
		return nil, ErrAuthRejected
	}
	c.Nc = int(count)
	return c, nil
}

// DigestVerifierConfig controls the challenge policy and bounded nonce store.
// Zero Algorithms means SHA-512-256 and SHA-256; MD5 needs AllowMD5.
type DigestVerifierConfig struct {
	Realm      string
	Algorithms []string
	QOP        []string
	AllowMD5   bool
	Proxy      bool
	NonceTTL   time.Duration
	MaxNonces  int
	// Now permits deterministic expiration tests. It must be safe concurrently.
	Now func() time.Time
}

type digestNonce struct {
	expires   time.Time
	algorithm string
	counts    map[string]int
}

// DigestVerifier checks credentials in constant time and commits replay state
// only after successful verification (RFC 7616 §§3.4, 3.6, 5.4).
type DigestVerifier struct {
	config DigestVerifierConfig
	mu     sync.Mutex
	nonces map[string]*digestNonce
}

func NewDigestVerifier(config DigestVerifierConfig) (*DigestVerifier, error) {
	if config.Realm == "" || strings.ContainsFunc(config.Realm, func(r rune) bool { return r < 32 || r == 127 }) {
		return nil, ErrAuthMalformedChallenge
	}
	if len(config.Algorithms) == 0 {
		config.Algorithms = []string{"SHA-512-256", "SHA-256"}
	}
	config.Algorithms = slices.Clone(config.Algorithms)
	for i, a := range config.Algorithms {
		a = strings.ToUpper(a)
		if digestRank(a, config.AllowMD5) == 0 {
			return nil, ErrAuthUnsupportedAlgorithm
		}
		config.Algorithms[i] = a
	}
	if len(config.QOP) == 0 {
		config.QOP = []string{"auth", "auth-int"}
	}
	config.QOP = slices.Clone(config.QOP)
	for _, q := range config.QOP {
		if q != "auth" && q != "auth-int" {
			return nil, ErrAuthMalformedChallenge
		}
	}
	if config.NonceTTL == 0 {
		config.NonceTTL = 5 * time.Minute
	}
	if config.MaxNonces == 0 {
		config.MaxNonces = 4096
	}
	if config.NonceTTL < 0 || config.MaxNonces < 1 {
		return nil, ErrAuthMalformedChallenge
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return &DigestVerifier{config: config, nonces: make(map[string]*digestNonce)}, nil
}

// Challenge issues fresh independent nonces for each algorithm. Set stale only
// when a previously valid nonce expired, rather than for incorrect credentials.
func (v *DigestVerifier) Challenge(stale bool) ([]sip.Header, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.config.Now()
	for n, s := range v.nonces {
		if !now.Before(s.expires) {
			delete(v.nonces, n)
		}
	}
	if len(v.nonces)+len(v.config.Algorithms) > v.config.MaxNonces {
		return nil, fmt.Errorf("digest: nonce store full")
	}
	headers := make([]sip.Header, 0, len(v.config.Algorithms))
	name := "WWW-Authenticate"
	if v.config.Proxy {
		name = "Proxy-Authenticate"
	}
	for _, a := range v.config.Algorithms {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, err
		}
		nonce := hex.EncodeToString(raw[:])
		v.nonces[nonce] = &digestNonce{expires: now.Add(v.config.NonceTTL), algorithm: a, counts: make(map[string]int)}
		c := digest.Challenge{Realm: v.config.Realm, Nonce: nonce, Algorithm: a, QOP: v.config.QOP, Stale: stale}
		headers = append(headers, sip.NewHeader(name, c.String()))
	}
	return headers, nil
}

// Verify obtains a password from lookup without retaining it. Every request is
// checked against its actual method, exact wire URI and immutable body snapshot.
func (v *DigestVerifier) Verify(req *sip.Request, lookup func(username string) (password string, ok bool)) error {
	name := "Authorization"
	if v.config.Proxy {
		name = "Proxy-Authorization"
	}
	headers := req.GetHeaders(name)
	if len(headers) == 0 || lookup == nil {
		return ErrAuthMissingCredentials
	}
	if len(headers) != 1 {
		return ErrAuthRejected
	}
	c, err := parseDigestCredentials(headers[0].Value())
	if err != nil {
		return ErrAuthRejected
	}
	c.Algorithm = strings.ToUpper(c.Algorithm)
	if c.Algorithm == "" {
		c.Algorithm = "MD5"
	}
	if c.Realm != v.config.Realm || c.URI != req.Recipient.String() || c.Userhash || c.Opaque != "" || c.Nc <= 0 || c.Cnonce == "" || !slices.Contains(v.config.QOP, c.QOP) {
		return ErrAuthRejected
	}
	v.mu.Lock()
	state := v.nonces[c.Nonce]
	if state == nil || !v.config.Now().Before(state.expires) {
		v.mu.Unlock()
		return ErrAuthStaleNonce
	}
	algorithm := state.algorithm
	v.mu.Unlock()
	if c.Algorithm != algorithm {
		return ErrAuthRejected
	}
	password, ok := lookup(c.Username)
	// Compute even for an unknown user to avoid a shortcut through the hash work.
	body := slices.Clone(req.Body())
	expected, err := digest.Digest(&digest.Challenge{Realm: c.Realm, Nonce: c.Nonce, Algorithm: algorithm, QOP: []string{c.QOP}}, digest.Options{Username: c.Username, Password: password, Method: req.Method.String(), URI: req.Recipient.String(), Count: c.Nc, Cnonce: c.Cnonce, GetBody: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }})
	if err != nil {
		return ErrAuthRejected
	}
	actual, err := hex.DecodeString(c.Response)
	if err != nil {
		return ErrAuthRejected
	}
	correct, err := hex.DecodeString(expected.Response)
	if err != nil || subtle.ConstantTimeCompare(actual, correct) != 1 || !ok {
		return ErrAuthRejected
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	// Expiration and replay checks are repeated at commit after password lookup.
	if v.nonces[c.Nonce] != state || !v.config.Now().Before(state.expires) {
		return ErrAuthStaleNonce
	}
	key := c.Username
	if c.Nc <= state.counts[key] {
		return ErrAuthReplay
	}
	if state.counts[key] == 0 && len(state.counts) >= 1024 {
		return ErrAuthRejected
	}
	state.counts[key] = c.Nc
	return nil
}
