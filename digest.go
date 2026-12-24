package gosip

import (
	"bytes"
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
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
// The 4096 most recently used scopes retain counts. An evicted nonce
// starts over with a fresh cnonce (RFC 7616 §§3.4, 3.7).
type DigestClient struct {
	mu     sync.Mutex
	counts map[digestScope]*list.Element
	recent list.List
}

type digestScope struct{ authority, realm, nonce, algorithm string }
type nonceCount struct {
	scope digestScope
	count uint32
}

func (d *DigestClient) nextCount(key digestScope) (uint32, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.counts == nil {
		d.counts = make(map[digestScope]*list.Element)
	}
	if e := d.counts[key]; e != nil {
		state := e.Value.(*nonceCount)
		if state.count == math.MaxUint32 {
			return 0, fmt.Errorf("%w: nonce-count storage exhausted", ErrAuthRetriesExhausted)
		}
		d.recent.MoveToFront(e)
		state.count++
		return state.count, nil
	}
	if len(d.counts) >= 4096 {
		oldest := d.recent.Remove(d.recent.Back()).(*nonceCount)
		delete(d.counts, oldest.scope)
	}
	d.counts[key] = d.recent.PushFront(&nonceCount{scope: key, count: 1})
	return 1, nil
}

// Apply authenticates the exact finalized wire Request-URI (RFC 3261 §25.1,
// Errata 316). Route planning must precede this call. The returned flag identifies
// stale challenges, which do not consume a credential-failure retry.
func (d *DigestClient) Apply(req *sip.Request, res *sip.Response, auth DigestAuth) (bool, error) {
	if auth.Username == "" {
		return false, ErrAuthMissingCredentials
	}
	challenges, proxy, err := digestChallenges(res, auth.AllowMD5)
	if err != nil {
		return false, err
	}
	header := "Authorization"
	if proxy {
		header = "Proxy-Authorization"
	}
	// RFC 3261 §22.3 and RFC 8760 §§2.4–2.5. A proxy and a UAS
	// can challenge independently, even when their realm names match.
	type scope struct{ header, realm string }
	seen := make(map[scope]bool, len(challenges))
	signed := make([]sip.Header, 0, len(challenges))
	for _, chal := range challenges {
		h, err := d.sign(req, header, chal, auth)
		if err != nil {
			return chal.Stale, err
		}
		signed = append(signed, h)
		seen[scope{header, chal.Realm}] = true
	}
	// RFC 7616 §3.4. A retry also consumes a nonce count at each
	// previously authenticated hop, including the other header type.
	for _, name := range []string{"Authorization", "Proxy-Authorization"} {
		for _, h := range req.GetHeaders(name) {
			if !digest.IsDigest(h.Value()) {
				signed = append(signed, h)
				continue
			}
			normalized, valid := normalizeDigestParams(h.Value())
			c, err := digest.ParseCredentials(normalized)
			if !valid || err != nil || seen[scope{name, c.Realm}] {
				continue
			}
			seen[scope{name, c.Realm}] = true
			if c.QOP != "" && c.Username == auth.Username && digestRank(c.Algorithm, auth.AllowMD5) > 0 {
				chal := &digest.Challenge{
					Realm: c.Realm, Nonce: c.Nonce, Algorithm: c.Algorithm,
					QOP: []string{c.QOP}, Opaque: c.Opaque, Userhash: c.Userhash,
				}
				h, err = d.sign(req, name, chal, auth)
				if err != nil {
					return challenges[0].Stale, err
				}
			}
			signed = append(signed, h)
		}
	}
	for req.RemoveHeader("Authorization") {
	}
	for req.RemoveHeader("Proxy-Authorization") {
	}
	for _, h := range signed {
		req.AppendHeader(h)
	}
	req.KeepRoute()
	return challenges[0].Stale, nil
}

func (d *DigestClient) sign(req *sip.Request, header string, chal *digest.Challenge, auth DigestAuth) (sip.Header, error) {
	authority := req.Recipient.HostPort()
	if header == "Proxy-Authorization" && req.Route() != nil {
		authority = req.Route().Address.HostPort()
	}
	count, err := d.nextCount(digestScope{authority, chal.Realm, chal.Nonce, chal.Algorithm})
	if err != nil {
		return nil, err
	}
	cred, err := digest.Digest(chal, digest.Options{
		Username: auth.Username, Password: auth.Password, Method: req.Method.String(),
		URI: req.Recipient.String(), Count: int(count),
		GetBody: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(req.Body())), nil },
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthMalformedChallenge, err)
	}
	return sip.NewHeader(header, cred.String()), nil
}

// RFC 8760 §2.4 permits local policy to override the first supported
// challenge. Within each realm we prefer the strongest supported algorithm.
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
	challenges, proxy, err := digestChallenges(res, allowMD5)
	if err != nil {
		return nil, proxy, err
	}
	return challenges[0], proxy, nil
}

func digestChallenges(res *sip.Response, allowMD5 bool) ([]*digest.Challenge, bool, error) {
	proxy := res.StatusCode == sip.StatusProxyAuthRequired
	name := "WWW-Authenticate"
	if proxy {
		name = "Proxy-Authenticate"
	}
	var best []*digest.Challenge
	positions := make(map[string]int)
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
		if i, found := positions[c.Realm]; !found {
			positions[c.Realm] = len(best)
			best = append(best, c)
		} else if digestRank(c.Algorithm, allowMD5) > digestRank(best[i].Algorithm, allowMD5) {
			best[i] = c
		}
	}
	if len(best) > 0 {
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
	return parseDigestCredentialsForRealm(value, "")
}

func parseDigestCredentialsForRealm(value, realm string) (*digest.Credentials, error) {
	parts, ok := digestParams(value)
	if !ok {
		return nil, ErrAuthRejected
	}
	c, err := digest.ParseCredentials("Digest " + strings.Join(parts, ", "))
	if err != nil {
		return nil, ErrAuthRejected
	}
	if realm != "" && c.Realm != realm {
		return nil, nil
	}
	// RFC 7616 §3.4 requires nc-value to be exactly 8 unquoted hex digits (8LHEX).
	found := false
	for _, p := range parts {
		if strings.HasPrefix(p, "nc=") {
			raw := strings.TrimPrefix(p, "nc=")
			if len(raw) != 8 || strings.HasPrefix(raw, "\"") {
				return nil, ErrAuthRejected
			}
			found = true
		}
	}
	if !found {
		return nil, ErrAuthRejected
	}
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
	// MaxNonces bounds authenticated replay entries. Challenges are stateless.
	MaxNonces int
	// Now permits deterministic expiration tests. It must be safe concurrently.
	Now func() time.Time
}

type digestNonce struct {
	expires time.Time
	counts  map[string]int
}

// DigestVerifier checks credentials in constant time and commits replay state
// only after successful verification (RFC 7616 §§3.4, 3.6, 5.4).
type DigestVerifier struct {
	config   DigestVerifierConfig
	nonceKey [32]byte
	mu       sync.Mutex
	nonces   map[string]*digestNonce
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
	v := &DigestVerifier{config: config, nonces: make(map[string]*digestNonce)}
	if _, err := rand.Read(v.nonceKey[:]); err != nil {
		return nil, err
	}
	return v, nil
}

// RFC 7616 §3.3 and RFC 8760 §2. An opaque nonce authenticates the
// expiration (Unix nanoseconds), algorithm identifier and 128 random bits.
const noncePayloadSize = 8 + 1 + 16

func (v *DigestVerifier) nonceMAC(payload []byte) []byte {
	mac := hmac.New(sha256.New, v.nonceKey[:])
	mac.Write(payload)
	return mac.Sum(nil)
}

func (v *DigestVerifier) verifyNonce(nonce, algorithm string) (time.Time, error) {
	if len(nonce) != 2*(noncePayloadSize+sha256.Size) {
		return time.Time{}, ErrAuthStaleNonce
	}
	raw, err := hex.DecodeString(nonce)
	// Only accept the issued spelling: replay entries are keyed by the wire value.
	if err != nil || nonce != strings.ToLower(nonce) {
		return time.Time{}, ErrAuthStaleNonce
	}
	if !hmac.Equal(raw[noncePayloadSize:], v.nonceMAC(raw[:noncePayloadSize])) {
		return time.Time{}, ErrAuthStaleNonce
	}
	if raw[8] != byte(digestRank(algorithm, v.config.AllowMD5)) {
		return time.Time{}, ErrAuthRejected
	}
	expires := time.Unix(0, int64(binary.BigEndian.Uint64(raw[:8])))
	if !v.config.Now().Before(expires) {
		return time.Time{}, ErrAuthStaleNonce
	}
	return expires, nil
}

// Challenge issues independent nonces for each algorithm. Pass stale=true
// on ErrAuthStaleNonce, including when replay state cannot be reserved.
func (v *DigestVerifier) Challenge(stale bool) ([]sip.Header, error) {
	expires := v.config.Now().Add(v.config.NonceTTL)
	if !expires.After(time.Unix(0, 0)) || expires.After(time.Unix(0, math.MaxInt64)) {
		return nil, ErrAuthMalformedChallenge
	}
	headers := make([]sip.Header, 0, len(v.config.Algorithms))
	name := "WWW-Authenticate"
	if v.config.Proxy {
		name = "Proxy-Authenticate"
	}
	for _, a := range v.config.Algorithms {
		var raw [noncePayloadSize + sha256.Size]byte
		binary.BigEndian.PutUint64(raw[:8], uint64(expires.UnixNano()))
		raw[8] = byte(digestRank(a, v.config.AllowMD5))
		if _, err := rand.Read(raw[9:noncePayloadSize]); err != nil {
			return nil, err
		}
		copy(raw[noncePayloadSize:], v.nonceMAC(raw[:noncePayloadSize]))
		nonce := hex.EncodeToString(raw[:])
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
	// RFC 3261 §22.3. Only this realm's credentials are authoritative.
	var c *digest.Credentials
	for _, h := range headers {
		if !digest.IsDigest(h.Value()) {
			continue
		}
		candidate, err := parseDigestCredentialsForRealm(h.Value(), v.config.Realm)
		if err != nil {
			return ErrAuthRejected
		}
		if candidate == nil {
			continue
		}
		if c != nil {
			return ErrAuthRejected
		}
		c = candidate
	}
	if c == nil {
		return ErrAuthMissingCredentials
	}
	c.Algorithm = strings.ToUpper(c.Algorithm)
	if c.Algorithm == "" {
		c.Algorithm = "MD5"
	}
	if c.URI != req.Recipient.String() || c.Userhash || c.Opaque != "" || c.Nc <= 0 || c.Cnonce == "" || !slices.Contains(v.config.QOP, c.QOP) {
		return ErrAuthRejected
	}
	expires, err := v.verifyNonce(c.Nonce, c.Algorithm)
	if err != nil {
		return err
	}
	password, ok := lookup(c.Username)
	// Compute even for an unknown user to avoid a shortcut through the hash work.
	body := slices.Clone(req.Body())
	expected, err := digest.Digest(&digest.Challenge{Realm: c.Realm, Nonce: c.Nonce, Algorithm: c.Algorithm, QOP: []string{c.QOP}}, digest.Options{Username: c.Username, Password: password, Method: req.Method.String(), URI: req.Recipient.String(), Count: c.Nc, Cnonce: c.Cnonce, GetBody: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }})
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
	// A password lookup can outlast the nonce. Commit the count atomically
	// and never evict a live entry to admit a new nonce (RFC 7616 §5.4).
	now := v.config.Now()
	if !now.Before(expires) {
		return ErrAuthStaleNonce
	}
	state := v.nonces[c.Nonce]
	if state == nil {
		if len(v.nonces) >= v.config.MaxNonces {
			for n, entry := range v.nonces {
				if !now.Before(entry.expires) {
					delete(v.nonces, n)
				}
			}
			if len(v.nonces) >= v.config.MaxNonces {
				return ErrAuthStaleNonce
			}
		}
		state = &digestNonce{expires: expires, counts: make(map[string]int)}
		v.nonces[c.Nonce] = state
	}
	key := c.Username
	if c.Nc <= state.counts[key] {
		return ErrAuthReplay
	}
	if state.counts[key] == 0 && len(state.counts) >= 1024 {
		return ErrAuthStaleNonce
	}
	state.counts[key] = c.Nc
	return nil
}

// RFC 3261 §§8.2.7, 26.3.2.4. No server transaction or retransmission
// timer is needed for an authentication challenge.
func (v *DigestVerifier) challengeRequest(req *sip.Request, lookup func(string) (string, bool)) (*sip.Response, error) {
	err := v.Verify(req, lookup)
	if err == nil {
		return nil, nil
	}
	headers, err := v.Challenge(errors.Is(err, ErrAuthStaleNonce))
	if err != nil {
		return nil, err
	}
	code, reason := sip.StatusUnauthorized, "Unauthorized"
	if v.config.Proxy {
		code, reason = sip.StatusProxyAuthRequired, "Proxy Authentication Required"
	}
	res := sip.NewResponseFromRequest(req, code, reason, nil)
	for _, h := range headers {
		res.AppendHeader(h)
	}
	return res, nil
}
