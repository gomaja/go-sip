package sip

import (
	"io"
	"net/netip"
	"slices"
	"strings"
)

// HeaderKV is a key-value pair for URI or header params. An empty V is a
// flag. Header parameters retain explicit quotes in V when dropping them
// would lose the distinction from a flag, token, or host. Use Value or
// HeaderParams.Get for the decoded text.
type HeaderKV struct {
	K string
	V string
}

// HasValue distinguishes foo="" from the flag foo (RFC 3261 §25.1).
func (kv HeaderKV) HasValue() bool { return kv.V != "" }

// Value returns the decoded parameter value, including an empty quoted string.
func (kv HeaderKV) Value() string {
	if v, ok := kv.quotedValue(); ok {
		return v
	}
	return kv.V
}

func (kv HeaderKV) quotedValue() (string, bool) {
	if len(kv.V) < 2 || kv.V[0] != '"' || kv.V[len(kv.V)-1] != '"' {
		return "", false
	}
	v, err := unquoteString(kv.V)
	return v, err == nil
}

// HeaderParams are key value params.
type HeaderParams []HeaderKV

// NewParams creates an empty set of parameters.
func NewParams() HeaderParams {
	// Typical number of params:
	// URI: 1-2
	// Via: 1-2
	// Route: 4
	return make(HeaderParams, 0, 4)
}

// Items returns the entire parameter map.
func (hp HeaderParams) Items() map[string]string {
	m := make(map[string]string, len(hp))
	for _, kv := range hp {
		m[kv.K] = kv.Value()
	}
	return m
}

// Keys return a slice of keys, in order of appearance.
func (hp HeaderParams) Keys() []string {
	s := make([]string, 0, len(hp))
	for _, kv := range hp {
		if slices.Contains(s, kv.K) {
			continue
		}
		s = append(s, kv.K)
	}
	return s
}

func (hp HeaderParams) index(key string) int {
	for i, kv := range hp {
		if strings.EqualFold(kv.K, key) {
			return i
		}
	}
	return -1
}

// Get returns a value for a given key, if it exists.
func (hp HeaderParams) Get(key string) (string, bool) {
	for _, kv := range hp {
		if strings.EqualFold(kv.K, key) {
			return kv.Value(), true
		}
	}
	return "", false
}

// GetOr returns the decoded value or a default if the key is absent.
func (hp HeaderParams) GetOr(key, def string) string {
	if v, ok := hp.Get(key); ok {
		return v
	}
	return def
}

// Store decoded text when the serializer can infer quoting. Escape literal
// surrounding quotes so that the value `""` cannot alias an empty string.
func headerParam(key, val string, quoted bool) HeaderKV {
	if quoted && (val == "" || !genericParamNeedsQuotes(val)) ||
		len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		val = QuoteString(val)
	}
	return HeaderKV{K: key, V: val}
}

// Add sets a decoded value. An empty value creates a bare flag.
func (hp *HeaderParams) Add(key, val string) HeaderParams {
	return hp.set(headerParam(key, val, false))
}

// AddQuoted sets a quoted-string parameter, including an explicit empty value.
func (hp *HeaderParams) AddQuoted(key, val string) HeaderParams {
	return hp.set(headerParam(key, val, true))
}

func (hp *HeaderParams) set(kv HeaderKV) HeaderParams {
	if i := hp.index(kv.K); i >= 0 {
		(*hp)[i].V = kv.V
	} else {
		*hp = append(*hp, kv)
	}
	return *hp
}

// Remove removes all values with a given key.
func (hp *HeaderParams) Remove(key string) HeaderParams {
	*hp = slices.DeleteFunc(*hp, func(kv HeaderKV) bool {
		return strings.EqualFold(kv.K, key)
	})
	return *hp
}

// Has checks does key exists
func (hp HeaderParams) Has(key string) bool {
	return hp.index(key) >= 0
}

// HasValue reports whether key is present with an equals sign, even for "".
func (hp HeaderParams) HasValue(key string) bool {
	i := hp.index(key)
	return i >= 0 && hp[i].HasValue()
}

// Clone returns underneath params copied
func (hp HeaderParams) Clone() HeaderParams {
	return hp.clone()
}

func (hp HeaderParams) clone() HeaderParams {
	return slices.Clone(hp)
}

// ToString renders params to a string.
func (hp HeaderParams) ToString(sep byte) string {
	if len(hp) == 0 {
		return ""
	}
	var b strings.Builder
	size := len(hp) - 1
	for _, kv := range hp {
		size += len(kv.K)
		if kv.HasValue() {
			size += 1 + len(kv.V)
		}
	}
	b.Grow(size)
	hp.ToStringWrite(sep, &b)
	return b.String()
}

// ToStringWrite writes parameters, escaping quoted values per RFC 3261 §25.1.
func (hp HeaderParams) ToStringWrite(sep byte, buffer io.StringWriter) {
	var delimiter string
	if len(hp) > 1 {
		switch sep {
		case ';':
			delimiter = ";"
		case '&':
			delimiter = "&"
		default:
			delimiter = string(sep)
		}
	}
	for i, kv := range hp {
		if i > 0 {
			_, _ = buffer.WriteString(delimiter)
		}
		_, _ = buffer.WriteString(kv.K)
		if !kv.HasValue() {
			continue
		}
		_, _ = buffer.WriteString("=")
		value := kv.V
		if _, quoted := kv.quotedValue(); !quoted && genericParamNeedsQuotes(value) {
			value = QuoteString(value)
		}
		_, _ = buffer.WriteString(value)
	}
}

// String returns params joined with '&' char.
func (hp HeaderParams) String() string {
	return hp.ToString('&')
}

// Length returns number of params.
func (hp HeaderParams) Length() int {
	return len(hp)
}

// Equals check if two maps of parameters are equal in the sense of having the same keys with the same values.
// This does not rely on any ordering of the keys of the map in memory.
func (hp HeaderParams) Equals(other interface{}) bool {
	q, ok := other.(HeaderParams)
	if !ok {
		return false
	}

	hplen := hp.Length()
	qlen := q.Length()
	if hplen != qlen {
		return false
	}

	if hplen == 0 && qlen == 0 {
		return true
	}

	for _, kv := range hp {
		i := q.index(kv.K)
		if i < 0 || kv.V != q[i].V {
			return false
		}
	}

	return true
}

// RFC 3261 §25.1 gen-value permits a token, host, or quoted-string. An IPv6
// host is bracketed; other punctuation in a decoded quoted value stays quoted.
func genericParamNeedsQuotes(s string) bool {
	if validToken(s) {
		return false
	}
	if len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']' {
		addr, err := netip.ParseAddr(s[1 : len(s)-1])
		return err != nil || !addr.Is6() || addr.Zone() != ""
	}
	return true
}
