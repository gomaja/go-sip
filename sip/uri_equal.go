package sip

import (
	"net/netip"
	"net/url"
	"strings"
)

// Equal compares SIP URIs using RFC 3261 §19.1.4 and RFC 5954 §4.
// An omitted port is distinct from an explicitly supplied default port. URI
// parameter matching is intentionally not transitive, as required by RFC 3261.
func (uri Uri) Equal(other Uri) bool {
	scheme := uri.Scheme
	if scheme == "" {
		scheme = "sip"
	}
	otherScheme := other.Scheme
	if otherScheme == "" {
		otherScheme = "sip"
	}
	if !strings.EqualFold(scheme, otherScheme) || uri.Wildcard != other.Wildcard {
		return false
	}
	if uri.Wildcard {
		return true
	}
	if strings.EqualFold(scheme, "tel") {
		a, e := parseTelURI(uri.String(), 0)
		b, f := parseTelURI(other.String(), 0)
		return e == nil && f == nil && a.Equal(b)
	}
	if !strings.EqualFold(scheme, "sip") && !strings.EqualFold(scheme, "sips") {
		return uri.raw == other.raw
	}
	if normalizeURIUnreserved(uri.User) != normalizeURIUnreserved(other.User) || normalizeURIUnreserved(uri.Password) != normalizeURIUnreserved(other.Password) || !equalURIHost(uri.Host, other.Host) || uri.Port != other.Port || (uri.Password != "" || uri.hasPassword) != (other.Password != "" || other.hasPassword) || uri.HierarhicalSlashes != other.HierarhicalSlashes {
		return false
	}
	a, b := normalizedURIParams(uri.UriParams), normalizedURIParams(other.UriParams)
	for _, key := range []string{"transport", "user", "ttl", "method", "maddr"} {
		_, x := a[key]
		_, y := b[key]
		if x != y {
			return false
		}
	}
	for key, value := range a {
		if v, ok := b[key]; ok {
			if key == "maddr" {
				if !equalURIHost(value, v) {
					return false
				}
			} else if key == "method" {
				if value != v {
					return false
				}
			} else if !strings.EqualFold(value, v) {
				return false
			}
		}
	}
	return equalURIHeaders(uri.Headers, other.Headers)
}
func normalizeURIUnreserved(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && uriHex(s[i+1]) && uriHex(s[i+2]) {
			raw := s[i : i+3]
			decoded, err := url.PathUnescape(raw)
			if err == nil && uriUnreserved(decoded[0]) {
				b.WriteString(decoded)
			} else {
				b.WriteString(strings.ToUpper(raw))
			}
			i += 2
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
func equalURIHost(a, b string) bool {
	a = strings.Trim(a, "[]")
	b = strings.Trim(b, "[]")
	if a == b {
		return true
	}
	x, e := netip.ParseAddr(a)
	y, f := netip.ParseAddr(b)
	if e == nil || f == nil {
		return e == nil && f == nil && x == y
	}
	return strings.EqualFold(a, b)
}
func normalizedURIParams(params HeaderParams) map[string]string {
	result := make(map[string]string, len(params))
	for _, p := range params {
		result[strings.ToLower(normalizeURIUnreserved(p.K))] = normalizeURIUnreserved(p.V)
	}
	return result
}
func equalURIHeaders(a, b HeaderParams) bool {
	if len(a) != len(b) {
		return false
	}
	matched := make([]bool, len(b))
	for _, p := range a {
		found := false
		for j, q := range b {
			if !matched[j] && CanonicalHeaderName(normalizeURIUnreserved(p.K)) == CanonicalHeaderName(normalizeURIUnreserved(q.K)) && equalURIHeaderValue(normalizeURIUnreserved(p.K), p.V, q.V) {
				matched[j] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func equalURIHeaderValue(key, a, b string) bool {
	// RFC 3261 §19.1.1: URI header fields are percent-decoded before applying
	// the comparison rules of the individual header field (§20).
	a, e := url.PathUnescape(a)
	b, f := url.PathUnescape(b)
	if e != nil || f != nil {
		return false
	}
	if a == b {
		return true
	}
	switch CanonicalHeaderName(key) {
	case "call-id", "cseq", "authorization", "proxy-authorization", "body":
		return a == b
	case "to", "from", "contact", "refer-to", "referred-by":
		var u, v Uri
		var ap, bp HeaderParams
		an, ae := ParseAddressValue(a, &u, &ap)
		bn, be := ParseAddressValue(b, &v, &bp)
		return ae == nil && be == nil && an == bn && u.Equal(v) && ap.Equals(bp)
	default:
		return strings.EqualFold(a, b)
	}
}
