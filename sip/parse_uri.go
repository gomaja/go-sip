package sip

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// URIOption configures URI parsing without shared mutable limits.
type URIOption func(*uriOptions)
type uriOptions struct {
	maxParams  int
	permissive bool
}

// WithURIParameterLimit limits each URI parameter and URI header section.
func WithURIParameterLimit(n int) URIOption { return func(o *uriOptions) { o.maxParams = n } }

// WithURIPermissiveUserinfo permits an unescaped @ in userinfo for legacy peers.
// Strict parsing remains the default (RFC 3261 §25.1).
func WithURIPermissiveUserinfo(enabled bool) URIOption {
	return func(o *uriOptions) { o.permissive = enabled }
}

// ParseUri parses SIP/SIPS fields, validates tel URIs, and retains other schemes
// through Raw. RFC 3261 §§19.1.1, 25.1; RFC 5954 §3.
func ParseUri(s string, uri *Uri) error { return parseURI(s, uri, 64, false) }

// ParseUriWithOptions parses a URI with explicit resource and compatibility options.
func ParseUriWithOptions(s string, uri *Uri, opts ...URIOption) error {
	o := uriOptions{maxParams: 64}
	for _, opt := range opts {
		opt(&o)
	}
	return parseURI(s, uri, o.maxParams, o.permissive)
}

func parseURI(s string, uri *Uri, maxParams int, permissive bool) error {
	if uri == nil {
		return errors.New("nil URI destination")
	}
	*uri = Uri{}
	if s == "*" {
		uri.Wildcard = true
		uri.Host = "*"
		return nil
	}
	if s == "" {
		return errors.New("empty URI")
	}
	if err := validateURIEscapes(s); err != nil {
		return err
	}
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || !validURIScheme(scheme) {
		return errors.New("invalid or missing URI scheme")
	}
	u := Uri{Scheme: strings.ToLower(scheme)}
	if u.Scheme != "sip" && u.Scheme != "sips" {
		if rest == "" {
			return errors.New("empty URI scheme-specific part")
		}
		if u.Scheme == "tel" {
			if _, err := parseTelURI(s, maxParams); err != nil {
				return err
			}
		}
		if parser := lookupURIParser(u.Scheme); parser != nil {
			parsed, err := parser(s)
			if err != nil {
				return err
			}
			*uri = parsed
			return nil
		}
		u.raw = rest
		*uri = u
		return nil
	}
	// RFC 3261 §25.1: SIP has no hierarchical authority prefix; leading
	// slashes belong to userinfo when an @ delimiter is present.
	// RFC 3261 §25.1, Verified Erratum 1051: userinfo contains the sole @ delimiter.
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		userinfo := rest[:at]
		if !permissive && strings.ContainsRune(userinfo, '@') {
			return errors.New("unescaped @ in SIP userinfo")
		}
		u.User, u.Password, u.hasPassword = strings.Cut(userinfo, ":")
		if u.User == "" || !validURIComponent(u.User, "&=+$,;?/@") || !validURIComponent(u.Password, "&=+$,") {
			return errors.New("invalid SIP userinfo")
		}
		rest = rest[at+1:]
	}
	hostport, tail := cutURIHost(rest)
	if err := parseURIHostPort(hostport, &u); err != nil {
		return err
	}
	hasHeaders := strings.ContainsRune(tail, '?')
	if strings.HasPrefix(tail, ";") {
		var parameters string
		parameters, tail, _ = strings.Cut(tail[1:], "?")
		var err error
		u.UriParams, err = parseURIParams(parameters, ';', false, maxParams)
		if err != nil {
			return err
		}
	} else {
		tail = strings.TrimPrefix(tail, "?")
	}
	if hasHeaders {
		var err error
		u.Headers, err = parseURIParams(tail, '&', true, maxParams)
		if err != nil {
			return err
		}
	}
	*uri = u
	return nil
}

func cutURIHost(s string) (string, string) {
	i := strings.IndexAny(s, ";?")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func parseURIHostPort(s string, u *Uri) error {
	var host, port string
	if strings.HasPrefix(s, "[") {
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx < 0 {
			return errors.New("IPv6 no closing bracket")
		}
		host = s[:closeIdx+1]
		addr, err := netip.ParseAddr(s[1:closeIdx])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return errors.New("invalid IPv6 literal")
		}
		if closeIdx+1 < len(s) {
			if s[closeIdx+1] != ':' {
				return errors.New("trailing garbage after IPv6 literal")
			}
			port = s[closeIdx+2:]
			if port == "" {
				return errors.New("empty port")
			}
		}
	} else {
		var found bool
		host, port, found = strings.Cut(s, ":")
		if found && port == "" {
			return errors.New("empty port")
		}
		if !validURIHost(host) {
			return fmt.Errorf("invalid URI host %q", host)
		}
	}
	if port != "" {
		for _, c := range port {
			if c < '0' || c > '9' {
				return errors.New("invalid URI port")
			}
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return errors.New("URI port outside 1..65535")
		}
		u.Port = int(p)
	}
	u.Host = host
	return nil
}

// RFC 3261 §25.1: both sent-by and URI host accept a hostname with
// an alphabetic top label or an IPv4 address. IPv6 is parsed in brackets.
func validURIHost(host string) bool {
	hostname := strings.TrimSuffix(host, ".")
	top := hostname[strings.LastIndexByte(hostname, '.')+1:]
	if top == "" {
		return false
	}
	if !isASCII(rune(top[0])) {
		addr, err := netip.ParseAddr(host)
		return err == nil && addr.Is4()
	}
	for label := range strings.SplitSeq(hostname, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !uriAlphaNum(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

func validURIScheme(s string) bool {
	if s == "" || !isASCII(rune(s[0])) {
		return false
	}
	for _, c := range s[1:] {
		if !uriAlphaNum(c) && !strings.ContainsRune("+-.", c) {
			return false
		}
	}
	return true
}

func validateURIEscapes(s string) error {
	for i := 0; i < len(s); i++ {
		c := s[i]
		// RFC 3261 §8.1.3.4, Verified Erratum 1073: URI header angle brackets must be escaped.
		if c <= 32 || c >= 127 || c == '<' || c == '>' || c == '"' || c == '\\' {
			return errors.New("invalid raw character in URI")
		}
		if c == '%' {
			if i+2 >= len(s) || !uriHex(s[i+1]) || !uriHex(s[i+2]) {
				return errors.New("invalid URI percent escape")
			}
			i += 2
		}
	}
	return nil
}
func uriHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
func uriUnreserved(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.!~*'()", rune(c))
}
func validURIComponent(s, extra string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			i += 2
			continue
		}
		if !uriUnreserved(c) && !strings.ContainsRune(extra, rune(c)) {
			return false
		}
	}
	return true
}

func parseURIParams(s string, sep byte, headers bool, limit int) (HeaderParams, error) {
	if s == "" {
		return nil, errors.New("empty URI parameter section")
	}
	result := HeaderParams{}
	seen := make(map[string]bool)
	for entry := range strings.SplitSeq(s, string(sep)) {
		if limit > 0 && len(result) >= limit {
			return nil, ErrTooManyHeaderParams
		}
		k, v, hasValue := strings.Cut(entry, "=")
		extra := "[]/:&+$"
		if headers {
			extra = "[]/?:+$"
		}
		if k == "" || !validURIComponent(k, extra) || !validURIComponent(v, extra) || headers && !hasValue || !headers && hasValue && v == "" {
			return nil, errors.New("invalid or duplicate URI parameter")
		}
		if !headers {
			// RFC 3261 §§19.1.1, 19.1.4: escaped unreserved octets
			// and case differences do not make a new parameter name.
			key := strings.ToLower(normalizeURIUnreserved(k))
			if seen[key] {
				return nil, errors.New("invalid or duplicate URI parameter")
			}
			seen[key] = true
		}
		result = append(result, HeaderKV{K: k, V: v})
	}
	return result, nil
}
func uriAlphaNum(c rune) bool { return isASCII(c) || c >= '0' && c <= '9' }
