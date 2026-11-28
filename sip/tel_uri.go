package sip

import (
	"errors"
	"sort"
	"strings"
)

// TelURI is a telephone identifier (RFC 3966 §§3–5; RFC 5341 §3).
// Number preserves visual separators; Equal ignores them. Params holds
// extension parameters, while the three standard parameters have typed fields.
type TelURI struct {
	Number       string
	Global       bool
	Ext          string
	Isub         string
	PhoneContext string
	Params       HeaderParams
}

// ParseTelURI parses a global or context-qualified local telephone identifier.
func ParseTelURI(s string) (TelURI, error) { return parseTelURI(s, 64) }

func parseTelURI(s string, limit int) (TelURI, error) {
	var u TelURI
	if err := validateURIEscapes(s); err != nil {
		return u, err
	}
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || !strings.EqualFold(scheme, "tel") {
		return u, errors.New("not a tel URI")
	}
	parts := strings.Split(rest, ";")
	u.Number = parts[0]
	u.Global = strings.HasPrefix(u.Number, "+")
	if !validTelNumber(u.Number, u.Global) {
		return TelURI{}, errors.New("invalid telephone number")
	}
	seen := make(map[string]bool)
	for i, p := range parts[1:] {
		if limit > 0 && i >= limit {
			return TelURI{}, ErrTooManyHeaderParams
		}
		key, value, hasValue := strings.Cut(p, "=")
		key = strings.ToLower(key)
		if key == "" || seen[key] {
			return TelURI{}, errors.New("empty or duplicate tel parameter")
		}
		for _, c := range key {
			if !uriAlphaNum(c) && c != '-' {
				return TelURI{}, errors.New("invalid tel parameter name")
			}
		}
		extra := "[]/:&+$"
		if key == "isub" {
			extra = ";/?:@&=+$,"
		}
		if hasValue && (value == "" || !validURIComponent(value, extra)) {
			return TelURI{}, errors.New("invalid tel parameter value")
		}
		seen[key] = true
		switch key {
		case "ext":
			if !hasValue || !validTelDigits(value, false, false) {
				return TelURI{}, errors.New("invalid telephone extension")
			}
			u.Ext = value
		case "isub":
			if !hasValue {
				return TelURI{}, errors.New("missing ISDN subaddress")
			}
			u.Isub = value
		case "phone-context":
			if !hasValue || !validTelContext(value) {
				return TelURI{}, errors.New("invalid phone-context")
			}
			u.PhoneContext = value
		default:
			u.Params = append(u.Params, HeaderKV{K: key, V: value})
		}
	}
	if !u.Global && u.PhoneContext == "" {
		return TelURI{}, errors.New("local telephone number requires phone-context")
	}
	if u.Ext != "" && u.Isub != "" {
		return TelURI{}, errors.New("ext and isub are mutually exclusive")
	}
	return u, nil
}

func validTelNumber(s string, global bool) bool {
	if global {
		s = strings.TrimPrefix(s, "+")
	}
	return validTelDigits(s, !global, true)
}
func validTelDigits(s string, hex, requireDigit bool) bool {
	digits := 0
	for _, c := range s {
		if c >= '0' && c <= '9' || hex && (c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '*' || c == '#') {
			digits++
			continue
		}
		if !strings.ContainsRune("-.()", c) {
			return false
		}
	}
	return s != "" && (!requireDigit || digits > 0)
}
func validTelContext(s string) bool {
	if strings.HasPrefix(s, "+") {
		return validTelNumber(s, true)
	}
	labels := strings.Split(strings.TrimSuffix(s, "."), ".")
	return validURIHost(s) && isASCII(rune(labels[len(labels)-1][0]))
}
func stripTelSeparators(s string) string {
	return strings.Map(func(c rune) rune {
		if strings.ContainsRune("-.()", c) {
			return -1
		}
		return c
	}, s)
}

// Equal compares telephone identifiers per RFC 3966 §4, including all params.
func (u TelURI) Equal(other TelURI) bool {
	if u.Global != other.Global || (u.Ext != "") != (other.Ext != "") || !strings.EqualFold(stripTelSeparators(u.Number), stripTelSeparators(other.Number)) || !strings.EqualFold(stripTelSeparators(u.Ext), stripTelSeparators(other.Ext)) || !strings.EqualFold(normalizeURIUnreserved(u.Isub), normalizeURIUnreserved(other.Isub)) {
		return false
	}
	a, b := u.PhoneContext, other.PhoneContext
	if strings.HasPrefix(a, "+") || strings.HasPrefix(b, "+") {
		a = stripTelSeparators(a)
		b = stripTelSeparators(b)
	}
	if !strings.EqualFold(a, b) || len(u.Params) != len(other.Params) {
		return false
	}
	av, bv := normalizedURIParams(u.Params), normalizedURIParams(other.Params)
	for k, v := range av {
		if w, ok := bv[k]; !ok || !strings.EqualFold(v, w) {
			return false
		}
	}
	return true
}

// String emits standard parameters first and extension parameters in the
// lexicographical order required by RFC 3966 §3.
func (u TelURI) String() string {
	var b strings.Builder
	b.WriteString("tel:")
	b.WriteString(u.Number)
	for _, kv := range []HeaderKV{{K: "isub", V: u.Isub}, {K: "ext", V: u.Ext}, {K: "phone-context", V: u.PhoneContext}} {
		if kv.V != "" {
			b.WriteByte(';')
			b.WriteString(kv.K)
			b.WriteByte('=')
			b.WriteString(kv.V)
		}
	}
	params := u.Params.Clone()
	sort.Slice(params, func(i, j int) bool { return strings.ToLower(params[i].K) < strings.ToLower(params[j].K) })
	for _, p := range params {
		b.WriteByte(';')
		b.WriteString(strings.ToLower(p.K))
		if p.V != "" {
			b.WriteByte('=')
			b.WriteString(p.V)
		}
	}
	return b.String()
}

// Tel returns the structured telephone identifier represented by this URI.
func (uri Uri) Tel() (TelURI, error) { return ParseTelURI(uri.String()) }
