package sip

import (
	"fmt"
	"strings"
)

// UnmarshalHeaderParams parses RFC 3261 §25.1 generic-param with a bounded,
// escape-aware scanner. Parser instances enforce their own configurable budget.
func UnmarshalHeaderParams(s string, separator rune, ending rune, p *HeaderParams) (int, error) {
	return unmarshalHeaderParamsLimit(s, separator, ending, p, 64)
}

func unmarshalHeaderParamsLimit(s string, separator rune, ending rune, p *HeaderParams, limit int) (int, error) {
	return unmarshalHeaderParamsContext(s, separator, ending, p, limit, false)
}

func unmarshalHeaderParamsContext(s string, separator rune, ending rune, p *HeaderParams, limit int, via bool) (int, error) {
	if separator < 1 || separator > 127 || ending > 127 {
		return 0, fmt.Errorf("invalid parameter delimiter")
	}
	n := len(s)
	quoted, escaped := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 {
			if rune(c) == ending && !quoted {
				n = i
				break
			}
			return i, fmt.Errorf("control character in parameters")
		}
		if escaped {
			escaped = false
			continue
		}
		if quoted && c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			quoted = !quoted
			continue
		}
		if ending != 0 && rune(c) == ending && !quoted {
			n = i
			break
		}
	}
	parts, err := splitQuoted(s[:n], byte(separator))
	if err != nil {
		return n, err
	}
	count := 0
	seen := make(map[string]bool)
	duplicate := false
	for i, part := range parts {
		part = trimSWS(part)
		if part == "" {
			if i == len(parts)-1 {
				continue
			}
			return n, fmt.Errorf("empty parameter")
		}
		count++
		if limit > 0 && count > limit {
			return n, ErrTooManyHeaderParams
		}
		key, value, hasValue := strings.Cut(part, "=")
		key = trimSWS(key)
		if !validToken(key) {
			return n, fmt.Errorf("invalid parameter name %q", key)
		}
		value = trimSWS(value)
		viaReceived := via && strings.EqualFold(key, "received") && isIPV6(value)
		isQuoted := strings.HasPrefix(value, "\"")
		if isQuoted {
			value, err = unquoteString(value)
			if err != nil {
				return n, err
			}
		} else if hasValue && !validGenericParamValue(value) && !viaReceived {
			return n, fmt.Errorf("invalid parameter value")
		}
		lower := strings.ToLower(key)
		if seen[lower] {
			duplicate = true
		} else if p != nil {
			p.set(headerParam(key, value, isQuoted))
		}
		seen[lower] = true
	}
	// RFC 3261 §7.3.1: a parameter name occurs at most once per field value.
	// Count every occurrence before reporting duplicates so the budget also bounds
	// deliberately repeated names.
	if duplicate {
		return n, fmt.Errorf("duplicate parameter name")
	}
	return n, nil
}

// RFC 3261 §25.1 gen-value is token / host / quoted-string. Bare IPv6
// addresses are admitted only by the Via received production above.
func validGenericParamValue(value string) bool { return !genericParamNeedsQuotes(value) }
