package sip

import (
	"fmt"
	"strings"
)

// splitQuoted implements RFC 3261 §25.1 quoted-pair, quoted-string and
// name-addr list boundaries. A delimiter inside quotes is data, not syntax.
func splitQuoted(s string, sep byte) ([]string, error) {
	var out []string
	start, angle := 0, false
	quoted, escaped := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 {
			return nil, fmt.Errorf("control character in header value")
		}
		if escaped {
			escaped = false
			continue
		}
		if quoted {
			switch c {
			case '\\':
				escaped = true
			case '"':
				quoted = false
			}
			continue
		}
		switch c {
		case '"':
			quoted = true
		case '<':
			if sep == ',' {
				if angle {
					return nil, fmt.Errorf("nested name-addr bracket")
				}
				angle = true
			}
		case '>':
			if sep == ',' {
				if !angle {
					return nil, fmt.Errorf("unmatched name-addr bracket")
				}
				angle = false
			}
		}
		if c == sep && !angle {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if quoted || escaped {
		return nil, fmt.Errorf("unterminated quoted string")
	}
	if angle {
		return nil, fmt.Errorf("unterminated name-addr")
	}
	return append(out, s[start:]), nil
}

// unquoteString decodes RFC 3261 §25.1 quoted-pair escapes.
func unquoteString(s string) (string, error) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", fmt.Errorf("invalid quoted string")
	}
	var b strings.Builder
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 || c == '"' {
			return "", fmt.Errorf("invalid quoted string character")
		}
		if c == '\\' {
			i++
			if i >= len(s)-1 {
				return "", fmt.Errorf("unterminated quoted-pair")
			}
			c = s[i]
			if c == '\r' || c == '\n' || c == 0 || c > 127 {
				return "", fmt.Errorf("invalid quoted-pair")
			}
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}

// QuoteString quotes and escapes a value using RFC 3261 §25.1 quoted-string.
// Message.Validate rejects CR, LF and NUL before serialization.
func QuoteString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

// RFC 3261 §25.1: SWS consumes only ASCII SP and HTAB after unfolding.
// Other Unicode whitespace is header data, rather than a syntax delimiter.
func trimSWS(s string) string { return strings.Trim(s, " \t") }
