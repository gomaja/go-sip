package sip

import (
	"fmt"
	"strings"
)

// ParseAddressValue parses RFC 3261 §§20.10, 25.1 name-addr or addr-spec.
// The public entry point bounds each parameter section to 64 parameters.
func ParseAddressValue(s string, uri *Uri, params *HeaderParams) (string, error) {
	return parseAddressValueLimit(s, uri, params, 64)
}

func parseAddressValueUnlimited(s string, uri *Uri, params *HeaderParams) (string, error) {
	return parseAddressValueLimit(s, uri, params, 0)
}

// RFC 3261 §25.1 and RFC 8217 §3. After the first semicolon in a bare
// addr-spec, angle brackets can belong to a quoted header parameter.
// A leading quoted display-name is handled separately by the parser.
func addressBracket(s string) int {
	i := strings.IndexAny(s, "<;")
	if i >= 0 && s[i] == '<' {
		return i
	}
	return -1
}

func isNameAddr(s string) bool {
	return strings.HasPrefix(s, "\"") || addressBracket(s) >= 0
}

func parseAddressValueLimit(s string, uri *Uri, params *HeaderParams, limit int) (string, error) {
	if uri == nil {
		return "", fmt.Errorf("nil address URI")
	}
	if params != nil {
		*params = nil
	}
	s = strings.Trim(s, " \t")
	if s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return "", fmt.Errorf("empty or invalid address")
	}
	var display, rawURI, rawParams string
	var left int
	if s[0] == '"' {
		escaped := false
		end := -1
		for i := 1; i < len(s); i++ {
			if escaped {
				escaped = false
				continue
			}
			if s[i] == '\\' {
				escaped = true
				continue
			}
			if s[i] == '"' {
				end = i
				break
			}
		}
		if end < 0 {
			return "", fmt.Errorf("unterminated address display name")
		}
		var err error
		display, err = unquoteString(s[:end+1])
		if err != nil {
			return "", err
		}
		rest := trimSWS(s[end+1:])
		if !strings.HasPrefix(rest, "<") {
			return "", fmt.Errorf("name-addr requires URI brackets")
		}
		s = rest
		left = 0
	} else {
		left = addressBracket(s)
		if left >= 0 {
			display = strings.Trim(s[:left], " \t")
			// RFC 3261 §25.1: an unquoted display-name consists of token words
			// separated by LWS. Punctuation and UTF-8 require quoted-string.
			for word := range strings.FieldsFuncSeq(display, func(r rune) bool { return r == ' ' || r == '\t' }) {
				if !validToken(word) {
					return "", fmt.Errorf("invalid unquoted display name")
				}
			}
		}
	}
	if left >= 0 {
		if display == "" {
			display = trimSWS(s[:left])
		}
		closeRel := strings.IndexByte(s[left+1:], '>')
		if closeRel < 0 {
			return "", fmt.Errorf("unterminated address URI")
		}
		closeAt := left + 1 + closeRel
		rawURI = s[left+1 : closeAt]
		rest := trimSWS(s[closeAt+1:])
		if rest != "" && !strings.HasPrefix(rest, ";") {
			return "", fmt.Errorf("trailing data after address URI")
		}
		rawParams = strings.TrimPrefix(rest, ";")
	} else {
		rawURI, rawParams, _ = strings.Cut(s, ";")
		// RFC 8217 §3: a URI containing a comma, semicolon or question mark
		// uses name-addr; semicolons here already delimit header parameters.
		if strings.ContainsAny(rawURI, ",?") {
			return "", fmt.Errorf("address URI requires angle brackets")
		}
		rawURI = trimSWS(rawURI)
	}
	if strings.ContainsAny(display, "\"<>\r\n\x00") && !strings.HasPrefix(trimSWS(s), "<") {
		return "", fmt.Errorf("invalid address display name")
	}
	if err := parseURI(rawURI, uri, limit, false); err != nil {
		return "", err
	}
	// RFC 3261 §25.1: STAR is a standalone Contact alternative.
	if uri.Wildcard && s != "*" {
		return "", fmt.Errorf("wildcard must stand alone")
	}
	if _, err := unmarshalHeaderParamsLimit(rawParams, ';', 0, params, limit); err != nil {
		return "", err
	}
	return display, nil
}

// RFC 3261 §§7.3.1, 19.3, 25.1. A tag is optional in the address grammar but,
// when present, must be an unquoted, nonempty token.
func addressTag(params HeaderParams) (string, error) {
	var tag string
	for _, p := range params {
		if !strings.EqualFold(p.K, "tag") {
			continue
		}
		if tag != "" || !validToken(p.V) {
			return "", fmt.Errorf("invalid or duplicate address tag")
		}
		tag = p.V
	}
	return tag, nil
}

// headerParserTo generates ToHeader
func headerParserTo(headerName []byte, headerText string) (header Header, err error) {
	h := &ToHeader{}
	return h, parseToHeader(headerText, h)
}

func parseToHeader(headerText string, h *ToHeader) error {
	var err error

	h.Params = nil
	h.DisplayName, err = parseAddressValueUnlimited(headerText, &h.Address, &h.Params)
	if err != nil {
		return err
	}

	if h.Address.Wildcard {
		// The Wildcard '*' URI is only permitted in Contact headers.
		err = fmt.Errorf(
			"wildcard uri not permitted in to: header: %s",
			headerText,
		)
		return err
	}
	_, err = addressTag(h.Params)
	return err
}

// headerParserFrom generates FromHeader
func headerParserFrom(headerName []byte, headerText string) (header Header, err error) {
	h := &FromHeader{}
	return h, parseFromHeader(headerText, h)
}

func parseFromHeader(headerText string, h *FromHeader) error {
	var err error

	h.Params = nil
	h.DisplayName, err = parseAddressValueUnlimited(headerText, &h.Address, &h.Params)
	if err != nil {
		return err
	}

	if h.Address.Wildcard {
		// The Wildcard '*' URI is only permitted in Contact headers.
		err = fmt.Errorf(
			"wildcard uri not permitted in to: header: %s",
			headerText,
		)
		return err
	}
	_, err = addressTag(h.Params)
	return err
}

func headerParserContact(headerName []byte, headerText string) (header Header, err error) {
	h := ContactHeader{}
	return &h, parseContactHeader(headerText, &h)
}

// parseContactHeader generates ContactHeader
func parseContactHeader(headerText string, h *ContactHeader) error {
	value, boundary, err := firstListValue(headerText)
	if err != nil {
		return err
	}
	h.Params = nil
	h.DisplayName, err = parseAddressValueUnlimited(value, &h.Address, &h.Params)
	if err != nil {
		return err
	}
	if boundary >= 0 {
		return errComaDetected(boundary)
	}
	return nil
}

func headerParserRoute(headerName []byte, headerText string) (header Header, err error) {
	h := RouteHeader{}
	return &h, parseRouteHeader(headerText, &h)
}

// parseRouteHeader parser RouteHeader
func parseRouteHeader(headerText string, h *RouteHeader) error {
	return parseRouteAddress(headerText, &h.Address, true)
}

// parseRouteHeader generates RecordRouteHeader
func headerParserRecordRoute(headerName []byte, headerText string) (header Header, err error) {
	h := RecordRouteHeader{}
	return &h, parseRecordRouteHeader(headerText, &h)
}

func parseRecordRouteHeader(headerText string, h *RecordRouteHeader) error {
	return parseRouteAddress(headerText, &h.Address, true)
}

func headerParserReferTo(headerName []byte, headerText string) (header Header, err error) {
	h := ReferToHeader{}
	return &h, parseReferToHeader(headerText, &h)
}

func parseReferToHeader(headerText string, h *ReferToHeader) error {
	return parseRouteAddress(headerText, &h.Address, false)
}

func headerParserReferredBy(headerName []byte, headerText string) (header Header, err error) {
	h := &ReferredByHeader{}
	return h, parseReferredByHeader(headerText, h)
}

func parseReferredByHeader(headerText string, h *ReferredByHeader) error {
	var err error

	h.Params = nil
	h.DisplayName, err = parseAddressValueUnlimited(headerText, &h.Address, &h.Params)
	if err != nil {
		return err
	}

	if h.Address.Wildcard {
		// The Wildcard '*' URI is only permitted in Contact headers.
		err = fmt.Errorf(
			"wildcard uri not permitted in to: header: %s",
			headerText,
		)
		return err
	}
	return nil
}

func parseRouteAddress(headerText string, address *Uri, requireBrackets bool) error {
	value, boundary, err := firstListValue(headerText)
	if err != nil {
		return err
	}
	// RFC 3261 §25.1 requires name-addr for Route and Record-Route.
	// See also RFC 4028 §13, verified erratum 3614.
	// RFC 3515 §2.1 also permits a bare addr-spec for Refer-To.
	if requireBrackets && !isNameAddr(value) {
		return fmt.Errorf("route requires name-addr")
	}
	if _, err = parseAddressValueUnlimited(value, address, nil); err != nil {
		return err
	}
	if address.Wildcard {
		return fmt.Errorf("wildcard is not an address")
	}
	if boundary >= 0 {
		return errComaDetected(boundary)
	}
	return nil
}
