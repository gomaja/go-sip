package sip

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

var (
	ErrDuplicateContentLength = errors.New("multiple Content-Length fields")
	ErrHeaderBudget           = errors.New("header budget exceeded")
)

// WithMaxMessageSize bounds each complete message, including its body.
func WithMaxMessageSize(n int) ParserOption {
	return func(p *Parser) {
		if n > 0 {
			p.MaxMessageLength = n
		}
	}
}
func WithMaxHeaderBytes(n int) ParserOption {
	return func(p *Parser) {
		if n > 0 {
			p.MaxHeaderBytes = n
		}
	}
}
func WithMaxHeaders(n int) ParserOption {
	return func(p *Parser) {
		if n > 0 {
			p.MaxHeaders = n
		}
	}
}
func WithMaxHeaderParams(n int) ParserOption {
	return func(p *Parser) {
		if n > 0 {
			p.MaxHeaderParams = n
		}
	}
}

// RFC 3261 §25.1: token is ASCII and excludes separators and controls.
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isTokenByte(c) {
			continue
		}
		return false
	}
	return true
}

func isTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-.!%*_+`'~", c) >= 0
}

func invalidWireText(s string) bool { return strings.ContainsAny(s, "\r\n\x00") }

// Parameter budgets are checked before dispatching any registered header parser,
// including address/extension parsers and application supplied parsers.
func checkParameterBudget(s string, limit, headersLeft int) error {
	if limit <= 0 {
		return nil
	}
	name, value, ok := strings.Cut(s, ":")
	if !ok {
		return errors.New("header missing colon")
	}
	name = CanonicalHeaderName(strings.Trim(name, " \t"))
	// These fields have no generic-parameter section; semicolons in text or
	// product comments remain data (RFC 3261 §§20.35,20.36,20.41).
	switch name {
	case "subject", "user-agent", "server", "organization", "call-id", "cseq", "rseq", "rack", "content-id", "content-length", "max-forwards", "date", "allow", "supported", "require", "proxy-require", "unsupported", "content-encoding", "content-language", "allow-events", "mime-version", "priority":
		return nil
	}
	initial := 0
	switch name {
	case "p-charging-vector", "p-charging-function-addresses":
		initial = 1
	}
	address := false
	switch name {
	case "from", "to", "contact", "route", "record-route", "refer-to", "referred-by", "p-asserted-identity", "p-preferred-identity", "p-associated-uri", "p-called-party-id", "p-served-user", "service-route", "path":
		address = true
	}
	count := initial
	quoted, escaped := false, false
	for i := 0; i < len(value); i++ {
		c := value[i]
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
		if quoted {
			continue
		}
		if address && c == '<' {
			closeAt := strings.IndexByte(value[i+1:], '>')
			if closeAt < 0 {
				return errors.New("unclosed address URI")
			}
			var u Uri
			// RFC 3261 §§19.1.1,25.1: user delimiters are data; URI parameters,
			// URI headers and enclosing header parameters have separate budgets.
			if err := parseURI(value[i+1:i+1+closeAt], &u, limit, false); err != nil {
				return err
			}
			i += closeAt + 1
			continue
		}
		switch c {
		case ',':
			// Stop before validating URIs beyond the expanded header budget.
			switch name {
			case "contact", "route", "record-route", "refer-to", "via":
				headersLeft--
				if headersLeft == 0 {
					return ErrHeaderBudget
				}
			}
			count = initial
		case ';':
			if strings.TrimLeft(value[i+1:], " \t") != "" {
				count++
			}
			if count > limit {
				return ErrTooManyHeaderParams
			}
		}
	}
	return nil
}

func validateFields(v reflect.Value) error {
	if !v.IsValid() {
		return nil
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return errors.New("nil header")
		}
		return validateFields(v.Elem())
	case reflect.String:
		if invalidWireText(v.String()) {
			return errors.New("raw CR, LF or NUL in message field")
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if err := validateFields(v.Field(i)); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if err := validateFields(v.Index(i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// RFC 3261 §§7, 20.14, 25.1: check before emitting any start line or header.
func (msg *MessageData) validateHeaders(method RequestMethod) error {
	if !isSIPVersion(msg.SipVersion) {
		return errors.New("invalid SIP version")
	}
	lengths := 0
	wildcard := false
	for _, h := range msg.headerOrder {
		if h == nil {
			return errors.New("nil header")
		}
		if err := validateFields(reflect.ValueOf(h)); err != nil {
			return err
		}
		if v, ok := h.(interface{ Validate() error }); ok {
			if err := v.Validate(); err != nil {
				return err
			}
		}
		name, value := h.Name(), h.Value()
		if !validToken(name) || invalidWireText(value) {
			return errors.New("invalid header name or value")
		}
		key := CanonicalHeaderName(name)
		if key == "contact" && trimSWS(value) == "*" {
			wildcard = true
		}
		if validationParsers[key] != nil {
			if _, err := validationParsers.ParseHeader(nil, []byte(name+": "+value)); err != nil {
				return fmt.Errorf("%s: %w", h.Name(), err)
			}
		}
		if key == "content-length" {
			lengths++
			if lengths > 1 {
				return ErrDuplicateContentLength
			}
		}
	}
	if wildcard {
		// RFC 3261 §§10.2.2, 10.3 step 6: remove all bindings with a
		// single wildcard Contact and an explicit zero expiration.
		expires := msg.GetHeaders("Expires")
		if method != REGISTER || len(msg.GetHeaders("Contact")) != 1 || len(expires) != 1 {
			return errors.New("wildcard Contact requires REGISTER with one Contact and Expires: 0")
		}
		if n, err := strconv.ParseUint(trimSWS(expires[0].Value()), 10, 32); err != nil || n != 0 {
			return errors.New("wildcard Contact requires Expires: 0")
		}
	}
	return nil
}

func (req *Request) Validate() error {
	if req == nil {
		return errors.New("nil request")
	}
	if !validToken(string(req.Method)) {
		return errors.New("invalid request method")
	}
	if err := validateFields(reflect.ValueOf(req.Recipient)); err != nil {
		return err
	}
	if len(req.Recipient.Headers) > 0 {
		return errors.New("URI headers not permitted in Request-URI")
	}
	if req.Recipient.Port < 0 || req.Recipient.Port > 65535 || req.Recipient.Wildcard {
		return errors.New("invalid request URI")
	}
	var uri Uri
	if err := parseURI(req.Recipient.String(), &uri, 0, false); err != nil {
		return fmt.Errorf("request URI: %w", err)
	}
	return req.validateHeaders(req.Method)
}

func (res *Response) Validate() error {
	if res == nil {
		return errors.New("nil response")
	}
	if res.StatusCode < 100 || res.StatusCode > 699 || invalidWireText(res.Reason) {
		return errors.New("invalid response status or reason")
	}
	return res.validateHeaders("")
}

func (msg *MessageData) marshal(startLine string) []byte {
	var b strings.Builder
	b.WriteString(startLine)
	b.WriteString("\r\n")
	lengthWritten := false
	for _, h := range msg.headerOrder {
		name := h.Name()
		value := h.Value()
		if CanonicalHeaderName(name) == "content-length" {
			name = "Content-Length"
			value = strconv.Itoa(len(msg.body))
			lengthWritten = true
		}
		if msg.CompactHeaders {
			name = compactHeaderName(name)
		}
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(value)
		b.WriteString("\r\n")
	}
	if !lengthWritten {
		b.WriteString("Content-Length: ")
		b.WriteString(strconv.Itoa(len(msg.body)))
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	b.Write(msg.body)
	return []byte(b.String())
}

// Marshal serializes with framing derived exclusively from body bytes.
func (req *Request) Marshal() ([]byte, error) {
	if err := req.Validate(); err != nil {
		return nil, err
	}
	return req.marshal(req.StartLine()), nil
}
func (res *Response) Marshal() ([]byte, error) {
	if err := res.Validate(); err != nil {
		return nil, err
	}
	return res.marshal(res.StartLine()), nil
}
