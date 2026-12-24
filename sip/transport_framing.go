package sip

import (
	"bytes"
	"errors"
	"time"
)

var errBadMessageLimit = errors.New("too many malformed SIP messages")

// RFC 3261 §§7.5, 18.3, 20.14. Find the entire frame before parsing
// any SIP fields. Never search a body for a start line or delimiter.
type tcpFrame struct {
	scanned, start, headerEnd, size int
	deadline                        time.Time
}

func (f *tcpFrame) next(data []byte, p *Parser, timeout time.Duration) ([]byte, error) {
	if f.size == 0 {
		if f.start == 0 {
			i := bytes.Index(data[f.scanned:], []byte("\r\n"))
			if i < 0 {
				if len(data) > p.MaxMessageLength {
					return nil, ErrMessageTooLarge
				}
				f.scanned = max(0, len(data)-1)
				return nil, nil
			}
			f.start = f.scanned + i + 2
			// RFC 3261 §§7.1–7.2. A start line cannot be folded.
			if _, _, err := frameHeader(data[:f.start]); err != nil {
				return nil, err
			}
			f.scanned = f.start - 2
		}
		i := bytes.Index(data[f.scanned:], []byte("\r\n\r\n"))
		if i < 0 {
			if len(data)-f.start > p.MaxHeaderBytes {
				return nil, ErrHeaderBudget
			}
			if len(data) > p.MaxMessageLength {
				return nil, ErrMessageTooLarge
			}
			f.scanned = max(f.scanned, len(data)-3)
			return nil, nil
		}
		end := f.scanned + i + 4
		if end-f.start > p.MaxHeaderBytes {
			return nil, ErrHeaderBudget
		}
		n, err := streamLength(data[f.start:end], p.MaxHeaders)
		if err != nil {
			return nil, err
		}
		if uint64(end)+uint64(n) > uint64(p.MaxMessageLength) {
			return nil, ErrMessageTooLarge
		}
		f.headerEnd = end
		f.size = end + int(n)
		if timeout > 0 {
			f.deadline = time.Now().Add(timeout)
		}
	}
	if len(data) < f.size {
		return nil, nil
	}
	return data[:f.size], nil
}

// RFC 3261 §§7.3.1, 25.1, verified erratum 7529. Honor folded
// whitespace and the compact name, even after an unrelated syntax error.
func streamLength(headers []byte, remaining int) (ContentLengthHeader, error) {
	var length ContentLengthHeader
	found := false
	for len(headers) > 2 {
		line, n, err := frameHeader(headers)
		if err != nil && n == 0 {
			return 0, err
		}
		headers = headers[n:]
		remaining--
		if remaining < 0 {
			return 0, ErrHeaderBudget
		}
		if err != nil {
			// Only a malformed field that cannot hide a length is
			// recoverable. ParseHeaders will reject the complete frame.
			for _, part := range bytes.FieldsFunc(line, func(r rune) bool { return r == '\r' || r == '\n' }) {
				name, _, _ := bytes.Cut(part, []byte(":"))
				if lengthName(name) {
					return 0, err
				}
			}
			continue
		}
		name, value, ok := bytes.Cut(line, []byte(":"))
		if !lengthName(name) {
			continue
		}
		if found {
			return 0, ErrDuplicateContentLength
		}
		if !ok || parseContentLengthHeader(string(value), &length) != nil {
			return 0, ErrParseReadBodyIncomplete
		}
		found = true
	}
	if !found {
		return 0, ErrParseReadBodyIncomplete
	}
	return length, nil
}

func lengthName(name []byte) bool {
	name = bytes.Trim(name, abnf)
	return bytes.EqualFold(name, []byte("Content-Length")) || bytes.EqualFold(name, []byte("l"))
}

// RFC 3261 §7. Only CRLF separates rows. Return the offending row
// with the error when its end is known.
func frameHeader(data []byte) ([]byte, int, error) {
	end := bytes.Index(data, []byte("\r\n"))
	if end < 0 {
		return nil, 0, ErrParseLineNoCRLF
	}
	line, n := data[:end], end+2
	if n < len(data) && isHeaderContinuation(data[n]) {
		var err error
		line, n, err = foldHeaderLine(line, n, data)
		if err != nil {
			return nil, 0, err
		}
	}
	if bytes.ContainsAny(line, "\r\n") {
		return line, n, ErrParseLineNoCRLF
	}
	return line, n, nil
}

// A transport can also be used standalone, without transaction validation.
func invalidTransactionMessage(msg Message, transactions bool) bool {
	if !transactions {
		return false
	}
	switch m := msg.(type) {
	case *Request:
		if !m.hasTransactionHeaders() {
			return true
		}
		_, err := ServerTxKeyMake(m)
		return err != nil
	case *Response:
		if !m.hasTransactionHeaders() {
			return true
		}
		_, err := ClientTxKeyMake(m)
		return err != nil
	}
	return false
}

// RFC 3261 §§8.2.7, 18.3, 21.4.1. Recover just the reply headers
// within the frame. Never dispatch a partially parsed request or use
// a lower Via in place of an invalid top Via.
func rejectFrame(data []byte, p *Parser, network, src string, conn Connection, reject func(*Request, string)) {
	first, n, err := nextLine(data)
	if err != nil {
		return
	}
	method, _, ok := bytes.Cut(first, []byte(" "))
	if !ok || !validToken(string(method)) || bytes.EqualFold(method, []byte("ACK")) {
		return
	}
	req := NewRequest(RequestMethod(method), Uri{})
	req.SetTransport(network)
	req.SetSource(src)
	req.receivedConnection = conn
	data = data[n:min(len(data), n+p.MaxHeaderBytes)]
	remaining := p.MaxHeaders
	for len(data) > 0 && remaining > 0 {
		row, n, err := nextLine(data)
		if err != nil || len(row) == 0 {
			break
		}
		if n < len(data) && isHeaderContinuation(data[n]) {
			row, n, err = foldHeaderLine(row, n, data)
			if err != nil {
				return
			}
		}
		data = data[n:]
		name, _, _ := bytes.Cut(row, []byte(":"))
		key := CanonicalHeaderName(string(bytes.Trim(name, abnf)))
		switch key {
		case "via", "from", "to", "call-id", "cseq":
			fields, err := p.parseNextHeaderForReply(row, remaining)
			if err != nil {
				if key == "via" {
					return
				}
				remaining--
				continue
			}
			for _, h := range fields {
				req.AppendHeader(h)
			}
			remaining -= len(fields)
		default:
			remaining--
		}
	}
	if !req.hasReplyVia() {
		return
	}
	if reject != nil {
		reject(req, "invalid SIP frame")
	} else {
		_ = conn.WriteMsg(NewResponseFromRequest(req, 400, "Bad Request", nil))
	}
}

func (p *Parser) parseNextHeaderForReply(line []byte, remaining int) ([]Header, error) {
	if err := checkParameterBudget(string(line), p.MaxHeaderParams, remaining); err != nil {
		return nil, err
	}
	return p.headersParsers.parseHeader(nil, line, remaining)
}
