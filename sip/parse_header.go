package sip

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"
)

// Here we have collection of headers parsing.
// Some of headers parsing are moved to different files for better maintenance

// A HeaderParser is any function that turns raw header data into one or more Header objects.
type HeaderParser func(headerName []byte, headerData string) (Header, error)

type HeadersParser map[string]HeaderParser

type errComaDetected int

func (e errComaDetected) Error() string {
	return "comma detected"
}

// This needs to kept minimalistic in order to avoid overhead of parsing
// Headers compact form
// a	Accept-Contact	draft-ietf-sip-callerprefs	--
// b	Referred-By	-refer-	"by"
// c	Content-Type	RFC 3261
// e	Content-Encoding	RFC 3261
// f	From	RFC 3261
// i	Call-ID	RFC 3261
// k	Supported	RFC 3261	"know"
// l	Content-Length	RFC 3261
// m	Contact	RFC 3261	"moved"
// o	Event	-event-	"occurrence"
// r	Refer-To	-refer-
// s	Subject	RFC 3261
// t	To	RFC 3261
// u	Allow-Events	-events-	"understand"
// v	Via	RFC 3261
var headersParsers = HeadersParser{
	"c":              headerParserContentType,
	"content-type":   headerParserContentType,
	"f":              headerParserFrom,
	"from":           headerParserFrom,
	"to":             headerParserTo,
	"t":              headerParserTo,
	"contact":        headerParserContact,
	"m":              headerParserContact,
	"i":              headerParserCallId,
	"call-id":        headerParserCallId,
	"cseq":           headerParserCSeq,
	"via":            headerParserVia,
	"v":              headerParserVia,
	"max-forwards":   headerParserMaxForwards,
	"content-length": headerParserContentLength,
	"l":              headerParserContentLength,
	"date":           headerParserDate,
	"route":          headerParserRoute,
	"record-route":   headerParserRecordRoute,
	"refer-to":       headerParserReferTo,
	"referred-by":    headerParserReferredBy,
}

// DefaultHeadersParser returns minimal version header parser.
// It can be extended or overwritten.
func DefaultHeadersParser() map[string]HeaderParser {
	p := maps.Clone(headersParsers)
	registerExtensionHeaders(p)
	return p
}

// ParseHeader parses a SIP header from the line and appends it to out.
func (headersParser HeadersParser) ParseHeader(out []Header, line []byte) ([]Header, error) {
	return headersParser.parseHeader(out, line, -1)
}

func (headersParser HeadersParser) parseHeader(out []Header, line []byte, remaining int) ([]Header, error) {
	if remaining == 0 {
		return out, ErrHeaderBudget
	}
	colonIdx := bytes.IndexByte(line, ':')
	if colonIdx == -1 {
		return out, fmt.Errorf("field name with no value in header: %q", line)
	}

	fieldName := bytes.Trim(line[:colonIdx], " \t")
	if !validToken(string(fieldName)) || invalidWireText(string(line[colonIdx+1:])) {
		return out, errors.New("invalid header name or value")
	}
	lowerFieldName := []byte(CanonicalHeaderName(string(fieldName)))
	fieldValue := bytes.Trim(line[colonIdx+1:], " \t")

	headerParser, ok := headersParser[string(lowerFieldName)]
	// RFC 3261 §§7.5,20.14: framing cannot be disabled by a custom header map.
	if string(lowerFieldName) == "content-length" {
		headerParser, ok = headerParserContentLength, true
	}
	if !ok {
		// We have no registered parser for this header type,
		// so we encapsulate the header data in a GenericHeader struct.
		// We do only forwarding on this with trimmed space. Validation and parsing is required by user
		h := NewHeader(string(fieldName), string(fieldValue))
		out = append(out, h)
		return out, nil
	}

	// NOTE: This line is a must and this conversion must here to stay
	fieldText := string(fieldValue)
	start := len(out)
	// Support comma separated values
	for {
		// We have a registered parser for this header type - use it.
		// headerParser should detect comma (,) and return as error
		h, err := headerParser(lowerFieldName, fieldText)
		// RFC 3261 §25.1: STAR is an alternative to the entire Contact list.
		if c, ok := h.(*ContactHeader); ok && c != nil && c.Address.Wildcard && (len(out) != start || err != nil) {
			return out, errors.New("wildcard Contact must stand alone")
		}
		if err == nil {
			out = append(out, h)
			return out, nil
		}

		commaErr, ok := errors.AsType[errComaDetected](err)
		if !ok {
			return out, err
		}
		out = append(out, h)
		remaining--
		if remaining == 0 {
			return out, ErrHeaderBudget
		}
		fieldText = fieldText[commaErr+1:]
	}
}

func headerParserCallId(headerName []byte, headerText string) (header Header, err error) {
	var callId CallIDHeader
	return &callId, parseCallIdHeader(headerText, &callId)
}

// parseCallIdHeader parses Call-ID header
func parseCallIdHeader(headerText string, callId *CallIDHeader) error {
	headerText = trimSWS(headerText)
	if !validCallID(headerText) {
		return errors.New("invalid Call-ID")
	}

	*callId = CallIDHeader(headerText)
	return nil
}

// RFC 3261 §§20.8, 25.1. Both words in word [ "@" word ] are case-sensitive.
func validCallID(s string) bool {
	left, right, at := strings.Cut(s, "@")
	return validWord(left) && (!at || validWord(right))
}

func validWord(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isTokenByte(s[i]) && strings.IndexByte("()<>:\\\"/[]?{}", s[i]) < 0 {
			return false
		}
	}
	return s != ""
}

func headerParserMaxForwards(headerName []byte, headerText string) (header Header, err error) {
	var maxfwd MaxForwardsHeader
	return &maxfwd, parseMaxForwardsHeader(headerText, &maxfwd)
}

// parseMaxForwardsHeader parses MaxForward header
func parseMaxForwardsHeader(headerText string, maxfwd *MaxForwardsHeader) error {
	val, err := strconv.ParseUint(headerText, 10, 32)
	if val > 255 {
		return errors.New("Max-Forwards exceeds 255")
	}
	*maxfwd = MaxForwardsHeader(val)
	return err
}

func headerParserCSeq(headerName []byte, headerText string) (headers Header, err error) {
	var cseq CSeqHeader
	return &cseq, parseCSeqHeader(headerText, &cseq)
}

// parseCSeqHeader parses CSeq header
func parseCSeqHeader(headerText string, cseq *CSeqHeader) error {
	ind := strings.IndexAny(headerText, abnf)
	if ind < 1 || len(headerText)-ind < 2 {
		return fmt.Errorf("CSeq field should have precisely one whitespace section: '%s'", headerText)
	}

	seqno, err := strconv.ParseUint(headerText[:ind], 10, 32)
	if err != nil {
		return err
	}

	if seqno > maxCseq {
		return fmt.Errorf("invalid CSeq %d: exceeds maximum permitted value "+"2**31 - 1", seqno)
	}

	cseq.SeqNo = uint32(seqno)
	method := strings.Trim(headerText[ind:], " \t")
	if !validToken(method) {
		return errors.New("invalid CSeq method")
	}
	cseq.MethodName = RequestMethod(method)
	return nil
}

func headerParserContentLength(headerName []byte, headerText string) (header Header, err error) {
	var contentLength ContentLengthHeader
	return &contentLength, parseContentLengthHeader(headerText, &contentLength)
}

// parseContentLengthHeader parses ContentLength header
func parseContentLengthHeader(headerText string, contentLength *ContentLengthHeader) error {
	value, err := strconv.ParseUint(trimSWS(headerText), 10, 32)
	*contentLength = ContentLengthHeader(value)
	return err
}

// headerParserContentType parses ContentType header
func headerParserContentType(headerName []byte, headerText string) (headers Header, err error) {
	var contentType ContentTypeHeader
	return &contentType, parseContentTypeHeader(headerText, &contentType)
}

func parseContentTypeHeader(headerText string, contentType *ContentTypeHeader) error {
	headerText = trimSWS(headerText)
	if len(headerText) == 0 {
		return fmt.Errorf("empty Content-Type body")
	}

	*contentType = ContentTypeHeader(headerText)
	return nil
}

// RFC 3261 §20.17: SIP Date uses RFC 1123 with GMT exclusively.
func headerParserDate(name []byte, value string) (Header, error) {
	if !strings.HasSuffix(value, " GMT") {
		return nil, errors.New("SIP Date requires GMT")
	}
	if _, err := time.Parse(time.RFC1123, value); err != nil {
		return nil, err
	}
	return NewHeader("Date", value), nil
}
