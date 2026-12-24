package smsip

import (
	"fmt"
	"mime"
	"strings"

	"github.com/gomaja/go-sip/sip"
)

func nilMessage(msg sip.Message) bool {
	if msg == nil {
		return true
	}
	switch m := msg.(type) {
	case *sip.Request:
		return m == nil
	case *sip.Response:
		return m == nil
	}
	return false
}

// Attach sets the binary SMS payload and its media type (TS 24.341 §5.3).
func Attach(msg sip.Message, rpdu RPDU) error {
	if nilMessage(msg) {
		return fmt.Errorf("nil SIP message")
	}
	body, err := rpdu.Marshal()
	if err != nil {
		return err
	}
	// Message exposes appending; the concrete SIP types expose header removal.
	switch m := msg.(type) {
	case *sip.Request:
		for m.RemoveHeader("Content-Type") {
		}
		for m.RemoveHeader("Content-Transfer-Encoding") {
		}
	case *sip.Response:
		for m.RemoveHeader("Content-Type") {
		}
		for m.RemoveHeader("Content-Transfer-Encoding") {
		}
	}
	msg.AppendHeader(sip.NewHeader("Content-Type", ContentType))
	msg.SetBody(body)
	return nil
}

// Extract finds one SMS payload, directly or in multipart/mixed (RFC 5621 §4).
// The bool reports media-type recognition even if payload decoding fails.
func Extract(msg sip.Message) (RPDU, bool, error) {
	if nilMessage(msg) {
		return RPDU{}, false, fmt.Errorf("nil SIP message")
	}
	h := msg.GetHeaders("Content-Type")
	if len(h) == 0 {
		return RPDU{}, false, nil
	}
	if len(h) != 1 {
		return RPDU{}, false, fmt.Errorf("ambiguous Content-Type")
	}
	mt, _, err := mime.ParseMediaType(h[0].Value())
	if err != nil {
		return RPDU{}, false, err
	}
	if strings.EqualFold(mt, ContentType) {
		enc := msg.GetHeaders("Content-Transfer-Encoding")
		if len(enc) > 1 || (len(enc) == 1 && !rawTransferEncoding(enc[0].Value())) {
			return RPDU{}, true, fmt.Errorf("unsupported or ambiguous SMS transfer encoding")
		}
		r, e := Unmarshal(msg.Body())
		return r, true, e
	}
	if !strings.EqualFold(mt, "multipart/mixed") {
		return RPDU{}, false, nil
	}
	tree, err := sip.ParseMultipart(h[0].Value(), msg.Body())
	if err != nil {
		return RPDU{}, false, err
	}
	var found []byte
	count := 0
	var walk func(*sip.MultipartBody) error
	walk = func(m *sip.MultipartBody) error {
		for _, p := range m.Parts {
			if p.Multipart != nil {
				if e := walk(p.Multipart); e != nil {
					return e
				}
				continue
			}
			ct := p.Headers.Get("Content-Type")
			if ct == "" {
				continue
			}
			media, _, e := mime.ParseMediaType(ct)
			if e != nil {
				return e
			}
			if strings.EqualFold(media, ContentType) {
				if len(p.Headers.Values("Content-Type")) != 1 {
					return fmt.Errorf("ambiguous SMS part Content-Type")
				}
				if len(p.Headers.Values("Content-Transfer-Encoding")) > 1 || !rawTransferEncoding(p.Headers.Get("Content-Transfer-Encoding")) {
					return fmt.Errorf("unsupported SMS transfer encoding")
				}
				count++
				found = p.Body
			}
		}
		return nil
	}
	if err = walk(tree); err != nil {
		return RPDU{}, count > 0, err
	}
	if count == 0 {
		return RPDU{}, false, nil
	}
	if count != 1 {
		return RPDU{}, true, fmt.Errorf("multiple SMS payloads")
	}
	r, err := Unmarshal(found)
	return r, true, err
}

func rawTransferEncoding(s string) bool {
	return s == "" || strings.EqualFold(s, "binary") || strings.EqualFold(s, "8bit")
}

func message(recipient sip.Uri, r RPDU, headers []sip.Header) (*sip.Request, error) {
	req := sip.NewRequest(sip.MESSAGE, recipient)
	for _, h := range headers {
		if h == nil {
			return nil, fmt.Errorf("nil SIP header")
		}
		req.AppendHeader(h)
	}
	if err := Attach(req, r); err != nil {
		return nil, err
	}
	return req, nil
}

// NewSubmitMessage constructs a mobile-originated RP-DATA or RP-SMMA request
// with SMS feature routing and no-fork disposition (TS 24.341 §5.3.1).
func NewSubmitMessage(recipient sip.Uri, rpdu RPDU, headers ...sip.Header) (*sip.Request, error) {
	if rpdu.MTI != MTIRPDataMO && rpdu.MTI != MTIRPSMMA {
		return nil, fmt.Errorf("submission requires MO RP-DATA or RP-SMMA")
	}
	req, err := message(recipient, rpdu, headers)
	if err != nil {
		return nil, err
	}
	for req.RemoveHeader("Accept-Contact") {
	}
	for req.RemoveHeader("Request-Disposition") {
	}
	req.AppendHeader(sip.NewHeader("Accept-Contact", "*;"+FeatureTag))
	req.AppendHeader(sip.NewHeader("Request-Disposition", "no-fork"))
	return req, nil
}

// Gateway messages require an explicit feature match. Preserve caller-supplied
// directives such as "fork, parallel" (TS 24.341 §§5.3.3.4.2–5.3.3.4.4).
func gatewayRouting(req *sip.Request, disposition string) {
	if req.GetHeader("Accept-Contact") == nil {
		req.AppendHeader(sip.NewHeader("Accept-Contact", "*;"+FeatureTag+";require;explicit"))
	}
	if req.GetHeader("Request-Disposition") == nil {
		req.AppendHeader(sip.NewHeader("Request-Disposition", disposition))
	}
}

// NewDeliveryMessage constructs a mobile-terminated RP-DATA request
// (TS 24.341 §§5.3.3.4.2, 5.3.3.4.4).
func NewDeliveryMessage(recipient sip.Uri, rpdu RPDU, headers ...sip.Header) (*sip.Request, error) {
	if rpdu.MTI != MTIRPDataMT {
		return nil, fmt.Errorf("delivery requires MT RP-DATA")
	}
	req, err := message(recipient, rpdu, headers)
	if err != nil {
		return nil, err
	}
	gatewayRouting(req, "no-fork")
	return req, nil
}

// NewReportMessage correlates an RP-ACK or RP-ERROR to the original MESSAGE
// Call-ID through In-Reply-To (TS 24.341 §§5.3.2.4, 5.3.3.4.3).
func NewReportMessage(recipient sip.Uri, inReplyToCallID string, rpdu RPDU, headers ...sip.Header) (*sip.Request, error) {
	if rpdu.MTI < MTIRPAckMO || rpdu.MTI > MTIRPErrorMT {
		return nil, fmt.Errorf("report requires RP-ACK or RP-ERROR")
	}
	if !validCallID(inReplyToCallID) {
		return nil, fmt.Errorf("invalid original Call-ID")
	}
	req, err := message(recipient, rpdu, headers)
	if err != nil {
		return nil, err
	}
	for req.RemoveHeader("In-Reply-To") {
	}
	req.AppendHeader(sip.NewHeader("In-Reply-To", inReplyToCallID))
	if rpdu.MTI == MTIRPAckMT || rpdu.MTI == MTIRPErrorMT {
		gatewayRouting(req, "fork")
	}
	return req, nil
}

func validCallID(s string) bool {
	// RFC 3261 §25.1: callid = word [ "@" word ].
	if s == "" || strings.Count(s, "@") > 1 {
		return false
	}
	for _, part := range strings.Split(s, "@") {
		if part == "" {
			return false
		}
		for _, c := range part {
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				continue
			}
			if !strings.ContainsRune("-.!%*_+`'~()<>:\\\"/[]?{}", c) {
				return false
			}
		}
	}
	return true
}

// NewAcceptedResponse acknowledges transport of the RPDU; the relay result
// follows in a separate MESSAGE (TS 24.341 §5.3).
func NewAcceptedResponse(req *sip.Request) *sip.Response {
	if req == nil {
		return nil
	}
	return sip.NewResponseFromRequest(req, sip.StatusAccepted, "Accepted", nil)
}
