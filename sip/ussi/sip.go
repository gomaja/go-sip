package ussi

import (
	"errors"
	"mime"
	"strings"

	"github.com/gomaja/go-sip/sip"
)

const infoPackage = "g.3gpp.ussd"

func mutable(msg sip.Message) (interface{ RemoveHeader(string) bool }, error) {
	switch m := msg.(type) {
	case *sip.Request:
		if m != nil {
			return m, nil
		}
	case *sip.Response:
		if m != nil {
			return m, nil
		}
	}
	return nil, errors.New("USSI requires a nonnil SIP request or response")
}

// Attach replaces the body and MIME headers with TS 24.390 §5.1.3.4 USSD data.
func Attach(msg sip.Message, d USSDData) error {
	m, err := mutable(msg)
	if err != nil {
		return err
	}
	body, err := Encode(d)
	if err != nil {
		return err
	}
	for m.RemoveHeader("Content-Type") {
	}
	for m.RemoveHeader("Content-Disposition") {
	}
	ct := sip.ContentTypeHeader(ContentType)
	msg.AppendHeader(&ct)
	if req, ok := msg.(*sip.Request); ok && req.Method == sip.INFO {
		// TS 24.390 §§4.5.4.1, 4.5.5.1 and RFC 6086 §§4.2.1, 4.3.1.
		for req.RemoveHeader("Info-Package") {
		}
		req.AppendHeader(&sip.InfoPackageHeader{Package: sip.InfoPackage{Name: infoPackage}})
		req.AppendHeader(&sip.ContentDispositionHeader{Type: "Info-Package"})
	} else {
		msg.AppendHeader(&sip.ContentDispositionHeader{Type: "render", Handling: "required"})
	}
	msg.SetBody(body)
	return nil
}

// Extract locates direct or multipart/mixed USSD data (RFC 5621 §§3–4).
// Multiple USSD entities are rejected rather than choosing an ambiguous payload.
func Extract(msg sip.Message, opts ...DecodeOption) (USSDData, bool, error) {
	if _, err := mutable(msg); err != nil {
		return USSDData{}, false, err
	}
	headers := msg.GetHeaders("Content-Type")
	if len(headers) == 0 {
		return USSDData{}, false, nil
	}
	if len(headers) != 1 {
		return USSDData{}, false, errors.New("ambiguous Content-Type")
	}
	for _, h := range msg.GetHeaders("Content-Transfer-Encoding") {
		if !supportedEncoding(h.Value()) {
			return USSDData{}, false, errors.New("unsupported USSI content transfer encoding")
		}
	}
	ct := headers[0].Value()
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return USSDData{}, false, err
	}
	if strings.EqualFold(mt, ContentType) {
		d, err := Decode(msg.Body(), opts...)
		return d, true, err
	}
	if !strings.EqualFold(mt, "multipart/mixed") {
		return USSDData{}, false, nil
	}
	tree, err := sip.ParseMultipart(ct, msg.Body())
	if err != nil {
		return USSDData{}, false, err
	}
	var body []byte
	found := false
	var walk func(*sip.MultipartBody) error
	walk = func(m *sip.MultipartBody) error {
		for _, p := range m.Parts {
			if p.Multipart != nil {
				if err := walk(p.Multipart); err != nil {
					return err
				}
				continue
			}
			for _, v := range p.Headers.Values("Content-Transfer-Encoding") {
				if !supportedEncoding(v) {
					return errors.New("unsupported USSI MIME transfer encoding")
				}
			}
			values := p.Headers.Values("Content-Type")
			if len(values) > 1 {
				return errors.New("ambiguous MIME Content-Type")
			}
			if len(values) == 0 {
				continue
			}
			mt, _, err := mime.ParseMediaType(values[0])
			if err != nil {
				return err
			}
			if strings.EqualFold(mt, ContentType) {
				if found {
					return errors.New("multiple USSI MIME parts")
				}
				body = p.Body
				found = true
			}
		}
		return nil
	}
	if err := walk(tree); err != nil {
		return USSDData{}, false, err
	}
	if !found {
		return USSDData{}, false, nil
	}
	d, err := Decode(body, opts...)
	return d, true, err
}

// NewInviteRequest builds the USSD portion of an initial USSI request.
// The caller supplies the SDP offer and combines the parts into multipart/mixed
// (TS 24.390 §§4.5.4.1, 4.5.5.1).
func NewInviteRequest(recipient sip.Uri, d USSDData, headers ...sip.Header) (*sip.Request, error) {
	r, err := newRequest(sip.INVITE, recipient, &d, headers)
	if err != nil {
		return nil, err
	}
	for r.RemoveHeader("Accept-Contact") {
	}
	r.AppendHeader(sip.NewHeader("Accept-Contact", `*;+g.3gpp.icsi-ref="`+ICSIRef+`";require;explicit`))
	if r.GetHeader("Recv-Info") == nil {
		r.AppendHeader(&sip.RecvInfoHeader{Packages: []sip.InfoPackage{{Name: infoPackage}}})
	}
	if r.GetHeader("Accept") == nil {
		r.AppendHeader(sip.NewHeader("Accept", ContentType+", application/sdp, multipart/mixed"))
	}
	return r, nil
}

// NewInfoRequest builds an in-dialog USSI exchange after the peer advertises
// g.3gpp.ussd (TS 24.390 §§4.5.4.1, 4.5.5.1 and RFC 6086 §4.2.1).
func NewInfoRequest(recipient sip.Uri, d USSDData, headers ...sip.Header) (*sip.Request, error) {
	return newRequest(sip.INFO, recipient, &d, headers)
}

// NewByeRequest optionally carries final USSD data (TS 24.390 §5.1).
func NewByeRequest(recipient sip.Uri, d *USSDData, headers ...sip.Header) (*sip.Request, error) {
	return newRequest(sip.BYE, recipient, d, headers)
}

func newRequest(method sip.RequestMethod, recipient sip.Uri, d *USSDData, headers []sip.Header) (*sip.Request, error) {
	r := sip.NewRequest(method, recipient)
	for _, h := range headers {
		if h == nil {
			return nil, errors.New("nil SIP header")
		}
		r.AppendHeader(h)
	}
	if d != nil {
		if err := Attach(r, *d); err != nil {
			return nil, err
		}
	} else {
		r.SetBody(nil)
	}
	return r, nil
}

func supportedEncoding(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "binary", "7bit", "8bit":
		return true
	}
	return false
}
