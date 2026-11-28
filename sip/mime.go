package sip

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
)

// MIMEPart is a MIME entity. A nested entity uses Multipart instead of Body.
// Content-ID remains a MIME header on the part (RFC 5621 §4, RFC 8262 §3).
type MIMEPart struct {
	Headers   textproto.MIMEHeader
	Body      []byte
	Multipart *MultipartBody
}

// MultipartBody is a bounded tree of MIME entities (RFC 5621 §§3–4).
type MultipartBody struct {
	MediaType string
	Boundary  string
	Parts     []MIMEPart
}

// MultipartOptions bounds the complete entity, including nested parts and headers.
// MaxDepth counts the root multipart as depth one. All limits must be positive.
type MultipartOptions struct {
	MaxParts int
	MaxDepth int
	MaxBytes int
}
type MultipartOption func(*MultipartOptions)

func WithMultipartMaxParts(n int) MultipartOption {
	return func(o *MultipartOptions) { o.MaxParts = n }
}
func WithMultipartMaxDepth(n int) MultipartOption {
	return func(o *MultipartOptions) { o.MaxDepth = n }
}
func WithMultipartMaxBytes(n int) MultipartOption {
	return func(o *MultipartOptions) { o.MaxBytes = n }
}

var ErrMultipartLimit = errors.New("multipart resource limit exceeded")

func multipartOptions(opts []MultipartOption) (MultipartOptions, error) {
	o := MultipartOptions{MaxParts: 64, MaxDepth: 8, MaxBytes: 65535}
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	if o.MaxParts <= 0 || o.MaxDepth <= 0 || o.MaxBytes <= 0 {
		return o, fmt.Errorf("multipart limits must be positive")
	}
	return o, nil
}

// ParseMultipart parses without decoding transfer encodings or borrowing body storage.
// All nested parts share a single part count and maximum depth.
func ParseMultipart(contentType string, body []byte, opts ...MultipartOption) (*MultipartBody, error) {
	o, err := multipartOptions(opts)
	if err != nil {
		return nil, err
	}
	if len(body) > o.MaxBytes {
		return nil, ErrMultipartLimit
	}
	count := 0
	return parseMultipart(contentType, body, o, 1, &count)
}
func parseMultipart(contentType string, body []byte, o MultipartOptions, depth int, count *int) (*MultipartBody, error) {
	if depth > o.MaxDepth {
		return nil, ErrMultipartLimit
	}
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.ToLower(mt), "multipart/") || params["boundary"] == "" {
		return nil, fmt.Errorf("multipart content type requires boundary")
	}
	if err := multipart.NewWriter(io.Discard).SetBoundary(params["boundary"]); err != nil {
		return nil, err
	}
	m := &MultipartBody{MediaType: mt, Boundary: params["boundary"]}
	r := multipart.NewReader(bytes.NewReader(body), m.Boundary)
	for {
		part, e := r.NextRawPart()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			return nil, e
		}
		*count++
		if *count > o.MaxParts {
			_ = part.Close()
			return nil, ErrMultipartLimit
		}
		data, e := io.ReadAll(io.LimitReader(part, int64(len(body))))
		closeErr := part.Close()
		if e != nil {
			return nil, e
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if len(data) > o.MaxBytes {
			return nil, ErrMultipartLimit
		}
		p := MIMEPart{Headers: part.Header, Body: data}
		ct := part.Header.Get("Content-Type")
		if ct != "" {
			partType, _, e := mime.ParseMediaType(ct)
			if e != nil {
				return nil, e
			}
			if strings.HasPrefix(strings.ToLower(partType), "multipart/") {
				p.Multipart, e = parseMultipart(ct, data, o, depth+1, count)
				if e != nil {
					return nil, e
				}
				p.Body = nil
			}
		}
		m.Parts = append(m.Parts, p)
	}
	if len(m.Parts) == 0 {
		return nil, fmt.Errorf("multipart body requires a part")
	}
	return m, nil
}

type multipartBuffer struct {
	bytes.Buffer
	limit int
}

func (b *multipartBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.Len() {
		return 0, ErrMultipartLimit
	}
	return b.Buffer.Write(p)
}

// MarshalMultipart serializes a MIME tree while applying the same budgets as parsing.
// Generated MIME header fields are checked before the standard writer receives them.
func MarshalMultipart(m *MultipartBody, opts ...MultipartOption) (contentType string, body []byte, err error) {
	o, err := multipartOptions(opts)
	if err != nil {
		return "", nil, err
	}
	count := 0
	return marshalMultipart(m, o, 1, &count)
}
func (m *MultipartBody) MarshalMultipart(opts ...MultipartOption) (contentType string, body []byte, err error) {
	return MarshalMultipart(m, opts...)
}
func marshalMultipart(m *MultipartBody, o MultipartOptions, depth int, count *int) (string, []byte, error) {
	if m == nil {
		return "", nil, fmt.Errorf("nil multipart body")
	}
	if depth > o.MaxDepth {
		return "", nil, ErrMultipartLimit
	}
	if len(m.Parts) == 0 {
		return "", nil, fmt.Errorf("multipart body requires a part")
	}
	mt := m.MediaType
	if mt == "" {
		mt = "multipart/mixed"
	}
	media, params, err := mime.ParseMediaType(mt)
	if err != nil || !strings.HasPrefix(strings.ToLower(media), "multipart/") {
		return "", nil, fmt.Errorf("invalid multipart media type")
	}
	var b multipartBuffer
	b.limit = o.MaxBytes
	w := multipart.NewWriter(&b)
	if m.Boundary != "" {
		if err := w.SetBoundary(m.Boundary); err != nil {
			return "", nil, err
		}
	}
	for _, p := range m.Parts {
		*count++
		if *count > o.MaxParts {
			return "", nil, ErrMultipartLimit
		}
		headers := make(textproto.MIMEHeader, len(p.Headers))
		for k, v := range p.Headers {
			if !extToken(k) {
				return "", nil, fmt.Errorf("invalid MIME header name")
			}
			for _, s := range v {
				if strings.ContainsAny(s, "\r\n\x00") {
					return "", nil, fmt.Errorf("invalid MIME header value")
				}
			}
			if strings.HasPrefix(k, "--"+w.Boundary()) {
				return "", nil, fmt.Errorf("MIME header collides with boundary")
			}
			canonical := textproto.CanonicalMIMEHeaderKey(k)
			headers[canonical] = append(headers[canonical], v...)
		}
		headerBytes := 0
		for k, values := range headers {
			for _, v := range values {
				if len(k) > o.MaxBytes-headerBytes {
					return "", nil, ErrMultipartLimit
				}
				headerBytes += len(k)
				if len(v) > o.MaxBytes-headerBytes-4 {
					return "", nil, ErrMultipartLimit
				}
				headerBytes += len(v) + 4
			}
		}
		data := p.Body
		if p.Multipart != nil {
			if len(data) > 0 {
				return "", nil, fmt.Errorf("MIME part has both raw and nested body")
			}
			ct, nested, e := marshalMultipart(p.Multipart, o, depth+1, count)
			if e != nil {
				return "", nil, e
			}
			headers.Set("Content-Type", ct)
			data = nested
		}
		if len(data) > o.MaxBytes {
			return "", nil, ErrMultipartLimit
		}
		// RFC 2046 §5.1: an enclosing delimiter may not prefix any encapsulated line.
		delimiter := []byte("--" + w.Boundary())
		if bytes.HasPrefix(data, delimiter) || bytes.Contains(data, append([]byte{'\n'}, delimiter...)) {
			return "", nil, fmt.Errorf("MIME body collides with boundary")
		}
		writer, e := w.CreatePart(headers)
		if e != nil {
			return "", nil, e
		}
		if _, e = writer.Write(data); e != nil {
			return "", nil, e
		}
	}
	if err := w.Close(); err != nil {
		return "", nil, err
	}
	params["boundary"] = w.Boundary()
	ct := mime.FormatMediaType(media, params)
	if ct == "" {
		return "", nil, fmt.Errorf("invalid multipart content type")
	}
	return ct, b.Bytes(), nil
}
