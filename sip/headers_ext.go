package sip

import (
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strconv"
	"strings"
)

// AllowHeader lists supported methods (RFC 3261 §20.5).
type AllowHeader []string

// SupportedHeader lists supported extensions (RFC 3261 §20.37).
type SupportedHeader []string

// RequireHeader lists required extensions (RFC 3261 §20.32).
type RequireHeader []string

// ProxyRequireHeader lists extensions required of proxies (RFC 3261 §20.29).
type ProxyRequireHeader []string

// UnsupportedHeader lists unsupported extensions (RFC 3261 §20.40).
type UnsupportedHeader []string

// UserAgentHeader and ServerHeader carry product/comment identifiers (RFC 3261 §§20.35, 20.41).
type UserAgentHeader string
type ServerHeader string

// SessionExpiresHeader is the RFC 4028 §4 session timer negotiation value.
// Errata 632, 1681 and 3614 correct timer processing, not its wire grammar.
type SessionExpiresHeader struct {
	DeltaSeconds uint32
	Refresher    string
	Params       HeaderParams
}

// MinSEHeader is the minimum timer interval (RFC 4028 §5).
type MinSEHeader struct {
	DeltaSeconds uint32
	Params       HeaderParams
}

// RSeqHeader is a reliable provisional response sequence (RFC 3262 §7.1).
type RSeqHeader uint32

// RAckHeader acknowledges an RSeq/CSeq/method triple (RFC 3262 §7.2).
type RAckHeader struct {
	RSeq   uint32
	CSeq   uint32
	Method RequestMethod
}

// ReasonValue preserves each reason, including repeated protocols (RFC 9366 §2).
// Location contains the Q.850 ISUP location codepoint of RFC 8606 §4.
type ReasonValue struct {
	Protocol string
	Cause    uint32
	HasCause bool
	HasText  bool
	Text     string
	Location string
	Params   HeaderParams
}
type ReasonHeader struct{ Values []ReasonValue }

// InfoPackage identifies a package with its package-specific parameters (RFC 6086 §9.2).
type InfoPackage struct {
	Name   string
	Params HeaderParams
}
type InfoPackageHeader struct{ Package InfoPackage }
type RecvInfoHeader struct{ Packages []InfoPackage }

// ContentDispositionHeader describes body handling (RFC 3261 §20.11, RFC 5621 §6).
// Verified Errata 4567 and 6645 require semicolon-separated disposition parameters.
type ContentDispositionHeader struct {
	Type     string
	Handling string
	Params   HeaderParams
}

// ContentIDHeader contains a bracketed MIME message identifier (RFC 8262 §3).
type ContentIDHeader string

// FeatureCapsHeader preserves ordered capability groups (RFC 6809 §6.2.1).
type FeatureCapsHeader struct{ Values []HeaderParams }

// SessionIDHeader identifies the local and remote UUIDs (RFC 7989 §5).
type SessionIDHeader struct {
	LocalUUID  string
	RemoteUUID string
	Params     HeaderParams
}

func extensionHeaderString(h Header) string { return h.Name() + ": " + h.Value() }
func extensionHeaderWrite(h Header, w io.StringWriter) {
	_, _ = w.WriteString(h.Name() + ": ")
	h.valueStringWrite(w)
}
func extensionValueWrite(s string, w io.StringWriter) { _, _ = w.WriteString(s) }

// RFC 3261 §25.1 token excludes separators and non-ASCII octets.
func extToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-.!%*_+`'~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func extParams(s string) (HeaderParams, error) {
	var p HeaderParams
	if trimSWS(s) == "" {
		return p, nil
	}
	_, err := unmarshalHeaderParamsLimit(s, ';', 0, &p, 0)
	if err != nil {
		return nil, err
	}
	parts, err := splitQuoted(s, ';')
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		key, raw, eq := strings.Cut(trimSWS(part), "=")
		key = trimSWS(key)
		if !extToken(key) {
			return nil, fmt.Errorf("invalid parameter name")
		}
		lower := strings.ToLower(key)
		if seen[lower] {
			return nil, fmt.Errorf("duplicate parameter %s", key)
		}
		seen[lower] = true
		if eq {
			raw = trimSWS(raw)
			if strings.HasPrefix(raw, "\"") {
				if _, err := unquoteString(raw); err != nil {
					return nil, err
				}
			} else if !extToken(raw) && !imsHost(raw) {
				return nil, fmt.Errorf("invalid parameter value")
			}
		}
	}
	return p, nil
}

func extParamRaw(s, key string) string {
	parts, err := splitQuoted(s, ';')
	if err != nil {
		return ""
	}
	for _, part := range parts {
		k, v, eq := strings.Cut(part, "=")
		if eq && strings.EqualFold(trimSWS(k), key) {
			return trimSWS(v)
		}
	}
	return ""
}

func extMainParams(s string) (string, HeaderParams, error) {
	parts, err := splitQuoted(s, ';')
	if err != nil {
		return "", nil, err
	}
	main := trimSWS(parts[0])
	if len(parts) == 1 {
		return main, nil, nil
	}
	p, err := extParams(strings.Join(parts[1:], ";"))
	return main, p, err
}
func extWithParams(main string, p HeaderParams) string {
	if len(p) == 0 {
		return main
	}
	return main + ";" + p.ToString(';')
}
func extUint(s string, max uint64) (uint32, error) {
	if s == "" {
		return 0, fmt.Errorf("missing decimal value")
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("invalid decimal value %q", s)
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, err
	}
	if n > max {
		return 0, fmt.Errorf("decimal value exceeds %d", max)
	}
	return uint32(n), nil
}
func extParseTokens(s string, empty bool) ([]string, error) {
	if trimSWS(s) == "" && empty {
		return nil, nil
	}
	parts, err := splitQuoted(s, ',')
	if err != nil {
		return nil, err
	}
	for i := range parts {
		parts[i] = trimSWS(parts[i])
		if !extToken(parts[i]) {
			return nil, fmt.Errorf("invalid token %q", parts[i])
		}
	}
	return parts, nil
}
func parseSessionExpires(s string) (*SessionExpiresHeader, error) {
	main, p, err := extMainParams(s)
	if err != nil {
		return nil, err
	}
	n, err := extUint(main, 1<<32-1)
	if err != nil {
		return nil, err
	}
	h := &SessionExpiresHeader{DeltaSeconds: n, Params: p}
	if v, ok := p.Get("refresher"); ok {
		if !extToken(extParamRaw(s, "refresher")) {
			return nil, fmt.Errorf("refresher requires a token")
		}
		if !strings.EqualFold(v, "uac") && !strings.EqualFold(v, "uas") {
			return nil, fmt.Errorf("invalid refresher %q", v)
		}
		h.Refresher = strings.ToLower(v)
		h.Params.Remove("refresher")
	}
	return h, nil
}
func parseMinSE(s string) (*MinSEHeader, error) {
	main, p, err := extMainParams(s)
	if err != nil {
		return nil, err
	}
	n, err := extUint(main, 1<<32-1)
	if err != nil {
		return nil, err
	}
	return &MinSEHeader{DeltaSeconds: n, Params: p}, nil
}
func parseRSeq(s string) (*RSeqHeader, error) {
	n, err := extUint(trimSWS(s), maxCseq)
	if err == nil && n == 0 {
		err = fmt.Errorf("RSeq must be positive")
	}
	h := RSeqHeader(n)
	return &h, err
}
func parseRAck(s string) (*RAckHeader, error) {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' })
	if len(parts) != 3 || !extToken(parts[2]) {
		return nil, fmt.Errorf("invalid RAck triple")
	}
	r, err := extUint(parts[0], maxCseq)
	if err != nil {
		return nil, err
	}
	if r == 0 {
		return nil, fmt.Errorf("RAck RSeq must be positive")
	}
	c, err := extUint(parts[1], maxCseq)
	return &RAckHeader{RSeq: r, CSeq: c, Method: RequestMethod(parts[2])}, err
}
func parseReason(s string) (*ReasonHeader, error) {
	parts, err := splitQuoted(s, ',')
	if err != nil {
		return nil, err
	}
	h := &ReasonHeader{}
	for _, part := range parts {
		protocol, p, e := extMainParams(part)
		if e != nil {
			return nil, e
		}
		if !extToken(protocol) {
			return nil, fmt.Errorf("invalid Reason protocol")
		}
		v := ReasonValue{Protocol: protocol, Params: p}
		if cause, ok := p.Get("cause"); ok {
			if !extToken(extParamRaw(part, "cause")) {
				return nil, fmt.Errorf("cause requires decimal token")
			}
			v.Cause, e = extUint(cause, 1<<32-1)
			if e != nil {
				return nil, e
			}
			v.HasCause = true
			v.Params.Remove("cause")
		}
		if text, ok := p.Get("text"); ok {
			if !strings.HasPrefix(extParamRaw(part, "text"), "\"") {
				return nil, fmt.Errorf("reason text requires quoted-string")
			}
			v.Text = text
			v.HasText = true
			v.Params.Remove("text")
		}
		if loc, ok := p.Get("location"); ok {
			if strings.EqualFold(protocol, "Q.850") {
				if !extISUPLocation(loc) || !extToken(extParamRaw(part, "location")) {
					return nil, fmt.Errorf("invalid ISUP location")
				}
				v.Location = loc
				v.Params.Remove("location")
			}
		}
		h.Values = append(h.Values, v)
	}
	return h, nil
}
func parseInfoPackage(s string) (InfoPackage, error) {
	main, p, err := extMainParams(s)
	if err != nil {
		return InfoPackage{}, err
	}
	if !extToken(main) {
		return InfoPackage{}, fmt.Errorf("invalid Info Package")
	}
	return InfoPackage{Name: main, Params: p}, nil
}
func parseRecvInfo(s string) (*RecvInfoHeader, error) {
	h := &RecvInfoHeader{}
	if trimSWS(s) == "" {
		return h, nil
	}
	parts, err := splitQuoted(s, ',')
	if err != nil {
		return nil, err
	}
	for _, part := range parts {
		v, e := parseInfoPackage(part)
		if e != nil {
			return nil, e
		}
		h.Packages = append(h.Packages, v)
	}
	return h, nil
}
func parseContentDisposition(s string) (*ContentDispositionHeader, error) {
	main, p, err := extMainParams(s)
	if err != nil {
		return nil, err
	}
	if !extToken(main) {
		return nil, fmt.Errorf("invalid disposition type")
	}
	h := &ContentDispositionHeader{Type: main, Params: p}
	if v, ok := p.Get("handling"); ok {
		if !extToken(v) || !extToken(extParamRaw(s, "handling")) {
			return nil, fmt.Errorf("invalid disposition handling")
		}
		h.Handling = v
		h.Params.Remove("handling")
	}
	return h, nil
}
func parseContentID(s string) (*ContentIDHeader, error) {
	s = trimSWS(s)
	if len(s) < 5 || s[0] != '<' || s[len(s)-1] != '>' || !strings.Contains(s, "@") || strings.ContainsAny(s[1:len(s)-1], "<> \t\r\n\x00") {
		return nil, fmt.Errorf("invalid Content-ID")
	}
	a, err := mail.ParseAddress(s[1 : len(s)-1])
	if err != nil || a.Name != "" {
		return nil, fmt.Errorf("invalid Content-ID address")
	}
	h := ContentIDHeader(s)
	return &h, nil
}
func parseFeatureCaps(s string) (*FeatureCapsHeader, error) {
	parts, err := splitQuoted(s, ',')
	if err != nil {
		return nil, err
	}
	h := &FeatureCapsHeader{}
	for _, part := range parts {
		main, p, e := extMainParams(part)
		if e != nil {
			return nil, e
		}
		if main != "*" {
			return nil, fmt.Errorf("invalid Feature-Caps group")
		}
		for _, kv := range p {
			if !extFeatureName(kv.K) {
				return nil, fmt.Errorf("invalid feature indicator")
			}
			if raw := extParamRaw(part, kv.K); raw != "" && !extFeatureValue(raw, kv.Value()) {
				return nil, fmt.Errorf("feature value requires quoted-string")
			}
		}
		h.Values = append(h.Values, p)
	}
	return h, nil
}
func extUUID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := range len(s) {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}
func parseSessionID(s string) (*SessionIDHeader, error) {
	main, p, err := extMainParams(s)
	if err != nil {
		return nil, err
	}
	if !extUUID(main) {
		return nil, fmt.Errorf("invalid local Session-ID UUID")
	}
	h := &SessionIDHeader{LocalUUID: main, Params: p}
	if r, ok := p.Get("remote"); ok {
		if !extUUID(r) || !extUUID(extParamRaw(s, "remote")) {
			return nil, fmt.Errorf("invalid remote Session-ID UUID")
		}
		h.RemoteUUID = r
		h.Params.Remove("remote")
	}
	return h, nil
}

func (h *AllowHeader) Name() string                       { return "Allow" }
func (h *AllowHeader) Value() string                      { return strings.Join(*h, ", ") }
func (h *AllowHeader) String() string                     { return extensionHeaderString(h) }
func (h *AllowHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *AllowHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *AllowHeader) headerClone() Header                { c := AllowHeader(slices.Clone(*h)); return &c }

func (h *SupportedHeader) Name() string                       { return "Supported" }
func (h *SupportedHeader) Value() string                      { return strings.Join(*h, ", ") }
func (h *SupportedHeader) String() string                     { return extensionHeaderString(h) }
func (h *SupportedHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *SupportedHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *SupportedHeader) headerClone() Header                { c := SupportedHeader(slices.Clone(*h)); return &c }

func (h *RequireHeader) Name() string                       { return "Require" }
func (h *RequireHeader) Value() string                      { return strings.Join(*h, ", ") }
func (h *RequireHeader) String() string                     { return extensionHeaderString(h) }
func (h *RequireHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *RequireHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *RequireHeader) headerClone() Header                { c := RequireHeader(slices.Clone(*h)); return &c }

func (h *ProxyRequireHeader) Name() string                       { return "Proxy-Require" }
func (h *ProxyRequireHeader) Value() string                      { return strings.Join(*h, ", ") }
func (h *ProxyRequireHeader) String() string                     { return extensionHeaderString(h) }
func (h *ProxyRequireHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *ProxyRequireHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *ProxyRequireHeader) headerClone() Header {
	c := ProxyRequireHeader(slices.Clone(*h))
	return &c
}

func (h *UnsupportedHeader) Name() string                       { return "Unsupported" }
func (h *UnsupportedHeader) Value() string                      { return strings.Join(*h, ", ") }
func (h *UnsupportedHeader) String() string                     { return extensionHeaderString(h) }
func (h *UnsupportedHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *UnsupportedHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *UnsupportedHeader) headerClone() Header                { c := UnsupportedHeader(slices.Clone(*h)); return &c }

func (h *UserAgentHeader) Name() string                       { return "User-Agent" }
func (h *UserAgentHeader) Value() string                      { return string(*h) }
func (h *UserAgentHeader) String() string                     { return extensionHeaderString(h) }
func (h *UserAgentHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *UserAgentHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *UserAgentHeader) headerClone() Header                { c := *h; return &c }

func (h *ServerHeader) Name() string                       { return "Server" }
func (h *ServerHeader) Value() string                      { return string(*h) }
func (h *ServerHeader) String() string                     { return extensionHeaderString(h) }
func (h *ServerHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *ServerHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *ServerHeader) headerClone() Header                { c := *h; return &c }

func (h *SessionExpiresHeader) Name() string { return "Session-Expires" }
func (h *SessionExpiresHeader) Value() string {
	return extWithParams(strconv.FormatUint(uint64(h.DeltaSeconds), 10), h.valueParams())
}
func (h *SessionExpiresHeader) String() string                     { return extensionHeaderString(h) }
func (h *SessionExpiresHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *SessionExpiresHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *SessionExpiresHeader) headerClone() Header                { c := *h; c.Params = h.Params.Clone(); return &c }

func (h *MinSEHeader) Name() string { return "Min-SE" }
func (h *MinSEHeader) Value() string {
	return extWithParams(strconv.FormatUint(uint64(h.DeltaSeconds), 10), h.Params)
}
func (h *MinSEHeader) String() string                     { return extensionHeaderString(h) }
func (h *MinSEHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *MinSEHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *MinSEHeader) headerClone() Header                { c := *h; c.Params = h.Params.Clone(); return &c }

func (h *RSeqHeader) Name() string                       { return "RSeq" }
func (h *RSeqHeader) Value() string                      { return strconv.FormatUint(uint64(*h), 10) }
func (h *RSeqHeader) String() string                     { return extensionHeaderString(h) }
func (h *RSeqHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *RSeqHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *RSeqHeader) headerClone() Header                { c := *h; return &c }

func (h *RAckHeader) Name() string                       { return "RAck" }
func (h *RAckHeader) Value() string                      { return fmt.Sprintf("%d %d %s", h.RSeq, h.CSeq, h.Method) }
func (h *RAckHeader) String() string                     { return extensionHeaderString(h) }
func (h *RAckHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *RAckHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *RAckHeader) headerClone() Header                { c := *h; return &c }

func (h *ReasonHeader) Name() string                       { return "Reason" }
func (h *ReasonHeader) Value() string                      { return h.reasonValue() }
func (h *ReasonHeader) String() string                     { return extensionHeaderString(h) }
func (h *ReasonHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *ReasonHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *ReasonHeader) headerClone() Header {
	c := *h
	c.Values = slices.Clone(h.Values)
	for i := range c.Values {
		c.Values[i].Params = h.Values[i].Params.Clone()
	}
	return &c
}

func (h *InfoPackageHeader) Name() string                       { return "Info-Package" }
func (h *InfoPackageHeader) Value() string                      { return extWithParams(h.Package.Name, h.Package.Params) }
func (h *InfoPackageHeader) String() string                     { return extensionHeaderString(h) }
func (h *InfoPackageHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *InfoPackageHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *InfoPackageHeader) headerClone() Header {
	c := *h
	c.Package.Params = h.Package.Params.Clone()
	return &c
}

func (h *RecvInfoHeader) Name() string                       { return "Recv-Info" }
func (h *RecvInfoHeader) Value() string                      { return h.recvInfoValue() }
func (h *RecvInfoHeader) String() string                     { return extensionHeaderString(h) }
func (h *RecvInfoHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *RecvInfoHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *RecvInfoHeader) headerClone() Header {
	c := *h
	c.Packages = slices.Clone(h.Packages)
	for i := range c.Packages {
		c.Packages[i].Params = h.Packages[i].Params.Clone()
	}
	return &c
}

func (h *ContentDispositionHeader) Name() string                  { return "Content-Disposition" }
func (h *ContentDispositionHeader) Value() string                 { return extWithParams(h.Type, h.valueParams()) }
func (h *ContentDispositionHeader) String() string                { return extensionHeaderString(h) }
func (h *ContentDispositionHeader) StringWrite(w io.StringWriter) { extensionHeaderWrite(h, w) }
func (h *ContentDispositionHeader) valueStringWrite(w io.StringWriter) {
	extensionValueWrite(h.Value(), w)
}
func (h *ContentDispositionHeader) headerClone() Header {
	c := *h
	c.Params = h.Params.Clone()
	return &c
}

func (h *ContentIDHeader) Name() string                       { return "Content-ID" }
func (h *ContentIDHeader) Value() string                      { return string(*h) }
func (h *ContentIDHeader) String() string                     { return extensionHeaderString(h) }
func (h *ContentIDHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *ContentIDHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *ContentIDHeader) headerClone() Header                { c := *h; return &c }

func (h *FeatureCapsHeader) Name() string                       { return "Feature-Caps" }
func (h *FeatureCapsHeader) Value() string                      { return h.featureCapsValue() }
func (h *FeatureCapsHeader) String() string                     { return extensionHeaderString(h) }
func (h *FeatureCapsHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *FeatureCapsHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *FeatureCapsHeader) headerClone() Header {
	c := *h
	c.Values = slices.Clone(h.Values)
	for i := range c.Values {
		c.Values[i] = h.Values[i].Clone()
	}
	return &c
}

func (h *SessionIDHeader) Name() string                       { return "Session-ID" }
func (h *SessionIDHeader) Value() string                      { return extWithParams(h.LocalUUID, h.valueParams()) }
func (h *SessionIDHeader) String() string                     { return extensionHeaderString(h) }
func (h *SessionIDHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *SessionIDHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *SessionIDHeader) headerClone() Header                { c := *h; c.Params = h.Params.Clone(); return &c }

func (h *SessionExpiresHeader) valueParams() HeaderParams {
	p := h.Params.Clone()
	if h.Refresher != "" {
		p.Add("refresher", h.Refresher)
	}
	return p
}
func (h *ContentDispositionHeader) valueParams() HeaderParams {
	p := h.Params.Clone()
	if h.Handling != "" {
		p.Add("handling", h.Handling)
	}
	return p
}
func (h *SessionIDHeader) valueParams() HeaderParams {
	p := h.Params.Clone()
	if h.RemoteUUID != "" {
		p.Add("remote", h.RemoteUUID)
	}
	return p
}
func (h *ReasonHeader) reasonValue() string {
	out := make([]string, 0, len(h.Values))
	for _, v := range h.Values {
		p := v.Params.Clone()
		p.Remove("text")
		p.Remove("cause")
		if v.Location != "" {
			p.Remove("location")
		}
		s := v.Protocol
		if v.HasCause || v.Cause != 0 {
			s += ";cause=" + strconv.FormatUint(uint64(v.Cause), 10)
		}
		if v.HasText || v.Text != "" {
			s += ";text=" + QuoteString(v.Text)
		}
		if v.Location != "" {
			s += ";location=" + v.Location
		}
		out = append(out, extWithParams(s, p))
	}
	return strings.Join(out, ", ")
}
func (h *RecvInfoHeader) recvInfoValue() string {
	out := make([]string, 0, len(h.Packages))
	for _, v := range h.Packages {
		out = append(out, extWithParams(v.Name, v.Params))
	}
	return strings.Join(out, ", ")
}
func (h *FeatureCapsHeader) featureCapsValue() string {
	var out strings.Builder
	for i, v := range h.Values {
		if i > 0 {
			out.WriteString(", ")
		}
		out.WriteByte('*')
		for _, kv := range v {
			out.WriteByte(';')
			out.WriteString(kv.K)
			if kv.HasValue() {
				out.WriteByte('=')
				out.WriteString(extFeatureQuote(kv.Value()))
			}
		}
	}
	return out.String()
}

func extISUPLocation(s string) bool {
	switch strings.ToUpper(s) {
	case "U", "LPN", "LN", "TN", "RLN", "RPN", "LOC-6", "INTL", "LOC-8", "LOC-9", "BI", "LOC-11", "LOC-12", "LOC-13", "LOC-14", "LOC-15":
		return true
	}
	return false
}

// RFC 6809 §6.3.2 imports feature-tag productions from RFC 3840 §9.
func extFeatureName(s string) bool {
	if len(s) < 2 || s[0] != '+' || !extAlpha(s[1]) {
		return false
	}
	for i := 2; i < len(s); i++ {
		c := s[i]
		if !extAlpha(c) && (c < '0' || c > '9') && !strings.ContainsRune("!'.-%", rune(c)) {
			return false
		}
	}
	return true
}
func extAlpha(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }
func extFeatureNumber(s string) bool {
	if len(s) > 0 && (s[0] == '+' || s[0] == '-') {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	dot := false
	digits := 0
	for i := range len(s) {
		c := s[i]
		if c == '.' && !dot && digits > 0 {
			dot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		digits++
	}
	return digits > 0
}
func extFeatureValue(raw, decoded string) bool {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' || decoded == "" {
		return false
	}
	if strings.HasPrefix(decoded, "<") && strings.HasSuffix(decoded, ">") {
		// Keep quoted-pair provenance when validating angle brackets inside string-value.
		encoded := raw[1 : len(raw)-1]
		if len(encoded) < 2 || encoded[0] != '<' || encoded[len(encoded)-1] != '>' {
			return false
		}
		for i := 1; i < len(encoded)-1; i++ {
			c := encoded[i]
			if c == '\\' {
				i++
				if i >= len(encoded)-1 {
					return false
				}
				continue
			}
			if c == '<' || c == '>' || c == '"' {
				return false
			}
		}
		return true
	}
	for v := range strings.SplitSeq(decoded, ",") {
		v = trimSWS(v)
		v = strings.TrimPrefix(v, "!")
		if v == "" {
			return false
		}
		if v[0] == '#' {
			v = v[1:]
			if strings.HasPrefix(v, ">=") || strings.HasPrefix(v, "<=") {
				if !extFeatureNumber(v[2:]) {
					return false
				}
			} else if strings.HasPrefix(v, "=") {
				if !extFeatureNumber(v[1:]) {
					return false
				}
			} else {
				a, b, ok := strings.Cut(v, ":")
				if !ok || !extFeatureNumber(a) || !extFeatureNumber(b) {
					return false
				}
			}
			continue
		}
		if !extToken(v) || strings.Contains(v, "!") {
			return false
		}
	}
	return true
}
func extFeatureQuote(s string) string {
	if !strings.HasPrefix(s, "<") || !strings.HasSuffix(s, ">") {
		return QuoteString(s)
	}
	var b strings.Builder
	b.WriteString("\"<")
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if c == '<' || c == '>' || c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteString(">\"")
	return b.String()
}
