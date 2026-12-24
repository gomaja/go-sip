package sip

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// NameAddr retains a URI, its optional display name, and header parameters.
// The URI is always bracketed on serialization (RFC 8217 §3).
type NameAddr struct {
	DisplayName string
	Address     Uri
	Params      HeaderParams
}

func (a NameAddr) String() string {
	s := ""
	if a.DisplayName != "" {
		s = QuoteString(a.DisplayName) + " "
	}
	s += "<" + a.Address.String() + ">"
	return extWithParams(s, a.Params)
}
func (a NameAddr) Clone() NameAddr {
	a.Address = *a.Address.Clone()
	a.Params = a.Params.Clone()
	return a
}

// PAssertedIdentityHeader carries asserted identities (RFC 3325 §9.1, RFC 5876 §4, Verified Erratum 3744).
type PAssertedIdentityHeader struct{ Identities []NameAddr }

// PPreferredIdentityHeader carries preferred identities (RFC 3325 §9.2, Verified Erratum 3894).
type PPreferredIdentityHeader struct{ Identities []NameAddr }

// PServedUserHeader carries the served user (RFC 5502 §6, RFC 8498 §6.2).
type PServedUserHeader struct {
	DisplayName       string
	Address           Uri
	SessionCase       string
	RegistrationState string
	Params            HeaderParams
}

// PChargingVectorHeader correlates charging records (RFC 7315 §5.6, RFC 9878 §3.3).
type PChargingVectorHeader struct {
	ICIDValue       string
	ICIDGeneratedAt string
	OrigIOI         string
	TermIOI         string
	Params          HeaderParams
}

// ChargingFunctionAddresses keeps address groups and repeated values in wire order.
// RFC 7315 §5.5 permits ccf/ecf and their ccf-2/ecf-2 alternatives.
type ChargingFunctionAddresses struct {
	CCF    []string
	ECF    []string
	CCF2   []string
	ECF2   []string
	Params HeaderParams
}
type PChargingFunctionAddressesHeader struct{ Values []ChargingFunctionAddresses }

// AccessNetworkInfo is an ordered access-type/parameter entry (RFC 7913 §2).
type AccessNetworkInfo struct {
	AccessType string
	Params     HeaderParams
}
type PAccessNetworkInfoHeader struct{ Values []AccessNetworkInfo }

// VisitedNetworkID preserves token versus quoted-string identifiers (RFC 7315 §5.3).
type VisitedNetworkID struct {
	ID     string
	Quoted bool
	Params HeaderParams
}

// PVisitedNetworkIDHeader carries visited networks (RFC 7315 §5.3, RFC 9878 §3.2).
type PVisitedNetworkIDHeader struct{ Values []VisitedNetworkID }

// PAssociatedURIHeader lists registered identities (RFC 7315 §5.1, RFC 8217 §3).
type PAssociatedURIHeader struct{ Addresses []NameAddr }
type PCalledPartyIDHeader struct{ Address NameAddr }

// ServiceRouteHeader lists routes discovered at registration (RFC 3608 §5, RFC 5630 §3.1.1).
type ServiceRouteHeader struct{ Addresses []NameAddr }

// PathHeader lists intermediate registration proxies (RFC 3327 §4, RFC 5626 §5.2).
type PathHeader struct{ Addresses []NameAddr }

func parseIMSAddresses(s string, requireBrackets bool, identities bool) ([]NameAddr, error) {
	parts, err := splitQuoted(s, ',')
	if err != nil {
		return nil, err
	}
	out := make([]NameAddr, 0, len(parts))
	for _, part := range parts {
		part = trimSWS(part)
		if part == "" {
			return nil, fmt.Errorf("empty name-addr")
		}
		// RFC 3327 §4 and RFC 3608 §5 require a name-addr for each hop.
		if requireBrackets && !isNameAddr(part) {
			return nil, fmt.Errorf("name-addr requires angle brackets")
		}
		a := NameAddr{}
		a.DisplayName, err = parseAddressValueUnlimited(part, &a.Address, &a.Params)
		if err != nil {
			return nil, err
		}
		if identities && len(a.Params) > 0 {
			return nil, fmt.Errorf("identity header does not permit header parameters")
		}
		if a.Address.Wildcard {
			return nil, fmt.Errorf("wildcard identity is not allowed")
		}
		if identities && !strings.EqualFold(a.Address.Scheme, "sip") && !strings.EqualFold(a.Address.Scheme, "sips") && !strings.EqualFold(a.Address.Scheme, "tel") {
			return nil, fmt.Errorf("unsupported identity URI scheme")
		}
		out = append(out, a)
	}
	return out, nil
}
func imsAddressValue(a []NameAddr) string {
	out := make([]string, 0, len(a))
	for _, v := range a {
		out = append(out, v.String())
	}
	return strings.Join(out, ", ")
}
func imsCloneAddresses(a []NameAddr) []NameAddr {
	out := slices.Clone(a)
	for i := range out {
		out[i] = a[i].Clone()
	}
	return out
}
func parsePServedUser(s string) (*PServedUserHeader, error) {
	a, err := parseIMSAddresses(s, false, false)
	if err != nil {
		return nil, err
	}
	if len(a) != 1 {
		return nil, fmt.Errorf("P-Served-User requires one identity")
	}
	h := &PServedUserHeader{DisplayName: a[0].DisplayName, Address: a[0].Address, Params: a[0].Params}
	if v, ok := h.Params.Get("sescase"); ok {
		if !extToken(extParamRaw(s, "sescase")) {
			return nil, fmt.Errorf("sescase requires token")
		}
		switch strings.ToLower(v) {
		case "orig", "term":
			h.SessionCase = strings.ToLower(v)
		default:
			return nil, fmt.Errorf("invalid sescase")
		}
		h.Params.Remove("sescase")
	}
	if h.Params.Has("orig-cdiv") {
		if h.SessionCase != "" || h.Params.GetOr("orig-cdiv", "") != "" || extParamRaw(s, "orig-cdiv") != "" {
			return nil, fmt.Errorf("orig-cdiv is a bare session case")
		}
		h.SessionCase = "orig-cdiv"
		h.Params.Remove("orig-cdiv")
	}
	if v, ok := h.Params.Get("regstate"); ok {
		if !extToken(extParamRaw(s, "regstate")) {
			return nil, fmt.Errorf("regstate requires token")
		}
		switch strings.ToLower(v) {
		case "reg", "unreg":
			h.RegistrationState = strings.ToLower(v)
		default:
			return nil, fmt.Errorf("invalid regstate")
		}
		h.Params.Remove("regstate")
	}
	return h, nil
}
func (h *PServedUserHeader) servedValue() string {
	p := h.Params.Clone()
	if h.SessionCase != "" {
		if h.SessionCase == "orig-cdiv" {
			p.Add("orig-cdiv", "")
		} else {
			p.Add("sescase", h.SessionCase)
		}
	}
	if h.RegistrationState != "" {
		p.Add("regstate", h.RegistrationState)
	}
	return (NameAddr{DisplayName: h.DisplayName, Address: h.Address, Params: p}).String()
}
func parsePChargingVector(s string) (*PChargingVectorHeader, error) {
	p, err := extParams(s)
	if err != nil {
		return nil, err
	}
	h := &PChargingVectorHeader{Params: p}
	// RFC 7315 §5.6. A gen-value can be an empty quoted-string.
	if len(p) == 0 || !strings.EqualFold(p[0].K, "icid-value") || !p[0].HasValue() {
		return nil, fmt.Errorf("P-Charging-Vector requires leading icid-value")
	}
	if v, ok := h.Params.Get("icid-generated-at"); ok {
		if !imsHost(v) || !imsHost(extParamRaw(s, "icid-generated-at")) {
			return nil, fmt.Errorf("invalid icid-generated-at host")
		}
		h.ICIDGeneratedAt = v
		h.Params.Remove("icid-generated-at")
	}
	// Keep explicitly empty values in Params so absence remains distinguishable
	// without changing the public string fields.
	for _, field := range []struct {
		name string
		dst  *string
	}{{"icid-value", &h.ICIDValue}, {"orig-ioi", &h.OrigIOI}, {"term-ioi", &h.TermIOI}} {
		if i := h.Params.index(field.name); i >= 0 {
			kv := h.Params[i]
			if !kv.HasValue() {
				return nil, fmt.Errorf("%s requires a value", field.name)
			}
			*field.dst = kv.Value()
			if *field.dst != "" {
				h.Params.Remove(field.name)
			}
		}
	}
	return h, nil
}
func imsHost(s string) bool {
	var u Uri
	return ParseUri("sip:"+s, &u) == nil && u.User == "" && u.Port == 0 && len(u.UriParams) == 0 && len(u.Headers) == 0
}

func (h *PChargingVectorHeader) chargingVectorValue() string {
	var p HeaderParams
	addValue := func(key, value string) {
		if value != "" {
			p.Add(key, value)
		} else if i := h.Params.index(key); i >= 0 {
			p = append(p, h.Params[i])
		}
	}
	addValue("icid-value", h.ICIDValue)
	if h.ICIDGeneratedAt != "" {
		p.Add("icid-generated-at", h.ICIDGeneratedAt)
	}
	addValue("orig-ioi", h.OrigIOI)
	addValue("term-ioi", h.TermIOI)
	for _, kv := range h.Params {
		if !p.Has(kv.K) {
			p = append(p, kv)
		}
	}
	return p.ToString(';')
}
func parsePChargingAddresses(s string) (*PChargingFunctionAddressesHeader, error) {
	groups, err := splitQuoted(s, ',')
	if err != nil {
		return nil, err
	}
	h := &PChargingFunctionAddressesHeader{}
	for _, g := range groups {
		parts, e := splitQuoted(g, ';')
		if e != nil {
			return nil, e
		}
		v := ChargingFunctionAddresses{}
		for _, part := range parts {
			p, e := extParams(part)
			if e != nil {
				return nil, e
			}
			if len(p) != 1 {
				return nil, fmt.Errorf("invalid charging address parameter")
			}
			kv := p[0]
			switch strings.ToLower(kv.K) {
			case "ccf":
				if !kv.HasValue() {
					return nil, fmt.Errorf("empty ccf")
				}
				v.CCF = append(v.CCF, kv.Value())
			case "ecf":
				if !kv.HasValue() {
					return nil, fmt.Errorf("empty ecf")
				}
				v.ECF = append(v.ECF, kv.Value())
			case "ccf-2":
				if !kv.HasValue() {
					return nil, fmt.Errorf("empty ccf-2")
				}
				v.CCF2 = append(v.CCF2, kv.Value())
			case "ecf-2":
				if !kv.HasValue() {
					return nil, fmt.Errorf("empty ecf-2")
				}
				v.ECF2 = append(v.ECF2, kv.Value())
			default:
				v.Params = append(v.Params, kv)
			}
		}
		h.Values = append(h.Values, v)
	}
	return h, nil
}
func (h *PChargingFunctionAddressesHeader) chargingAddressesValue() string {
	groups := make([]string, 0, len(h.Values))
	for _, v := range h.Values {
		var p HeaderParams
		for _, s := range v.CCF {
			p = append(p, headerParam("ccf", s, s == ""))
		}
		for _, s := range v.ECF {
			p = append(p, headerParam("ecf", s, s == ""))
		}
		for _, s := range v.CCF2 {
			p = append(p, headerParam("ccf-2", s, s == ""))
		}
		for _, s := range v.ECF2 {
			p = append(p, headerParam("ecf-2", s, s == ""))
		}
		p = append(p, v.Params...)
		groups = append(groups, p.ToString(';'))
	}
	return strings.Join(groups, ", ")
}
func parsePAccessNetworkInfo(s string) (*PAccessNetworkInfoHeader, error) {
	parts, err := splitQuoted(s, ',')
	if err != nil {
		return nil, err
	}
	h := &PAccessNetworkInfoHeader{}
	// RFC 7913 §2 extends access-info with generic parameters and bare network-provided.
	for _, part := range parts {
		main, p, e := extMainParams(part)
		if e != nil {
			return nil, e
		}
		if !extToken(main) {
			return nil, fmt.Errorf("invalid access-type")
		}
		for _, k := range []string{"dvb-rcs2-node-id", "local-time-zone"} {
			if p.Has(k) && !strings.HasPrefix(extParamRaw(part, k), "\"") {
				return nil, fmt.Errorf("%s requires quoted-string", k)
			}
		}
		h.Values = append(h.Values, AccessNetworkInfo{AccessType: main, Params: p})
	}
	return h, nil
}
func (h *PAccessNetworkInfoHeader) accessNetworkValue() string {
	var out strings.Builder
	for i, v := range h.Values {
		if i > 0 {
			out.WriteString(", ")
		}
		out.WriteString(v.AccessType)
		for _, kv := range v.Params {
			out.WriteByte(';')
			if strings.EqualFold(kv.K, "dvb-rcs2-node-id") || strings.EqualFold(kv.K, "local-time-zone") {
				out.WriteString(kv.K)
				out.WriteByte('=')
				out.WriteString(QuoteString(kv.Value()))
			} else {
				HeaderParams{kv}.ToStringWrite(';', &out)
			}
		}
	}
	return out.String()
}
func parsePVisitedNetworkID(s string) (*PVisitedNetworkIDHeader, error) {
	parts, err := splitQuoted(s, ',')
	if err != nil {
		return nil, err
	}
	h := &PVisitedNetworkIDHeader{}
	for _, part := range parts {
		main, p, e := extMainParams(part)
		if e != nil {
			return nil, e
		}
		v := VisitedNetworkID{Params: p}
		if strings.HasPrefix(main, "\"") {
			v.Quoted = true
			v.ID, e = unquoteString(main)
			if e != nil {
				return nil, e
			}
		} else {
			if !extToken(main) {
				return nil, fmt.Errorf("invalid visited network ID")
			}
			v.ID = main
		}
		h.Values = append(h.Values, v)
	}
	return h, nil
}
func (h *PVisitedNetworkIDHeader) visitedValue() string {
	out := make([]string, 0, len(h.Values))
	for _, v := range h.Values {
		s := v.ID
		if v.Quoted || !extToken(s) {
			s = QuoteString(s)
		}
		out = append(out, extWithParams(s, v.Params))
	}
	return strings.Join(out, ", ")
}

func (h *PAssertedIdentityHeader) Name() string                  { return "P-Asserted-Identity" }
func (h *PAssertedIdentityHeader) Value() string                 { return imsAddressValue(h.Identities) }
func (h *PAssertedIdentityHeader) String() string                { return extensionHeaderString(h) }
func (h *PAssertedIdentityHeader) StringWrite(w io.StringWriter) { extensionHeaderWrite(h, w) }
func (h *PAssertedIdentityHeader) valueStringWrite(w io.StringWriter) {
	extensionValueWrite(h.Value(), w)
}
func (h *PAssertedIdentityHeader) headerClone() Header {
	c := *h
	c.Identities = imsCloneAddresses(h.Identities)
	return &c
}

func (h *PPreferredIdentityHeader) Name() string                  { return "P-Preferred-Identity" }
func (h *PPreferredIdentityHeader) Value() string                 { return imsAddressValue(h.Identities) }
func (h *PPreferredIdentityHeader) String() string                { return extensionHeaderString(h) }
func (h *PPreferredIdentityHeader) StringWrite(w io.StringWriter) { extensionHeaderWrite(h, w) }
func (h *PPreferredIdentityHeader) valueStringWrite(w io.StringWriter) {
	extensionValueWrite(h.Value(), w)
}
func (h *PPreferredIdentityHeader) headerClone() Header {
	c := *h
	c.Identities = imsCloneAddresses(h.Identities)
	return &c
}

func (h *PServedUserHeader) Name() string                       { return "P-Served-User" }
func (h *PServedUserHeader) Value() string                      { return h.servedValue() }
func (h *PServedUserHeader) String() string                     { return extensionHeaderString(h) }
func (h *PServedUserHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *PServedUserHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *PServedUserHeader) headerClone() Header {
	c := *h
	c.Address = *h.Address.Clone()
	c.Params = h.Params.Clone()
	return &c
}

func (h *PChargingVectorHeader) Name() string                  { return "P-Charging-Vector" }
func (h *PChargingVectorHeader) Value() string                 { return h.chargingVectorValue() }
func (h *PChargingVectorHeader) String() string                { return extensionHeaderString(h) }
func (h *PChargingVectorHeader) StringWrite(w io.StringWriter) { extensionHeaderWrite(h, w) }
func (h *PChargingVectorHeader) valueStringWrite(w io.StringWriter) {
	extensionValueWrite(h.Value(), w)
}
func (h *PChargingVectorHeader) headerClone() Header { c := *h; c.Params = h.Params.Clone(); return &c }

func (h *PChargingFunctionAddressesHeader) Name() string                  { return "P-Charging-Function-Addresses" }
func (h *PChargingFunctionAddressesHeader) Value() string                 { return h.chargingAddressesValue() }
func (h *PChargingFunctionAddressesHeader) String() string                { return extensionHeaderString(h) }
func (h *PChargingFunctionAddressesHeader) StringWrite(w io.StringWriter) { extensionHeaderWrite(h, w) }
func (h *PChargingFunctionAddressesHeader) valueStringWrite(w io.StringWriter) {
	extensionValueWrite(h.Value(), w)
}
func (h *PChargingFunctionAddressesHeader) headerClone() Header {
	c := *h
	c.Values = slices.Clone(h.Values)
	for i := range c.Values {
		c.Values[i].CCF = slices.Clone(h.Values[i].CCF)
		c.Values[i].ECF = slices.Clone(h.Values[i].ECF)
		c.Values[i].CCF2 = slices.Clone(h.Values[i].CCF2)
		c.Values[i].ECF2 = slices.Clone(h.Values[i].ECF2)
		c.Values[i].Params = h.Values[i].Params.Clone()
	}
	return &c
}

func (h *PAccessNetworkInfoHeader) Name() string                  { return "P-Access-Network-Info" }
func (h *PAccessNetworkInfoHeader) Value() string                 { return h.accessNetworkValue() }
func (h *PAccessNetworkInfoHeader) String() string                { return extensionHeaderString(h) }
func (h *PAccessNetworkInfoHeader) StringWrite(w io.StringWriter) { extensionHeaderWrite(h, w) }
func (h *PAccessNetworkInfoHeader) valueStringWrite(w io.StringWriter) {
	extensionValueWrite(h.Value(), w)
}
func (h *PAccessNetworkInfoHeader) headerClone() Header {
	c := *h
	c.Values = slices.Clone(h.Values)
	for i := range c.Values {
		c.Values[i].Params = h.Values[i].Params.Clone()
	}
	return &c
}

func (h *PVisitedNetworkIDHeader) Name() string                  { return "P-Visited-Network-ID" }
func (h *PVisitedNetworkIDHeader) Value() string                 { return h.visitedValue() }
func (h *PVisitedNetworkIDHeader) String() string                { return extensionHeaderString(h) }
func (h *PVisitedNetworkIDHeader) StringWrite(w io.StringWriter) { extensionHeaderWrite(h, w) }
func (h *PVisitedNetworkIDHeader) valueStringWrite(w io.StringWriter) {
	extensionValueWrite(h.Value(), w)
}
func (h *PVisitedNetworkIDHeader) headerClone() Header {
	c := *h
	c.Values = slices.Clone(h.Values)
	for i := range c.Values {
		c.Values[i].Params = h.Values[i].Params.Clone()
	}
	return &c
}

func (h *PAssociatedURIHeader) Name() string                       { return "P-Associated-URI" }
func (h *PAssociatedURIHeader) Value() string                      { return imsAddressValue(h.Addresses) }
func (h *PAssociatedURIHeader) String() string                     { return extensionHeaderString(h) }
func (h *PAssociatedURIHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *PAssociatedURIHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *PAssociatedURIHeader) headerClone() Header {
	c := *h
	c.Addresses = imsCloneAddresses(h.Addresses)
	return &c
}

func (h *PCalledPartyIDHeader) Name() string                       { return "P-Called-Party-ID" }
func (h *PCalledPartyIDHeader) Value() string                      { return h.Address.String() }
func (h *PCalledPartyIDHeader) String() string                     { return extensionHeaderString(h) }
func (h *PCalledPartyIDHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *PCalledPartyIDHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *PCalledPartyIDHeader) headerClone() Header {
	c := *h
	c.Address = h.Address.Clone()
	return &c
}

func (h *ServiceRouteHeader) Name() string                       { return "Service-Route" }
func (h *ServiceRouteHeader) Value() string                      { return imsAddressValue(h.Addresses) }
func (h *ServiceRouteHeader) String() string                     { return extensionHeaderString(h) }
func (h *ServiceRouteHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *ServiceRouteHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *ServiceRouteHeader) headerClone() Header {
	c := *h
	c.Addresses = imsCloneAddresses(h.Addresses)
	return &c
}

func (h *PathHeader) Name() string                       { return "Path" }
func (h *PathHeader) Value() string                      { return imsAddressValue(h.Addresses) }
func (h *PathHeader) String() string                     { return extensionHeaderString(h) }
func (h *PathHeader) StringWrite(w io.StringWriter)      { extensionHeaderWrite(h, w) }
func (h *PathHeader) valueStringWrite(w io.StringWriter) { extensionValueWrite(h.Value(), w) }
func (h *PathHeader) headerClone() Header {
	c := *h
	c.Addresses = imsCloneAddresses(h.Addresses)
	return &c
}
