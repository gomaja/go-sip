package ussi

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	ContentType        = "application/vnd.3gpp.ussd+xml"
	ICSIRef            = "urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"
	DefaultMaxXMLBytes = 65536

	// Local resource limits for TS 24.390 §5.1.3.4's unbounded xs:any.
	maxNamespaces        = 128
	maxExtensionElements = 256
)

// ExtensionElement preserves an extension's expanded XML names and attributes.
// InnerXML contains namespace-complete XML, including mixed character content.
// Extensions must belong to a nonempty namespace (TS 24.390 §5.1.3.4 xs:any).
type ExtensionElement struct {
	XMLName  xml.Name
	Attr     []xml.Attr
	InnerXML string
	// Decoded namespace bindings may be shared. Clone before editing.
	Namespaces []xml.Attr
}

// USSDData is the ussd-data payload of TS 24.390 §5.1.3.4.
// An empty USSDString encodes an explicitly present empty ussd-string unless
// ErrorCode is set. AlertingPattern distinguishes absent from present zero.
type USSDData struct {
	Language        string             `xml:"language"`
	USSDString      string             `xml:"ussd-string,omitempty"`
	ErrorCode       string             `xml:"error-code,omitempty"`
	AlertingPattern *uint8             `xml:"alerting-pattern,omitempty"`
	AnyExt          []ExtensionElement `xml:",any"`
}

// DecodeOptions bounds untrusted XML before parsing.
type DecodeOptions struct{ MaxXMLBytes int }
type DecodeOption func(*DecodeOptions)

// WithMaxXMLBytes sets the maximum encoded XML length. The limit must be positive.
func WithMaxXMLBytes(n int) DecodeOption { return func(o *DecodeOptions) { o.MaxXMLBytes = n } }

func maxBytes(opts []DecodeOption) (int, error) {
	o := DecodeOptions{MaxXMLBytes: DefaultMaxXMLBytes}
	for _, f := range opts {
		if f != nil {
			f(&o)
		}
	}
	if o.MaxXMLBytes <= 0 {
		return 0, errors.New("USSI XML limit must be positive")
	}
	return o.MaxXMLBytes, nil
}

// Encode emits UTF-8 XML and validates both typed fields and extension XML.
func Encode(d USSDData) ([]byte, error) {
	if len(d.Language) > DefaultMaxXMLBytes || len(d.USSDString) > DefaultMaxXMLBytes || len(d.ErrorCode) > DefaultMaxXMLBytes {
		return nil, errors.New("USSI field exceeds byte limit")
	}
	if !validXMLString(d.Language) || !validXMLString(d.USSDString) || !validXMLString(d.ErrorCode) {
		return nil, errors.New("USSI fields must be UTF-8")
	}
	if len(d.AnyExt) > maxExtensionElements {
		return nil, errors.New("USSI extension element limit exceeded")
	}
	shared := sharedNamespaces(d.AnyExt)
	var sharedMap map[string]string
	if len(shared) > 0 {
		sharedMap = make(map[string]string, len(shared))
		for _, a := range shared {
			sharedMap[a.Name.Local] = a.Value
		}
	}
	for _, x := range d.AnyExt {
		if !validXMLString(x.XMLName.Local) || !validXMLString(x.XMLName.Space) || !validXMLString(x.InnerXML) {
			return nil, errors.New("USSI extension must be UTF-8")
		}
		for _, attrs := range [][]xml.Attr{x.Attr, x.Namespaces} {
			for _, a := range attrs {
				if !validXMLString(a.Name.Local) || !validXMLString(a.Name.Space) || !validXMLString(a.Value) {
					return nil, errors.New("USSI attribute must be UTF-8")
				}
			}
		}
	}
	var b bytes.Buffer
	b.WriteString(xml.Header)
	e := xml.NewEncoder(&b)
	root := canonicalStart(xml.StartElement{Name: xml.Name{Local: "ussd-data"}, Attr: shared})
	if err := e.EncodeToken(root); err != nil {
		return nil, err
	}
	if d.Language != "" {
		if err := e.EncodeElement(d.Language, xml.StartElement{Name: xml.Name{Local: "language"}}); err != nil {
			return nil, err
		}
	}
	if d.USSDString != "" || d.ErrorCode == "" {
		if err := e.EncodeElement(d.USSDString, xml.StartElement{Name: xml.Name{Local: "ussd-string"}}); err != nil {
			return nil, err
		}
	}
	if d.ErrorCode != "" {
		if err := e.EncodeElement(d.ErrorCode, xml.StartElement{Name: xml.Name{Local: "error-code"}}); err != nil {
			return nil, err
		}
	}
	if d.AlertingPattern != nil {
		if err := e.EncodeElement(*d.AlertingPattern, xml.StartElement{Name: xml.Name{Local: "alerting-pattern"}}); err != nil {
			return nil, err
		}
	}
	for _, x := range d.AnyExt {
		if x.XMLName.Space == "" || x.XMLName.Local == "" {
			return nil, errors.New("USSI extension requires a namespace and name")
		}
		attrs := x.Attr
		if len(x.Namespaces) > 0 {
			var localNS []xml.Attr
			for _, a := range x.Namespaces {
				if a.Name.Space == "xmlns" && sharedMap[a.Name.Local] == a.Value {
					continue
				}
				localNS = append(localNS, a)
			}
			if len(localNS) > 0 {
				attrs = append(localNS, attrs...)
			}
		}
		start := canonicalStartWithBindings(xml.StartElement{Name: x.XMLName, Attr: attrs}, shared)
		if err := e.EncodeToken(start); err != nil {
			return nil, err
		}
		if err := e.Flush(); err != nil {
			return nil, err
		}
		b.WriteString(x.InnerXML)
		if err := e.EncodeToken(start.End()); err != nil {
			return nil, err
		}
	}
	if err := e.EncodeToken(root.End()); err != nil {
		return nil, err
	}
	if err := e.Flush(); err != nil {
		return nil, err
	}
	data := b.Bytes()
	if _, err := Decode(data); err != nil {
		return nil, err
	}
	return data, nil
}

// Decode parses one bounded USSD document. XML directives are forbidden, so
// neither DTDs nor entity declarations can enter the payload (TS 24.390 §5.1.3.4).
func Decode(data []byte, opts ...DecodeOption) (USSDData, error) {
	var result USSDData
	limit, err := maxBytes(opts)
	if err != nil {
		return result, err
	}
	if len(data) > limit {
		return result, errors.New("USSI XML exceeds byte limit")
	}
	if !utf8.Valid(data) {
		return result, errors.New("USSI XML is not UTF-8")
	}
	if err := validateDeclaration(data); err != nil {
		return result, err
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var root xml.StartElement
	for {
		tok, err := dec.Token()
		if err != nil {
			return result, fmt.Errorf("USSI XML root: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			root = t
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return result, errors.New("text before USSI root")
			}
			continue
		case xml.Comment:
			continue
		case xml.ProcInst:
			if t.Target != "xml" {
				return result, errors.New("unexpected XML processing instruction")
			}
			continue
		default:
			return result, errors.New("XML declarations and directives are forbidden")
		}
		break
	}
	if root.Name.Local != "ussd-data" || root.Name.Space != "" {
		return result, errors.New("USSI root must be ussd-data without a namespace")
	}
	if !namespaceAttrs(root.Attr) {
		return result, errors.New("unexpected USSI root attribute")
	}
	root.Attr = root.Attr[:len(root.Attr):len(root.Attr)]
	seen := make(map[string]bool)
	for {
		tok, err := dec.Token()
		if err != nil {
			return USSDData{}, fmt.Errorf("USSI XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Space != "" {
				x, err := readExtension(dec, t, root.Attr)
				if err != nil {
					return USSDData{}, err
				}
				result.AnyExt = append(result.AnyExt, x)
				continue
			}
			if seen[t.Name.Local] {
				return USSDData{}, errors.New("duplicate USSI element")
			}
			seen[t.Name.Local] = true
			if !namespaceAttrs(t.Attr) {
				return USSDData{}, errors.New("unexpected USSI element attribute")
			}
			switch t.Name.Local {
			case "language", "ussd-string", "error-code", "alerting-pattern":
				value, err := readText(dec, t)
				if err != nil {
					return USSDData{}, err
				}
				switch t.Name.Local {
				case "language":
					result.Language = value
				case "ussd-string":
					result.USSDString = value
				case "error-code":
					switch value {
					case "error-unspecified", "unknown-alphabet", "unexpected-data-value", "ussd-busy", "operation-not-allowed", "ussd-not-supported":
					default:
						return USSDData{}, errors.New("invalid USSI error-code")
					}
					result.ErrorCode = value
				case "alerting-pattern":
					n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 8)
					if err != nil {
						return USSDData{}, fmt.Errorf("USSI alerting-pattern: %w", err)
					}
					v := uint8(n)
					result.AlertingPattern = &v
				}
			default:
				return USSDData{}, errors.New("unknown USSI element without extension namespace")
			}
		case xml.EndElement:
			if t.Name != root.Name {
				return USSDData{}, errors.New("unexpected USSI end element")
			}
			if !seen["ussd-string"] && !seen["error-code"] {
				return USSDData{}, errors.New("USSI requires ussd-string or error-code")
			}
			if err := checkTail(dec); err != nil {
				return USSDData{}, err
			}
			return result, nil
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return USSDData{}, errors.New("unexpected USSI character data")
			}
		case xml.Comment:
		default:
			return USSDData{}, errors.New("XML directives and processing instructions are forbidden")
		}
	}
}

var declarationGrammar = regexp.MustCompile(`^xml[ \t\r\n]+version[ \t\r\n]*=[ \t\r\n]*(?:"1\.0"|'1\.0')(?:[ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*(?:"(?i:UTF-8)"|'(?i:UTF-8)'))?(?:[ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*(?:"(?:yes|no)"|'(?:yes|no)'))?[ \t\r\n]*$`)

func validateDeclaration(data []byte) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	// Each level stores only its own declarations. Lookup is depth-bounded.
	scopes := []map[string]string{{"xml": "http://www.w3.org/XML/1998/namespace"}}
	lookup := func(prefix string) string {
		for i := len(scopes) - 1; i >= 0; i-- {
			if uri, ok := scopes[i][prefix]; ok {
				return uri
			}
		}
		return ""
	}
	namespaces, elements := 0, 0
	for {
		offset := d.InputOffset()
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.ProcInst:
			if t.Target != "xml" || offset != 0 || !declarationGrammar.MatchString(t.Target+" "+string(t.Inst)) {
				return errors.New("invalid XML declaration or processing instruction")
			}
		case xml.Directive:
			return errors.New("XML directives are forbidden")
		case xml.StartElement:
			if len(scopes) > 65 {
				return errors.New("USSI XML nesting exceeds 64")
			}
			var scope map[string]string
			for _, a := range t.Attr {
				if !isNamespace(a) {
					continue
				}
				prefix := a.Name.Local
				if a.Name.Space == "" {
					prefix = ""
				}
				namespaces++
				if namespaces > maxNamespaces {
					return errors.New("USSI namespace limit exceeded")
				}
				if scope == nil {
					scope = make(map[string]string)
				}
				if _, ok := scope[prefix]; ok {
					return errors.New("duplicate XML namespace declaration")
				}

				if prefix == "xmlns" || a.Value == "http://www.w3.org/2000/xmlns/" || prefix != "xml" && a.Value == "http://www.w3.org/XML/1998/namespace" || prefix == "xml" && a.Value != "http://www.w3.org/XML/1998/namespace" || prefix != "" && a.Value == "" {
					return errors.New("invalid XML namespace declaration")
				}
				scope[prefix] = a.Value
			}
			scopes = append(scopes, scope)
			uri := lookup(t.Name.Space)
			if t.Name.Space != "" && uri == "" {
				return errors.New("unbound XML element prefix")
			}
			// Count nested extension elements as well as direct children.
			if len(scopes) > 3 || len(scopes) == 3 && uri != "" {
				elements++
				if elements > maxExtensionElements {
					return errors.New("USSI extension element limit exceeded")
				}
			}
			seen := make(map[xml.Name]bool)
			for _, a := range t.Attr {
				if isNamespace(a) {
					continue
				}
				name := a.Name
				if name.Space != "" {
					uri := lookup(name.Space)
					if uri == "" {
						return errors.New("unbound XML attribute prefix")
					}
					name.Space = uri
				}
				if seen[name] {
					return errors.New("duplicate XML attribute")
				}
				seen[name] = true
			}
		case xml.EndElement:
			if len(scopes) <= 1 {
				return errors.New("unexpected XML end")
			}
			namespaces -= len(scopes[len(scopes)-1])
			scopes = scopes[:len(scopes)-1]
		}
	}
}

func namespaceAttrs(attrs []xml.Attr) bool {
	for _, a := range attrs {
		if !isNamespace(a) {
			return false
		}
	}
	return true
}

func readText(d *xml.Decoder, start xml.StartElement) (string, error) {
	var b strings.Builder
	for {
		t, err := d.Token()
		if err != nil {
			return "", err
		}
		switch v := t.(type) {
		case xml.CharData:
			b.Write(v)
		case xml.Comment:
		case xml.EndElement:
			if v.Name != start.Name {
				return "", errors.New("unexpected field end")
			}
			return b.String(), nil
		default:
			return "", errors.New("USSI field must contain text only")
		}
	}
}

func isNamespace(a xml.Attr) bool {
	return a.Name.Space == "xmlns" || a.Name.Space == "" && (a.Name.Local == "xmlns" || strings.HasPrefix(a.Name.Local, "xmlns:"))
}

// Emit common prefixed bindings once on the root so extensions with local
// bindings do not force shared declarations to be repeated on every element.
// Never lift a default namespace, which would change the expanded name of ussd-data.
func sharedNamespaces(ext []ExtensionElement) []xml.Attr {
	if len(ext) < 2 {
		return nil
	}
	first := ext[0].Namespaces
	if len(first) == 0 {
		return nil
	}
	if len(first) > 0 {
		allIdentical := true
		for _, a := range first {
			if a.Name.Space != "xmlns" {
				allIdentical = false
				break
			}
		}
		if allIdentical {
			for _, x := range ext[1:] {
				if len(x.Namespaces) != len(first) || &x.Namespaces[0] != &first[0] {
					allIdentical = false
					break
				}
			}
			if allIdentical {
				return first
			}
		}
	}
	candidates := make([]xml.Attr, 0, len(first))
	seen := make(map[string]bool, len(first))
	for _, a := range first {
		if a.Name.Space == "xmlns" && !seen[a.Name.Local] {
			seen[a.Name.Local] = true
			candidates = append(candidates, a)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	for _, x := range ext[1:] {
		if len(x.Namespaces) == 0 {
			return nil
		}
		present := make(map[string]string, len(x.Namespaces))
		for _, a := range x.Namespaces {
			if a.Name.Space == "xmlns" {
				present[a.Name.Local] = a.Value
			}
		}
		kept := candidates[:0]
		for _, a := range candidates {
			if uri, ok := present[a.Name.Local]; ok && uri == a.Value {
				kept = append(kept, a)
			}
		}
		candidates = kept
		if len(candidates) == 0 {
			return nil
		}
	}
	return candidates
}

// Literal namespace declarations retain bindings used inside opaque QName values.
func canonicalStart(t xml.StartElement) xml.StartElement {
	return canonicalStartWithBindings(t, nil)
}
func canonicalStartWithBindings(t xml.StartElement, inherited []xml.Attr) xml.StartElement {
	attrs := make([]xml.Attr, 0, len(t.Attr)+1)
	localUsed := make(map[string]bool, len(t.Attr))
	used := make(map[string]bool, len(t.Attr)+len(inherited))
	for _, a := range t.Attr {
		if a.Name.Space == "xmlns" {
			a.Name = xml.Name{Local: "xmlns:" + a.Name.Local}
		}
		localUsed[a.Name.Local] = true
		used[a.Name.Local] = true
		attrs = append(attrs, a)
	}
	for _, a := range inherited {
		if a.Name.Space == "xmlns" {
			used["xmlns:"+a.Name.Local] = true
		}
	}
	prefixFor := func(uri string) string {
		if uri == "http://www.w3.org/XML/1998/namespace" {
			return "xml"
		}
		for _, a := range attrs {
			if strings.HasPrefix(a.Name.Local, "xmlns:") && a.Value == uri {
				return strings.TrimPrefix(a.Name.Local, "xmlns:")
			}
		}
		for _, a := range inherited {
			if a.Name.Space == "xmlns" && a.Value == uri && !localUsed["xmlns:"+a.Name.Local] {
				return a.Name.Local
			}
		}
		prefix := "ussi_ext"
		for used["xmlns:"+prefix] {
			prefix += "_"
		}
		localUsed["xmlns:"+prefix] = true
		used["xmlns:"+prefix] = true
		attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "xmlns:" + prefix}, Value: uri})
		return prefix
	}
	if t.Name.Space != "" {
		t.Name = xml.Name{Local: prefixFor(t.Name.Space) + ":" + t.Name.Local}
	}
	originalCount := len(attrs)
	for i := 0; i < originalCount; i++ {
		if attrs[i].Name.Space != "" {
			uri, local := attrs[i].Name.Space, attrs[i].Name.Local
			attrs[i].Name = xml.Name{Local: prefixFor(uri) + ":" + local}
		}
	}
	t.Attr = attrs
	return t
}

func readExtension(d *xml.Decoder, start xml.StartElement, inherited []xml.Attr) (ExtensionElement, error) {
	x := ExtensionElement{XMLName: start.Name}
	for _, a := range start.Attr {
		if isNamespace(a) {
			x.Namespaces = append(x.Namespaces, a)
		} else {
			x.Attr = append(x.Attr, a)
		}
	}
	if len(x.Namespaces) == 0 {
		x.Namespaces = inherited
	} else if len(inherited) > 0 {
		// Only elements introducing local bindings need a private merged view.
		local := make(map[xml.Name]bool, len(x.Namespaces))
		for _, a := range x.Namespaces {
			local[a.Name] = true
		}
		for _, a := range inherited {
			if !local[a.Name] {
				x.Namespaces = append(x.Namespaces, a)
			}
		}
	}
	var b bytes.Buffer
	e := xml.NewEncoder(&b)
	var stack []xml.Name
	for {
		tok, err := d.Token()
		if err != nil {
			return x, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= 64 {
				return x, errors.New("USSI extension nesting exceeds 64")
			}
			t = canonicalStart(t)
			stack = append(stack, t.Name)
			tok = t
		case xml.EndElement:
			if len(stack) == 0 {
				if err := e.Flush(); err != nil {
					return x, err
				}
				x.InnerXML = b.String()
				return x, nil
			}
			tok = xml.EndElement{Name: stack[len(stack)-1]}
			stack = stack[:len(stack)-1]
		case xml.Directive, xml.ProcInst:
			return x, errors.New("extension XML directives are forbidden")
		}
		if err := e.EncodeToken(tok); err != nil {
			return x, err
		}
	}
}

func checkTail(d *xml.Decoder) error {
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch v := t.(type) {
		case xml.CharData:
			if strings.TrimSpace(string(v)) != "" {
				return errors.New("trailing USSI data")
			}
		case xml.Comment:
		default:
			return errors.New("trailing USSI XML token")
		}
	}
}

func validXMLString(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		valid := r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r <= 0xd7ff || r >= 0xe000 && r <= 0xfffd || r >= 0x10000 && r <= 0x10ffff
		if !valid {
			return false
		}
	}
	return true
}
