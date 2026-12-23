package ussi

import (
	"encoding/xml"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func extensionDocument(namespaces, elements int) []byte {
	var b strings.Builder
	b.WriteString("<ussd-data")
	for i := range namespaces {
		fmt.Fprintf(&b, ` xmlns:x%d="urn:%d"`, i, i)
	}
	b.WriteString("><ussd-string/>")
	b.WriteString(strings.Repeat("<x0:a/>", elements))
	b.WriteString("</ussd-data>")
	return []byte(b.String())
}

func TestExtensionBudgets(t *testing.T) {
	for _, tc := range []struct {
		ns, ext int
		want    string
	}{
		{1000, 4000, "namespace limit"},
		{1, maxExtensionElements + 1, "extension element limit"},
	} {
		input := extensionDocument(tc.ns, tc.ext)
		input = append(input, strings.Repeat(" ", DefaultMaxXMLBytes-len(input))...)
		_, err := Decode(input)
		require.ErrorContains(t, err, tc.want)
	}
	d, err := Decode(extensionDocument(maxNamespaces, maxExtensionElements))
	require.NoError(t, err)
	require.Len(t, d.AnyExt, maxExtensionElements)
	first := d.AnyExt[0].Namespaces
	require.Len(t, first, maxNamespaces)
	require.Equal(t, len(first), cap(first))
	for _, x := range d.AnyExt[1:] {
		require.Same(t, &first[0], &x.Namespaces[0])
	}
	_, err = Encode(d)
	require.NoError(t, err)
}

func TestExtensionScopeRestored(t *testing.T) {
	d, err := Decode([]byte(`<ussd-data xmlns:x="urn:one"><ussd-string/><x:a/><x:b xmlns:x="urn:two"/><x:c/></ussd-data>`))
	require.NoError(t, err)
	require.Equal(t, "urn:two", d.AnyExt[1].XMLName.Space)
	require.Equal(t, "urn:one", d.AnyExt[2].XMLName.Space)
	require.Same(t, &d.AnyExt[0].Namespaces[0], &d.AnyExt[2].Namespaces[0])
	_, err = Encode(d)
	require.NoError(t, err)
	_, err = Decode([]byte(`<ussd-data><ussd-string/><x:a xmlns:x="urn:x"/><x:b/></ussd-data>`))
	require.ErrorContains(t, err, "unbound XML element prefix")
}

func TestExtensionActiveNamespaceScopeAccounting(t *testing.T) {
	// 12 root namespaces, ten <n0:i/> and one <y:j xmlns:y="urn:y"/> must round-trip.
	var b strings.Builder
	b.WriteString("<ussd-data")
	for i := range 12 {
		fmt.Fprintf(&b, ` xmlns:n%d="urn:%d"`, i, i)
	}
	b.WriteString("><ussd-string/>")
	b.WriteString(strings.Repeat("<n0:i/>", 10))
	b.WriteString(`<y:j xmlns:y="urn:y"/></ussd-data>`)
	d, err := Decode([]byte(b.String()))
	require.NoError(t, err)
	encoded, err := Encode(d)
	require.NoError(t, err)
	_, err = Decode(encoded)
	require.NoError(t, err)

	// 129 sibling elements each declaring a local namespace stay well within
	// active scope depth (<= 2) and element cap (256).
	siblings := "<ussd-data><ussd-string/>" + strings.Repeat(`<x:i xmlns:x="urn:x"/>`, maxNamespaces+1) + "</ussd-data>"
	d2, err := Decode([]byte(siblings))
	require.NoError(t, err)
	require.Len(t, d2.AnyExt, maxNamespaces+1)
}

func TestEncodePreservesInheritedUssiExtPrefix(t *testing.T) {
	d, err := Decode([]byte(`<ussd-data xmlns:ussi_ext="urn:old"><ussd-string/><ussi_ext:a/><ussi_ext:b/></ussd-data>`))
	require.NoError(t, err)
	d.AnyExt[0].Attr = append(d.AnyExt[0].Attr, xml.Attr{Name: xml.Name{Space: "urn:new", Local: "k"}, Value: "v"})
	encoded, err := Encode(d)
	require.NoError(t, err)
	round, err := Decode(encoded)
	require.NoError(t, err)
	require.Equal(t, "urn:old", round.AnyExt[0].XMLName.Space)
	require.Equal(t, "urn:old", round.AnyExt[1].XMLName.Space)
	require.Equal(t, "urn:new", round.AnyExt[0].Attr[0].Name.Space)
}

func TestEncodeHoistsCommonBindingsWithLocalExtensionBinding(t *testing.T) {
	var b strings.Builder
	b.WriteString("<ussd-data")
	for i := range maxNamespaces - 1 {
		fmt.Fprintf(&b, ` xmlns:x%d="urn:%d"`, i, i)
	}
	b.WriteString("><ussd-string/>")
	b.WriteString(strings.Repeat("<x0:a/>", maxExtensionElements-1))
	b.WriteString(`<y:b xmlns:y="urn:local"/></ussd-data>`)
	d, err := Decode([]byte(b.String()))
	require.NoError(t, err)
	encoded, err := Encode(d)
	require.NoError(t, err)
	require.LessOrEqual(t, len(encoded), DefaultMaxXMLBytes)
	round, err := Decode(encoded)
	require.NoError(t, err)
	require.Len(t, round.AnyExt, maxExtensionElements)
	require.Equal(t, "urn:local", round.AnyExt[len(round.AnyExt)-1].XMLName.Space)
}
