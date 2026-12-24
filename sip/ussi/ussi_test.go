package ussi_test

import (
	"encoding/xml"
	"net/textproto"
	"strings"
	"testing"
	"time"

	gosip "github.com/gomaja/go-sip"
	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/sip/ussi"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func params(key, value string) sip.HeaderParams { p := sip.NewParams(); p.Add(key, value); return p }

func TestXMLRoundTrip(t *testing.T) {
	for _, tc := range []struct{ language, text string }{{"en", "Balance £1 < & >"}, {"ar", "رصيد الحساب 📞"}, {"fr", "Crédit disponible €"}} {
		t.Run(tc.language, func(t *testing.T) {
			pattern := uint8(255)
			input := ussi.USSDData{Language: tc.language, USSDString: tc.text, AlertingPattern: &pattern, AnyExt: []ussi.ExtensionElement{{XMLName: xml.Name{Space: "urn:vendor:test", Local: "extra"}, Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: "<&"}}, InnerXML: `before<child xmlns="urn:nested">value</child>after`}}}
			data, err := ussi.Encode(input)
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(string(data), `<?xml version="1.0" encoding="UTF-8"?>`))
			got, err := ussi.Decode(data)
			require.NoError(t, err)
			require.Equal(t, input.Language, got.Language)
			require.Equal(t, input.USSDString, got.USSDString)
			require.Equal(t, input.AlertingPattern, got.AlertingPattern)
			require.Equal(t, input.AnyExt[0].XMLName, got.AnyExt[0].XMLName)
			require.Equal(t, input.AnyExt[0].Attr, got.AnyExt[0].Attr)
			data2, err := ussi.Encode(got)
			require.NoError(t, err)
			got2, err := ussi.Decode(data2)
			require.NoError(t, err)
			require.Equal(t, got.USSDString, got2.USSDString)
			require.Equal(t, got.AnyExt[0].XMLName, got2.AnyExt[0].XMLName)
		})
	}
	for _, code := range []string{"error-unspecified", "unknown-alphabet", "unexpected-data-value", "ussd-busy", "operation-not-allowed", "ussd-not-supported"} {
		data, err := ussi.Encode(ussi.USSDData{ErrorCode: code})
		require.NoError(t, err)
		require.NotContains(t, string(data), "ussd-string")
		got, err := ussi.Decode(data)
		require.NoError(t, err)
		require.Equal(t, code, got.ErrorCode)
	}
	data, err := ussi.Encode(ussi.USSDData{})
	require.NoError(t, err)
	require.Contains(t, string(data), "<ussd-string></ussd-string>")
	_, err = ussi.Decode(data)
	require.NoError(t, err)
}

func TestXMLRejectsMalformed(t *testing.T) {
	bad := []string{"", `<unknown/>`, `<unknown><ussd-string>x</ussd-string></unknown>`, `<ussd-data/>`, `<ussd-data><language>en</language></ussd-data>`, `<ussd-data><ussd-string>x</ussd-string></ussd-data><extra/>`, `<ussd-data><ussd-string>x</ussd-string></ussd-data>tail`, `<!DOCTYPE ussd-data [<!ENTITY x "boom">]><ussd-data><ussd-string>&x;</ussd-string></ussd-data>`, `<!DOCTYPE ussd-data SYSTEM "file:///etc/passwd"><ussd-data><ussd-string>x</ussd-string></ussd-data>`, `<!ENTITY x "boom"><ussd-data><ussd-string>x</ussd-string></ussd-data>`, `<ussd-data><ussd-string>&unknown;</ussd-string></ussd-data>`, `<ussd-data><ussd-string><nested/></ussd-string></ussd-data>`, `<ussd-data><ussd-string>x</ussd-string><ussd-string>y</ussd-string></ussd-data>`, `<ussd-data><ussd-string>x</ussd-string><unknown/></ussd-data>`, `<ussd-data><error-code>unknown</error-code></ussd-data>`, `<ussd-data><ussd-string/><alerting-pattern>256</alerting-pattern></ussd-data>`, `<ussd-data><ussd-string/><alerting-pattern>-1</alerting-pattern></ussd-data>`, `<ussd-data><ussd-string/><alerting-pattern>abc</alerting-pattern></ussd-data>`, `<ussd-data><ussd-string/><x:e xmlns:x="urn:test"><?bad value?></x:e></ussd-data>`, `<ussd-data><ussd-string/></ussd-data><?bad value?>`, `<ussd-data attr="x"><ussd-string/></ussd-data>`}
	bad = append(bad, string([]byte{'<', 0xff, '>'}))
	for _, s := range bad {
		_, err := ussi.Decode([]byte(s))
		require.Error(t, err, "accepted %q", s)
	}
	data, err := ussi.Encode(ussi.USSDData{USSDString: "ok"})
	require.NoError(t, err)
	_, err = ussi.Decode(data, ussi.WithMaxXMLBytes(len(data)))
	require.NoError(t, err)
	_, err = ussi.Decode(data, ussi.WithMaxXMLBytes(len(data)-1))
	require.Error(t, err)
	_, err = ussi.Decode(data, ussi.WithMaxXMLBytes(0))
	require.Error(t, err)
	_, err = ussi.Decode([]byte(strings.Repeat("x", ussi.DefaultMaxXMLBytes+1)))
	require.Error(t, err)
	_, err = ussi.Encode(ussi.USSDData{USSDString: strings.Repeat("x", ussi.DefaultMaxXMLBytes)})
	require.Error(t, err)
	_, err = ussi.Encode(ussi.USSDData{USSDString: string([]byte{0xff})})
	require.Error(t, err)
	_, err = ussi.Encode(ussi.USSDData{AnyExt: []ussi.ExtensionElement{{XMLName: xml.Name{Local: "extra"}}}})
	require.Error(t, err)
	_, err = ussi.Encode(ussi.USSDData{AnyExt: []ussi.ExtensionElement{{XMLName: xml.Name{Space: "urn:test", Local: "extra"}, InnerXML: `</extra><injected/>`}}})
	require.Error(t, err)
}

func TestMessageIntegration(t *testing.T) {
	uri := sip.Uri{Scheme: "sip", User: "gateway", Host: "example.com"}
	d := ussi.USSDData{Language: "en", USSDString: "*123#"}
	req, err := ussi.NewInviteRequest(uri, d, sip.NewHeader("Content-Type", "text/plain"), sip.NewHeader("Content-Disposition", "session"))
	require.NoError(t, err)
	require.Len(t, req.GetHeaders("Content-Type"), 1)
	require.Len(t, req.GetHeaders("Content-Disposition"), 1)
	require.Equal(t, "render", req.ContentDisposition().Type)
	require.Equal(t, "required", req.ContentDisposition().Handling)
	require.Contains(t, req.GetHeader("Accept-Contact").Value(), ussi.ICSIRef)
	require.NotNil(t, req.RecvInfo())
	require.Equal(t, "g.3gpp.ussd", req.RecvInfo().Value())
	require.Equal(t, ussi.ContentType+", application/sdp, multipart/mixed", req.GetHeader("Accept").Value())
	got, found, err := ussi.Extract(req)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, d, got)
	body := req.Body()
	multipart := &sip.MultipartBody{MediaType: "multipart/mixed", Parts: []sip.MIMEPart{{Headers: textproto.MIMEHeader{"Content-Type": {"application/sdp"}}, Body: []byte("v=0\r\n")}, {Headers: textproto.MIMEHeader{"Content-Type": {ussi.ContentType}}, Body: body}}}
	ct, b, err := sip.MarshalMultipart(multipart)
	require.NoError(t, err)
	require.True(t, req.RemoveHeader("Content-Type"))
	req.AppendHeader(sip.NewHeader("Content-Type", ct))
	req.SetBody(b)
	got, found, err = ussi.Extract(req)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, d, got)
	multipart.Parts = append(multipart.Parts, multipart.Parts[1])
	ct, b, err = sip.MarshalMultipart(multipart)
	require.NoError(t, err)
	req.ReplaceHeader(sip.NewHeader("Content-Type", ct))
	req.SetBody(b)
	_, _, err = ussi.Extract(req)
	require.Error(t, err)
	req.ReplaceHeader(sip.NewHeader("Content-Type", "text/plain"))
	_, found, err = ussi.Extract(req)
	require.NoError(t, err)
	require.False(t, found)
	req.ReplaceHeader(sip.NewHeader("Content-Type", "multipart/mixed; boundary=x"))
	req.SetBody([]byte("broken"))
	_, _, err = ussi.Extract(req)
	require.Error(t, err)
	req.ReplaceHeader(sip.NewHeader("Content-Type", ussi.ContentType))
	req.SetBody([]byte("broken"))
	_, found, err = ussi.Extract(req)
	require.Error(t, err)
	require.True(t, found)
	req.AppendHeader(sip.NewHeader("Content-Type", ussi.ContentType))
	_, _, err = ussi.Extract(req)
	require.Error(t, err)
	bye, err := ussi.NewByeRequest(uri, nil)
	require.NoError(t, err)
	require.Empty(t, bye.Body())
	require.Empty(t, bye.GetHeaders("Content-Type"))
	_, err = ussi.NewInfoRequest(uri, d, nil)
	require.Error(t, err)
	require.Error(t, ussi.Attach(nil, d))
	var nilReq *sip.Request
	require.Error(t, ussi.Attach(nilReq, d))
	_, _, err = ussi.Extract(nilReq)
	require.Error(t, err)
}

func TestPackageHeaders(t *testing.T) {
	uri := sip.Uri{Scheme: "sip", Host: "example.com"}
	d := ussi.USSDData{USSDString: "*123#"}
	invite, err := ussi.NewInviteRequest(uri, d, sip.NewHeader("Recv-Info", "other, g.3gpp.ussd"), sip.NewHeader("Accept", "*/*"))
	require.NoError(t, err)
	require.Len(t, invite.GetHeaders("Recv-Info"), 1)
	require.Equal(t, "other, g.3gpp.ussd", invite.GetHeader("Recv-Info").Value())
	require.Len(t, invite.GetHeaders("Accept"), 1)
	require.Equal(t, "*/*", invite.GetHeader("Accept").Value())

	info, err := ussi.NewInfoRequest(uri, d, sip.NewHeader("Info-Package", "other"), sip.NewHeader("Info-Package", "duplicate"))
	require.NoError(t, err)
	require.NoError(t, ussi.Attach(info, d))
	msg, err := sip.ParseMessage([]byte(info.String()))
	require.NoError(t, err)
	req := msg.(*sip.Request)
	require.Len(t, req.GetHeaders("Info-Package"), 1)
	require.Equal(t, "g.3gpp.ussd", req.InfoPackage().Package.Name)
	require.Equal(t, "Info-Package", req.ContentDisposition().Type)
}

// Both originating roles exercise the actual UAS dialog and transaction recorder
// without opening a socket. Direction changes only which peer starts the dialog.
func TestDialogFlows(t *testing.T) {
	for _, origin := range []string{"ue", "network"} {
		t.Run(origin, func(t *testing.T) {
			peer := sip.Uri{Scheme: "sip", User: "receiver", Host: "example.com"}
			from := &sip.FromHeader{Address: sip.Uri{Scheme: "sip", User: origin, Host: "example.com"}, Params: params("tag", "origin-tag")}
			to := &sip.ToHeader{Address: peer, Params: sip.NewParams()}
			callID := sip.CallIDHeader("ussi-" + origin)
			invite, err := ussi.NewInviteRequest(peer, ussi.USSDData{Language: "en", USSDString: "*123#"}, &sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "UDP", Host: "127.0.0.1", Port: 5060, Params: params("branch", sip.GenerateBranch())}, from, to, &callID, &sip.CSeqHeader{SeqNo: 1, MethodName: sip.INVITE}, &sip.ContactHeader{Address: from.Address})
			require.NoError(t, err)
			inviteTx := siptest.NewServerTxRecorder(invite)
			defer inviteTx.Terminate()
			ua, err := gosip.NewUA()
			require.NoError(t, err)
			defer func() { require.NoError(t, ua.Close()) }()
			client, err := gosip.NewClient(ua)
			require.NoError(t, err)
			registry := &gosip.InfoPackageRegistry{}
			require.NoError(t, registry.Register("g.3gpp.ussd"))
			dua := &gosip.DialogUA{Client: client, ContactHDR: sip.ContactHeader{Address: peer}, InfoPackages: registry}
			session, err := dua.ReadInvite(invite, inviteTx)
			require.NoError(t, err)
			defer func() { require.NoError(t, session.Close()) }()
			res := sip.NewResponseFromRequest(session.InviteRequest, 200, "OK", nil)
			done := make(chan error, 1)
			go func() { done <- session.WriteResponse(res) }()
			deadline := time.After(time.Second)
			ticker := time.NewTicker(time.Millisecond)
			defer ticker.Stop()
		waitResponse:
			for {
				select {
				case <-deadline:
					t.Fatal("INVITE response timeout")
				case <-ticker.C:
					if len(inviteTx.Result()) > 0 {
						break waitResponse
					}
				}
			}
			ack := session.InviteRequest.Clone()
			ack.Method = sip.ACK
			ack.CSeq().MethodName = sip.ACK
			ack.SetBody(nil)
			require.NoError(t, session.ReadAck(ack, nil))
			require.NoError(t, <-done)
			require.Equal(t, sip.DialogStateConfirmed, session.LoadState())
			info, err := ussi.NewInfoRequest(peer, ussi.USSDData{Language: "ar", USSDString: "الرصيد"}, session.InviteRequest.CloneHeaders()...)
			require.NoError(t, err)
			info.CSeq().SeqNo = 2
			info.CSeq().MethodName = sip.INFO
			info.Via().Params.Add("branch", sip.GenerateBranch())
			infoTx := siptest.NewServerTxRecorder(info)
			defer infoTx.Terminate()
			require.NoError(t, session.ReadInfo(info, infoTx))
			got, found, err := ussi.Extract(info)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, "الرصيد", got.USSDString)
			require.NoError(t, infoTx.Respond(sip.NewResponseFromRequest(info, 200, "OK", nil)))
			require.Equal(t, 200, infoTx.Result()[0].StatusCode)
			final := ussi.USSDData{ErrorCode: "error-unspecified"}
			bye, err := ussi.NewByeRequest(peer, &final, session.InviteRequest.CloneHeaders()...)
			require.NoError(t, err)
			bye.CSeq().SeqNo = 3
			bye.CSeq().MethodName = sip.BYE
			bye.Via().Params.Add("branch", sip.GenerateBranch())
			byeTx := siptest.NewServerTxRecorder(bye)
			defer byeTx.Terminate()
			require.NoError(t, session.ReadBye(bye, byeTx))
			require.Equal(t, 200, byeTx.Result()[0].StatusCode)
			require.Equal(t, sip.DialogStateEnded, session.LoadState())
		})
	}
}

func TestStrictXMLAndExtensionNamespaces(t *testing.T) {
	for _, v := range []string{"\x00", "\uFFFF", "\u0001"} {
		_, err := ussi.Encode(ussi.USSDData{USSDString: v})
		require.Error(t, err)
	}
	for _, bad := range []string{
		`<?xml foo?><ussd-data><ussd-string/></ussd-data>`,
		`<?xml version="1.0"?><?xml version="1.0"?><ussd-data><ussd-string/></ussd-data>`,
		` <?xml version="1.0"?><ussd-data><ussd-string/></ussd-data>`,
		`<?xml version="1.1"?><ussd-data><ussd-string/></ussd-data>`,
		`<ussd-data xmlns:x="a" xmlns:x="b"><ussd-string/></ussd-data>`,
		`<ussd-data><ussd-string/><x:e/></ussd-data>`,
		`<ussd-data><ussd-string/><x:e xmlns:x="urn:x" id="a" id="b"/></ussd-data>`,
		`<ussd-data><ussd-string/><x:e xmlns:x="urn:x" xmlns:y="urn:x" x:id="a" y:id="b"/></ussd-data>`,
		`<ussd-data><ussd-string/><x:e xmlns:x="urn:x" a:id="a"/></ussd-data>`,
	} {
		_, err := ussi.Decode([]byte(bad))
		require.Error(t, err, bad)
	}
	input := []byte(`<ussd-data xmlns:q="urn:q"><ussd-string>ok</ussd-string><x:e xmlns:x="urn:x" type="q:T"><plain/><q:nested/>mixed</x:e></ussd-data>`)
	d, err := ussi.Decode(input)
	require.NoError(t, err)
	var previous []byte
	for range 5 {
		encoded, err := ussi.Encode(d)
		require.NoError(t, err)
		if previous != nil {
			require.Equal(t, string(previous), string(encoded))
		}
		decoder := xml.NewDecoder(strings.NewReader(string(encoded)))
		foundPlain, foundQ := false, false
		for {
			tok, err := decoder.Token()
			if err != nil {
				break
			}
			if start, ok := tok.(xml.StartElement); ok {
				if start.Name.Local == "plain" {
					require.Empty(t, start.Name.Space)
					foundPlain = true
				}
				if start.Name.Local == "e" {
					for _, a := range start.Attr {
						if a.Name.Space == "xmlns" && a.Name.Local == "q" && a.Value == "urn:q" {
							foundQ = true
						}
					}
				}
			}
		}
		require.True(t, foundPlain)
		require.True(t, foundQ)
		previous = encoded
		d, err = ussi.Decode(encoded)
		require.NoError(t, err)
	}
	deep := `<ussd-data><ussd-string/><x:e xmlns:x="urn:x">` + strings.Repeat(`<x:n>`, 70) + strings.Repeat(`</x:n>`, 70) + `</x:e></ussd-data>`
	_, err = ussi.Decode([]byte(deep))
	require.Error(t, err)
	req, err := ussi.NewInviteRequest(sip.Uri{Host: "example.com"}, ussi.USSDData{USSDString: "x"})
	require.NoError(t, err)
	req.AppendHeader(sip.NewHeader("Content-Transfer-Encoding", "base64"))
	_, _, err = ussi.Extract(req)
	require.Error(t, err)
}

func TestExtensionAttributeNamespaceCollision(t *testing.T) {
	for _, uri := range []string{"urn:q", "http://example.com/foo"} {
		input := `<ussd-data><ussd-string/><e xmlns="urn:x" xmlns:_="urn:wrong" xmlns:foo="urn:other" xmlns:q="` + uri + `" q:id="value"/></ussd-data>`
		d, err := ussi.Decode([]byte(input))
		require.NoError(t, err)
		b, err := ussi.Encode(d)
		require.NoError(t, err)
		got, err := ussi.Decode(b)
		require.NoError(t, err)
		require.Equal(t, xml.Name{Space: uri, Local: "id"}, got.AnyExt[0].Attr[0].Name)
		require.Equal(t, "value", got.AnyExt[0].Attr[0].Value)
	}
}
