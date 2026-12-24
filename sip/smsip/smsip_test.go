package smsip

import (
	"bytes"
	"net/textproto"
	"reflect"
	"testing"

	"github.com/gomaja/go-sip/sip"
)

func TestMTIWireVectors(t *testing.T) {
	diagnostic := uint8(0)
	tests := []struct {
		r    RPDU
		wire []byte
	}{
		{RPDU{MTI: MTIRPDataMO, MessageRef: 7, Destination: &RPAddress{TON: 1, NPI: 1, Digits: "123"}, UserData: []byte{0, 0, 0xff}}, []byte{0, 7, 0, 3, 0x91, 0x21, 0xf3, 3, 0, 0, 0xff}},
		{RPDU{MTI: MTIRPDataMT, MessageRef: 7, Originator: &RPAddress{TON: 1, NPI: 1, Digits: "1234"}, UserData: []byte{0}}, []byte{1, 7, 3, 0x91, 0x21, 0x43, 0, 1, 0}},
		{RPDU{MTI: MTIRPAckMO, MessageRef: 7}, []byte{2, 7}},
		{RPDU{MTI: MTIRPAckMT, MessageRef: 7, UserData: []byte{0}}, []byte{3, 7, 0x41, 1, 0}},
		{RPDU{MTI: MTIRPErrorMO, MessageRef: 7, Cause: &RPCause{CauseValue: 22}}, []byte{4, 7, 1, 22}},
		{RPDU{MTI: MTIRPErrorMT, MessageRef: 7, Cause: &RPCause{CauseValue: 111, Diagnostic: &diagnostic}, UserData: []byte{0, 0}}, []byte{5, 7, 2, 111, 0, 0x41, 2, 0, 0}},
		{RPDU{MTI: MTIRPSMMA, MessageRef: 7}, []byte{6, 7}},
	}
	for _, tt := range tests {
		t.Run(string(rune('0'+tt.r.MTI)), func(t *testing.T) {
			got, err := tt.r.Marshal()
			if err != nil || !bytes.Equal(got, tt.wire) {
				t.Fatalf("Marshal=%x,%v; want %x", got, err, tt.wire)
			}
			decoded, err := Unmarshal(tt.wire)
			if err != nil || !reflect.DeepEqual(decoded, tt.r) {
				t.Fatalf("Unmarshal=%+v,%v", decoded, err)
			}
			for n := 0; n < len(tt.wire); n++ {
				// Optional user data may be absent, producing a valid shorter ACK/ERROR.
				if (tt.r.MTI == MTIRPAckMT && n == 2) || (tt.r.MTI == MTIRPErrorMT && n == 5) {
					continue
				}
				if _, err := Unmarshal(tt.wire[:n]); err == nil {
					t.Fatalf("accepted truncation %x", tt.wire[:n])
				}
			}
			if _, err := Unmarshal(append(bytes.Clone(tt.wire), 0)); err == nil {
				t.Fatal("accepted trailing garbage")
			}
		})
	}
}

func TestAddressBCD(t *testing.T) {
	for _, digits := range []string{"", "1", "12", "123", "0123456789*#abc", "01234567890123456789"} {
		a := RPAddress{TON: 1, NPI: 1, Digits: digits}
		wire, err := a.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		got, err := UnmarshalRPAddress(wire)
		if err != nil || !reflect.DeepEqual(got, &a) {
			t.Fatalf("%q: %+v %v", digits, got, err)
		}
	}
	a := RPAddress{TON: 1, NPI: 1, Digits: "*#abc"}
	wire, err := a.Marshal()
	if err != nil || !bytes.Equal(wire, []byte{0x91, 0xba, 0xdc, 0xfe}) {
		t.Fatalf("special digits=%x %v", wire, err)
	}
	for _, a := range []RPAddress{{TON: 8}, {NPI: 16}, {Digits: "+1"}, {Digits: "D"}, {Digits: "012345678901234567890"}} {
		if _, err := a.Marshal(); err == nil {
			t.Fatalf("accepted %+v", a)
		}
	}
	for _, wire := range [][]byte{{0x11}, {0x91, 0xff}, {0x91, 0xf1, 0x12}, {0x91, 0x1f}, bytes.Repeat([]byte{0x91}, 12)} {
		if _, err := UnmarshalRPAddress(wire); err == nil {
			t.Fatalf("accepted %x", wire)
		}
	}
	if got, err := UnmarshalRPAddress(nil); got != nil || err != nil {
		t.Fatalf("absent=%v %v", got, err)
	}
}

func TestRPDUValidation(t *testing.T) {
	for _, wire := range [][]byte{
		{}, {0}, {7, 0}, {0x80, 0}, {0, 0, 0, 0, 0}, {0, 0, 12, 0}, {0, 0, 0, 0, 233},
		{2, 0, 0x42, 1, 0}, {2, 0, 0x41, 0}, {2, 0, 0x41, 233}, {4, 0, 0}, {4, 0, 3, 1, 2, 3}, {4, 0, 1, 0x80}, {6, 0, 0x41, 1, 0},
	} {
		if _, err := Unmarshal(wire); err == nil {
			t.Fatalf("accepted %x", wire)
		}
	}
	for _, r := range []RPDU{
		{MTI: 7}, {MTI: MTIRPDataMO}, {MTI: MTIRPAckMO, Cause: &RPCause{}},
		{MTI: MTIRPErrorMO}, {MTI: MTIRPErrorMO, Cause: &RPCause{CauseValue: 128}},
		{MTI: MTIRPSMMA, UserData: []byte{0}}, {MTI: MTIRPAckMO, Originator: &RPAddress{}},
		{MTI: MTIRPDataMO, UserData: make([]byte, 233)},
	} {
		if _, err := r.Marshal(); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
	for _, mti := range []uint8{MTIRPDataMO, MTIRPAckMT, MTIRPErrorMO} {
		r := RPDU{MTI: mti, UserData: make([]byte, 232)}
		if mti == MTIRPErrorMO {
			r.Cause = &RPCause{CauseValue: 1}
		}
		wire, err := r.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unmarshal(wire)
		if err != nil || len(got.UserData) != 232 {
			t.Fatalf("max boundary: %+v %v", got, err)
		}
		got.UserData[0] = 1
		if wire[len(wire)-232] != 0 {
			t.Fatal("decoder borrowed input")
		}
	}
}

func TestSIPMessageFlows(t *testing.T) {
	uri := sip.Uri{Scheme: "sip", User: "sms", Host: "example.test"}
	for _, mti := range []uint8{MTIRPDataMO, MTIRPDataMT, MTIRPSMMA} {
		r := RPDU{MTI: mti, MessageRef: 42}
		if mti != MTIRPSMMA {
			r.UserData = []byte{0, 0, 1, 0}
		}
		callID := sip.CallIDHeader("sms-flow@example.test")
		var req *sip.Request
		var err error
		if mti == MTIRPDataMT {
			req, err = NewDeliveryMessage(uri, r, &callID)
		} else {
			req, err = NewSubmitMessage(uri, r, &callID)
		}
		if err != nil {
			t.Fatal(err)
		}
		if req.Method != sip.MESSAGE {
			t.Fatal("wrong method")
		}
		got, ok, err := Extract(req)
		if err != nil || !ok || !reflect.DeepEqual(got, r) {
			t.Fatalf("extract %+v %v %v", got, ok, err)
		}
		want := "*;+g.3gpp.smsip"
		if mti == MTIRPDataMT {
			want += ";require;explicit"
		}
		checkRouting(t, req, want, "no-fork")
		accepted := NewAcceptedResponse(req)
		if accepted.StatusCode != 202 || accepted.CallID() == nil || *accepted.CallID() != callID {
			t.Fatal("bad acceptance response")
		}
		for _, reportMTI := range []uint8{MTIRPAckMO, MTIRPAckMT, MTIRPErrorMO, MTIRPErrorMT} {
			report := RPDU{MTI: reportMTI, MessageRef: 42}
			if reportMTI >= MTIRPErrorMO {
				report.Cause = &RPCause{CauseValue: CauseMemoryCapacityExceeded}
			}
			response, err := NewReportMessage(uri, string(callID), report)
			if err != nil {
				t.Fatal(err)
			}
			if response.GetHeader("In-Reply-To").Value() != string(callID) {
				t.Fatal("missing correlation")
			}
			if reportMTI == MTIRPAckMT || reportMTI == MTIRPErrorMT {
				checkRouting(t, response, "*;+g.3gpp.smsip;require;explicit", "fork")
			} else if response.GetHeader("Request-Disposition") != nil || response.GetHeader("Accept-Contact") != nil {
				t.Fatal("gateway routing added to UE delivery report")
			}
			got, ok, err := Extract(response)
			if err != nil || !ok || !reflect.DeepEqual(got, report) {
				t.Fatalf("report %+v %v %v", got, ok, err)
			}
			if NewAcceptedResponse(response).StatusCode != 202 {
				t.Fatal("report not accepted")
			}
		}
	}
}

func checkRouting(t *testing.T, req *sip.Request, contact, disposition string) {
	t.Helper()
	for name, want := range map[string]string{"Accept-Contact": contact, "Request-Disposition": disposition} {
		got := req.GetHeaders(name)
		if len(got) != 1 || got[0].Value() != want {
			t.Fatalf("%s = %v, want %q", name, got, want)
		}
	}
}

func TestReportExplicitRouting(t *testing.T) {
	req, err := NewReportMessage(sip.Uri{Host: "example.test"}, "call", RPDU{MTI: MTIRPAckMT},
		sip.NewHeader("Request-Disposition", "fork, parallel"), sip.NewHeader("Accept-Contact", "*;+g.3gpp.smsip;explicit;require"))
	if err != nil {
		t.Fatal(err)
	}
	checkRouting(t, req, "*;+g.3gpp.smsip;explicit;require", "fork, parallel")
}

func TestMIMEExtraction(t *testing.T) {
	r := RPDU{MTI: MTIRPAckMT, MessageRef: 5, UserData: []byte{0, 0, 1}}
	wire, err := r.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tree := &sip.MultipartBody{MediaType: "multipart/mixed", Parts: []sip.MIMEPart{
		{Headers: textproto.MIMEHeader{"Content-Type": []string{"application/sdp"}}, Body: []byte("v=0\r\n")},
		{Headers: textproto.MIMEHeader{"Content-Type": []string{ContentType}}, Body: wire},
	}}
	ct, body, err := sip.MarshalMultipart(tree)
	if err != nil {
		t.Fatal(err)
	}
	req := sip.NewRequest(sip.MESSAGE, sip.Uri{Host: "example.test"})
	req.AppendHeader(sip.NewHeader("Content-Type", ct))
	req.SetBody(body)
	got, ok, err := Extract(req)
	if err != nil || !ok || !reflect.DeepEqual(got, r) {
		t.Fatalf("multipart=%+v %v %v", got, ok, err)
	}
	if err = Attach(req, r); err != nil {
		t.Fatal(err)
	}
	if len(req.GetHeaders("Content-Type")) != 1 {
		t.Fatal("duplicate media type")
	}
	tree.Parts = append(tree.Parts, tree.Parts[1])
	ct, body, err = sip.MarshalMultipart(tree)
	if err != nil {
		t.Fatal(err)
	}
	req.RemoveHeader("Content-Type")
	req.AppendHeader(sip.NewHeader("Content-Type", ct))
	req.SetBody(body)
	if _, ok, err := Extract(req); !ok || err == nil {
		t.Fatal("accepted duplicate SMS parts")
	}
}

func TestMessageErrors(t *testing.T) {
	uri := sip.Uri{Host: "example.test"}
	r := RPDU{MTI: MTIRPAckMO}
	var req *sip.Request
	if err := Attach(req, r); err == nil {
		t.Fatal("nil attach")
	}
	if _, _, err := Extract(req); err == nil {
		t.Fatal("nil extract")
	}
	if NewAcceptedResponse(nil) != nil {
		t.Fatal("nil response")
	}
	for _, id := range []string{"", "a\r\nx: y", "a,b", "a b", "@a", "a@", "a@b@c", "a;b", "é"} {
		if _, err := NewReportMessage(uri, id, r); err == nil {
			t.Fatalf("accepted ID %q", id)
		}
	}
	if _, err := NewSubmitMessage(uri, r); err == nil {
		t.Fatal("ack submitted")
	}
	if _, err := NewDeliveryMessage(uri, r); err == nil {
		t.Fatal("ack delivered")
	}
	if _, err := NewReportMessage(uri, "id", RPDU{MTI: MTIRPSMMA}); err == nil {
		t.Fatal("smma report")
	}
	req = sip.NewRequest(sip.MESSAGE, uri)
	if _, ok, err := Extract(req); ok || err != nil {
		t.Fatal("absent content type")
	}
	req.AppendHeader(sip.NewHeader("Content-Type", ContentType))
	req.SetBody([]byte{0})
	if _, ok, err := Extract(req); !ok || err == nil {
		t.Fatal("bad payload")
	}
	req.AppendHeader(sip.NewHeader("Content-Type", ContentType))
	if _, _, err := Extract(req); err == nil {
		t.Fatal("duplicate Content-Type")
	}
}

func TestCallIDWordGrammar(t *testing.T) {
	const id = "abc-.!%*_+`'~()<>:\\\"/[]?{}@host"
	if _, err := NewReportMessage(sip.Uri{Host: "example.test"}, id, RPDU{MTI: MTIRPAckMT}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []byte{0, 9, 10, 13, 31, 32, 127, 128, 255} {
		if validCallID("a" + string([]byte{c}) + "b") {
			t.Fatalf("accepted byte %x", c)
		}
	}
}

func TestExtractionMediaVariants(t *testing.T) {
	uri := sip.Uri{Host: "example.test"}
	for _, tt := range []struct {
		ct             string
		body           []byte
		found, wantErr bool
	}{
		{"application/sdp", []byte("v=0"), false, false},
		{"APPLICATION/VND.3GPP.SMS;version=1", []byte{2, 0}, true, false},
		{"multipart/mixed", []byte("invalid"), false, true},
		{"application/vnd.3gpp.sms;bad=\"", nil, false, true},
	} {
		req := sip.NewRequest(sip.MESSAGE, uri)
		req.AppendHeader(sip.NewHeader("Content-Type", tt.ct))
		req.SetBody(tt.body)
		_, ok, err := Extract(req)
		if ok != tt.found || (err != nil) != tt.wantErr {
			t.Fatalf("%q: found %v err %v", tt.ct, ok, err)
		}
	}
	for _, encoding := range []string{"binary", "8bit", "base64"} {
		tree := &sip.MultipartBody{Parts: []sip.MIMEPart{{Headers: textproto.MIMEHeader{"Content-Type": []string{ContentType}, "Content-Transfer-Encoding": []string{encoding}}, Body: []byte{2, 7}}}}
		nested := &sip.MultipartBody{Parts: []sip.MIMEPart{{Multipart: tree}}}
		ct, body, err := sip.MarshalMultipart(nested)
		if err != nil {
			t.Fatal(err)
		}
		req := sip.NewRequest(sip.MESSAGE, uri)
		req.AppendHeader(sip.NewHeader("Content-Type", ct))
		req.SetBody(body)
		_, _, err = Extract(req)
		if (err != nil) != (encoding == "base64") {
			t.Fatalf("%s: %v", encoding, err)
		}
	}
	tree := &sip.MultipartBody{Parts: []sip.MIMEPart{{Body: []byte("no media")}, {Headers: textproto.MIMEHeader{"Content-Type": []string{"application/sdp"}}, Body: []byte("v=0")}}}
	ct, body, err := sip.MarshalMultipart(tree)
	if err != nil {
		t.Fatal(err)
	}
	req := sip.NewRequest(sip.MESSAGE, uri)
	req.AppendHeader(sip.NewHeader("Content-Type", ct))
	req.SetBody(body)
	if _, ok, err := Extract(req); ok || err != nil {
		t.Fatalf("unrelated multipart: %v %v", ok, err)
	}
	res := sip.NewResponse(200, "OK")
	res.AppendHeader(sip.NewHeader("Content-Type", "old"))
	res.AppendHeader(sip.NewHeader("Content-Type", "old2"))
	if err := Attach(res, RPDU{MTI: MTIRPAckMO}); err != nil {
		t.Fatal(err)
	}
	if len(res.GetHeaders("Content-Type")) != 1 {
		t.Fatal("response content type not replaced")
	}
	if _, ok, err := Extract(res); !ok || err != nil {
		t.Fatalf("response: %v %v", ok, err)
	}
	res.AppendHeader(sip.NewHeader("Content-Transfer-Encoding", "base64"))
	if err := Attach(res, RPDU{MTI: MTIRPAckMO}); err != nil {
		t.Fatal(err)
	}
	if len(res.GetHeaders("Content-Transfer-Encoding")) != 0 {
		t.Fatal("stale transfer encoding")
	}
	prior := res.Body()
	if err := Attach(res, RPDU{MTI: 255}); err == nil || !bytes.Equal(prior, res.Body()) {
		t.Fatal("invalid attachment changed body")
	}
}

func TestDirectTransferEncoding(t *testing.T) {
	for _, enc := range []string{"", "binary", "BINARY", "8bit", "base64", "quoted-printable", "7bit"} {
		req := sip.NewRequest(sip.MESSAGE, sip.Uri{Host: "example.test"})
		if err := Attach(req, RPDU{MTI: MTIRPAckMO}); err != nil {
			t.Fatal(err)
		}
		if enc != "" {
			req.AppendHeader(sip.NewHeader("Content-Transfer-Encoding", enc))
		}
		_, ok, err := Extract(req)
		good := enc == "" || enc == "binary" || enc == "BINARY" || enc == "8bit"
		if !ok || (err == nil) != good {
			t.Fatalf("%q: %v %v", enc, ok, err)
		}
		req.AppendHeader(sip.NewHeader("Content-Transfer-Encoding", "binary"))
		req.AppendHeader(sip.NewHeader("Content-Transfer-Encoding", "binary"))
		if _, ok, err := Extract(req); !ok || err == nil {
			t.Fatal("accepted duplicate transfer encoding")
		}
	}
}
