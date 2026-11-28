package gosip

import (
	"context"
	"testing"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func TestM5BMethodsInfoMessageAndUpdate(t *testing.T) {
	var sent []*sip.Request
	client := testClient(t, func(r *sip.Request) *sip.Response {
		sent = append(sent, r.Clone())
		status := 200
		if r.Method == sip.MESSAGE {
			status = 202
		}
		res := sip.NewResponseFromRequest(r, status, "OK", nil)
		if r.Method == sip.UPDATE {
			res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "refreshed"}})
		}
		return res
	})
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	initial := sip.NewResponseFromRequest(inv, 180, "Ringing", nil)
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: initial}, UA: &DialogUA{Client: client}}
	s.Init()
	_, err := s.SendInfo(context.Background(), "dtmf", "application/dtmf-relay", []byte("1"))
	require.Error(t, err)
	s.ReadRecvInfo([]sip.Header{sip.NewHeader("Recv-Info", "dtmf")})
	_, err = s.SendInfo(context.Background(), "dtmf", "application/dtmf-relay", []byte("1"))
	require.NoError(t, err)
	require.Equal(t, "dtmf", sent[0].InfoPackage().Package.Name)
	require.Equal(t, "Info-Package", sent[0].ContentDisposition().Type)
	require.Nil(t, sent[0].Contact())
	_, err = s.SendMessage(context.Background(), "text/plain", []byte("hello"))
	require.NoError(t, err)
	require.Nil(t, sent[1].Contact())
	_, err = s.Update(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, "refreshed", s.remoteTarget.Host)
}
func TestM5BReadInfoAndUpdate(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	d := Dialog{InviteRequest: inv}
	d.Init()
	registry := &InfoPackageRegistry{}
	require.NoError(t, registry.Register("dtmf"))
	require.Error(t, registry.Register("bad package"))
	d.SetInfoPackages(registry)
	for i, pkg := range []string{"unknown", "dtmf"} {
		req := inv.Clone()
		req.Method = sip.INFO
		req.CSeq().MethodName = sip.INFO
		req.CSeq().SeqNo += uint32(i + 1)
		req.AppendHeader(&sip.InfoPackageHeader{Package: sip.InfoPackage{Name: pkg}})
		tx := siptest.NewServerTxRecorder(req)
		defer tx.Terminate()
		err := d.ReadInfo(req, tx)
		if i == 0 {
			require.Error(t, err)
			require.Equal(t, 469, tx.Result()[0].StatusCode)
			require.Equal(t, "dtmf", tx.Result()[0].RecvInfo().Packages[0].Name)
		} else {
			require.NoError(t, err)
			require.Empty(t, tx.Result())
		}
	}
	req := inv.Clone()
	req.Method = sip.UPDATE
	req.CSeq().MethodName = sip.UPDATE
	req.CSeq().SeqNo += 3
	req.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "new-target"}})
	tx := siptest.NewServerTxRecorder(req)
	defer tx.Terminate()
	require.NoError(t, d.readUpdate(req, tx))
	require.Equal(t, 200, tx.Result()[0].StatusCode)
	require.Equal(t, "new-target", d.remoteTarget.Host)
}
func TestM5BOutOfDialogMessage(t *testing.T) {
	client := testClient(t, func(r *sip.Request) *sip.Response {
		require.Equal(t, sip.MESSAGE, r.Method)
		require.Nil(t, r.Contact())
		require.Equal(t, "text/plain", r.ContentType().Value())
		return sip.NewResponseFromRequest(r, 202, "Accepted", nil)
	})
	res, err := client.SendMessage(context.Background(), sip.Uri{Host: "peer"}, "text/plain", []byte("hello"))
	require.NoError(t, err)
	require.Equal(t, 202, res.StatusCode)
}

func TestM5BInfoMalformedAndReservedHeaders(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	for _, headers := range [][]sip.Header{
		{sip.NewHeader("Info-Package", "bad package")},
		{sip.NewHeader("Info-Package", "one"), sip.NewHeader("Info-Package", "two")},
		{sip.NewHeader("Info-Package", "one"), sip.NewHeader("Content-Disposition", "session")},
	} {
		d := Dialog{InviteRequest: inv}
		d.Init()
		registry := &InfoPackageRegistry{}
		require.NoError(t, registry.Register("one"))
		d.SetInfoPackages(registry)
		req := inv.Clone()
		req.Method = sip.INFO
		req.CSeq().MethodName = sip.INFO
		req.CSeq().SeqNo++
		req.SetBody([]byte("data"))
		for _, h := range headers {
			req.AppendHeader(h)
		}
		tx := siptest.NewServerTxRecorder(req)
		require.Error(t, d.ReadInfo(req, tx))
		require.Equal(t, 400, tx.Result()[0].StatusCode)
		tx.Terminate()
	}
	d := Dialog{InviteRequest: inv}
	d.Init()
	d.ReadRecvInfo([]sip.Header{sip.NewHeader("Recv-Info", "one")})
	req, err := d.infoRequest("one", "text/plain", []byte("data"), []sip.Header{sip.NewHeader("Info-Package", "two"), sip.NewHeader("Content-Disposition", "session")})
	require.NoError(t, err)
	require.Len(t, req.GetHeaders("Info-Package"), 1)
	require.Len(t, req.GetHeaders("Content-Disposition"), 1)
	require.Equal(t, "one", req.InfoPackage().Package.Name)
	_, err = d.infoRequest("one", "bad\r\nInjected: true", nil, nil)
	require.Error(t, err)
}
func TestM5BMethodsUnmatchedCaches(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	inv.Method = sip.UPDATE
	inv.CSeq().MethodName = sip.UPDATE
	for _, read := range []func(*sip.Request, sip.ServerTransaction) error{(&DialogServerCache{}).ReadUpdate, (&DialogClientCache{}).ReadUpdate, (&DialogServerCache{}).ReadInfo, (&DialogClientCache{}).ReadInfo} {
		tx := siptest.NewServerTxRecorder(inv)
		require.Error(t, read(inv, tx))
		require.Equal(t, 481, tx.Result()[0].StatusCode)
		tx.Terminate()
	}
}
func FuzzM5BRecvInfo(f *testing.F) {
	for _, seed := range []string{"dtmf", "one, two", "", "bad\r\nInjected: true", ";"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		d := Dialog{}
		d.ReadRecvInfo([]sip.Header{sip.NewHeader("Recv-Info", value)})
		r := &InfoPackageRegistry{}
		if err := r.Register(value); err == nil {
			require.True(t, r.Supports(value))
			require.NoError(t, r.RecvInfo().Validate())
		}
	})
}

func TestM5BUpdateOfferRequiresAnswer(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	for _, answer := range []bool{false, true} {
		d := Dialog{InviteRequest: inv}
		d.Init()
		req := inv.Clone()
		req.Method = sip.UPDATE
		req.CSeq().MethodName = sip.UPDATE
		req.CSeq().SeqNo++
		req.SetBody([]byte("offer"))
		req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
		req.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "new"}})
		tx := siptest.NewServerTxRecorder(req)
		if answer {
			require.NoError(t, d.readUpdate(req, tx, func(r *sip.Request) (*sip.Response, error) {
				return sip.NewResponseFromRequest(r, 200, "OK", []byte("answer")), nil
			}))
			require.Equal(t, 200, tx.Result()[0].StatusCode)
			require.Equal(t, "new", d.remoteTarget.Host)
		} else {
			require.NoError(t, d.readUpdate(req, tx))
			require.Equal(t, 488, tx.Result()[0].StatusCode)
			require.Nil(t, d.remoteTarget)
		}
		tx.Terminate()
	}
}

func TestM5BClientUpdateAdvertisesLocalContact(t *testing.T) {
	inv, _, _ := createTestInvite(t, "sip:peer@example.com", "udp", "127.0.0.1")
	res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "remote"}})
	s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: res}, UA: &DialogUA{ContactHDR: sip.ContactHeader{Address: sip.Uri{Host: "local"}}}}
	s.Init()
	req := inv.Clone()
	req.Method = sip.UPDATE
	req.CSeq().MethodName = sip.UPDATE
	req.CSeq().SeqNo = 1
	tx := siptest.NewServerTxRecorder(req)
	defer tx.Terminate()
	require.NoError(t, s.ReadUpdate(req, tx))
	require.Equal(t, "local", tx.Result()[0].Contact().Address.Host)
}
