package gosip

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type failingEntropyReader struct{ err error }

func (r failingEntropyReader) Read([]byte) (int, error) { return 0, r.err }

type requestFailure struct{ err error }

func (r requestFailure) Request(context.Context, *sip.Request) (sip.ClientTransaction, error) {
	return nil, r.err
}

func TestClientBuildErrorsPropagate(t *testing.T) {
	entropyErr := errors.New("entropy unavailable")
	sentErr := errors.New("request reached transport")
	uuid.SetRand(failingEntropyReader{entropyErr})
	defer uuid.SetRand(rand.Reader)
	c := &Client{UserAgent: &UserAgent{name: "test", hostname: "localhost"}, TxRequester: requestFailure{sentErr}}
	for _, method := range []string{"TransactionRequest", "newTransaction", "WriteRequest"} {
		t.Run(method, func(t *testing.T) {
			req := sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "localhost"})
			var err error
			switch method {
			case "TransactionRequest":
				_, err = c.TransactionRequest(context.Background(), req)
			case "newTransaction":
				_, err = c.newTransaction(context.Background(), req, nil)
			case "WriteRequest":
				err = c.WriteRequest(req)
			}
			require.ErrorIs(t, err, entropyErr)
		})
	}
}

func TestDialogDefaultContactIsOwned(t *testing.T) {
	contact := sip.ContactHeader{Address: sip.Uri{Host: "original", Port: 5060}, Params: sip.HeaderParams{{K: "shared", V: "original"}}}
	sentinel := errors.New("stop before network")
	ua := &DialogUA{Client: &Client{UserAgent: &UserAgent{name: "test", hostname: "localhost"}, TxRequester: requestFailure{sentinel}}, ContactHDR: contact}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			req := sip.NewRequest(sip.INVITE, sip.Uri{Host: "localhost"})
			_, err := ua.WriteInvite(context.Background(), req)
			if !errors.Is(err, sentinel) {
				t.Errorf("WriteInvite: %v", err)
				return
			}
			if req.Contact() == &ua.ContactHDR {
				t.Error("outbound INVITE aliases default contact")
				return
			}
			req.Contact().Address.Host = "changed"
			req.Contact().Params.Add("shared", "changed")

			tx := sip.NewServerTx("test", req, nil, slog.Default())
			tx.Terminate()
			session := &DialogServerSession{ua: ua, inviteTx: tx}
			res := sip.NewResponseFromRequest(req, 180, "Ringing", nil)
			if err := session.WriteResponse(res); !errors.Is(err, sip.ErrTransactionTerminated) {
				t.Errorf("WriteResponse: %v", err)
			}
			if res.Contact() == &ua.ContactHDR {
				t.Error("outbound response aliases default contact")
				return
			}
			res.Contact().Address.Host = "changed"
			res.Contact().Params.Add("shared", "changed")
		})
	}
	wg.Wait()
	require.Equal(t, "original", ua.ContactHDR.Address.Host)
	require.Equal(t, "original", ua.ContactHDR.Params.GetOr("shared", ""))
}

type uaTraceCounter struct{ writes atomic.Int32 }

func (*uaTraceCounter) SIPTraceRead(string, string, string, []byte)    {}
func (c *uaTraceCounter) SIPTraceWrite(string, string, string, []byte) { c.writes.Add(1) }

type uaTracePacketConn struct{ net.PacketConn }

func (uaTracePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060}
}
func (uaTracePacketConn) ReadFrom([]byte) (int, net.Addr, error)    { return 0, nil, net.ErrClosed }
func (uaTracePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
func (uaTracePacketConn) Close() error                              { return nil }

func TestUserAgentTracerIsScoped(t *testing.T) {
	enabled := sip.SIPDebug.Load()
	sip.SIPDebug.Store(false)
	defer sip.SIPDebug.Store(enabled)
	tracers := []*uaTraceCounter{{}, {}}
	for i, tracer := range tracers {
		options := []UserAgentOption{WithUserAgentTracer(tracer), WithUserAgentTransportLayerOptions(sip.WithTransportLayerConnectionReuse(true))}
		if i == 1 {
			options[0], options[1] = options[1], options[0]
		}
		ua, err := NewUA(options...)
		require.NoError(t, err)
		tp := ua.TransportLayer()
		err = tp.ServeUDPWithReady(uaTracePacketConn{}, func() {
			conn, err := tp.GetConnection("udp", "127.0.0.1:5060")
			require.NoError(t, err)
			req := sip.NewRequest(sip.OPTIONS, sip.Uri{Host: "127.0.0.1", Port: 5061})
			require.NoError(t, conn.WriteMsg(req))
			_, err = conn.TryClose()
			require.NoError(t, err)
		})
		require.NoError(t, err)
		require.NoError(t, ua.Close())
	}
	for _, tracer := range tracers {
		require.EqualValues(t, 1, tracer.writes.Load())
	}
}

func TestDialogByeResponseErrorsUsePointer(t *testing.T) {
	client := testClient(t, func(req *sip.Request) *sip.Response { return sip.NewResponseFromRequest(req, 486, "Busy Here", nil) })
	invite, _, _ := createTestInvite(t, "sip:bob@example.com", "UDP", "127.0.0.1:5060")
	invite.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "example.com", Port: 5060}})
	response := sip.NewResponseFromRequest(invite, 200, "OK", nil)
	dua := &DialogUA{Client: client}
	for _, role := range []string{"client", "server"} {
		t.Run(role, func(t *testing.T) {
			var err error
			if role == "client" {
				inviteTx, txErr := client.TransactionRequest(context.Background(), invite.Clone())
				require.NoError(t, txErr)
				defer inviteTx.Terminate()
				session := &DialogClientSession{UA: dua, Dialog: Dialog{InviteRequest: invite, InviteResponse: response}, inviteTx: inviteTx}
				session.Init()
				session.setState(sip.DialogStateConfirmed)
				err = session.WriteBye(context.Background(), sip.NewRequest(sip.BYE, invite.Recipient))
			} else {
				inviteTx := siptest.NewServerTxRecorder(invite)
				defer inviteTx.Terminate()
				session := &DialogServerSession{ua: dua, Dialog: Dialog{InviteRequest: invite, InviteResponse: response}, inviteTx: inviteTx}
				session.Init()
				session.setState(sip.DialogStateConfirmed)
				err = session.WriteBye(context.Background(), sip.NewRequest(sip.BYE, invite.Recipient))
			}
			var responseErr *ErrDialogResponse
			require.ErrorAs(t, err, &responseErr)
			require.Equal(t, 486, responseErr.Res.StatusCode)
		})
	}
}
