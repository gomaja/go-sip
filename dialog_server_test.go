package gosip

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/gomaja/go-sip/fakes"
	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDialogServerByeRequest(t *testing.T) {
	ua, _ := NewUA()
	defer testClose(t, ua)
	cli, _ := NewClient(ua)

	uasContact := sip.ContactHeader{
		Address: sip.Uri{User: "test", Host: "127.0.0.200", Port: 5099},
	}
	dialogSrv := NewDialogServerCache(cli, uasContact)

	invite, _, _ := createTestInvite(t, "sip:uas@uas.com", "udp", "uas.com:5090")
	invite.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "uas", Port: 1234}})
	invite.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "P1", Port: 5060}})
	invite.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "P2", Port: 5060}})
	invite.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Host: "P3", Port: 5060}})

	dialog, err := dialogSrv.ReadInvite(invite, sip.NewServerTx("test", invite, nil, slog.Default()))
	require.NoError(t, err)

	res := sip.NewResponseFromRequest(invite, sip.StatusOK, "OK", nil)
	res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "uac", Port: 9876}})

	bye := sip.NewRequest(sip.BYE, invite.Contact().Address)
	ctxCanceled, cancel := context.WithCancel(context.Background())
	cancel()
	// No execution
	_, err = dialog.TransactionRequest(ctxCanceled, bye)
	require.Error(t, err)
	require.Equal(t, invite.CallID(), bye.CallID())

	routes := bye.GetHeaders("Route")
	assert.Equal(t, "sip:P1:5060", bye.Recipient.String())
	assert.Equal(t, "<sip:P2:5060>", routes[0].Value())
	assert.Equal(t, "<sip:P3:5060>", routes[1].Value())
	assert.Equal(t, "<sip:uas:1234>", routes[2].Value())
}

func TestDialogServerTransactionCanceled(t *testing.T) {

	ua, _ := NewUA()
	defer testClose(t, ua)
	cli, _ := NewClient(ua)

	uasContact := sip.ContactHeader{
		Address: sip.Uri{User: "test", Host: "127.0.0.200", Port: 5099},
	}
	dialogSrv := NewDialogServerCache(cli, uasContact)

	invite, _, _ := createTestInvite(t, "sip:uas@127.0.0.1", "udp", "127.0.0.1:5090")
	invite.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "uas", Port: 1234}})

	t.Run("TerminatedEarly", func(t *testing.T) {
		tx := sip.NewServerTx("test", invite, nil, slog.Default())
		tx.Terminate()
		_, err := dialogSrv.ReadInvite(invite, tx)
		require.Error(t, err)
		require.ErrorIs(t, err, sip.ErrTransactionTerminated)
	})

	t.Run("TerminatedByCancel", func(t *testing.T) {
		conn := &sip.UDPConnection{
			PacketConn: &fakes.UDPConn{
				Writers: map[string]io.Writer{
					"127.0.0.1:5090": bytes.NewBuffer(make([]byte, 0)),
				},
			},
		}
		tx := sip.NewServerTx("test", invite, conn, slog.Default())
		require.NoError(t, tx.Init())
		d, err := dialogSrv.ReadInvite(invite, tx)
		require.NoError(t, err)

		err = tx.Receive(sip.NewCancelRequest(invite))
		require.NoError(t, err)
		// Context dialog will be terminated and in this case
		// cause of context cancelation could be found
		<-d.Context().Done()
		require.ErrorIs(t, d.err(), sip.ErrTransactionCanceled)
	})

	t.Run("TerminatedByCancelBeforeReadingInvite", func(t *testing.T) {
		conn := &sip.UDPConnection{
			PacketConn: &fakes.UDPConn{
				Writers: map[string]io.Writer{
					"127.0.0.1:5090": bytes.NewBuffer(make([]byte, 0)),
				},
			},
		}
		tx := sip.NewServerTx("test", invite, conn, slog.Default())
		require.NoError(t, tx.Init())
		err := tx.Receive(sip.NewCancelRequest(invite))
		require.NoError(t, err)
		_, err = dialogSrv.ReadInvite(invite, tx)
		require.ErrorIs(t, err, sip.ErrTransactionCanceled)
	})

}

func TestDialogServerRequestsWithinDialog(t *testing.T) {
	// https://datatracker.ietf.org/doc/html/rfc3261#section-12.2.2

	ua, _ := NewUA()
	defer testClose(t, ua)
	cli, _ := NewClient(ua)
	cli.TxRequester = &siptest.ClientTxRequester{OnRequest: func(req *sip.Request) *sip.Response { return sip.NewResponseFromRequest(req, 200, "OK", nil) }}

	uasContact := sip.ContactHeader{
		Address: sip.Uri{User: "test", Host: "127.0.0.200", Port: 5099},
	}
	dialogSrv := NewDialogServerCache(cli, uasContact)

	invite, _, _ := createTestInvite(t, "sip:uas@127.0.0.1", "udp", "127.0.0.1:5090")
	invite.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "uas", Port: 1234}})

	t.Run("InvalidCseq", func(t *testing.T) {
		// This covers issue explained as
		// https://github.com/gomaja/go-sip/issues/187
		conn := &sip.UDPConnection{
			PacketConn: &fakes.UDPConn{
				Writers: map[string]io.Writer{
					"127.0.0.1:5090": bytes.NewBuffer(make([]byte, 0)),
				},
			},
		}
		tx := sip.NewServerTx("test", invite, conn, slog.Default())
		require.NoError(t, tx.Init())

		dialog, err := dialogSrv.ReadInvite(invite, tx)
		require.NoError(t, err)
		defer testClose(t, dialog)

		byeWrongCseq := newByeRequestUAC(invite, sip.NewResponseFromRequest(invite, 200, "OK", nil), nil)
		byeWrongCseq.CSeq().SeqNo--
		byeWrongCseq.AppendHeader(sip.HeaderClone(invite.Via()))
		recorder := siptest.NewServerTxRecorder(byeWrongCseq)
		err = dialog.ReadBye(byeWrongCseq, recorder)
		require.ErrorIs(t, err, ErrDialogInvalidCseq)
	})

	t.Run("TerminateAfterSentRequest", func(t *testing.T) {
		// This covers issue explained as
		// https://github.com/gomaja/go-sip/issues/187
		conn := &sip.UDPConnection{
			PacketConn: &fakes.UDPConn{
				Writers: map[string]io.Writer{
					"127.0.0.1:5090": bytes.NewBuffer(make([]byte, 0)),
				},
			},
		}
		tx := sip.NewServerTx("test", invite, conn, slog.Default())
		require.NoError(t, tx.Init())

		dialog, err := dialogSrv.ReadInvite(invite, tx)
		require.NoError(t, err)
		defer testClose(t, dialog)

		reinvite := sip.NewRequest(sip.INVITE, invite.From().Address)
		_, err = dialog.TransactionRequest(context.TODO(), reinvite)
		require.NoError(t, err)

		bye := newByeRequestUAC(invite, sip.NewResponseFromRequest(invite, 200, "OK", nil), nil)
		bye.CSeq().SeqNo++
		bye.AppendHeader(sip.HeaderClone(invite.Via()))
		recorder := siptest.NewServerTxRecorder(bye)
		err = dialog.ReadBye(bye, recorder)
		require.NoError(t, err)
	})
}

func TestDialogServer2xxRetransmission(t *testing.T) {
	// sip.DefaultTimers().T1 = 1
	ua, _ := NewUA()
	defer testClose(t, ua)
	cli, _ := NewClient(ua)

	uasContact := sip.ContactHeader{
		Address: sip.Uri{User: "test", Host: "127.0.0.200", Port: 5099},
	}
	dialogSrv := NewDialogServerCache(cli, uasContact)

	invite, _, _ := createTestInvite(t, "sip:uas@127.0.0.1", "udp", "127.0.0.1:5090")
	invite.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "uas", Port: 1234}})

	// Create a server transcation
	tx := siptest.NewServerTxRecorder(invite)

	// Read Invite
	d, err := dialogSrv.ReadInvite(invite, tx)
	require.NoError(t, err)

	res200 := sip.NewResponseFromRequest(d.InviteRequest, 200, "OK", nil)
	ackReceive := newAckRequestUAC(d.InviteRequest, res200, nil)
	go func() {
		// Delay ACK receiving
		time.Sleep(2 * sip.DefaultTimers().T1)
		assert.NoError(t, d.ReadAck(ackReceive, tx))
	}()
	// Respond 200
	// This will block until ACK
	err = d.WriteResponse(res200)
	require.NoError(t, err)

	// We must have at least 2 responses
	resps := tx.Result()
	require.Len(t, resps, 2)
}

func TestDialogServerFallbackFinal(t *testing.T) {
	for _, mode := range []string{"initial", "reinvite", "interval"} {
		t.Run(mode, func(t *testing.T) {
			p, inv := proxyTestSetup(t)
			tx := newBridgeTestTx()
			defer tx.Terminate()
			var s *DialogServerSession
			bad := sip.NewHeader("X-App", "bad\r\nvalue")
			if mode == "initial" {
				inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "caller"}})
				cache := NewDialogServerCache(p.Client, sip.ContactHeader{Address: sip.Uri{Host: "local"}})
				var err error
				s, err = cache.ReadInvite(inv, tx)
				require.NoError(t, err)
			} else {
				s, _, _ = confirmedServer(t, p.Client)
				inv = bridgeRequest(s.InviteRequest, s.InviteResponse, sip.INVITE, 11, true)
				if mode == "interval" {
					timer, err := s.StartSessionTimer(SessionTimerNegotiation{Enabled: true, SessionExpires: 180 * time.Second, MinSE: 90 * time.Second, Refresher: "uac"})
					require.NoError(t, err)
					defer timer.Stop()
					inv.AppendHeader(sip.NewHeader("Supported", "timer"))
					inv.AppendHeader(&sip.SessionExpiresHeader{DeltaSeconds: 180})
					bad = &sip.SessionExpiresHeader{DeltaSeconds: 5}
				}
				require.NoError(t, s.ReadInvite(inv, tx))
			}
			require.Error(t, s.Respond(200, "OK", nil, bad))
			require.Empty(t, tx.result())
			tx.acks <- inv
			require.NoError(t, s.Respond(500, "Server Internal Error", nil))
			require.Len(t, tx.result(), 1)
			require.Equal(t, 500, tx.result()[0].StatusCode)
			require.Equal(t, inv.CSeq().SeqNo, tx.result()[0].CSeq().SeqNo)
			if mode != "initial" {
				require.Equal(t, sip.DialogStateConfirmed, s.LoadState())
			}
		})
	}
}

func TestDialogServerEarlyBye(t *testing.T) {
	p, inv := proxyTestSetup(t)
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "caller"}})
	tx := newBridgeTestTx()
	defer tx.Terminate()
	cache := NewDialogServerCache(p.Client, sip.ContactHeader{Address: sip.Uri{Host: "local"}})
	s, err := cache.ReadInvite(inv, tx)
	require.NoError(t, err)
	require.NoError(t, s.Respond(180, "Ringing", nil))
	ringing := tx.result()[0]
	overlap := newBridgeTestTx()
	_, err = cache.ReadInvite(bridgeRequest(inv, ringing, sip.INVITE, 11, true), overlap)
	require.ErrorIs(t, err, ErrDialogRequestPending)
	require.Equal(t, 500, overlap.result()[0].StatusCode)
	require.NotNil(t, overlap.result()[0].GetHeader("Retry-After"))

	tx.onResponse = func(res *sip.Response) {
		require.Equal(t, 487, res.StatusCode)
		require.NoError(t, s.Context().Err(), "handler exited before INVITE final")
	}
	bye := newBridgeTestTx()
	require.NoError(t, cache.ReadBye(bridgeRequest(inv, ringing, sip.BYE, 12, true), bye))
	require.Equal(t, 200, bye.result()[0].StatusCode)
	require.Equal(t, sip.DialogStateEnded, s.LoadState())
	require.ErrorIs(t, s.Respond(200, "OK", nil), sip.ErrTransactionCanceled)
	require.Len(t, tx.result(), 2)
	require.Equal(t, 487, tx.result()[1].StatusCode)
}
