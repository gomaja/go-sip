package gosip

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIntegrationDialog(t *testing.T) {
	if os.Getenv("TEST_INTEGRATION") == "" {
		t.Skip("Use TEST_INTEGRATION env value to run this test")
		return
	}

	ua, _ := NewUA()
	defer testClose(t, ua)
	srv, _ := NewServer(ua)
	cli, _ := NewClient(ua)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uasContact := sip.ContactHeader{
		Address: sip.Uri{User: "test", Host: "127.0.0.1", Port: 5099},
	}

	dialogSrv := NewDialogServerCache(cli, uasContact)
	verifier, verifyErr := NewDigestVerifier(DigestVerifierConfig{Realm: "go-sip-server"})
	require.NoError(t, verifyErr)

	var inviteWG sync.WaitGroup
	t.Cleanup(func() {
		inviteWG.Wait()
	})
	srv.OnInvite(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		inviteWG.Add(1)
		defer inviteWG.Done()
		dlg, err := dialogSrv.ReadInvite(req, tx)
		require.NoError(t, err)
		// defer dlg.Close()

		if verifyErr := verifier.Verify(req, func(username string) (string, bool) { return "1234", username == "alice" }); verifyErr != nil {
			headers, challengeErr := verifier.Challenge(errors.Is(verifyErr, ErrAuthStaleNonce))
			if challengeErr != nil {
				return challengeErr
			}
			return dlg.Respond(401, "Unauthorized", nil, headers...)
		}

		err = dlg.Respond(sip.StatusTrying, "Trying", nil)
		require.NoError(t, err)

		err = dlg.Respond(sip.StatusRinging, "Ringing", nil)
		require.NoError(t, err)

		err = dlg.Respond(sip.StatusOK, "OK", nil)
		require.NoError(t, err)

		state := dlg.LoadState()
		if state == sip.DialogStateEnded {
			return nil
		}

		select {
		case <-dlg.Context().Done():
			return nil
		case <-ctx.Done():
			return nil
		case <-time.After(1 * time.Second):
		}
		if dlg.LoadState() == sip.DialogStateEnded {
			return nil
		}
		byeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		require.NoError(t, dlg.Bye(byeCtx))
		return nil
	})

	srv.OnAck(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		if req.Recipient.Addr() != uasContact.Address.Addr() {
			require.NoError(t, tx.Respond(sip.NewResponseFromRequest(req, sip.StatusBadRequest, "Not valid SIP uri", nil)))
			return nil
		}
		if err := dialogSrv.ReadAck(req, tx); err != nil {
			require.NoError(t, tx.Respond(sip.NewResponseFromRequest(req, sip.StatusBadRequest, err.Error(), nil)))
		}
		return nil
	})

	srv.OnBye(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		if req.Recipient.Addr() != uasContact.Address.Addr() {
			require.NoError(t, tx.Respond(sip.NewResponseFromRequest(req, sip.StatusBadRequest, "Not valid SIP uri", nil)))
			return nil
		}

		if err := dialogSrv.ReadBye(req, tx); err != nil {
			require.NoError(t, tx.Respond(sip.NewResponseFromRequest(req, sip.StatusBadRequest, err.Error(), nil)))
		}
		return nil
	})

	srv.serveRequest(func(r *sip.Request) {
		t.Log("UAS received", r.Method)
	})

	startTestServer(t, ctx, srv, uasContact.Address.HostPort())

	// Client
	{
		ua, _ := NewUA()
		defer testClose(t, ua)

		srv, _ := NewServer(ua)
		cli, _ := NewClient(ua, WithClientConnectionAddr("127.0.0.1:0"))

		// Use for now empheral contact based on client connection
		contactHDR := sip.ContactHeader{}
		dialogCli := NewDialogClientCache(cli, contactHDR)

		// Setup server side
		srv.OnBye(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
			err := dialogCli.ReadBye(req, tx)
			require.NoError(t, err)
			return nil
		})
		srv.serveRequest(func(r *sip.Request) {
			t.Log("UAC received", r.Method)
		})

		t.Run("UAShangup", func(t *testing.T) {
			// INVITE
			t.Log("UAC: INVITE")
			sess, err := dialogCli.Invite(context.TODO(), uasContact.Address, nil)
			require.NoError(t, err)
			defer testClose(t, sess)

			err = sess.WaitAnswer(ctx, AnswerOptions{
				Username: "alice",
				Password: "1234",
			})
			require.NoError(t, err)
			require.Equal(t, sip.StatusOK, sess.InviteResponse.StatusCode)

			// ACK
			t.Log("UAC: ACK")
			err = sess.Ack(context.TODO())
			require.NoError(t, err)

			<-sess.inviteTx.Done()
		})

		t.Run("UAC hangup", func(t *testing.T) {
			// INVITE
			t.Log("UAC: INVITE")
			sess, err := dialogCli.Invite(context.TODO(), uasContact.Address, nil)
			require.NoError(t, err)
			defer testClose(t, sess)

			err = sess.WaitAnswer(ctx, AnswerOptions{
				Username: "alice",
				Password: "1234",
			})
			require.NoError(t, err)
			require.Equal(t, sip.StatusOK, sess.InviteResponse.StatusCode)

			// ACK
			t.Log("UAC: ACK")
			err = sess.Ack(context.TODO())
			require.NoError(t, err)
			// BYE
			t.Log("UAC: BYE")
			err = sess.Bye(context.TODO())
			require.NoError(t, err)

			<-sess.inviteTx.Done()
		})

		require.Empty(t, dialogCli.dialogsLen())
	}

}

func TestIntegrationDialogBrokenUAC(t *testing.T) {
	if os.Getenv("TEST_INTEGRATION") == "" {
		t.Skip("Use TEST_INTEGRATION env value to run this test")
		return
	}

	ua, _ := NewUA()
	defer testClose(t, ua)
	srv, _ := NewServer(ua)
	// The missing ACK can keep Respond running until the UA closes.
	// Drain its handler before the test releases its logger.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		require.NoError(t, srv.Shutdown(ctx))
	})
	cli, _ := NewClient(ua)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uasContact := sip.ContactHeader{
		Address: sip.Uri{User: "test", Host: "127.0.0.1", Port: 5099},
	}

	dialogSrv := NewDialogServerCache(cli, uasContact)

	srv.OnInvite(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		dlg, err := dialogSrv.ReadInvite(req, tx)
		require.NoError(t, err)
		// defer dlg.Close()

		err = dlg.Respond(sip.StatusTrying, "Trying", nil)
		if err != nil {
			t.Logf("100 Trying failed (%T)", err)
			return nil
		}
		err = dlg.Respond(sip.StatusRinging, "Ringing", nil)
		if err != nil {
			t.Logf("180 Ringing failed (%T)", err)
			return nil
		}
		err = dlg.Respond(sip.StatusOK, "OK", nil)
		if err != nil {
			t.Logf("200 OK failed (%T)", err)
			return nil
		}
		select {
		case <-dlg.Context().Done():
		case <-ctx.Done():
		}
		return nil
	})

	srv.OnAck(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		assert.NoError(t, dialogSrv.ReadAck(req, tx))
		return nil
	})

	srv.serveRequest(func(r *sip.Request) {
		t.Log("UAS received", r.Method)
	})

	startTestServer(t, ctx, srv, uasContact.Address.HostPort())

	// Client
	{
		ua, _ := NewUA()
		defer testClose(t, ua)

		srv, _ := NewServer(ua)
		cli, _ := NewClient(ua)

		contactHDR := sip.ContactHeader{
			Address: sip.Uri{User: "test", Host: "127.0.0.1", Port: 5088},
		}
		dialogCli := NewDialogClientCache(cli, contactHDR)

		// Setup server side
		srv.OnBye(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
			err := dialogCli.ReadBye(req, tx)
			require.NoError(t, err)
			return nil
		})
		srv.serveRequest(func(r *sip.Request) {
			t.Log("UAC received", r.Method)
		})

		startTestServer(t, ctx, srv, contactHDR.Address.HostPort())

		t.Run("UAS BYE Error", func(t *testing.T) {
			srv.OnBye(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
				require.NoError(t, tx.Respond(sip.NewResponseFromRequest(req, sip.StatusInternalServerError, "", nil)))
				return nil
			})
			// INVITE
			t.Log("UAC sending INVITE")
			sess, err := dialogCli.Invite(context.TODO(), uasContact.Address, nil)
			require.NoError(t, err)
			defer testClose(t, sess)

			err = sess.WaitAnswer(ctx, AnswerOptions{})
			require.NoError(t, err)
			require.Equal(t, sip.StatusOK, sess.InviteResponse.StatusCode)

			// ACK
			t.Log("UAC: ACK")
			err = sess.Ack(context.TODO())
			require.NoError(t, err)
			// BYE
			t.Log("UAC: BYE")
			err = sess.Bye(context.TODO())
			require.Error(t, err)
			require.Empty(t, dialogCli.dialogsLen())
		})

		t.Run("UAS ACK Error", func(t *testing.T) {
			// INVITE
			t.Log("UAC sending INVITE")
			sess, err := dialogCli.Invite(context.TODO(), uasContact.Address, nil)
			require.NoError(t, err)
			defer testClose(t, sess)

			err = sess.WaitAnswer(ctx, AnswerOptions{})
			require.NoError(t, err)
			require.Equal(t, sip.StatusOK, sess.InviteResponse.StatusCode)

			// ACK
			t.Log("UAC: ACK")
			sess.InviteResponse.Contact().Address.Host = "nodestination.dst"
			ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
			defer cancel()
			err = sess.Ack(ctx)
			require.Error(t, err)

			require.NoError(t, sess.Close())
			require.Empty(t, dialogCli.dialogsLen())
		})

	}

}

func TestIntegrationDialogCancel(t *testing.T) {
	if os.Getenv("TEST_INTEGRATION") == "" {
		t.Skip("Use TEST_INTEGRATION env value to run this test")
		return
	}

	ua, _ := NewUA()
	defer testClose(t, ua)
	srv, _ := NewServer(ua)
	cli, _ := NewClient(ua)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	uasContact := sip.ContactHeader{
		Address: sip.Uri{User: "test", Host: "127.0.0.1", Port: 5099},
	}

	dialogSrv := NewDialogServerCache(cli, uasContact)
	wg := sync.WaitGroup{}
	wg.Add(1)
	srv.OnInvite(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		defer wg.Done()
		dlg, err := dialogSrv.ReadInvite(req, tx)
		require.NoError(t, err)

		err = dlg.Respond(sip.StatusTrying, "Trying", nil)
		require.NoError(t, err)

		err = dlg.Respond(sip.StatusRinging, "Ringing", nil)
		require.NoError(t, err)

		<-dlg.Context().Done()
		return nil
	})

	srv.OnCancel(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		fmt.Println("Cancel received")
		return nil
	})

	srv.serveRequest(func(r *sip.Request) {
		t.Log("UAS received", r.Method)
	})

	startTestServer(t, ctx, srv, uasContact.Address.HostPort())

	// Client
	{
		ua, _ := NewUA()
		defer testClose(t, ua)

		srv, _ := NewServer(ua)
		cli, _ := NewClient(ua)

		contactHDR := sip.ContactHeader{
			Address: sip.Uri{User: "test", Host: "127.0.0.1", Port: 5088},
		}
		dialogCli := NewDialogClientCache(cli, contactHDR)

		srv.serveRequest(func(r *sip.Request) {
			t.Log("UAC received", r.Method)
		})

		startTestServer(t, ctx, srv, contactHDR.Address.HostPort())

		// INVITE
		t.Log("UAC: INVITE")
		sess, err := dialogCli.Invite(context.TODO(), uasContact.Address, nil)
		require.NoError(t, err)
		defer testClose(t, sess)

		// Cancel a call
		ctx, cancel := context.WithCancel(sess.Context())
		defer cancel()
		err = sess.WaitAnswer(ctx, AnswerOptions{OnResponse: func(res *sip.Response) error {
			if res.StatusCode == sip.StatusRinging {
				cancel()
			}
			return nil
		}})
		require.ErrorIs(t, err, context.Canceled)
		assert.EqualValues(t, 487, sess.InviteResponse.StatusCode)
	}

	wg.Wait()
}

func startTestServer(t testing.TB, ctx context.Context, srv *Server, hostPort string) {
	t.Helper()
	serveCtx, stopServe := context.WithCancel(ctx)
	srvReady := make(chan struct{})
	serveErr := make(chan error, 1)
	go func() {
		err := srv.ListenAndServe(WithListenReady(serveCtx, srvReady), "udp", hostPort)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("serve UDP: %v", err)
		}
		serveErr <- err
	}()
	t.Cleanup(func() {
		stopServe()
		if err := <-serveErr; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("serve UDP cleanup: %v", err)
		}
	})
	select {
	case <-srvReady:
	case err := <-serveErr:
		t.Fatalf("server stopped before ready: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not become ready")
	}
}
