package gosip

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

func TestServerErrorFinal(t *testing.T) {
	for _, method := range []sip.RequestMethod{sip.INVITE, sip.OPTIONS} {
		for _, failure := range []string{"middleware", "handler", "panic", "answered", "response"} {
			t.Run(string(method)+"/"+failure, func(t *testing.T) {
				srv := newLifecycleServer(t)
				req := createSimpleRequest(method, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
				rec := siptest.NewServerTxRecorder(req)
				defer rec.Terminate()
				sentinel := errors.New("failed")
				if failure == "middleware" {
					srv.UseRequest(func(context.Context, *sip.Request) error { return sentinel })
				}
				if failure == "response" {
					srv.UseResponse(func(context.Context, *sip.Request, *sip.Response) error { return sentinel })
				}
				srv.OnRequest(method, func(_ context.Context, req *sip.Request, tx sip.ServerTransaction) error {
					switch failure {
					case "panic":
						panic("failed")
					case "answered", "response":
						if err := tx.Respond(sip.NewResponseFromRequest(req, 200, "OK", nil)); err != nil {
							return err
						}
					}
					return sentinel
				})
				hook, err := srv.newResponseHook(req, rec.ServerTx)
				require.NoError(t, err)
				rec.SetResponseHook(hook)
				require.NotPanics(t, func() { srv.handleRequest(req, rec.ServerTx) })
				require.Len(t, rec.Result(), 1)
				code := 500
				if failure == "answered" {
					code = 200
				}
				require.Equal(t, code, rec.Result()[0].StatusCode)
				if failure == "response" {
					require.NoError(t, rec.Receive(req.Clone()))
					require.Eventually(t, func() bool { return len(rec.Result()) >= 2 }, time.Second, time.Millisecond)
					require.Equal(t, 500, rec.Result()[1].StatusCode)
				}
			})
		}
	}
}

func TestB2BUAErrorFinal(t *testing.T) {
	for _, failure := range []string{"no-contact", "ack"} {
		t.Run(failure, func(t *testing.T) {
			p, req := proxyTestSetup(t)
			contact := sip.ContactHeader{Address: sip.Uri{Host: "127.0.0.2", Port: 5060}}
			bridge, err := NewB2BUA(p.Server, p.Client, contact, p.Route)
			require.NoError(t, err)
			if failure == "ack" {
				req.AppendHeader(contact.Clone())
			}
			p.Client.TxRequester = dialogM5ARequester(func(_ context.Context, r *sip.Request) (sip.ClientTransaction, error) {
				if r.IsAck() {
					return nil, sip.ErrTransactionTransport
				}
				reply := newDialogM5ATx()
				reply.responses <- forkResponse(r, "callee")
				return reply, nil
			})
			tx := newBridgeTestTx()
			defer tx.Terminate()
			require.Error(t, bridge.HandleRequest(t.Context(), req, tx))
			require.Len(t, tx.result(), 1)
			code := 400
			if failure == "ack" {
				code = 502
			}
			require.Equal(t, code, tx.result()[0].StatusCode)
		})
	}
}

func TestB2BUAErrorFinalInDialog(t *testing.T) {
	p, req := proxyTestSetup(t)
	bridge, err := NewB2BUA(p.Server, p.Client, sip.ContactHeader{Address: sip.Uri{Host: "local"}}, p.Route)
	require.NoError(t, err)
	req.Method = sip.INFO
	req.To().Params.Add("tag", "leg")
	req.RemoveHeader("CSeq")
	id, err := sip.DialogIDFromRequestUAS(req)
	require.NoError(t, err)
	bridge.calls[id] = &B2BUACall{}
	tx := newBridgeTestTx()
	defer tx.Terminate()
	require.ErrorIs(t, bridge.HandleRequest(t.Context(), req, tx), ErrDialogInvalidCseq)
	require.Len(t, tx.result(), 1)
	require.Equal(t, 400, tx.result()[0].StatusCode)
}

func TestProxiedNonInviteTimeoutNoLateFinal(t *testing.T) {
	p, req := proxyTestSetup(t)
	req.Method, req.CSeq().MethodName = sip.OPTIONS, sip.OPTIONS
	p.Client.TxRequester = bridgeFailedRequester{err: fmt.Errorf("Timer F: %w", sip.ErrTransactionTimeout)}
	rec := siptest.NewServerTxRecorder(req)
	defer rec.Terminate()
	var returned error
	p.Server.OnOptions(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		returned = p.HandleRequest(ctx, req, tx)
		return returned
	})
	p.Server.handleRequest(req, rec.ServerTx)
	require.ErrorIs(t, returned, sip.ErrTransactionTimeout)
	require.Empty(t, rec.Result(), "RFC 4320 §4.2 precludes a late final after Timer F")
}

func TestServerFailureDiagnostics(t *testing.T) {
	for _, panics := range []bool{false, true} {
		t.Run(fmt.Sprintf("panic=%t", panics), func(t *testing.T) {
			var logs bytes.Buffer
			srv := newLifecycleServer(t, WithServerLogger(slog.New(slog.NewTextHandler(&logs, nil))))
			req := createSimpleRequest(sip.INVITE, sip.Uri{Host: "alice.invalid"}, sip.Uri{Host: "bob.invalid"}, "UDP")
			rec := siptest.NewServerTxRecorder(req)
			defer rec.Terminate()
			timeout := fmt.Errorf("private detail: %w", sip.ErrTransactionTimeout)
			srv.OnInvite(func(context.Context, *sip.Request, sip.ServerTransaction) error {
				if panics {
					panic("private detail")
				}
				return timeout
			})
			srv.handleRequest(req, rec.ServerTx)
			require.Len(t, rec.Result(), 1)
			require.Equal(t, 500, rec.Result()[0].StatusCode)
			require.Contains(t, logs.String(), "method=INVITE")
			require.NotContains(t, logs.String(), "private detail")
			if panics {
				require.Contains(t, logs.String(), "panic_type=string")
				require.Contains(t, logs.String(), "stack=")
				require.Contains(t, logs.String(), "TestServerFailureDiagnostics")
			} else {
				require.Contains(t, logs.String(), "SIP request handler failed")
				require.Contains(t, logs.String(), fmt.Sprintf("error=%T", timeout))
			}
		})
	}
}
