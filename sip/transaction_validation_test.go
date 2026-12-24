package sip

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTransactionLogsExcludeCredentials(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&out, nil))
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil), WithTransactionLayerLogger(logger))
	defer layer.Close()
	req := testCreateNonInvite(t, "REGISTER", "UDP", "diagnostics")
	req.Recipient.User = "alice"
	req.Recipient.Password = "private-uri-value"
	req.AppendHeader(NewHeader("Authorization", `Digest response="private-digest-value"`))
	require.Contains(t, req.StartLine(), req.Recipient.Password)
	require.NotContains(t, req.Short(), req.Recipient.Password)
	req.receivedConnection = &m4Connection{err: errors.New(req.String())}
	req.CSeq().MethodName = OPTIONS
	layer.handleRequestBackground(req)
	require.Contains(t, out.String(), "Failed to send stateless 400")
	require.Contains(t, out.String(), "REGISTER")
	require.NotContains(t, out.String(), req.Recipient.Password)
	require.NotContains(t, out.String(), "private-digest-value")
}

func TestCancelWithoutToLeavesInviteUntouched(t *testing.T) {
	for _, tc := range []struct {
		state  string
		status int
	}{
		{"Proceeding", 180},
		{"Completed", 405},
	} {
		t.Run(tc.state, func(t *testing.T) {
			layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil), WithTransactionTimers(m4Timers()))
			defer layer.Close()
			handled := make(chan *ServerTx, 1)
			layer.OnRequest(func(_ *Request, tx *ServerTx) { handled <- tx })
			conn := &m4Connection{}
			invite := testCreateNonInvite(t, "INVITE", "UDP", "cancel")
			invite.receivedConnection = conn
			layer.handleMessage(invite)
			var tx *ServerTx
			select {
			case tx = <-handled:
			case <-time.After(time.Second):
				t.Fatal("INVITE was not dispatched")
			}
			require.NoError(t, tx.Respond(NewResponseFromRequest(invite, tc.status, "test", nil)))
			state := tx.inviteStateProcceeding
			if tc.status == 405 {
				state = tx.inviteStateCompleted
			}
			require.NoError(t, compareFunctions(state, tx.currentFsmState()))
			cancel := m4Cancel(invite)
			require.True(t, cancel.RemoveHeader("To"))
			require.NotPanics(t, func() { layer.handleMessage(cancel) })
			require.NoError(t, compareFunctions(state, tx.currentFsmState()))
			require.NoError(t, tx.Err())
			key, err := ServerTxKeyMake(cancel)
			require.NoError(t, err)
			_, exists := layer.getServerTx(key)
			require.False(t, exists)
			writes := conn.snapshot()
			require.Len(t, writes, 2)
			require.Equal(t, StatusBadRequest, writes[1].(*Response).StatusCode)
		})
	}
}

func TestCancelResponseValidationFailureDrainsTransaction(t *testing.T) {
	parser := NewParser(WithHeadersParsers(nil))
	layer := NewTransactionLayer(NewTransportLayer(nil, parser, nil), WithTransactionTimers(m4Timers()))
	defer layer.Close()
	conn := &m4Connection{}
	invite := testCreateNonInvite(t, "INVITE", "UDP", "cancel-validation")
	invite.receivedConnection = conn
	handled := make(chan *ServerTx, 1)
	layer.OnRequest(func(_ *Request, tx *ServerTx) { handled <- tx })
	require.NoError(t, layer.handleRequest(invite))
	inviteTx := <-handled

	// Lazy parsing lets the invalid Record-Route reach the CANCEL's 200 response.
	raw := strings.Replace(m4Cancel(invite).String(), "Via:", "Record-Route: x\r\nVia:", 1)
	msg, err := parser.ParseSIP([]byte(raw))
	require.NoError(t, err)
	req := msg.(*Request)
	req.receivedConnection = conn
	require.ErrorContains(t, layer.handleRequest(req), "Record-Route")
	require.ErrorIs(t, inviteTx.Err(), ErrTransactionCanceled)
	inviteTx.Terminate()
	require.Empty(t, layer.serverTransactions.items)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, layer.Shutdown(ctx))
	require.Eventually(t, func() bool { return conn.refs.Load() == 0 }, time.Second, time.Millisecond)
}

func TestMandatoryHeaders(t *testing.T) {
	for _, method := range []string{"CANCEL", "INVITE", "OPTIONS", "ACK", "response"} {
		for _, tc := range []struct{ field, duplicate, joined string }{
			{field: "From"}, {field: "To"}, {field: "Call-ID"}, {field: "CSeq"}, {field: "Via"},
			{field: "From", duplicate: "From"}, {field: "To", duplicate: "To"},
			{field: "Call-ID", duplicate: "Call-ID"}, {field: "CSeq", duplicate: "cSeQ"},
			{field: "From", duplicate: "F"}, {field: "To", duplicate: "t"}, {field: "Call-ID", duplicate: "i"},
			{field: "Call-ID", joined: "Call-ID"}, {field: "Call-ID", joined: "i"},
		} {
			name := "missing_" + tc.field
			if tc.duplicate != "" {
				name = "duplicate_" + tc.field + "_" + tc.duplicate
			} else if tc.joined != "" {
				name = "comma_joined_" + tc.joined
			}
			t.Run(method+"/"+name, func(t *testing.T) {
				layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil), WithTransactionTimers(m4Timers()),
					WithTransactionLayerUnhandledResponseHandler(func(*Response) { t.Error("dispatched invalid response") }))
				defer layer.Close()
				conn := &m4Connection{}
				requestMethod := method
				if method == "response" {
					requestMethod = "INVITE"
				}
				req := testCreateNonInvite(t, requestMethod, "UDP", "validation")
				var original Message = req
				if method == "response" {
					original = NewResponseFromRequest(req, 200, "OK", nil)
				}
				h := original.GetHeaders(tc.field)[0]
				line := h.String() + "\r\n"
				replacement := ""
				if tc.duplicate != "" {
					replacement = line + tc.duplicate + ": " + h.Value() + "\r\n"
				} else if tc.joined != "" {
					replacement = tc.joined + ": a@h, b@h\r\n"
				}
				raw := strings.Replace(original.String(), line, replacement, 1)
				require.NotEqual(t, original.String(), raw)
				msg, err := ParseMessage([]byte(raw))
				if tc.joined != "" {
					// RFC 3261 §25.1 rejects the comma during parsing. Also
					// exercise transaction admission with a custom generic field.
					require.Error(t, err)
					parsers := DefaultHeadersParser()
					delete(parsers, "call-id")
					msg, err = NewParser(WithHeadersParsers(parsers)).ParseSIP([]byte(raw))
				}
				require.NoError(t, err)
				if r, ok := msg.(*Request); ok {
					r.receivedConnection = conn
					if r.IsAck() {
						require.False(t, r.hasTransactionHeaders())
					}
				}
				layer.handleMessage(msg)
				require.Empty(t, layer.serverTransactions.items)
				writes := conn.snapshot()
				if method == "ACK" || method == "response" || tc.field == "Via" {
					require.Empty(t, writes)
					return
				}
				require.Len(t, writes, 1)
				res := writes[0].(*Response)
				require.Equal(t, StatusBadRequest, res.StatusCode)
				require.Equal(t, "Bad Request", res.Reason)
				require.Equal(t, req.Via().Value(), res.Via().Value())
				_, err = res.Marshal()
				require.NoError(t, err)
			})
		}
	}
}

func TestCompactMandatoryHeadersAndMultipleVias(t *testing.T) {
	req := testCreateMessage(t, []string{
		"OPTIONS sip:bob@example.com SIP/2.0",
		"v: SIP/2.0/UDP 127.0.0.1;branch=z9hG4bK-first",
		"Via: SIP/2.0/UDP 127.0.0.2;branch=z9hG4bK-second",
		"f: <sip:alice@example.com>;tag=alice",
		"T: <sip:bob@example.com>",
		"i: compact",
		"CSeq: 1 OPTIONS", "", "",
	}).(*Request)
	req.receivedConnection = &m4Connection{}
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil), WithTransactionTimers(m4Timers()))
	defer layer.Close()
	handled := make(chan *Request, 1)
	layer.OnRequest(func(r *Request, _ *ServerTx) { handled <- r })
	layer.handleMessage(req)
	select {
	case r := <-handled:
		require.Equal(t, "127.0.0.1", r.Via().Host)
		require.Len(t, r.GetHeaders("Via"), 2)
	case <-time.After(time.Second):
		t.Fatal("valid compact request was dropped")
	}
}

func TestMalformedTopViaCannotRouteRejection(t *testing.T) {
	// With lazy parsing, a malformed compact Via can precede a valid lower hop.
	parser := NewParser(WithHeadersParsers(nil))
	raw := strings.Replace(string(testRawOptions("via")), "Via:", "v: invalid\r\nVia:", 1)
	msg, err := parser.ParseSIP([]byte(raw))
	require.NoError(t, err)
	req := msg.(*Request)
	conn := &m4Connection{}
	req.receivedConnection = conn
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil))
	defer layer.Close()
	layer.handleMessage(req)
	require.Empty(t, conn.snapshot())
	require.Empty(t, layer.serverTransactions.items)
}

func TestInvalidAckDoesNotConfirmInvite(t *testing.T) {
	tx, conn := m4Server(t, "INVITE", "UDP")
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil))
	defer layer.Close()
	key, err := ServerTxKeyMake(tx.origin)
	require.NoError(t, err)
	layer.serverTransactions.items[key] = tx
	require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, 486, "Busy Here", nil)))
	ack := m4Ack(tx.origin)
	ack.AppendHeader(NewHeader("t", ack.To().Value()))
	layer.handleMessage(ack)
	require.NoError(t, compareFunctions(tx.currentFsmState(), tx.inviteStateCompleted))
	require.Len(t, conn.snapshot(), 1)
}

func TestInvalidResponseDoesNotReachClientTx(t *testing.T) {
	tx, _ := m4Client(t, "INVITE", "UDP")
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil))
	defer layer.Close()
	key, err := ClientTxKeyMake(tx.origin)
	require.NoError(t, err)
	layer.clientTransactions.items[key] = tx
	bad := m4Response(tx, 200)
	require.True(t, bad.RemoveHeader("To"))
	layer.handleMessage(bad)
	ok := m4Response(tx, 200)
	layer.handleMessage(ok)
	select {
	case res := <-tx.Responses():
		require.NotNil(t, res.To())
	case <-time.After(time.Second):
		t.Fatal("valid response was not delivered")
	}
	replayed := make(chan *Response, 2)
	require.True(t, tx.OnRetransmission(func(r *Response) { replayed <- r }))
	layer.handleMessage(bad)
	layer.handleMessage(ok.Clone())
	select {
	case res := <-replayed:
		require.NotNil(t, res.To())
	case <-time.After(time.Second):
		t.Fatal("valid retransmission was not delivered")
	}
}

func TestReaderSurvivesMessageHandlerPanic(t *testing.T) {
	tp := NewTransportLayer(net.DefaultResolver, NewParser(), nil)
	received := make(chan string, 2)
	tp.OnMessage(func(msg Message) {
		id := msg.CallID().Value()
		received <- id
		if id == "first" {
			panic("message handler")
		}
	})
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- tp.ServeUDP(server) }()
	defer func() {
		require.NoError(t, server.Close())
		require.NoError(t, <-done)
	}()
	client, err := net.Dial("udp", server.LocalAddr().String())
	require.NoError(t, err)
	defer func() { require.NoError(t, client.Close()) }()
	for _, id := range []string{"first", "second"} {
		_, err := client.Write(testRawOptions(id))
		require.NoError(t, err)
		select {
		case got := <-received:
			require.Equal(t, id, got)
		case <-time.After(time.Second):
			t.Fatal("reader stopped before", id)
		}
	}
}

func TestRequestHandlerPanicReleasesTransaction(t *testing.T) {
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil), WithTransactionTimers(m4Timers()))
	defer layer.Close()
	handled := make(chan *ServerTx, 1)
	layer.OnRequest(func(_ *Request, tx *ServerTx) {
		handled <- tx
		panic("request handler")
	})
	req := testCreateNonInvite(t, "OPTIONS", "UDP", "handler")
	req.receivedConnection = &m4Connection{}
	layer.handleMessage(req)
	select {
	case tx := <-handled:
		m4WaitDone(t, tx)
	case <-time.After(time.Second):
		t.Fatal("request was not dispatched")
	}
}

func TestRetransmissionHookPanicKeepsDeliveryRunning(t *testing.T) {
	tx, _ := m4Client(t, "INVITE", "UDP")
	tx.Receive(m4Response(tx, 200))
	select {
	case <-tx.Responses():
	case <-time.After(time.Second):
		t.Fatal("missing initial response")
	}
	calls := make(chan int, 2)
	require.True(t, tx.OnRetransmission(func(r *Response) {
		calls <- r.StatusCode
		if r.StatusCode == 200 {
			panic("retransmission hook")
		}
	}))
	for _, status := range []int{200, 202} {
		tx.Receive(m4Response(tx, status))
		select {
		case got := <-calls:
			require.Equal(t, status, got)
		case <-time.After(time.Second):
			t.Fatal("response delivery stopped")
		}
	}
}

func TestResponseHookPanicReturnsError(t *testing.T) {
	tx, _ := m4Server(t, "OPTIONS", "UDP")
	tx.SetResponseHook(func(*Response) error { panic("response hook") })
	require.Error(t, tx.Respond(NewResponseFromRequest(tx.origin, 200, "OK", nil)))
}

func TestResponseFactoryRunsOutsideStoreLock(t *testing.T) {
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil), WithTransactionTimers(m4Timers()))
	defer layer.Close()
	req := testCreateNonInvite(t, "OPTIONS", "UDP", "factory")
	req.receivedConnection = &m4Connection{}
	layer.SetServerResponseHook(func(_ *Request, _ *ServerTx) (func(*Response) error, error) {
		if !layer.serverTransactions.mu.TryLock() {
			t.Error("store locked during response hook setup")
			return nil, ErrTransactionTerminated
		}
		layer.serverTransactions.mu.Unlock()
		panic("response factory")
	})
	require.Error(t, layer.handleRequest(req))
	require.Empty(t, layer.serverTransactions.items)
}

func TestPanickingCallbacksDoNotSkipCleanup(t *testing.T) {
	tx, _ := m4Server(t, "INVITE", "UDP")
	canceled, terminated := make(chan struct{}), make(chan struct{})
	require.True(t, tx.OnCancel(func(*Request) { panic("cancel") }))
	require.True(t, tx.OnCancel(func(*Request) { close(canceled) }))
	require.True(t, tx.OnTerminate(func(string, error) { panic("terminate") }))
	require.True(t, tx.OnTerminate(func(string, error) { close(terminated) }))
	require.NoError(t, tx.Receive(m4Cancel(tx.origin)))
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("second CANCEL callback skipped")
	}
	tx.Terminate()
	select {
	case <-terminated:
	case <-time.After(time.Second):
		t.Fatal("termination cleanup skipped")
	}
}

func TestCallHandlerNilLoggerRecoversPanic(t *testing.T) {
	err := callHandler(nil, "test", func() { panic("nil logger") })
	require.Error(t, err)
	require.Contains(t, err.Error(), "test handler panicked")
}

func TestInvalidViaProtocolRejected(t *testing.T) {
	raw := "OPTIONS sip:bob@127.0.0.1:5060 SIP/2.0\r\n" +
		"Via: FOO/1.0/UDP 127.0.0.1:5060;branch=z9hG4bKbadvia\r\n" +
		"From: <sip:alice@127.0.0.1>;tag=1\r\n" +
		"To: <sip:bob@127.0.0.1>\r\n" +
		"Call-ID: bad-via-proto@127.0.0.1\r\n" +
		"CSeq: 1 OPTIONS\r\n" +
		"Content-Length: 0\r\n\r\n"
	msg, err := NewParser().ParseSIP([]byte(raw))
	require.NoError(t, err)
	req, ok := msg.(*Request)
	require.True(t, ok)
	require.False(t, req.hasReplyVia())
	require.False(t, req.hasTransactionHeaders())

	rawLower := "OPTIONS sip:bob@127.0.0.1:5060 SIP/2.0\r\n" +
		"Via: sip/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKlowervia\r\n" +
		"From: <sip:alice@127.0.0.1>;tag=1\r\n" +
		"To: <sip:bob@127.0.0.1>\r\n" +
		"Call-ID: lower-via-proto@127.0.0.1\r\n" +
		"CSeq: 1 OPTIONS\r\n" +
		"Content-Length: 0\r\n\r\n"
	msgLower, err := NewParser().ParseSIP([]byte(rawLower))
	require.NoError(t, err)
	reqLower, ok := msgLower.(*Request)
	require.True(t, ok)
	require.True(t, reqLower.hasReplyVia())
	require.True(t, reqLower.hasTransactionHeaders())
}
