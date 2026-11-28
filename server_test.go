package gosip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/gomaja/go-sip/fakes"
	"github.com/gomaja/go-sip/sip"
)

func testCreateMessage(t testing.TB, rawMsg []string) sip.Message {
	msg, err := sip.ParseMessage([]byte(strings.Join(rawMsg, "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func createSimpleRequest(method sip.RequestMethod, sender sip.Uri, recipment sip.Uri, transport string) *sip.Request {
	req := sip.NewRequest(method, recipment)
	var params sip.HeaderParams
	params.Add("branch", sip.GenerateBranch())
	req.AppendHeader(&sip.ViaHeader{
		ProtocolName:    "SIP",
		ProtocolVersion: "2.0",
		Transport:       transport,
		Host:            sender.Host,
		Port:            sender.Port,
		Params:          params,
	})
	req.AppendHeader(&sip.FromHeader{
		DisplayName: strings.ToUpper(sender.User),
		Address: sip.Uri{
			User: sender.User,
			Host: sender.Host,
			Port: sender.Port,
		},
	})
	req.AppendHeader(&sip.ToHeader{
		DisplayName: strings.ToUpper(recipment.User),
		Address: sip.Uri{
			User: recipment.User,
			Host: recipment.Host,
			Port: recipment.Port,
		},
	})
	callid := sip.CallIDHeader("gotest-" + time.Now().Format(time.RFC3339Nano))
	req.AppendHeader(&callid)
	req.AppendHeader(&sip.CSeqHeader{SeqNo: 1, MethodName: method})
	req.SetBody(nil)
	return req
}

func createTestInvite(t testing.TB, targetSipUri string, transport, addr string) (*sip.Request, string, string) {
	branch := sip.GenerateBranch()
	callid := "gotest-" + time.Now().Format(time.RFC3339Nano)
	ftag := fmt.Sprintf("%d", time.Now().UnixNano())
	return testCreateMessage(t, []string{
		"INVITE " + targetSipUri + " SIP/2.0",
		"Via: SIP/2.0/" + transport + " " + addr + ";branch=" + branch,
		"From: \"Alice\" <sip:alice@" + addr + ">;tag=" + ftag,
		"To: \"Bob\" <" + targetSipUri + ">",
		"Call-ID: " + callid,
		"CSeq: 10 INVITE",
		"Content-Length: 0",
		"",
		"",
	}).(*sip.Request), callid, ftag
}

func testClose(t testing.TB, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close resource: %v", err)
	}
}

func testServe(t testing.TB, serve func() error) {
	t.Helper()
	if err := serve(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("serve listener: %v", err)
	}
}

func TestMain(m *testing.M) {
	// log.Logger = zerolog.New(zerolog.ConsoleWriter{
	// 	Out:        os.Stdout,
	// 	TimeFormat: "2006-01-02 15:04:05.000",
	// }).With().Timestamp().Logger().Level(zerolog.WarnLevel)

	// if lvl, err := zerolog.ParseLevel(os.Getenv("LOG_LEVEL")); err == nil {
	// 	log.Logger = log.Level(lvl)
	// }
	sip.SIPDebug.Store(os.Getenv("SIP_DEBUG") == "true")
	sip.TransactionFSMDebug = os.Getenv("TRANSACTION_DEBUG") == "true"

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(os.Getenv("LOG_LEVEL"))); err != nil {
		lvl = slog.LevelInfo
	}
	slog.SetLogLoggerLevel(lvl)

	m.Run()
}

func TestUDPUAS(t *testing.T) {
	// Set this timer so that we avoid long retransmissions
	timers := sip.DefaultTimers()
	timers.TimerJ = 10 * time.Millisecond
	timers.TimerL = 10 * time.Millisecond

	ua, err := NewUA(WithUserAgentTimers(timers))
	require.Nil(t, err)

	srv, err := NewServer(ua)
	require.Nil(t, err)
	defer testClose(t, srv)

	p := sip.NewParser()

	serverReader, serverWriter := io.Pipe()
	client1Reader, client1Writer := io.Pipe()

	serverAddr := net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5060}
	client1Addr := net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 5060}
	// client2Addr := net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 5060}
	client1 := &fakes.UDPConn{
		LAddr:  client1Addr,
		RAddr:  serverAddr,
		Reader: client1Reader,
		Writers: map[string]io.Writer{
			serverAddr.String(): serverWriter,
		},
	}

	//Server writes to clients and reads response
	serverC := &fakes.UDPConn{
		LAddr:  serverAddr,
		RAddr:  client1Addr,
		Reader: serverReader,
		Writers: map[string]io.Writer{
			client1Addr.String(): client1Writer,
			// client2Addr.String(): client2Writer,
		},
	}

	allmethods := []sip.RequestMethod{
		sip.INVITE, sip.BYE, sip.REFER, sip.REGISTER, sip.INFO, sip.MESSAGE, sip.NOTIFY, sip.OPTIONS, sip.PRACK, sip.PUBLISH,
		// sip.CANCEL, // CANCEL can only be on active transaction by INVITE
	}

	// Register all handlers
	var serverTxs []sip.ServerTransaction
	for _, method := range allmethods {
		srv.OnRequest(method, func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
			t.Log("New " + req.Method.String())
			serverTxs = append(serverTxs, tx)
			// Make all responses
			res := sip.NewResponseFromRequest(req, 200, "OK", nil)
			require.NoError(t, tx.Respond(res))
			return nil
		})
	}

	// Fire up server
	go testServe(t, func() error { return srv.TransportLayer().ServeUDP(serverC) })

	sender := sip.Uri{
		User: "alice",
		Host: client1Addr.IP.String(),
		Port: client1Addr.Port,
	}

	recipment := sip.Uri{
		User: "bob",
		Host: serverAddr.IP.String(),
		Port: serverC.LAddr.Port,
	}

	for _, method := range allmethods {
		req := createSimpleRequest(method, sender, recipment, "UDP")
		rstr := req.String()

		data := client1.TestRequest(t, []byte(rstr))
		res, err := p.ParseSIP(data)
		assert.Nil(t, err)

		assert.Equal(t, "SIP/2.0 200 OK", res.(*sip.Response).StartLine())
	}

	// Test SIP NON allowed
	srv.noRouteHandler = func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		serverTxs = append(serverTxs, tx)
		return srv.defaultUnhandledHandler(ctx, req, tx)
	}

	req := createSimpleRequest("NONALLOWED", sender, recipment, "UDP")
	data := client1.TestRequest(t, []byte(req.String()))
	res, err := p.ParseSIP(data)
	assert.Nil(t, err)
	assert.Equal(t, "SIP/2.0 405 Method Not Allowed", res.(*sip.Response).StartLine())

	// Check are all server transaction dead
	for _, tx := range serverTxs {
		t.Logf("Waiting tx %q termination", fmt.Sprintf("%v", tx))
		<-tx.Done()
	}
}

func TestTCPUAS(t *testing.T) {
	timers := sip.DefaultTimers()
	timers.TimerJ = 10 * time.Millisecond
	timers.TimerL = 10 * time.Millisecond
	ua, err := NewUA(WithUserAgentTimers(timers))
	require.Nil(t, err)

	srv, err := NewServer(ua)
	require.Nil(t, err)
	defer testClose(t, srv)

	p := sip.NewParser()

	serverReader, serverWriter := io.Pipe()
	client1Reader, client1Writer := io.Pipe()

	serverAddr := net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5060}
	client1Addr := net.TCPAddr{IP: net.ParseIP("127.0.0.2"), Port: 5060}
	// client2Addr := net.UDPAddr{IP: net.ParseIP("127.0.0.3"), Port: 5060}
	client1 := &fakes.TCPConn{
		LAddr:  client1Addr,
		RAddr:  serverAddr,
		Reader: client1Reader,
		Writer: serverWriter,
	}

	//Server writes to clients and reads response
	serverC := &fakes.TCPConn{
		LAddr:  serverAddr,
		RAddr:  client1Addr,
		Reader: serverReader,
		Writer: client1Writer,
	}

	listener := &fakes.TCPListener{
		LAddr: serverAddr,
		Conns: make(chan *fakes.TCPConn, 2),
	}
	listener.Conns <- serverC

	allmethods := []sip.RequestMethod{
		sip.INVITE, sip.BYE, sip.REFER, sip.REGISTER, sip.INFO, sip.MESSAGE, sip.NOTIFY, sip.OPTIONS, sip.PRACK, sip.PUBLISH,
		// sip.CANCEL, // CANCEL can only be on active transaction by INVITE
	}

	// Register all handlers
	var serverTxs []sip.ServerTransaction
	for _, method := range allmethods {
		srv.OnRequest(method, func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
			t.Log("New " + req.Method.String())
			serverTxs = append(serverTxs, tx)
			// Make all responses
			res := sip.NewResponseFromRequest(req, 200, "OK", nil)
			require.NoError(t, tx.Respond(res))
			return nil
		})
	}

	// Fire up server
	go testServe(t, func() error { return srv.TransportLayer().ServeTCP(listener) })

	sender := sip.Uri{
		User: "alice",
		Host: client1Addr.IP.String(),
		Port: client1Addr.Port,
	}

	recipment := sip.Uri{
		User: "bob",
		Host: serverAddr.IP.String(),
		Port: serverC.LAddr.Port,
	}

	for _, method := range allmethods {
		req := createSimpleRequest(method, sender, recipment, "TCP")
		rstr := req.String()

		data := client1.TestRequest(t, []byte(rstr))
		res, err := p.ParseSIP(data)
		assert.Nil(t, err)
		assert.Equal(t, "SIP/2.0 200 OK", res.(*sip.Response).StartLine())
	}

	// Test SIP NON allowed
	srv.noRouteHandler = func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		serverTxs = append(serverTxs, tx)
		return srv.defaultUnhandledHandler(ctx, req, tx)
	}

	req := createSimpleRequest("NONALLOWED", sender, recipment, "TCP")
	data := client1.TestRequest(t, []byte(req.String()))
	res, err := p.ParseSIP(data)
	assert.Nil(t, err)
	assert.Equal(t, "SIP/2.0 405 Method Not Allowed", res.(*sip.Response).StartLine())

	// Check are all server transaction dead
	for _, tx := range serverTxs {
		t.Logf("Waiting tx %q termination", fmt.Sprintf("%v", tx))
		<-tx.Done()
	}
}

func BenchmarkSwitchVsMap(b *testing.B) {

	b.Run("map", func(b *testing.B) {
		m := map[string]RequestHandler{
			"INVITE":    nil,
			"ACK":       nil,
			"CANCEL":    nil,
			"BYE":       nil,
			"REGISTER":  nil,
			"OPTIONS":   nil,
			"SUBSCRIBE": nil,
			"NOTIFY":    nil,
			"REFER":     nil,
			"INFO":      nil,
			"MESSAGE":   nil,
			"PRACK":     nil,
			"UPDATE":    nil,
			"PUBLISH":   nil,
		}

		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, ok := m["REGISTER"]; !ok {
				b.FailNow()
			}

			if _, ok := m["PUBLISH"]; !ok {
				b.FailNow()
			}
		}
	})

	b.Run("switch", func(b *testing.B) {
		m := func(s string) (RequestHandler, bool) {
			switch s {
			case "INVITE":
				return nil, true
			case "ACK":
				return nil, true
			case "CANCEL":
				return nil, true
			case "BYE":
				return nil, true
			case "REGISTER":
				return nil, true
			case "OPTIONS":
				return nil, true
			case "SUBSCRIBE":
				return nil, true
			case "NOTIFY":
				return nil, true
			case "REFER":
				return nil, true
			case "INFO":
				return nil, true
			case "MESSAGE":
				return nil, true
			case "PRACK":
				return nil, true
			case "UPDATE":
				return nil, true
			case "PUBLISH":
				return nil, true

			}
			return nil, false
		}

		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, ok := m("REGISTER"); !ok {
				b.FailNow()
			}

			if _, ok := m("NOTIFY"); !ok {
				b.FailNow()
			}
		}
	})
}

func ExampleServer_OnNoRoute() {
	// Creating no route handler allows you to respond for non handled (non routed) requests
	ua, _ := NewUA()
	srv, _ := NewServer(ua)

	srv.OnNoRoute(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		res := sip.NewResponseFromRequest(req, 405, "Method Not Allowed", nil)
		// Send response directly and let transaction terminate
		if err := srv.WriteResponse(res); err != nil {
			srv.log.Error("respond '405 Method Not Allowed' failed", "error", err)
		}
		return nil
	})
}
