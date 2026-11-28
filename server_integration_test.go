package gosip

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestTLSConfigs(t testing.TB) (serverTLS, clientTLS *tls.Config) {
	t.Helper()

	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "go-sip-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	makeLeaf := func(serial int64, cn string, extUsage x509.ExtKeyUsage) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		require.NoError(t, err)
		keyDER, err := x509.MarshalECPrivateKey(key)
		require.NoError(t, err)
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
		require.NoError(t, err)
		return tlsCert
	}

	serverCert := makeLeaf(2, "localhost", x509.ExtKeyUsageServerAuth)
	clientCert := makeLeaf(3, "go-sip-test-client", x509.ExtKeyUsageClientAuth)

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	serverTLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
	}
	clientTLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      roots,
	}
	return serverTLS, clientTLS
}

func TestIntegrationClientServer(t *testing.T) {
	if os.Getenv("TEST_INTEGRATION") == "" {
		t.Skip("Use TEST_INTEGRATION env value to run this test")
		return
	}

	serverTLS, clientTLS := newTestTLSConfigs(t)

	testCases := []struct {
		transport  string
		serverAddr string
		encrypted  bool
	}{
		{transport: "udp", serverAddr: "127.0.0.1:0"},
		{transport: "tcp", serverAddr: "127.0.0.1:0"},
		{transport: "ws", serverAddr: "127.0.0.1:0"},
		{transport: "tls", serverAddr: "127.0.0.1:0", encrypted: true},
		{transport: "wss", serverAddr: "127.0.0.1:0", encrypted: true},
	}

	ctx, shutdown := context.WithCancel(context.Background())
	wg := sync.WaitGroup{}
	t.Cleanup(func() {
		shutdown()
		wg.Wait()
	})

	for i := range testCases {
		tc := &testCases[i]
		ua, _ := NewUA()
		t.Cleanup(func() {
			testClose(t, ua)
		})
		srv, err := NewServer(ua)
		require.NoError(t, err)

		srv.OnInvite(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
			t.Log("Invite received")
			res := sip.NewResponseFromRequest(req, 200, "OK", nil)
			if err := tx.Respond(res); err != nil {
				t.Fatal(err)
			}
			<-tx.Done()
			return nil
		})

		// Trick to make sure we are listening
		serverReady := make(chan string, 1)
		serveDone := make(chan error, 1)
		listenCtx := WithListenReadyFunc(ctx, func(_, addr string) { serverReady <- addr })

		wg.Add(1)
		go func(srv *Server, transport string, serverAddr string, encrypted bool) {
			defer wg.Done()

			if encrypted {
				err := srv.ListenAndServeTLS(listenCtx, transport, serverAddr, serverTLS)
				if err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error("ListenAndServe error: ", err)
				}
				serveDone <- err
				return
			}

			err := srv.ListenAndServe(listenCtx, transport, serverAddr)
			if err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error("ListenAndServe error: ", err)
			}
			serveDone <- err
		}(srv, tc.transport, tc.serverAddr, tc.encrypted)
		select {
		case tc.serverAddr = <-serverReady:
		case err := <-serveDone:
			t.Fatalf("server stopped before ready: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("server did not become ready")
		}
		t.Log("Server ready")
	}

	for _, tc := range testCases {
		t.Run(tc.transport, func(t *testing.T) {
			// Doing graceful shutdown

			// Build UAC
			ua, _ := NewUA(WithTLSConfig(clientTLS))
			client, err := NewClient(ua)
			require.NoError(t, err)

			proto := "sip"
			if tc.encrypted {
				proto = "sips"
			}

			req, _, _ := createTestInvite(t, proto+":bob@"+tc.serverAddr, tc.transport, ua.Hostname())
			tx, err := client.TransactionRequest(ctx, req)
			require.NoError(t, err)

			res := <-tx.Responses()
			assert.Equal(t, 200, res.StatusCode)

			tx.Terminate()
		})
	}
}

func TestIntegrationServerResponse(t *testing.T) {
	if os.Getenv("TEST_INTEGRATION") == "" {
		t.Skip("Use TEST_INTEGRATION env value to run this test")
		return
	}
	// Per rfc 18.2.2 server should
	// use Headers for unreliable requests while connection addr for reliable
	ua, _ := NewUA()
	defer testClose(t, ua)
	srv, _ := NewServer(ua)

	serverResDestination := atomic.Pointer[string]{}
	srv.OnOptions(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		res := sip.NewResponseFromRequest(req, 200, "", nil)
		dst := res.Destination()
		serverResDestination.Store(&dst)
		require.NoError(t, tx.Respond(res))
		return nil
	})

	ludp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 15151})
	require.NoError(t, err)
	defer testClose(t, ludp)
	go testServe(t, func() error { return srv.ServeUDP(ludp) })

	ltcp, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 15151})
	require.NoError(t, err)
	defer testClose(t, ltcp)
	go testServe(t, func() error { return srv.ServeTCP(ltcp) })

	t.Run("UDP", func(t *testing.T) {
		ua, _ := NewUA()
		defer testClose(t, ua)
		cli, _ := NewClient(ua, WithClientAddr("127.0.0.1:15152"))
		// Make cli to listen on this port
		l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 15152})
		require.NoError(t, err)
		defer testClose(t, l)
		go testServe(t, func() error { return ua.TransportLayer().ServeUDP(l) })

		req := sip.NewRequest(sip.OPTIONS, sip.Uri{Scheme: "sip", User: "test", Host: "127.0.0.1", Port: 15151})
		res, err := cli.Do(context.TODO(), req)
		require.NoError(t, err)
		assert.Equal(t, 200, res.StatusCode)
		// Now this is important that server choosed this addr instead client default
		// This confirms server is actually sending request over VIA
		assert.Equal(t, "127.0.0.1:15152", *serverResDestination.Load())
	})

	t.Run("TCP", func(t *testing.T) {
		ua, _ := NewUA()
		defer testClose(t, ua)
		cli, _ := NewClient(ua, WithClientAddr("127.0.0.1:9999"), WithClientConnectionAddr("127.0.0.1:15000"))

		// TCP should always receive response over same connection and ignoring Via
		req := sip.NewRequest(sip.OPTIONS, sip.Uri{Scheme: "sip", User: "test", Host: "127.0.0.1", Port: 15151})
		req.SetTransport("TCP")
		res, err := cli.Do(context.TODO(), req)
		require.NoError(t, err)
		assert.Equal(t, 200, res.StatusCode)
		assert.Equal(t, "127.0.0.1:15000", *serverResDestination.Load())
	})
}

func BenchmarkIntegrationClientServer(t *testing.B) {
	if os.Getenv("TEST_INTEGRATION") == "" {
		t.Skip("Use TEST_INTEGRATION env value to run this test")
		return
	}

	serverTLS, clientTLS := newTestTLSConfigs(t)

	testCases := []struct {
		transport  string
		serverAddr string
		encrypted  bool
	}{
		{transport: "udp", serverAddr: "127.0.0.1:0"},
		{transport: "tcp", serverAddr: "127.0.0.1:0"},
		{transport: "ws", serverAddr: "127.0.0.1:0"},
		{transport: "tls", serverAddr: "127.0.0.1:0", encrypted: true},
		{transport: "wss", serverAddr: "127.0.0.1:0", encrypted: true},
	}

	ctx, shutdown := context.WithCancel(context.Background())
	wg := sync.WaitGroup{}
	t.Cleanup(func() {
		shutdown()
		wg.Wait()
	})

	for i := range testCases {
		tc := &testCases[i]
		ua, _ := NewUA()
		srv, err := NewServer(ua)
		require.NoError(t, err)

		srv.OnInvite(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
			res := sip.NewResponseFromRequest(req, 200, "OK", nil)
			if err := tx.Respond(res); err != nil {
				t.Fatal(err)
			}
			<-tx.Done()
			return nil
		})

		// Trick to make sure we are listening
		serverReady := make(chan string, 1)
		serveDone := make(chan error, 1)
		listenCtx := WithListenReadyFunc(ctx, func(_, addr string) { serverReady <- addr })

		wg.Add(1)
		go func(srv *Server, transport string, serverAddr string, encrypted bool) {
			defer wg.Done()

			if encrypted {
				err := srv.ListenAndServeTLS(listenCtx, transport, serverAddr, serverTLS)
				if err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error("ListenAndServe error: ", err)
				}
				serveDone <- err
				return
			}

			err := srv.ListenAndServe(listenCtx, transport, serverAddr)
			if err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error("ListenAndServe error: ", err)
			}
			serveDone <- err
		}(srv, tc.transport, tc.serverAddr, tc.encrypted)
		select {
		case tc.serverAddr = <-serverReady:
		case err := <-serveDone:
			t.Fatalf("server stopped before ready: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("server did not become ready")
		}
		t.Log("Server ready")
	}

	var maxInvitesPerSec chan struct{}
	if v := os.Getenv("MAX_REQUESTS"); v != "" {
		t.Logf("Limiting number of requests: %s req/s", v)
		maxInvites, _ := strconv.Atoi(v)
		maxInvitesPerSec = make(chan struct{}, maxInvites)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(1 * time.Second):
					for i := 0; i < maxInvites; i++ {
						<-maxInvitesPerSec
					}
				}
			}
		}()
	}

	for _, tc := range testCases {
		t.Run(tc.transport, func(t *testing.B) {
			proto := "sip"
			if tc.encrypted {
				proto = "sips"
			}
			shost, sport, _ := sip.ParseAddr(tc.serverAddr)
			t.ResetTimer()
			t.ReportAllocs()

			t.RunParallel(func(p *testing.PB) {
				// Build UAC
				ua, _ := NewUA(WithTLSConfig(clientTLS))
				client, err := NewClient(ua)
				require.NoError(t, err)

				for p.Next() {
					// If we are running in limit mode
					if maxInvitesPerSec != nil {
						maxInvitesPerSec <- struct{}{}
					}
					req := sip.NewRequest(sip.INVITE, sip.Uri{User: "bob", Host: shost, Port: sport, Scheme: proto})
					req.SetTransport(tc.transport)
					tx, err := client.TransactionRequest(ctx, req)
					require.NoError(t, err)

					res := <-tx.Responses()
					assert.Equal(t, 200, res.StatusCode)

					tx.Terminate()
				}

			})

			t.ReportMetric(float64(t.N)/t.Elapsed().Seconds(), "req/s")

			// ua, _ := NewUA(WithTLSConfig(clientTLS))
			// 		client, err := NewClient(ua)
			// 		require.NoError(t, err)

			// for i := 0; i < t.N; i++ {
			// 	req, _, _ := createTestInvite(t, proto+":bob@"+tc.serverAddr, tc.transport, client.ip.String())
			// 	tx, err := client.TransactionRequest(ctx, req)
			// 	require.NoError(t, err)

			// 	res := <-tx.Responses()
			// 	assert.Equal(t, sip.StatusCode(200), res.StatusCode)

			// 	tx.Terminate()
			// }
			// t.ReportMetric(float64(t.N)/max(t.Elapsed().Seconds(), 1), "req/s")
		})
	}
}
