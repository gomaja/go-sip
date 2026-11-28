package gosip

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/require"
)

func TestTLSListenNetworkAliases(t *testing.T) {
	for _, base := range []string{"tcp", "tls", "ws", "wss"} {
		for _, family := range []string{"", "4", "6"} {
			t.Run(base+family, func(t *testing.T) {
				transport, network, err := tlsListenNetwork(base + family)
				require.NoError(t, err)
				want := "tls"
				if base == "ws" || base == "wss" {
					want = "wss"
				}
				require.Equal(t, want, transport)
				require.Equal(t, "tcp"+family, network)
			})
		}
	}
	_, _, err := tlsListenNetwork("udp4")
	require.ErrorIs(t, err, sip.ErrTransportNotSuported)
}

func TestListenReadyHelpers(t *testing.T) {
	ready := make(chan struct{}, 1)
	ctx := WithListenReady(context.Background(), ready)
	listenReadyCtx(ctx, "tcp", "127.0.0.1:5060")
	select {
	case <-ready:
	default:
		t.Fatal("readiness signal missing")
	}
	var gotNetwork, gotAddr string
	ctx = WithListenReadyFunc(context.Background(), func(network, addr string) { gotNetwork, gotAddr = network, addr })
	listenReadyCtx(ctx, "wss", "[::1]:5061")
	require.Equal(t, "wss", gotNetwork)
	require.Equal(t, "[::1]:5061", gotAddr)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	listenReadyCtx(WithListenReady(canceled, make(chan struct{})), "tcp", "")
}

func TestListenAndServeReadyAfterRegistration(t *testing.T) {
	serverTLS, _ := newTestTLSConfigs(t)
	for _, network := range []string{"udp4", "tcp4", "ws4", "tls4", "wss4"} {
		t.Run(network, func(t *testing.T) {
			ua, err := NewUA()
			require.NoError(t, err)
			defer func() { require.NoError(t, ua.Close()) }()
			srv, err := NewServer(ua)
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ready := make(chan string, 1)
			ctx = WithListenReadyFunc(ctx, func(protocol, addr string) {
				_, port, err := sip.ParseAddr(addr)
				if err != nil {
					t.Error(err)
					return
				}
				if got := ua.TransportLayer().GetListenPort(protocol); got != port {
					t.Errorf("ready before registration: %s port %d, want %d", protocol, got, port)
				}
				ready <- addr
			})
			done := make(chan error, 1)
			go func() {
				if network == "tls4" || network == "wss4" {
					done <- srv.ListenAndServeTLS(ctx, network, "127.0.0.1:0", serverTLS)
					return
				}
				done <- srv.ListenAndServe(ctx, network, "127.0.0.1:0")
			}()
			select {
			case err := <-done:
				t.Fatalf("serve failed before readiness: %v", err)
			case addr := <-ready:
				dialNetwork := "tcp"
				if network == "udp4" {
					dialNetwork = "udp"
				}
				conn, err := net.DialTimeout(dialNetwork, addr, time.Second)
				require.NoError(t, err)
				require.NoError(t, conn.Close())
			case <-time.After(5 * time.Second):
				t.Fatal("listener never became ready")
			}
			cancel()
			select {
			case err := <-done:
				require.True(t, err == nil || errors.Is(err, net.ErrClosed), "serve returned %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("serve watcher did not close listener")
			}
		})
	}
}

type notifyCloser struct{ closed chan struct{} }

func (c notifyCloser) Close() error { close(c.closed); return nil }

func TestServeWatcherStopsWhenServingReturns(t *testing.T) {
	srv := &Server{log: sip.DefaultLogger()}
	closed := make(chan struct{})
	stop := srv.watchServeContext(context.Background(), notifyCloser{closed})
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		select {
		case <-closed:
		default:
			t.Fatal("watcher returned before listener close")
		}
	case <-time.After(time.Second):
		t.Fatal("watcher leaked after serving returned")
	}
}
