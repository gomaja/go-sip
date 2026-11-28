package sip

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-sip/fakes"
	"github.com/stretchr/testify/require"
)

type m3ResolverFunc func(context.Context, ResolveTarget) ([]ResolvedCandidate, error)

func (f m3ResolverFunc) Resolve(ctx context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
	return f(ctx, target)
}

func TestM3CandidateDialFailoverAndPortProvenance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var target ResolveTarget
	layer := NewTransportLayer(nil, NewParser(), nil, WithTransportLayerResolver(m3ResolverFunc(func(_ context.Context, in ResolveTarget) ([]ResolvedCandidate, error) {
		target = in
		return []ResolvedCandidate{{Transport: "TCP", IP: net.ParseIP("192.0.2.1"), Port: 5070}, {Transport: "TCP", IP: net.ParseIP("192.0.2.2"), Port: 5071}}, nil
	})))
	socket := newPoolCleanupStream()
	conn := layer.tcp.newConnection(socket, 2)
	layer.tcp.pool.Add("192.0.2.2:5071", conn)
	layer.tcp.DialerCreate = func(net.Addr) net.Dialer { return net.Dialer{Timeout: time.Millisecond} }
	req := NewRequest(OPTIONS, Uri{Scheme: "sip", Host: "example.test"})
	req.AppendHeader(&ViaHeader{Transport: "TCP", Host: "127.0.0.1"})
	got, err := layer.ClientRequestConnection(ctx, req)
	require.NoError(t, err)
	require.Same(t, conn, got)
	require.Equal(t, "example.test", target.Host)
	require.False(t, target.ExplicitPort)
	req.Recipient.Port = 5060
	got, err = layer.ClientRequestConnection(ctx, req.Clone())
	require.NoError(t, err)
	require.Same(t, conn, got)
	require.True(t, target.ExplicitPort)
	require.NoError(t, layer.Close())
}

func TestM3TLSFlowIdentityAndExplicitRetarget(t *testing.T) {
	layer := NewTransportLayer(nil, NewParser(), nil)
	socket := newPoolCleanupStream()
	peer := &sipTLSConn{Conn: socket, peerName: "a.example", certificate: &x509.Certificate{DNSNames: []string{"a.example", "second.example"}}, authenticated: true}
	conn := layer.tls.newConnection(&admittedConn{Conn: peer, release: func() {}}, 2)
	require.True(t, secureConnectionAuthorized(conn, "second.example"))
	require.False(t, secureConnectionAuthorized(conn, "b.example"))
	require.NoError(t, layer.BindFlow("TLS", "dialog", "a.example", conn))
	req := NewRequest(OPTIONS, Uri{Scheme: "sip", Host: "b.example"})
	req.AppendHeader(&ViaHeader{Transport: "TLS", Host: "127.0.0.1"})
	req.Flow = "dialog"
	req.SetTransport("TLS")
	_, err := layer.ClientRequestConnection(context.Background(), req)
	require.ErrorContains(t, err, "authorized")
	req.Recipient.Host = "192.0.2.1"
	req.TLSPeerName = "a.example"
	got, err := layer.ClientRequestConnection(context.Background(), req)
	require.NoError(t, err)
	require.Same(t, conn, got)
	_, err = got.TryClose()
	require.NoError(t, err)
	require.NoError(t, layer.Close())
}

func TestM3UDPThresholdFallbackAndHooks(t *testing.T) {
	var attempted int
	var observed []byte
	l := NewTransportLayer(nil, NewParser(), nil, WithTransportLayerUDPMTU(1300, "TCP"), WithTransportLayerWriteFilter(func(_ Message, _ TransportWriteProps, data []byte) ([]byte, error) { attempted++; return data, nil }), WithTransportLayerWriteObserver(func(_ TransportWriteProps, data []byte, err error) {
		require.NoError(t, err)
		observed = bytes.Clone(data)
	}))
	socket := &fakes.TCPConn{LAddr: net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5060}, RAddr: net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5060}, Writer: &bytes.Buffer{}}
	c := l.tcp.newConnection(socket, 2)
	l.tcp.pool.Add("192.0.2.1:5060", c)
	req, err := NewParser().ParseSIP(testRawOptions("mtu"))
	require.NoError(t, err)
	r := req.(*Request)
	r.Recipient = Uri{Scheme: "sip", Host: "192.0.2.1"}
	r.SetBody(bytes.Repeat([]byte("x"), 1400))
	got, err := l.ClientRequestConnection(context.Background(), r)
	require.NoError(t, err)
	require.Same(t, c, got)
	require.Equal(t, "TCP", r.Transport())
	require.Equal(t, "TCP", r.Via().Transport)
	require.Equal(t, "127.0.0.1", r.Via().Host)
	require.Equal(t, 5060, r.Via().Port)
	require.NoError(t, got.WriteMsg(r))
	require.NoError(t, got.WriteMsg(r))
	require.Equal(t, 2, attempted)
	require.Contains(t, string(observed), "SIP/2.0/TCP 127.0.0.1:5060")
	require.NoError(t, l.Close())
}

func TestM3ResponseRoutingDefaultAndNATPolicy(t *testing.T) {
	for _, nat := range []bool{false, true} {
		l := NewTransportLayer(nil, NewParser(), nil, WithTransportLayerNATSourcePort(nat))
		req, err := NewParser().ParseSIP(testRawOptions("nat"))
		require.NoError(t, err)
		r := req.(*Request)
		r.SetTransport("UDP")
		r.SetSource("192.0.2.1:40000")
		l.handleMessage(r)
		res := NewResponseFromRequest(r, 200, "OK", nil)
		want := "192.0.2.1:5060"
		if nat {
			want = "192.0.2.1:40000"
		}
		require.Equal(t, want, res.Destination())
	}
}

func TestM3TLSUntrustedChainRejected(t *testing.T) {
	conf := SIPTLSConfig(&tls.Config{}, "a.example")
	err := conf.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{DNSNames: []string{"a.example"}}}})
	require.Error(t, err)
}

func TestM3ContextCancellationBeforeResolution(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l := NewTransportLayer(nil, NewParser(), nil)
	req := NewRequest(OPTIONS, Uri{Scheme: "sip", Host: "example.com"})
	req.AppendHeader(&ViaHeader{Transport: "TCP", Host: "127.0.0.1"})
	_, err := l.ClientRequestConnection(ctx, req)
	require.True(t, errors.Is(err, context.Canceled))
}

func TestM3LayerWebSocketPaths(t *testing.T) {
	l := NewTransportLayer(nil, nil, nil, WithTransportLayerWebSocketPath("/sip"))
	require.Equal(t, "ws://example.test:80/sip", l.ws.DialURI("example.test:80"))
	require.Equal(t, "wss://example.test:443/sip", l.wss.DialURI("example.test:443"))
}

func TestM3SIPSTransportSelection(t *testing.T) {
	for _, tc := range []struct {
		scheme, param, want string
		route               bool
	}{{"sips", "TCP", "TLS", false}, {"sips", "WS", "WSS", false}, {"sips", "", "TLS", true}, {"sip", "", "TLS", true}} {
		sentinel := errors.New("resolution stopped")
		l := NewTransportLayer(nil, nil, nil, WithTransportLayerResolver(m3ResolverFunc(func(_ context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
			require.True(t, target.Secure)
			require.Equal(t, tc.want, target.Transport)
			return nil, sentinel
		})))
		params := NewParams()
		if tc.param != "" {
			params.Add("transport", tc.param)
		}
		req := NewRequest(OPTIONS, Uri{Scheme: tc.scheme, Host: "origin.test", UriParams: params})
		req.AppendHeader(&ViaHeader{Transport: "UDP"})
		if tc.route {
			scheme := "sip"
			if tc.scheme == "sip" {
				scheme = "sips"
			}
			req.AppendHeader(&RouteHeader{Address: Uri{Scheme: scheme, Host: "route.test"}})
		}
		_, err := l.ClientRequestConnection(context.Background(), req)
		require.ErrorIs(t, err, sentinel)
	}
	for _, tp := range []string{"UDP", "TCP", "WS", "SCTP"} {
		l := NewTransportLayer(nil, nil, nil)
		req := NewRequest(OPTIONS, Uri{Scheme: "sips", Host: "origin.test"})
		req.SetTransport(tp)
		req.AppendHeader(&ViaHeader{})
		_, err := l.ClientRequestConnection(context.Background(), req)
		require.ErrorContains(t, err, "SIPS")
	}
}

func TestM3ScopedAddressIdentity(t *testing.T) {
	a := Addr{IP: net.ParseIP("fe80::1"), Zone: "en0", Port: 5060}
	b := a
	b.Zone = "en1"
	require.NotEqual(t, a.poolKey(), b.poolKey())
	var copy Addr
	a.Copy(&copy)
	require.Equal(t, a.String(), copy.String())
}

func TestM3WritePolicyDestinationAndRejection(t *testing.T) {
	for _, network := range []string{"UDP", "TCP", "TLS", "WS", "WSS"} {
		t.Run(network, func(t *testing.T) {
			denied := errors.New("write denied")
			filters, observations := 0, 0
			l := NewTransportLayer(nil, nil, nil, WithTransportLayerWriteFilter(func(_ Message, info TransportWriteProps, data []byte) ([]byte, error) {
				filters++
				require.NotNil(t, info.RemoteAddr)
				require.Equal(t, network, info.Transport)
				require.NotEmpty(t, data)
				return nil, denied
			}), WithTransportLayerWriteObserver(func(_ TransportWriteProps, data []byte, err error) {
				observations++
				require.ErrorIs(t, err, denied)
				require.NotEmpty(t, data)
			}))
			socket := newPoolCleanupStream()
			var conn Connection
			switch network {
			case "UDP":
				conn = &UDPConnection{PacketConn: &fakes.UDPConn{}, writePolicy: &l.writePolicy}
			case "TCP":
				conn = l.tcp.newConnection(socket, 1)
			case "TLS":
				conn = l.tls.newConnection(socket, 1)
			case "WS":
				conn = l.ws.newConnection(socket, 1, true)
			case "WSS":
				conn = l.wss.newConnection(socket, 1, true)
			}
			msg, err := NewParser().ParseSIP(testRawOptions("filter"))
			require.NoError(t, err)
			msg.SetDestination("192.0.2.1:5060")
			require.ErrorIs(t, conn.WriteMsg(msg), denied)
			require.Equal(t, 1, filters)
			require.Equal(t, 1, observations)
		})
	}
}

func TestM3BaseDialerLocalAddressPreserved(t *testing.T) {
	base := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5070}}
	custom := &TransportTCP{BaseDialer: base}
	l := NewTransportLayer(nil, nil, nil, WithTransportLayerTransports(TransportsConfig{TCP: custom}))
	require.Same(t, base, custom.BaseDialer)
	d := l.tcp.DialerCreate(optionalTCPAddr(nil))
	require.Equal(t, base.LocalAddr, d.LocalAddr)
	unified := NewTransportLayer(nil, nil, nil, WithTransportLayerDialer(base))
	require.Same(t, base, unified.tcp.BaseDialer)
	require.Same(t, base, unified.tls.BaseDialer)
	require.Same(t, base, unified.ws.BaseDialer)
	require.Same(t, base, unified.wss.BaseDialer)
}
