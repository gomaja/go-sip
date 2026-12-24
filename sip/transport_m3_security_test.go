package sip

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestM3SIPCertificateIdentities(t *testing.T) {
	uri, err := url.Parse("sip:domain.example")
	require.NoError(t, err)
	cert := &x509.Certificate{DNSNames: []string{"fallback.example"}, URIs: []*url.URL{uri}}
	require.NoError(t, VerifySIPDomain(cert, "DOMAIN.EXAMPLE"))
	require.Error(t, VerifySIPDomain(cert, "fallback.example"), "SIP URI SAN takes precedence")
	require.Error(t, VerifySIPDomain(&x509.Certificate{DNSNames: []string{"*.example"}}, "domain.example"))
	require.Error(t, VerifySIPDomain(&x509.Certificate{DNSNames: []string{"domain.example"}}, "sub.domain.example"))
	require.NoError(t, VerifySIPDomain(&x509.Certificate{DNSNames: []string{"domain.example"}}, "domain.example"))
}

func TestM3TLSConfigDefault(t *testing.T) {
	original := &tls.Config{}
	conf := SIPTLSConfig(original, "domain.example")
	require.Equal(t, uint16(tls.VersionTLS12), conf.MinVersion)
	require.Zero(t, original.MinVersion)
	require.NotNil(t, conf.VerifyConnection)
	require.Equal(t, "domain.example", conf.ServerName)
	require.Error(t, conf.VerifyConnection(tls.ConnectionState{}))
}

func TestM3SIPSRejectsPlaintext(t *testing.T) {
	for _, tr := range []string{"UDP", "SCTP"} {
		t.Run(tr, func(t *testing.T) {
			l := NewTransportLayer(nil, NewParser(), nil)
			params := NewParams()
			params.Add("transport", tr)
			req := NewRequest(OPTIONS, Uri{Scheme: "sips", Host: "127.0.0.1", UriParams: params})
			req.AppendHeader(&ViaHeader{Transport: tr})
			_, err := l.ClientRequestConnection(context.Background(), req)
			require.ErrorContains(t, err, "SIPS")
		})
	}
	req := NewRequest(OPTIONS, Uri{Scheme: "sips", Host: "domain.example"})
	require.Equal(t, "TLS", req.Transport())
}

func TestM3PoolRejectsClosedAndEvictsAliases(t *testing.T) {
	p := newConnectionPool()
	socket := newPoolCleanupStream()
	c := &TCPConnection{Conn: socket, refcount: 2}
	p.Add("remote", c)
	p.Add("alias", c)
	require.NoError(t, p.Invalidate(c))
	require.Zero(t, p.Size())
	require.Nil(t, p.Get("remote"))
	require.Nil(t, p.Get("alias"))
	_, err := c.TryClose()
	require.NoError(t, err)
	_, err = c.TryClose()
	require.NoError(t, err)
	_, err = c.TryClose()
	require.NoError(t, err)
	require.Zero(t, c.Ref(0))
	require.Equal(t, 1, socket.closes)
}

func TestM3ViaNormalization(t *testing.T) {
	req := NewRequest(OPTIONS, Uri{Host: "example.com"})
	params := NewParams()
	params.Add("rport", "")
	req.AppendHeader(&ViaHeader{Transport: "UDP", Host: "peer.example", Port: 5060, Params: params})
	req.SetSource(net.JoinHostPort("192.0.2.9", "42123"))
	req.SetTransport("UDP")
	l := NewTransportLayer(nil, NewParser(), nil)
	l.handleMessage(req)
	got, _ := req.Via().Params.Get("received")
	require.Equal(t, "192.0.2.9", got)
	got, _ = req.Via().Params.Get("rport")
	require.Equal(t, "42123", got)
}

func TestM3ViaCannotSpoofResponseEndpoint(t *testing.T) {
	for _, host := range []string{"192.0.2.1", "peer.example"} {
		for _, rport := range []bool{false, true} {
			req, err := NewParser().ParseSIP(testRawOptions("spoof"))
			require.NoError(t, err)
			r := req.(*Request)
			r.SetTransport("UDP")
			r.SetSource("192.0.2.1:40000")
			r.Via().Host = host
			r.Via().Params.Add("received", "203.0.113.9")
			want := "192.0.2.1:5060"
			if rport {
				r.Via().Params.Add("rport", "9")
				want = "192.0.2.1:40000"
			}
			l := NewTransportLayer(nil, NewParser(), nil)
			l.handleMessage(r)
			require.Equal(t, want, NewResponseFromRequest(r, 200, "OK", nil).Destination())
		}
	}
}

func TestM3PoolWaitUsesCallersContext(t *testing.T) {
	p := newConnectionPool()
	entered, release := make(chan struct{}), make(chan struct{})
	completed := make(chan error, 1)
	remote := Addr{IP: net.ParseIP("192.0.2.1"), Port: 5060}
	go func() {
		_, err := p.addSingleflight(remote, Addr{}, true, false, func() (Connection, error) {
			close(entered)
			<-release
			return &TCPConnection{Conn: newPoolCleanupStream(), refcount: 2}, nil
		})
		completed <- err
	}()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := p.addSingleflightContext(ctx, remote, Addr{}, true, false, func(context.Context) (Connection, error) { t.Error("unexpected second dial"); return nil, nil })
	require.ErrorIs(t, err, context.DeadlineExceeded)
	close(release)
	require.NoError(t, <-completed)
	require.NoError(t, p.Clear())
}

func TestM3PoolLiveWaiterRetriesCanceledOwner(t *testing.T) {
	p := newConnectionPool()
	remote := Addr{IP: net.ParseIP("192.0.2.1"), Port: 5060}
	entered, release := make(chan struct{}), make(chan struct{})
	ownerCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ownerDone := make(chan error, 1)
	go func() {
		_, err := p.addSingleflightContext(ownerCtx, remote, Addr{}, true, false, func(context.Context) (Connection, error) { close(entered); <-release; return nil, context.Canceled })
		ownerDone <- err
	}()
	<-entered
	cancel()
	require.ErrorIs(t, <-ownerDone, context.Canceled)
	timer := time.AfterFunc(20*time.Millisecond, func() { close(release) })
	defer timer.Stop()
	socket := newPoolCleanupStream()
	want := &TCPConnection{Conn: socket, refcount: 2}
	got, err := p.addSingleflightContext(context.Background(), remote, Addr{}, true, false, func(context.Context) (Connection, error) { return want, nil })
	require.NoError(t, err)
	require.Same(t, want, got)
	require.NoError(t, p.Clear())
}

func TestM3PoolShutdownClosesInflightDial(t *testing.T) {
	p := newConnectionPool()
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	socket := newPoolCleanupStream()
	go func() {
		_, err := p.addSingleflight(Addr{IP: net.ParseIP("192.0.2.1"), Port: 5060}, Addr{}, true, false, func() (Connection, error) {
			close(entered)
			<-release
			return &TCPConnection{Conn: socket, refcount: 2}, nil
		})
		done <- err
	}()
	<-entered
	require.NoError(t, p.Clear())
	close(release)
	require.ErrorIs(t, <-done, net.ErrClosed)
	require.Equal(t, 1, socket.closes)
	require.Zero(t, p.Size())
}
