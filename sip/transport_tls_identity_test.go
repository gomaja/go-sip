package sip

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/gobwas/ws"
)

type tlsIdentityFixture struct {
	pair    tls.Certificate
	root    *x509.Certificate
	leaf    *x509.Certificate
	rootKey *ecdsa.PrivateKey
}

func tlsIdentityKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
func tlsIdentitySign(t *testing.T, template, parent *x509.Certificate, key, parentKey *ecdsa.PrivateKey) ([]byte, *x509.Certificate) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, cert
}
func newTLSIdentityFixture(t *testing.T, dnsNames []string, uriNames []string, usage []x509.ExtKeyUsage, unknown []asn1.ObjectIdentifier) tlsIdentityFixture {
	t.Helper()
	now := time.Now()
	rootKey := tlsIdentityKey(t)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SIP transport test CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	_, root := tlsIdentitySign(t, rootTemplate, rootTemplate, rootKey, rootKey)
	var uris []*url.URL
	for _, name := range uriNames {
		u, err := url.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		uris = append(uris, u)
	}
	leafKey := tlsIdentityKey(t)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SIP transport test peer"}, DNSNames: dnsNames, URIs: uris, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage, UnknownExtKeyUsage: unknown}
	der, leaf := tlsIdentitySign(t, template, root, leafKey, rootKey)
	return tlsIdentityFixture{pair: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}, root: root, leaf: leaf, rootKey: rootKey}
}
func (f tlsIdentityFixture) roots() *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(f.root)
	return roots
}

type tlsIdentityResolverFunc func(context.Context, ResolveTarget) ([]ResolvedCandidate, error)

func (f tlsIdentityResolverFunc) Resolve(ctx context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
	return f(ctx, target)
}

type tlsIdentityPipe struct{ net.Conn }

func (tlsIdentityPipe) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 5061}
}
func (tlsIdentityPipe) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}
}

// A real TLS handshake and WS upgrade exercise transport configuration and the
// original AUS certificate identity, independently of the maddr dial target.
func tlsIdentityWSSConnection(t *testing.T, fixture tlsIdentityFixture, origin, maddr string) (Connection, error) {
	t.Helper()
	client, server := net.Pipe()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		secured := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{fixture.pair}, MinVersion: tls.VersionTLS12})
		defer func() { _ = secured.Close() }()
		upgrade := ws.Upgrader{Protocol: func(protocol []byte) bool { return string(protocol) == "sip" }}
		if _, err := upgrade.Upgrade(secured); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, secured)
	}()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Error("TLS peer goroutine did not stop")
		}
	})
	transport := &TransportWSS{TransportWS: &TransportWS{DialerCreate: func(net.Addr) ws.Dialer {
		return ws.Dialer{Protocols: []string{"sip"}, NetDial: func(context.Context, string, string) (net.Conn, error) { return tlsIdentityPipe{client}, nil }}
	}}}
	resolver := tlsIdentityResolverFunc(func(_ context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
		want := origin
		if maddr != "" {
			want = maddr
		}
		if target.Host != want {
			t.Errorf("DNS target=%q, want %q", target.Host, want)
		}
		return []ResolvedCandidate{{Target: target.Host, Transport: "WSS", IP: net.ParseIP("192.0.2.1"), Port: 443}}, nil
	})
	layer := NewTransportLayer(nil, NewParser(), &tls.Config{RootCAs: fixture.roots()}, WithTransportLayerResolver(resolver), WithTransportLayerTransports(TransportsConfig{WSS: transport}))
	t.Cleanup(func() { _ = layer.Close() })
	params := NewParams()
	params.Add("transport", "wss")
	if maddr != "" {
		params.Add("maddr", maddr)
	}
	req := NewRequest(OPTIONS, Uri{Scheme: "sips", Host: origin, UriParams: params})
	req.AppendHeader(&ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "WSS", Host: "192.0.2.2", Port: 5061})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return layer.ClientRequestConnection(ctx, req)
}

func TestTLSIdentityWSSHandshake(t *testing.T) {
	for _, tc := range []struct {
		name              string
		dns, uris         []string
		origin, maddr     string
		tamper, wantError bool
	}{
		{name: "maddr cannot replace origin identity", dns: []string{"attacker.test"}, origin: "victim.test", maddr: "attacker.test", wantError: true},
		{name: "URI SAN only", uris: []string{"sip:victim.test"}, origin: "victim.test", maddr: "proxy.test"},
		{name: "exact DNS SAN", dns: []string{"victim.test"}, origin: "victim.test", maddr: "proxy.test"},
		{name: "wildcard rejected", dns: []string{"*.test"}, origin: "victim.test", wantError: true},
		{name: "signature tamper rejected", dns: []string{"victim.test"}, origin: "victim.test", tamper: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newTLSIdentityFixture(t, tc.dns, tc.uris, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
			if tc.tamper {
				der := fixture.pair.Certificate[0]
				der[len(der)-1] ^= 1
			}
			conn, err := tlsIdentityWSSConnection(t, fixture, tc.origin, tc.maddr)
			if tc.wantError {
				if err == nil {
					t.Fatal("unauthorized TLS peer accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !secureConnectionAuthorized(conn, tc.origin) {
				t.Fatal("authenticated connection does not authorize original SIP domain")
			}
			if secureConnectionAuthorized(conn, "other.test") {
				t.Fatal("authenticated connection authorizes unrelated SIP domain")
			}
		})
	}
}

func TestTLSIdentitySIPUsageAndChainValidation(t *testing.T) {
	sipUsage := []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 20}}
	for _, tc := range []struct {
		name      string
		usage     []x509.ExtKeyUsage
		unknown   []asn1.ObjectIdentifier
		wantError bool
	}{
		{name: "SIP domain EKU", unknown: sipUsage},
		{name: "legacy server EKU", usage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{name: "no EKU"},
		{name: "any EKU", usage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}},
		{name: "client-only EKU rejected", usage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, wantError: true},
		{name: "code-signing-only EKU rejected", usage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, wantError: true},
		{name: "unknown-purpose-only EKU rejected", unknown: []asn1.ObjectIdentifier{{1, 2, 3, 4}}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newTLSIdentityFixture(t, nil, []string{"sip:domain.test"}, tc.usage, tc.unknown)
			conf := SIPTLSConfig(&tls.Config{RootCAs: fixture.roots()}, "domain.test")
			err := conf.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{fixture.leaf}})
			if (err != nil) != tc.wantError {
				t.Fatalf("verification error=%v, wantError=%t", err, tc.wantError)
			}
		})
	}
}

func TestTLSIdentitySIPUsageCannotBypassIntermediateConstraints(t *testing.T) {
	fixture := newTLSIdentityFixture(t, []string{"domain.test"}, nil, nil, nil)
	key := tlsIdentityKey(t)
	intermediateTemplate := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Client-auth-only intermediate"}, NotBefore: fixture.root.NotBefore, NotAfter: fixture.root.NotAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	_, intermediate := tlsIdentitySign(t, intermediateTemplate, fixture.root, key, fixture.rootKey)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(4), DNSNames: []string{"domain.test"}, NotBefore: fixture.root.NotBefore, NotAfter: fixture.root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 20}}}
	_, leaf := tlsIdentitySign(t, leafTemplate, intermediate, tlsIdentityKey(t), key)
	conf := SIPTLSConfig(&tls.Config{RootCAs: fixture.roots()}, "domain.test")
	if err := conf.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, intermediate}}); err == nil {
		t.Fatal("SIP leaf bypassed client-auth-only intermediate EKU constraint")
	}
}

func TestTLSIdentityCustomVerificationReceivesVerifiedChain(t *testing.T) {
	fixture := newTLSIdentityFixture(t, []string{"domain.test"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	called := false
	conf := SIPTLSConfig(&tls.Config{RootCAs: fixture.roots(), VerifyConnection: func(state tls.ConnectionState) error {
		called = true
		if len(state.VerifiedChains) == 0 {
			t.Error("custom verifier did not receive the validated chain")
		}
		return nil
	}}, "domain.test")
	if err := conf.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{fixture.leaf}}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("custom verifier was not called")
	}
}
