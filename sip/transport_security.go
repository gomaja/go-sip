package sip

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net"
	"strings"
	"time"
)

// VerifySIPDomain compares SAN identities, without wildcard or suffix matching.
// RFC 5922 §§7.1–7.3: domain-only SIP URI SANs take precedence over DNS SANs.
// The caller must separately validate the certificate chain and intended usage.
func VerifySIPDomain(cert *x509.Certificate, domain string) error {
	if cert == nil || domain == "" || strings.ContainsAny(domain, "*\x00") {
		return fmt.Errorf("invalid SIP certificate identity %q", domain)
	}
	domain = strings.TrimSuffix(domain, ".")
	var identities []string
	for _, u := range cert.URIs {
		if !strings.EqualFold(u.Scheme, "sip") || u.User != nil {
			continue
		}
		host := u.Hostname()
		if u.Opaque != "" {
			if strings.Contains(u.Opaque, "@") {
				continue
			}
			host = strings.SplitN(strings.SplitN(u.Opaque, ";", 2)[0], "?", 2)[0]
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
		}
		if host != "" {
			identities = append(identities, host)
		}
	}
	if len(identities) == 0 {
		identities = cert.DNSNames
	}
	for _, identity := range identities {
		if !strings.Contains(identity, "*") && !strings.HasPrefix(identity, ".") && strings.EqualFold(strings.TrimSuffix(identity, "."), domain) {
			return nil
		}
	}
	// IP literals are verified against iPAddress SANs, never wildcard DNS names.
	if ip := net.ParseIP(domain); ip != nil && len(cert.URIs) == 0 {
		for _, san := range cert.IPAddresses {
			if san.Equal(ip) {
				return nil
			}
		}
	}
	return fmt.Errorf("certificate does not authorize SIP domain %q", domain)
}

// SIPTLSConfig clones base and installs SIP SAN verification with full chain
// validation (RFC 5922 §§7.1–7.3). An explicit VerifyConnection supplies a custom
// identity policy. Explicit InsecureSkipVerify remains an unsafe caller opt-out;
// connections established that way cannot authorize cross-domain reuse.
func SIPTLSConfig(base *tls.Config, domain string) *tls.Config {
	if base == nil {
		base = &tls.Config{}
	}
	conf := base.Clone()
	// RFC 8996 §§2–3 prohibits TLS 1.0 and 1.1.
	if conf.MinVersion == 0 {
		conf.MinVersion = tls.VersionTLS12
	}
	if conf.ServerName == "" {
		conf.ServerName = domain
	}
	customVerify := conf.VerifyConnection
	if conf.InsecureSkipVerify {
		return conf
	}
	// crypto/tls's HTTPS hostname policy permits wildcards and rejects SIP URI
	// SANs. Replace only that policy; perform chain and EKU verification below.
	conf.InsecureSkipVerify = true // #nosec G402 -- VerifyConnection checks the chain, usage and SIP identity (RFC 5922 §§7.1–7.3).
	conf.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("TLS peer supplied no certificate")
		}
		intermediates := x509.NewCertPool()
		for _, cert := range cs.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		now := time.Now()
		if conf.Time != nil {
			now = conf.Time()
		}
		chains, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: conf.RootCAs, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if err != nil {
			return fmt.Errorf("SIP TLS chain verification: %w", err)
		}
		if !sipChainUsageAllowed(chains) {
			return fmt.Errorf("SIP TLS certificate chain has incompatible extended key usage")
		}
		if customVerify != nil {
			cs.VerifiedChains = chains
			return customVerify(cs)
		}
		return VerifySIPDomain(cs.PeerCertificates[0], domain)
	}
	return conf
}

type sipTLSConn struct {
	net.Conn
	peerName      string
	certificate   *x509.Certificate
	authenticated bool
}

func (c *sipTLSConn) authorizes(domain string) bool {
	if strings.EqualFold(c.peerName, domain) {
		return true
	}
	return c.authenticated && VerifySIPDomain(c.certificate, domain) == nil
}

func secureConnectionAuthorized(c Connection, domain string) bool {
	var raw net.Conn
	switch c := c.(type) {
	case *TCPConnection:
		raw = c.Conn
	case *WSConnection:
		raw = c.Conn
	default:
		return false
	}
	for {
		unwrapper, ok := raw.(interface{ Unwrap() net.Conn })
		if !ok {
			break
		}
		raw = unwrapper.Unwrap()
	}
	if conn, ok := raw.(*sipTLSConn); ok {
		return conn.authorizes(domain)
	}
	if conn, ok := raw.(*tls.Conn); ok {
		state := conn.ConnectionState()
		return len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 && VerifySIPDomain(state.PeerCertificates[0], domain) == nil
	}
	return false
}

func wrapSIPTLS(conn net.Conn, hostname string, authenticated bool) net.Conn {
	stateConn, ok := conn.(*tls.Conn)
	if !ok {
		return &sipTLSConn{Conn: conn, peerName: hostname}
	}
	state := stateConn.ConnectionState()
	var cert *x509.Certificate
	if len(state.PeerCertificates) > 0 {
		cert = state.PeerCertificates[0]
	}
	return &sipTLSConn{Conn: conn, peerName: hostname, certificate: cert, authenticated: authenticated}
}

// RFC 5922 §7.1 requires checking intended usage throughout the chain. Local
// policy accepts the conventional TLS server purpose or the experimental SIP
// domain purpose from RFC 5924 §§4.1, 5; every constrained CA must allow the
// same purpose as the leaf. ExtKeyUsageAny above does not bypass this check.
func sipChainUsageAllowed(chains [][]*x509.Certificate) bool {
	sipOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 20}
	for _, chain := range chains {
		server, sip := true, true
		for _, cert := range chain {
			if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
				continue
			}
			allowServer, allowSIP := false, false
			for _, usage := range cert.ExtKeyUsage {
				if usage == x509.ExtKeyUsageAny {
					allowServer = true
					allowSIP = true
				}
				if usage == x509.ExtKeyUsageServerAuth {
					allowServer = true
				}
			}
			for _, oid := range cert.UnknownExtKeyUsage {
				if oid.Equal(sipOID) {
					allowSIP = true
				}
			}
			server = server && allowServer
			sip = sip && allowSIP
		}
		if server || sip {
			return true
		}
	}
	return false
}
