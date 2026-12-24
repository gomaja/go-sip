package sip

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
)

var ()

// TransportTLS implements the TLS transport.
type TransportTLS struct {
	*TransportTCP

	// rootPool *x509.CertPool
	authenticated bool
	tlsClient     func(conn net.Conn, hostname string) *tls.Conn
}

func (t *TransportTLS) init(par *Parser, dialTLSConf *tls.Config) {
	t.TransportTCP.init(par)
	t.transport = "TLS"
	// p.rootPool = roots
	t.tlsClient = func(conn net.Conn, hostname string) *tls.Conn {
		return tls.Client(conn, SIPTLSConfig(dialTLSConf, hostname))
	}
	t.authenticated = dialTLSConf == nil || !dialTLSConf.InsecureSkipVerify || dialTLSConf.VerifyConnection != nil

}

func (t *TransportTLS) String() string {
	return "Transport<TLS>"
}

// CreateConnection creates TLS connection for TCP transport
func (t *TransportTLS) CreateConnection(ctx context.Context, laddr Addr, raddr Addr, handler MessageHandler) (Connection, error) {
	if t.HandshakeTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.HandshakeTimeout)
		defer cancel()
	}
	raddr.poolDomain = raddr.Hostname
	conn, err := t.pool.addSingleflightContext(ctx, raddr, laddr, t.connectionReuse, false, func(ctx context.Context) (Connection, error) {
		release, ok := t.reserveDial(raddr)
		if !ok {
			return nil, ErrStreamAdmission
		}
		owned := false
		defer func() {
			if !owned {
				release()
			}
		}()
		hostname := raddr.Hostname
		if hostname == "" {
			hostname = raddr.IP.String()
		}

		var tladdr *net.TCPAddr = nil
		if laddr.IP != nil {
			tladdr = &net.TCPAddr{
				IP:   laddr.IP,
				Port: laddr.Port,
				Zone: laddr.Zone,
			}
		}

		traddr := &net.TCPAddr{
			IP:   raddr.IP,
			Port: raddr.Port,
			Zone: raddr.Zone,
		}

		netDialer := t.DialerCreate(optionalTCPAddr(tladdr))

		addr := traddr.String()
		t.log.Debug("Dialing new connection", "raddr", addr)
		// No resolving should happen here
		conn, err := netDialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("dial TCP error: %w", err)
		}

		tlsConn := t.tlsClient(conn, hostname)

		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake error: %w", err)
		}

		t.log.Debug("New connection", "raddr", raddr)
		owned = true
		c := t.newConnection(&admittedConn{Conn: wrapSIPTLS(tlsConn, hostname, t.authenticated), release: release}, 2+TransportIdleConnection)
		// The dialing caller can leave singleflight as soon as its context
		// expires. Give the reader ownership before publishing the connection.
		go t.readConnection(c, c.LocalAddr().String(), c.RemoteAddr().String(), handler)
		return c, nil
	})
	return conn, err
}
