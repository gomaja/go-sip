package sip

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/gobwas/ws"
)

// TransportWSS implements the secure WebSocket transport.
type TransportWSS struct {
	*TransportWS
	authenticated bool
}

func (t *TransportWSS) init(par *Parser, dialTLSConf *tls.Config) {
	// Set before TransportWS.init, which otherwise defaults this to the ws:// scheme.
	if t.DialURI == nil {
		t.DialURI = func(addr string) string { return "wss://" + addr + t.HandshakePath }
	}
	t.TransportWS.init(par)
	t.transport = "WSS"
	t.dialer.TLSConfig = dialTLSConf

	t.dialer.TLSClient = func(conn net.Conn, hostname string) net.Conn {
		return tls.Client(conn, SIPTLSConfig(dialTLSConf, hostname))
	}
	t.authenticated = dialTLSConf == nil || !dialTLSConf.InsecureSkipVerify || dialTLSConf.VerifyConnection != nil

	if t.log == nil {
		t.log = DefaultLogger()
	}
}

func (t *TransportWSS) String() string {
	return "transport<WSS>"
}

// CreateConnection creates WSS connection for TCP transport
// TODO Make this consisten with TCP
func (t *TransportWSS) CreateConnection(ctx context.Context, laddr Addr, raddr Addr, handler MessageHandler) (Connection, error) {
	if t.HandshakeTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.HandshakeTimeout)
		defer cancel()
	}
	raddr.poolDomain = raddr.Hostname
	log := t.log

	// Must have IP resolved
	if raddr.IP == nil {
		return nil, fmt.Errorf("remote address IP not resolved")
	}

	conn, err := t.pool.addSingleflightContext(ctx, raddr, laddr, t.connectionReuse, false, func(ctx context.Context) (Connection, error) {
		release, ok := t.reserve()
		if !ok {
			return nil, ErrStreamAdmission
		}
		owned := false
		defer func() {
			if !owned {
				release()
			}
		}()
		// We need to distict IPAddr vs address with hostname
		// Hostname must be passed for TLS if provided due to certificates check
		hostname := raddr.Hostname
		if hostname == "" {
			hostname = raddr.IP.String()
		}
		addr := net.JoinHostPort(hostname, strconv.Itoa(raddr.Port))

		// USe default unless local address is set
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

		// Make sure we have port set
		if traddr.Port == 0 {
			traddr.Port = 443
		}

		netDialer := &net.Dialer{}
		if t.BaseDialer != nil {
			*netDialer = *t.BaseDialer
		}
		if tladdr != nil {
			netDialer.LocalAddr = tladdr
		}

		log.Debug("Dialing new connection", "raddr", traddr.String())
		dialer := t.DialerCreate(optionalTCPAddr(tladdr))
		if len(dialer.Protocols) == 0 {
			dialer.Protocols = WebSocketProtocols
		}
		dial := dialer.NetDial
		if dial == nil {
			dial = netDialer.DialContext
		}
		conn, err := dial(ctx, "tcp", traddr.String())
		if err != nil {
			return nil, fmt.Errorf("dial TCP error: %w", err)
		}

		setupComplete := false
		cleanupConn := conn
		defer func() {
			if !setupComplete {
				if closeErr := cleanupConn.Close(); closeErr != nil {
					log.Debug("close failed WSS connection", "error", closeErr)
				}
			}
		}()
		log.Debug("Setting up TLS connection", "hostname", hostname)
		tlsClient := dialer.TLSClient
		if tlsClient == nil {
			tlsClient = t.dialer.TLSClient
		}
		tlsConn := tlsClient(conn, hostname)
		cleanupConn = tlsConn

		cancelDone := make(chan struct{})
		stopCancel := context.AfterFunc(ctx, func() {
			// Closing the underlying socket also interrupts a TLS handshake or upgrade.
			if closeErr := conn.Close(); closeErr != nil {
				log.Debug("close canceled WSS setup", "error", closeErr)
			}
			close(cancelDone)
		})
		finishCancellation := sync.OnceFunc(func() {
			if !stopCancel() {
				<-cancelDone
			}
		})
		defer finishCancellation()

		u, err := url.ParseRequestURI(t.DialURI(addr))
		if err != nil {
			return nil, fmt.Errorf("parse request wss uri failed: %w", err)
		}

		// Bound setup by the caller's deadline as well as cancellation.
		if deadline, ok := ctx.Deadline(); ok {
			if err := tlsConn.SetDeadline(deadline); err != nil {
				return nil, fmt.Errorf("set WSS deadline: %w", err)
			}
		}

		br, hs, err := dialer.Upgrade(tlsConn, u)
		if err != nil {
			return nil, fmt.Errorf("failed to upgrade: %w", err)
		}

		if hs.Protocol != "sip" {
			if br != nil {
				ws.PutReader(br)
			}
			return nil, fmt.Errorf("WSS peer did not negotiate sip subprotocol")
		}

		if _, ok := ctx.Deadline(); ok {
			if err := tlsConn.SetDeadline(time.Time{}); err != nil {
				return nil, fmt.Errorf("reset WSS deadline: %w", err)
			}
		}

		// Synchronize with any cancellation already running before transferring ownership.
		finishCancellation()
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		setupComplete = true
		owned = true
		c := t.newConnection(&admittedConn{Conn: wrapWSBuffered(wrapSIPTLS(tlsConn, hostname, t.authenticated), br), release: release}, 2+TransportIdleConnection, true)
		go t.readConnection(c, c.LocalAddr().String(), c.RemoteAddr().String(), handler)
		return c, nil
	})
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, err
	}
	c := conn.(*WSConnection)
	return c, nil
}
