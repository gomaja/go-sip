//go:build linux

package sip

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/gomaja/go-sctp"
)

// Listen opens an SCTP listener using the transport's association settings.
// The address syntax accepts multiple slash-separated IP addresses.
func (t *TransportSCTP) Listen(network, address string) (*sctp.Listener, error) {
	addr, err := sctp.ResolveAddr(network, address)
	if err != nil {
		return nil, err
	}
	if t.Config.LocalAddr != nil {
		addr, err = sctpTransportAddr(Addr{}, t.Config.LocalAddr)
		if err != nil {
			return nil, err
		}
	}
	conf, err := t.socketConfig()
	if err != nil {
		return nil, err
	}
	return conf.Listen(network, addr)
}

func (t *TransportSCTP) Serve(listener *sctp.Listener, handler MessageHandler) error {
	for {
		conn, err := acceptWithRetry(listener.AcceptSCTP, t.pool.done, t.log)
		if err != nil {
			return err
		}
		if !t.acquire() {
			_ = conn.Close()
			continue
		}
		noDelay := true
		if t.Config.NoDelay != nil {
			noDelay = *t.Config.NoDelay
		}
		if err := conn.SetNoDelay(noDelay); err != nil {
			t.active.Add(-1)
			_ = conn.Close()
			continue
		}
		if err := conn.Subscribe(sctp.EventAssocChange, true); err != nil {
			t.active.Add(-1)
			_ = conn.Close()
			continue
		}
		c := &SCTPConnection{conn: conn, transport: t, refcount: 1 + TransportIdleConnection}
		t.pool.Add(conn.RemoteAddr().String(), c)
		if remote, ok := conn.RemoteAddr().(*sctp.Addr); ok {
			for _, ip := range remote.IPs {
				t.pool.Add(net.JoinHostPort(ip.String(), fmt.Sprint(remote.Port)), c)
			}
		}
		go t.readConnection(c, handler)
	}
}

func (t *TransportSCTP) CreateConnection(ctx context.Context, laddr Addr, raddr Addr, handler MessageHandler) (Connection, error) {
	remote, err := sctpTransportAddr(raddr, t.Config.RemoteAddr)
	if err != nil {
		return nil, err
	}
	if len(remote.IPs) == 0 {
		return nil, errors.New("SCTP remote IP not resolved")
	}
	if remote.Port == 0 {
		remote.Port = 5060
	}
	// Select the local path for the peer actually passed to sctp_connectx
	// (RFC 6458 §9.9), including when RemoteAddr replaces an unresolved peer.
	laddr = t.localBind(laddr, net.IP(remote.IPs[0].AsSlice()))
	local, err := sctpTransportAddr(laddr, t.Config.LocalAddr)
	if err != nil {
		return nil, err
	}
	// Include every configured peer path in the key. Two associations that
	// share a primary address but have different path sets are distinct.
	keyAddr := Addr{Hostname: remote.String()}
	return t.pool.addSingleflightContext(ctx, keyAddr, laddr, t.connectionReuse, false, func(ctx context.Context) (Connection, error) {
		if !t.acquire() {
			return nil, errors.New("SCTP connection limit reached")
		}
		conf, err := t.socketConfig()
		if err != nil {
			t.active.Add(-1)
			return nil, err
		}
		if t.Config.HandshakeTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, t.Config.HandshakeTimeout)
			defer cancel()
		}
		conn, err := conf.Dial(ctx, "sctp", local, remote)
		if err != nil {
			t.active.Add(-1)
			return nil, fmt.Errorf("SCTP dial: %w", err)
		}
		c := &SCTPConnection{conn: conn, transport: t, refcount: 2 + TransportIdleConnection}
		// Register ordinary and multihomed peer identities, so a response on
		// an established association never needs a second association.
		t.pool.Add(conn.RemoteAddr().String(), c)
		for _, ip := range remote.IPs {
			t.pool.Add(net.JoinHostPort(ip.String(), fmt.Sprint(remote.Port)), c)
		}
		go t.readConnection(c, handler)
		return c, nil
	})
}
