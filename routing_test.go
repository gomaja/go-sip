package gosip

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/gomaja/go-sip/siptest"
	"github.com/stretchr/testify/require"
)

type routingDNS struct{}

func (routingDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}}, nil
}
func (routingDNS) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, nil
}

func TestRoutingProxyTargets(t *testing.T) {
	p, req := proxyTestSetup(t)
	req.SetTransport("UDP")
	for _, host := range []string{"127.0.0.1", "edge.test"} {
		t.Run(host, func(t *testing.T) {
			out, _, err := p.prepare(req, sip.Uri{Scheme: "sip", Host: host})
			require.NoError(t, err)
			require.Equal(t, host+":5060", out.Destination())
			layer := sip.NewTransportLayer(nil, nil, nil, sip.WithTransportLayerResolver(&sip.DNSResolver{DNS: routingDNS{}}))
			defer func() { _ = layer.Close() }()
			c, err := layer.ClientRequestConnection(t.Context(), out)
			require.NoError(t, err)
			_, err = c.TryClose()
			require.NoError(t, err)
		})
	}
	for _, port := range []int{0, 5071} {
		out, _, err := p.prepare(req, sip.Uri{Scheme: "sips", Host: "secure.test", Port: port})
		require.NoError(t, err)
		require.Equal(t, "TLS", out.Transport())
		require.Equal(t, "TLS", out.Via().Transport)
		require.Equal(t, "UDP", req.Transport())
		resolver := routingResolver(func(_ context.Context, target sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
			require.Equal(t, sip.ResolveTarget{Host: "secure.test", Port: port, ExplicitPort: port != 0, Secure: true}, target)
			return []sip.ResolvedCandidate{{IP: net.IPv4(127, 0, 0, 1), Transport: "UDP", Port: 5060}}, nil
		})
		layer := sip.NewTransportLayer(nil, nil, nil, sip.WithTransportLayerResolver(resolver))
		_, err = layer.ClientRequestConnection(t.Context(), out)
		require.ErrorContains(t, err, "insecure transport")
		require.NoError(t, layer.Close())
	}
}

func TestRoutingStrictDialogAndProxy(t *testing.T) {
	p, req := proxyTestSetup(t)
	routes := []sip.Uri{{Scheme: "sips", Host: "strict.test"}, {Scheme: "sip", Host: "loose.test", UriParams: sip.HeaderParams{{K: "lr"}}}}
	dialog := sip.NewRequest(sip.BYE, req.Recipient)
	applyDialogRoute(dialog, req.Recipient, routes)
	for _, uri := range routes {
		req.AppendHeader(&sip.RouteHeader{Address: uri})
	}
	forwarded, _, err := p.prepare(req, routes[0])
	require.NoError(t, err)
	for _, r := range []*sip.Request{dialog, forwarded} {
		require.Equal(t, "strict.test", r.Recipient.Host)
		require.Equal(t, "loose.test", r.Route().Address.Host)
		require.Equal(t, "strict.test:5061", r.Destination())
		require.Equal(t, "TLS", r.Transport())
	}
}

type routingResolver func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error)

func (f routingResolver) Resolve(ctx context.Context, target sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
	return f(ctx, target)
}

func TestRoutingCancelSRVAndMaddr(t *testing.T) {
	for _, mode := range []string{"reuse", "redial", "closedFlow"} {
		t.Run(mode, func(t *testing.T) {
			closed := mode != "reuse"
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer func() { _ = listener.Close() }()
			port := listener.Addr().(*net.TCPAddr).Port
			calls := 0
			resolver := routingResolver(func(_ context.Context, target sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
				calls++
				require.Equal(t, "pool.test", target.Host)
				require.False(t, target.ExplicitPort)
				return []sip.ResolvedCandidate{{Target: "srv.test.", Transport: "TCP", IP: net.IPv4(127, 0, 0, 1), Port: port}}, nil
			})
			layer := sip.NewTransportLayer(nil, nil, nil, sip.WithTransportLayerResolver(resolver))
			defer func() { _ = layer.Close() }()
			txl := sip.NewTransactionLayer(layer)
			defer txl.Close()
			inv, _, _ := createTestInvite(t, "sip:peer@example.com;transport=tcp;maddr=pool.test", "tcp", "127.0.0.1:5060")
			inv.SetDestination("")
			ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
			defer stop()
			if mode == "closedFlow" {
				seed, err := layer.ClientRequestConnection(ctx, inv.Clone())
				require.NoError(t, err)
				defer func() { _, _ = seed.TryClose() }()
				inv.Flow = "outbound"
				require.NoError(t, layer.BindFlow("tcp", inv.Flow, "", seed))
			}
			tx, err := txl.Request(ctx, inv)
			require.NoError(t, err)
			defer tx.Terminate()
			original := tx.Connection()
			layer.Pool("tcp").Delete(listener.Addr().String())
			if closed {
				require.NoError(t, original.Close())
			}
			cancel := sip.NewCancelRequest(inv)
			require.Equal(t, inv.Via(), cancel.Via())
			require.Equal(t, listener.Addr().String(), cancel.Destination())
			c, err := layer.ClientRequestConnection(ctx, cancel)
			require.NoError(t, err)
			defer func() { _, _ = c.TryClose() }()
			require.Equal(t, 1, calls)
			if closed {
				require.NotSame(t, original, c)
			} else {
				require.Same(t, original, c)
			}
			require.Equal(t, listener.Addr().String(), c.(*sip.TCPConnection).RemoteAddr().String())
		})
	}
}

func TestRoutingStrictAckOverridesInviteTransport(t *testing.T) {
	_, inv := proxyTestSetup(t)
	inv.SetTransport("UDP")
	res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
	res.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "target.test"}})
	res.AppendHeader(&sip.RecordRouteHeader{Address: sip.Uri{Scheme: "sips", Host: "strict.test"}})
	ack := newAckRequestUAC(inv, res, nil)
	applyDialogRoute(ack, res.Contact().Address, dialogRouteSet(res.GetHeaders("Record-Route"), true))
	require.Equal(t, "TLS", ack.Transport())
}

func TestRoutingProxyFailover(t *testing.T) {
	var candidates []sip.ResolvedCandidate
	var listeners []*net.UDPConn
	for range 2 {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		listeners = append(listeners, c)
		a := c.LocalAddr().(*net.UDPAddr)
		candidates = append(candidates, sip.ResolvedCandidate{Transport: "UDP", IP: a.IP, Port: a.Port})
	}
	resolver := routingResolver(func(_ context.Context, _ sip.ResolveTarget) ([]sip.ResolvedCandidate, error) { return candidates, nil })
	ua, err := NewUA(WithUserAgentTransportLayerOptions(sip.WithTransportLayerResolver(resolver)))
	require.NoError(t, err)
	defer func() { _ = ua.Close() }()
	client, err := NewClient(ua, WithClientAddr("127.0.0.2:5060"))
	require.NoError(t, err)
	proxy, req := proxyTestSetup(t)
	proxy.Client = client
	tx := newBridgeTestTx()
	done := make(chan error, 1)
	go func() { done <- proxy.HandleRequest(t.Context(), req, tx) }()
	var first string
	for i, c := range listeners {
		require.NoError(t, c.SetReadDeadline(time.Now().Add(4*time.Second)))
		data := make([]byte, 4096)
		n, remote, err := c.ReadFromUDP(data)
		require.NoError(t, err)
		msg, err := sip.NewParser().ParseSIP(data[:n])
		require.NoError(t, err)
		r := msg.(*sip.Request)
		require.Equal(t, "127.0.0.2", r.Via().Host)
		require.Equal(t, 5060, r.Via().Port)
		branch := r.Via().Params.GetOr("branch", "")
		codes := []int{100, 503}
		if i == 0 {
			first = branch
		} else {
			require.NotEqual(t, first, branch)
			require.Len(t, branch, len(first))
			require.Greater(t, len(first), 64)
			require.Equal(t, first[len(first)-64:], branch[len(branch)-64:])
			codes = []int{200}
		}
		for _, code := range codes {
			response := sip.NewResponseFromRequest(r, code, "test", nil)
			wire, err := response.Marshal()
			require.NoError(t, err)
			_, err = c.WriteToUDP(wire, remote)
			require.NoError(t, err)
		}
	}
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(4 * time.Second):
		t.Fatal("proxy did not relay final response")
	}
	require.Len(t, tx.result(), 1)
	require.Equal(t, 200, tx.result()[0].StatusCode)
}

func TestRoutingSecureTargetStrictRouter(t *testing.T) {
	p, req := proxyTestSetup(t)
	req.Recipient.Scheme = "sips"
	routes := []sip.Uri{{Scheme: "sip", Host: "strict.test"}, {Scheme: "sip", Host: "loose.test", UriParams: sip.HeaderParams{{K: "lr"}}}}
	for _, u := range routes {
		req.AppendHeader(&sip.RouteHeader{Address: u})
	}
	out, _, err := p.prepare(req, routes[0])
	require.NoError(t, err)
	d := sip.NewRequest(sip.BYE, req.Recipient)
	applyDialogRoute(d, req.Recipient, routes)
	for _, r := range []*sip.Request{d, out} {
		require.Equal(t, "sips", r.Recipient.Scheme)
		require.Equal(t, "strict.test:5061", r.Destination())
		require.Equal(t, "TLS", r.Transport())
		for _, u := range dialogRouteSet(r.GetHeaders("Route"), false) {
			require.Equal(t, "sips", u.Scheme)
		}
		l := sip.NewTransportLayer(nil, nil, nil, sip.WithTransportLayerResolver(routingResolver(func(_ context.Context, target sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
			require.True(t, target.Secure)
			require.Equal(t, "strict.test", target.Host)
			return []sip.ResolvedCandidate{{Transport: "UDP", IP: net.IPv4(127, 0, 0, 1), Port: 5060}}, nil
		})))
		if r.Via() == nil {
			r.AppendHeader(&sip.ViaHeader{Transport: "UDP"})
		}
		_, err = l.ClientRequestConnection(t.Context(), r)
		require.ErrorContains(t, err, "insecure transport")
		require.NoError(t, l.Close())
	}
	require.Equal(t, "sip", req.Route().Address.Scheme)
}

func TestRoutingPolicyBeforeSuppliedRoutes(t *testing.T) {
	for _, loose := range []bool{true, false} {
		p, r := proxyTestSetup(t)
		router := sip.Uri{Scheme: "sip", Host: "supplied.test"}
		if loose {
			router.UriParams.Add("lr", "")
		}
		r.AppendHeader(&sip.RouteHeader{Address: router})
		for _, scheme := range []string{"sips", "sip"} {
			gateway := sip.Uri{Scheme: scheme, Host: "gateway.test", Port: 5071}
			_, code, err := p.prepare(r, gateway)
			require.Error(t, err)
			require.Equal(t, 502, code)
			gateway.UriParams.Add("lr", "")
			out, _, err := p.prepare(r, gateway)
			require.NoError(t, err)
			require.Equal(t, gateway, out.NextHop())
			require.Equal(t, r.Recipient, out.Recipient)
			require.Equal(t, []sip.Uri{gateway, router}, dialogRouteSet(out.GetHeaders("Route"), false))
			if scheme == "sips" {
				require.Equal(t, "TLS", out.Transport())
			}
		}
	}
}

type rejectCancelTx struct{ *bridgeTestTx }

func (rejectCancelTx) OnCancel(sip.FnTxCancel) bool            { return false }
func (rejectCancelTx) DelegateCancel(func(*sip.Request)) error { return sip.ErrTransactionCanceled }

func TestRoutingProxyCancelSetup(t *testing.T) {
	p, req := proxyTestSetup(t)
	tx := newBridgeTestTx()
	calls := 0
	l := routingResolver(func(ctx context.Context, _ sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
		calls++
		tx.cancel(sip.NewCancelRequest(req))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
			t.Error("CANCEL did not interrupt setup")
			return nil, net.ErrClosed
		}
	})
	ua, err := NewUA(WithUserAgentTransportLayerOptions(sip.WithTransportLayerResolver(l)))
	require.NoError(t, err)
	defer func() { _ = ua.Close() }()
	p.Client, err = NewClient(ua, WithClientAddr("127.0.0.1:5060"))
	require.NoError(t, err)
	require.ErrorIs(t, p.HandleRequest(t.Context(), req, rejectCancelTx{tx}), sip.ErrTransactionCanceled)
	require.Zero(t, calls)
	require.ErrorIs(t, p.HandleRequest(t.Context(), req, tx), sip.ErrTransactionCanceled)
	require.Equal(t, 1, calls)
	// Delegation succeeded, but setup was interrupted before any INVITE
	// went out. Only the proxy can finish the upstream transaction.
	require.Len(t, tx.result(), 1)
	require.Equal(t, 487, tx.result()[0].StatusCode)
}

func routingSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func readRoutingRequest(t *testing.T, c *net.UDPConn) (*sip.Request, *net.UDPAddr) {
	t.Helper()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
	data := make([]byte, 8192)
	n, addr, err := c.ReadFromUDP(data)
	require.NoError(t, err)
	m, err := sip.NewParser().ParseSIP(data[:n])
	require.NoError(t, err)
	return m.(*sip.Request), addr
}

func writeRoutingResponse(t *testing.T, c *net.UDPConn, addr *net.UDPAddr, res *sip.Response) {
	t.Helper()
	data, err := res.Marshal()
	require.NoError(t, err)
	_, err = c.WriteToUDP(data, addr)
	require.NoError(t, err)
}

func routingClient(t *testing.T, resolver routingResolver, opts ...ClientOption) *Client {
	t.Helper()
	ua, err := NewUA(WithUserAgentTransportLayerOptions(sip.WithTransportLayerResolver(resolver)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = ua.Close() })
	client, err := NewClient(ua, opts...)
	require.NoError(t, err)
	return client
}

func TestRoutingProxyFinalsAndCancellation(t *testing.T) {
	for _, mode := range []string{"fork", "503", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			p, req := proxyTestSetup(t)
			a, b := routingSocket(t), routingSocket(t)
			p.Client = routingClient(t, func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
				var routes []sip.ResolvedCandidate
				for _, c := range []*net.UDPConn{a, b} {
					addr := c.LocalAddr().(*net.UDPAddr)
					routes = append(routes, sip.ResolvedCandidate{Transport: "UDP", IP: addr.IP, Port: addr.Port})
				}
				return routes, nil
			}, WithClientAddr("127.0.0.1:5060"))
			tx := newBridgeTestTx()
			secondReceived := make(chan struct{}, 1)
			if mode == "fork" {
				p.Client.TransportLayer().OnMessage(func(msg sip.Message) {
					if msg.To().Params.GetOr("tag", "") == "second" {
						select {
						case secondReceived <- struct{}{}:
						default:
						}
					}
				})
				tx.onResponse = func(res *sip.Response) {
					if res.To().Params.GetOr("tag", "") == "first" {
						// Force the second response to reach the client FSM before
						// the proxy finishes forwarding and installs its hook.
						select {
						case <-secondReceived:
						case <-time.After(2 * time.Second):
							t.Error("missing second 2xx")
						}
					}
				}
			}
			done := make(chan error, 1)
			go func() { done <- p.HandleRequest(t.Context(), req, tx) }()
			first, remote := readRoutingRequest(t, a)
			writeRoutingResponse(t, a, remote, sip.NewResponseFromRequest(first, 100, "Trying", nil))
			writeRoutingResponse(t, a, remote, sip.NewResponseFromRequest(first, 503, "Unavailable", nil))
			next, peer := readRoutingRequest(t, b)
			require.True(t, next.IsInvite())
			require.NotEqual(t, first.Via().Params.GetOr("branch", ""), next.Via().Params.GetOr("branch", ""))
			switch mode {
			case "503":
				failure := sip.NewResponseFromRequest(next, 503, "Unavailable", nil)
				failure.AppendHeader(sip.NewHeader("Retry-After", "90"))
				writeRoutingResponse(t, b, peer, failure)
			case "fork":
				for _, tag := range []string{"first", "second"} {
					success := sip.NewResponseFromRequest(next, 200, "OK", nil)
					success.To().Params.Add("tag", tag)
					writeRoutingResponse(t, b, peer, success)
				}
			case "cancel":
				tx.cancel(sip.NewCancelRequest(req))
				require.NoError(t, b.SetReadDeadline(time.Now().Add(60*time.Millisecond)))
				_, _, err := b.ReadFromUDP(make([]byte, 4096))
				require.ErrorIs(t, err, os.ErrDeadlineExceeded, "B received CANCEL before its first provisional")
				writeRoutingResponse(t, b, peer, sip.NewResponseFromRequest(next, 100, "Trying", nil))
				cancel, source := readRoutingRequest(t, b)
				require.True(t, cancel.IsCancel())
				require.Equal(t, next.Via(), cancel.Via())
				require.Equal(t, peer, source)
				writeRoutingResponse(t, b, source, sip.NewResponseFromRequest(cancel, 200, "OK", nil))
				writeRoutingResponse(t, b, peer, sip.NewResponseFromRequest(next, 487, "Request Terminated", nil))
			}
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("proxy stalled")
			}
			switch mode {
			case "fork":
				require.Eventually(t, func() bool { return len(tx.result()) == 2 }, time.Second, time.Millisecond)
				for i, tag := range []string{"first", "second"} {
					res := tx.result()[i]
					require.Equal(t, tag, res.To().Params.GetOr("tag", ""))
					require.Len(t, res.GetHeaders("Via"), 1)
				}
			case "503":
				require.Len(t, tx.result(), 1)
				require.Equal(t, 500, tx.result()[0].StatusCode)
				require.Nil(t, tx.result()[0].GetHeader("Retry-After"))
			case "cancel":
				require.Equal(t, 487, tx.result()[0].StatusCode)
			}
		})
	}
}

func TestRoutingMixedTransportDigest(t *testing.T) {
	for _, code := range []int{401, 407} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			tcp, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer func() { _ = tcp.Close() }()
			server := sip.NewTransportLayer(nil, nil, nil)
			defer func() { _ = server.Close() }()
			requests := make(chan sip.Message, 4)
			server.OnMessage(func(m sip.Message) { requests <- m })
			go func() { _ = server.ServeTCP(tcp) }()
			udp := routingSocket(t)
			addr := udp.LocalAddr().(*net.UDPAddr)
			calls := 0
			client := routingClient(t, func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
				calls++
				return []sip.ResolvedCandidate{{Transport: "TCP", IP: addr.IP, Port: tcp.Addr().(*net.TCPAddr).Port}, {Transport: "UDP", IP: addr.IP, Port: addr.Port}}, nil
			}, WithClientConnectionAddr("127.0.0.1:0"))
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			req := sip.NewRequest(sip.INVITE, sip.Uri{Scheme: "sip", Host: "peer.test"})
			tx, err := client.TransactionRequest(ctx, req)
			require.NoError(t, err)
			defer tx.Terminate()
			select {
			case msg := <-requests:
				a := msg.(*sip.Request)
				require.Equal(t, "TCP", a.Via().Transport)
				require.Equal(t, a.Source(), net.JoinHostPort(a.Via().Host, strconv.Itoa(a.Via().Port)))
				require.NoError(t, server.WriteMsg(sip.NewResponseFromRequest(a, 503, "Unavailable", nil)))
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			b, source := readRoutingRequest(t, udp)
			require.Equal(t, "UDP", b.Via().Transport)
			require.False(t, b.Via().Params.Has("rport"))
			require.Equal(t, source.Port, b.Via().Port)
			require.Equal(t, source.IP.String(), b.Via().Host)
			require.Equal(t, addr.String(), req.Destination())
			require.Equal(t, "UDP", req.Transport())
			snapshot := req.Clone()
			require.Equal(t, "UDP", snapshot.Transport())
			require.Empty(t, snapshot.MessageData.Transport())
			bye := sip.NewRequest(sip.BYE, sip.Uri{Host: "target.test"})
			inheritDialogTransport(bye, req)
			require.Empty(t, bye.MessageData.Transport(), "a domain can discover a new transport")
			direct := sip.NewRequest(sip.BYE, sip.Uri{Host: addr.IP.String(), Port: addr.Port})
			inheritDialogTransport(direct, req)
			require.Equal(t, "UDP", direct.MessageData.Transport())
			authenticate, authorization := "WWW-Authenticate", "Authorization"
			if code == 407 {
				authenticate, authorization = "Proxy-Authenticate", "Proxy-Authorization"
			}
			res := sip.NewResponseFromRequest(b, code, "Challenge", nil)
			res.AppendHeader(sip.NewHeader(authenticate, `Digest realm="peer.test", nonce="nonce", algorithm=SHA-256, qop="auth"`))
			// RFC 3261 §18.2.2: return the response to the actual sent-by.
			writeRoutingResponse(t, udp, &net.UDPAddr{IP: net.ParseIP(b.Via().Host), Port: b.Via().Port}, res)
			challenge, err := waitDigestResponse(ctx, tx)
			require.NoError(t, err)
			tx.Release()
			retry, err := client.TransactionDigestAuth(ctx, req, challenge, DigestAuth{Username: "user", Password: "secret"})
			require.NoError(t, err)
			defer retry.Terminate()
			ack, firstSource := readRoutingRequest(t, udp)
			auth, reply := readRoutingRequest(t, udp)
			if auth.IsAck() {
				ack, auth = auth, ack
				reply = firstSource
			}
			require.True(t, ack.IsAck())
			require.True(t, auth.IsInvite())
			require.NotNil(t, auth.GetHeader(authorization))
			require.Equal(t, b.CSeq().SeqNo+1, auth.CSeq().SeqNo)
			require.NotEqual(t, b.Via().Params.GetOr("branch", ""), auth.Via().Params.GetOr("branch", ""))
			require.Equal(t, 1, calls)
			writeRoutingResponse(t, udp, reply, sip.NewResponseFromRequest(auth, 200, "OK", nil))
			final, err := waitDigestResponse(ctx, retry)
			require.NoError(t, err)
			require.Equal(t, 200, final.StatusCode)
		})
	}
}

func TestRoutingDialogCancelPin(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		t.Run(side, func(t *testing.T) {
			peer := routingSocket(t)
			addr := peer.LocalAddr().(*net.UDPAddr)
			calls := 0
			client := routingClient(t, func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
				calls++
				if calls > 1 {
					return nil, net.ErrClosed
				}
				return []sip.ResolvedCandidate{{Transport: "UDP", IP: addr.IP, Port: addr.Port}}, nil
			})
			invite, _, _ := createTestInvite(t, "sip:peer@first.test", "udp", "127.0.0.1:5060")
			invite.SetNextHop(sip.Uri{Scheme: "sip", Host: "srv.test"})
			tx, err := client.TransactionRequest(t.Context(), invite)
			require.NoError(t, err)
			defer tx.Terminate()
			sent, source := readRoutingRequest(t, peer)
			writeRoutingResponse(t, peer, source, sip.NewResponseFromRequest(sent, 100, "Trying", nil))
			select {
			case <-tx.Responses():
			case <-time.After(2 * time.Second):
				t.Fatal("missing provisional")
			}
			// Remove both pool aliases. Only the copied pin can use this socket.
			pool := client.TransportLayer().Pool("udp")
			conn := tx.(*sip.ClientTx).Connection()
			pool.Delete(addr.String())
			pool.Delete(conn.LocalAddr().String())
			initial, _, _ := createTestInvite(t, "sip:original@other.test", "tcp", "127.0.0.1:5060")
			initial.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "changed.test"}})
			answer := sip.NewResponseFromRequest(initial, 200, "OK", nil)
			answer.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "changed.test"}})
			ua := &DialogUA{Client: client, RewriteContact: true}
			cancel := sip.NewCancelRequest(invite)
			var ct sip.ClientTransaction
			if side == "client" {
				s := &DialogClientSession{Dialog: Dialog{InviteRequest: initial, InviteResponse: answer}, UA: ua}
				s.Init()
				ct, err = s.TransactionRequest(t.Context(), cancel)
			} else {
				s := &DialogServerSession{Dialog: Dialog{InviteRequest: initial, InviteResponse: answer}, ua: ua}
				s.Init()
				ct, err = s.TransactionRequest(t.Context(), cancel)
			}
			require.NoError(t, err)
			defer ct.Terminate()
			require.Same(t, conn, ct.(*sip.ClientTx).Connection())
			require.Equal(t, 1, calls)
			received, remote := readRoutingRequest(t, peer)
			require.Equal(t, source, remote)
			require.True(t, received.IsCancel())
			require.Equal(t, sent.Via(), received.Via())
			require.Equal(t, sent.Recipient, received.Recipient)
			require.NoError(t, conn.Close())
		})
	}
}

func TestRoutingSecureOutboundProxy(t *testing.T) {
	proxy := sip.Uri{Scheme: "sip", Host: "outbound.test", UriParams: sip.HeaderParams{{K: "transport", V: "tcp"}}}
	client, err := NewClient(nil, WithClientOutboundProxy(proxy))
	require.NoError(t, err)
	for _, scheme := range []string{"sips", "sip"} {
		req := sip.NewRequest(sip.OPTIONS, sip.Uri{Scheme: scheme, Host: "target.test"})
		req.AppendHeader(&sip.RouteHeader{Address: sip.Uri{Scheme: "sip", Host: "edge.test", UriParams: sip.HeaderParams{{K: "lr"}}}})
		client.prepareWireRequest(req)
		client.prepareWireRequest(req)
		routes := dialogRouteSet(req.GetHeaders("Route"), false)
		require.Len(t, routes, 2)
		require.Equal(t, "outbound.test", req.NextHop().Host)
		for _, route := range routes {
			require.Equal(t, scheme, route.Scheme)
		}
		if scheme == "sips" {
			require.Equal(t, "TLS", req.Transport())
			require.Contains(t, req.String(), "Route: <sips:outbound.test")
		} else {
			require.Equal(t, "TCP", req.Transport())
		}
	}
	require.Equal(t, "sip", client.outboundProxy.Scheme)
}

func TestRoutingEquivalentProxyPolicy(t *testing.T) {
	for _, loose := range []bool{false, true} {
		p, req := proxyTestSetup(t)
		router := sip.Uri{Scheme: "sip", User: "alice", Host: "Edge.test", UriParams: sip.HeaderParams{{K: "transport", V: "tcp"}, {K: "ext", V: "One"}}}
		policy := sip.Uri{Scheme: "SIP", User: "%61lice", Host: "EDGE.TEST", UriParams: sip.HeaderParams{{K: "EXT", V: "one"}, {K: "Transport", V: "TCP"}}}
		if loose {
			router.UriParams.Add("lr", "")
			policy.UriParams.Add("lr", "")
		}
		req.AppendHeader(&sip.RouteHeader{Address: router})
		out, _, err := p.prepare(req, policy)
		require.NoError(t, err)
		require.Equal(t, router, out.NextHop())
		require.Len(t, out.GetHeaders("Route"), 1)
		if !loose {
			policy.User = "Alice"
			_, code, err := p.prepare(req, policy)
			require.Error(t, err)
			require.Equal(t, 502, code)
		}
	}
}

func TestRoutingProxy503ThenTransportError(t *testing.T) {
	for _, method := range []sip.RequestMethod{sip.INVITE, sip.OPTIONS} {
		for _, failure := range []string{"close", "family"} {
			t.Run(string(method)+"/"+failure, func(t *testing.T) {
				p, req := proxyTestSetup(t)
				req.Method, req.CSeq().MethodName = method, method
				a := routingSocket(t)
				b, err := net.Listen("tcp4", "127.0.0.1:0")
				require.NoError(t, err)
				defer func() { _ = b.Close() }()
				ip := net.IPv4(127, 0, 0, 1)
				nextIP := ip
				if failure == "family" {
					req.Laddr.IP = ip
					nextIP = net.IPv6loopback
				}
				p.Client = routingClient(t, func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
					return []sip.ResolvedCandidate{
						{Transport: "UDP", IP: ip, Port: a.LocalAddr().(*net.UDPAddr).Port},
						{Transport: "TCP", IP: nextIP, Port: b.Addr().(*net.TCPAddr).Port},
					}, nil
				}, WithClientAddr("127.0.0.1:5060"))
				tx := newBridgeTestTx()
				done := make(chan error, 1)
				go func() { done <- p.HandleRequest(t.Context(), req, tx) }()
				first, remote := readRoutingRequest(t, a)
				writeRoutingResponse(t, a, remote, sip.NewResponseFromRequest(first, 503, "Unavailable", nil))
				if failure == "close" {
					require.NoError(t, b.(*net.TCPListener).SetDeadline(time.Now().Add(3*time.Second)))
					conn, err := b.Accept()
					require.NoError(t, err)
					require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
					buf := make([]byte, len(method)+1)
					_, err = io.ReadFull(conn, buf)
					require.NoError(t, err)
					require.Equal(t, string(method)+" ", string(buf))
					require.NoError(t, conn.Close())
				}
				select {
				case err := <-done:
					require.Len(t, tx.result(), 1)
					require.Equal(t, 500, tx.result()[0].StatusCode)
					require.NoError(t, err)
				case <-time.After(3 * time.Second):
					t.Fatal("proxy did not finish after transport failure")
				}
			})
		}
	}
}

func TestRoutingDigestGrowsPastUDPMTU(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = tcp.Close() }()
	addr := tcp.Addr().(*net.TCPAddr)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.IP, Port: addr.Port})
	require.NoError(t, err)
	defer func() { _ = udp.Close() }()
	server := sip.NewTransportLayer(nil, nil, nil)
	defer func() { _ = server.Close() }()
	got := make(chan sip.Message, 1)
	server.OnMessage(func(m sip.Message) { got <- m })
	go func() { _ = server.ServeTCP(tcp) }()
	calls := 0
	client := routingClient(t, func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
		calls++
		return []sip.ResolvedCandidate{{IP: addr.IP, Port: addr.Port, Transport: "UDP"}}, nil
	}, WithClientAddr("127.0.0.1:5060"))
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	req := sip.NewRequest(sip.OPTIONS, sip.Uri{Scheme: "sip", Host: "peer.test"})
	req.AppendHeader(sip.NewHeader("X-Padding", strings.Repeat("x", 850)))
	tx, err := client.TransactionRequest(ctx, req)
	require.NoError(t, err)
	defer tx.Terminate()
	first, peer := readRoutingRequest(t, udp)
	require.LessOrEqual(t, len(first.String()), 1300)
	challenge := sip.NewResponseFromRequest(first, 401, "Unauthorized", nil)
	challenge.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="peer.test", nonce="nonce", algorithm=SHA-256, qop="auth"`))
	writeRoutingResponse(t, udp, peer, challenge)
	res, err := waitDigestResponse(ctx, tx)
	require.NoError(t, err)
	tx.Release()
	retry, err := client.TransactionDigestAuth(ctx, req, res, DigestAuth{Username: "user", Password: "test"})
	require.NoError(t, err)
	defer retry.Terminate()
	require.Greater(t, len(req.String()), 1300)
	require.Equal(t, "TCP", req.Transport())
	require.Equal(t, addr.String(), req.Destination())
	require.Equal(t, 1, calls)
	select {
	case m := <-got:
		require.Equal(t, "TCP", m.Via().Transport)
		require.NotNil(t, m.(*sip.Request).GetHeader("Authorization"))
		require.Equal(t, first.CSeq().SeqNo+1, m.CSeq().SeqNo)
	case <-ctx.Done():
		t.Fatal("no authenticated TCP request on pinned peer")
	}
}

func udpCandidate(c *net.UDPConn) sip.ResolvedCandidate {
	addr := c.LocalAddr().(*net.UDPAddr)
	return sip.ResolvedCandidate{Transport: "UDP", IP: addr.IP, Port: addr.Port}
}

func routingFinal(t *testing.T, tx sip.ClientTransaction) *sip.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	res, err := waitDigestResponse(ctx, tx)
	require.NoError(t, err)
	tx.Release()
	return res
}

func TestRoutingRequestReuse(t *testing.T) {
	for _, mode := range []string{"redirect", "destination"} {
		t.Run(mode, func(t *testing.T) {
			a, b := routingSocket(t), routingSocket(t)
			client := routingClient(t, (&sip.DNSResolver{}).Resolve)
			req := sip.NewRequest(sip.OPTIONS, sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: udpCandidate(a).Port})
			if mode == "destination" {
				req.SetDestination(a.LocalAddr().String())
			}
			tx, err := client.TransactionRequest(t.Context(), req)
			require.NoError(t, err)
			defer tx.Terminate()
			first, peer := readRoutingRequest(t, a)
			if mode == "redirect" {
				redirect := sip.NewResponseFromRequest(first, 302, "Moved Temporarily", nil)
				redirect.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: udpCandidate(b).Port}})
				writeRoutingResponse(t, a, peer, redirect)
				res := routingFinal(t, tx)
				require.Equal(t, 302, res.StatusCode)
				req.Recipient = *res.Contact().Address.Clone()
			} else {
				writeRoutingResponse(t, a, peer, sip.NewResponseFromRequest(first, 200, "OK", nil))
				require.Equal(t, 200, routingFinal(t, tx).StatusCode)
				req.SetDestination(b.LocalAddr().String())
			}
			req.RemoveHeader("Via")
			fresh, err := client.TransactionRequest(t.Context(), req, ClientRequestIncreaseCSEQ, ClientRequestAddVia)
			require.NoError(t, err)
			defer fresh.Terminate()
			require.Equal(t, b.LocalAddr().String(), req.Destination())
			sent, from := readRoutingRequest(t, b)
			require.Equal(t, first.CallID().Value(), sent.CallID().Value())
			require.Equal(t, first.CSeq().SeqNo+1, sent.CSeq().SeqNo)
			writeRoutingResponse(t, b, from, sip.NewResponseFromRequest(sent, 200, "OK", nil))
			require.Equal(t, 200, routingFinal(t, fresh).StatusCode)
		})
	}
}

func TestRegisterRefreshAfterDigestFailover(t *testing.T) {
	a, b := routingSocket(t), routingSocket(t)
	var lookups []sip.ResolveTarget
	client := routingClient(t, func(_ context.Context, target sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
		lookups = append(lookups, target)
		if len(lookups) == 1 {
			return []sip.ResolvedCandidate{udpCandidate(a), udpCandidate(b)}, nil
		}
		return []sip.ResolvedCandidate{udpCandidate(a)}, nil
	})
	req := sip.NewRequest(sip.REGISTER, sip.Uri{Scheme: "sip", Host: "registrar.test"})
	tx, err := client.TransactionRequest(t.Context(), req, ClientRequestRegisterBuild)
	require.NoError(t, err)
	defer tx.Terminate()
	first, peer := readRoutingRequest(t, a)
	writeRoutingResponse(t, a, peer, sip.NewResponseFromRequest(first, 503, "Unavailable", nil))
	second, from := readRoutingRequest(t, b)
	challenge := sip.NewResponseFromRequest(second, 401, "Unauthorized", nil)
	challenge.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="test", nonce="n", algorithm=SHA-256, qop="auth"`))
	writeRoutingResponse(t, b, from, challenge)

	// A new lookup here would send the credentials to A instead of B.
	retry, err := client.TransactionDigestAuth(t.Context(), req, routingFinal(t, tx), DigestAuth{Username: "user", Password: "test"})
	require.NoError(t, err)
	defer retry.Terminate()
	require.Len(t, lookups, 1)
	auth, remote := readRoutingRequest(t, b)
	require.NotNil(t, auth.GetHeader("Authorization"))
	writeRoutingResponse(t, b, remote, sip.NewResponseFromRequest(auth, 200, "OK", nil))
	require.Equal(t, 200, routingFinal(t, retry).StatusCode)

	// The challenging registrar has gone away before the refresh.
	require.NoError(t, b.Close())
	req.RemoveHeader("Authorization")
	req.RemoveHeader("Via")
	refresh, err := client.TransactionRequest(t.Context(), req, ClientRequestRegisterBuild)
	require.NoError(t, err)
	defer refresh.Terminate()
	require.Len(t, lookups, 2)
	require.Equal(t, lookups[0], lookups[1], "the previous transport must not constrain discovery")
	sent, from := readRoutingRequest(t, a)
	require.Equal(t, first.CallID().Value(), sent.CallID().Value())
	require.Equal(t, auth.CSeq().SeqNo+1, sent.CSeq().SeqNo)
	writeRoutingResponse(t, a, from, sip.NewResponseFromRequest(sent, 200, "OK", nil))
	require.Equal(t, 200, routingFinal(t, refresh).StatusCode)
}

func TestRoutingAddressFamilyBeforeAttemptLimit(t *testing.T) {
	peer := routingSocket(t)
	client := routingClient(t, func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
		var routes []sip.ResolvedCandidate
		for i := 1; i <= 4; i++ {
			routes = append(routes, sip.ResolvedCandidate{Transport: "UDP", IP: net.ParseIP("2001:db8::" + strconv.Itoa(i)), Port: 5060})
		}
		return append(routes, udpCandidate(peer)), nil
	}, WithClientConnectionAddr("127.0.0.1:0"))
	tx, err := client.TransactionRequest(t.Context(), sip.NewRequest(sip.OPTIONS, sip.Uri{Scheme: "sip", Host: "dual.test"}))
	require.NoError(t, err)
	defer tx.Terminate()
	sent, from := readRoutingRequest(t, peer)
	require.True(t, from.IP.Equal(net.IPv4(127, 0, 0, 1)))
	writeRoutingResponse(t, peer, from, sip.NewResponseFromRequest(sent, 200, "OK", nil))
	require.Equal(t, 200, routingFinal(t, tx).StatusCode)
}

func TestTransactionRequestSetupContext(t *testing.T) {
	for _, method := range []sip.RequestMethod{sip.INVITE, sip.OPTIONS} {
		t.Run(string(method), func(t *testing.T) {
			a, b := routingSocket(t), routingSocket(t)
			client := routingClient(t, func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
				return []sip.ResolvedCandidate{udpCandidate(a), udpCandidate(b)}, nil
			})
			ctx, cancel := context.WithCancel(t.Context())
			req := sip.NewRequest(method, sip.Uri{Scheme: "sip", Host: "pair.test"})
			tx, err := client.TransactionRequest(ctx, req)
			cancel()
			require.NoError(t, err)
			defer tx.Terminate()
			sent, from := readRoutingRequest(t, a)
			writeRoutingResponse(t, a, from, sip.NewResponseFromRequest(sent, 200, "OK", nil))
			require.Equal(t, 200, routingFinal(t, tx).StatusCode)
			require.Equal(t, a.LocalAddr().String(), req.Destination())
		})
	}
}

// onInviteWrite runs after the datagram is sent, before WriteMsg returns.
func onInviteWrite(client *Client, attempt int32, fn func()) {
	var writes atomic.Int32
	sip.WithTransportLayerWriteObserver(func(_ sip.TransportWriteProps, data []byte, err error) {
		if err == nil && bytes.HasPrefix(data, []byte("INVITE ")) && writes.Add(1) == attempt {
			fn()
		}
	})(client.TransportLayer())
}

func TestCancelDuringInviteWrite(t *testing.T) {
	for _, mode := range []string{"proxy", "client", "failover", "digest"} {
		t.Run(mode, func(t *testing.T) {
			a, b := routingSocket(t), routingSocket(t)
			client := routingClient(t, func(context.Context, sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
				if mode == "failover" {
					return []sip.ResolvedCandidate{udpCandidate(a), udpCandidate(b)}, nil
				}
				return []sip.ResolvedCandidate{udpCandidate(b)}, nil
			}, WithClientHostname("127.0.0.1"))
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			done := make(chan error, 1)
			if mode == "proxy" {
				proxy, req := proxyTestSetup(t)
				proxy.Client = client
				tx := newBridgeTestTx()
				defer tx.Terminate()
				onInviteWrite(client, 1, func() { tx.cancel(sip.NewCancelRequest(req)) })
				go func() { done <- proxy.HandleRequest(ctx, req, tx) }()
			} else {
				setup, cancel := context.WithCancel(ctx)
				defer cancel()
				attempt := int32(1)
				if mode != "client" {
					attempt = 2
				}
				onInviteWrite(client, attempt, cancel)
				ua := &DialogUA{Client: client, ContactHDR: sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: 5099}}}
				go func() {
					dlg, err := ua.Invite(setup, sip.Uri{Scheme: "sip", Host: "pair.test"}, nil)
					if err == nil {
						err = dlg.WaitAnswer(setup, AnswerOptions{Username: "user", Password: "test"})
					}
					done <- err
				}()
			}
			if mode == "failover" {
				first, from := readRoutingRequest(t, a)
				writeRoutingResponse(t, a, from, sip.NewResponseFromRequest(first, 503, "Unavailable", nil))
			}
			invite, peer := readRoutingRequest(t, b)
			if mode == "digest" {
				challenge := sip.NewResponseFromRequest(invite, 401, "Unauthorized", nil)
				challenge.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="test", nonce="n", algorithm=SHA-256, qop="auth"`))
				writeRoutingResponse(t, b, peer, challenge)
				ack, from := readRoutingRequest(t, b)
				invite, peer = readRoutingRequest(t, b)
				if invite.IsAck() {
					invite, ack, peer = ack, invite, from
				}
				require.True(t, ack.IsAck())
				require.NotNil(t, invite.GetHeader("Authorization"))
			}
			require.True(t, invite.IsInvite())
			writeRoutingResponse(t, b, peer, sip.NewResponseFromRequest(invite, 180, "Ringing", nil))
			cancelReq, from := readRoutingRequest(t, b)
			require.True(t, cancelReq.IsCancel())
			require.Equal(t, invite.Via(), cancelReq.Via())
			require.Equal(t, invite.CSeq().SeqNo, cancelReq.CSeq().SeqNo)
			require.Equal(t, peer, from)
			writeRoutingResponse(t, b, from, sip.NewResponseFromRequest(cancelReq, 200, "OK", nil))
			writeRoutingResponse(t, b, peer, sip.NewResponseFromRequest(invite, 487, "Request Terminated", nil))
			ack, _ := readRoutingRequest(t, b)
			require.True(t, ack.IsAck())
			select {
			case err := <-done:
				if mode == "proxy" {
					require.NoError(t, err)
				} else {
					require.ErrorIs(t, err, context.Canceled)
				}
			case <-ctx.Done():
				t.Fatal("canceled INVITE did not finish")
			}
		})
	}
}

func TestDialogDirectTransport(t *testing.T) {
	for _, transport := range []string{"TCP", "TLS"} {
		t.Run(transport, func(t *testing.T) {
			inv, _, _ := createTestInvite(t, "sip:peer@example.test", transport, "127.0.0.1:5060")
			res := sip.NewResponseFromRequest(inv, 200, "OK", nil)
			s := &DialogClientSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: res}, UA: &DialogUA{}}
			s.Init()
			contact := &sip.ContactHeader{}
			res.AppendHeader(contact)
			for _, target := range []sip.Uri{{Host: "127.0.0.1"}, {Host: "::1"}, {Host: "peer.test", Port: 5090}} {
				contact.Address = target
				bye := newByeRequestUAC(inv, res, nil)
				s.buildReq(bye)
				for _, req := range []*sip.Request{bye, s.buildDialogACK(inv, res)} {
					require.Empty(t, req.Flow)
					require.Equal(t, transport, req.Transport())
				}
			}
			contact.Address = sip.Uri{Host: "new.test"}
			ack := s.buildDialogACK(inv, res)
			require.Empty(t, ack.MessageData.Transport())
			s.applyRequestOptions(ack, []DialogRequestOption{WithDialogFlow("edge")})
			require.Equal(t, transport, ack.Transport())
		})
	}
}

type dialogDNS struct {
	routingDNS
	port    uint16
	lookups []string
}

func (d *dialogDNS) LookupNAPTR(_ context.Context, host string) ([]sip.NAPTRRecord, error) {
	d.lookups = append(d.lookups, host)
	return []sip.NAPTRRecord{{Flags: "s", Service: "SIP+D2U", Replacement: "_sip._udp.new.test."}}, nil
}

func (d *dialogDNS) LookupSRV(_ context.Context, service, proto, host string) (string, []*net.SRV, error) {
	if service != "" || proto != "" || host != "_sip._udp.new.test." {
		return "", nil, net.ErrClosed
	}
	return "", []*net.SRV{{Target: "peer.test.", Port: d.port}}, nil
}

func TestDialogTargetRefreshNAPTR(t *testing.T) {
	peer := routingSocket(t)
	dns := &dialogDNS{port: uint16(peer.LocalAddr().(*net.UDPAddr).Port)}
	resolver := &sip.DNSResolver{DNS: dns, NAPTR: dns}
	client := routingClient(t, resolver.Resolve)
	inv, _, _ := createTestInvite(t, "sip:local@example.test", "TCP", "127.0.0.1:5060")
	inv.AppendHeader(&sip.ContactHeader{Address: sip.Uri{Host: "127.0.0.1"}})
	s := &DialogServerSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: sip.NewResponseFromRequest(inv, 200, "OK", nil)}, ua: &DialogUA{Client: client}}
	s.Init()
	update := inv.Clone()
	update.Method, update.CSeq().MethodName = sip.UPDATE, sip.UPDATE
	update.CSeq().SeqNo++
	update.Contact().Address = sip.Uri{Host: "new.test"}
	recorder := siptest.NewServerTxRecorder(update)
	defer recorder.Terminate()
	require.NoError(t, s.readUpdate(update, recorder))

	tx, err := s.TransactionRequest(t.Context(), sip.NewRequest(sip.BYE, sip.Uri{}))
	require.NoError(t, err)
	defer tx.Terminate()
	bye, from := readRoutingRequest(t, peer)
	require.Equal(t, []string{"new.test"}, dns.lookups)
	require.Equal(t, "new.test", bye.Recipient.Host)
	require.Equal(t, "UDP", bye.Via().Transport)
	writeRoutingResponse(t, peer, from, sip.NewResponseFromRequest(bye, 200, "OK", nil))
	require.Equal(t, 200, routingFinal(t, tx).StatusCode)
}

func TestDialogRecordRouteOnBoundTCPFlow(t *testing.T) {
	for _, mode := range []string{"inherited", "per-request", "server"} {
		t.Run(mode, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer testClose(t, listener)
			edge := sip.NewTransportLayer(nil, nil, nil)
			defer func() { _ = edge.Close() }()
			route := sip.Uri{Scheme: "sip", Host: "edge.test", UriParams: sip.HeaderParams{{K: "lr"}}}
			contact := sip.Uri{Scheme: "sip", Host: "callee.test"}
			received := make(chan *sip.Request, 4)
			edge.OnMessage(func(msg sip.Message) {
				req := msg.(*sip.Request)
				received <- req
				if !req.IsAck() {
					res := sip.NewResponseFromRequest(req, 200, "OK", nil)
					if req.IsInvite() {
						res.AppendHeader(&sip.RecordRouteHeader{Address: route})
						res.AppendHeader(&sip.ContactHeader{Address: contact})
					}
					if err := edge.WriteMsg(res); err != nil {
						t.Errorf("edge response: %v", err)
					}
				}
			})
			go func() { _ = edge.ServeTCP(listener) }()
			ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			client := routingClient(t, func(_ context.Context, target sip.ResolveTarget) ([]sip.ResolvedCandidate, error) {
				if target.Host != "edge.test" || target.Transport != "TCP" {
					return nil, net.ErrClosed
				}
				addr := listener.Addr().(*net.TCPAddr)
				return []sip.ResolvedCandidate{{IP: addr.IP, Port: addr.Port, Transport: "TCP"}}, nil
			})
			seed := sip.NewRequest(sip.OPTIONS, sip.Uri{Scheme: "sip", Host: route.Host})
			seed.SetTransport("TCP")
			require.NoError(t, ClientRequestBuild(client, seed))
			layer := client.TransportLayer()
			conn, err := layer.ClientRequestConnection(ctx, seed)
			require.NoError(t, err)
			defer func() { _, _ = conn.TryClose() }()
			require.NoError(t, layer.BindFlow("tcp", "edge", "", conn))
			defer layer.UnbindFlow("tcp", "edge")
			check := func(method sip.RequestMethod) {
				t.Helper()
				select {
				case req := <-received:
					require.Equal(t, method, req.Method)
					require.Equal(t, conn.LocalAddr().String(), req.Source())
					require.Equal(t, "TCP", req.Via().Transport)
					if method != sip.INVITE {
						require.Equal(t, route, req.Route().Address)
					}
				case <-ctx.Done():
					t.Fatalf("no %s on bound flow", method)
				}
			}
			ua := &DialogUA{Client: client, ContactHDR: sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: 5099}}}
			if mode == "server" {
				inv, _, _ := createTestInvite(t, "sip:peer@example.com", "tcp", "127.0.0.1:5060")
				inv.AppendHeader(&sip.RecordRouteHeader{Address: route})
				inv.AppendHeader(&sip.ContactHeader{Address: contact})
				s := &DialogServerSession{Dialog: Dialog{InviteRequest: inv, InviteResponse: sip.NewResponseFromRequest(inv, 200, "OK", nil)}, ua: ua}
				s.Init()
				require.NoError(t, s.WriteRequest(sip.NewRequest(sip.ACK, sip.Uri{}), WithDialogFlow("edge")))
				check(sip.ACK)
				tx, err := s.TransactionRequest(ctx, sip.NewRequest(sip.BYE, sip.Uri{}), WithDialogFlow("edge"))
				require.NoError(t, err)
				defer tx.Terminate()
				check(sip.BYE)
				require.Equal(t, 200, routingFinal(t, tx).StatusCode)
				return
			}
			invite := sip.NewRequest(sip.INVITE, seed.Recipient)
			invite.SetTransport("TCP")
			var opts []DialogRequestOption
			if mode == "inherited" {
				invite.Flow = "edge"
			} else {
				opts = append(opts, WithDialogFlow("edge"))
			}
			dlg, err := ua.WriteInvite(ctx, invite)
			require.NoError(t, err)
			require.NoError(t, dlg.WaitAnswer(ctx, AnswerOptions{}))
			check(sip.INVITE)
			require.NoError(t, dlg.Ack(ctx, opts...))
			check(sip.ACK)
			require.NoError(t, dlg.Bye(ctx, opts...))
			check(sip.BYE)
		})
	}
}
