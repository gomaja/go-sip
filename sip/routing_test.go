package sip

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRoutingWebSocketNAPTR(t *testing.T) {
	for _, tc := range []struct {
		secure             bool
		transport, service string
	}{
		{false, "WS", "sip+d2w"}, {true, "WSS", "SIPS+D2W"},
	} {
		t.Run(tc.transport, func(t *testing.T) {
			dns := &resolverDNSStub{srvs: map[string][]*net.SRV{"//custom.test.": {{Target: "ws.test.", Port: 7443}}}, ips: map[string][]net.IPAddr{"ws.test.": resolverIPs("192.0.2.1")}}
			records := resolverNAPTRStub{{Flags: "s", Service: tc.service, Replacement: "custom.test."}}
			if tc.secure {
				records = append(records, NAPTRRecord{Flags: "s", Service: "SIP+D2W", Replacement: "clear.test."})
			}
			got, err := (&DNSResolver{DNS: dns, NAPTR: records}).Resolve(t.Context(), ResolveTarget{Host: "example.test", Secure: tc.secure})
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Equal(t, tc.transport, got[0].Transport)
			require.Equal(t, 7443, got[0].Port)
			require.Equal(t, []string{"srv //custom.test.", "ip ws.test."}, dns.calls)
		})
	}
}

func TestRoutingPoolWildcard(t *testing.T) {
	for _, wildcard := range []net.IP{net.IPv4zero, net.IPv6zero} {
		for _, byLocal := range []bool{false, true} {
			pool := newConnectionPool()
			remote := Addr{IP: net.ParseIP("192.0.2.1"), Port: 5060}
			local := Addr{IP: wildcard, Port: 5100}
			c := &routingConn{Connection: hardeningConnection()}
			pool.Add(remote.String(), c)
			pool.Add(c.LocalAddr().String(), c)
			got, err := pool.addSingleflight(remote, local, true, byLocal, func() (Connection, error) { return nil, net.ErrClosed })
			require.NoError(t, err)
			require.Same(t, c, got)
		}
	}
}

type routingConn struct{ Connection }

func (*routingConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5100}
}

type routingWire struct {
	*routingConn
	writes chan *Request
	fail   bool
}

func (c *routingWire) WriteMsg(m Message) error {
	r := m.(*Request)
	if !r.IsAck() {
		c.writes <- r.Clone()
	}
	if c.fail {
		return net.ErrClosed
	}
	return nil
}

func TestRoutingFailover(t *testing.T) {
	for _, mode := range []string{"503", "trying", "write", "timeout", "tagged", "afterTryingTimeout", "cancel", "transport"} {
		t.Run(mode, func(t *testing.T) {
			writes := make(chan *Request, 10)
			var candidates []ResolvedCandidate
			calls := 0
			layer := NewTransportLayer(nil, nil, nil, WithTransportLayerResolver(m3ResolverFunc(func(context.Context, ResolveTarget) ([]ResolvedCandidate, error) {
				calls++
				return candidates, nil
			})))
			defer func() { _ = layer.Close() }()
			for i := range 5 {
				ip := net.IPv4(192, 0, 2, byte(i+1))
				candidates = append(candidates, ResolvedCandidate{Transport: "TCP", IP: ip, Port: 5060})
				c := &routingWire{routingConn: &routingConn{Connection: hardeningConnection()}, writes: writes, fail: mode == "write" && i < 3}
				layer.tcp.pool.Add(ip.String()+":5060", c)
			}
			timers := DefaultTimers()
			if mode == "timeout" || mode == "afterTryingTimeout" {
				timers.TimerF = 100 * time.Millisecond
			}
			txl := NewTransactionLayer(layer, WithTransactionTimers(timers))
			defer txl.Close()
			method := "INVITE"
			if mode == "timeout" || mode == "afterTryingTimeout" {
				method = "OPTIONS"
			}
			req := testCreateNonInvite(t, method, "TCP", "failover")
			tx, err := txl.RequestWithFailover(t.Context(), req, nil)
			require.NoError(t, err)
			defer tx.Terminate()
			receive := func(code int) {
				t.Helper()
				select {
				case res := <-tx.Responses():
					require.Equal(t, code, res.StatusCode)
				case <-tx.Done():
					t.Fatalf("ended before %d: %v", code, tx.Err())
				case <-time.After(2 * time.Second):
					t.Fatalf("missing %d", code)
				}
			}
			seen := map[string]bool{}
			for i := range 4 {
				var sent *Request
				select {
				case sent = <-writes:
				case res := <-tx.Responses():
					t.Fatalf("unexpected %d before attempt %d", res.StatusCode, i+1)
				case <-tx.Done():
					t.Fatalf("ended before attempt %d: %v", i+1, tx.Err())
				case <-time.After(2 * time.Second):
					t.Fatal("no request")
				}
				branch := sent.Via().Params.GetOr("branch", "")
				require.NotEmpty(t, branch)
				require.Len(t, branch, len(req.Via().Params.GetOr("branch", "")))
				require.False(t, seen[branch])
				seen[branch] = true
				require.Equal(t, req.CSeq(), sent.CSeq())
				require.Equal(t, req.CallID(), sent.CallID())
				require.True(t, sent.raddr.IP.Equal(candidates[i].IP))
				respond := func(code int) {
					res := NewResponseFromRequest(sent, code, "test", nil)
					require.NoError(t, txl.handleResponse(res))
				}
				if mode == "trying" || mode == "afterTryingTimeout" || mode == "cancel" {
					respond(100)
					receive(100)
				}
				if mode == "tagged" {
					respond(180)
					receive(180)
				}
				if mode == "cancel" && i == 1 || mode == "write" && i == 3 {
					cancel := NewCancelRequest(req)
					require.Equal(t, branch, cancel.Via().Params.GetOr("branch", ""))
				}
				if mode == "afterTryingTimeout" {
					select {
					case <-tx.Done():
						require.ErrorIs(t, tx.Err(), ErrTransactionTimeout)
					case <-writes:
						t.Fatal("retry after provisional timeout")
					case <-time.After(time.Second):
						t.Fatal("no timeout")
					}
					break
				}
				if i < 3 {
					switch mode {
					case "timeout", "write":
						continue
					case "transport":
						key, e := ClientTxKeyMake(sent)
						require.NoError(t, e)
						active, ok := txl.getClientTx(key)
						require.True(t, ok)
						active.spinFsmWithError(client_input_transport_err, ErrTransactionTransport)
						continue
					}
				}
				respond(503)
				if mode == "tagged" || mode == "cancel" && i == 1 || i == 3 {
					receive(503)
					break
				}
			}
			require.Equal(t, 1, calls)
		})
	}
}

func TestRoutingStrictTLSIdentity(t *testing.T) {
	fixture := newTLSIdentityFixture(t, []string{"strict.test"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	name := make(chan string, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		c, e := listener.Accept()
		if e != nil {
			return
		}
		defer func() { _ = c.Close() }()
		server := tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{fixture.pair}})
		if server.HandshakeContext(ctx) == nil {
			name <- server.ConnectionState().ServerName
			<-ctx.Done()
		}
	}()
	resolver := m3ResolverFunc(func(_ context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
		require.Equal(t, ResolveTarget{Host: "edge.test", Transport: "TLS", Secure: true}, target)
		return []ResolvedCandidate{{Transport: "TLS", IP: net.IPv4(127, 0, 0, 1), Port: listener.Addr().(*net.TCPAddr).Port}}, nil
	})
	layer := NewTransportLayer(nil, nil, &tls.Config{RootCAs: fixture.roots(), MinVersion: tls.VersionTLS12}, WithTransportLayerResolver(resolver))
	defer func() { _ = layer.Close() }()
	strict := Uri{Scheme: "sips", Host: "strict.test", UriParams: HeaderParams{{K: "maddr", V: "edge.test"}, {K: "transport", V: "tcp"}}}
	uri, routes, hop := PlanRoute(Uri{Host: "target.test"}, []Uri{strict, {Host: "loose.test", UriParams: HeaderParams{{K: "lr"}}}})
	req := NewRequest(BYE, uri)
	req.AppendHeader(&ViaHeader{Transport: "UDP", Host: "local.test", Port: 5060})
	for _, u := range routes {
		req.AppendHeader(&RouteHeader{Address: u})
	}
	require.Equal(t, "loose.test", req.NextHop().Host)
	req.SetNextHop(hop)
	hop.UriParams.Add("maddr", "changed.test")
	require.Equal(t, "TLS", req.Transport())
	c, err := layer.ClientRequestConnection(ctx, req)
	require.NoError(t, err)
	defer func() { _, _ = c.TryClose() }()
	select {
	case got := <-name:
		require.Equal(t, "strict.test", got)
	case <-ctx.Done():
		t.Fatal("no ClientHello")
	}
}

func TestRoutingWildcardReuse(t *testing.T) {
	for _, network := range []string{"UDP", "TCP", "TLS", "WS", "WSS"} {
		t.Run(network, func(t *testing.T) {
			for _, wildcard := range []net.IP{net.IPv4zero, net.IPv6zero} {
				ip := net.ParseIP("192.0.2.1")
				if wildcard.To4() != nil {
					ip = net.ParseIP("2001:db8::1")
				}
				layer := NewTransportLayer(nil, nil, nil)
				peer := &sipTLSConn{Conn: tlsIdentityPipe{newPoolCleanupStream()}, peerName: "peer.test", certificate: &x509.Certificate{DNSNames: []string{"peer.test"}}, authenticated: true}
				c := layer.tcp.newConnection(peer, 2)
				remote := Addr{IP: ip, Port: 5060}
				if network == "TLS" || network == "WSS" {
					remote.poolDomain = "peer.test"
				}
				layer.Pool(network).Add(remote.poolKey(), c)
				r := testCreateNonInvite(t, "OPTIONS", network, "wildcard")
				r.Laddr = Addr{IP: wildcard, Port: 5061}
				r.Recipient.Host = "peer.test"
				r.SetDestination(remote.String())
				got, err := layer.ClientRequestConnection(t.Context(), r)
				require.NoError(t, err)
				require.Same(t, c, got)
				_, err = got.TryClose()
				require.NoError(t, err)
				require.NoError(t, layer.Close())
			}
		})
	}
}

func TestRoutingNextHopOwnership(t *testing.T) {
	u := Uri{Host: "target.test", UriParams: HeaderParams{{K: "transport", V: "tcp"}}, Headers: HeaderParams{{K: "x", V: "1"}}}
	r := NewRequest(INVITE, u)
	for _, useRoute := range []bool{false, true} {
		if useRoute {
			r.AppendHeader(&RouteHeader{Address: *u.Clone()})
		}
		h := r.NextHop()
		h.UriParams.Add("transport", "udp")
		h.Headers.Add("x", "2")
		require.Equal(t, u, r.NextHop())
	}
	require.Nil(t, NewCancelRequest(r))
}

func TestRoutingSecureDiscovery(t *testing.T) {
	for _, protocol := range []string{"WSS", "TLS"} {
		service := map[string]string{"WSS": "SIPS+D2W", "TLS": "SIPS+D2T"}[protocol]
		dns := &resolverDNSStub{srvs: map[string][]*net.SRV{"//custom.test.": {{Target: "peer.test.", Port: 7443}}}, ips: map[string][]net.IPAddr{"peer.test.": resolverIPs("192.0.2.1")}}
		resolver := &DNSResolver{DNS: dns, NAPTR: resolverNAPTRStub{{Flags: "s", Service: service, Replacement: "custom.test."}}}
		l := NewTransportLayer(nil, nil, nil, WithTransportLayerResolver(resolver))
		req := testCreateNonInvite(t, "OPTIONS", "UDP", "secure")
		req.Recipient = Uri{Scheme: "sip", Host: "domain.test"}
		req.TransportDiscovery = true
		rs, err := l.resolve(t.Context(), req)
		require.NoError(t, err)
		require.Equal(t, protocol, rs[0].network)
		require.True(t, rs[0].secure)
		require.NoError(t, l.Close())
	}
}

func TestRoutingReuseViaTransport(t *testing.T) {
	dns := &resolverDNSStub{
		srvs: map[string][]*net.SRV{"//service.test.": {{Target: "peer.test.", Port: 5060}}},
		ips:  map[string][]net.IPAddr{"peer.test.": resolverIPs("192.0.2.1"), "peer.test": resolverIPs("192.0.2.1")},
	}
	records := resolverNAPTRStub{{Flags: "s", Service: "SIP+D2T", Replacement: "service.test."}}
	l := NewTransportLayer(nil, nil, nil, WithTransportLayerResolver(&DNSResolver{DNS: dns, NAPTR: records}))
	defer func() { _ = l.Close() }()
	l.tcp.pool.Add("192.0.2.1:5060", &m4Connection{})
	l.udp.pool.Add("192.0.2.1:5060", &m4Connection{})
	req := NewRequest(OPTIONS, Uri{Host: "peer.test"})
	req.AppendHeader(&ViaHeader{Host: "local.test", Port: 5060})
	connect := func(r *Request, want string) {
		t.Helper()
		c, err := l.ClientRequestConnection(t.Context(), r)
		require.NoError(t, err)
		defer func() { _, _ = c.TryClose() }()
		require.Equal(t, want, r.Via().Transport)
		require.Equal(t, want, r.Transport())
	}
	connect(req, "TCP")
	records[0].Service = "SIP+D2U"
	dns.calls = nil
	connect(req.Clone(), "UDP")
	connect(req, "UDP")
	require.Equal(t, []string{"srv //service.test.", "ip peer.test.", "srv //service.test.", "ip peer.test."}, dns.calls)

	// A replacement Via with the same wire value is a new constraint.
	records[0].Service = "SIP+D2T"
	req.RemoveHeader("Via")
	req.AppendHeader(&ViaHeader{Transport: "UDP", Host: "local.test", Port: 5060})
	connect(req, "UDP")

	// A temporary MTU fallback must not replace an explicit Via constraint.
	l.udpMTU = 1
	connect(req, "TCP")
	l.udpMTU = 1300
	connect(req, "UDP")
}

func TestRoutingClosedFlowWithoutPeer(t *testing.T) {
	l := NewTransportLayer(nil, nil, nil)
	defer func() { _ = l.Close() }()
	inv := testCreateNonInvite(t, "INVITE", "TCP", "closed")
	inv.Flow = "rebound"
	original := hardeningConnection()
	require.NoError(t, l.BindFlow("TCP", inv.Flow, "", &routingConn{Connection: original}))
	c, err := l.ClientRequestConnection(t.Context(), inv)
	require.NoError(t, err)
	defer func() { _, _ = c.TryClose() }()
	cancel := NewCancelRequest(inv)
	require.NoError(t, original.Close())
	replacement := hardeningConnection()
	require.NoError(t, l.BindFlow("TCP", inv.Flow, "", replacement))
	before := replacement.Ref(0)
	_, err = l.ClientRequestConnection(t.Context(), cancel)
	require.ErrorContains(t, err, "peer")
	require.Equal(t, before, replacement.Ref(0))
}

func TestRoutingWildcardUDPListener(t *testing.T) {
	l := NewTransportLayer(nil, nil, nil)
	defer func() { _ = l.Close() }()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = socket.Close() }()
	ready := make(chan struct{})
	go func() { _ = l.ServeUDPWithReady(socket, func() { close(ready) }) }()
	<-ready
	local := Addr{IP: net.IPv4zero, Port: socket.LocalAddr().(*net.UDPAddr).Port}
	remote := Addr{IP: net.IPv4(127, 0, 0, 1), Port: 5099}
	// A learned remote alias must not override the concrete listener.
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer func() { _ = other.Close() }()
	l.udp.pool.Add(local.String(), &UDPConnection{PacketConn: other, Listener: true})
	for _, direct := range []bool{false, true} {
		var c Connection
		if direct {
			c, err = l.udp.CreateConnection(t.Context(), local, remote, l.handleMessage)
		} else {
			req := testCreateNonInvite(t, "OPTIONS", "UDP", "wildcard")
			req.Laddr = local
			req.SetDestination(remote.String())
			c, err = l.ClientRequestConnection(t.Context(), req)
		}
		require.NoError(t, err)
		require.Same(t, socket, c.(*UDPConnection).PacketConn)
		_, err = c.TryClose()
		require.NoError(t, err)
	}
}

func TestRoutingWildcardSockets(t *testing.T) {
	fixture := newTLSIdentityFixture(t, []string{"peer.test"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	for _, network := range []string{"UDP", "TCP", "TLS", "WS", "WSS"} {
		for _, bind := range []net.IP{net.IPv4zero, net.IPv6zero} {
			t.Run(network+"/"+bind.String(), func(t *testing.T) {
				addr := "127.0.0.1:0"
				if bind.To4() == nil {
					addr = "[::1]:0"
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				server := NewTransportLayer(nil, nil, nil)
				defer func() { _ = server.Close() }()
				messages := make(chan Message, 2)
				server.OnMessage(func(msg Message) { messages <- msg })
				var dest string
				if network == "UDP" {
					listener, err := net.ListenPacket("udp", addr)
					require.NoError(t, err)
					defer func() { _ = listener.Close() }()
					dest = listener.LocalAddr().String()
					go func() { _ = server.ServeUDP(listener) }()
				} else {
					ln, err := net.Listen("tcp", addr)
					require.NoError(t, err)
					defer func() { _ = ln.Close() }()
					dest = ln.Addr().String()
					if network == "TLS" || network == "WSS" {
						ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{fixture.pair}, MinVersion: tls.VersionTLS12})
					}
					serve := map[string]func(net.Listener) error{"TCP": server.ServeTCP, "TLS": server.ServeTLS, "WS": server.ServeWS, "WSS": server.ServeWSS}[network]
					go func() { _ = serve(ln) }()
				}
				layer := NewTransportLayer(nil, nil, &tls.Config{RootCAs: fixture.roots(), MinVersion: tls.VersionTLS12})
				defer func() { _ = layer.Close() }()
				var first Connection
				local := Addr{IP: bind}
				for range 2 {
					req := testCreateNonInvite(t, "OPTIONS", network, "real")
					req.Recipient.Host = "peer.test"
					req.SetDestination(dest)
					req.Laddr = local
					c, err := layer.ClientRequestConnection(ctx, req)
					require.NoError(t, err)
					if first == nil {
						first = c
						_, local.Port, err = ParseAddr(c.LocalAddr().String())
						require.NoError(t, err)
					} else {
						require.Same(t, first, c)
					}
					require.NoError(t, c.WriteMsg(req))
					select {
					case m := <-messages:
						require.Equal(t, network, m.Transport())
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					}
					_, err = c.TryClose()
					require.NoError(t, err)
				}
			})
		}
	}
}

func TestRoutingMTUBudget(t *testing.T) {
	for _, mode := range []string{"wrong", "exhausted", "late", "early"} {
		t.Run(mode, func(t *testing.T) {
			req := testCreateNonInvite(t, "OPTIONS", "UDP", "mtu")
			req.Via().Host, req.Via().Port = "advertised.test", 0
			mtu := len(req.String()) + 1
			if mode == "early" {
				mtu = 10
				req.Via().Port = 5099
			}
			calls := 0
			ip := net.IPv4(127, 0, 0, 1)
			l := NewTransportLayer(nil, nil, nil, WithTransportLayerUDPMTU(mtu, "TCP"), WithTransportLayerResolver(m3ResolverFunc(func(_ context.Context, target ResolveTarget) ([]ResolvedCandidate, error) {
				calls++
				if calls > 2 {
					return nil, net.ErrClosed
				}
				if target.Transport == "UDP" || mode == "wrong" {
					return []ResolvedCandidate{{Transport: "UDP", IP: ip, Port: 5060}}, nil
				}
				require.Equal(t, "TCP", target.Transport)
				return []ResolvedCandidate{{Transport: "TCP", IP: ip, Port: 5061}, {Transport: "TCP", IP: ip, Port: 5062}}, nil
			})))
			defer func() { _ = l.Close() }()
			c := &routingConn{Connection: hardeningConnection()}
			l.tcp.pool.Add("127.0.0.1:5061", c)
			routes, err := l.resolve(t.Context(), req)
			require.NoError(t, err)
			plan := routePlan{routes: routes, budget: 2}
			if mode == "exhausted" {
				plan.budget = 1
			}
			got, err := l.connect(t.Context(), req, &plan)
			switch mode {
			case "wrong":
				require.ErrorContains(t, err, "TCP MTU fallback")
				require.Equal(t, 2, calls)
			case "exhausted":
				require.ErrorContains(t, err, "exhausted")
				require.Equal(t, 1, calls)
			default:
				require.NoError(t, err)
				require.Same(t, c, got)
				require.Equal(t, "TCP", req.Transport())
				require.Equal(t, "advertised.test", req.Via().Host)
				if mode == "late" {
					require.Equal(t, 5100, req.Via().Port)
					require.False(t, plan.more())
				} else {
					require.Equal(t, 5099, req.Via().Port)
				}
				_, err = got.TryClose()
				require.NoError(t, err)
			}
		})
	}
}

type routingPeer struct {
	m4Connection
	peer *net.TCPAddr
}

func (c *routingPeer) RemoteAddr() net.Addr { return c.peer }

func TestRoutingPinnedFlowRetry(t *testing.T) {
	l := NewTransportLayer(nil, nil, nil)
	defer func() { _ = l.Close() }()
	inv := testCreateNonInvite(t, "INVITE", "TCP", "flow-retry")
	inv.Flow = "outbound"
	a := &routingPeer{peer: &net.TCPAddr{IP: net.ParseIP("fe80::1"), Zone: "en0", Port: 5070}}
	require.NoError(t, l.BindFlow("TCP", inv.Flow, "", a))
	c, err := l.ClientRequestConnection(t.Context(), inv)
	require.NoError(t, err)
	_, err = c.TryClose()
	require.NoError(t, err)
	inv.AppendHeader(NewHeader("Authorization", "Digest username=\"user\""))
	inv.CSeq().SeqNo++
	inv.Via().Params.Add("branch", GenerateBranch())
	for _, peer := range []*net.TCPAddr{
		{IP: net.ParseIP("fe80::2"), Zone: "en0", Port: 5070},
		{IP: a.peer.IP, Zone: "en1", Port: 5070},
		{IP: a.peer.IP, Zone: "en0", Port: 5071},
		{IP: a.peer.IP, Zone: "en0", Port: 5070},
	} {
		b := &routingPeer{peer: peer}
		require.NoError(t, l.BindFlow("TCP", inv.Flow, "", b))
		before := b.Ref(0)
		inv.KeepRoute()
		c, err = l.ClientRequestConnection(t.Context(), inv)
		if peer.String() != a.peer.String() {
			require.ErrorContains(t, err, "peer")
			require.Nil(t, c)
			require.Same(t, a, inv.routeConn)
		} else {
			require.NoError(t, err)
			require.Same(t, b, c)
			require.Same(t, b, NewCancelRequest(inv).routeConn)
			_, err = c.TryClose()
			require.NoError(t, err)
		}
		require.Equal(t, before, b.Ref(0))
		require.Equal(t, a.peer.String(), NewCancelRequest(inv).Destination())
	}
}

func TestRoutingWildcardListenerFamily(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip, same, other := net.IPv4zero, net.IPv4(127, 0, 0, 1), net.IPv6loopback
			if network == "udp6" {
				ip, same, other = net.IPv6zero, other, same
			}
			socket, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
			require.NoError(t, err)
			defer func() { _ = socket.Close() }()
			pool := newConnectionPool()
			c := &UDPConnection{PacketConn: socket, Listener: true}
			pool.Add(socket.LocalAddr().String(), c)
			remote := Addr{IP: other, Port: 5060}
			pool.Add(remote.String(), c)
			for _, bind := range []net.IP{ip, nil} {
				local := Addr{IP: bind, Port: socket.LocalAddr().(*net.UDPAddr).Port}
				require.Same(t, c, pool.udpLocal(local, Addr{IP: same, Port: 5060}))
				require.Nil(t, pool.udpLocal(local, remote))
				_, err = pool.addSingleflight(remote, local, true, true, func() (Connection, error) { return nil, net.ErrClosed })
				require.ErrorIs(t, err, net.ErrClosed, "remote alias bypassed listener family check")
			}
		})
	}
}

type cancelOnHandshake struct {
	slog.Handler
	cancel context.CancelFunc
}

func (h cancelOnHandshake) Enabled(context.Context, slog.Level) bool { return true }
func (h cancelOnHandshake) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "New connection" {
		h.cancel()
	}
	return nil
}

func TestRoutingTLSCanceledAfterHandshake(t *testing.T) {
	fixture := newTLSIdentityFixture(t, []string{"peer.test"}, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	accepted := make(chan *tls.Conn, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		peer := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{fixture.pair}})
		if err = peer.HandshakeContext(ctx); err != nil {
			_ = peer.Close()
			return
		}
		accepted <- peer
	}()
	layer := NewTransportLayer(nil, nil, &tls.Config{RootCAs: fixture.roots(), MinVersion: tls.VersionTLS12})
	defer func() { _ = layer.Close() }()
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	tr := layer.tls
	tr.MaxConnections = 1
	tr.log = slog.New(cancelOnHandshake{Handler: slog.DiscardHandler, cancel: cancel})
	remote := Addr{IP: net.IPv4(127, 0, 0, 1), Port: ln.Addr().(*net.TCPAddr).Port, Hostname: "peer.test"}
	_, err = tr.CreateConnection(dial, Addr{}, remote, layer.handleMessage)
	require.ErrorIs(t, err, context.Canceled)
	peer := awaitRouting(t, accepted)
	require.NoError(t, peer.Close())
	require.Eventually(t, func() bool {
		tr.admission.mu.Lock()
		defer tr.admission.mu.Unlock()
		return tr.admission.active == 0 && tr.pool.Size() == 0
	}, 2*time.Second, time.Millisecond, "reader never removed the connection and released admission")
}

func TestRoutingPinnedUDPMTUBoundary(t *testing.T) {
	for _, mode := range []string{"exact", "over", "sent-by", "allow", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			l := NewTransportLayer(nil, nil, nil)
			defer func() { _ = l.Close() }()
			remote := Addr{IP: net.IPv4(192, 0, 2, 1), Port: 5070}
			udp, tcp := &m4Connection{}, &m4Connection{}
			l.udp.pool.Add(remote.String(), udp)
			l.tcp.pool.Add(remote.String(), tcp)
			req := testCreateNonInvite(t, "INVITE", "UDP", "pinned")
			req.route = &resolvedRoute{network: "UDP", remote: remote}
			req.AppendHeader(NewHeader("Authorization", "Digest username=\"user\""))
			if mode == "cancel" {
				req = NewCancelRequest(req)
			}
			if mode == "sent-by" {
				req.Via().Port = 0
			}
			l.udpMTU = len(req.String())
			if mode != "exact" && mode != "sent-by" {
				l.udpMTU--
			}
			l.allowLargeUDP = mode == "allow"
			if !req.IsCancel() {
				req.KeepRoute()
			}
			routes, err := l.resolve(t.Context(), req)
			require.NoError(t, err)
			require.Len(t, routes, 1)
			if mode == "over" {
				require.Equal(t, "TCP", routes[0].network)
			} else {
				require.Equal(t, "UDP", routes[0].network)
			}
			c, err := l.connect(t.Context(), req, &routePlan{routes: routes, budget: maxRouteAttempts})
			require.NoError(t, err)
			defer func() { _, _ = c.TryClose() }()
			want, network := udp, "UDP"
			if mode == "over" || mode == "sent-by" {
				want, network = tcp, "TCP"
			}
			require.Same(t, want, c)
			require.Equal(t, network, req.Via().Transport)
			require.Equal(t, network, req.Transport())
			require.Equal(t, network, req.route.network)
			require.Equal(t, remote.String(), req.Destination())
			if req.IsInvite() {
				cancel := NewCancelRequest(req)
				require.Equal(t, network, cancel.Transport())
				require.Same(t, c, cancel.routeConn)
			}
		})
	}
}
