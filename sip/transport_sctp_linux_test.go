//go:build linux

package sip

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/gomaja/go-sctp"
)

func requireSCTPDocker(t *testing.T) {
	t.Helper()
	if os.Getenv("GO_SIP_SCTP_DOCKER") != "1" {
		t.Skip("SCTP socket tests must run in Docker with GO_SIP_SCTP_DOCKER=1")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("GO_SIP_SCTP_DOCKER requires a Docker container")
	}
}

func startSCTPTestPair(t *testing.T, multi bool) (*TransportSCTP, *TransportSCTP, Connection, <-chan Message, <-chan Message) {
	t.Helper()
	requireSCTPDocker(t)
	server := &TransportSCTP{connectionReuse: true}
	client := &TransportSCTP{connectionReuse: true}
	if multi {
		server.Config.LocalAddr = &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}}
		client.Config.LocalAddr = &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("127.0.0.4")}}
	}
	server.init(NewParser())
	client.init(NewParser())
	listener, err := server.Listen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan Message, 128)
	replies := make(chan Message, 128)
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener, func(msg Message) { received <- msg }) }()
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
		if err := client.Close(); err != nil {
			t.Error(err)
		}
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		select {
		case err := <-serveDone:
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("SCTP accept loop did not stop")
		}
	})
	local := listener.Addr().(*sctp.Addr)
	if multi {
		client.Config.RemoteAddr = local
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.CreateConnection(ctx, Addr{}, Addr{IP: net.ParseIP("127.0.0.1"), Port: int(local.Port)}, func(msg Message) { replies <- msg })
	if err != nil {
		t.Fatal(err)
	}
	return server, client, conn, received, replies
}

func receiveSCTPMessage(t *testing.T, ch <-chan Message) Message {
	t.Helper()
	select {
	case msg := <-ch:
		return msg
	case <-time.After(5 * time.Second):
		t.Fatal("SCTP message not delivered")
		return nil
	}
}

func TestSCTPLinuxMultipleMessagesAndLargeBinaryBody(t *testing.T) {
	_, _, conn, messages, _ := startSCTPTestPair(t, false)
	for _, length := range []int{0, 1, 32000, 60000} {
		body := bytes.Repeat([]byte{0xff, 0, byte(length)}, length/3)
		if err := conn.WriteMsg(sctpTestRequest(body)); err != nil {
			t.Fatal(err)
		}
		msg := receiveSCTPMessage(t, messages)
		if !bytes.Equal(msg.Body(), body) {
			t.Fatalf("binary body length %d changed", len(body))
		}
	}
}

func TestSCTPLinuxConcurrentBidirectional(t *testing.T) {
	server, _, conn, requests, replies := startSCTPTestPair(t, false)
	if err := conn.WriteMsg(sctpTestRequest([]byte("initial"))); err != nil {
		t.Fatal(err)
	}
	initial := receiveSCTPMessage(t, requests)
	peer := server.GetConnection(initial.Source())
	if peer == nil {
		t.Fatal("inbound association was not pooled")
	}
	defer func() {
		if _, err := peer.TryClose(); err != nil {
			t.Error(err)
		}
	}()
	var writers sync.WaitGroup
	for i := range 16 {
		writers.Go(func() {
			if err := conn.WriteMsg(sctpTestRequest(fmt.Appendf(nil, "request-%d", i))); err != nil {
				t.Error(err)
			}
			res := NewResponse(200, "OK")
			res.SetBody(fmt.Appendf(nil, "response-%d", i))
			if err := peer.WriteMsg(res); err != nil {
				t.Error(err)
			}
		})
	}
	writers.Wait()
	seenRequests, seenResponses := make(map[string]bool), make(map[string]bool)
	for range 16 {
		request := receiveSCTPMessage(t, requests)
		response := receiveSCTPMessage(t, replies)
		if _, ok := request.(*Request); !ok {
			t.Fatalf("request type %T", request)
		}
		if _, ok := response.(*Response); !ok {
			t.Fatalf("response type %T", response)
		}
		seenRequests[string(request.Body())] = true
		seenResponses[string(response.Body())] = true
	}
	if len(seenRequests) != 16 || len(seenResponses) != 16 {
		t.Fatal("lost or duplicated SCTP messages")
	}
}

func TestSCTPLinuxAssociationTeardown(t *testing.T) {
	server, client, conn, requests, _ := startSCTPTestPair(t, false)
	if err := conn.WriteMsg(sctpTestRequest(nil)); err != nil {
		t.Fatal(err)
	}
	msg := receiveSCTPMessage(t, requests)
	peer := server.GetConnection(msg.Source())
	if peer == nil {
		t.Fatal("missing peer")
	}
	if err := peer.(*SCTPConnection).SCTPConn().Abort(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !conn.(*SCTPConnection).IsClosed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !conn.(*SCTPConnection).IsClosed() || client.pool.Size() != 0 {
		t.Fatal("failed association remained pooled")
	}
	for range 4 {
		if _, err := conn.TryClose(); err != nil {
			t.Fatal(err)
		}
	}
	if conn.Ref(0) < 0 {
		t.Fatal("negative reference count after teardown")
	}
}

func TestSCTPLinuxMultihomedAddresses(t *testing.T) {
	_, _, conn, messages, _ := startSCTPTestPair(t, true)
	if err := conn.WriteMsg(sctpTestRequest([]byte("multihomed"))); err != nil {
		t.Fatal(err)
	}
	msg := receiveSCTPMessage(t, messages)
	if string(msg.Body()) != "multihomed" {
		t.Fatal("multihomed payload changed")
	}
	raw := conn.(*SCTPConnection).SCTPConn()
	local, err := raw.LocalAddrs()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := raw.PeerAddrs()
	if err != nil {
		t.Fatal(err)
	}
	if len(local.IPs) < 2 || len(remote.IPs) < 2 {
		t.Fatalf("path sets: local=%v remote=%v", local, remote)
	}
}

// Exercise the actual association with an opposite-family request bind.
// The configured wildcard overrides it for both dialing and reuse.
func TestRoutingSCTPConfiguredBind(t *testing.T) {
	requireSCTPDocker(t)
	t.Run("IPv4", func(t *testing.T) { testSCTPConfiguredBind(t, "sctp4", "127.0.0.1") })
	// go-sctp's "sctp" dialer maps 0.0.0.0 to :: on dual-stack sockets.
	t.Run("IPv6", func(t *testing.T) { testSCTPConfiguredBind(t, "sctp6", "::1") })
}

func testSCTPConfiguredBind(t *testing.T, network, host string) {
	server := &TransportSCTP{}
	server.init(NewParser())
	defer func() { _ = server.Close() }()
	listener, err := server.Listen(network, net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	messages := make(chan Message, 2)
	go func() { _ = server.Serve(listener, func(m Message) { messages <- m }) }()
	layer := NewTransportLayer(nil, nil, nil)
	defer func() { _ = layer.Close() }()
	layer.sctp.Config.LocalAddr = &sctp.Addr{IPs: []netip.Addr{netip.IPv4Unspecified()}}
	var first Connection
	for range 2 {
		r := testCreateNonInvite(t, "OPTIONS", "SCTP", "configured-bind")
		r.Recipient = Uri{Scheme: "sip", Host: host, Port: int(listener.Addr().(*sctp.Addr).Port)}
		r.Laddr = Addr{IP: net.ParseIP("2001:db8::1"), Port: 5060}
		if network == "sctp6" {
			r.Laddr.IP = net.IPv4(192, 0, 2, 1)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		c, err := layer.ClientRequestConnection(ctx, r)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if first != nil && c != first {
			t.Fatal("did not reuse configured association")
		}
		first = c
		if err := c.WriteMsg(r); err != nil {
			t.Fatal(err)
		}
		receiveSCTPMessage(t, messages)
		if _, err := c.TryClose(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRoutingSCTPRemoteOverride(t *testing.T) {
	requireSCTPDocker(t)
	server := &TransportSCTP{}
	server.init(NewParser())
	defer func() { _ = server.Close() }()
	listener, err := server.Listen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	messages := make(chan Message, 2)
	go func() { _ = server.Serve(listener, func(m Message) { messages <- m }) }()

	layer := NewTransportLayer(nil, nil, nil)
	defer func() { _ = layer.Close() }()
	client := layer.sctp
	client.Config.LocalAddr = &sctp.Addr{IPs: []netip.Addr{netip.IPv6Loopback(), netip.MustParseAddr("127.0.0.1")}}
	client.Config.RemoteAddr = listener.Addr().(*sctp.Addr)
	bind, err := layer.routeBind(Addr{}, "SCTP", net.IPv6loopback)
	if err != nil || !bind.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("local path for configured peer: %v, %v", bind, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var conns [2]Connection
	for i, remote := range []Addr{{}, {IP: net.IPv6loopback, Port: int(client.Config.RemoteAddr.Port)}} {
		wg.Go(func() {
			c, err := client.CreateConnection(ctx, Addr{}, remote, layer.handleMessage)
			if err != nil {
				t.Error(err)
				return
			}
			conns[i] = c
		})
	}
	wg.Wait()
	if conns[0] == nil || conns[0] != conns[1] {
		t.Fatal("configured peer opened separate associations")
	}
	for _, c := range conns {
		if err := c.WriteMsg(sctpTestRequest(nil)); err != nil {
			t.Fatal(err)
		}
		receiveSCTPMessage(t, messages)
		if _, err := c.TryClose(); err != nil {
			t.Fatal(err)
		}
	}
}

// RFC 6458 §9.5: compare the bind against the association's whole local
// address list. The configured IPv4 path follows IPv6 in the bind set.
func TestRoutingSCTPMixedFamilyReuse(t *testing.T) {
	requireSCTPDocker(t)
	server := &TransportSCTP{}
	server.init(NewParser())
	defer func() { _ = server.Close() }()
	listener, err := server.Listen("sctp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	messages := make(chan Message, 3)
	go func() { _ = server.Serve(listener, func(m Message) { messages <- m }) }()
	layer := NewTransportLayer(nil, nil, nil)
	defer func() { _ = layer.Close() }()
	layer.sctp.Config.LocalAddr = &sctp.Addr{IPs: []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}}
	port := int(listener.Addr().(*sctp.Addr).Port)
	remote := Addr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var first Connection
	for i := range 3 {
		r := testCreateNonInvite(t, "OPTIONS", "SCTP", "mixed-family")
		r.Recipient = Uri{Scheme: "sip", Host: "127.0.0.1", Port: port}
		r.Laddr = Addr{IP: net.ParseIP("2001:db8::1")}
		var c Connection
		if i == 2 {
			// Also exercise the association-key lookup inside singleflight.
			c, err = layer.sctp.CreateConnection(ctx, r.Laddr, remote, layer.handleMessage)
		} else {
			c, err = layer.ClientRequestConnection(ctx, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = c
			local := c.LocalAddr().(*sctp.Addr)
			t.Logf("association local paths %v, remote %v", local, remote.String())
			if len(local.IPs) < 2 || local.IPs[0].Is4() == local.IPs[1].Is4() {
				t.Fatalf("expected mixed families, got %v", local)
			}
			second := Addr{IP: net.IP(local.IPs[1].AsSlice()), Port: int(local.Port)}
			if !matchesLocal(second, local) {
				t.Fatalf("secondary bind %s did not match %v", second.String(), local)
			}
			second.Port++
			if matchesLocal(second, local) {
				t.Fatal("matched wrong local port")
			}
		} else if c != first {
			t.Fatal("opened another association")
		}
		if err := c.WriteMsg(r); err != nil {
			t.Fatal(err)
		}
		receiveSCTPMessage(t, messages)
		if _, err := c.TryClose(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSCTPLinuxCanceledWriteKeepsAssociation(t *testing.T) {
	_, client, conn, messages, _ := startSCTPTestPair(t, false)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := conn.(*SCTPConnection).WriteMsgContext(ctx, sctpTestRequest([]byte("canceled")))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled write returned %v", err)
	}
	if conn.(*SCTPConnection).IsClosed() || client.pool.Size() == 0 {
		t.Fatal("cancellation evicted the shared association")
	}
	if err := conn.WriteMsg(sctpTestRequest([]byte("delivered"))); err != nil {
		t.Fatal(err)
	}
	if body := string(receiveSCTPMessage(t, messages).Body()); body != "delivered" {
		t.Fatalf("unexpected SCTP payload %q", body)
	}
}
