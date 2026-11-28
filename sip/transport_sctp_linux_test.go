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
