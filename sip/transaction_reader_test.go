package sip

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUnreadProvisionalsOnSharedTCPReader(t *testing.T) {
	tcp := &TransportTCP{}
	tcp.init(NewParser())
	local, peer := net.Pipe()
	defer func() { require.NoError(t, peer.Close()) }()
	conn := tcp.newConnection(local, 3)
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil))
	defer layer.Close()
	go func() { _, _ = io.Copy(io.Discard, peer) }()
	start := func(tag string) *ClientTx {
		req := testCreateNonInvite(t, "INVITE", "TCP", tag)
		key, err := ClientTxKeyMake(req)
		require.NoError(t, err)
		tx := NewClientTx(key.String(), req, conn, slog.Default(), m4Timers())
		layer.clientTransactions.items[key] = tx
		require.NoError(t, tx.Init())
		return tx
	}
	a, b := start("a"), start("b")
	go tcp.readConnection(conn, "local", "remote", layer.handleMessage)
	ringing := NewResponseFromRequest(a.origin, 180, "Ringing", nil)
	wire := strings.Repeat(ringing.String(), 80) + m4Response(a, 486).String() + m4Response(b, 200).String()
	require.NoError(t, peer.SetWriteDeadline(time.Now().Add(time.Second)))
	_, err := io.WriteString(peer, wire)
	require.NoError(t, err)
	select {
	case r := <-b.Responses():
		require.Equal(t, 200, r.StatusCode)
	case <-time.After(time.Second):
		t.Fatal("unread Call A stalled Call B")
	}
	deadline := time.After(time.Second)
	for {
		select {
		case r := <-a.Responses():
			if !r.IsProvisional() {
				require.Equal(t, 486, r.StatusCode)
				return
			}
			require.Equal(t, 180, r.StatusCode)
		case <-deadline:
			t.Fatal("Call A lost its final response")
		}
	}
}

func TestPeerDoesNotWaitForWriteSlot(t *testing.T) {
	client, _ := m4Client(t, "INVITE", "UDP")
	server, _ := m4Server(t, "OPTIONS", "UDP")
	for _, tx := range []*baseTx{&client.baseTx, &server.baseTx} {
		for range cap(tx.ioSlots) {
			tx.ioSlots <- struct{}{}
		}
		defer func() {
			for range cap(tx.ioSlots) {
				<-tx.ioSlots
			}
		}()
	}
	returned := make(chan struct{})
	go func() {
		client.Receive(m4Response(client, 486))
		_ = server.Receive(server.origin)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("reader waited for a write slot")
	}
	select {
	case r := <-client.Responses():
		require.Equal(t, 486, r.StatusCode)
	case <-time.After(time.Second):
		t.Fatal("full write queue lost first final")
	}
}

func TestCancelWriterOffReader(t *testing.T) {
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil), WithTransactionTimers(m4Timers()))
	defer layer.Close()
	gate := make(chan struct{})
	defer close(gate)
	entered := make(chan struct{})
	conn := &m4Connection{onWrite: func(m Message) {
		if r, ok := m.(*Response); ok && r.StatusCode == 200 {
			close(entered)
			<-gate
		}
	}}
	invite := testCreateNonInvite(t, "INVITE", "UDP", "blocked-cancel")
	invite.receivedConnection = conn
	layer.OnRequest(func(*Request, *ServerTx) {})
	require.NoError(t, layer.handleRequest(invite))
	returned := make(chan error, 1)
	go func() { returned <- layer.handleRequest(m4Cancel(invite)) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no CANCEL 200")
	}
	select {
	case err := <-returned:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("CANCEL write stalled reader")
	}
}

func TestACKResolutionDeadline(t *testing.T) {
	sentinel := errors.New("stop resolution")
	layer := NewTransportLayer(nil, nil, nil, WithTransportLayerResolver(m3ResolverFunc(func(ctx context.Context, _ ResolveTarget) ([]ResolvedCandidate, error) {
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.Positive(t, time.Until(deadline))
		return nil, sentinel
	})))
	ack := testCreateNonInvite(t, "ACK", "TCP", "deadline")
	ack.SetDestination("ack.example.test:5060")
	require.ErrorIs(t, layer.WriteMsg(ack), sentinel)
}
