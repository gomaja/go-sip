package sip

import (
	"bufio"
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func limitLayer(t testing.TB, opts ...TransactionLayerOption) *TransactionLayer {
	t.Helper()
	tp := NewTransportLayer(nil, NewParser(), nil)
	l := NewTransactionLayer(tp, append(opts, WithTransactionTimers(m4Timers()))...)
	l.OnRequest(func(*Request, *ServerTx) {})
	t.Cleanup(func() { l.Close(); require.NoError(t, tp.Close()) })
	return l
}

func limitInvite(t testing.TB, conn Connection, source string) *Request {
	t.Helper()
	req := testCreateNonInvite(t, "INVITE", "UDP", "limit")
	req.SetSource(source)
	req.receivedConnection = conn
	return req
}

func TestServerTransactionLimits(t *testing.T) {
	l := limitLayer(t, WithServerTransactionLimits(2, 1))
	conn := &m4Connection{}
	first := limitInvite(t, conn, "192.0.2.1:5060")
	require.NoError(t, l.handleRequest(first))
	key, err := ServerTxKeyMake(first)
	require.NoError(t, err)
	tx, ok := l.getServerTx(key)
	require.True(t, ok)
	require.NoError(t, tx.Respond(NewResponseFromRequest(first, 180, "Ringing", nil)))
	for i := range 40 {
		req := limitInvite(t, conn, fmt.Sprintf("[::ffff:192.0.2.1]:%d", 6000+i))
		require.NoError(t, l.handleRequest(req))
	}
	require.Len(t, l.serverTransactions.items, 1)
	require.Len(t, conn.snapshot(), 1)
	require.NoError(t, l.handleRequest(limitInvite(t, conn, "192.0.2.2:5060")))
	for range 20 {
		require.NoError(t, l.handleRequest(limitInvite(t, conn, "192.0.2.3:5060")))
	}
	require.Len(t, l.serverTransactions.items, 2)
	require.Len(t, conn.snapshot(), 21)
	for _, m := range conn.snapshot()[1:] {
		require.Equal(t, 503, m.(*Response).StatusCode)
		require.NotEmpty(t, m.(*Response).GetHeader("Retry-After").Value())
	}
	require.Equal(t, int32(2), conn.refs.Load())
	require.NoError(t, l.handleRequest(first.Clone()))
	require.Eventually(t, func() bool { return len(conn.snapshot()) == 22 }, time.Second, time.Millisecond)
	require.Equal(t, 180, conn.snapshot()[21].(*Response).StatusCode)
	require.NoError(t, l.handleRequest(m4Cancel(first)))
	require.Eventually(t, func() bool { return len(conn.snapshot()) == 24 }, time.Second, time.Millisecond)
	var codes []int
	for _, m := range conn.snapshot()[22:] {
		codes = append(codes, m.(*Response).StatusCode)
	}
	require.ElementsMatch(t, []int{200, 487}, codes)
	require.Len(t, l.serverTransactions.items, 2)
	tx.Terminate()
	require.NoError(t, l.handleRequest(limitInvite(t, conn, "192.0.2.1:7000")))
	require.Len(t, l.serverTransactions.items, 2)
}

func TestServerTransactionLimitsConcurrentSetup(t *testing.T) {
	l := limitLayer(t, WithServerTransactionLimits(1, 1))
	conn := &m4Connection{}
	entered, release := make(chan struct{}, 2), make(chan struct{})
	l.SetServerResponseHook(func(_ *Request, tx *ServerTx) (func(*Response) error, error) {
		if tx != nil {
			entered <- struct{}{}
			<-release
			return nil, ErrTransactionTerminated
		}
		return nil, nil
	})
	first := limitInvite(t, conn, "192.0.2.1:1")
	result := make(chan error, 1)
	go func() { result <- l.handleRequest(first) }()
	<-entered
	second := limitInvite(t, conn, "192.0.2.2:1")
	done := make(chan error, 1)
	go func() { done <- l.handleRequest(second) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-entered:
		t.Error("allocated a second transaction during setup")
	case <-time.After(time.Second):
		t.Error("blocked on middleware")
	}
	close(release)
	require.Error(t, <-result)
	require.Len(t, conn.snapshot(), 2)
	require.Equal(t, 503, conn.snapshot()[0].(*Response).StatusCode)
	require.Equal(t, 500, conn.snapshot()[1].(*Response).StatusCode)
	l.SetServerResponseHook(nil)
	require.NoError(t, l.handleRequest(first))
	require.Len(t, l.serverTransactions.items, 1)
}

func TestAcceptedAckIndex(t *testing.T) {
	l := limitLayer(t)
	conn := &m4Connection{}
	req := limitInvite(t, conn, "192.0.2.1:1")
	require.NoError(t, l.handleRequest(req))
	res := NewResponseFromRequest(req, 200, "OK", nil)
	tx, err := l.Respond(res)
	require.NoError(t, err)
	ack := m4Ack(req)
	ack.Via().Params.Add("branch", GenerateBranch())
	ack.To().Params = res.To().Params.Clone()
	require.True(t, l.matchesAcceptedAck(ack))
	other := res.Clone()
	other.To().Params.Add("tag", "fork")
	require.NoError(t, tx.Respond(other))
	require.NoError(t, tx.Respond(other))
	fork := ack.Clone()
	fork.To().Params = other.To().Params.Clone()
	require.True(t, l.matchesAcceptedAck(fork))
	for i := range 64 {
		require.NoError(t, l.handleRequest(limitInvite(t, conn, fmt.Sprintf("192.0.2.%d:1", i+2))))
	}
	stray := ack.Clone()
	stray.CSeq().SeqNo++
	require.False(t, l.matchesAcceptedAck(stray))
	require.Zero(t, testing.AllocsPerRun(100, func() { l.matchesAcceptedAck(stray) }), "lookup must not copy transactions")
	tx.Terminate()
	require.False(t, l.matchesAcceptedAck(ack))
	require.False(t, l.matchesAcceptedAck(fork))
}

func BenchmarkUnmatchedAck(b *testing.B) {
	for _, n := range []int{1, 1000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			l := limitLayer(b)
			conn := &m4Connection{}
			for i := range n {
				req := limitInvite(b, conn, fmt.Sprintf("192.0.%d.%d:1", i/250, i%250+1))
				require.NoError(b, l.handleRequest(req))
				res := NewResponseFromRequest(req, 200, "OK", nil)
				res.To().Params.Add("tag", fmt.Sprint(i))
				_, err := l.Respond(res)
				require.NoError(b, err)
			}
			require.Len(b, l.serverTransactions.items, n)
			require.Len(b, l.acks.refs, n)
			ack := m4Ack(limitInvite(b, conn, "192.0.2.1:1"))
			ack.To().Params.Add("tag", "missing")
			b.ReportAllocs()
			for b.Loop() {
				if l.matchesAcceptedAck(ack) {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}

func TestInviteResponseReconnectTCP(t *testing.T) {
	l := limitLayer(t)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer closeTestTransport(t, listener)
	require.NoError(t, listener.SetDeadline(time.Now().Add(3*time.Second)))
	req := testCreateNonInvite(t, "INVITE", "TCP", "reconnect")
	req.SetTransport("TCP")
	req.Via().Host = "peer.invalid"
	req.Via().Port = listener.Addr().(*net.TCPAddr).Port
	req.Via().Params.Add("rport", "")
	inbound, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	accepted := make(chan *ServerTx, 1)
	l.OnRequest(func(_ *Request, tx *ServerTx) { accepted <- tx })
	done := make(chan error, 1)
	go func() { done <- l.tpl.ServeTCP(inbound) }()
	defer func() {
		closeTestTransport(t, inbound)
		require.ErrorIs(t, <-done, net.ErrClosed)
	}()
	client, err := net.DialTCP("tcp4", nil, inbound.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	ip := sourceIP(client.LocalAddr().String())
	admission := &l.tpl.tcp.admission
	peerSlots := func() int {
		admission.mu.Lock()
		defer admission.mu.Unlock()
		return admission.byIP[ip]
	}
	data, err := req.Marshal()
	require.NoError(t, err)
	_, err = client.Write(data)
	require.NoError(t, err)
	closeTestTransport(t, client)
	var tx *ServerTx
	select {
	case tx = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("INVITE did not reach transaction layer")
	}
	require.Eventually(t, func() bool {
		return connectionClosed(tx.Connection()) && peerSlots() == 0
	}, time.Second, time.Millisecond)
	res := NewResponseFromRequest(tx.origin, 486, "Busy Here", nil)
	require.NoError(t, tx.Respond(res))
	peer, err := listener.AcceptTCP()
	require.NoError(t, err)
	defer closeTestTransport(t, peer)
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
	line, err := bufio.NewReader(peer).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "SIP/2.0 486 Busy Here\r\n", line)
	// Once the original socket is gone, the dial-back holds the only
	// inbound slot for this peer until the replacement socket closes.
	require.Equal(t, 1, peerSlots())
	closeTestTransport(t, peer)
	require.Eventually(t, func() bool { return peerSlots() == 0 }, time.Second, time.Millisecond)
}

func TestServerTransactionLimitsCancelDoesNotBlockReader(t *testing.T) {
	l := limitLayer(t, WithServerTransactionLimits(1, 1))
	gate, entered := make(chan struct{}), make(chan struct{})
	defer close(gate)
	conn := &m4Connection{onWrite: func(m Message) {
		if m.(*Response).StatusCode == 200 {
			close(entered)
			<-gate
		}
	}}
	invite := limitInvite(t, conn, "192.0.2.1:1")
	require.NoError(t, l.handleRequest(invite))
	done := make(chan error, 1)
	go func() { done <- l.handleRequest(m4Cancel(invite)) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("missing CANCEL response")
	}
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("CANCEL at capacity blocked the transport reader")
	}
}

func TestServerTransactionLimitsPendingRetransmission(t *testing.T) {
	l := limitLayer(t, WithServerTransactionLimits(1, 2))
	conn := &m4Connection{}
	first := limitInvite(t, conn, "192.0.2.1:1")
	l.SetServerResponseHook(func(req *Request, tx *ServerTx) (func(*Response) error, error) {
		if tx != nil {
			require.NoError(t, l.handleRequest(req.Clone()))
		}
		return nil, nil
	})
	require.NoError(t, l.handleRequest(first))
	require.Empty(t, conn.snapshot(), "a pending retransmission must not get a conflicting 503")
}

func TestAcceptedAckIndexSharedIdentity(t *testing.T) {
	l := limitLayer(t)
	conn := &m4Connection{}
	var owners []*ServerTx
	var ack *Request
	for range 2 {
		req := limitInvite(t, conn, "192.0.2.1:1")
		require.NoError(t, l.handleRequest(req))
		res := NewResponseFromRequest(req, 200, "OK", nil)
		res.To().Params.Add("tag", "identical")
		tx, err := l.Respond(res)
		require.NoError(t, err)
		owners = append(owners, tx)
		ack = m4Ack(req)
		ack.To().Params = res.To().Params.Clone()
	}
	owners[0].Terminate()
	require.True(t, l.matchesAcceptedAck(ack))
	owners[1].Terminate()
	require.False(t, l.matchesAcceptedAck(ack))
}

func TestServerTransactionLimitsHookFailureFinal(t *testing.T) {
	l := limitLayer(t)
	conn := &m4Connection{}
	l.SetServerResponseHook(func(*Request, *ServerTx) (func(*Response) error, error) {
		return nil, ErrTransactionTerminated
	})
	require.Error(t, l.handleRequest(limitInvite(t, conn, "192.0.2.1:1")))
	require.Empty(t, l.serverTransactions.items)
	require.Len(t, conn.snapshot(), 1)
	require.Equal(t, 500, conn.snapshot()[0].(*Response).StatusCode)
}

func TestDispatchFallbackUsesOriginalViaAndSharedTag(t *testing.T) {
	l := limitLayer(t)
	conn := &m4Connection{}
	req := limitInvite(t, conn, "192.0.2.1:5060")
	host := req.Via().Host
	result := make(chan error, 1)
	var tag string
	l.OnRequest(func(r *Request, tx *ServerTx) {
		tag = r.LocalToTag()
		r.Via().Host = "edited.invalid"
		extra := r.Via().Clone()
		extra.Host = "proxy.invalid"
		r.PrependHeader(extra)
		result <- tx.RespondInternalError()
	})
	require.NoError(t, l.handleRequest(req))
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("no fallback response")
	}
	replies := conn.snapshot()
	require.Len(t, replies, 1)
	res := replies[0].(*Response)
	require.Equal(t, 500, res.StatusCode)
	require.Len(t, res.GetHeaders("Via"), 1)
	require.Equal(t, host, res.Via().Host)
	require.NotEmpty(t, tag)
	require.Equal(t, tag, res.To().Params.GetOr("tag", ""))
}

func TestServerTransactionIPv6PrefixLimit(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	l := limitLayer(t, WithServerTransactionLimits(10, 1), WithTransactionLayerLogger(logger))
	conn := &m4Connection{}
	for _, source := range []string{"[2001:db8:0:1::1]:5060", "[2001:db8:0:2::1]:5060"} {
		require.NoError(t, l.handleRequest(limitInvite(t, conn, source)))
	}
	for i := range 12 {
		source := fmt.Sprintf("[2001:db8:0:1:ffff::%d%%en0]:%d", i+1, 6000+i)
		require.NoError(t, l.handleRequest(limitInvite(t, conn, source)))
	}
	require.Len(t, l.serverTransactions.items, 2)
	require.Empty(t, conn.snapshot())
	require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"))
	require.NotContains(t, logs.String(), "2001:db8")
	require.NotContains(t, logs.String(), "gotest-limit")
}

func TestMalformedTransactionLogOmitsUnknownMethod(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	l := limitLayer(t, WithTransactionLayerLogger(logger))
	req := limitInvite(t, &m4Connection{err: net.ErrClosed}, "192.0.2.1:5060")
	req.Method = "private-token"
	l.handleRequestBackground(req)
	require.Contains(t, logs.String(), "method=unknown")
	require.NotContains(t, logs.String(), "private-token")
}
