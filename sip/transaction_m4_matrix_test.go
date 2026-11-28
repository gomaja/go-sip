package sip

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type m4Connection struct {
	mu       sync.Mutex
	messages []Message
	err      error
	onWrite  func(Message)
	refs     atomic.Int32
}

func (c *m4Connection) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060}
}
func (c *m4Connection) Ref(delta int) int      { return int(c.refs.Add(int32(delta))) }
func (c *m4Connection) TryClose() (int, error) { return c.Ref(-1), nil }
func (*m4Connection) Close() error             { return nil }
func (c *m4Connection) WriteMsg(msg Message) error {
	c.mu.Lock()
	switch m := msg.(type) {
	case *Request:
		c.messages = append(c.messages, m.Clone())
	case *Response:
		c.messages = append(c.messages, m.Clone())
	}
	callback, err := c.onWrite, c.err
	c.mu.Unlock()
	if callback != nil {
		callback(msg)
	}
	return err
}
func (c *m4Connection) snapshot() []Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Message(nil), c.messages...)
}
func m4Timers() TimerConfig {
	t := NewTimers(time.Hour, 4*time.Hour, time.Hour)
	t.TimerD = time.Hour
	t.Timer1xx = time.Hour
	return t
}
func m4Client(t *testing.T, method, transport string) (*ClientTx, *m4Connection) {
	t.Helper()
	conn := &m4Connection{}
	conn.Ref(2)
	tx := NewClientTx("matrix", testCreateNonInvite(t, method, transport, "matrix"), conn, slog.Default(), m4Timers())
	require.NoError(t, tx.Init())
	t.Cleanup(tx.Terminate)
	return tx, conn
}
func m4Server(t *testing.T, method, transport string) (*ServerTx, *m4Connection) {
	t.Helper()
	conn := &m4Connection{}
	conn.Ref(2)
	tx := NewServerTx("matrix", testCreateNonInvite(t, method, transport, "matrix"), conn, slog.Default(), m4Timers())
	require.NoError(t, tx.Init())
	t.Cleanup(tx.Terminate)
	return tx, conn
}
func m4WaitDone(t *testing.T, tx Transaction) {
	t.Helper()
	select {
	case <-tx.Done():
	case <-time.After(time.Second):
		t.Fatal("transaction did not finish")
	}
}
func m4Alive(t *testing.T, tx Transaction) {
	t.Helper()
	select {
	case <-tx.Done():
		t.Fatal("transaction ended early")
	default:
	}
}
func m4Response(tx *ClientTx, status int) *Response {
	return NewResponseFromRequest(tx.origin, status, "Test", nil)
}
func m4Ack(req *Request) *Request {
	r := req.Clone()
	r.Method = ACK
	r.CSeq().MethodName = ACK
	return r
}

func TestM4ClientTimerMatrix(t *testing.T) {
	t.Run("A_B", func(t *testing.T) {
		tx, conn := m4Client(t, "INVITE", "UDP")
		tx.spinFsm(client_input_timer_a)
		require.Eventually(t, func() bool { return len(conn.snapshot()) == 2 }, time.Second, time.Millisecond)
		require.Equal(t, 2*time.Hour, tx.timer_a_time)
		tx.spinFsm(client_input_timer_b)
		m4WaitDone(t, tx)
		require.ErrorIs(t, tx.Err(), ErrTransactionTimeout)
	})
	t.Run("D_ACK", func(t *testing.T) {
		tx, conn := m4Client(t, "INVITE", "UDP")
		tx.Receive(m4Response(tx, 486))
		<-tx.Responses()
		tx.Receive(m4Response(tx, 486))
		require.Eventually(t, func() bool { return len(conn.snapshot()) == 3 }, time.Second, time.Millisecond)
		require.True(t, conn.snapshot()[1].(*Request).IsAck())
		require.NotNil(t, tx.timer_d)
		tx.spinFsm(client_input_timer_d)
		m4WaitDone(t, tx)
	})
	t.Run("E_F", func(t *testing.T) {
		tx, conn := m4Client(t, "OPTIONS", "UDP")
		for i := 0; i < 4; i++ {
			tx.spinFsm(client_input_timer_a)
		}
		require.Equal(t, 4*time.Hour, tx.timer_a_time)
		require.Eventually(t, func() bool { return len(conn.snapshot()) == 5 }, time.Second, time.Millisecond)
		tx.Receive(m4Response(tx, 100))
		<-tx.Responses()
		tx.spinFsm(client_input_timer_a)
		require.Equal(t, 4*time.Hour, tx.timer_a_time)
		require.Eventually(t, func() bool { return len(conn.snapshot()) == 6 }, time.Second, time.Millisecond)
		tx.spinFsm(client_input_timer_b)
		m4WaitDone(t, tx)
		require.ErrorIs(t, tx.Err(), ErrTransactionTimeout)
	})
	t.Run("K", func(t *testing.T) {
		tx, _ := m4Client(t, "OPTIONS", "UDP")
		tx.Receive(m4Response(tx, 200))
		<-tx.Responses()
		require.NotNil(t, tx.timer_d)
		require.Nil(t, tx.timer_a)
		require.Nil(t, tx.timer_b)
		tx.spinFsm(client_input_timer_d)
		m4WaitDone(t, tx)
	})
	t.Run("M", func(t *testing.T) {
		tx, _ := m4Client(t, "INVITE", "TCP")
		tx.Receive(m4Response(tx, 200))
		timer := tx.timer_m
		tx.Receive(m4Response(tx, 202))
		<-tx.Responses()
		<-tx.Responses()
		require.Same(t, timer, tx.timer_m)
		tx.spinFsm(client_input_timer_m)
		m4WaitDone(t, tx)
		require.Nil(t, tx.timer_m)
	})
	t.Run("stale_B_F", func(t *testing.T) {
		tx, _ := m4Client(t, "INVITE", "TCP")
		tx.Receive(m4Response(tx, 180))
		tx.spinFsmWithError(client_input_timer_b, ErrTransactionTimeout)
		require.NoError(t, tx.Err())
		m4Alive(t, tx)
		other, _ := m4Client(t, "OPTIONS", "UDP")
		other.Receive(m4Response(other, 200))
		other.spinFsmWithError(client_input_timer_b, ErrTransactionTimeout)
		require.NoError(t, other.Err())
		m4Alive(t, other)
	})
}

func TestM4IndependentEFAndInitialization(t *testing.T) {
	for _, status := range []int{0, 100} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			timers := m4Timers()
			timers.TimerA = time.Hour
			timers.TimerE = 10 * time.Millisecond
			timers.TimerB = time.Hour
			timers.TimerF = 80 * time.Millisecond
			conn := &m4Connection{}
			conn.Ref(2)
			tx := NewClientTx("EF", testCreateNonInvite(t, "OPTIONS", "UDP", "ef"), conn, slog.Default(), timers)
			defer tx.Terminate()
			if status != 0 {
				tx.Receive(m4Response(tx, status))
			}
			require.NoError(t, tx.Init())
			if status != 0 {
				<-tx.Responses()
			}
			tx.mu.Lock()
			interval := tx.timer_a_time
			tx.mu.Unlock()
			expected := timers.TimerE
			if status != 0 {
				expected = timers.T2
			}
			require.Equal(t, expected, interval)
			require.Eventually(t, func() bool { return len(conn.snapshot()) >= 2 }, time.Second, time.Millisecond)
			m4WaitDone(t, tx)
			require.ErrorIs(t, tx.Err(), ErrTransactionTimeout)
		})
	}
	for _, method := range []string{"INVITE", "OPTIONS"} {
		req := testCreateNonInvite(t, method, "UDP", "early")
		tx := NewClientTx("early", req, &m4Connection{}, slog.Default(), m4Timers())
		tx.Receive(m4Response(tx, 486))
		require.NoError(t, tx.Init())
		require.NotNil(t, tx.timer_d)
		m4Alive(t, tx)
		tx.Terminate()
	}
}

func TestM4ServerTimerMatrix(t *testing.T) {
	t.Run("G_H", func(t *testing.T) {
		tx, conn := m4Server(t, "INVITE", "UDP")
		require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, 486, "Busy", nil)))
		for i := 0; i < 4; i++ {
			tx.spinFsm(server_input_timer_g)
		}
		require.Eventually(t, func() bool { return len(conn.snapshot()) == 5 }, time.Second, time.Millisecond)
		require.Equal(t, 4*time.Hour, tx.timer_g_time)
		tx.spinFsm(server_input_timer_h)
		m4WaitDone(t, tx)
		require.Nil(t, tx.timer_g)
	})
	t.Run("I", func(t *testing.T) {
		tx, _ := m4Server(t, "INVITE", "UDP")
		require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, 486, "Busy", nil)))
		require.NoError(t, tx.Receive(m4Ack(tx.origin)))
		require.Nil(t, tx.timer_g)
		require.Nil(t, tx.timer_h)
		require.NotNil(t, tx.timer_i)
		select {
		case <-tx.Acks():
			t.Fatal("non-2xx ACK escaped to TU")
		default:
		}
		tx.spinFsm(server_input_timer_i)
		m4WaitDone(t, tx)
	})
	for _, provisional := range []bool{false, true} {
		for _, status := range []int{200, 486} {
			t.Run(fmt.Sprint(status)+map[bool]string{false: "Trying", true: "Proceeding"}[provisional], func(t *testing.T) {
				tx, conn := m4Server(t, "OPTIONS", "UDP")
				if provisional {
					tx.created = time.Now().Add(-10 * time.Hour)
					require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, 100, "Trying", nil)))
				}
				require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, status, "Final", nil)))
				before := len(conn.snapshot())
				require.NoError(t, tx.Receive(tx.origin))
				require.Eventually(t, func() bool { return len(conn.snapshot()) == before+1 }, time.Second, time.Millisecond)
				require.NoError(t, compareFunctions(tx.currentFsmState(), tx.stateCompleted))
				require.NotNil(t, tx.timer_j)
				tx.spinFsm(server_input_timer_j)
				m4WaitDone(t, tx)
			})
		}
	}
	for _, transport := range []string{"TCP", "UDP"} {
		for _, status := range []int{180, 200, 486} {
			t.Run(transport+fmt.Sprint(status), func(t *testing.T) {
				tx, conn := m4Server(t, "INVITE", transport)
				conn.err = io.ErrClosedPipe
				require.ErrorIs(t, tx.Respond(NewResponseFromRequest(tx.origin, status, "Test", nil)), ErrTransactionTransport)
				require.ErrorIs(t, tx.Err(), io.ErrClosedPipe)
				m4Alive(t, tx)
				if status == 200 {
					require.NotNil(t, tx.timer_l)
					tx.spinFsm(server_input_timer_l)
					m4WaitDone(t, tx)
				}
				if status == 486 {
					require.NotNil(t, tx.timer_h)
					require.NoError(t, tx.Receive(m4Ack(tx.origin)))
					if transport == "UDP" {
						tx.spinFsm(server_input_timer_i)
					}
					m4WaitDone(t, tx)
				}
			})
		}
	}
}

func TestM4RFC4320Policy(t *testing.T) {
	require.Equal(t, 3500*time.Millisecond, nonInviteTryingDelay(DefaultTimers()))
	for _, transport := range []string{"UDP", "TCP"} {
		tx, conn := m4Server(t, "OPTIONS", transport)
		require.Error(t, tx.Respond(NewResponseFromRequest(tx.origin, 408, "Timeout", nil)))
		for _, status := range []int{101, 180, 199} {
			require.Error(t, tx.Respond(NewResponseFromRequest(tx.origin, status, "Provisional", nil)))
		}
		require.Empty(t, conn.snapshot())
		if transport == "UDP" {
			require.Error(t, tx.Respond(NewResponseFromRequest(tx.origin, 100, "Early", nil)))
			tx.created = time.Now().Add(-10 * time.Hour)
		}
		require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, 100, "Trying", nil)))
	}
	tx, conn := m4Server(t, "OPTIONS", "TCP")
	tx.autoTrying()
	require.Eventually(t, func() bool { return len(conn.snapshot()) == 1 }, time.Second, time.Millisecond)
	tx.autoTrying()
	require.Eventually(t, func() bool { return len(conn.snapshot()) == 1 }, time.Second, time.Millisecond)
	tx.allowNonInviteProvisional = true
	require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, 180, "Override", nil)))
	require.Error(t, tx.Respond(NewResponseFromRequest(tx.origin, 408, "Timeout", nil)))
}

func TestM4ReliableFinalDeliveryPrecedesDone(t *testing.T) {
	for round := 0; round < 50; round++ {
		tx, _ := m4Client(t, "OPTIONS", "TCP")
		go func() {
			for i := 0; i < 64; i++ {
				tx.Receive(m4Response(tx, 100))
			}
			tx.Receive(m4Response(tx, 200))
		}()
		for i := 0; i < 65; i++ {
			select {
			case res := <-tx.Responses():
				if i == 64 {
					require.Equal(t, 200, res.StatusCode)
				} else {
					require.Equal(t, 100, res.StatusCode)
				}
			case <-tx.Done():
				t.Fatal("Done preceded final delivery")
			case <-time.After(time.Second):
				t.Fatal("response delivery stalled")
			}
		}
		m4WaitDone(t, tx)
	}
}

func TestM4TransportOrderAndClose(t *testing.T) {
	tp := NewTransportLayer(nil, nil, nil)
	layer := NewTransactionLayer(tp, WithTransactionTimers(m4Timers()))
	defer layer.Close()
	for _, method := range []string{"INVITE", "OPTIONS"} {
		tx, conn := m4Client(t, method, "TCP")
		key, err := ClientTxKeyMake(tx.origin)
		require.NoError(t, err)
		layer.clientTransactions.lock()
		layer.clientTransactions.items[key] = tx
		layer.clientTransactions.unlock()
		layer.handleMessage(m4Response(tx, 100))
		layer.handleMessage(m4Response(tx, 180))
		require.Equal(t, 100, (<-tx.Responses()).StatusCode)
		require.Equal(t, 180, (<-tx.Responses()).StatusCode)
		layer.OnConnectionClose(conn)
		m4WaitDone(t, tx)
		require.ErrorIs(t, tx.Err(), ErrTransactionTransport)
	}
	tx, conn := m4Client(t, "INVITE", "TCP")
	key, err := ClientTxKeyMake(tx.origin)
	require.NoError(t, err)
	layer.clientTransactions.lock()
	layer.clientTransactions.items[key] = tx
	layer.clientTransactions.unlock()
	tx.Receive(m4Response(tx, 200))
	layer.OnConnectionClose(conn)
	require.Eventually(t, func() bool { return errors.Is(tx.Err(), ErrTransactionTransport) }, time.Second, time.Millisecond)
	m4Alive(t, tx)
}

func TestM4ReentrantCallbacksAndInit(t *testing.T) {
	tx, conn := m4Client(t, "INVITE", "TCP")
	called := make(chan struct{})
	require.True(t, tx.OnTerminate(func(_ string, _ error) { _ = tx.Err(); tx.Terminate(); close(called) }))
	conn.onWrite = func(Message) { tx.Terminate() }
	tx.Receive(m4Response(tx, 486))
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("reentrant termination stalled")
	}
	for round := 0; round < 50; round++ {
		req := testCreateNonInvite(t, "INVITE", "TCP", "initrace")
		c := &m4Connection{}
		c.Ref(2)
		other := NewClientTx("race", req, c, slog.Default(), m4Timers())
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); _ = other.Init() }()
		go func() { defer wg.Done(); other.Receive(m4Response(other, 180)) }()
		go func() { defer wg.Done(); other.Terminate() }()
		wg.Wait()
		other.mu.Lock()
		require.Nil(t, other.timer_a)
		require.Nil(t, other.timer_b)
		other.mu.Unlock()
	}
}

func TestM4CancelAndAckDispatch(t *testing.T) {
	for _, matched := range []bool{false, true} {
		t.Run(map[bool]string{false: "unmatched", true: "matched"}[matched], func(t *testing.T) {
			tp := NewTransportLayer(nil, nil, nil)
			layer := NewTransactionLayer(tp, WithTransactionTimers(m4Timers()))
			defer layer.Close()
			var handlers atomic.Int32
			layer.OnRequest(func(*Request, *ServerTx) { handlers.Add(1) })
			conn := &m4Connection{}
			conn.Ref(2)
			req := testCreateNonInvite(t, "INVITE", "UDP", "cancel-route")
			req.receivedConnection = conn
			var invite *ServerTx
			if matched {
				invite = NewServerTx("invite", req, conn, slog.Default(), m4Timers())
				require.NoError(t, invite.Init())
				key, err := ServerTxKeyMake(req)
				require.NoError(t, err)
				layer.serverTransactions.lock()
				layer.serverTransactions.items[key] = invite
				layer.serverTransactions.unlock()
			}
			cancel := m4Cancel(req)
			require.NoError(t, layer.handleRequest(cancel))
			require.Zero(t, handlers.Load())
			key, err := ServerTxKeyMake(cancel)
			require.NoError(t, err)
			cancelTx, exists := layer.getServerTx(key)
			require.True(t, exists)
			status := 481
			if matched {
				status = 200
				require.ErrorIs(t, invite.Err(), ErrTransactionCanceled)
			}
			require.Equal(t, status, cancelTx.lastResponse.StatusCode)
			initialCount := 1
			if matched {
				initialCount = 2
			}
			require.Eventually(t, func() bool { return len(conn.snapshot()) == initialCount }, time.Second, time.Millisecond)
			before := initialCount
			require.NoError(t, layer.handleRequest(cancel))
			require.Eventually(t, func() bool { return len(conn.snapshot()) == before+1 }, time.Second, time.Millisecond)
			require.Equal(t, status, conn.snapshot()[before].(*Response).StatusCode)
			cancelTx.spinFsm(server_input_timer_j)
			m4WaitDone(t, cancelTx)
			if matched {
				require.NoError(t, layer.handleRequest(m4Ack(req)))
				require.NoError(t, compareFunctions(invite.currentFsmState(), invite.inviteStateConfirmed))
				select {
				case <-invite.Acks():
					t.Fatal("transaction ACK delivered to TU")
				default:
				}
			}
			stray := m4Ack(req)
			stray.Via().Params.Add("branch", GenerateBranch())
			before = len(conn.snapshot())
			require.NoError(t, layer.handleRequest(stray))
			require.Len(t, conn.snapshot(), before)
			require.Zero(t, handlers.Load())
		})
	}
	t.Run("success ACK uses dialog identity", func(t *testing.T) {
		tp := NewTransportLayer(nil, nil, nil)
		layer := NewTransactionLayer(tp)
		defer layer.Close()
		invite, _ := m4Server(t, "INVITE", "TCP")
		res := NewResponseFromRequest(invite.origin, 200, "OK", nil)
		require.NoError(t, invite.Respond(res))
		key, err := ServerTxKeyMake(invite.origin)
		require.NoError(t, err)
		layer.serverTransactions.lock()
		layer.serverTransactions.items[key] = invite
		layer.serverTransactions.unlock()
		var count atomic.Int32
		layer.OnRequest(func(_ *Request, tx *ServerTx) { require.Nil(t, tx); count.Add(1) })
		ack := m4Ack(invite.origin)
		ack.To().Params = res.To().Params.Clone()
		ack.Via().Params.Add("branch", GenerateBranch())
		require.NoError(t, layer.handleRequest(ack))
		require.Eventually(t, func() bool { return count.Load() == 1 }, time.Second, time.Millisecond)
		ack.To().Params.Add("tag", "stray")
		require.NoError(t, layer.handleRequest(ack))
		require.EqualValues(t, 1, count.Load())
	})
}

func TestM4MethodKeysAndSuppression(t *testing.T) {
	req := testCreateNonInvite(t, "INVITE", "TCP", "keys")
	inviteKey, err := ClientTxKeyMake(req)
	require.NoError(t, err)
	ack := NewResponseFromRequest(req, 200, "OK", nil)
	ack.CSeq().MethodName = ACK
	ackKey, err := ClientTxKeyMake(ack)
	require.NoError(t, err)
	require.NotEqual(t, inviteKey, ackKey)
	req.CSeq().MethodName = BYE
	_, err = ServerTxKeyMake(req)
	require.Error(t, err)
	_, err = ClientTxKeyMake(req)
	require.Error(t, err)
	for _, suppress := range []bool{false, true} {
		tp := NewTransportLayer(nil, nil, nil)
		layer := NewTransactionLayer(tp, WithSuppressUnhandledResponses(suppress))
		defer layer.Close()
		count := 0
		layer.unRespHandler = func(*Response) { count++ }
		require.NoError(t, layer.handleResponse(ack))
		if suppress {
			require.Zero(t, count)
		} else {
			require.Equal(t, 1, count)
		}
	}
}

func TestM4SCTPCloseNotification(t *testing.T) {
	socket := &sctpTestSocket{}
	tr, conn := sctpTestConnection(t, socket)
	tp := NewTransportLayer(nil, nil, nil, WithTransportLayerTransports(TransportsConfig{SCTP: tr}))
	layer := NewTransactionLayer(tp)
	defer layer.Close()
	req := testCreateNonInvite(t, "INVITE", "SCTP", "association")
	tx := NewClientTx("sctp", req, conn, slog.Default(), m4Timers())
	defer tx.Terminate()
	require.NoError(t, tx.Init())
	key, err := ClientTxKeyMake(req)
	require.NoError(t, err)
	layer.clientTransactions.lock()
	layer.clientTransactions.items[key] = tx
	layer.clientTransactions.unlock()
	tx.Receive(m4Response(tx, 180))
	<-tx.Responses()
	tr.readConnection(conn, func(Message) {})
	m4WaitDone(t, tx)
	require.ErrorIs(t, tx.Err(), ErrTransactionTransport)
}

func TestM4OrderedDeliveryConcurrentTransactions(t *testing.T) {
	layer := NewTransactionLayer(NewTransportLayer(nil, nil, nil))
	defer layer.Close()
	var wg sync.WaitGroup
	for n := 0; n < 20; n++ {
		tx, _ := m4Client(t, "INVITE", "TCP")
		key, err := ClientTxKeyMake(tx.origin)
		require.NoError(t, err)
		layer.clientTransactions.lock()
		layer.clientTransactions.items[key] = tx
		layer.clientTransactions.unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, status := range []int{100, 180, 200, 202, 200} {
				layer.handleMessage(m4Response(tx, status))
			}
		}()
		for _, status := range []int{100, 180, 200, 202, 200} {
			select {
			case res := <-tx.Responses():
				require.Equal(t, status, res.StatusCode)
			case <-time.After(time.Second):
				t.Fatal("ordered response missing")
			}
		}
	}
	wg.Wait()
}

// m4Buffer permits retransmission writers to run concurrently with assertions.
type m4Buffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *m4Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}
func (b *m4Buffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buffer.String() }
func (b *m4Buffer) Len() int       { b.mu.Lock(); defer b.mu.Unlock(); return b.buffer.Len() }
func (b *m4Buffer) Reset()         { b.mu.Lock(); defer b.mu.Unlock(); b.buffer.Reset() }

type m4GatedConnection struct {
	once sync.Once
	m4Connection
	entered chan struct{}
	release chan struct{}
}

func (c *m4GatedConnection) WriteMsg(msg Message) error {
	if res, ok := msg.(*Response); ok && res.StatusCode == 100 {
		c.once.Do(func() { close(c.entered) })
		<-c.release
	}
	return c.m4Connection.WriteMsg(msg)
}

func TestM4OrderedWritesAndReentrantInitialResponse(t *testing.T) {
	conn := &m4GatedConnection{entered: make(chan struct{}), release: make(chan struct{})}
	conn.Ref(2)
	tx := NewServerTx("ordered", testCreateNonInvite(t, "INVITE", "TCP", "ordered"), conn, slog.Default(), m4Timers())
	require.NoError(t, tx.Init())
	defer tx.Terminate()
	tx.autoTrying()
	select {
	case <-conn.entered:
	case <-time.After(time.Second):
		t.Fatal("Trying was not written")
	}
	final := make(chan error, 1)
	go func() { final <- tx.Respond(NewResponseFromRequest(tx.origin, 200, "OK", nil)) }()
	require.Eventually(t, func() bool { tx.mu.Lock(); defer tx.mu.Unlock(); return tx.accepted }, time.Second, time.Millisecond)
	require.Empty(t, conn.snapshot(), "final overtook blocked Trying")
	close(conn.release)
	require.NoError(t, <-final)
	messages := conn.snapshot()
	require.Len(t, messages, 2)
	require.Equal(t, 100, messages[0].(*Response).StatusCode)
	require.Equal(t, 200, messages[1].(*Response).StatusCode)

	c := &m4Connection{}
	c.Ref(2)
	client := NewClientTx("early-wire", testCreateNonInvite(t, "INVITE", "TCP", "early-wire"), c, slog.Default(), m4Timers())
	defer client.Terminate()
	c.onWrite = func(msg Message) {
		if r, ok := msg.(*Request); ok && r.IsInvite() {
			client.Receive(m4Response(client, 486))
		}
	}
	require.NoError(t, client.Init())
	require.Eventually(t, func() bool { return len(c.snapshot()) == 2 }, time.Second, time.Millisecond)
	require.True(t, c.snapshot()[0].(*Request).IsInvite())
	require.True(t, c.snapshot()[1].(*Request).IsAck())
	<-client.Responses()
	m4WaitDone(t, client)
}

func TestM4LateRetransmissionHookAndUnreadClose(t *testing.T) {
	tx, _ := m4Client(t, "INVITE", "TCP")
	tx.Receive(m4Response(tx, 200))
	<-tx.Responses()
	tx.Receive(m4Response(tx, 200))
	got := make(chan *Response, 1)
	require.True(t, tx.OnRetransmission(func(res *Response) { got <- res }))
	select {
	case <-got:
	case <-time.After(time.Second):
		t.Fatal("late retransmission hook did not unblock queued 2xx")
	}
	other, _ := m4Client(t, "INVITE", "TCP")
	other.Receive(m4Response(other, 180))
	other.spinFsmWithError(client_input_transport_err, wrapTransportError(io.EOF))
	m4WaitDone(t, other)
	require.ErrorIs(t, other.Err(), io.EOF)
}

func TestM4CancelUnderWriteBackpressure(t *testing.T) {
	conn := &m4GatedConnection{entered: make(chan struct{}), release: make(chan struct{})}
	conn.Ref(2)
	tx := NewServerTx("congested", testCreateNonInvite(t, "INVITE", "TCP", "congested"), conn, slog.Default(), m4Timers())
	require.NoError(t, tx.Init())
	defer tx.Terminate()
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Go(func() { require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, 100, "Trying", nil))) })
	}
	require.Eventually(t, func() bool { return len(tx.ioSlots) == 64 }, time.Second, time.Millisecond)
	finish, matched, _ := tx.claimCancel(m4Cancel(tx.origin))
	require.True(t, matched)
	require.NoError(t, finish())
	close(conn.release)
	wg.Wait()
	require.Eventually(t, func() bool { return len(conn.snapshot()) == 65 }, time.Second, time.Millisecond)
	require.Equal(t, 487, conn.snapshot()[64].(*Response).StatusCode)
}

func TestM4TerminationCallbackObservesDone(t *testing.T) {
	tx, conn := m4Server(t, "OPTIONS", "TCP")
	notified := make(chan struct{})
	require.True(t, tx.OnTerminate(func(_ string, _ error) { <-tx.Done(); _ = tx.Err(); close(notified) }))
	conn.err = io.ErrClosedPipe
	require.ErrorIs(t, tx.Respond(NewResponseFromRequest(tx.origin, 200, "OK", nil)), io.ErrClosedPipe)
	select {
	case <-notified:
	case <-time.After(time.Second):
		t.Fatal("termination callback blocked cleanup")
	}
}

func TestM4TerminateUnblocksSaturatedInitialWrite(t *testing.T) {
	conn := &m4Connection{}
	conn.Ref(2)
	tx := NewClientTx("saturated", testCreateNonInvite(t, "INVITE", "TCP", "saturated"), conn, slog.Default(), m4Timers())
	conn.onWrite = func(msg Message) {
		if req, ok := msg.(*Request); ok && req.IsInvite() {
			for i := 0; i < 65; i++ {
				tx.Receive(m4Response(tx, 100))
			}
		}
	}
	initialized := make(chan error, 1)
	go func() { initialized <- tx.Init() }()
	require.Eventually(t, func() bool { return len(tx.deliverySlots) == 64 }, time.Second, time.Millisecond)
	tx.Terminate()
	select {
	case err := <-initialized:
		require.True(t, err == nil || errors.Is(err, ErrTransactionTerminated))
	case <-time.After(time.Second):
		t.Fatal("termination failed to release response admission")
	}
	m4WaitDone(t, tx)
}

func TestM4LateConnectionClosePreservesCompletedError(t *testing.T) {
	tx, _ := m4Server(t, "OPTIONS", "TCP")
	require.NoError(t, tx.Respond(NewResponseFromRequest(tx.origin, 200, "OK", nil)))
	m4WaitDone(t, tx)
	before := tx.Err()
	tx.spinFsmWithError(server_input_transport_err, wrapTransportError(io.EOF))
	require.Equal(t, before, tx.Err())
	client, _ := m4Client(t, "OPTIONS", "TCP")
	client.Receive(m4Response(client, 200))
	<-client.Responses()
	m4WaitDone(t, client)
	before = client.Err()
	client.spinFsmWithError(client_input_transport_err, wrapTransportError(io.EOF))
	require.Equal(t, before, client.Err())
}
