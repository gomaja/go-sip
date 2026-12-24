package sip

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
)

// TimerConfig is copied into each layer and transaction at construction.
// RFC 3261 Appendix A; RFC 6026 §§7.1–7.2, 8.7.
type TimerConfig struct {
	T1, T2, T4                                                       time.Duration
	TimerA, TimerB, TimerC, TimerD, TimerE, TimerF                   time.Duration
	TimerG, TimerH, TimerI, TimerJ, TimerK, TimerL, TimerM, Timer1xx time.Duration
}

func DefaultTimers() TimerConfig {
	return NewTimers(500*time.Millisecond, 4*time.Second, 5*time.Second)
}

func NewTimers(t1, t2, t4 time.Duration) TimerConfig {
	return TimerConfig{T1: t1, T2: t2, T4: t4, TimerA: t1, TimerB: 64 * t1,
		TimerC: 181 * time.Second, TimerD: 32 * time.Second, TimerE: t1, TimerF: 64 * t1,
		TimerG: t1, TimerH: 64 * t1, TimerI: t4, TimerJ: 64 * t1, TimerK: t4,
		TimerL: 64 * t1, TimerM: 64 * t1, Timer1xx: 200 * time.Millisecond}
}

var TransactionFSMDebug bool

var (
	// Transaction Layer Errors can be detected and handled with different response on caller side
	// https://www.rfc-editor.org/rfc/rfc3261#section-8.1.3.1
	ErrTransactionTimeout    = errors.New("transaction timeout")
	ErrTransactionTransport  = errors.New("transaction transport error")
	ErrTransactionCanceled   = errors.New("transaction canceled")
	ErrTransactionTerminated = errors.New("transaction terminated")
)

// wrapTransportError wraps the cause with %w so it stays reachable through
// errors.Is and errors.As. Matching on ErrTransactionTransport is unaffected.
func wrapTransportError(err error) error {
	return fmt.Errorf("%w. %w", err, ErrTransactionTransport)
}

type Transaction interface {
	// Terminate will terminate transaction
	Terminate()

	// OnTerminate can be registered to be called when transaction terminates.
	// It is alternative to tx.Done where you avoid creating more goroutines.
	// It returns false if transaction already terminated.
	// Callbacks run outside the transaction state mutex.
	//
	// Experimental
	OnTerminate(f FnTxTerminate) bool

	// Done when transaction fsm terminates. Can be called multiple times
	Done() <-chan struct{}

	// Err that stopped transaction. Useful to check when transaction terminates
	Err() error
}

type ServerTransaction interface {
	Transaction

	// Respond sends response. It is expected that is prebuilt with correct headers
	// Use NewResponseFromRequest to build response
	Respond(res *Response) error
	// Acks returns ACK during transaction.
	Acks() <-chan *Request

	// OnCancel will be fired when CANCEL request is received
	// It allows you to detect CANCEL request, which will be followed by termination.
	// It returns false in case transaction already terminated
	// NOTE: You must not block here too long. In that case fire go routine.
	//
	// Experimental
	OnCancel(f FnTxCancel) bool
}

// ServerTransactionContext creates server transaction cancelation via context.Context
// This is useful if you want to pass this on underhood APIs
// Should not be called more than once per transaction
func ServerTransactionContext(tx ServerTransaction) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	done := tx.OnTerminate(func(key string, err error) {
		cancel()
	})
	if !done {
		cancel()
	}
	return ctx
}

type ClientTransaction interface {
	Transaction
	// Release ends application delivery after a final response. Protocol
	// timers and retransmission hooks remain active. Use Terminate to abort.
	Release()

	// Responses delivers responses until Release. Excess provisionals may be dropped.
	Responses() <-chan *Response

	// Register response retransmission hook.
	OnRetransmission(f FnTxResponse) bool
}

type baseTx struct {
	mu           sync.Mutex
	timers       TimerConfig
	effects      []func() error
	callbacks    []func() error
	initialized  bool
	ioQueue      chan txIOJob
	ioSlots      chan struct{}
	ioReserved   bool
	awaitWrite   bool
	controlWrite bool
	prepareWrite func(Message) (Message, error)
	retryWrite   func(Message) error
	onClosed     func()
	protocolDone chan struct{}
	ioFinished   bool

	key    string
	origin *Request

	conn   Connection
	done   chan struct{}
	closed bool

	//State machine control
	fsmState fsmContextState

	// fsmResp fsmErr fsmAck fsmCancel are set on spin FSM
	// Use it only if tx is inside fsm State
	// outside is not thread safe and it must be protected with fsm Lock
	fsmResp   *Response
	fsmErr    error
	fsmAck    *Request
	fsmCancel *Request

	log         *slog.Logger
	onTerminate FnTxTerminate
}

func (tx *baseTx) String() string {
	if tx == nil {
		return "<nil>"
	}

	return tx.key
}

func (tx *baseTx) Origin() *Request {
	return tx.origin
}

func (tx *baseTx) Key() string {
	return tx.key
}

func (tx *baseTx) Done() <-chan struct{} {
	return tx.done
}

// OnTerminate registers a callback that may safely inspect the transaction.
func (tx *baseTx) OnTerminate(f FnTxTerminate) bool {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.closed {
		return false
	}
	prev := tx.onTerminate
	tx.onTerminate = func(key string, err error) {
		if prev != nil {
			prev(key, err)
		}
		_ = callHandler(tx.log, "termination", func() { f(key, err) })
	}
	return true
}

func (tx *baseTx) currentFsmState() fsmContextState {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return tx.fsmState
}

// Initialises the correct kind of FSM based on request method.
func (tx *baseTx) initFSM(fsmState fsmContextState) {
	tx.mu.Lock()
	tx.fsmState = fsmState
	tx.mu.Unlock()
}

func (tx *baseTx) spinFsmUnsafe(in fsmInput) {
	for i := in; i != FsmInputNone; {
		if TransactionFSMDebug {
			fname := runtime.FuncForPC(reflect.ValueOf(tx.fsmState).Pointer()).Name()
			fname = fname[strings.LastIndex(fname, ".")+1:]
			tx.log.Debug("Changing transaction state", "key", tx.key, "input", fsmString(i), "state", fname)
		}
		i = tx.fsmState(i)
	}
}

// finishEffects releases the state owner before running callbacks or I/O.
func (tx *baseTx) releaseEffects() func() error {
	if tx.ioReserved {
		<-tx.ioSlots
		tx.ioReserved = false
	}
	tx.controlWrite = false
	effects := append(tx.effects, tx.callbacks...)
	tx.effects = nil
	tx.callbacks = nil
	tx.mu.Unlock()
	return func() error {
		var err error
		for _, effect := range effects {
			err = errors.Join(err, effect())
		}
		return err
	}
}

func (tx *baseTx) finishEffects() error { return tx.releaseEffects()() }

func (tx *baseTx) deferEffect(f func() error) { tx.effects = append(tx.effects, f) }

func (tx *baseTx) spinFsm(in fsmInput) {
	if !tx.reserveIO() {
		return
	}
	tx.mu.Lock()
	tx.ioReserved = true
	tx.awaitWrite = false
	if !tx.closed {
		tx.spinFsmUnsafe(in)
	}
	_ = tx.finishEffects()
}

func (tx *baseTx) spinFsmWithRequest(in fsmInput, req *Request) {
	if !tx.tryReserveIO() {
		return
	}
	tx.mu.Lock()
	tx.ioReserved = true
	tx.awaitWrite = false
	if !tx.closed {
		switch {
		case req.IsAck():
			tx.fsmAck = req
		case req.IsCancel():
			tx.fsmCancel = req
		}
		tx.spinFsmUnsafe(in)
	}
	_ = tx.finishEffects()
}

func (tx *baseTx) spinFsmWithError(in fsmInput, err error) {
	tx.mu.Lock()
	if !tx.closed {
		if in != client_input_timer_b {
			tx.fsmErr = err
		}
		tx.spinFsmUnsafe(in)
	}
	_ = tx.finishEffects()
}

func (tx *baseTx) Err() error { tx.mu.Lock(); defer tx.mu.Unlock(); return tx.fsmErr }

type FnTxTerminate func(key string, err error)
type FnTxCancel func(r *Request)
type FnTxResponse func(r *Response)

// ClientTxKey matches RFC 3261 §17.1.3 without delimiter collisions.
type ClientTxKey struct {
	Branch string
	Method RequestMethod
}

func (k ClientTxKey) String() string { return fmt.Sprintf("%q/%s", k.Branch, k.Method) }

// ServerTxKey matches RFC 3261 §17.2.3, including sent-by.
type ServerTxKey struct {
	Branch, Host string
	Port         int
	Method       RequestMethod
}

func (k ServerTxKey) String() string {
	return fmt.Sprintf("%q/%q/%d/%s", k.Branch, k.Host, k.Port, k.Method)
}

// validateTransactionMethod implements RFC 3261 §8.1.1.5 before lookup.
func validateTransactionMethod(msg Message) error {
	if req, ok := msg.(*Request); ok {
		if req.CSeq() == nil || req.Method != req.CSeq().MethodName {
			return fmt.Errorf("Request-Line method and CSeq method disagree")
		}
	}
	return nil
}

// ServerTxKeyMake creates server key for matching retransmitting requests - RFC 3261 17.2.3.
func ServerTxKeyMake(msg Message) (ServerTxKey, error) {
	return makeServerTxKey(msg, "")
}

// MakeServerTxKey creates server key for matching retransmitting requests - RFC 3261 17.2.3.
// https://datatracker.ietf.org/doc/html/rfc3261#section-17.2.3
func makeServerTxKey(msg Message, asMethod RequestMethod) (ServerTxKey, error) {
	if err := validateTransactionMethod(msg); err != nil {
		return ServerTxKey{}, err
	}
	firstViaHop := msg.Via()
	if firstViaHop == nil {
		return ServerTxKey{}, fmt.Errorf("'Via' header not found or empty in message '%s'", messageShortString(msg))
	}

	cseq := msg.CSeq()
	if cseq == nil {
		return ServerTxKey{}, fmt.Errorf("'CSeq' header not found in message '%s'", messageShortString(msg))
	}
	method := cseq.MethodName
	if method == ACK {
		method = INVITE
	}

	if asMethod != "" {
		method = asMethod
	}

	// RFC 3261 §17.2.3: require a modern transaction branch with the
	// case-sensitive magic cookie and a non-empty identifier after it.
	branch, ok := firstViaHop.Params.Get("branch")
	if !ok || !strings.HasPrefix(branch, RFC3261BranchMagicCookie) ||
		len(branch) == len(RFC3261BranchMagicCookie) {
		return ServerTxKey{}, fmt.Errorf("missing or invalid RFC 3261 Via branch")
	}

	port := firstViaHop.Port
	if port <= 0 {
		port = DefaultPort(firstViaHop.Transport)
	}
	return ServerTxKey{Branch: branch, Host: strings.ToLower(firstViaHop.Host), Port: port, Method: method}, nil
}

// ClientTxKeyMake creates client key for matching responses - RFC 3261 17.1.3.
func ClientTxKeyMake(msg Message) (ClientTxKey, error) {
	return makeClientTxKey(msg, "")
}

func makeClientTxKey(msg Message, asMethod RequestMethod) (ClientTxKey, error) {
	if err := validateTransactionMethod(msg); err != nil {
		return ClientTxKey{}, err
	}
	cseq := msg.CSeq()
	if cseq == nil {
		return ClientTxKey{}, fmt.Errorf("'CSeq' header not found in message '%s'", messageShortString(msg))
	}
	method := cseq.MethodName

	if asMethod != "" {
		method = asMethod
	}

	firstViaHop := msg.Via()
	if firstViaHop == nil {
		return ClientTxKey{}, fmt.Errorf("'Via' header not found or empty in message '%s'", messageShortString(msg))
	}

	branch, ok := firstViaHop.Params.Get("branch")
	if !ok || len(branch) == 0 ||
		!strings.HasPrefix(branch, RFC3261BranchMagicCookie) ||
		len(strings.TrimPrefix(branch, RFC3261BranchMagicCookie)) == 0 {
		return ClientTxKey{}, fmt.Errorf("'branch' not found or empty in 'Via' header of message '%s'", messageShortString(msg))
	}

	return ClientTxKey{Branch: branch, Method: method}, nil
}

type transactionStore[K comparable, T Transaction] struct {
	items map[K]T
	mu    sync.RWMutex
}

func newTransactionStore[K comparable, T Transaction]() *transactionStore[K, T] {
	return &transactionStore[K, T]{
		items: make(map[K]T),
	}
}

func (store *transactionStore[K, T]) lock() {
	store.mu.Lock()
}

func (store *transactionStore[K, T]) unlock() {
	store.mu.Unlock()
}

func (store *transactionStore[K, T]) get(key K) (T, bool) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	tx, ok := store.items[key]
	return tx, ok
}

func (store *transactionStore[K, T]) drop(key K) bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	_, exists := store.items[key]
	delete(store.items, key)
	return exists
}

func (store *transactionStore[K, T]) terminateAll() {
	store.mu.RLock()
	items := make([]T, 0, len(store.items))
	for _, tx := range store.items {
		items = append(items, tx)
	}
	store.mu.RUnlock()
	for _, tx := range items {
		tx.Terminate()
	}
}

func stopTxTimer(timer **time.Timer) {
	if *timer != nil {
		(*timer).Stop()
		*timer = nil
	}
}

type txIOJob struct {
	message  Message
	onError  func(error)
	result   chan error
	usesSlot bool
	prepared bool
	cleanup  func()
}

func (tx *baseTx) initIO() {
	tx.protocolDone = make(chan struct{})
	tx.ioQueue = make(chan txIOJob, 66)
	tx.ioSlots = make(chan struct{}, 64)
	go tx.runIO()
}

// A peer cannot wait for the writer on the shared transport reader.
// Local operations and timers still use reserveIO so they cannot be lost.
func (tx *baseTx) tryReserveIO() bool {
	select {
	case tx.ioSlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (tx *baseTx) reserveIO() bool {
	select {
	case tx.ioSlots <- struct{}{}:
		return true
	case <-tx.protocolDone:
		return false
	}
}

// Writes are published in FSM order under mu; the sole worker never owns mu
// while calling the transport. Cleanup has a reserved queue slot after writes.
func (tx *baseTx) deferWrite(msg Message, onError func(error), prepared ...bool) {
	control := tx.controlWrite
	tx.controlWrite = false
	if !tx.ioReserved && !control {
		select {
		case tx.ioSlots <- struct{}{}:
			tx.ioReserved = true
		default:
			panic("transaction I/O capacity invariant")
		}
	}
	tx.ioReserved = false
	result := make(chan error, 1)
	job := txIOJob{message: msg, onError: onError, result: result, usesSlot: !control, prepared: len(prepared) > 0 && prepared[0]}
	select {
	case tx.ioQueue <- job:
	default:
		panic("transaction I/O queue invariant")
	}
	if tx.awaitWrite {
		tx.deferEffect(func() error { return <-result })
	}
}

func (tx *baseTx) runIO() {
	for job := range tx.ioQueue {
		if job.cleanup != nil {
			job.cleanup()
			return
		}
		var err error
		if tx.prepareWrite != nil && !job.prepared {
			job.message, err = tx.prepareWrite(job.message)
		}
		if err == nil {
			_, err = job.message.Marshal()
		}
		if err == nil {
			if failure := callHandler(tx.log, "transaction write", func() {
				if tx.retryWrite != nil && connectionClosed(tx.conn) {
					err = tx.retryWrite(job.message)
				} else {
					err = tx.conn.WriteMsg(job.message)
					if err != nil && tx.retryWrite != nil && connectionClosed(tx.conn) {
						err = tx.retryWrite(job.message)
					}
				}
			}); failure != nil {
				err = failure
			}
			if err != nil {
				err = wrapTransportError(err)
			}
		}
		if job.usesSlot {
			<-tx.ioSlots
		}
		if err != nil {
			tx.mu.Lock()
			if tx.closed && !tx.ioFinished {
				tx.fsmErr = err
			}
			tx.mu.Unlock()
			job.onError(err)
		}
		job.result <- err
	}
}

// deferCleanup queues reference release after all committed transmissions.
func (tx *baseTx) deferCleanup(after func()) {
	onClosed := tx.onClosed
	tx.onClosed = nil
	if onClosed != nil {
		tx.deferEffect(func() error { onClosed(); return nil })
	}
	cleanup := func() {
		if tx.conn != nil {
			if _, err := tx.conn.TryClose(); err != nil {
				tx.log.Debug("Release transaction connection", "error", err)
			}
		}
		tx.mu.Lock()
		tx.ioFinished = true
		tx.mu.Unlock()
		after()
	}
	select {
	case tx.ioQueue <- txIOJob{cleanup: cleanup}:
	default:
		panic("transaction cleanup capacity invariant")
	}
}
