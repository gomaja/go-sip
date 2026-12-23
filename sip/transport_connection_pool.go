package sip

import (
	"context"
	"errors"
	"net"
	"sync"

	"golang.org/x/sync/singleflight"
)

type Connection interface {
	// LocalAddr used for connection
	LocalAddr() net.Addr
	// WriteMsg marshals message and sends to socket
	WriteMsg(msg Message) error
	// Reference of connection can be increased/decreased to prevent closing to earlyss
	Ref(i int) int
	// Close decreases reference and if ref = 0 closes connection. Returns last ref. If 0 then it is closed
	TryClose() (int, error)

	Close() error
}

// ConnectionPool stores connections by remote address. Pools for unconnected
// sockets can also index by local address. Obtain the live pool through TransportLayer.Pool.
type ConnectionPool struct {
	// TODO consider sync.Map way with atomic checks to reduce mutex contention
	mu     sync.RWMutex
	closed bool
	done   chan struct{}
	m      map[string]Connection
	sf     singleflight.Group
}

func newConnectionPool() *ConnectionPool {
	p := &ConnectionPool{}
	p.init()
	return p
}

func (p *ConnectionPool) init() {
	p.done = make(chan struct{})
	p.m = make(map[string]Connection)
}

func (p *ConnectionPool) addSingleflight(raddr Addr, laddr Addr, reuse, reuseByLocalAddr bool, do func() (Connection, error)) (Connection, error) {
	return p.addSingleflightContext(context.Background(), raddr, laddr, reuse, reuseByLocalAddr, do)
}
func (p *ConnectionPool) addSingleflightContext(ctx context.Context, raddr Addr, laddr Addr, reuse, reuseByLocalAddr bool, do func() (Connection, error)) (Connection, error) {
	return p.addSingleflightAttempt(ctx, raddr, laddr, reuse, reuseByLocalAddr, do, true)
}
func (p *ConnectionPool) addSingleflightAttempt(ctx context.Context, raddr, laddr Addr, reuse, reuseByLocalAddr bool, do func() (Connection, error), retry bool) (Connection, error) {
	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	if closed {
		return nil, net.ErrClosed
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	a := raddr.poolKey()

	if laddr.Port > 0 || reuse {
		// TODO: implement singleflight without  type conversion
		laddrStr := laddr.String()
		// We create or return existing
		resultCh := p.sf.DoChan(laddrStr+a, func() (any, error) {
			key := a
			if reuseByLocalAddr && laddr.Port > 0 {
				key = laddrStr
			}
			if c := p.getUnref(key); c != nil && (laddr.IP == nil || laddr.Port == 0 || c.LocalAddr().String() == laddrStr) {
				return c, nil
			}

			c, err := do()
			if err != nil {
				return nil, err
			}
			// Decrease reference as it will be increased after
			// Singleflight will return cached so we need todo this
			c.Ref(-1)

			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				_ = c.Close()
				return nil, net.ErrClosed
			}
			defer p.mu.Unlock()
			if connectionClosed(c) {
				return nil, net.ErrClosed
			}

			p.m[a] = c
			if reuseByLocalAddr {
				p.m[c.LocalAddr().String()] = c
			}
			return c, nil
		})
		var result singleflight.Result
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result = <-resultCh:
		}
		if result.Err != nil {
			// A canceled owner must not cancel another caller with a live context.
			if retry && ctx.Err() == nil && (errors.Is(result.Err, context.Canceled) || errors.Is(result.Err, context.DeadlineExceeded)) {
				return p.addSingleflightAttempt(ctx, raddr, laddr, reuse, reuseByLocalAddr, do, false)
			}
			return nil, result.Err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c := result.Val.(Connection)
		if c.Ref(1) <= 0 {
			return nil, net.ErrClosed
		}
		return c, nil
	}

	// There is nothing here to block
	c, err := do()
	if err != nil {
		return nil, err
	}

	if c.Ref(0) < 1 {
		c.Ref(1) // Make 1 reference count by default
	}
	p.mu.Lock()
	if p.closed || connectionClosed(c) {
		p.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	p.m[a] = c
	if reuseByLocalAddr {
		p.m[c.LocalAddr().String()] = c
	}
	p.mu.Unlock()
	return c, nil
}

func (p *ConnectionPool) Add(a string, c Connection) {
	if connectionClosed(c) {
		return
	}
	// TODO how about multi connection support for same remote address
	// We can then check ref count

	if c.Ref(0) < 1 {
		c.Ref(1) // Make 1 reference count by default
	}
	p.mu.Lock()
	if p.closed || connectionClosed(c) {
		p.mu.Unlock()
		_ = c.Close()
		return
	}
	p.m[a] = c
	p.mu.Unlock()
}

// Get returns a connection and increases its reference count.
// Make sure you TryClose after finish
func (p *ConnectionPool) Get(a string) (c Connection) {
	// p.RLock()
	// c, exists := p.m[a]
	// p.RUnlock()
	// if !exists || connectionClosed(c) {
	// 	return nil
	// }
	c = p.getUnref(a)
	if c == nil {
		return nil
	}
	if c.Ref(1) <= 0 {
		p.deleteExact(a, c)
		return nil
	}
	return c
}

func (p *ConnectionPool) getUnref(a string) (c Connection) {
	p.mu.RLock()
	c, exists := p.m[a]
	p.mu.RUnlock()
	if !exists || connectionClosed(c) {
		return nil
	}
	return c
}

// CloseAndDelete closes c and removes addr only if it still refers to c.
// A replacement connection registered at addr is left in the pool.
func (p *ConnectionPool) CloseAndDelete(c Connection, _ string) error {
	return p.Invalidate(c)
}

// Invalidate removes every alias for this exact connection and closes its socket.
// A successor registered at the same address is never removed.
func (p *ConnectionPool) Invalidate(c Connection) error {
	p.mu.Lock()
	for key, current := range p.m {
		if current == c {
			delete(p.m, key)
		}
	}
	p.mu.Unlock()
	return c.Close()
}

func connectionClosed(c Connection) bool {
	if c == nil {
		return true
	}
	if state, ok := c.(interface{ IsClosed() bool }); ok {
		return state.IsClosed()
	}
	return false
}

// Delete removes addr regardless of which connection it refers to.
func (p *ConnectionPool) Delete(addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.m, addr)
}

// DeleteMultiple removes the addresses regardless of which connections they refer to.
func (p *ConnectionPool) DeleteMultiple(addrs []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range addrs {
		delete(p.m, a)
	}
}

func (p *ConnectionPool) deleteExact(addr string, c Connection) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deleteIfCurrentLocked(addr, c)
}

// deleteIfCurrentLocked requires p.mu to be held for writing.
func (p *ConnectionPool) deleteIfCurrentLocked(addr string, c Connection) {
	if p.m[addr] == c {
		delete(p.m, addr)
	}
}

// Clear will clear all connection from pool and close them
func (p *ConnectionPool) Clear() error {
	p.mu.Lock()
	if !p.closed && p.done != nil {
		close(p.done)
	}
	p.closed = true
	connections := make(map[Connection]struct{}, len(p.m))
	for _, c := range p.m {
		connections[c] = struct{}{}
	}
	p.m = make(map[string]Connection)
	p.mu.Unlock()
	var err error
	for c := range connections {
		err = errors.Join(err, c.Close())
	}
	return err
}

// Size returns the number of address entries in the pool. A connection may
// occupy more than one entry.
func (p *ConnectionPool) Size() int {
	p.mu.RLock()
	l := len(p.m)
	p.mu.RUnlock()
	return l
}
