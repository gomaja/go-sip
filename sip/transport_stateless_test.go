package sip

import (
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// An unreachable datagram peer may not report an error. Simulate a full
// socket buffer so a missing deadline fails without hanging the suite.
type blockedPacketConn struct {
	net.PacketConn
	deadline time.Time
}

func (*blockedPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5060}
}
func (c *blockedPacketConn) SetWriteDeadline(d time.Time) error { c.deadline = d; return nil }
func (c *blockedPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	if c.deadline.IsZero() {
		time.Sleep(time.Minute)
		return 0, net.ErrClosed
	}
	time.Sleep(time.Until(c.deadline))
	return 0, os.ErrDeadlineExceeded
}

func TestStatelessCancelResponseWriteDeadline(t *testing.T) {
	for _, transport := range []string{"UDP", "TCP", "TLS"} {
		t.Run(transport, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := NewTransportLayer(nil, nil, nil)
				defer func() { _ = l.Close() }()
				req := testCreateNonInvite(t, "CANCEL", transport, "write")
				req.SetSource("127.0.0.2:40000")
				req.SetTransport(transport)
				key := req.Source()
				var packet blockedPacketConn
				if transport == "UDP" {
					req.receivedConnection = &UDPConnection{PacketConn: &packet, Listener: true}
					key = packet.LocalAddr().String()
				} else {
					local, peer := net.Pipe()
					defer func() { _ = peer.Close() }()
					stream := l.tcp
					if transport == "TLS" {
						stream = l.tls.TransportTCP
					}
					req.receivedConnection = stream.newConnection(local, 1)
				}
				via := req.Via().Clone()
				via.Params.Add("branch", GenerateBranch())
				l.AddStatelessReturnPath(req, via)
				original := NewResponseFromRequest(req, 200, "OK", nil)
				require.NotNil(t, original.receivedConnection)
				out := original.Clone()
				require.Nil(t, out.receivedConnection)
				out.SetDestination("")
				out.SetTransport("")
				start := time.Now()
				require.ErrorIs(t, l.WriteStatelessResponse(out, via), errTransportConnectionDoesNotExists)
				require.Equal(t, start, time.Now(), "missing socket should fail without dialing")
				l.Pool(transport).Add(key, req.receivedConnection)
				requireDeadlineExceeded(t, l.WriteStatelessResponse(out, via))
				require.Equal(t, 10*time.Second, time.Since(start))
				require.True(t, packet.deadline.IsZero(), "deadline left on shared listener")
				if transport == "UDP" {
					// An unrelated write already holding the listener must
					// neither inherit our deadline nor delay us indefinitely.
					udp := req.receivedConnection.(*UDPConnection)
					done := make(chan error, 1)
					go func() {
						_, err := udp.WriteTo(nil, packet.LocalAddr())
						done <- err
					}()
					synctest.Wait()
					start = time.Now()
					requireDeadlineExceeded(t, l.WriteStatelessResponse(out, via))
					require.Equal(t, 10*time.Second, time.Since(start))
					require.ErrorIs(t, <-done, net.ErrClosed)
					require.Equal(t, time.Minute, time.Since(start))
				}
			})
		})
	}
}
