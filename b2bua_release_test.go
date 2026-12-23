package gosip

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/gomaja/go-sip/sip"
	"github.com/stretchr/testify/require"
)

// RFC 3261 §§13.2.2.4, 17.1.1.2 and RFC 6026 §8.4 (Errata 2539).
// Repeat the final only after the handler has returned, when the transaction
// and its ACK must survive independently of the bridge's response reader.
func TestB2BUAReinviteFinalReplayUDP(t *testing.T) {
	for _, tc := range []struct {
		code   int
		reason string
		cancel bool
	}{
		{401, "Unauthorized", false},
		{407, "Proxy Authentication Required", false},
		{491, "Request Pending", false},
		{488, "Not Acceptable Here", false},
		{487, "Request Terminated", true},
		{200, "OK", true},
		{200, "OK", false},
	} {
		t.Run(fmt.Sprintf("%d/cancel=%t", tc.code, tc.cancel), func(t *testing.T) {
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer testClose(t, peer)
			target := sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: peer.LocalAddr().(*net.UDPAddr).Port}
			read := func(method sip.RequestMethod) (*sip.Request, *net.UDPAddr) {
				t.Helper()
				require.NoError(t, peer.SetReadDeadline(time.Now().Add(2*time.Second)))
				buf := make([]byte, 8192)
				n, addr, err := peer.ReadFromUDP(buf)
				require.NoError(t, err, "waiting for %s", method)
				msg, err := sip.ParseMessage(buf[:n])
				require.NoError(t, err)
				req := msg.(*sip.Request)
				require.Equal(t, method, req.Method)
				req.SetSource(addr.String())
				return req, addr
			}
			send := func(res *sip.Response, addr *net.UDPAddr) {
				t.Helper()
				_, err := peer.WriteToUDP([]byte(res.String()), addr)
				require.NoError(t, err)
			}

			proxy, inbound := proxyTestSetup(t)
			require.NoError(t, WithClientAddr("127.0.0.1:0")(proxy.Client))
			inbound.AppendHeader(&sip.ContactHeader{Address: target})
			contact := sip.ContactHeader{Address: sip.Uri{Scheme: "sip", Host: "127.0.0.1", Port: 5060}}
			bridge, err := NewB2BUA(proxy.Server, proxy.Client, contact, func(context.Context, *sip.Request) (sip.Uri, error) {
				return target, nil
			})
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			start := func(inv *sip.Request) (*bridgeTestTx, <-chan error) {
				tx := newBridgeTestTx()
				t.Cleanup(tx.Terminate)
				tx.onResponse = func(res *sip.Response) {
					switch {
					case res.StatusCode == 180 && tc.cancel:
						tx.cancel(newCancelRequest(inv))
					case res.IsSuccess():
						ack := bridgeRequest(inv, res, sip.ACK, inv.CSeq().SeqNo, true)
						if err := bridge.HandleRequest(ctx, ack, nil); err != nil {
							t.Errorf("upstream ACK: %v", err)
						}
					case !res.IsProvisional():
						tx.acks <- bridgeRequest(inv, res, sip.ACK, inv.CSeq().SeqNo, true)
					}
				}
				done := make(chan error, 1)
				go func() { done <- bridge.HandleRequest(ctx, inv, tx) }()
				return tx, done
			}
			wait := func(done <-chan error) error {
				t.Helper()
				select {
				case err := <-done:
					return err
				case <-ctx.Done():
					t.Fatal("bridge handler timed out")
					return nil
				}
			}

			initial, ready := start(inbound)
			first, src := read(sip.INVITE)
			ok := sip.NewResponseFromRequest(first, 200, "OK", nil)
			ok.AppendHeader(&sip.ContactHeader{Address: target})
			send(ok, src)
			read(sip.ACK)
			require.NoError(t, wait(ready))
			mid := bridgeRequest(inbound, initial.result()[0], sip.INVITE, 11, true)
			via := inbound.Via().Clone()
			via.Params.Add("branch", sip.GenerateBranch())
			mid.PrependHeader(via)
			mid.AppendHeader(&sip.ContactHeader{Address: target})
			call, _ := bridge.FindCall(mid)
			require.NotNil(t, call)
			defer call.close()
			call.LegB.UA.GlareRetryScale = 0.01

			upstream, done := start(mid)
			invite, addr := read(sip.INVITE)
			if tc.cancel {
				send(sip.NewResponseFromRequest(invite, 180, "Ringing", nil), addr)
				cancelReq, from := read(sip.CANCEL)
				require.Equal(t, invite.CSeq().SeqNo, cancelReq.CSeq().SeqNo)
				send(sip.NewResponseFromRequest(cancelReq, 200, "OK", nil), from)
			}
			final := sip.NewResponseFromRequest(invite, tc.code, tc.reason, nil)
			if final.IsSuccess() {
				final.AppendHeader(&sip.ContactHeader{Address: target})
			}
			send(final, addr)
			ack, _ := read(sip.ACK)
			require.Equal(t, invite.CallID().Value(), ack.CallID().Value())
			require.Equal(t, invite.CSeq().SeqNo, ack.CSeq().SeqNo)
			want := tc.code
			if tc.code == 491 {
				// Finish the retry, then replay the original branch's 491.
				retry, from := read(sip.INVITE)
				require.Greater(t, retry.CSeq().SeqNo, invite.CSeq().SeqNo)
				want = 488
				send(sip.NewResponseFromRequest(retry, want, "Not Acceptable Here", nil), from)
				read(sip.ACK)
			}
			if tc.cancel && final.IsSuccess() {
				// Both dialogs use the same test socket for BYE.
				for range 2 {
					bye, from := read(sip.BYE)
					send(sip.NewResponseFromRequest(bye, 200, "OK", nil), from)
				}
			}
			if tc.cancel {
				require.ErrorIs(t, wait(done), context.Canceled)
			} else {
				require.NoError(t, wait(done))
				require.Equal(t, want, upstream.result()[0].StatusCode)
			}
			for i := range 4 {
				send(final, addr)
				replay, _ := read(sip.ACK)
				require.Equal(t, ack.String(), replay.String(), "retransmission %d", i+1)
			}
		})
	}
}
