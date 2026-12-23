package sip

import (
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/stretchr/testify/require"
)

func TestTransportLayerWSParseErrorClosesConnection(t *testing.T) {
	for _, transport := range []string{"WS", "WSS"} {
		for _, test := range []struct {
			name string
			data string
		}{
			{"invalid start line", "not a SIP message\r\n\r\n"},
			{"invalid content length", "OPTIONS sip:example.com SIP/2.0\r\nContent-Length: invalid\r\n\r\n"},
			{"incomplete body", "OPTIONS sip:example.com SIP/2.0\r\nContent-Length: 10\r\n\r\nx"},
		} {
			t.Run(transport+"/"+test.name, func(t *testing.T) {
				tran := &TransportWS{}
				tran.init(NewParser())
				tran.transport = transport

				server, client := net.Pipe()
				defer func() {
					if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Error(err)
					}
				}()
				defer func() {
					if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Error(err)
					}
				}()
				require.NoError(t, client.SetDeadline(time.Now().Add(2*time.Second)))

				conn := tran.newConnection(server, 1, false)
				msgs := make(chan Message, 2)
				done := make(chan struct{})
				go func() {
					defer close(done)
					tran.readConnection(conn, server.LocalAddr().String(), server.RemoteAddr().String(), func(msg Message) {
						msgs <- msg
					})
				}()

				// WebSocket message boundaries allow SIP without Content-Length.
				require.NoError(t, wsutil.WriteClientText(client, []byte("OPTIONS sip:example.com SIP/2.0\r\n\r\n")))
				select {
				case msg := <-msgs:
					require.Equal(t, transport, msg.Transport())
					require.Equal(t, server.RemoteAddr().String(), msg.Source())
				case <-time.After(2 * time.Second):
					t.Fatal("expected valid WebSocket SIP message")
				}

				require.NoError(t, wsutil.WriteClientText(client, []byte(test.data)))
				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("expected SIP parse error to stop the WebSocket read connection")
				}
				select {
				case msg := <-msgs:
					t.Fatalf("handler called with invalid message: %s", msg.String())
				default:
				}
				_, err := client.Read(make([]byte, 1))
				require.ErrorIs(t, err, io.EOF)
			})
		}
	}
}

func TestWSIdleThenStalledMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := &TransportWS{}
		tr.init(NewParser())
		defer closeTestTransport(t, tr)
		server, client := net.Pipe()
		defer closeTestTransport(t, client)
		conn := tr.newConnection(server, 1, false)
		messages := make(chan Message, 2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			tr.readConnection(conn, "local", "remote", func(m Message) { messages <- m })
		}()
		require.NoError(t, client.SetDeadline(time.Now().Add(time.Minute)))
		for _, id := range []string{"before", "after"} {
			require.NoError(t, wsutil.WriteClientText(client, testRawOptions(id)))
			select {
			case msg := <-messages:
				require.Equal(t, id, msg.CallID().Value())
			case <-done:
				t.Fatal("idle WebSocket closed")
			}
			if id == "before" {
				synctest.Wait()
				time.Sleep(tr.HeaderTimeout + time.Second)
			}
		}
		require.NoError(t, ws.WriteFrame(client, ws.MaskFrameInPlace(ws.NewFrame(ws.OpText, false, []byte("OPTIONS ")))))
		synctest.Wait()
		time.Sleep(tr.HeaderTimeout + time.Second)
		synctest.Wait()
		select {
		case <-done:
			require.True(t, conn.IsClosed())
		default:
			t.Fatal("fragment stalled past message deadline")
		}
	})
}
