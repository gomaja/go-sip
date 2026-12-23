package sip

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNon2xxACKTopViaAndRoutes(t *testing.T) {
	invite := testCreateNonInvite(t, "INVITE", "UDP", "proxied")
	for _, host := range []string{"edge.example.test", "client.example.test"} {
		hop := invite.Via().Clone()
		hop.Host = host
		hop.Params.Add("branch", GenerateBranch())
		invite.AppendHeader(hop)
		invite.AppendHeader(&RouteHeader{Address: Uri{Host: host, Port: 5070}})
	}
	invite.SetDestination("192.0.2.50:5090")
	invite.raddr = Addr{IP: net.ParseIP("192.0.2.50"), Port: 5090}
	res := NewResponseFromRequest(invite, 486, "Busy Here", nil)
	ack := newAckRequestNon2xx(invite, res, nil)
	require.Len(t, ack.GetHeaders("Via"), 1)
	require.Equal(t, invite.Via().Value(), ack.Via().Value())
	require.Equal(t, invite.GetHeaders("Route"), ack.GetHeaders("Route"))
	require.Len(t, ack.GetHeaders("Route"), 2)
	require.Equal(t, invite.Destination(), ack.Destination())
	require.Equal(t, invite.remoteAddress(), ack.remoteAddress())
	require.Equal(t, invite.Transport(), ack.Transport())
	require.Equal(t, invite.CSeq().SeqNo, ack.CSeq().SeqNo)
	require.Equal(t, ACK, ack.CSeq().MethodName)
	ack.Via().Params.Add("branch", "changed")
	require.NotEqual(t, invite.Via().Value(), ack.Via().Value())
	require.Len(t, invite.GetHeaders("Via"), 3)
}
