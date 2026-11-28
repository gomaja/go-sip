package siptest

import "github.com/gomaja/go-sip/sip"

// WriteRequest records a direct transport write without creating an ACK client
// transaction. The response is discarded because a direct write has no reply.
func (r *ClientTxRequester) WriteRequest(req *sip.Request) error {
	prepareRequest(req)
	r.OnRequest(req)
	return nil
}
