package siptest

import (
	"context"
	"log/slog"

	"github.com/gomaja/go-sip/sip"
)

type ClientTxRequester struct {
	OnRequest func(req *sip.Request) *sip.Response
}

func (r *ClientTxRequester) Request(ctx context.Context, req *sip.Request) (sip.ClientTransaction, error) {
	prepareRequest(req)
	key, _ := sip.ClientTxKeyMake(req)
	rec := newConnRecorder()
	tx := sip.NewClientTx(key.String(), req, rec, slog.Default())
	if err := tx.Init(); err != nil {
		return nil, err
	}

	resp := r.OnRequest(req)
	go tx.Receive(resp)

	return tx, nil
}

type ClientTxResponder struct {
	tx *sip.ClientTx
}

func (r *ClientTxResponder) Receive(res *sip.Response) {
	r.tx.Receive(res)
}

// Requests returns a snapshot of sent requests, including retransmissions.
func (r *ClientTxResponder) Requests() []*sip.Request {
	rec := r.tx.Connection().(*connRecorder)
	rec.mu.Lock()
	defer rec.mu.Unlock()

	requests := make([]*sip.Request, len(rec.msgs))
	for i, msg := range rec.msgs {
		requests[i] = msg.(*sip.Request).Clone()
	}
	return requests
}

type ClientTxRequesterResponder struct {
	Timers    *sip.TimerConfig
	OnRequest func(req *sip.Request, w *ClientTxResponder)
}

func (r *ClientTxRequesterResponder) Request(ctx context.Context, req *sip.Request) (sip.ClientTransaction, error) {
	prepareRequest(req)
	key, _ := sip.ClientTxKeyMake(req)
	rec := newConnRecorder()
	tx := sip.NewClientTx(key.String(), req, rec, slog.Default(), r.timerConfig())
	if err := tx.Init(); err != nil {
		return nil, err
	}
	w := ClientTxResponder{
		tx: tx,
	}
	go r.OnRequest(req, &w)
	return tx, nil
}

func (r *ClientTxRequesterResponder) timerConfig() sip.TimerConfig {
	if r.Timers != nil {
		return *r.Timers
	}
	return sip.DefaultTimers()
}

// prepareRequest supplies the sent-by address normally filled by the transport.
func prepareRequest(req *sip.Request) {
	if via := req.Via(); via != nil && via.Host == "" {
		via.Host = "127.0.0.1"
	}
	if contact := req.Contact(); contact != nil && contact.Address.Host == "" {
		contact.Address.Host = "127.0.0.1"
	}
}
