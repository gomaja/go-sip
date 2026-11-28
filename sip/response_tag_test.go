package sip

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResponseLocalTagStableAcrossClones(t *testing.T) {
	req := NewRequest(INVITE, Uri{Host: "example.com"})
	req.AppendHeader(&ToHeader{Address: req.Recipient})
	cloned := req.Clone()
	trying := NewResponseFromRequest(req, 100, "Trying", nil)
	require.False(t, trying.To().Params.Has("tag"))
	provisional := NewResponseFromRequest(req, 180, "Ringing", nil)
	final := NewResponseFromRequest(cloned, 200, "OK", nil)
	earlyTag, _ := provisional.To().Params.Get("tag")
	finalTag, _ := final.To().Params.Get("tag")
	require.NotEmpty(t, earlyTag)
	require.Equal(t, earlyTag, finalTag)
	require.Equal(t, earlyTag, cloned.LocalToTag())
	require.False(t, req.To().Params.Has("tag"))
}

func TestResponseLocalTagFactoryConcurrent(t *testing.T) {
	// Also exercise lazy initialization for externally constructed request literals.
	req := &Request{Method: INVITE, Recipient: Uri{Host: "example.com"}}
	req.AppendHeader(&ToHeader{Address: req.Recipient})
	const workers = 64
	tags := make(chan string, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			clone := req.Clone()
			res := NewResponseFromRequest(clone, 200, "OK", nil)
			tag, _ := res.To().Params.Get("tag")
			tags <- tag
		})
	}
	wg.Wait()
	close(tags)
	tag := req.LocalToTag()
	require.NotEmpty(t, tag)
	for got := range tags {
		require.Equal(t, tag, got)
	}
}

func TestResponseLocalTagPreservesExistingDialogTag(t *testing.T) {
	req := NewRequest(INVITE, Uri{Host: "example.com"})
	req.AppendHeader(&ToHeader{Address: req.Recipient, Params: HeaderParams{{K: "tag", V: "existing-local"}}})
	require.Equal(t, "existing-local", req.LocalToTag())
	response := NewResponseFromRequest(req, 200, "OK", nil)
	tag, _ := response.To().Params.Get("tag")
	require.Equal(t, "existing-local", tag)
}
