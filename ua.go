package gosip

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"

	"github.com/gomaja/go-sip/sip"
)

type UserAgent struct {
	name        string
	product     string
	mu          sync.Mutex
	servers     []*Server
	stopping    bool
	timers      *sip.TimerConfig
	hostname    string
	dnsResolver *net.Resolver
	tlsConfig   *tls.Config
	parser      *sip.Parser
	txOptions   []sip.TransactionLayerOption
	tpOptions   []sip.TransportLayerOption
	tracer      sip.SIPTracer
	tracerSet   bool
	tp          *sip.TransportLayer
	tx          *sip.TransactionLayer
}

type UserAgentOption func(s *UserAgent) error

// WithUserAgentTimers copies timers for this UA's transactions and dialogs.
func WithUserAgentTimers(timers sip.TimerConfig) UserAgentOption {
	return func(ua *UserAgent) error { ua.timers = &timers; return nil }
}

// WithUserAgent changes user agent name
// Default: go-sip
func WithUserAgent(ua string) UserAgentOption {
	return func(s *UserAgent) error {
		s.name = ua
		return nil
	}
}

// WithUserAgentHostname represents FQDN of user that can be presented in From header
func WithUserAgentHostname(hostname string) UserAgentOption {
	return func(s *UserAgent) error {
		s.hostname = hostname
		return nil
	}
}

// WithUserAgentDNSResolver allows customizing default DNS resolver for transport layer
func WithUserAgentDNSResolver(r *net.Resolver) UserAgentOption {
	return func(s *UserAgent) error {
		s.dnsResolver = r
		return nil
	}
}

// WithTLSConfig allows customizing default tls config.
func WithTLSConfig(c *tls.Config) UserAgentOption {
	return func(s *UserAgent) error {
		s.tlsConfig = c
		return nil
	}
}

// WithUserAgentParser allows removing default behavior of parser
// You can define and remove default headers parser map and pass here.
// Only use if your benchmarks are better than default
func WithUserAgentParser(p *sip.Parser) UserAgentOption {
	return func(s *UserAgent) error {
		s.parser = p
		return nil
	}
}

// WithUserAgentTransactionLayerOptions allows setting options for the transaction layer
func WithUserAgentTransactionLayerOptions(o ...sip.TransactionLayerOption) UserAgentOption {
	return func(s *UserAgent) error {
		s.txOptions = o
		return nil
	}
}

// WithUserAgentTransportLayerOptions allows setting options for the transport layer
func WithUserAgentTransportLayerOptions(o ...sip.TransportLayerOption) UserAgentOption {
	return func(s *UserAgent) error {
		s.tpOptions = o
		return nil
	}
}

// WithUserAgentTracer sets a tracer scoped to this user agent's transport layer.
// It takes precedence over a tracer passed through transport-layer options.
func WithUserAgentTracer(tracer sip.SIPTracer) UserAgentOption {
	return func(ua *UserAgent) error {
		ua.tracer = tracer
		ua.tracerSet = true
		return nil
	}
}

// NewUA creates User Agent
// User Agent will create transport and transaction layer
// Check options for customizing user agent
func NewUA(options ...UserAgentOption) (*UserAgent, error) {
	ua := &UserAgent{
		name:        "go-sip",
		hostname:    "localhost",
		dnsResolver: net.DefaultResolver,
		parser:      sip.NewParser(),
	}

	for _, o := range options {
		if err := o(ua); err != nil {
			return nil, err
		}
	}

	if ua.tracerSet {
		ua.tpOptions = append(ua.tpOptions, sip.WithTransportLayerTracer(ua.tracer))
	}

	ua.tp = sip.NewTransportLayer(ua.dnsResolver, ua.parser, ua.tlsConfig, ua.tpOptions...)
	if ua.timers != nil {
		ua.txOptions = append(ua.txOptions, sip.WithTransactionTimers(*ua.timers))
	}
	ua.tx = sip.NewTransactionLayer(ua.tp, ua.txOptions...)
	return ua, nil
}

func (ua *UserAgent) Close() error {
	ua.mu.Lock()
	ua.stopping = true
	servers := append([]*Server(nil), ua.servers...)
	ua.mu.Unlock()
	for _, srv := range servers {
		srv.mu.Lock()
		srv.stopping = true
		srv.shutdownCancel()
		for closer := range srv.listeners {
			_ = closer.Close()
		}
		srv.mu.Unlock()
	}
	// stop transaction layer
	ua.tx.Close()

	// stop transport layer
	return ua.tp.Close()
}

func (ua *UserAgent) Name() string {
	return ua.name
}

func (ua *UserAgent) Hostname() string {
	return ua.hostname
}

func (ua *UserAgent) TransportLayer() *sip.TransportLayer {
	return ua.tp
}

func (ua *UserAgent) TransactionLayer() *sip.TransactionLayer {
	return ua.tx
}

// Timers returns a value copy of the UA configuration.
func (ua *UserAgent) Timers() sip.TimerConfig { return ua.tx.Timers() }

// WithUserAgentProduct sets the User-Agent and Server product identification.
func WithUserAgentProduct(product string) UserAgentOption {
	return func(ua *UserAgent) error { ua.product = product; return nil }
}

// Shutdown drains servers and transactions, then releases all transports.
func (ua *UserAgent) Shutdown(ctx context.Context) error {
	ua.mu.Lock()
	ua.stopping = true
	servers := append([]*Server(nil), ua.servers...)
	ua.mu.Unlock()
	for _, srv := range servers {
		srv.beginShutdown()
	}
	var err error
	for _, srv := range servers {
		err = errors.Join(err, srv.Shutdown(ctx))
	}
	err = errors.Join(err, ua.tx.Shutdown(ctx))
	return errors.Join(err, ua.tp.Close())
}
