package sip

// TransportWriteProps identifies the socket and transport used for a write.
type TransportWriteProps = TransportReadProps

// TransportWriteFilter is called for every SIP write, including retransmissions.
// Returning an error prevents transmission. Callbacks must be concurrency safe.
type TransportWriteFilter func(Message, TransportWriteProps, []byte) ([]byte, error)

// TransportWriteObserver receives the attempted serialized bytes and write result.
// It must not mutate bytes or retain them without copying.
type TransportWriteObserver func(TransportWriteProps, []byte, error)

type outboundPolicy struct {
	filter   TransportWriteFilter
	observer TransportWriteObserver
}

func (p *outboundPolicy) apply(msg Message, info TransportWriteProps, data []byte) ([]byte, error) {
	if p != nil && p.filter != nil {
		return p.filter(msg, info, data)
	}
	return data, nil
}
func (p *outboundPolicy) observe(info TransportWriteProps, data []byte, err error) {
	if p != nil && p.observer != nil {
		p.observer(info, data, err)
	}
}
func WithTransportLayerWriteFilter(f TransportWriteFilter) TransportLayerOption {
	return func(l *TransportLayer) { l.writePolicy.filter = f }
}
func WithTransportLayerWriteObserver(f TransportWriteObserver) TransportLayerOption {
	return func(l *TransportLayer) { l.writePolicy.observer = f }
}
