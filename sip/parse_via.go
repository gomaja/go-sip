package sip

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

func headerParserVia(_ []byte, text string) (Header, error) {
	h := &ViaHeader{}
	return h, parseViaHeader(text, h)
}

// parseViaHeader implements RFC 3261 §§20.42, 25.1. The list scanner keeps
// commas inside quoted parameters from becoming hop boundaries.
func parseViaHeader(text string, h *ViaHeader) error {
	*h = ViaHeader{}
	values, err := splitQuoted(text, ',')
	if err != nil {
		return err
	}
	value := trimSWS(values[0])

	name, rest, ok := strings.Cut(value, "/")
	if !ok {
		return fmt.Errorf("invalid Via sent-protocol")
	}
	version, rest, ok := strings.Cut(rest, "/")
	if !ok {
		return fmt.Errorf("invalid Via sent-protocol")
	}
	rest = trimSWS(rest)
	ind := strings.IndexAny(rest, " \t")
	if ind < 0 {
		return fmt.Errorf("Via requires sent-by")
	}
	h.ProtocolName = trimSWS(name)
	h.ProtocolVersion = trimSWS(version)
	h.Transport = rest[:ind]
	if !viaToken(h.ProtocolName) || !viaToken(h.ProtocolVersion) || !viaToken(h.Transport) {
		return fmt.Errorf("invalid Via sent-protocol")
	}
	sentBy, params, _ := strings.Cut(trimSWS(rest[ind:]), ";")
	sentBy = trimSWS(sentBy)
	var port string
	if strings.HasPrefix(sentBy, "[") {
		closeAt := strings.IndexByte(sentBy, ']')
		if closeAt < 0 {
			return fmt.Errorf("unterminated Via IPv6 host")
		}
		h.Host = sentBy[1:closeAt]
		addr, err := netip.ParseAddr(h.Host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return fmt.Errorf("invalid Via IPv6 host %q", h.Host)
		}
		rest := trimSWS(sentBy[closeAt+1:])
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return fmt.Errorf("trailing data after Via IPv6 host")
			}
			port = trimSWS(rest[1:])
			if port == "" {
				return fmt.Errorf("empty Via port")
			}
		}
	} else {
		var hasPort bool
		h.Host, port, hasPort = strings.Cut(sentBy, ":")
		h.Host = trimSWS(h.Host)
		port = trimSWS(port)
		if !validViaHost(h.Host) {
			return fmt.Errorf("invalid Via host %q", h.Host)
		}
		if hasPort && port == "" {
			return fmt.Errorf("empty Via port")
		}
	}
	if port != "" {
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return fmt.Errorf("invalid Via port %q", port)
			}
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("invalid Via port %q", port)
		}
		h.Port = int(n)
	}
	if _, err := unmarshalHeaderParamsContext(params, ';', 0, &h.Params, 0, true); err != nil {
		return err
	}
	if len(values) > 1 {
		return errComaDetected(len(values[0]))
	}
	return nil
}

func validViaHost(host string) bool {
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Is4()
	}
	// RFC 3261 §25.1 hostname: dot-separated labels, with a final top label
	// beginning with an alphabetic character. A single trailing dot is allowed.
	host = strings.TrimSuffix(host, ".")
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	c := labels[len(labels)-1][0]
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func viaToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune("-.!%*_+`'~", rune(c)) {
			return false
		}
	}
	return true
}
