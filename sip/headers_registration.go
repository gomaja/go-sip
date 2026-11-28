package sip

import (
	"fmt"
	"strings"
)

func registerExtensionHeaders(p HeadersParser) {
	p["allow"] = func(_ []byte, s string) (Header, error) {
		v, e := extParseTokens(s, true)
		h := AllowHeader(v)
		return &h, e
	}
	p["supported"] = func(_ []byte, s string) (Header, error) {
		v, e := extParseTokens(s, true)
		h := SupportedHeader(v)
		return &h, e
	}
	p["require"] = func(_ []byte, s string) (Header, error) {
		v, e := extParseTokens(s, false)
		h := RequireHeader(v)
		return &h, e
	}
	p["proxy-require"] = func(_ []byte, s string) (Header, error) {
		v, e := extParseTokens(s, false)
		h := ProxyRequireHeader(v)
		return &h, e
	}
	p["unsupported"] = func(_ []byte, s string) (Header, error) {
		v, e := extParseTokens(s, false)
		h := UnsupportedHeader(v)
		return &h, e
	}
	p["user-agent"] = func(_ []byte, s string) (Header, error) {
		if err := validateProduct(s); err != nil {
			return nil, err
		}
		h := UserAgentHeader(s)
		return &h, nil
	}
	p["server"] = func(_ []byte, s string) (Header, error) {
		if err := validateProduct(s); err != nil {
			return nil, err
		}
		h := ServerHeader(s)
		return &h, nil
	}
	p["session-expires"] = func(_ []byte, s string) (Header, error) { return parseSessionExpires(s) }
	p["min-se"] = func(_ []byte, s string) (Header, error) { return parseMinSE(s) }
	p["rseq"] = func(_ []byte, s string) (Header, error) { return parseRSeq(s) }
	p["rack"] = func(_ []byte, s string) (Header, error) { return parseRAck(s) }
	p["reason"] = func(_ []byte, s string) (Header, error) { return parseReason(s) }
	p["recv-info"] = func(_ []byte, s string) (Header, error) { return parseRecvInfo(s) }
	p["content-disposition"] = func(_ []byte, s string) (Header, error) { return parseContentDisposition(s) }
	p["content-id"] = func(_ []byte, s string) (Header, error) { return parseContentID(s) }
	p["feature-caps"] = func(_ []byte, s string) (Header, error) { return parseFeatureCaps(s) }
	p["session-id"] = func(_ []byte, s string) (Header, error) { return parseSessionID(s) }
	p["x"] = p["session-expires"]
	p["k"] = p["supported"]
	p["info-package"] = func(_ []byte, s string) (Header, error) {
		v, e := parseInfoPackage(s)
		return &InfoPackageHeader{Package: v}, e
	}
	p["p-asserted-identity"] = func(_ []byte, s string) (Header, error) {
		v, e := parseIMSAddresses(s, false, true)
		return &PAssertedIdentityHeader{Identities: v}, e
	}
	p["p-preferred-identity"] = func(_ []byte, s string) (Header, error) {
		v, e := parseIMSAddresses(s, false, true)
		return &PPreferredIdentityHeader{Identities: v}, e
	}
	p["p-associated-uri"] = func(_ []byte, s string) (Header, error) {
		v, e := parseIMSAddresses(s, true, false)
		return &PAssociatedURIHeader{Addresses: v}, e
	}
	p["service-route"] = func(_ []byte, s string) (Header, error) {
		v, e := parseIMSAddresses(s, true, false)
		return &ServiceRouteHeader{Addresses: v}, e
	}
	p["path"] = func(_ []byte, s string) (Header, error) {
		v, e := parseIMSAddresses(s, true, false)
		return &PathHeader{Addresses: v}, e
	}
	p["p-served-user"] = func(_ []byte, s string) (Header, error) { return parsePServedUser(s) }
	p["p-charging-vector"] = func(_ []byte, s string) (Header, error) { return parsePChargingVector(s) }
	p["p-charging-function-addresses"] = func(_ []byte, s string) (Header, error) { return parsePChargingAddresses(s) }
	p["p-access-network-info"] = func(_ []byte, s string) (Header, error) { return parsePAccessNetworkInfo(s) }
	p["p-visited-network-id"] = func(_ []byte, s string) (Header, error) { return parsePVisitedNetworkID(s) }
	p["p-called-party-id"] = func(_ []byte, s string) (Header, error) {
		v, e := parseIMSAddresses(s, true, false)
		if e != nil {
			return nil, e
		}
		if len(v) != 1 {
			return nil, fmt.Errorf("P-Called-Party-ID requires one address")
		}
		return &PCalledPartyIDHeader{Address: v[0]}, nil
	}
}

// RFC 3261 §25.1: product identifiers and balanced, escape-aware comments.
func validateProduct(s string) error {
	if trimSWS(s) == "" {
		return fmt.Errorf("empty product identifier")
	}
	for len(s) > 0 {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			break
		}
		if s[0] == '(' {
			depth := 1
			escaped := false
			end := -1
			for i := 1; i < len(s); i++ {
				c := s[i]
				if c == '\r' || c == '\n' || c == 0 {
					return fmt.Errorf("invalid product comment")
				}
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == '(' {
					depth++
				}
				if c == ')' {
					depth--
					if depth == 0 {
						end = i + 1
						break
					}
				}
			}
			if end < 0 {
				return fmt.Errorf("unterminated product comment")
			}
			s = s[end:]
		} else {
			end := strings.IndexAny(s, " \t")
			if end < 0 {
				end = len(s)
			}
			parts := strings.Split(s[:end], "/")
			if len(parts) > 2 {
				return fmt.Errorf("invalid product")
			}
			for _, part := range parts {
				if !extToken(part) {
					return fmt.Errorf("invalid product token")
				}
			}
			s = s[end:]
		}
		if len(s) > 0 && s[0] != ' ' && s[0] != '\t' {
			return fmt.Errorf("products require whitespace")
		}
	}
	return nil
}
