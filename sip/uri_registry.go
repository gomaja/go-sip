package sip

import (
	"errors"
	"strings"
	"sync"
)

// URIParser parses an absolute URI for a registered extension scheme.
type URIParser func(string) (Uri, error)

var uriParsers = struct {
	sync.RWMutex
	parsers map[string]URIParser
}{parsers: make(map[string]URIParser)}

// RegisterURIParser installs a scheme parser. Registration is safe concurrently
// with parsing. Built-in SIP, SIPS and tel parsers cannot be replaced. Passing a
// nil parser removes an extension registration.
func RegisterURIParser(scheme string, parser URIParser) error {
	scheme = strings.ToLower(scheme)
	if !validURIScheme(scheme) || scheme == "sip" || scheme == "sips" || scheme == "tel" {
		return errors.New("invalid or built-in URI scheme")
	}
	uriParsers.Lock()
	defer uriParsers.Unlock()
	if parser == nil {
		delete(uriParsers.parsers, scheme)
	} else {
		uriParsers.parsers[scheme] = parser
	}
	return nil
}
func lookupURIParser(scheme string) URIParser {
	uriParsers.RLock()
	defer uriParsers.RUnlock()
	return uriParsers.parsers[scheme]
}
