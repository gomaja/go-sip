package sip

import (
	"fmt"
	"reflect"
	"strings"
)

// Shared only by validators. DefaultHeadersParser still returns an
// independent, writable map to each caller.
var validationParsers = HeadersParser(DefaultHeadersParser())

func validateExtensionHeader(h Header) error {
	if err := validateFields(reflect.ValueOf(h)); err != nil {
		return err
	}
	parser := validationParsers[strings.ToLower(h.Name())]
	if parser == nil {
		return fmt.Errorf("unregistered extension header")
	}
	_, err := parser(nil, h.Value())
	return err
}

// Validate checks the Allow header wire grammar and rejects control characters.
func (h *AllowHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the Supported header wire grammar and rejects control characters.
func (h *SupportedHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the Require header wire grammar and rejects control characters.
func (h *RequireHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the ProxyRequire header wire grammar and rejects control characters.
func (h *ProxyRequireHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the Unsupported header wire grammar and rejects control characters.
func (h *UnsupportedHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the UserAgent header wire grammar and rejects control characters.
func (h *UserAgentHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the Server header wire grammar and rejects control characters.
func (h *ServerHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the SessionExpires header wire grammar and rejects control characters.
func (h *SessionExpiresHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the MinSE header wire grammar and rejects control characters.
func (h *MinSEHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the RSeq header wire grammar and rejects control characters.
func (h *RSeqHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the RAck header wire grammar and rejects control characters.
func (h *RAckHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the Reason header wire grammar and rejects control characters.
func (h *ReasonHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the InfoPackage header wire grammar and rejects control characters.
func (h *InfoPackageHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the RecvInfo header wire grammar and rejects control characters.
func (h *RecvInfoHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the ContentDisposition header wire grammar and rejects control characters.
func (h *ContentDispositionHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the ContentID header wire grammar and rejects control characters.
func (h *ContentIDHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the FeatureCaps header wire grammar and rejects control characters.
func (h *FeatureCapsHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the SessionID header wire grammar and rejects control characters.
func (h *SessionIDHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PAssertedIdentity header wire grammar and rejects control characters.
func (h *PAssertedIdentityHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PPreferredIdentity header wire grammar and rejects control characters.
func (h *PPreferredIdentityHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PServedUser header wire grammar and rejects control characters.
func (h *PServedUserHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PChargingVector header wire grammar and rejects control characters.
func (h *PChargingVectorHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PChargingFunctionAddresses header wire grammar and rejects control characters.
func (h *PChargingFunctionAddressesHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PAccessNetworkInfo header wire grammar and rejects control characters.
func (h *PAccessNetworkInfoHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PVisitedNetworkID header wire grammar and rejects control characters.
func (h *PVisitedNetworkIDHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PAssociatedURI header wire grammar and rejects control characters.
func (h *PAssociatedURIHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the PCalledPartyID header wire grammar and rejects control characters.
func (h *PCalledPartyIDHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the ServiceRoute header wire grammar and rejects control characters.
func (h *ServiceRouteHeader) Validate() error { return validateExtensionHeader(h) }

// Validate checks the Path header wire grammar and rejects control characters.
func (h *PathHeader) Validate() error { return validateExtensionHeader(h) }
