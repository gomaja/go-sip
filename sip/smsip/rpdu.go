package smsip

import (
	"fmt"
	"slices"
	"strings"
)

const (
	ContentType = "application/vnd.3gpp.sms"
	FeatureTag  = "+g.3gpp.smsip"
	// 3GPP TS 24.011 §8.2.2, relay protocol message type coding.
	MTIRPDataMO      uint8 = 0x00
	MTIRPDataMT      uint8 = 0x01
	MTIRPAckMO       uint8 = 0x02
	MTIRPAckMT       uint8 = 0x03
	MTIRPErrorMO     uint8 = 0x04
	MTIRPErrorMT     uint8 = 0x05
	MTIRPSMMA        uint8 = 0x06
	MaxUserDataBytes       = 232
)

// RPAddress is the type-of-address and semi-octet digit string in RP-OA/RP-DA
// (3GPP TS 24.011 §§8.2.5.1–8.2.5.2). A nil address encodes an empty LV.
// TON and NPI are unshifted bit-field values; Digits excludes any leading '+'.
type RPAddress struct {
	TON    uint8
	NPI    uint8
	Digits string
}

const bcdDigits = "0123456789*#abc"

// Marshal returns address value octets, without the enclosing length octet.
func (a RPAddress) Marshal() ([]byte, error) {
	if a.TON > 7 || a.NPI > 15 || len(a.Digits) > 20 {
		return nil, fmt.Errorf("invalid RP address type or length")
	}
	out := []byte{0x80 | a.TON<<4 | a.NPI}
	for i := 0; i < len(a.Digits); i += 2 {
		low := strings.IndexByte(bcdDigits, a.Digits[i])
		if low < 0 {
			return nil, fmt.Errorf("invalid RP address digit")
		}
		high := 15
		if i+1 < len(a.Digits) {
			high = strings.IndexByte(bcdDigits, a.Digits[i+1])
			if high < 0 {
				return nil, fmt.Errorf("invalid RP address digit")
			}
		}
		out = append(out, byte(low|high<<4))
	}
	return out, nil
}

// UnmarshalRPAddress decodes value octets (not LV); an empty value is absent.
func UnmarshalRPAddress(data []byte) (*RPAddress, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) > 11 || data[0]&0x80 == 0 {
		return nil, fmt.Errorf("invalid RP address length or extension bit")
	}
	a := &RPAddress{TON: (data[0] >> 4) & 7, NPI: data[0] & 15}
	digits := make([]byte, 0, 2*(len(data)-1))
	for i, v := range data[1:] {
		lo, hi := v&15, v>>4
		if lo == 15 || (hi == 15 && i != len(data)-2) {
			return nil, fmt.Errorf("invalid RP address filler")
		}
		digits = append(digits, bcdDigits[lo])
		if hi != 15 {
			digits = append(digits, bcdDigits[hi])
		}
	}
	a.Digits = string(digits)
	return a, nil
}

// RPCause carries the cause and optional diagnostic octet from 3GPP TS 24.011
// §8.2.5.4. Diagnostic is a pointer so an explicit zero remains present.
type RPCause struct {
	CauseValue uint8
	Diagnostic *uint8
}

const (
	CauseUnassignedNumber          uint8 = 1
	CauseOperatorDeterminedBarring uint8 = 8
	CauseMemoryCapacityExceeded    uint8 = 22
	CauseProtocolErrorUnspecified  uint8 = 111
)

// RPDU is one relay protocol message (3GPP TS 24.011 §§7.3.1–7.3.5).
// UserData contains opaque TPDU octets, never text or a hexadecimal encoding.
type RPDU struct {
	MTI         uint8
	MessageRef  uint8
	Originator  *RPAddress
	Destination *RPAddress
	UserData    []byte
	Cause       *RPCause
}

// Marshal validates and serializes exactly one RPDU, including optional IEIs.
func (r RPDU) Marshal() ([]byte, error) {
	if r.MTI > MTIRPSMMA || len(r.UserData) > MaxUserDataBytes {
		return nil, fmt.Errorf("invalid RPDU type or user data length")
	}
	dataMessage := r.MTI == MTIRPDataMO || r.MTI == MTIRPDataMT
	errorMessage := r.MTI == MTIRPErrorMO || r.MTI == MTIRPErrorMT
	if !dataMessage && (r.Originator != nil || r.Destination != nil) {
		return nil, fmt.Errorf("addresses only belong to RP-DATA")
	}
	if errorMessage != (r.Cause != nil) {
		return nil, fmt.Errorf("RP-Cause is required only in RP-ERROR")
	}
	if r.MTI == MTIRPSMMA && len(r.UserData) != 0 {
		return nil, fmt.Errorf("RP-SMMA cannot carry user data")
	}
	out := []byte{r.MTI, r.MessageRef}
	if dataMessage {
		if len(r.UserData) == 0 {
			return nil, fmt.Errorf("RP-DATA requires user data")
		}
		for _, a := range []*RPAddress{r.Originator, r.Destination} {
			if a == nil {
				out = append(out, 0)
				continue
			}
			v, err := a.Marshal()
			if err != nil {
				return nil, err
			}
			out = append(out, byte(len(v)))
			out = append(out, v...)
		}
	} else if errorMessage {
		if r.Cause.CauseValue > 127 {
			return nil, fmt.Errorf("invalid RP-Cause spare bit")
		}
		n := byte(1)
		if r.Cause.Diagnostic != nil {
			n++
		}
		out = append(out, n, r.Cause.CauseValue)
		if r.Cause.Diagnostic != nil {
			out = append(out, *r.Cause.Diagnostic)
		}
	}
	if dataMessage || len(r.UserData) != 0 {
		if !dataMessage {
			out = append(out, 0x41)
		}
		out = append(out, byte(len(r.UserData)))
		out = append(out, r.UserData...)
	}
	return out, nil
}

type rpReader struct{ data []byte }

func (r *rpReader) lv() ([]byte, error) {
	if len(r.data) == 0 {
		return nil, fmt.Errorf("missing RP length")
	}
	n := int(r.data[0])
	r.data = r.data[1:]
	if n > len(r.data) {
		return nil, fmt.Errorf("truncated RP value")
	}
	v := r.data[:n]
	r.data = r.data[n:]
	return v, nil
}

// Unmarshal decodes exactly one RPDU and rejects unknown or trailing IEs.
func Unmarshal(data []byte) (RPDU, error) {
	var r RPDU
	if len(data) < 2 || data[0] > MTIRPSMMA {
		return r, fmt.Errorf("truncated RPDU or invalid MTI")
	}
	r.MTI, r.MessageRef = data[0], data[1]
	rd := rpReader{data: data[2:]}
	dataMessage := r.MTI == MTIRPDataMO || r.MTI == MTIRPDataMT
	if dataMessage {
		for _, target := range []**RPAddress{&r.Originator, &r.Destination} {
			v, err := rd.lv()
			if err != nil {
				return RPDU{}, err
			}
			a, err := UnmarshalRPAddress(v)
			if err != nil {
				return RPDU{}, err
			}
			*target = a
		}

	} else if r.MTI == MTIRPErrorMO || r.MTI == MTIRPErrorMT {
		v, err := rd.lv()
		if err != nil {
			return RPDU{}, err
		}
		if len(v) < 1 || len(v) > 2 || v[0] > 127 {
			return RPDU{}, fmt.Errorf("invalid RP-Cause")
		}
		r.Cause = &RPCause{CauseValue: v[0]}
		if len(v) == 2 {
			d := v[1]
			r.Cause.Diagnostic = &d
		}
	}
	if dataMessage || (r.MTI != MTIRPSMMA && len(rd.data) > 0) {
		if !dataMessage {
			if rd.data[0] != 0x41 {
				return RPDU{}, fmt.Errorf("unknown RP user data IEI")
			}
			rd.data = rd.data[1:]
		}
		v, err := rd.lv()
		if err != nil {
			return RPDU{}, err
		}
		if len(v) < 1 || len(v) > MaxUserDataBytes {
			return RPDU{}, fmt.Errorf("invalid RP user data length")
		}
		r.UserData = slices.Clone(v)
	}
	if len(rd.data) != 0 {
		return RPDU{}, fmt.Errorf("trailing RPDU bytes")
	}
	return r, nil
}
