package ussi_test

import (
	"github.com/gomaja/go-sip/sip/ussi"
	"testing"
)

func FuzzDecode(f *testing.F) {
	for _, seed := range []string{`<ussd-data><language>en</language><ussd-string>*123#</ussd-string></ussd-data>`, `<ussd-data><language>ar</language><ussd-string>مرحبا 📞</ussd-string></ussd-data>`, `<ussd-data><error-code>ussd-busy</error-code></ussd-data>`, `<ussd-data><ussd-string/><alerting-pattern>0</alerting-pattern><x:e xmlns:x="urn:test"><x:child>mixed</x:child>text</x:e></ussd-data>`, `<!DOCTYPE ussd-data [<!ENTITY x SYSTEM "file:///etc/passwd">]><ussd-data/>`, "", string([]byte{0xff})} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := ussi.Decode(data)
		if err != nil {
			return
		}
		encoded, err := ussi.Encode(d)
		if err != nil {
			t.Fatalf("decoded value cannot encode: %v", err)
		}
		if _, err := ussi.Decode(encoded); err != nil {
			t.Fatalf("encoded value cannot decode: %v", err)
		}
	})
}
