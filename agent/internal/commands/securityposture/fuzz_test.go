package securityposture

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Fuzz seeds are also committed under testdata/fuzz.

func FuzzParseAccounts(f *testing.F) {
	f.Add([]byte("root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"))
	f.Add([]byte(""))
	f.Add([]byte("sudo:x:27:alice,bob\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		uid0, ok := countUID0(data)
		if ok {
			for name := range uid0 {
				if name == "" || strings.Contains(name, ":") {
					t.Fatalf("uid0 name emitted malformed: %q", name)
				}
			}
		}
		members, ok := adminGroupMembers(data)
		if ok {
			for name := range members {
				if name == "" || strings.ContainsAny(name, ":,\n") {
					t.Fatalf("member name emitted malformed: %q", name)
				}
			}
		}
	})
}

func FuzzParseMountsAndCrypttab(f *testing.F) {
	f.Add([]byte("/dev/sda2 / ext4 rw 0 1\n"))
	f.Add([]byte("cryptroot UUID=x none luks,discard\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		if root, ok := rootMountSource(data); ok && root == "" {
			t.Fatal("empty root source emitted")
		}
		_ = crypttabHasMapper(data, "cryptroot")
		_ = isPlainPartition("x")
	})
}

func FuzzParseUfwConf(f *testing.F) {
	f.Add([]byte("ENABLED=yes\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = parseUfwEnabled(data)
	})
}

func FuzzDecodeSecureBootVar(f *testing.F) {
	f.Add([]byte{7, 0, 0, 0, 1})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		// Any stated byte is returned for the caller to
		// classify; the decoder itself only bounds length.
		_, _ = decodeSecureBootVar(data)
	})
}

func FuzzSecurityParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"include_product_names":false}`))
	f.Add([]byte(`{"check":"firewall"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := parseListParams(json.RawMessage(data))
		_ = err
	})
}

func FuzzProductString(f *testing.F) {
	f.Add("Defender")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		var unavailable []datacontract.Unavailable
		out := cleanProductString(s, maxProductName, "checks.antivirus.product_name", &unavailable)
		if len(out) > maxProductName {
			t.Fatalf("product string over cap: %d bytes", len(out))
		}
		if strings.ContainsAny(out, "\x00\x01\x02") {
			t.Fatalf("control character survived sanitisation: %q", out)
		}
	})
}
