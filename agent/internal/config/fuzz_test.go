package config

import "testing"

const fuzzValidConfig = `version: 1
server:
  url: https://localhost
  ca_fingerprint: "0000000000000000000000000000000000000000000000000000000000000000"
`

// FuzzConfigStrictDecode exercises the strict YAML config parser
// (unknown fields, duplicate keys, anchors, bounds). The default
// state directory resolver is a fixed stub so the target stays a
// pure function of its input bytes.
func FuzzConfigStrictDecode(f *testing.F) {
	f.Add([]byte(fuzzValidConfig))
	f.Add([]byte(""))
	f.Add([]byte("version: 1\n"))
	f.Add([]byte("version: 1\nversion: 1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parse(data, func() (string, error) { return "/tmp/sealrun-fuzz-state", nil })
	})
}
