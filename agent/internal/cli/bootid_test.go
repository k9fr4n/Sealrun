package cli

import (
	"strings"
	"testing"
)

// TestBootTimeHashText pins the Windows boot-id formatting
// (decimal 100-ns intervals since 1601, SHA-256 hex of those
// bytes) with independently computed vectors.
func TestBootTimeHashText(t *testing.T) {
	cases := map[int64]string{
		0:                  "5feceb66ffc86f38d952786c6d696c79c2dbc239dd4e91b46729d73a27fb57e9",
		300:                "983bd614bb5afece5ab3b6023f71147cd7b6bc2314f9d27af7422541c6558389",
		133500000000000000: "ad1fa8faf5def719fc1c3388ac2bf95443d74551cf7332240ed97250a7ded510",
	}
	for in, want := range cases {
		if got := bootTimeHashText(in); got != want {
			t.Errorf("bootTimeHashText(%d) = %s, want %s", in, got, want)
		}
	}
}

// FuzzBootIDFormat exercises the pure formatting: output is
// always 64 lowercase hex and deterministic.
func FuzzBootIDFormat(f *testing.F) {
	f.Add(int64(0))
	f.Add(int64(300))
	f.Add(int64(133500000000000000))
	f.Add(int64(-1))
	f.Fuzz(func(t *testing.T, v int64) {
		got := bootTimeHashText(v)
		if len(got) != 64 || strings.ToLower(got) != got {
			t.Fatalf("hash = %q, want 64 lowercase hex", got)
		}
		for _, c := range got {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				t.Fatalf("hash = %q, want lowercase hex", got)
			}
		}
		if bootTimeHashText(v) != got {
			t.Fatal("formatting must be deterministic")
		}
	})
}
