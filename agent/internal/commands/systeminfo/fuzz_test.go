package systeminfo

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Seeds are the in-code f.Add calls below, replayed by go test;
// a testdata/fuzz corpus is committed only where one exists
// (e.g. a minimised crash seed).

func FuzzParseOSRelease(f *testing.F) {
	f.Add([]byte("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian\"\nVERSION_ID=\"12\"\n"))
	f.Add([]byte("PRETTY_NAME='Single Quoted'\n"))
	f.Add([]byte(""))
	f.Add([]byte("\xff\xfePRETTY_NAME=\"bad utf8\"\n"))
	f.Add([]byte("PRETTY_NAME=\"control\x01char\"\n"))
	f.Add([]byte("PRETTY_NAME=\"unterminated"))
	f.Add([]byte("PRETTY_NAME=" + strings.Repeat("x", 70000) + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got := parseOSRelease(data)
		_ = parseOSReleaseValue(string(data))
		if got == "" {
			return
		}
		if !utf8.ValidString(got) {
			t.Fatalf("result is not valid UTF-8: %q", got)
		}
		if containsControl(got) {
			t.Fatalf("result carries control characters: %q", got)
		}
		if len(got) > maxOSRelease {
			t.Fatalf("result above cap: %d bytes", len(got))
		}
	})
}

func FuzzParseUptimeBoot(f *testing.F) {
	f.Add([]byte("12345.67 8901.23\n"))
	f.Add([]byte("cpu  1 2 3\nbtime 1700000000\n"))
	f.Add([]byte(""))
	f.Add([]byte("\xff\x00garbage\n"))
	f.Add([]byte("-5.0 1.0\n"))
	f.Add([]byte("btime notanumber\n"))
	f.Add([]byte(strings.Repeat("x", 5000)))
	f.Fuzz(func(t *testing.T, data []byte) {
		if secs, ok := parseUptime(data); ok && secs < 0 {
			t.Fatalf("uptime accepted negative: %d", secs)
		}
		if at, ok := parseBootTime(data); ok {
			if at.IsZero() || at.Unix() <= 0 {
				t.Fatalf("boot time accepted non-positive: %v", at)
			}
		}
	})
}
