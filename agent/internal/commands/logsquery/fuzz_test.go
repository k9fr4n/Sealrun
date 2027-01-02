package logsquery

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Fuzz seeds are also committed under testdata/fuzz.

func FuzzParseSyslogLine(f *testing.F) {
	f.Add([]byte("Dec 30 17:59:41 myhost sshd[1234]: Failed password"))
	f.Add([]byte("<13>Dec 30 17:59:41 myhost app: error happened"))
	f.Add([]byte("2026-12-30T17:59:41Z myhost sudo: hello"))
	f.Add([]byte(""))
	f.Add([]byte("<999>garbage"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, ok := parseSyslogLine(data, parserWindowEnd)
		if !ok {
			return
		}
		if parsed.level < levelDebug || parsed.level > levelCritical {
			t.Fatalf("level %d out of range", parsed.level)
		}
		if parsed.provider == "" || strings.ContainsAny(parsed.provider, "[] \t") {
			t.Fatalf("provider %q malformed", parsed.provider)
		}
		if parsed.ts.IsZero() {
			t.Fatal("zero timestamp accepted")
		}
		if len(parsed.message) > len(data) {
			t.Fatal("message longer than input")
		}
	})
}

func FuzzParseLogsParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"cursor":null}`))
	f.Add([]byte(`{"source":"System"}`))
	f.Add([]byte(`{"limit":200,"window_seconds":86400}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		params, err := parseQueryParams(json.RawMessage(data))
		if err != nil {
			return
		}
		if !logSources[params.source] {
			t.Fatalf("source %q accepted", params.source)
		}
		if params.windowSeconds < 60 || params.windowSeconds > 86400 {
			t.Fatalf("window %d accepted", params.windowSeconds)
		}
		if params.limit < 1 || params.limit > 200 {
			t.Fatalf("limit %d accepted", params.limit)
		}
		if params.minLevel < levelDebug || params.minLevel > levelCritical {
			t.Fatalf("minLevel %d accepted", params.minLevel)
		}
	})
}

func FuzzDecodeCursor(f *testing.F) {
	state := sampleCursorState()
	encoded, err := encodeCursor(state)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(encoded)
	f.Add("")
	f.Add("aaaa")
	f.Fuzz(func(t *testing.T, data string) {
		decoded, err := decodeCursor(data)
		if err != nil {
			return
		}
		if decoded.version != 1 || decoded.returned < 1 || decoded.tupleCount < 1 || decoded.tupleCount > decoded.returned {
			t.Fatalf("decoded %+v inconsistent", decoded)
		}
		if !decoded.windowStart.Before(decoded.windowEnd) {
			t.Fatalf("decoded window empty: %+v", decoded)
		}
	})
}

func FuzzBuildXPath(f *testing.F) {
	start := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	f.Add("system", 2)
	f.Add("auth", 0)
	f.Add("journal", 1)
	f.Add("evil", 3)
	f.Fuzz(func(t *testing.T, source string, level int) {
		got, ok := buildXPath(source, level, start, end)
		if !ok {
			return
		}
		if !strings.HasPrefix(got, "*[System[") || !strings.HasSuffix(got, "]]") {
			t.Fatalf("shape broken: %q", got)
		}
		if len(got) > 1024 {
			t.Fatalf("output unbounded: %d bytes", len(got))
		}
		// No server-supplied string may enter the
		// predicate: any source outside the enum never
		// reaches this point, and enum names themselves
		// never appear in the compiled query.
		if source != "" && strings.Contains(got, source) {
			t.Fatalf("raw source %q reflected in query %q", source, got)
		}
		again, _ := buildXPath(source, level, start, end)
		if again != got {
			t.Fatal("not deterministic")
		}
	})
}

func FuzzParseEventXML(f *testing.F) {
	f.Add([]byte(sampleEventXML))
	f.Add([]byte(""))
	f.Add([]byte("<Event><System></System></Event>"))
	f.Add([]byte{0xff, 0xfe, '<', 'E'})
	f.Add([]byte("<Event><System><Level>2</Level>"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, ok := parseEventXML(data)
		if !ok {
			return
		}
		if parsed.ts.IsZero() {
			t.Fatal("accepted event with zero timestamp")
		}
		if len(parsed.provider) > len(data) || len(parsed.eventID) > len(data) {
			t.Fatalf("field longer than input: %+v", parsed)
		}
	})
}
