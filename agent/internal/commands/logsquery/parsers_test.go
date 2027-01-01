package logsquery

import (
	"strings"
	"testing"
	"time"
)

var parserWindowEnd = time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)

func TestParseRFC3164(t *testing.T) {
	line := []byte("Dec 30 17:59:41 myhost sshd[1234]: Failed password for root")
	parsed, ok := parseSyslogLine(line, parserWindowEnd)
	if !ok {
		t.Fatal("RFC3164 line refused")
	}
	if parsed.provider != "sshd" {
		t.Errorf("provider = %q, want sshd (hostname discarded)", parsed.provider)
	}
	if parsed.message != "Failed password for root" {
		t.Errorf("message = %q", parsed.message)
	}
	if parsed.ts.Format(time.RFC3339) != "2026-12-30T17:59:41Z" {
		t.Errorf("ts = %v", parsed.ts)
	}
	if parsed.level != levelInfo || parsed.hasLevel {
		t.Errorf("level = %d hasLevel=%v, want info without PRI/keyword", parsed.level, parsed.hasLevel)
	}
	// Space-padded day and no pid.
	line = []byte("Dec  5 01:02:03 host kernel: [0.0] boot")
	parsed, ok = parseSyslogLine(line, parserWindowEnd)
	if !ok {
		t.Fatal("space-padded day refused")
	}
	if parsed.ts.Day() != 5 || parsed.provider != "kernel" {
		t.Errorf("parsed = %+v", parsed)
	}
}

func TestParseISO8601(t *testing.T) {
	line := []byte("2026-12-30T19:59:41+02:00 myhost sudo: hello")
	parsed, ok := parseSyslogLine(line, parserWindowEnd)
	if !ok {
		t.Fatal("ISO8601 line refused")
	}
	if parsed.ts.Format(time.RFC3339) != "2026-12-30T17:59:41Z" {
		t.Errorf("ts = %v, want UTC conversion", parsed.ts)
	}
	if parsed.provider != "sudo" || parsed.message != "hello" {
		t.Errorf("parsed = %+v", parsed)
	}
}

func TestLevelDetermination(t *testing.T) {
	cases := []struct {
		line string
		want int
	}{
		{`<19>Dec 30 17:00:00 h app: x`, levelError},   // facility 2, severity 3
		{`<8>Dec 30 17:00:00 h app: x`, levelCritical}, // severity 0
		{`<11>Dec 30 17:00:00 h app: x`, levelError},   // severity 3
		{`<12>Dec 30 17:00:00 h app: x`, levelWarning}, // severity 4
		{`<14>Dec 30 17:00:00 h app: x`, levelInfo},    // severity 6
		{`<15>Dec 30 17:00:00 h app: x`, levelDebug},   // severity 7
		{`Dec 30 17:00:00 h app: emerg kernel panic`, levelCritical},
		{`Dec 30 17:00:00 h app: ERROR disk gone`, levelError},
		{`Dec 30 17:00:00 h app: warn: low space`, levelWarning},
		{`Dec 30 17:00:00 h app: errors galore`, levelInfo}, // boundary: letter follows
		{`Dec 30 17:00:00 h app: Notice me`, levelInfo},
		{`Dec 30 17:00:00 h app: debug trace`, levelDebug},
		{`Dec 30 17:00:00 h app: ordinary message`, levelInfo},
		// PRI wins over the keyword table.
		{`<19>Dec 30 17:00:00 h app: emerg but pri error`, levelError},
	}
	for _, tc := range cases {
		parsed, ok := parseSyslogLine([]byte(tc.line), parserWindowEnd)
		if !ok {
			t.Errorf("line %q refused", tc.line)
			continue
		}
		if parsed.level != tc.want {
			t.Errorf("line %q level = %d, want %d", tc.line, parsed.level, tc.want)
		}
	}
}

func TestYearInference(t *testing.T) {
	end := time.Date(2027, 1, 1, 0, 30, 0, 0, time.UTC)
	parsed, ok := parseSyslogLine([]byte("Dec 31 23:59:00 h app: x"), end)
	if !ok {
		t.Fatal("refused")
	}
	if parsed.ts.Year() != 2026 {
		t.Errorf("Dec 31 at Jan 1 boundary inferred %v, want 2026", parsed.ts)
	}
	parsed, ok = parseSyslogLine([]byte("Jan  1 00:00:00 h app: x"), end)
	if !ok {
		t.Fatal("refused")
	}
	if parsed.ts.Year() != 2027 {
		t.Errorf("Jan 1 inferred %v, want 2027", parsed.ts)
	}
}

func TestParserRejectsMalformed(t *testing.T) {
	bad := []string{
		"",
		"garbage line without structure",
		"Dec 30 17:00:00 h app no colon here",
		"Foo 30 17:00:00 h app: x",
		"Dec 32 17:00:00 h app: x",
		"Dec 30 25:00:00 h app: x",
		"Dec 30 17:00:00", // truncated
		"<999>Dec 30 17:00:00 h app: x",
		"<ab>Dec 30 17:00:00 h app: x",
		"<13Dec 30 17:00:00 h app: x",
		"2026-13-30T17:00:00Z h app: x",
		"2026-12-30 17:00:00 h app: x",
		"Dec 30 17:00:00 h app[pid]: x", // non-numeric pid text is pid-shaped below
	}
	// app[pid] is a valid shape (tag app, pid placeholder is
	// literal letters here, so it must reject); the rest all reject.
	for _, line := range bad {
		if _, ok := parseSyslogLine([]byte(line), parserWindowEnd); ok {
			t.Errorf("line %q accepted, want rejection", line)
		}
	}
}

func TestParserHostileBytesNoPanic(t *testing.T) {
	inputs := [][]byte{
		[]byte{0xff, 0xfe, '<', '1', '3', '>'},
		[]byte(strings.Repeat("<", 100)),
		[]byte("Dec 30 17:00:00 h app: " + strings.Repeat("é", 100)),
		{0},
		[]byte("<0>2026-12-30T17:00:00Z h t: m"),
	}
	for _, input := range inputs {
		parsed, ok := parseSyslogLine(input, parserWindowEnd)
		if ok && (parsed.level < levelDebug || parsed.level > levelCritical) {
			t.Errorf("input %q level %d out of range", input, parsed.level)
		}
	}
}
