package logsquery

import (
	"strings"
	"testing"
	"time"
)

func TestBuildXPathByteExact(t *testing.T) {
	start := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	cases := []struct {
		source string
		level  int
		want   string
	}{
		{"system", levelWarning, `*[System[(Level>=1 and Level<=3) and TimeCreated[@SystemTime>='2026-12-30T17:00:00Z' and @SystemTime<'2026-12-30T18:00:00Z']]]`},
		{"system", levelDebug, `*[System[((Level>=1 and Level<=5) or Level=0) and TimeCreated[@SystemTime>='2026-12-30T17:00:00Z' and @SystemTime<'2026-12-30T18:00:00Z']]]`},
		{"system", levelInfo, `*[System[((Level>=1 and Level<=4) or Level=0) and TimeCreated[@SystemTime>='2026-12-30T17:00:00Z' and @SystemTime<'2026-12-30T18:00:00Z']]]`},
		{"security", levelCritical, `*[System[(Level>=1 and Level<=1) and TimeCreated[@SystemTime>='2026-12-30T17:00:00Z' and @SystemTime<'2026-12-30T18:00:00Z']]]`},
		{"application", levelError, `*[System[(Level>=1 and Level<=2) and TimeCreated[@SystemTime>='2026-12-30T17:00:00Z' and @SystemTime<'2026-12-30T18:00:00Z']]]`},
		{"auth", levelWarning, `*[System[(Level>=1 and Level<=3) and TimeCreated[@SystemTime>='2026-12-30T17:00:00Z' and @SystemTime<'2026-12-30T18:00:00Z'] and (EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4648 or EventID=4672 or EventID=4776 or EventID=4778 or EventID=4779)]]`},
	}
	for _, tc := range cases {
		got, ok := buildXPath(tc.source, tc.level, start, end)
		if !ok {
			t.Errorf("%s/%d: not ok", tc.source, tc.level)
			continue
		}
		if got != tc.want {
			t.Errorf("%s/%d:\n got %s\nwant %s", tc.source, tc.level, got, tc.want)
		}
	}
	if _, ok := buildXPath("journal", levelInfo, start, end); ok {
		t.Errorf("journal built an XPath, want refusal (no Windows journal backend)")
	}
	if _, ok := buildXPath("system", 99, start, end); ok {
		t.Errorf("level 99 built an XPath")
	}
	if _, ok := buildXPath("evil", levelInfo, start, end); ok {
		t.Errorf("unknown source built an XPath")
	}
}

func TestBuildXPathInvariants(t *testing.T) {
	start := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	for _, source := range []string{"system", "security", "application", "auth"} {
		for level := levelDebug; level <= levelCritical; level++ {
			got, ok := buildXPath(source, level, start, end)
			if !ok {
				t.Fatalf("%s/%d refused", source, level)
			}
			if !strings.HasPrefix(got, "*[System[") || !strings.HasSuffix(got, "]]") {
				t.Errorf("%s/%d shape = %q", source, level, got)
			}
			if strings.Contains(got, source) && source != "auth" {
				// The source enum never appears verbatim:
				// only the compiled predicate and window do.
				if !strings.Contains(got, "TimeCreated") {
					t.Errorf("%s/%d missing TimeCreated", source, level)
				}
			}
			again, _ := buildXPath(source, level, start, end)
			if again != got {
				t.Errorf("%s/%d not deterministic", source, level)
			}
		}
	}
}

func TestWindowsLevelMapping(t *testing.T) {
	cases := map[int]int{
		0: levelInfo, 1: levelCritical, 2: levelError, 3: levelWarning,
		4: levelInfo, 5: levelDebug, 6: levelInfo, 255: levelInfo, -1: levelInfo,
	}
	for in, want := range cases {
		if got := levelRankFromWindows(in); got != want {
			t.Errorf("levelRankFromWindows(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestWindowsChannelMapping(t *testing.T) {
	cases := map[string]string{
		"system": "System", "security": "Security",
		"application": "Application", "auth": "Security",
	}
	for source, want := range cases {
		got, ok := windowsChannelFor(source)
		if !ok || got != want {
			t.Errorf("windowsChannelFor(%q) = %q,%v want %q,true", source, got, ok, want)
		}
	}
	if _, ok := windowsChannelFor("journal"); ok {
		t.Errorf("journal mapped to a channel")
	}
	if _, ok := windowsChannelFor("evil"); ok {
		t.Errorf("unknown source mapped to a channel")
	}
}
