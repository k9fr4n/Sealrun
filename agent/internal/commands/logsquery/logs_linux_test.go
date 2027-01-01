package logsquery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

func linuxTestBackend(t *testing.T) (*linuxBackend, string) {
	t.Helper()
	dir := t.TempDir()
	backend := newLinuxBackend()
	backend.root = dir
	return backend, dir
}

func writeLogFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func queryLinux(t *testing.T, b *linuxBackend, source string) backendResult {
	t.Helper()
	start := testNow.Add(-time.Hour)
	result, err := b.Query(context.Background(), source, start, testNow, levelDebug, true)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func hasUnavailable(result backendResult, reason datacontract.Reason) bool {
	for _, entry := range result.unavailable {
		if entry.Field == "items" && entry.Reason == reason {
			return true
		}
	}
	return false
}

const inWindowLine = "Dec 30 17:30:00 myhost sshd[42]: Failed password\n"

func TestLinuxFileMappingAndFallback(t *testing.T) {
	backend, dir := linuxTestBackend(t)
	// Only messages exists: system falls back to it.
	writeLogFile(t, dir, "messages", "Dec 30 17:30:00 myhost frommessages: hello\n")
	result := queryLinux(t, backend, "system")
	if len(result.entries) != 1 || result.entries[0].provider == nil || *result.entries[0].provider != "frommessages" {
		t.Fatalf("fallback entries = %+v unavailable=%+v", result.entries, result.unavailable)
	}
	// syslog preferred when both exist; application uses
	// the same pair in the same order.
	writeLogFile(t, dir, "syslog", "Dec 30 17:31:00 myhost fromsyslog: hello\n")
	result = queryLinux(t, backend, "system")
	if len(result.entries) != 1 || *result.entries[0].provider != "fromsyslog" {
		t.Fatalf("preferred entries = %+v", result.entries)
	}
	result = queryLinux(t, backend, "application")
	if len(result.entries) != 1 || *result.entries[0].provider != "fromsyslog" {
		t.Fatalf("application entries = %+v", result.entries)
	}
	// auth.log pair with the auth tag filter.
	writeLogFile(t, dir, "auth.log",
		"Dec 30 17:30:00 myhost sshd[1]: Accepted password\n"+
			"Dec 30 17:31:00 myhost cron[1]: noise job\n"+
			"Dec 30 17:32:00 myhost sudo[1]: command run\n")
	result = queryLinux(t, backend, "auth")
	if len(result.entries) != 2 {
		t.Fatalf("auth entries = %d, want 2 (sshd+sudo only): %+v", len(result.entries), result.entries)
	}
	result = queryLinux(t, backend, "security")
	if len(result.entries) != 3 {
		t.Fatalf("security entries = %d, want 3", len(result.entries))
	}
}

func TestLinuxNotFoundAndJournal(t *testing.T) {
	backend, _ := linuxTestBackend(t)
	result := queryLinux(t, backend, "system")
	if len(result.entries) != 0 || !hasUnavailable(result, datacontract.ReasonNotFound) {
		t.Fatalf("not-found result = %+v", result)
	}
	result = queryLinux(t, backend, "journal")
	if len(result.entries) != 0 || !hasUnavailable(result, datacontract.ReasonSourceUnavailable) || len(result.unavailable) != 1 {
		t.Fatalf("journal result = %+v", result)
	}
}

func TestLinuxSymlinkRules(t *testing.T) {
	backend, dir := linuxTestBackend(t)
	outside := t.TempDir()
	writeLogFile(t, outside, "evil.log", inWindowLine)
	writeLogFile(t, dir, "real.log", inWindowLine)
	// Symlink escape outside the root is refused.
	if err := os.Symlink(filepath.Join(outside, "evil.log"), filepath.Join(dir, "syslog")); err != nil {
		t.Fatal(err)
	}
	result := queryLinux(t, backend, "system")
	if len(result.entries) != 0 || !hasUnavailable(result, datacontract.ReasonSourceUnavailable) {
		t.Fatalf("escape result = %+v", result)
	}
	// Symlink to a regular file inside the root is read.
	if err := os.Remove(filepath.Join(dir, "syslog")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real.log"), filepath.Join(dir, "syslog")); err != nil {
		t.Fatal(err)
	}
	result = queryLinux(t, backend, "system")
	if len(result.entries) != 1 {
		t.Fatalf("inside-symlink entries = %d, want 1", len(result.entries))
	}
	// FIFO candidate is refused, never opened.
	if err := os.Remove(filepath.Join(dir, "syslog")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "syslog"), 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	result = queryLinux(t, backend, "system")
	if len(result.entries) != 0 || !hasUnavailable(result, datacontract.ReasonSourceUnavailable) {
		t.Fatalf("fifo result = %+v", result)
	}
	// Directory candidate is refused.
	if err := os.Remove(filepath.Join(dir, "syslog")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "syslog"), 0o700); err != nil {
		t.Fatal(err)
	}
	result = queryLinux(t, backend, "system")
	if len(result.entries) != 0 || !hasUnavailable(result, datacontract.ReasonSourceUnavailable) {
		t.Fatalf("dir result = %+v", result)
	}
}

func TestLinuxRotation(t *testing.T) {
	backend, dir := linuxTestBackend(t)
	// Current file covers only the tail of the window;
	// the .1 sibling holds the earlier in-window entry.
	writeLogFile(t, dir, "syslog", "Dec 30 17:59:00 myhost current: new\n")
	writeLogFile(t, dir, "syslog.1", "Dec 30 17:05:00 myhost rotated: old\n")
	writeLogFile(t, dir, "syslog.1.gz", "Dec 30 17:06:00 myhost gzipped: ignored\n")
	result := queryLinux(t, backend, "system")
	if len(result.entries) != 2 {
		t.Fatalf("rotation entries = %d, want 2: %+v unavailable=%+v", len(result.entries), result.entries, result.unavailable)
	}
	// When the current file already reaches the window
	// start, .1 is not needed (and its absence is fine).
	writeLogFile(t, dir, "syslog", "Dec 30 17:00:30 myhost current: new\n")
	if err := os.Remove(filepath.Join(dir, "syslog.1")); err != nil {
		t.Fatal(err)
	}
	result = queryLinux(t, backend, "system")
	if len(result.entries) != 1 || len(result.unavailable) != 0 {
		t.Fatalf("covered entries = %+v unavailable=%+v", result.entries, result.unavailable)
	}
}

func TestLinuxCapsAndInvalidLines(t *testing.T) {
	backend, dir := linuxTestBackend(t)
	longLine := "Dec 30 17:30:00 myhost app: " + strings.Repeat("x", 9000) + "\n"
	writeLogFile(t, dir, "syslog",
		"garbage line one\n"+
			"Dec 30 17:00:00 h app: badtime\n"+ // valid shape, ts == start is in-window... hour 17:00 = start, ok
			longLine+
			inWindowLine)
	result := queryLinux(t, backend, "system")
	if len(result.entries) != 2 {
		t.Fatalf("entries = %d, want 2 valid: %+v", len(result.entries), result.entries)
	}
	if !hasUnavailable(result, datacontract.ReasonInvalidSourceData) {
		t.Errorf("want invalid_source_data aggregate: %+v", result.unavailable)
	}
	if !hasUnavailable(result, datacontract.ReasonTruncated) {
		t.Errorf("want truncated for the oversized line: %+v", result.unavailable)
	}
	// Line-count cap: 200001 short lines.
	var b strings.Builder
	for i := 0; i < maxLines+1; i++ {
		b.WriteString(inWindowLine)
	}
	writeLogFile(t, dir, "syslog", b.String())
	result = queryLinux(t, backend, "system")
	if !hasUnavailable(result, datacontract.ReasonTruncated) {
		t.Errorf("want truncated at line cap: %+v", result.unavailable)
	}
	if len(result.entries) != maxLines {
		t.Errorf("entries at cap = %d, want %d", len(result.entries), maxLines)
	}
}

func TestLinuxTailCap(t *testing.T) {
	backend, dir := linuxTestBackend(t)
	path := filepath.Join(dir, "syslog")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse file just over the tail cap: one in-window
	// line at the very start (outside the tail) and one
	// near the end, with a newline terminating the
	// partial first fragment of the tail cut.
	if err := file.Truncate(tailBytes + 8192); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("Dec 30 17:05:00 h early: outside-tail\n"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("\n"), tailBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte(inWindowLine), tailBytes+1); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	result := queryLinux(t, backend, "system")
	if len(result.entries) != 1 {
		t.Fatalf("tail entries = %d, want 1 (end line only)", len(result.entries))
	}
	if !hasUnavailable(result, datacontract.ReasonTruncated) {
		t.Errorf("want truncated when tail cannot reach window start: %+v", result.unavailable)
	}
}

func TestLinuxPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 000 does not deny root")
	}
	backend, dir := linuxTestBackend(t)
	writeLogFile(t, dir, "auth.log", inWindowLine)
	if err := os.Chmod(filepath.Join(dir, "auth.log"), 0o000); err != nil {
		//nolint:gosec // test fixture
		t.Fatal(err)
	}
	result := queryLinux(t, backend, "security")
	if len(result.entries) != 0 || !hasUnavailable(result, datacontract.ReasonPermissionDenied) {
		t.Fatalf("permission result = %+v", result)
	}
}

func TestLinuxRotationRetrySeam(t *testing.T) {
	backend, dir := linuxTestBackend(t)
	writeLogFile(t, dir, "syslog", inWindowLine)
	realRead := backend.readOnce
	calls := 0
	backend.readOnce = func(path string) ([]byte, int64, readOutcome) {
		calls++
		if calls == 1 {
			return nil, 0, readInconsistent
		}
		return realRead(path)
	}
	result := queryLinux(t, backend, "system")
	if calls != 2 {
		t.Fatalf("readTail calls = %d, want 2 (one retry)", calls)
	}
	if len(result.entries) != 1 {
		t.Fatalf("entries after retry = %d, want 1", len(result.entries))
	}
	// Persistent inconsistency: discarded after the retry.
	calls = 0
	backend.readOnce = func(path string) ([]byte, int64, readOutcome) {
		calls++
		return nil, 0, readInconsistent
	}
	result = queryLinux(t, backend, "system")
	if calls != 2 {
		t.Fatalf("persistent calls = %d, want 2", calls)
	}
	if len(result.entries) != 0 || !hasUnavailable(result, datacontract.ReasonSourceUnavailable) {
		t.Fatalf("persistent inconsistency = %+v", result)
	}
}

func TestLinuxFutureBeyondSkewInvalid(t *testing.T) {
	backend, dir := linuxTestBackend(t)
	writeLogFile(t, dir, "syslog",
		"2026-12-30T18:02:00Z h future: within skew tolerated\n"+ // end 18:00, +2m ≤ 300s: excluded silently
			"2026-12-30T19:00:00Z h farfuture: beyond skew\n"+ // +1h > 300s: invalid source data
			inWindowLine)
	result := queryLinux(t, backend, "system")
	if len(result.entries) != 1 {
		t.Fatalf("entries = %d, want 1: %+v", len(result.entries), result.entries)
	}
	if !hasUnavailable(result, datacontract.ReasonInvalidSourceData) {
		t.Errorf("want invalid_source_data for far-future line: %+v", result.unavailable)
	}
}
