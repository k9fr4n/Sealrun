package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseFixtureMode(t *testing.T) {
	if d, err := parseFixtureMode(""); err != nil || d != 0 {
		t.Fatalf("empty mode = %v, %v", d, err)
	}
	if d, err := parseFixtureMode("exit-after=250ms"); err != nil || d != 250*time.Millisecond {
		t.Fatalf("exit-after = %v, %v", d, err)
	}
	for _, bad := range []string{"exit-after", "exit-after=-1s", "sleep=1s", "exit-after=xyz"} {
		if _, err := parseFixtureMode(bad); err == nil {
			t.Fatalf("mode %q accepted", bad)
		}
	}
}

// S-NEW2: started_at derives from the process creation time
// and keeps the exact 20-char RFC3339 UTC seconds shape.
func TestProcessStartedAtShape(t *testing.T) {
	before := time.Now().Add(-5 * time.Second)
	got := processStartedAt()
	s := got.UTC().Truncate(time.Second).Format(time.RFC3339)
	if len(s) != 20 {
		t.Fatalf("started_at %q length = %d, want 20", s, len(s))
	}
	if _, err := time.Parse(time.RFC3339, s); err != nil {
		t.Fatalf("started_at %q does not parse: %v", s, err)
	}
	if got.Before(before) || got.After(time.Now().Add(5*time.Second)) {
		t.Fatalf("processStartedAt = %v, want near test-process start", got)
	}
}

func TestWriteReceiptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "receipt.json")
	rec := receiptFile{PID: 4242, Signal: "SIGTERM", Action: "graceful", At: "2027-01-02T10:00:00Z"}
	if err := writeReceiptFile(path, rec); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got receiptFile
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got != rec {
		t.Fatalf("receipt = %+v, want %+v", got, rec)
	}
	if err := writeReceiptFile("", rec); err != nil {
		t.Fatalf("empty receipt path: %v", err)
	}
}
