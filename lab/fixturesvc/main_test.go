package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteReceiptAppendsJSONLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.jsonl")
	if err := writeReceipt(path, "start_pending", "SealrunLabSvc"); err != nil {
		t.Fatal(err)
	}
	if err := writeReceipt(path, "running", "SealrunLabSvc"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("receipt lines = %d, want 2:\n%s", len(lines), data)
	}
	var first receipt
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.State != "start_pending" || first.PID != os.Getpid() ||
		first.ServiceName != "SealrunLabSvc" || !strings.HasSuffix(first.At, "Z") {
		t.Fatalf("first receipt wrong: %+v", first)
	}
	var second receipt
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if second.State != "running" {
		t.Fatalf("second receipt = %+v, want running", second)
	}
}

func TestResolveStatePath(t *testing.T) {
	if got := resolveStatePath("/tmp/x.jsonl"); got != "/tmp/x.jsonl" {
		t.Fatalf("flag path = %q", got)
	}
	t.Setenv("SEALRUN_LAB_STATE", "/tmp/env.jsonl")
	if got := resolveStatePath(""); got != "/tmp/env.jsonl" {
		t.Fatalf("env path = %q", got)
	}
}
