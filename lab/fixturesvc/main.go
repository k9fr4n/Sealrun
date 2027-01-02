// fixturesvc is the lab fixture service for the phase 4C
// installed-system proofs (issue #75, test-only): a minimal
// real service the packaged agent/helper can start, stop and
// restart via SCM (Windows) or systemd (Linux). It is never
// shipped in any product package.
//
// Windows: hand-rolled SCM hosting via stdlib syscall lazy
// advapi32 bindings (the agent/internal/winservice pattern,
// transcribed — lab code cannot import agent/internal):
// StartServiceCtrlDispatcherW, RegisterServiceCtrlHandlerExW
// and SetServiceStatus. Accepts STOP and SHUTDOWN; every
// transition appends a JSON receipt line {state, at, pid,
// service_name} to the state file. Run outside SCM it falls
// back to a foreground loop with the same receipts.
//
// Linux: foreground loop writing the same receipts and
// sleeping until SIGTERM/SIGINT — the shape a systemd unit
// fixture (Type=simple) drives.
//
// Flags: -name service name (default SealrunLabSvc; on
// Windows this is the SCM service key name — set the display
// name at create time), -state receipt file (default:
// $SEALRUN_LAB_STATE, else ./fixturesvc-state.jsonl).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// receipt is one transition line in the state file.
type receipt struct {
	State       string `json:"state"`
	At          string `json:"at"`
	PID         int    `json:"pid"`
	ServiceName string `json:"service_name"`
}

func writeReceipt(path, state, serviceName string) error {
	line, err := json.Marshal(receipt{
		State:       state,
		At:          time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
		PID:         os.Getpid(),
		ServiceName: serviceName,
	})
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// logReceipt writes one receipt and logs any failure to
// stderr (receipt errors are never swallowed silently: the
// state file is the evidence surface for P-12).
func logReceipt(path, state, serviceName string) {
	if err := writeReceipt(path, state, serviceName); err != nil {
		fmt.Fprintf(os.Stderr, "fixturesvc: writing %s receipt to %s: %v\n", state, path, err)
	}
}

func resolveStatePath(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if env := os.Getenv("SEALRUN_LAB_STATE"); env != "" {
		return env
	}
	return "fixturesvc-state.jsonl"
}

func main() {
	name := flag.String("name", "SealrunLabSvc", "service name (SCM key name on Windows)")
	state := flag.String("state", "", "receipt JSONL file (default $SEALRUN_LAB_STATE or ./fixturesvc-state.jsonl)")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: fixturesvc [-name NAME] [-state FILE]")
		os.Exit(2)
	}
	os.Exit(runPlatform(*name, resolveStatePath(*state)))
}
