// fixtureproc is a long-running lab fixture process for the
// phase 4C process.terminate proofs (issue #75, test-only):
// never shipped in any product package.
//
// It prints one ready JSON line {pid, exe_name, started_at}
// to stdout (started_at is this process's creation time —
// Windows GetProcessTimes, Linux /proc starttime+btime — as
// RFC3339 UTC second precision, the exact 20-character shape
// process.terminate binds; see started_*.go), optionally
// writes the same line to -ready-file, then blocks:
//
//   - graceful signal (Linux SIGTERM/SIGINT; Windows console
//     CTRL_CLOSE/CTRL_LOGOFF/CTRL_SHUTDOWN/CTRL_BREAK via a
//     SetConsoleCtrlHandler callback): writes the receipt
//     file (-receipt) and exits 0.
//     -mode exit-after=<duration> (e.g. exit-after=250ms):
//     exits 0 on its own after the duration (PID-reuse
//     adjacent fixtures: start, wait for exit, start again).
//
// Honest Windows note (verified in agent/internal/helper
// backend_terminate_windows.go): the helper's graceful
// mechanism posts WM_CLOSE to top-level windows; a console
// fixtureproc has no top-level window, so the helper reports
// graceful unavailable and (when force is authorised and
// allowlisted) escalates to TerminateProcess. The console
// handler here proves the OS session-end grace path
// separately; P-16 Windows graceful evidence must say which
// mechanism actually fired.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// readyLine is the single stdout line printed at startup.
type readyLine struct {
	PID       int    `json:"pid"`
	ExeName   string `json:"exe_name"`
	StartedAt string `json:"started_at"`
}

// receiptFile is the single JSON object written on exit.
type receiptFile struct {
	PID    int    `json:"pid"`
	Signal string `json:"signal,omitempty"`
	Action string `json:"action"`
	At     string `json:"at"`
}

// parseFixtureMode parses -mode: "" (block until signal) or
// "exit-after=<duration>".
func parseFixtureMode(mode string) (time.Duration, error) {
	if mode == "" {
		return 0, nil
	}
	rest, found := strings.CutPrefix(mode, "exit-after=")
	if !found {
		return 0, fmt.Errorf("mode %q is not exit-after=<duration>", mode)
	}
	d, err := time.ParseDuration(rest)
	if err != nil {
		return 0, fmt.Errorf("mode %q: %w", mode, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("mode %q: negative duration", mode)
	}
	return d, nil
}

func writeReceiptFile(path string, rec receiptFile) error {
	if path == "" {
		return nil
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func main() {
	receiptPath := flag.String("receipt", "", "receipt file written on graceful exit / exit-after")
	readyFile := flag.String("ready-file", "", "also write the ready JSON line to this file")
	mode := flag.String("mode", "", "exit-after=<duration> to exit on its own (empty = block until signal)")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: fixtureproc [-receipt FILE] [-ready-file FILE] [-mode exit-after=250ms]")
		os.Exit(2)
	}
	exitAfter, err := parseFixtureMode(*mode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fixtureproc: %v\n", err)
		os.Exit(2)
	}
	// Register signal handlers BEFORE printing the ready
	// line/file (S-NEW2 nit): a supervisor that signals the
	// moment it reads readiness must not race handler
	// registration.
	sigCh := platformSignals()
	ready := readyLine{
		PID:       os.Getpid(),
		ExeName:   filepath.Base(os.Args[0]),
		StartedAt: processStartedAt().UTC().Truncate(time.Second).Format(time.RFC3339),
	}
	raw, err := json.Marshal(ready)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fixtureproc: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(raw))
	if *readyFile != "" {
		if err := os.WriteFile(*readyFile, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "fixtureproc: ready file: %v\n", err)
			os.Exit(1)
		}
	}
	var timer <-chan time.Time
	if exitAfter > 0 {
		timer = time.After(exitAfter)
	}
	now := func() string { return time.Now().UTC().Truncate(time.Second).Format(time.RFC3339) }
	// Keep-alive loop: on Windows sigCh is fed by a
	// SetConsoleCtrlHandler OS callback — not a Go goroutine
	// and not a registered signal source — so a bare select
	// on {sigCh, timer} (timer nil without -mode) has no
	// runtime-visible wakeup and Go's deadlock detector
	// fires. The hourly ticker is runtime-visible; its case
	// does nothing and the loop continues.
	keepAlive := time.NewTicker(time.Hour)
	defer keepAlive.Stop()
	for {
		select {
		case sig := <-sigCh:
			if err := writeReceiptFile(*receiptPath, receiptFile{
				PID: os.Getpid(), Signal: sig, Action: "graceful", At: now(),
			}); err != nil {
				fmt.Fprintf(os.Stderr, "fixtureproc: writing receipt: %v\n", err)
			}
			os.Exit(0)
		case <-timer:
			if err := writeReceiptFile(*receiptPath, receiptFile{
				PID: os.Getpid(), Action: "exit_after", At: now(),
			}); err != nil {
				fmt.Fprintf(os.Stderr, "fixtureproc: writing receipt: %v\n", err)
			}
			os.Exit(0)
		case <-keepAlive.C:
		}
	}
}
