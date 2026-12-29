// The serve CLI form: sealrun serve [--config PATH].
//
// Foreground only: no daemonising, no PID file, nothing installed.
// --config is the only flag. Help exits 0 reading no files; usage
// errors exit 2. Startup refusals (config, identity, audit) are
// reported as one stderr line with the stable reason code and exit
// 3; stdout stays empty in serve mode — the one-object-on-stdout
// rule belongs to run and its phase-2 siblings, and serve must not
// pollute stdout either. The process loop itself lives in the
// transport package (Serve); this file owns flag parsing, config
// resolution, the production StatusProvider and signal wiring:
// first signal cancels the loop context (the loop's grace bounds
// in-flight work), a second signal forces exit 1.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
	"github.com/k9fr4n/sealrun/agent/internal/transport"
)

// serveRunner runs the transport serve sequence under a shutdown
// context and returns the process exit code. Production wiring is
// transport.Serve; tests substitute a stub.
type serveRunner func(ctx context.Context, opts transport.ServeOptions) int

// signalSource returns the OS signal channel and its stop
// function. Production wiring registers os.Interrupt and SIGTERM
// (Linux SIGINT/SIGTERM; Windows console Interrupt/SIGTERM —
// Windows service control handling is phase-3 packaging). Tests
// inject a channel they feed directly.
type signalSource func() (<-chan os.Signal, func())

func defaultServeRun(ctx context.Context, opts transport.ServeOptions) int {
	return transport.Serve(ctx, opts)
}

func realServeSignals() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	return ch, func() { signal.Stop(ch) }
}

// serveStatusProvider is the production heartbeat StatusProvider
// for this issue: the anti-rollback state's last accepted
// catalogue version (or 0 when no state has been accepted yet or
// the state cannot be read — it is a server hint only, never an
// authorisation input; standalone run keeps its own fail-closed
// state handling) and zero job counters (no network jobs run in
// this issue; later issues supply real counters).
type serveStatusProvider struct {
	stateDir string
}

func (p serveStatusProvider) CatalogueVersion() uint64 {
	version, err := acceptedCatalogueVersion(p.stateDir)
	if err != nil {
		return 0
	}
	return version
}

func (p serveStatusProvider) JobCounters() (completed, rejected, failed uint64) {
	return 0, 0, 0
}

// acceptedCatalogueVersion strictly reads the last accepted
// version from <stateDir>/catalogue-state.json (the v0.1
// anti-rollback state shape). Any defect is an error; the caller
// reports 0, honestly, as a hint.
func acceptedCatalogueVersion(stateDir string) (uint64, error) {
	path := filepath.Join(stateDir, paths.CatalogueStateFileName)
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, (4<<10)+1))
	if err != nil || len(data) > 4<<10 {
		return 0, errors.New("catalogue state is invalid")
	}
	var state struct {
		LastAcceptedVersion uint64 `json:"last_accepted_version"`
		CatalogueSHA256     string `json:"catalogue_sha256"`
		SignerKeyID         string `json:"signer_key_id"`
		AcceptedAt          string `json:"accepted_at"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		return 0, errors.New("catalogue state is invalid")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return 0, errors.New("catalogue state is invalid")
	}
	if state.LastAcceptedVersion == 0 ||
		!isLowerHex64(state.CatalogueSHA256) || !isLowerHex64(state.SignerKeyID) {
		return 0, errors.New("catalogue state is invalid")
	}
	if _, err := time.Parse(time.RFC3339Nano, state.AcceptedAt); err != nil {
		return 0, errors.New("catalogue state is invalid")
	}
	return state.LastAcceptedVersion, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

func runServe(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parsePhase2Flags(rest, map[string]bool{"config": true}, stderr)
	if !ok {
		return code
	}
	configPath, explicit := values["config"]
	if !explicit {
		p, err := seams.defaultConfigFile()
		if err != nil {
			return serveRefusal(stderr, err, rejection.CodeConfigInvalid,
				"config is invalid: default config path cannot be determined")
		}
		configPath = p
	}
	cfg, err := seams.loadConfig(configPath)
	if err != nil {
		return serveRefusal(stderr, err, rejection.CodeConfigInvalid, "config is invalid")
	}

	opts := transport.ServeOptions{
		Config:   cfg,
		Provider: serveStatusProvider{stateDir: cfg.Paths.StateDir},
		Stderr:   stderr,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh, stop := seams.serveSignals()
	defer stop()

	done := make(chan int, 1)
	go func() { done <- seams.serveRun(ctx, opts) }()
	select {
	case code := <-done:
		return code
	case <-sigCh:
		// First signal: cancel the loop context. The loop
		// bounds in-flight work by its grace period and exits
		// 0; a second signal forces exit 1 immediately.
		cancel()
		select {
		case code := <-done:
			return code
		case <-sigCh:
			return 1
		}
	}
}

// serveRefusal reports a startup refusal (before the audit log is
// open) as one stderr line with its stable reason code and
// returns exit 3. Nothing is written to stdout.
func serveRefusal(stderr io.Writer, err error, fallbackCode, fallbackMessage string) int {
	code := fallbackCode
	message := fallbackMessage
	var rej *rejection.Error
	if errors.As(err, &rej) && rej != nil {
		if rej.Code != "" {
			code = rej.Code
		}
		if rej.Message != "" {
			message = rej.Message
		}
	}
	// Messages name the rule only; they never carry file content.
	message = strings.TrimSpace(message)
	fmt.Fprintf(stderr, "sealrun serve: %s: %s\n", code, message)
	return 3
}
