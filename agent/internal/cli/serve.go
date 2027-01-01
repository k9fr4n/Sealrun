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
// resolution, the catalogue sync factory and signal wiring:
// first signal cancels the loop context (the loop's grace bounds
// in-flight work), a second signal forces exit 1.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/winservice"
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

// catalogueSyncFactory builds the production catalogue sync loop
// from the serve dependencies transport.Serve assembled (client,
// audit log, config, resolved directories). The loop's snapshot
// holder supplies the heartbeat catalogue version, replacing the
// earlier heartbeat-only provider that re-read the state file.
func catalogueSyncFactory(deps transport.ServeDeps) (transport.CatalogueLoop, error) {
	return cataloguesync.New(deps)
}

// runServe wraps the serve body in the Windows service
// host (amendment F'): when the service control manager
// launched this process, SCM stop/shutdown cancels the body
// context through the same drain path a foreground signal
// uses, and readiness is reported at the honest startup
// point. When not SCM-launched the body runs in the
// foreground exactly as before, parented on an empty
// context.
func runServe(rest []string, stdout, stderr io.Writer, seams phase2Seams, register registerFunc) int {
	handled, code := winservice.Main("Sealrun", func(ctx context.Context, markRunning func()) int {
		return runServeBody(ctx, rest, stdout, stderr, seams, register, markRunning)
	})
	if handled {
		return code
	}
	return runServeBody(context.Background(), rest, stdout, stderr, seams, register, func() {})
}

func runServeBody(parentCtx context.Context, rest []string, stdout, stderr io.Writer, seams phase2Seams, register registerFunc, markRunning func()) int {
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

	// The catalogue, trust directory and policy live beside the
	// configuration file. With no explicit --config that is the
	// OS default config directory (the v0.1 pinned location,
	// unchanged); an explicitly named --config file (the form
	// the black-box e2e suite and operators staging a config
	// directory use) places its sibling files in that file's
	// directory instead of the host default.
	var configDir string
	if explicit {
		absPath, aerr := filepath.Abs(configPath)
		if aerr != nil {
			return serveRefusal(stderr, aerr, rejection.CodeConfigInvalid,
				"config is invalid: default config path cannot be determined")
		}
		configDir = filepath.Dir(absPath)
	} else {
		resolved, derr := seams.defaultConfigDir()
		if derr != nil || resolved == "" {
			return serveRefusal(stderr, derr, rejection.CodeConfigInvalid,
				"config is invalid: default config path cannot be determined")
		}
		configDir = resolved
	}

	// Managed-mode preflight (lock, store validation, crash
	// recovery) runs before transport.Serve opens anything or
	// fetches, so recovery completes before the first heartbeat
	// or poll and startup refusals carry their pinned codes and
	// exit codes. When identity/enrolment material is absent
	// preflight is skipped and Serve's own refusal applies.
	pre, preExit, preRefused := runManagedPreflight(cfg, configDir, seams, stderr)
	if preRefused {
		return preExit
	}
	if pre != nil {
		defer func() { pre.lock.Release() }()
	}

	factory := catalogueSyncFactory
	if pre != nil {
		captured := pre
		factory = func(deps transport.ServeDeps) (transport.CatalogueLoop, error) {
			return buildManagedLoop(deps, captured, register)
		}
	}
	clearRotationHooks()
	defer clearRotationHooks()
	opts := transport.ServeOptions{
		Config:           cfg,
		ConfigDir:        configDir,
		CatalogueFactory: factory,
		Stderr:           stderr,
		// Issue #44: renewal due-check before any heartbeat
		// and trust-bundle hint trigger, routed to the
		// rotation loops published by the managed factory.
		BeforeHeartbeat:    rotationBeforeHeartbeat,
		OnTrustBundleHints: rotationBundleHints,
		OnRevocationHints:  rotationRevocationHints,
		OnUpdateHint:       rotationUpdateHint,
		OnHeartbeatSuccess: rotationHeartbeatSuccess,
		OnEventsV1:         rotationEventsOptIn,
		OnOperationsV1:     rotationOperationsOptIn,
		SerialRevoked:      revocationSerialFn,
		RevocationRevoked:  revocationRevokedFn,
		// Startup succeeded inside Serve: report the service
		// running (no-op in the foreground) and emit the
		// started event (1000).
		OnReady: func() {
			markRunning()
			winservice.LogEvent("Sealrun", 1000, winservice.EventInfo, "started")
		},
	}

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	sigCh, stop := seams.serveSignals()
	defer stop()

	// finish emits the terminal lifecycle event: 1001 on a
	// clean stop; refusals (3) already emitted 1002 at their
	// refusal site; anything else is degraded (1003).
	finish := func(code int) int {
		if updateWatchdogTerminal.Load() {
			// Helper-health watchdog deadline (amendment D):
			// exit 1 so supervisor failure hooks run the
			// retained helper rollback.
			code = 1
		} else if revocationTerminal.Load() || auditChainTerminal.Load() {
			// Own-certificate terminal state (issue #45) or
			// a mid-run audit-chain break (phase 3):
			// serve exits 3 whatever the loops returned.
			code = 3
		}
		switch code {
		case 0:
			winservice.LogEvent("Sealrun", 1001, winservice.EventInfo, "stopped")
		case 3:
		default:
			winservice.LogEvent("Sealrun", 1003, winservice.EventWarning, "degraded")
		}
		return code
	}

	done := make(chan int, 1)
	go func() { done <- seams.serveRun(ctx, opts) }()
	select {
	case code := <-done:
		return finish(code)
	case <-sigCh:
		// First signal: cancel the loop context. The loop
		// bounds in-flight work by its grace period and exits
		// 0; a second signal forces exit 1 immediately.
		cancel()
		select {
		case code := <-done:
			return finish(code)
		case <-sigCh:
			return finish(1)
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
	// Event Log 1002 (fail-closed refusal) with the reason
	// code as the only insertion string.
	winservice.LogEvent("Sealrun", 1002, winservice.EventError, code)
	return 3
}
