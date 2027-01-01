package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// serveCallLog records stubbed serveRun invocations. runServe
// invokes serveRun from its own goroutine (the signal select
// needs it), so every access is mutex-guarded: a plain shared
// slice raced between that goroutine and the test goroutine
// (found by the coordinator's external -race proof; production
// wiring itself passes opts synchronously before the goroutine
// starts and is race-free).
type serveCallLog struct {
	mu    sync.Mutex
	calls []transport.ServeOptions
}

func (l *serveCallLog) record(opts transport.ServeOptions) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, opts)
}

func (l *serveCallLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.calls)
}

func (l *serveCallLog) snapshot() []transport.ServeOptions {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]transport.ServeOptions(nil), l.calls...)
}

// serveTestSeams builds seams around temp config/state dirs with a
// stubbed serveRun and an injectable signal channel.
func serveTestSeams(t *testing.T, configDir, stateDir string) (phase2Seams, *serveCallLog) {
	t.Helper()
	calls := &serveCallLog{}
	seams := testPhase2Seams(configDir, stateDir)
	seams.loadConfig = seamLoadConfig(stateDir)
	seams.serveRun = func(ctx context.Context, opts transport.ServeOptions) int {
		calls.record(opts)
		<-ctx.Done()
		return 0
	}
	seams.serveSignals = func() (<-chan os.Signal, func()) {
		return make(chan os.Signal, 2), func() {}
	}
	return seams, calls
}

func TestServeHelpAndUsage(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	seams, calls := serveTestSeams(t, configDir, stateDir)

	// --help prints usage, exit 0, reads nothing (serveRun never
	// called, no config consulted).
	stdout, stderr, code := runPhase2(t, []string{"serve", "--help"}, seams)
	if code != 0 {
		t.Fatalf("--help exit = %d, want 0 (stderr %q)", code, stderr)
	}
	if stdout != usageText {
		t.Errorf("--help stdout is not the usage text")
	}
	if stderr != "" {
		t.Errorf("--help stderr = %q, want empty", stderr)
	}
	if n := calls.count(); n != 0 {
		t.Errorf("serveRun called %d times on --help, want 0", n)
	}

	// Usage errors: unknown flag, extra positional, missing and
	// duplicated flag values all exit 2 with nothing on stdout.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"unknown flag", []string{"serve", "--bogus", "x"}},
		{"extra positional", []string{"serve", "extra"}},
		{"missing flag value", []string{"serve", "--config"}},
		{"duplicated flag", []string{"serve", "--config", "a", "--config", "b"}},
		{"state-dir is not a serve flag", []string{"serve", "--state-dir", stateDir}},
		{"help with extra", []string{"serve", "--help", "extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, code := runPhase2(t, tc.args, seams)
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stderr %q)", code, stderr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on usage error", stdout)
			}
			if !strings.Contains(stderr, usageText) {
				t.Errorf("stderr does not carry the usage text")
			}
		})
	}
	if n := calls.count(); n != 0 {
		t.Errorf("serveRun called on usage errors (%d times), want never", n)
	}
}

func TestServeConfigRefusals(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	for _, tc := range []struct {
		name string
		err  error
		code string
	}{
		{"missing config file", rejection.New(rejection.CodeConfigMissing, "config file is missing"), rejection.CodeConfigMissing},
		{"invalid config file", rejection.New(rejection.CodeConfigInvalid, "config is invalid: server.url is invalid"), rejection.CodeConfigInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seams, calls := serveTestSeams(t, configDir, stateDir)
			seams.loadConfig = func(string) (config.Config, error) { return config.Config{}, tc.err }
			stdout, stderr, code := runPhase2(t, []string{"serve", "--config", filepath.Join(configDir, "config.yaml")}, seams)
			if code != 3 {
				t.Fatalf("exit = %d, want 3", code)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty (serve never writes stdout)", stdout)
			}
			if !strings.Contains(stderr, tc.code) {
				t.Errorf("stderr %q lacks reason code %q", stderr, tc.code)
			}
			if n := calls.count(); n != 0 {
				t.Errorf("serveRun called after config refusal (%d times), want never (no network)", n)
			}
		})
	}
}

func TestServeWiringPassesConfigAndCatalogueFactory(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	writePhase2Config(t, filepath.Join(configDir, "config.yaml"), phase2ConfigContent(stateDir))
	seams, calls := serveTestSeams(t, configDir, stateDir)
	sigCh := make(chan os.Signal, 2)
	seams.serveSignals = func() (<-chan os.Signal, func()) { return sigCh, func() {} }

	done := make(chan int, 1)
	go func() {
		stdout, _, code := runPhase2(t, []string{"serve", "--config", filepath.Join(configDir, "config.yaml")}, seams)
		_ = stdout
		done <- code
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if calls.count() >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := calls.count(); n != 1 {
		t.Fatalf("serveRun calls = %d, want 1", n)
	}
	opts := calls.snapshot()[0]
	if opts.Config.Server.URL == "" {
		t.Error("serveRun received a zero config")
	}
	if opts.ConfigDir != configDir {
		t.Errorf("serveRun config dir = %q, want the resolved default %q", opts.ConfigDir, configDir)
	}
	if opts.CatalogueFactory == nil {
		t.Fatal("serveRun received a nil catalogue factory, want the production sync wiring")
	}
	if opts.Provider != nil {
		t.Errorf("serveRun provider = %T, want nil (the sync holder supplies the version)", opts.Provider)
	}
	sigCh <- os.Interrupt
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit after signal = %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after signal")
	}
}

func TestServeSignalGracefulAndSecondSignalForcesExit1(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	writePhase2Config(t, filepath.Join(configDir, "config.yaml"), phase2ConfigContent(stateDir))

	t.Run("first signal exits 0 via loop cancellation", func(t *testing.T) {
		seams, _ := serveTestSeams(t, configDir, stateDir)
		sigCh := make(chan os.Signal, 2)
		seams.serveSignals = func() (<-chan os.Signal, func()) { return sigCh, func() {} }
		seams.serveRun = func(ctx context.Context, opts transport.ServeOptions) int {
			<-ctx.Done()
			return 0
		}
		done := make(chan int, 1)
		go func() {
			_, _, code := runPhase2(t, []string{"serve", "--config", filepath.Join(configDir, "config.yaml")}, seams)
			done <- code
		}()
		time.Sleep(50 * time.Millisecond)
		sigCh <- os.Interrupt
		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("exit = %d, want 0", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("serve did not return after first signal")
		}
	})

	t.Run("second signal during grace forces exit 1", func(t *testing.T) {
		seams, _ := serveTestSeams(t, configDir, stateDir)
		sigCh := make(chan os.Signal, 2)
		seams.serveSignals = func() (<-chan os.Signal, func()) { return sigCh, func() {} }
		release := make(chan struct{})
		defer close(release)
		seams.serveRun = func(ctx context.Context, opts transport.ServeOptions) int {
			<-release // stuck loop ignoring cancellation
			return 0
		}
		done := make(chan int, 1)
		go func() {
			_, _, code := runPhase2(t, []string{"serve", "--config", filepath.Join(configDir, "config.yaml")}, seams)
			done <- code
		}()
		time.Sleep(50 * time.Millisecond)
		sigCh <- os.Interrupt
		time.Sleep(50 * time.Millisecond)
		sigCh <- os.Interrupt
		select {
		case code := <-done:
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (second signal)", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("serve did not return after second signal")
		}
	})
}
