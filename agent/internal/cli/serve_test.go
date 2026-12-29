package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/config"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
	"github.com/k9fr4n/sealrun/agent/internal/transport"
)

// serveTestSeams builds seams around temp config/state dirs with a
// stubbed serveRun and an injectable signal channel.
func serveTestSeams(t *testing.T, configDir, stateDir string) (phase2Seams, *[]transport.ServeOptions) {
	t.Helper()
	calls := &[]transport.ServeOptions{}
	seams := testPhase2Seams(configDir, stateDir)
	seams.loadConfig = seamLoadConfig(stateDir)
	seams.serveRun = func(ctx context.Context, opts transport.ServeOptions) int {
		*calls = append(*calls, opts)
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
	if len(*calls) != 0 {
		t.Errorf("serveRun called %d times on --help, want 0", len(*calls))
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
	if len(*calls) != 0 {
		t.Errorf("serveRun called on usage errors, want never")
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
			if len(*calls) != 0 {
				t.Error("serveRun called after config refusal, want never (no network)")
			}
		})
	}
}

func TestServeWiringPassesConfigAndProvider(t *testing.T) {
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
		if len(*calls) >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(*calls) != 1 {
		t.Fatalf("serveRun calls = %d, want 1", len(*calls))
	}
	opts := (*calls)[0]
	if opts.Config.Server.URL == "" {
		t.Error("serveRun received a zero config")
	}
	if opts.Provider == nil {
		t.Fatal("serveRun received a nil provider")
	}
	if opts.Provider.CatalogueVersion() != 0 {
		t.Errorf("provider catalogue version = %d, want 0 (no accepted state yet)", opts.Provider.CatalogueVersion())
	}
	if c, r, f := opts.Provider.JobCounters(); c != 0 || r != 0 || f != 0 {
		t.Errorf("provider counters = %d/%d/%d, want zeroes (no jobs in this issue)", c, r, f)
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

func TestServeStatusProviderCatalogueVersion(t *testing.T) {
	stateDir := t.TempDir()
	provider := serveStatusProvider{stateDir: stateDir}
	if got := provider.CatalogueVersion(); got != 0 {
		t.Errorf("no state file: version = %d, want 0", got)
	}
	state := `{"last_accepted_version":7,"catalogue_sha256":"` + strings.Repeat("a", 64) +
		`","signer_key_id":"` + strings.Repeat("b", 64) +
		`","accepted_at":"2026-12-29T10:00:00Z"}` + "\n"
	if err := os.WriteFile(filepath.Join(stateDir, "catalogue-state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := provider.CatalogueVersion(); got != 7 {
		t.Errorf("valid state: version = %d, want 7", got)
	}
	// Corrupt state reports 0 (hint only; standalone run stays
	// fail-closed on the same file through its own loader).
	if err := os.WriteFile(filepath.Join(stateDir, "catalogue-state.json"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := provider.CatalogueVersion(); got != 0 {
		t.Errorf("corrupt state: version = %d, want 0", got)
	}
	// Unknown fields are rejected by the strict provider parse.
	state = `{"last_accepted_version":9,"catalogue_sha256":"` + strings.Repeat("a", 64) +
		`","signer_key_id":"` + strings.Repeat("b", 64) +
		`","accepted_at":"2026-12-29T10:00:00Z","extra":1}` + "\n"
	if err := os.WriteFile(filepath.Join(stateDir, "catalogue-state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := provider.CatalogueVersion(); got != 0 {
		t.Errorf("state with unknown field: version = %d, want 0", got)
	}
}
