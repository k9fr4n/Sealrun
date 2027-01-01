//go:build linux

package cli

import (
	"context"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// TestServeRealSignalOnLinux delivers a real SIGTERM to the test
// process while serve runs under the production signal wiring
// (signal.Notify). The handler intercepts the signal, so the test
// process survives; serve must cancel its loop and exit 0. On
// Windows the same cli logic is proven with an injected channel
// (see serve_test.go) because signalling one's own process is not
// portable there.
func TestServeRealSignalOnLinux(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	writePhase2Config(t, filepath.Join(configDir, "config.yaml"), phase2ConfigContent(stateDir))
	seams, _ := serveTestSeams(t, configDir, stateDir)
	// Production signal wiring (the seam default); serveRun is
	// stubbed to block until its context is cancelled.
	seams.serveSignals = realServeSignals
	seams.serveRun = func(ctx context.Context, opts transport.ServeOptions) int {
		<-ctx.Done()
		return 0
	}
	done := make(chan int, 1)
	go func() {
		_, _, code := runPhase2(t, []string{"serve", "--config", filepath.Join(configDir, "config.yaml")}, seams)
		done <- code
	}()
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to self: %v", err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit after real SIGTERM = %d, want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after real SIGTERM")
	}
}
