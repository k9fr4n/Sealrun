//go:build windows

package systeminfo

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
)

func TestHostIntegrationWindows(t *testing.T) {
	raw, err := New().Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	data, ok := raw.(Data)
	if !ok {
		t.Fatalf("data type %T, want Data", raw)
	}
	hostname, _ := os.Hostname()
	if data.Hostname == "" || data.Hostname != hostname {
		t.Errorf("hostname = %q, want %q", data.Hostname, hostname)
	}
	if data.OS != runtime.GOOS {
		t.Errorf("os = %q, want %q", data.OS, runtime.GOOS)
	}
	if data.Arch != runtime.GOARCH {
		t.Errorf("arch = %q, want %q", data.Arch, runtime.GOARCH)
	}
	if data.AgentVersion != buildinfo.Version {
		t.Errorf("agent_version = %q, want %q", data.AgentVersion, buildinfo.Version)
	}
	if data.OSVersion == "" {
		t.Error("os_version empty on host")
	}
	if data.KernelVersion == "" {
		t.Error("kernel_version empty on host")
	}
	if data.UptimeSeconds < 0 {
		t.Errorf("uptime_seconds = %d", data.UptimeSeconds)
	}
	boot, err := time.Parse(time.RFC3339, data.BootTime)
	if err != nil {
		t.Fatalf("boot_time %q does not parse: %v", data.BootTime, err)
	}
	if data.BootTime == zeroTimeString {
		t.Error("boot_time is the zero time on host")
	}
	if boot.After(time.Now().Add(5 * time.Minute)) {
		t.Errorf("boot_time %v is in the future beyond skew", boot)
	}
}
