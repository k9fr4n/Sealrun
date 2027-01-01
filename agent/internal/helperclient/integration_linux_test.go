//go:build linux

package helperclient

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helper"
)

func applyIntegrationIdentities(t *testing.T, cfg *helper.Config, dir string) {
	t.Helper()
	euid := uint32(os.Geteuid())
	egid := uint32(os.Getegid())
	cfg.SocketPath = filepath.Join(dir, "run", "helper.sock")
	if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0o750); err != nil {
		t.Fatal(err)
	}
	cfg.AgentUID = euid
	cfg.AgentGID = egid
	cfg.SelfUID = euid + 999
	cfg.SelfUIDKnown = true
	cfg.SocketUID = int64(euid)
	cfg.SocketGID = int64(egid)
}

func dialIntegrationEndpoint(cfg helper.Config) (net.Conn, error) {
	return net.DialTimeout("unix", cfg.SocketPath, 3*time.Second)
}
