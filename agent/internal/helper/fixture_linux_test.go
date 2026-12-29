//go:build linux

package helper

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// applyPlatformIdentities (Linux): the test process plays the
// agent peer on the real Unix socket. correctPeer sets the
// expected agent uid to this process's real euid (proved by
// SO_PEERCRED over the real socket); the self-identity seam
// reports a different uid, simulating the separate helper
// process — the CI honesty note in the PR body covers this
// seam. Wrong-peer cases pass correctPeer=false.
func applyPlatformIdentities(t *testing.T, cfg *Config, dir string, correctPeer bool) {
	t.Helper()
	euid := uint32(os.Geteuid())
	egid := uint32(os.Getegid())
	cfg.SocketPath = filepath.Join(dir, "run", "helper.sock")
	if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if correctPeer {
		cfg.AgentUID = euid
	} else {
		cfg.AgentUID = euid + 777
	}
	cfg.AgentGID = egid
	cfg.SelfUID = euid + 999
	cfg.SelfUIDKnown = true
	cfg.SocketUID = int64(euid)
	cfg.SocketGID = int64(egid)
}

// dialHelper opens a raw connection to the test endpoint.
func dialHelper(t *testing.T, cfg Config) net.Conn {
	t.Helper()
	conn, err := dialHelperErr(cfg)
	if err != nil {
		t.Fatalf("dial helper: %v", err)
	}
	return conn
}

// dialHelperErr is dialHelper without test failure, for dialling
// from helper goroutines.
func dialHelperErr(cfg Config) (net.Conn, error) {
	return net.DialTimeout("unix", cfg.SocketPath, 3*time.Second)
}

// endpointExists reports whether the Linux socket file exists.
func endpointExists(cfg Config) bool {
	_, err := os.Lstat(cfg.SocketPath)
	return err == nil
}
