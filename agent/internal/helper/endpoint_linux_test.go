//go:build linux

package helper

// Linux peer/stale-socket seam tests (issue #40 honesty
// note): SO_PEERCRED extraction runs over a real Unix socket
// (peer = this test process), foreign-owned stale sockets are
// never unlinked, matching stale sockets are removed. The
// installed-account proof (real sealrun uid vs helper uid) is
// packaging (#42); CI proves the credential seam and the
// uid-equality decision.

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPeerCredRealSocket(t *testing.T) {
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "peer.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := net.Dial("unix", ln.Addr().String())
		if err == nil {
			defer func() { _ = conn.Close() }()
			time.Sleep(50 * time.Millisecond)
		}
	}()
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = accepted.Close() }()
	unixConn, ok := accepted.(*net.UnixConn)
	if !ok {
		t.Fatalf("accepted type %T, want *net.UnixConn", accepted)
	}
	peer, _ := peerCred(unixConn, uint32(os.Geteuid())+777)
	if peer.UID != uint32(os.Geteuid()) {
		t.Fatalf("SO_PEERCRED uid = %d, want real euid %d", peer.UID, os.Geteuid())
	}
	if peer.Description != "uid:"+itoa(int(peer.UID)) {
		t.Errorf("peer description = %q", peer.Description)
	}
	peerOKTrue, okTrue := peerCred(unixConn, uint32(os.Geteuid()))
	if !okTrue || !peerOKTrueMatches(peerOKTrue) {
		t.Fatal("peerCred with agent uid == euid must authenticate the test peer")
	}
	if _, okFalse := peerCred(unixConn, 0); okFalse && os.Geteuid() != 0 {
		t.Fatal("peerCred with root agent uid must refuse the test peer")
	}
}

func peerOKTrueMatches(p PeerIdentity) bool { return p.UID == uint32(os.Geteuid()) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestForeignStaleSocketNeverUnlinked(t *testing.T) {
	cfg, _, _, dir := baseTestConfig(t)
	// Expectations pinned to somebody else's uid: the stale
	// socket owned by this process is foreign to the pin.
	cfg.SocketUID = int64(os.Geteuid()) + 4242
	// Create a stale socket file owned by the test process.
	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close() // leaves the socket file behind
	if _, err := os.Lstat(cfg.SocketPath); err != nil {
		t.Fatalf("stale socket fixture missing: %v (%s)", err, dir)
	}
	if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(endpoint)") {
		t.Fatalf("err = %v, want (endpoint) foreign-socket failure", err)
	}
	if _, err := os.Lstat(cfg.SocketPath); err != nil {
		t.Fatal("foreign stale socket was unlinked")
	}
}

func TestStaleSocketWithMatchingOwnershipRemoved(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close() // stale file, ownership matches the freeze (self)
	_, stop := startTestServer(t, cfg)
	defer stop()
	env := validEnvelope(t, clock, "svc1", nil)
	req := standardRequest(clock, "svc1", env)
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, frameOf(t, req))
	_ = conn.Close()
	if resp.Status != "ok" {
		t.Fatalf("response after stale removal = %+v, want ok", resp)
	}
	if controller.callCount() != 1 {
		t.Fatalf("calls = %d, want 1", controller.callCount())
	}
}
