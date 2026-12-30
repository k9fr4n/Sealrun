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
	"syscall"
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

// TestSocketGroupSetUnprivileged (fix D): the helper chgrps
// its socket to the configured sealrun group while running
// as the unprivileged dedicated user, via its own uid. The
// configured group here is a supplementary group of the test
// process when one exists (the exact installed shape:
// helper-owned socket, sealrun group), else its primary
// group. Mode and owner are verified alongside the group,
// and a normal round-trip still succeeds afterwards.
func TestSocketGroupSetUnprivileged(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	euid := os.Geteuid()
	desiredGID := uint32(os.Getegid())
	groups, gerr := os.Getgroups()
	if gerr != nil {
		t.Fatal(gerr)
	}
	for _, g := range groups {
		if uint32(g) != desiredGID {
			desiredGID = uint32(g)
			break
		}
	}
	cfg.SocketGID = int64(desiredGID)
	cfg.SocketUID = int64(euid)
	_, stop := startTestServer(t, cfg)
	defer stop()
	info, err := os.Lstat(cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("socket stat has no Stat_t")
	}
	if st.Gid != desiredGID {
		t.Errorf("socket gid = %d, want configured group %d", st.Gid, desiredGID)
	}
	if st.Uid != uint32(euid) {
		t.Errorf("socket uid = %d, want process euid %d", st.Uid, euid)
	}
	if info.Mode().Perm() != 0o660 {
		t.Errorf("socket mode = %04o, want 0660", info.Mode().Perm())
	}
	env := validEnvelope(t, clock, "svc1", nil)
	req := standardRequest(clock, "svc1", env)
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, frameOf(t, req))
	_ = conn.Close()
	if resp.Status != "ok" {
		t.Fatalf("response after chgrp = %+v, want ok", resp)
	}
	if controller.callCount() != 1 {
		t.Fatalf("calls = %d, want 1", controller.callCount())
	}
}

// TestSocketGroupNotMemberFailsClosed (fix D): an
// unprivileged helper that is not a member of the configured
// socket group cannot chgrp its socket and must fail startup
// closed, leaving no socket behind. Root can chgrp to any
// group, so the membership rule is exercised unprivileged
// only.
func TestSocketGroupNotMemberFailsClosed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may chgrp to any group; the membership rule only binds unprivileged helpers")
	}
	cfg, _, _, _ := baseTestConfig(t)
	cfg.SocketGID = int64(os.Getegid()) + 4242
	cfg.SocketUID = int64(os.Geteuid())
	if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(endpoint)") ||
		!strings.Contains(err.Error(), "chgrp") {
		t.Fatalf("err = %v, want (endpoint) chgrp failure", err)
	}
	if endpointExists(cfg) {
		t.Fatal("socket left behind after failed chgrp startup")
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
