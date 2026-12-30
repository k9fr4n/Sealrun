// Linux endpoint: Unix stream socket at the pinned path with
// explicit mode 0660 and peer verification by SO_PEERCRED
// (issue #40).
//
// Ownership, honestly: the pin is mode 0660, group sealrun.
// A helper running as the dedicated sealrun-helper user
// cannot chown the socket to root, so it chgrps the socket to
// its supplementary sealrun group instead (Linux packaging
// fix D): an owner may set the group to any group it belongs
// to, and the helper's membership is exactly what makes this
// work without root. When running as root the behaviour is
// the merged one, unchanged: chown to root:sealrun. Either
// way the mode, group and (when configured) owner are
// verified before accepting, and a failed chgrp/chown fails
// startup closed. The enforced walls here are mode 0660,
// group sealrun, and the peer-uid check. The helper never
// runs as root merely to satisfy an ownership pin, and never
// claims root ownership it did not establish.
package helper

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// checkIdentity (Linux): the helper process uid must differ
// from the sealrun agent uid.
func (s *Server) checkIdentity() error {
	self := s.cfg.SelfUID
	if !s.cfg.SelfUIDKnown {
		self = uint32(os.Geteuid())
	}
	if self == s.cfg.AgentUID {
		return fmt.Errorf("startup check failed (identity): helper process identity equals the agent identity")
	}
	return nil
}

// checkTrustNotAgentWritable (Linux): refuses when the agent
// uid/gid can write the trust file by owner, group or other
// permission bits.
func (s *Server) checkTrustNotAgentWritable(path, what string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("startup check failed (%s): cannot stat trust file", what)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("startup check failed (%s): cannot determine trust file ownership", what)
	}
	perm := info.Mode().Perm()
	agentWritable := perm&0o002 != 0 ||
		(st.Uid == s.cfg.AgentUID && perm&0o200 != 0) ||
		(st.Gid == s.cfg.AgentGID && perm&0o020 != 0)
	if agentWritable {
		return fmt.Errorf("startup check failed (%s): trust file is writable by the agent identity", what)
	}
	return nil
}

type linuxListener struct {
	ln     *net.UnixListener
	path   string
	dev    uint64
	ino    uint64
	cfg    Config
	nowFn  func() time.Time
	once   sync.Once
	closed bool
}

func (s *Server) listenEndpoint() (endpointListener, error) {
	socketPath := s.cfg.SocketPath
	if socketPath == "" {
		return nil, fmt.Errorf("socket path is empty")
	}
	dir := filepath.Dir(socketPath)
	dirInfo, err := os.Stat(dir)
	if err != nil || !dirInfo.IsDir() {
		return nil, fmt.Errorf("socket directory %q is missing", dir)
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("stale endpoint exists and is not a socket; refusing to touch it")
		}
		if !s.socketOwnershipMatches(info) {
			return nil, fmt.Errorf("stale socket is foreign-owned; refusing to unlink it")
		}
		// Live helper answers => second instance fails. No
		// live answer + ownership matches the pin => stale
		// socket may be removed.
		probe, derr := net.DialTimeout("unix", socketPath, 300*time.Millisecond)
		if derr == nil {
			_ = probe.Close()
			return nil, fmt.Errorf("another helper instance is already serving the endpoint")
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, fmt.Errorf("cannot remove stale socket")
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("cannot stat socket path")
	}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot create socket: %v", err)
	}
	cleanup := func() {
		_ = syscall.Close(fd)
		_ = os.Remove(socketPath)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: socketPath}); err != nil {
		cleanup()
		return nil, fmt.Errorf("cannot bind socket (another instance may be running)")
	}
	if err := syscall.Listen(fd, s.backlog()); err != nil {
		cleanup()
		return nil, fmt.Errorf("cannot listen on socket")
	}
	file := os.NewFile(uintptr(fd), socketPath)
	ln, err := net.FileListener(file)
	_ = file.Close()
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("cannot adopt socket listener")
	}
	unixLn, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		cleanup()
		return nil, fmt.Errorf("socket listener has unexpected type")
	}
	// Mode 0660 explicitly, then ownership — all before Serve
	// accepts anything. Owner is this process's euid, which
	// is 0 exactly on the root path, so one chown covers both
	// pinned behaviours: root chowns to root:sealrun as
	// merged, and the unprivileged helper chgrps to the
	// sealrun group it holds as a supplementary membership
	// (fix D) while keeping itself as owner. A group the
	// process does not belong to fails here, closed.
	if err := os.Chmod(socketPath, 0o660); err != nil {
		_ = unixLn.Close()
		cleanup()
		return nil, fmt.Errorf("cannot set socket mode 0660")
	}
	if s.cfg.SocketGID >= 0 {
		owner := os.Geteuid()
		if err := os.Chown(socketPath, owner, int(s.cfg.SocketGID)); err != nil {
			_ = unixLn.Close()
			cleanup()
			if owner == 0 {
				return nil, fmt.Errorf("cannot chown socket to root:sealrun")
			}
			return nil, fmt.Errorf("cannot chgrp socket to the sealrun group")
		}
	}
	info, err := os.Lstat(socketPath)
	if err != nil {
		_ = unixLn.Close()
		cleanup()
		return nil, fmt.Errorf("cannot stat socket after bind")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		_ = unixLn.Close()
		cleanup()
		return nil, fmt.Errorf("cannot determine socket ownership")
	}
	if info.Mode().Perm() != 0o660 {
		_ = unixLn.Close()
		cleanup()
		return nil, fmt.Errorf("socket mode is %04o, want 0660", info.Mode().Perm())
	}
	if s.cfg.SocketGID >= 0 && st.Gid != uint32(s.cfg.SocketGID) {
		_ = unixLn.Close()
		cleanup()
		return nil, fmt.Errorf("socket group does not match the sealrun group")
	}
	if s.cfg.SocketUID >= 0 && st.Uid != uint32(s.cfg.SocketUID) {
		_ = unixLn.Close()
		cleanup()
		return nil, fmt.Errorf("socket owner does not match the expected owner")
	}
	return &linuxListener{
		ln: unixLn, path: socketPath,
		dev: uint64(st.Dev), ino: st.Ino,
		cfg: s.cfg, nowFn: s.nowFn,
	}, nil
}

func (s *Server) socketOwnershipMatches(info os.FileInfo) bool {
	if s.cfg.SocketUID < 0 && s.cfg.SocketGID < 0 {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if s.cfg.SocketUID >= 0 && st.Uid != uint32(s.cfg.SocketUID) {
		return false
	}
	if s.cfg.SocketGID >= 0 && st.Gid != uint32(s.cfg.SocketGID) {
		return false
	}
	return true
}

func (l *linuxListener) Accept() (acceptedConn, error) {
	conn, err := l.ln.AcceptUnix()
	if err != nil {
		return acceptedConn{}, err
	}
	peer, ok := peerCred(conn, l.cfg.AgentUID)
	return acceptedConn{
		conn:       conn,
		peer:       peer,
		peerOK:     ok,
		acceptedAt: l.nowFn(),
	}, nil
}

func (l *linuxListener) Close() error {
	var err error
	l.once.Do(func() {
		l.closed = true
		err = l.ln.Close()
		// Remove only the socket file this instance created:
		// device+inode must still match what bind produced.
		if info, serr := os.Lstat(l.path); serr == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok &&
				uint64(st.Dev) == l.dev && st.Ino == l.ino {
				_ = os.Remove(l.path)
			}
		}
	})
	return err
}

func (l *linuxListener) Addr() net.Addr { return l.ln.Addr() }

// peerCred extracts SO_PEERCRED from a connected Unix socket
// and compares the peer uid with the pinned agent uid.
func peerCred(conn *net.UnixConn, agentUID uint32) (PeerIdentity, bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerIdentity{Description: "uid:unknown"}, false
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return PeerIdentity{Description: "uid:unknown"}, false
	}
	if cerr != nil || cred == nil {
		return PeerIdentity{Description: "uid:unknown"}, false
	}
	peer := PeerIdentity{
		Description: fmt.Sprintf("uid:%d", cred.Uid),
		UID:         cred.Uid,
		PID:         uint32(cred.Pid),
	}
	return peer, cred.Uid == agentUID
}
