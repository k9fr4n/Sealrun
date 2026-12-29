package jobstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LockDirName is the single-instance lock directory name under
// the state directory.
const LockDirName = "agent.lock"

// Stale heartbeat bound: an alive owner whose lock-directory
// mtime is older than this is ambiguous (possible pid reuse) and
// acquisition fails closed for the operator.
const lockStaleAfter = 10 * time.Minute

// defaultLockHeartbeat is the pinned owner heartbeat interval.
const defaultLockHeartbeat = 30 * time.Second

// LockConfig carries AcquireLock parameters. Zero fields take
// production defaults (this process's pid, this hostname,
// time.Now, buildinfo-free version string supplied by the
// caller, 30s heartbeat).
type LockConfig struct {
	AgentVersion      string
	Now               func() time.Time
	HeartbeatInterval time.Duration
	PID               int    // test seam (same-package tests); 0 = os.Getpid
	Hostname          string // test seam; "" = os.Hostname
}

// ErrLockHeld means a live owner on this hostname holds the lock.
// The error names the owner pid.
var ErrLockHeld = errors.New("jobstate: instance lock held by a live owner")

// ErrLockAmbiguous means the lock state cannot be proven stale
// (missing/unparseable owner, alive owner with a stale heartbeat,
// foreign hostname, invalid pid). Acquisition fails closed; an
// operator removes the lock by hand after checking no instance
// is running.
var ErrLockAmbiguous = errors.New("jobstate: instance lock is ambiguous")

type lockHeldError struct{ pid int }

func (e *lockHeldError) Error() string {
	return fmt.Sprintf("instance lock held by pid %d", e.pid)
}
func (e *lockHeldError) Is(target error) bool { return target == ErrLockHeld }

// LockHeldPID extracts the live owner pid from an AcquireLock
// ErrLockHeld error.
func LockHeldPID(err error) (int, bool) {
	var held *lockHeldError
	if errors.As(err, &held) {
		return held.pid, true
	}
	return 0, false
}

// LockAmbiguousPath extracts the lock path from an AcquireLock
// ErrLockAmbiguous error.
func LockAmbiguousPath(err error) (string, bool) {
	var amb *lockAmbiguousError
	if errors.As(err, &amb) {
		return amb.path, true
	}
	return "", false
}

type lockAmbiguousError struct{ path string }

func (e *lockAmbiguousError) Error() string {
	return fmt.Sprintf("instance lock at %s is ambiguous", e.path)
}
func (e *lockAmbiguousError) Is(target error) bool { return target == ErrLockAmbiguous }

// Lock is the held single-instance lock. It is held for the whole
// managed-mode lifetime and removed on graceful Release. A crash
// leaves it behind for the reclaim path in AcquireLock.
type Lock struct {
	dir      string
	owner    string
	pid      int
	hostname string
	interval time.Duration

	mu       sync.Mutex
	released bool
	stopCh   chan struct{}
	doneCh   chan struct{}
}

// ownerRecord is the strict owner.json shape.
type ownerRecord struct {
	PID          int    `json:"pid"`
	Hostname     string `json:"hostname"`
	StartedAt    string `json:"started_at"`
	AgentVersion string `json:"agent_version"`
}

func (o ownerRecord) marshal() []byte {
	data, err := json.Marshal(o)
	if err != nil {
		return nil
	}
	return append(data, '\n')
}

// Dir returns the lock directory path.
func (l *Lock) Dir() string { return l.dir }

// OwnerPID returns the owner pid recorded at acquisition.
func (l *Lock) OwnerPID() int { return l.pid }

// AcquireLock acquires <stateDir>/agent.lock atomically via
// Mkdir. A live same-host owner yields ErrLockHeld naming its
// pid; a dead owner is reclaimed by atomic rename to
// agent.lock.stale-<pid>-<unixnano> (at most 3 attempts), then a
// fresh Mkdir, and the stale tree is removed after a successful
// reclaim. Missing/unparseable owner records, an alive owner
// with a heartbeat older than 10 minutes, a foreign hostname, or
// an invalid pid are ErrLockAmbiguous (fail closed).
func AcquireLock(stateDir string, cfg LockConfig) (*Lock, error) {
	if stateDir == "" {
		return nil, invalid("state directory is empty")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	pid := cfg.PID
	if pid == 0 {
		pid = os.Getpid()
	}
	hostname := cfg.Hostname
	if hostname == "" {
		h, herr := os.Hostname()
		if herr != nil || h == "" {
			return nil, &lockAmbiguousError{path: filepath.Join(stateDir, LockDirName)}
		}
		hostname = h
	}
	interval := cfg.HeartbeatInterval
	if interval <= 0 {
		interval = defaultLockHeartbeat
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, invalid("state directory %s cannot be created", stateDir)
	}
	lockDir := filepath.Join(stateDir, LockDirName)
	for attempt := 0; attempt < 3; attempt++ {
		err := os.Mkdir(lockDir, 0o700)
		if err == nil {
			lk := &Lock{
				dir:      lockDir,
				owner:    filepath.Join(lockDir, "owner.json"),
				pid:      pid,
				hostname: hostname,
				interval: interval,
				stopCh:   make(chan struct{}),
				doneCh:   make(chan struct{}),
			}
			if werr := lk.writeOwner(cfg.AgentVersion, nowFn); werr != nil {
				_ = os.RemoveAll(lockDir)
				return nil, werr
			}
			go lk.heartbeatLoop()
			return lk, nil
		}
		if !os.IsExist(err) {
			return nil, invalid("instance lock %s cannot be created", lockDir)
		}
		// Lock exists: decide held / reclaimable / ambiguous.
		action, ownerPID, aerr := evaluateExistingLock(lockDir, hostname)
		if aerr != nil {
			return nil, aerr
		}
		switch action {
		case lockHeld:
			return nil, &lockHeldError{pid: ownerPID}
		case lockReclaim:
			stale := filepath.Join(stateDir,
				"agent.lock.stale-"+strconv.Itoa(ownerPID)+"-"+strconv.FormatInt(nowFn().UnixNano(), 10))
			if rerr := os.Rename(lockDir, stale); rerr != nil {
				// Lost a reclaim race (or the tree changed):
				// re-evaluate from the top.
				continue
			}
			// Fresh Mkdir on the next loop iteration; the stale
			// tree is removed after a successful reclaim below,
			// tracked here by retrying acquisition first.
			lk, merr := acquireFresh(lockDir, pid, hostname, interval, cfg.AgentVersion, nowFn)
			if merr != nil {
				return nil, merr
			}
			_ = os.RemoveAll(stale)
			return lk, nil
		}
	}
	return nil, &lockAmbiguousError{path: lockDir}
}

func acquireFresh(lockDir string, pid int, hostname string, interval time.Duration, version string, nowFn func() time.Time) (*Lock, error) {
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		if os.IsExist(err) {
			return nil, &lockAmbiguousError{path: lockDir}
		}
		return nil, invalid("instance lock %s cannot be created", lockDir)
	}
	lk := &Lock{
		dir:      lockDir,
		owner:    filepath.Join(lockDir, "owner.json"),
		pid:      pid,
		hostname: hostname,
		interval: interval,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	if werr := lk.writeOwner(version, nowFn); werr != nil {
		_ = os.RemoveAll(lockDir)
		return nil, werr
	}
	go lk.heartbeatLoop()
	return lk, nil
}

type lockAction int

const (
	lockHeld lockAction = iota
	lockReclaim
	lockAmbiguous
)

// evaluateExistingLock classifies an existing lock directory.
func evaluateExistingLock(lockDir, hostname string) (lockAction, int, error) {
	ownerPath := filepath.Join(lockDir, "owner.json")
	info, err := os.Lstat(lockDir)
	if err != nil {
		return lockAmbiguous, 0, &lockAmbiguousError{path: lockDir}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return lockAmbiguous, 0, &lockAmbiguousError{path: lockDir}
	}
	data, rerr := readOwnerFile(ownerPath)
	if rerr != nil {
		return lockAmbiguous, 0, &lockAmbiguousError{path: lockDir}
	}
	owner, ok := parseOwner(data)
	if !ok {
		return lockAmbiguous, 0, &lockAmbiguousError{path: lockDir}
	}
	if owner.PID <= 0 || owner.Hostname == "" {
		return lockAmbiguous, 0, &lockAmbiguousError{path: lockDir}
	}
	if owner.Hostname != hostname {
		return lockAmbiguous, 0, &lockAmbiguousError{path: lockDir}
	}
	if !pidAlive(owner.PID) {
		return lockReclaim, owner.PID, nil
	}
	// Alive: a heartbeat older than the bound means possible pid
	// reuse; fail closed for the operator.
	dirInfo, serr := os.Stat(lockDir)
	if serr != nil {
		return lockAmbiguous, 0, &lockAmbiguousError{path: lockDir}
	}
	if time.Since(dirInfo.ModTime()) > lockStaleAfter {
		return lockAmbiguous, 0, &lockAmbiguousError{path: lockDir}
	}
	return lockHeld, owner.PID, nil
}

func readOwnerFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("owner file is not a regular file")
	}
	if info.Size() > 16<<10 {
		return nil, fmt.Errorf("owner file is oversized")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, 16<<10+1))
}

func parseOwner(data []byte) (ownerRecord, bool) {
	var top map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(string(data)))
	if err := dec.Decode(&top); err != nil {
		return ownerRecord{}, false
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return ownerRecord{}, false
	}
	if len(top) != 4 {
		return ownerRecord{}, false
	}
	for _, name := range []string{"pid", "hostname", "started_at", "agent_version"} {
		if _, ok := top[name]; !ok {
			return ownerRecord{}, false
		}
	}
	dec = json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var owner ownerRecord
	if err := dec.Decode(&owner); err != nil {
		return ownerRecord{}, false
	}
	if _, ok := parseRecordTime(owner.StartedAt); !ok {
		// Owner timestamps are second-precision RFC 3339 UTC in
		// our writer; tolerate RFC3339Nano on read for safety.
		if _, err := time.Parse(time.RFC3339Nano, owner.StartedAt); err != nil {
			return ownerRecord{}, false
		}
	}
	return owner, true
}

func (l *Lock) writeOwner(version string, nowFn func() time.Time) error {
	rec := ownerRecord{
		PID:          l.pid,
		Hostname:     l.hostname,
		StartedAt:    formatRecordTime(nowFn().UTC().Truncate(time.Second)),
		AgentVersion: version,
	}
	data := rec.marshal()
	if data == nil {
		return invalid("instance lock owner record cannot be serialised")
	}
	tmp := l.owner + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return invalid("instance lock owner record cannot be written")
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return invalid("instance lock owner record cannot be written")
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return invalid("instance lock owner record cannot be written")
	}
	_ = f.Close()
	if err := os.Rename(tmp, l.owner); err != nil {
		_ = os.Remove(tmp)
		return invalid("instance lock owner record cannot be written")
	}
	return nil
}

func (l *Lock) heartbeatLoop() {
	defer close(l.doneCh)
	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	for {
		select {
		case <-l.stopCh:
			return
		case now := <-ticker.C:
			_ = os.Chtimes(l.dir, now, now)
		}
	}
}

// Release stops the heartbeat and removes the lock directory.
// Idempotent.
func (l *Lock) Release() {
	l.mu.Lock()
	if l.released {
		l.mu.Unlock()
		return
	}
	l.released = true
	close(l.stopCh)
	l.mu.Unlock()
	<-l.doneCh
	_ = os.RemoveAll(l.dir)
	if runtime.GOOS == "linux" {
		syncDir(filepath.Dir(l.dir))
	}
}
