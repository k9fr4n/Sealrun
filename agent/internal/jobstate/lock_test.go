package jobstate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeOwner(t *testing.T, stateDir string, owner ownerRecord) string {
	t.Helper()
	lockDir := filepath.Join(stateDir, LockDirName)
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := owner.marshal()
	if err := os.WriteFile(filepath.Join(lockDir, "owner.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return lockDir
}

func TestLockAcquireRelease(t *testing.T) {
	dir := t.TempDir()
	lk, err := AcquireLock(dir, LockConfig{AgentVersion: "0.1.0-test", HeartbeatInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ownerPath := filepath.Join(dir, LockDirName, "owner.json")
	data, err := os.ReadFile(ownerPath)
	if err != nil {
		t.Fatal(err)
	}
	owner, ok := parseOwner(data)
	if !ok {
		t.Fatalf("owner.json does not parse strictly: %s", data)
	}
	if owner.PID != os.Getpid() || owner.Hostname == "" || owner.AgentVersion != "0.1.0-test" {
		t.Errorf("owner record wrong: %+v", owner)
	}
	lk.Release()
	lk.Release() // idempotent
	if _, err := os.Stat(filepath.Join(dir, LockDirName)); !os.IsNotExist(err) {
		t.Errorf("lock dir still present after Release")
	}
	lk2, err := AcquireLock(dir, LockConfig{AgentVersion: "0.1.0-test", HeartbeatInterval: time.Hour})
	if err != nil {
		t.Fatalf("reacquire after release: %v", err)
	}
	lk2.Release()
}

func TestLockSecondInstanceHeld(t *testing.T) {
	dir := t.TempDir()
	lk, err := AcquireLock(dir, LockConfig{AgentVersion: "x", HeartbeatInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()
	_, err = AcquireLock(dir, LockConfig{AgentVersion: "x", HeartbeatInterval: time.Hour})
	if !errors.Is(err, ErrLockHeld) {
		t.Fatalf("second acquire err = %v, want ErrLockHeld", err)
	}
	if pid, ok := LockHeldPID(err); !ok || pid != os.Getpid() {
		t.Errorf("LockHeldPID = %d/%v, want %d", pid, ok, os.Getpid())
	}
}

func TestLockDeadOwnerReclaimed(t *testing.T) {
	dir := t.TempDir()
	host, _ := os.Hostname()
	dead := deadPID(t)
	lockDir := writeOwner(t, dir, ownerRecord{
		PID: dead, Hostname: host,
		StartedAt: formatRecordTime(baseTime), AgentVersion: "old",
	})
	staleMarker := filepath.Join(lockDir, "marker.txt")
	if err := os.WriteFile(staleMarker, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	lk, err := AcquireLock(dir, LockConfig{AgentVersion: "new", HeartbeatInterval: time.Hour})
	if err != nil {
		t.Fatalf("reclaim acquire: %v", err)
	}
	defer lk.Release()
	matches, _ := filepath.Glob(filepath.Join(dir, "agent.lock.stale-*"))
	if len(matches) != 0 {
		t.Errorf("stale lock trees remain after reclaim: %v", matches)
	}
	owner, ok := parseOwner(mustRead(t, filepath.Join(dir, LockDirName, "owner.json")))
	if !ok || owner.PID != os.Getpid() {
		t.Errorf("reclaimed owner = %+v ok=%v, want this pid", owner, ok)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestLockAmbiguousCases(t *testing.T) {
	host, _ := os.Hostname()
	t.Run("missing owner.json", func(t *testing.T) {
		dir := t.TempDir()
		lockDir := filepath.Join(dir, LockDirName)
		if err := os.MkdirAll(lockDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := AcquireLock(dir, LockConfig{HeartbeatInterval: time.Hour})
		if !errors.Is(err, ErrLockAmbiguous) {
			t.Fatalf("err = %v, want ErrLockAmbiguous", err)
		}
		if path, ok := LockAmbiguousPath(err); !ok || path != lockDir {
			t.Errorf("LockAmbiguousPath = %q/%v, want %q", path, ok, lockDir)
		}
	})
	t.Run("unparseable owner.json", func(t *testing.T) {
		dir := t.TempDir()
		lockDir := filepath.Join(dir, LockDirName)
		if err := os.MkdirAll(lockDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lockDir, "owner.json"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := AcquireLock(dir, LockConfig{HeartbeatInterval: time.Hour})
		if !errors.Is(err, ErrLockAmbiguous) {
			t.Fatalf("err = %v, want ErrLockAmbiguous", err)
		}
	})
	t.Run("unknown owner field", func(t *testing.T) {
		dir := t.TempDir()
		lockDir := writeOwner(t, dir, ownerRecord{
			PID: os.Getpid(), Hostname: host,
			StartedAt: formatRecordTime(baseTime), AgentVersion: "x",
		})
		data := mustRead(t, filepath.Join(lockDir, "owner.json"))
		mutated := strings.Replace(string(data), `"pid":`, `"pid":`, 1)
		mutated = strings.TrimSuffix(mutated, "\n")[:len(mutated)-2] + `,"extra":1}` + "\n"
		if err := os.WriteFile(filepath.Join(lockDir, "owner.json"), []byte(mutated), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := AcquireLock(dir, LockConfig{HeartbeatInterval: time.Hour})
		if !errors.Is(err, ErrLockAmbiguous) {
			t.Fatalf("err = %v, want ErrLockAmbiguous", err)
		}
	})
	t.Run("alive owner with stale heartbeat", func(t *testing.T) {
		dir := t.TempDir()
		lockDir := writeOwner(t, dir, ownerRecord{
			PID: os.Getpid(), Hostname: host,
			StartedAt: formatRecordTime(baseTime), AgentVersion: "x",
		})
		old := time.Now().Add(-11 * time.Minute)
		if err := os.Chtimes(lockDir, old, old); err != nil {
			t.Fatal(err)
		}
		_, err := AcquireLock(dir, LockConfig{HeartbeatInterval: time.Hour})
		if !errors.Is(err, ErrLockAmbiguous) {
			t.Fatalf("err = %v, want ErrLockAmbiguous (possible pid reuse)", err)
		}
	})
	t.Run("foreign hostname", func(t *testing.T) {
		dir := t.TempDir()
		writeOwner(t, dir, ownerRecord{
			PID: deadPID(t), Hostname: "other-host.invalid",
			StartedAt: formatRecordTime(baseTime), AgentVersion: "x",
		})
		_, err := AcquireLock(dir, LockConfig{HeartbeatInterval: time.Hour})
		if !errors.Is(err, ErrLockAmbiguous) {
			t.Fatalf("err = %v, want ErrLockAmbiguous (foreign hostname)", err)
		}
	})
}

func TestLockHeartbeatUpdatesMtime(t *testing.T) {
	dir := t.TempDir()
	lk, err := AcquireLock(dir, LockConfig{AgentVersion: "x", HeartbeatInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()
	lockDir := filepath.Join(dir, LockDirName)
	before, err := os.Stat(lockDir)
	if err != nil {
		t.Fatal(err)
	}
	beforeMtime := before.ModTime()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		info, err := os.Stat(lockDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.ModTime().After(beforeMtime) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("lock mtime did not advance (was %s)", beforeMtime)
}
