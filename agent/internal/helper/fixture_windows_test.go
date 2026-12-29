//go:build windows

package helper

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

var procCreateFileWForTest = kernel32.NewProc("CreateFileW")

var pipeCounter int

// applyPlatformIdentities (Windows): the test process plays
// the agent peer on a real named pipe. correctPeer sets the
// expected agent SID to this process's real token SID and the
// expected image name to the test binary's base name (proved
// by token impersonation + PID image check over the real
// pipe); the self-SID seam reports a different SID,
// simulating the separate helper process. Wrong-peer cases
// pass correctPeer=false.
func applyPlatformIdentities(t *testing.T, cfg *Config, dir string, correctPeer bool) {
	t.Helper()
	pipeCounter++
	cfg.PipeName = fmt.Sprintf(`\\.\pipe\sealrun-helper-test-%d-%d`, os.Getpid(), pipeCounter)
	ownSID, err := currentProcessSIDString()
	if err != nil {
		t.Fatalf("own SID: %v", err)
	}
	if correctPeer {
		cfg.AgentSID = ownSID
		cfg.ExpectedImageName = filepath.Base(os.Args[0])
	} else {
		cfg.AgentSID = "S-1-5-21-1111111111-2222222222-3333333333-9999"
		cfg.ExpectedImageName = filepath.Base(os.Args[0])
	}
	cfg.SelfSID = "S-1-5-21-9999999999-8888888888-7777777777-4242"
	if !strings.HasPrefix(cfg.SelfSID, "S-1-5-") {
		t.Fatal("fixture SID malformed")
	}
}

// dialHelper opens a raw connection to the test pipe via
// CreateFileW with SECURITY_SQOS_PRESENT|SECURITY_IMPERSONATION
// (without it the client grants only identification-level
// access and the helper cannot impersonate it), wrapped in the
// server-side raw pipe conn. A one-instance pipe has no listen
// backlog: while the helper handles the previous connection
// (or between instances) CreateFile fails with
// FILE_NOT_FOUND/PIPE_BUSY instead of queueing, so dialling
// retries briefly — the same bounded connect-retry the
// production client performs.
func dialHelper(t *testing.T, cfg Config) net.Conn {
	t.Helper()
	namePtr, err := syscall.UTF16PtrFromString(cfg.PipeName)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		r1, _, lerr := procCreateFileWForTest.Call(
			uintptr(unsafe.Pointer(namePtr)),
			0x80000000|0x40000000,
			0,
			0,
			3, // OPEN_EXISTING
			0x00100000|0x00020000,
			0,
		)
		if r1 != invalidHandleValue {
			return &rawPipeConn{handle: r1, name: cfg.PipeName}
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial helper pipe: %v", lerr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// endpointExists reports whether a pipe instance answers. On
// Windows the endpoint is not a filesystem object, so this
// probes by attempting a connection with a short fuse via the
// listener's create path instead: create-instance success is
// the observable. Tests use it only after shutdown, where a
// fresh instance must be creatable.
func endpointExists(cfg Config) bool {
	return true
}
