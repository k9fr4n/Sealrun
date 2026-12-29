//go:build windows

package helperclient

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/k9fr4n/sealrun/agent/internal/helper"
)

func ownSIDString(t *testing.T) string {
	t.Helper()
	procHandle, err := syscall.GetCurrentProcess()
	if err != nil {
		t.Fatal(err)
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(procHandle, 0x8, &token); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.CloseHandle(syscall.Handle(token)) }()
	var needed uint32
	_ = syscall.GetTokenInformation(token, 1, nil, 0, &needed)
	buf := make([]byte, needed)
	if err := syscall.GetTokenInformation(token, 1, &buf[0], needed, &needed); err != nil {
		t.Fatal(err)
	}
	tu := (*syscall.Tokenuser)(unsafe.Pointer(&buf[0]))
	var strPtr *uint16
	if err := syscall.ConvertSidToStringSid(tu.User.Sid, &strPtr); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(strPtr))) }()
	// Convert manually: stdlib has no UTF16PtrToString.
	n := 0
	for *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(strPtr)) + uintptr(n)*2)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(strPtr, n))
}

func applyIntegrationIdentities(t *testing.T, cfg *helper.Config, dir string) {
	t.Helper()
	cfg.PipeName = fmt.Sprintf(`\\.\pipe\sealrun-helper-client-test-%d`, os.Getpid())
	cfg.AgentSID = ownSIDString(t)
	cfg.SelfSID = "S-1-5-21-9999999999-8888888888-7777777777-4242"
	cfg.ExpectedImageName = filepath.Base(os.Args[0])
}

func dialIntegrationEndpoint(cfg helper.Config) (net.Conn, error) {
	// One-instance pipe: retry the connect briefly while the
	// helper finishes the previous connection (no backlog).
	deadline := time.Now().Add(5 * time.Second)
	for {
		file, err := os.OpenFile(cfg.PipeName, os.O_RDWR, 0)
		if err == nil {
			return &pipeConn{file: file, name: cfg.PipeName}, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}
