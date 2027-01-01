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

	"github.com/sealrun/sealrun-agent/agent/internal/helper"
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
	// The production dial path (raw CreateFileW with SQOS
	// impersonation flags + bounded connect retry) is the
	// seam under test here.
	return dialPinnedEndpoint(cfg.PipeName, 5*time.Second)
}
