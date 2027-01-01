//go:build windows

package jobs

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/helper"
	"github.com/sealrun/sealrun-agent/agent/internal/helperclient"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/servicerestart"
)

// Windows peer seam: the real helper server runs on the
// pinned production pipe name and the dispatch client is the
// production helperclient.NewClient, so the assembled chain
// uses the transport exactly as packaged. The peer SID and
// process image injected here name this test process in the
// agent role; the helper identity is a distinct fake SID.

func phase3OwnSIDString(t *testing.T) string {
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
	n := 0
	for *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(strPtr)) + uintptr(n)*2)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(strPtr, n))
}

func applyPhase3Identities(t *testing.T, cfg *helper.Config, dir string) {
	t.Helper()
	cfg.PipeName = helperipc.ProductionEndpointPath()
	cfg.AgentSID = phase3OwnSIDString(t)
	cfg.SelfSID = "S-1-5-21-9999999999-8888888888-7777777777-4242"
	cfg.ExpectedImageName = filepath.Base(os.Args[0])
}

func phase3HelperClient(t *testing.T, cfg helper.Config) servicerestart.HelperClient {
	t.Helper()
	// The production client: pinned pipe endpoint only.
	return helperclient.NewClient()
}
