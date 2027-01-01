package helper

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
)

const (
	agentServiceName  = "Sealrun"
	helperServiceName = "SealrunHelper"
)

func runtimeGOOS() string   { return runtime.GOOS }
func runtimeGOARCH() string { return runtime.GOARCH }
func agentExeName() string  { return paths.UpdateAgentExeFileName }
func helperExeName() string { return paths.UpdateHelperExeFileName }

// installOps is the helper-only pair-swap seam (amendment B).
type installOps interface {
	preparePair(handoffDir string, tr updateTransition) error
	swapToNew(tr updateTransition) error
	swapBack(tr updateTransition) error
	currentBuild(tr updateTransition) (uint64, error)
	cleanupAfterCommit(tr updateTransition) error
}

var (
	procSetNamedSecurityInfoW = advapi32.NewProc("SetNamedSecurityInfoW")
	procLocalFree             = kernel32.NewProc("LocalFree")
)

// helperExeSDDL is the protected DACL a helper binary carries:
// owner/group Administrators, SYSTEM and Administrators full
// only — the agent and Users have no access (merged pin).
const helperExeSDDL = "O:S-1-5-32-544G:S-1-5-32-544D:P(A;;FA;;;SY)(A;;FA;;;BA)"

type windowsInstallOps struct{ cfg Config }

func newInstallOps(cfg Config) installOps { return &windowsInstallOps{cfg: cfg} }

func (o *windowsInstallOps) pf(name string) string {
	return filepath.Join(o.cfg.InstallDir, name)
}

func (o *windowsInstallOps) preparePair(handoffDir string, tr updateTransition) error {
	srcDir := filepath.Join(handoffDir, tr.ManifestPayloadSHA256)
	pairs := []struct{ src, dst string }{
		{filepath.Join(srcDir, agentExeName()), o.pf(paths.HelperNewAgentExeFileName)},
		{filepath.Join(srcDir, helperExeName()), o.pf(paths.HelperNewHelperExeFileName)},
	}
	for _, p := range pairs {
		if err := copyInstallFile(p.src, p.dst); err != nil {
			return err
		}
	}
	if err := setHelperExeDACL(o.pf(paths.HelperNewHelperExeFileName)); err != nil {
		return err
	}
	_, aSum, err1 := updateverify.HashFileBytes(o.pf(paths.HelperNewAgentExeFileName))
	_, hSum, err2 := updateverify.HashFileBytes(o.pf(paths.HelperNewHelperExeFileName))
	if err1 != nil || err2 != nil || aSum != tr.AgentSHA256 || hSum != tr.HelperSHA256 {
		return fmt.Errorf("install: prepared pair does not match the manifest hashes")
	}
	return nil
}

func (o *windowsInstallOps) swapToNew(tr updateTransition) error {
	renames := [][2]string{
		{o.pf(agentExeName()), o.pf(paths.HelperPrevAgentExeFileName)},
		{o.pf(helperExeName()), o.pf(paths.HelperPrevHelperExeFileName)},
		{o.pf(paths.HelperNewAgentExeFileName), o.pf(agentExeName())},
		{o.pf(paths.HelperNewHelperExeFileName), o.pf(helperExeName())},
	}
	for _, r := range renames {
		if err := os.Rename(r[0], r[1]); err != nil {
			return err
		}
	}
	return nil
}

func (o *windowsInstallOps) swapBack(tr updateTransition) error {
	renames := [][2]string{
		{o.pf(agentExeName()), o.pf(paths.HelperNewAgentExeFileName)},
		{o.pf(helperExeName()), o.pf(paths.HelperNewHelperExeFileName)},
		{o.pf(paths.HelperPrevAgentExeFileName), o.pf(agentExeName())},
		{o.pf(paths.HelperPrevHelperExeFileName), o.pf(helperExeName())},
	}
	for _, r := range renames {
		if err := os.Rename(r[0], r[1]); err != nil {
			return err
		}
	}
	return nil
}

func (o *windowsInstallOps) currentBuild(tr updateTransition) (uint64, error) {
	_, sum, err := updateverify.HashFileBytes(o.pf(agentExeName()))
	if err != nil {
		return 0, err
	}
	if sum == tr.AgentSHA256 {
		return tr.ToBuild, nil
	}
	return tr.FromBuild, nil
}

func (o *windowsInstallOps) cleanupAfterCommit(tr updateTransition) error {
	for _, name := range []string{paths.HelperNewAgentExeFileName, paths.HelperNewHelperExeFileName} {
		_ = os.Remove(o.pf(name))
	}
	return nil
}

func copyInstallFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// setHelperExeDACL applies the protected helper-binary DACL
// via the standard-library advapi32 seam already used for the
// named pipe.
func setHelperExeDACL(path string) error {
	sddlPtr, err := syscall.UTF16PtrFromString(helperExeSDDL)
	if err != nil {
		return err
	}
	var sdPtr unsafe.Pointer
	r1, _, errNo := procConvertStringSecurityDescriptorW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		1, // SDDL_REVISION_1
		uintptr(unsafe.Pointer(&sdPtr)),
		0,
	)
	if r1 == 0 {
		return fmt.Errorf("install: ConvertStringSecurityDescriptor failed: %v", errNo)
	}
	defer func() { _, _, _ = procLocalFree.Call(uintptr(sdPtr)) }()
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	const (
		seFileObject            = 1
		daclSecurityInformation = 0x00000004
	)
	r1, _, _ = procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInformation,
		0, 0,
		uintptr(sdPtr),
		0,
	)
	if r1 != 0 {
		return fmt.Errorf("install: SetNamedSecurityInfo failed: %v", syscall.Errno(r1))
	}
	return nil
}
