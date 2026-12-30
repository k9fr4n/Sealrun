//go:build !linux && !windows

package helper

import (
	"fmt"
	"runtime"
)

const (
	agentServiceName  = ""
	helperServiceName = ""
)

func runtimeGOOS() string   { return runtime.GOOS }
func runtimeGOARCH() string { return runtime.GOARCH }
func agentExeName() string  { return "sealrun" }
func helperExeName() string { return "sealrun-helper" }

// installOps is the helper-only pair-swap seam (amendment B).
type installOps interface {
	preparePair(handoffDir string, tr updateTransition) error
	swapToNew(tr updateTransition) error
	swapBack(tr updateTransition) error
	currentBuild(tr updateTransition) (uint64, error)
	cleanupAfterCommit(tr updateTransition) error
}

type unsupportedInstallOps struct{}

func newInstallOps(cfg Config) installOps { return unsupportedInstallOps{} }

func (unsupportedInstallOps) preparePair(handoffDir string, tr updateTransition) error {
	return fmt.Errorf("install: unsupported operating system")
}
func (unsupportedInstallOps) swapToNew(tr updateTransition) error {
	return fmt.Errorf("install: unsupported operating system")
}
func (unsupportedInstallOps) swapBack(tr updateTransition) error {
	return fmt.Errorf("install: unsupported operating system")
}
func (unsupportedInstallOps) currentBuild(tr updateTransition) (uint64, error) {
	return 0, fmt.Errorf("install: unsupported operating system")
}
func (unsupportedInstallOps) cleanupAfterCommit(tr updateTransition) error {
	return fmt.Errorf("install: unsupported operating system")
}
