package helper

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
)

const (
	agentServiceName  = "sealrun"
	helperServiceName = "sealrun-helper"
)

func runtimeGOOS() string   { return runtime.GOOS }
func runtimeGOARCH() string { return runtime.GOARCH }
func agentExeName() string  { return paths.UpdateAgentFileName }
func helperExeName() string { return paths.UpdateHelperFileName }

// installOps is the helper-only pair-swap seam (amendment B).
type installOps interface {
	preparePair(handoffDir string, tr updateTransition) error
	swapToNew(tr updateTransition) error
	swapBack(tr updateTransition) error
	currentBuild(tr updateTransition) (uint64, error)
	cleanupAfterCommit(tr updateTransition) error
}

type linuxInstallOps struct{ cfg Config }

func newInstallOps(cfg Config) installOps { return &linuxInstallOps{cfg: cfg} }

func (o *linuxInstallOps) buildDir(build uint64) string {
	return filepath.Join(o.cfg.InstallDir, paths.BuildDirName(build))
}

func (o *linuxInstallOps) preparePair(handoffDir string, tr updateTransition) error {
	srcDir := filepath.Join(handoffDir, tr.ManifestPayloadSHA256)
	final := o.buildDir(tr.ToBuild)
	if info, err := os.Lstat(final); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("install: build directory is not a directory")
		}
		if o.hashesMatch(final, tr) {
			return nil
		}
		if o.isCurrentOrPrev(final) {
			return fmt.Errorf("install: build directory is live and does not match the manifest")
		}
		if err := os.RemoveAll(final); err != nil {
			return err
		}
	}
	tmp, err := os.MkdirTemp(o.cfg.InstallDir, paths.BuildDirName(tr.ToBuild)+".tmp-*")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o750); err != nil {
		return err
	}
	copies := []struct {
		src, dst string
		mode     os.FileMode
		group    bool
	}{
		{filepath.Join(srcDir, agentExeName()), filepath.Join(tmp, paths.UpdateAgentFileName), 0o750, true},
		{filepath.Join(srcDir, helperExeName()), filepath.Join(tmp, paths.UpdateHelperFileName), 0o700, false},
		{filepath.Join(srcDir, paths.UpdateManifestFileName), filepath.Join(tmp, paths.UpdateManifestFileName), 0o640, true},
	}
	for _, c := range copies {
		if err := copyInstallFile(c.src, c.dst, c.mode); err != nil {
			return err
		}
		if c.group && o.cfg.AgentGID != 0 {
			if err := os.Chown(c.dst, int(o.cfg.SelfUID), int(o.cfg.AgentGID)); err != nil {
				// Fall back to group-only chgrp via Chown with
				// the current uid when SelfUID is unset here.
				if err2 := os.Chown(c.dst, os.Geteuid(), int(o.cfg.AgentGID)); err2 != nil {
					return fmt.Errorf("install: cannot set group: %w", err)
				}
			}
		}
	}
	if !o.hashesMatch(tmp, tr) {
		return fmt.Errorf("install: prepared pair does not match the manifest hashes")
	}
	if err := os.Rename(tmp, final); err != nil {
		return err
	}
	cleanup = false
	syncUpdateDir(o.cfg.InstallDir)
	return nil
}

func (o *linuxInstallOps) hashesMatch(dir string, tr updateTransition) bool {
	_, aSum, err1 := updateverify.HashFileBytes(filepath.Join(dir, paths.UpdateAgentFileName))
	_, hSum, err2 := updateverify.HashFileBytes(filepath.Join(dir, paths.UpdateHelperFileName))
	return err1 == nil && err2 == nil && aSum == tr.AgentSHA256 && hSum == tr.HelperSHA256
}

func (o *linuxInstallOps) linkTarget(name string) (string, error) {
	target, err := os.Readlink(filepath.Join(o.cfg.InstallDir, name))
	if err != nil {
		return "", err
	}
	return filepath.Base(target), nil
}

func (o *linuxInstallOps) isCurrentOrPrev(dir string) bool {
	base := filepath.Base(dir)
	cur, err1 := o.linkTarget(paths.InstallCurrentLinkName)
	prev, err2 := o.linkTarget(paths.InstallPrevLinkName)
	return (err1 == nil && cur == base) || (err2 == nil && prev == base)
}

func (o *linuxInstallOps) swapToNew(tr updateTransition) error {
	cur, err := o.linkTarget(paths.InstallCurrentLinkName)
	if err != nil {
		return err
	}
	if cur != paths.BuildDirName(tr.ToBuild) {
		if err := atomicSymlink(filepath.Join(o.cfg.InstallDir, paths.InstallPrevLinkName), cur); err != nil {
			return err
		}
	}
	return atomicSymlink(filepath.Join(o.cfg.InstallDir, paths.InstallCurrentLinkName), paths.BuildDirName(tr.ToBuild))
}

func (o *linuxInstallOps) swapBack(tr updateTransition) error {
	prev, err := o.linkTarget(paths.InstallPrevLinkName)
	if err != nil {
		return err
	}
	return atomicSymlink(filepath.Join(o.cfg.InstallDir, paths.InstallCurrentLinkName), prev)
}

func (o *linuxInstallOps) currentBuild(tr updateTransition) (uint64, error) {
	cur, err := o.linkTarget(paths.InstallCurrentLinkName)
	if err != nil {
		return 0, err
	}
	return parseBuildDirName(cur)
}

func parseBuildDirName(name string) (uint64, error) {
	if !strings.HasPrefix(name, "build-") {
		return 0, fmt.Errorf("install: %q is not a build directory", name)
	}
	n, err := strconv.ParseUint(strings.TrimPrefix(name, "build-"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("install: %q is not a build directory", name)
	}
	return n, nil
}

func (o *linuxInstallOps) cleanupAfterCommit(tr updateTransition) error {
	entries, err := os.ReadDir(o.cfg.InstallDir)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	if cur, err := o.linkTarget(paths.InstallCurrentLinkName); err == nil {
		keep[cur] = true
	}
	if prev, err := o.linkTarget(paths.InstallPrevLinkName); err == nil {
		keep[prev] = true
	}
	for _, e := range entries {
		name := e.Name()
		if keep[name] {
			continue
		}
		if _, err := parseBuildDirName(name); err != nil {
			continue
		}
		full := filepath.Join(o.cfg.InstallDir, name)
		info, err := os.Lstat(full)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			continue
		}
		_ = os.RemoveAll(full)
	}
	return nil
}

func atomicSymlink(linkPath, target string) error {
	tmp := linkPath + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, linkPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncUpdateDir(filepath.Dir(linkPath))
	return nil
}

func copyInstallFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Chmod(mode); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
