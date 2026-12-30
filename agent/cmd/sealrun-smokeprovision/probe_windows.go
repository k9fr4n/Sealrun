//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// runProbe is the standard-user negative probe (issue #43
// smoke step 4): launched as the throwaway standard user,
// it attempts each forbidden operation for real and writes
// one "name=ALLOWED|DENIED" line per attempt to the output
// file. Every attempt must be DENIED by the installed
// ACLs/DACLs. A Go binary (not PowerShell) is used because
// launching powershell.exe as another user in a
// non-interactive session fails DLL initialization
// (STATUS_DLL_INIT_FAILED) on the smoke runners.
func runProbe(outFile, pdRoot, pfRoot string) int {
	results := []string{}
	attempt := func(name string, body func() error) {
		if err := body(); err != nil {
			results = append(results, name+"=DENIED")
		} else {
			results = append(results, name+"=ALLOWED")
		}
	}
	read := func(rel string) func() error {
		return func() error {
			_, err := os.ReadFile(filepath.Join(pdRoot, rel))
			return err
		}
	}
	attempt("read-config", read("config.yaml"))
	attempt("read-identity", read(`state\identity\identity.key`))
	attempt("read-audit", read(`state\audit.log`))
	attempt("read-helper-state", read(`helper\state\state.json`))
	attempt("read-helper-allowlist", read(`helper\allowlist.json`))
	write := func(rel string) func() error {
		return func() error {
			p := filepath.Join(pdRoot, rel)
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				return err
			}
			return os.Remove(p)
		}
	}
	attempt("write-root", write("probe-write.txt"))
	attempt("write-state", write(`state\probe-write.txt`))
	attempt("exec-helper", func() error {
		return exec.Command(filepath.Join(pfRoot, "sealrun-helper.exe"), "--version").Run()
	})
	attempt("open-pipe", func() error {
		f, err := os.OpenFile(`\\.\pipe\sealrun-helper`, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		return f.Close()
	})
	scExe := os.Getenv("SystemRoot") + `\System32\sc.exe`
	attempt("stop-service", func() error {
		return exec.Command(scExe, "stop", "Sealrun").Run()
	})
	attempt("config-service", func() error {
		return exec.Command(scExe, "config", "Sealrun", "start=", "disabled").Run()
	})
	content := ""
	for _, r := range results {
		content += r + "\r\n"
	}
	if err := os.WriteFile(outFile, []byte(content), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "probe: cannot write output:", err)
		return 1
	}
	return 0
}
