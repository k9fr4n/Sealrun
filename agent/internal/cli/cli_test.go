package cli

import (
	"bytes"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
)

func TestUsageTextContainsRequiredElements(t *testing.T) {
	required := []string{
		"sealrun",
		"Sealrun agent — standalone v0.1 development build",
		"--help",
		"--version",
		"No commands are available yet in this build.",
	}
	for _, want := range required {
		if !strings.Contains(usageText, want) {
			t.Errorf("usage text does not contain %q", want)
		}
	}
	if !strings.HasSuffix(usageText, "\n") {
		t.Error("usage text does not end with a newline")
	}
}

func TestRun(t *testing.T) {
	versionLine := fmt.Sprintf("sealrun version %s (commit %s, linux/amd64)\n", buildinfo.Version, buildinfo.Commit)
	unknown := func(arg string) string {
		return fmt.Sprintf("sealrun: unknown argument %q\n%s", arg, usageText)
	}
	unexpected := func(arg string) string {
		return fmt.Sprintf("sealrun: unexpected argument %q\n%s", arg, usageText)
	}

	tests := []struct {
		name       string
		args       []string
		wantExit   int
		wantStdout string
		wantStderr string
	}{
		{name: "no args", args: nil, wantExit: 0, wantStdout: usageText},
		{name: "double dash help", args: []string{"--help"}, wantExit: 0, wantStdout: usageText},
		{name: "short h", args: []string{"-h"}, wantExit: 0, wantStdout: usageText},
		{name: "help command", args: []string{"help"}, wantExit: 0, wantStdout: usageText},
		{name: "double dash version", args: []string{"--version"}, wantExit: 0, wantStdout: versionLine},
		{name: "single dash version", args: []string{"-version"}, wantExit: 0, wantStdout: versionLine},
		{name: "version command", args: []string{"version"}, wantExit: 0, wantStdout: versionLine},
		{name: "unknown flag", args: []string{"--nonsense"}, wantExit: 2, wantStderr: unknown("--nonsense")},
		{name: "unknown command", args: []string{"foo"}, wantExit: 2, wantStderr: unknown("foo")},
		{name: "run is not available yet", args: []string{"run", "system.info"}, wantExit: 2, wantStderr: unknown("run")},
		{name: "extra arg after --help", args: []string{"--help", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after -h", args: []string{"-h", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after help", args: []string{"help", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after --version", args: []string{"--version", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after -version", args: []string{"-version", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after version", args: []string{"version", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			gotExit := run(tc.args, &stdout, &stderr, "linux", "amd64")
			if gotExit != tc.wantExit {
				t.Errorf("exit code = %d, want %d", gotExit, tc.wantExit)
			}
			if stdout.String() != tc.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tc.wantStdout)
			}
			if stderr.String() != tc.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestRunExportedUsesRuntimePlatform(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := Run([]string{"--version"}, &stdout, &stderr); got != 0 {
		t.Fatalf("exit code = %d, want 0", got)
	}
	want := buildinfo.VersionLine(runtime.GOOS, runtime.GOARCH) + "\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}
