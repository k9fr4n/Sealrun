package buildinfo

import "testing"

func TestDefaultsNonEmpty(t *testing.T) {
	if Version == "" {
		t.Error("Version default is empty")
	}
	if Commit == "" {
		t.Error("Commit default is empty")
	}
}

func TestVersionLine(t *testing.T) {
	originalVersion, originalCommit := Version, Commit
	t.Cleanup(func() {
		Version = originalVersion
		Commit = originalCommit
	})
	Version = "0.1.0-dev"
	Commit = "unknown"

	tests := []struct {
		name string
		goos string
		arch string
		want string
	}{
		{name: "linux amd64", goos: "linux", arch: "amd64", want: "sealrun version 0.1.0-dev (commit unknown, linux/amd64)"},
		{name: "linux arm64", goos: "linux", arch: "arm64", want: "sealrun version 0.1.0-dev (commit unknown, linux/arm64)"},
		{name: "windows amd64", goos: "windows", arch: "amd64", want: "sealrun version 0.1.0-dev (commit unknown, windows/amd64)"},
		{name: "windows arm64", goos: "windows", arch: "arm64", want: "sealrun version 0.1.0-dev (commit unknown, windows/arm64)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := VersionLine(tc.goos, tc.arch); got != tc.want {
				t.Errorf("VersionLine(%q, %q) = %q, want %q", tc.goos, tc.arch, got, tc.want)
			}
		})
	}
}
