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
	originalVersion, originalCommit, originalBuild := Version, Commit, BuildNumber
	t.Cleanup(func() {
		Version = originalVersion
		Commit = originalCommit
		BuildNumber = originalBuild
	})
	Version = "0.1.0-dev"
	Commit = "unknown"
	BuildNumber = "1000"

	tests := []struct {
		name string
		goos string
		arch string
		want string
	}{
		{name: "linux amd64", goos: "linux", arch: "amd64", want: "sealrun version 0.1.0-dev (build 1000, commit unknown, linux/amd64)"},
		{name: "linux arm64", goos: "linux", arch: "arm64", want: "sealrun version 0.1.0-dev (build 1000, commit unknown, linux/arm64)"},
		{name: "windows amd64", goos: "windows", arch: "amd64", want: "sealrun version 0.1.0-dev (build 1000, commit unknown, windows/amd64)"},
		{name: "windows arm64", goos: "windows", arch: "arm64", want: "sealrun version 0.1.0-dev (build 1000, commit unknown, windows/arm64)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := VersionLine(tc.goos, tc.arch); got != tc.want {
				t.Errorf("VersionLine(%q, %q) = %q, want %q", tc.goos, tc.arch, got, tc.want)
			}
		})
	}
}

func TestBuildNumberValue(t *testing.T) {
	original := BuildNumber
	t.Cleanup(func() { BuildNumber = original })
	tests := []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"0", 0, true}, {"1", 1, true}, {"999999999", 999999999, true},
		{"1000000", 1000000, true}, {"", 0, false}, {"00", 0, false},
		{"01", 0, false}, {"-1", 0, false}, {"+1", 0, false},
		{"1000000000", 0, false}, {"abc", 0, false}, {"1.0", 0, false},
		{" 1", 0, false}, {"1 ", 0, false},
	}
	for _, tc := range tests {
		BuildNumber = tc.in
		got, ok := BuildNumberValue()
		if got != tc.want || ok != tc.ok {
			t.Errorf("BuildNumberValue(%q) = %d,%v want %d,%v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestEncodeVersionBuild(t *testing.T) {
	tests := []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"0.0.0", 0, true}, {"0.1.0", 1000, true}, {"1.2.3", 1002003, true},
		{"999.999.999", 999999999, true}, {"10.20.30", 10020030, true},
		{"1.2", 0, false}, {"1.2.3.4", 0, false}, {"v1.2.3", 0, false},
		{"01.2.3", 0, false}, {"1.02.3", 0, false}, {"1.2.03", 0, false},
		{"1000.0.0", 0, false}, {"1.1000.0", 0, false}, {"-1.0.0", 0, false},
		{"", 0, false}, {"1..3", 0, false}, {"a.b.c", 0, false},
		{"1.2.3-dev", 0, false}, {"0.0.9", 9, true},
	}
	for _, tc := range tests {
		got, ok := EncodeVersionBuild(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("EncodeVersionBuild(%q) = %d,%v want %d,%v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
