package systeminfo

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func TestParseOSRelease(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "pretty unquoted", in: "PRETTY_NAME=Debian GNU/Linux 12 (bookworm)\nVERSION_ID=12\n", want: "Debian GNU/Linux 12 (bookworm)"},
		{name: "pretty double quoted", in: `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"` + "\n", want: "Debian GNU/Linux 12 (bookworm)"},
		{name: "pretty single quoted literal", in: `PRETTY_NAME='Debian $HOME \n'` + "\n", want: `Debian $HOME \n`},
		{name: "double quoted escapes", in: "PRETTY_NAME=\"a \\\"b\\\" \\\\ \\$ \\` \\n end\"\n", want: "a \"b\" \\ $ ` \\n end"},
		{name: "comments and blanks ignored", in: "# comment\n\nVERSION_ID=12\n", want: "12"},
		{name: "line without equals ignored", in: "garbage line\nVERSION_ID=12\n", want: "12"},
		{name: "duplicate first wins", in: "PRETTY_NAME=First\nPRETTY_NAME=Second\n", want: "First"},
		{name: "missing pretty falls back to version id", in: "VERSION_ID=12\nNAME=Debian\n", want: "12"},
		{name: "empty pretty falls back", in: "PRETTY_NAME=\nVERSION_ID=12\n", want: "12"},
		{name: "both missing", in: "NAME=Debian\n", want: ""},
		{name: "keys case sensitive", in: "pretty_name=lower\nversion_id=12\n", want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseOSRelease([]byte(tc.in)); got != tc.want {
				t.Errorf("parseOSRelease(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseOSReleaseFailures(t *testing.T) {
	if got := parseOSRelease([]byte{'P', 0xff}); got != "" {
		t.Errorf("invalid UTF-8: got %q, want \"\"", got)
	}
	oversized := "PRETTY_NAME=" + strings.Repeat("x", maxOSRelease)
	if got := parseOSRelease([]byte(oversized)); got != "" {
		t.Errorf("oversized: got %q, want \"\"", got)
	}
	if got := parseOSRelease([]byte("PRETTY_NAME=a\x01b\n")); got != "" {
		t.Errorf("control character: got %q, want \"\"", got)
	}
}

func TestParseKernelRelease(t *testing.T) {
	if got := parseKernelRelease([]byte("  6.1.0-18-amd64\n")); got != "6.1.0-18-amd64" {
		t.Errorf("trimmed = %q", got)
	}
	if got := parseKernelRelease([]byte("a b c\n")); got != "a b c" {
		t.Errorf("internal spaces = %q, want preserved", got)
	}
	for name, in := range map[string][]byte{
		"empty":     []byte(" \n"),
		"control":   []byte("a\tb"),
		"utf8":      {0xff},
		"oversized": []byte(strings.Repeat("x", maxKernelRel+1)),
	} {
		if got := parseKernelRelease(in); got != "" {
			t.Errorf("%s: got %q, want \"\"", name, got)
		}
	}
}

func TestParseUptime(t *testing.T) {
	okCases := map[string]int64{
		"123.45 678.9\n": 123,
		"0 0\n":          0,
		"86400.99 1\n":   86400,
	}
	for in, want := range okCases {
		got, ok := parseUptime([]byte(in))
		if !ok || got != want {
			t.Errorf("parseUptime(%q) = %d,%v want %d,true", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "-1 0\n", "NaN 0\n", "+Inf 0\n", "garbage\n", "1e9999 0\n"} {
		if got, ok := parseUptime([]byte(in)); ok {
			t.Errorf("parseUptime(%q) = %d,true want failure", in, got)
		}
	}
}

func TestParseBootTime(t *testing.T) {
	in := "cpu 1\nbtime 1766966400\nprocesses 1\n"
	got, ok := parseBootTime([]byte(in))
	if !ok {
		t.Fatal("parseBootTime not ok")
	}
	if want := time.Unix(1766966400, 0).UTC(); !got.Equal(want) {
		t.Errorf("parseBootTime = %v, want %v", got, want)
	}
	for name, in := range map[string]string{
		"absent":            "cpu 1\n",
		"malformed":         "btime nope\n",
		"zero":              "btime 0\n",
		"negative":          "btime -5\n",
		"not at line start": "xbtime 1766966400\n",
		"leading space":     " btime 1766966400\n",
	} {
		if _, ok := parseBootTime([]byte(in)); ok {
			t.Errorf("%s: got ok, want failure", name)
		}
	}
}

func TestFormatWindowsVersion(t *testing.T) {
	if got := formatWindowsVersion(10, 0, 26100); got != "10.0.26100" {
		t.Errorf("formatWindowsVersion = %q, want 10.0.26100", got)
	}
}

// fixtureCollector builds a Linux-branch collector over a file map.
func fixtureCollector(files map[string]string, hostnameFn func() (string, error)) *collector {
	return &collector{
		platform: "linux",
		readFile: func(path string) ([]byte, error) {
			content, ok := files[path]
			if !ok {
				return nil, os.ErrNotExist
			}
			return []byte(content), nil
		},
		hostname:     hostnameFn,
		now:          func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
		agentVersion: "0.1.0-dev",
	}
}

func goodFiles() map[string]string {
	return map[string]string{
		osReleasePath: "PRETTY_NAME=Test OS 1\n",
		kernelRelease: "6.1.0\n",
		uptimePath:    "100.9 200\n",
		procStatPath:  "btime 1766966400\n",
	}
}

func hostOK() func() (string, error) {
	return func() (string, error) { return "test-host", nil }
}

func TestCollectorLinuxSuccess(t *testing.T) {
	c := fixtureCollector(goodFiles(), hostOK())
	cmd := &Command{collector: c}
	raw, err := cmd.Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	data, ok := raw.(Data)
	if !ok {
		t.Fatalf("Execute data type %T, want Data", raw)
	}
	if data.Hostname != "test-host" || data.OSVersion != "Test OS 1" || data.KernelVersion != "6.1.0" {
		t.Errorf("unexpected data %+v", data)
	}
	if data.UptimeSeconds != 100 {
		t.Errorf("uptime = %d, want 100", data.UptimeSeconds)
	}
	if want := time.Unix(1766966400, 0).UTC().Format(time.RFC3339); data.BootTime != want {
		t.Errorf("boot_time = %q, want %q", data.BootTime, want)
	}
	if data.AgentVersion != "0.1.0-dev" {
		t.Errorf("agent_version = %q", data.AgentVersion)
	}
}

func TestCollectorLinuxDegradation(t *testing.T) {
	cases := []struct {
		name   string
		delete string
		check  func(t *testing.T, d Data)
	}{
		{
			name:   "os-release missing",
			delete: osReleasePath,
			check: func(t *testing.T, d Data) {
				if d.OSVersion != "" {
					t.Errorf("os_version = %q, want \"\"", d.OSVersion)
				}
			},
		},
		{
			name:   "kernel missing",
			delete: kernelRelease,
			check: func(t *testing.T, d Data) {
				if d.KernelVersion != "" {
					t.Errorf("kernel_version = %q, want \"\"", d.KernelVersion)
				}
			},
		},
		{
			name:   "uptime missing",
			delete: uptimePath,
			check: func(t *testing.T, d Data) {
				if d.UptimeSeconds != 0 {
					t.Errorf("uptime = %d, want 0", d.UptimeSeconds)
				}
			},
		},
		{
			name:   "stat missing",
			delete: procStatPath,
			check: func(t *testing.T, d Data) {
				if d.BootTime != zeroTimeString {
					t.Errorf("boot_time = %q, want zero time", d.BootTime)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := goodFiles()
			delete(files, tc.delete)
			cmd := &Command{collector: fixtureCollector(files, hostOK())}
			raw, err := cmd.Execute(context.Background(), json.RawMessage(`{}`))
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			data, _ := raw.(Data)
			tc.check(t, data)
			if data.Hostname != "test-host" {
				t.Errorf("hostname degraded unexpectedly: %+v", data)
			}
		})
	}
}

func TestCollectorHostnameFailure(t *testing.T) {
	cases := map[string]func() (string, error){
		"error": func() (string, error) { return "", os.ErrNotExist },
		"empty": func() (string, error) { return "  ", nil },
	}
	for name, fn := range cases {
		cmd := &Command{collector: fixtureCollector(goodFiles(), fn)}
		_, err := cmd.Execute(context.Background(), json.RawMessage(`{}`))
		if got := rejection.CodeOf(err); got != rejection.CodeExecutionFailed {
			t.Errorf("%s: code = %q, want execution_failed (err %v)", name, got, err)
		}
	}
}

func TestExecuteParamsRefusal(t *testing.T) {
	cmd := &Command{collector: fixtureCollector(goodFiles(), hostOK())}
	for _, params := range []string{`{"x":1}`, ` {"hostname":"x"} `, `[]`, `"x"`} {
		_, err := cmd.Execute(context.Background(), json.RawMessage(params))
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("params %s: code = %q, want parameters_invalid (err %v)", params, got, err)
		}
	}
	for _, params := range []string{`{}`, "  {}\n\t"} {
		if _, err := cmd.Execute(context.Background(), json.RawMessage(params)); err != nil {
			t.Errorf("params %q: unexpected error %v", params, err)
		}
	}
}

func TestCollectorWindowsBranchDegradation(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	mk := func(versionFn func() (uint32, uint32, uint32, bool), tickFn func() (uint64, bool)) *Command {
		return &Command{collector: &collector{
			platform:       "windows",
			hostname:       hostOK(),
			now:            func() time.Time { return now },
			agentVersion:   "0.1.0-dev",
			windowsVersion: versionFn,
			tickCount64:    tickFn,
		}}
	}
	okVersion := func() (uint32, uint32, uint32, bool) { return 10, 0, 26100, true }
	badVersion := func() (uint32, uint32, uint32, bool) { return 0, 0, 0, false }
	okTick := func() (uint64, bool) { return 90061000, true }
	badTick := func() (uint64, bool) { return 0, false }

	raw, err := mk(okVersion, okTick).Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	data := raw.(Data)
	if data.OSVersion != "10.0.26100" || data.KernelVersion != "10.0.26100" {
		t.Errorf("version fields = %q/%q", data.OSVersion, data.KernelVersion)
	}
	if data.UptimeSeconds != 90061 {
		t.Errorf("uptime = %d, want 90061", data.UptimeSeconds)
	}
	if want := now.Add(-90061 * time.Second).Format(time.RFC3339); data.BootTime != want {
		t.Errorf("boot_time = %q, want %q", data.BootTime, want)
	}

	raw, err = mk(badVersion, badTick).Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Execute degraded: %v", err)
	}
	data = raw.(Data)
	if data.OSVersion != "" || data.KernelVersion != "" || data.UptimeSeconds != 0 || data.BootTime != zeroTimeString {
		t.Errorf("degraded data = %+v", data)
	}
	if data.Hostname != "test-host" {
		t.Errorf("hostname = %q", data.Hostname)
	}
}

func TestCollectorCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cmd := &Command{collector: fixtureCollector(goodFiles(), hostOK())}
	if _, err := cmd.Execute(ctx, json.RawMessage(`{}`)); err == nil {
		t.Error("cancelled context: got nil error, want ctx.Err()")
	}
}
