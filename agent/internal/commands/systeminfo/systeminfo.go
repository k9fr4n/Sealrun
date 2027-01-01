// Package systeminfo implements the native system.info command: read-only
// collection of a small fixed set of host fields, standard library only,
// no shell and no subprocess. The shared collector and pure parsers live
// here (no build tag) so they are tested on both CI systems; the
// per-OS files only wire the production collector (real file paths on
// Linux, LazyDLL calls on Windows, a stub elsewhere).
package systeminfo

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// CommandID is the catalogue identifier of this command.
const CommandID = "system.info"

// Linux source paths and their read caps (pinned).
const (
	osReleasePath  = "/etc/os-release"
	kernelRelease  = "/proc/sys/kernel/osrelease"
	uptimePath     = "/proc/uptime"
	procStatPath   = "/proc/stat"
	maxOSRelease   = 64 << 10 // 64 KiB
	maxKernelRel   = 4 << 10  // 4 KiB
	maxUptimeBytes = 4 << 10  // 4 KiB
	maxProcStat    = 1 << 20  // 1 MiB
	zeroTimeString = "0001-01-01T00:00:00Z"
)

// Data is the system.info result object. Field order is the pinned JSON
// order; there are no extra and no missing fields.
type Data struct {
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version"`
	Arch          string `json:"arch"`
	KernelVersion string `json:"kernel_version"`
	AgentVersion  string `json:"agent_version"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	BootTime      string `json:"boot_time"`
}

// Command is the system.info implementation.
type Command struct {
	collector *collector
}

// New returns the system.info command wired for the host platform.
func New() *Command {
	return &Command{collector: newCollector()}
}

// ID returns the command identifier.
func (c *Command) ID() string { return CommandID }

// Execute collects system information. Defence in depth: any parameter
// object other than {} (after trimming whitespace) is refused with
// parameters_invalid, even though the runner already validated against
// the catalogue schema.
func (c *Command) Execute(ctx context.Context, params json.RawMessage) (any, error) {
	if strings.TrimSpace(string(params)) != "{}" {
		return nil, rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
	}
	if c == nil || c.collector == nil {
		return nil, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	}
	return c.collector.collect(ctx)
}

// collector is the testability seam: the shared collector depends on
// these injected functions plus the agent version string. Production
// wiring passes os.ReadFile, os.Hostname and time.Now (see the per-OS
// files); tests pass fixture maps keyed by the exact Linux paths and
// stub Windows API functions, so no test reads the real /etc or /proc
// except the host integration tests. The platform field selects the
// Linux or Windows collection branch, which lets the shared degradation
// tests exercise both branches on either CI operating system.
type collector struct {
	platform       string
	readFile       func(path string) ([]byte, error)
	hostname       func() (string, error)
	now            func() time.Time
	agentVersion   string
	windowsVersion func() (major, minor, build uint32, ok bool)
	tickCount64    func() (milliseconds uint64, ok bool)
}

// newCollectorFields returns a collector with the production hostname,
// clock and agent version and the given platform; the per-OS files fill
// in the platform hooks.
func newCollectorFields(platform string) *collector {
	return &collector{
		platform:     platform,
		hostname:     os.Hostname,
		now:          time.Now,
		agentVersion: buildinfo.Version,
	}
}

func (c *collector) collect(ctx context.Context) (Data, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	switch c.platform {
	case "linux":
		return c.collectLinux(ctx)
	case "windows":
		return c.collectWindows(ctx)
	default:
		return Data{}, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	}
}

// baseData fills the fields common to both platforms. A hostname failure
// (or an empty hostname after trimming) fails the whole command.
func (c *collector) baseData() (Data, error) {
	hostFn := c.hostname
	if hostFn == nil {
		hostFn = os.Hostname
	}
	hostname, err := hostFn()
	hostname = strings.TrimSpace(hostname)
	if err != nil || hostname == "" {
		return Data{}, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	}
	version := c.agentVersion
	if version == "" {
		version = buildinfo.Version
	}
	return Data{
		Hostname:     hostname,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		AgentVersion: version,
		BootTime:     zeroTimeString,
	}, nil
}

func (c *collector) readOrEmpty(path string) []byte {
	if c.readFile == nil {
		return nil
	}
	data, err := c.readFile(path)
	if err != nil {
		return nil
	}
	return data
}

// collectLinux reads the four pinned Linux sources through the injected
// readFile and feeds the pure parsers. Each field degrades independently
// except hostname. The context is checked before collection and between
// file reads.
func (c *collector) collectLinux(ctx context.Context) (Data, error) {
	if err := ctx.Err(); err != nil {
		return Data{}, err
	}
	data, err := c.baseData()
	if err != nil {
		return Data{}, err
	}
	data.OSVersion = parseOSRelease(c.readOrEmpty(osReleasePath))
	if err := ctx.Err(); err != nil {
		return Data{}, err
	}
	data.KernelVersion = parseKernelRelease(c.readOrEmpty(kernelRelease))
	if err := ctx.Err(); err != nil {
		return Data{}, err
	}
	if seconds, ok := parseUptime(c.readOrEmpty(uptimePath)); ok {
		data.UptimeSeconds = seconds
	}
	if err := ctx.Err(); err != nil {
		return Data{}, err
	}
	if boot, ok := parseBootTime(c.readOrEmpty(procStatPath)); ok {
		data.BootTime = formatBootTime(boot)
	}
	return data, nil
}

// collectWindows uses the injected LazyDLL-backed version and tick
// functions (wired in systeminfo_windows.go). Both version fields share
// the one RtlGetVersion triplet in v0.1; each field degrades
// independently except hostname.
func (c *collector) collectWindows(ctx context.Context) (Data, error) {
	if err := ctx.Err(); err != nil {
		return Data{}, err
	}
	data, err := c.baseData()
	if err != nil {
		return Data{}, err
	}
	// On Windows the OS field is runtime.GOOS by construction; when the
	// shared tests exercise this branch on a Linux host they override
	// nothing, so keep the runtime value (production) — tests assert
	// against the branch, not the host, for degraded fields.
	if c.windowsVersion != nil {
		if err := ctx.Err(); err != nil {
			return Data{}, err
		}
		if major, minor, build, ok := c.windowsVersion(); ok && major != 0 {
			version := formatWindowsVersion(major, minor, build)
			data.OSVersion = version
			data.KernelVersion = version
		}
	}
	if c.tickCount64 != nil {
		if err := ctx.Err(); err != nil {
			return Data{}, err
		}
		if ms, ok := c.tickCount64(); ok {
			seconds := int64(ms / 1000)
			data.UptimeSeconds = seconds
			nowFn := c.now
			if nowFn == nil {
				nowFn = time.Now
			}
			boot := nowFn().UTC().Add(-time.Duration(seconds) * time.Second).Truncate(time.Second)
			data.BootTime = formatBootTime(boot)
		}
	}
	return data, nil
}

func formatBootTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// formatWindowsVersion formats an RtlGetVersion triplet exactly as
// "<major>.<minor>.<build>".
func formatWindowsVersion(major, minor, build uint32) string {
	return fmt.Sprintf("%d.%d.%d", major, minor, build)
}

func containsControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// parseOSRelease returns PRETTY_NAME if present and non-empty after
// trimming, else VERSION_ID if present and non-empty, else "". Lines are
// KEY=VALUE; blank lines, # comments and lines without = are ignored,
// keys are case-sensitive and the first occurrence of a key wins. Values
// may be unquoted, single-quoted (literal) or double-quoted (unescape
// \", \\, \$, \` only; any other backslash sequence is kept verbatim).
// Oversized input, invalid UTF-8 in the file, or control characters in
// the chosen value are field failures ("").
func parseOSRelease(data []byte) string {
	if len(data) == 0 || len(data) > maxOSRelease {
		return ""
	}
	if !utf8.Valid(data) {
		return ""
	}
	seen := make(map[string]string)
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		idx := strings.Index(line, "=")
		if idx < 0 {
			continue
		}
		key := line[:idx]
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = parseOSReleaseValue(line[idx+1:])
	}
	chosen := strings.TrimSpace(seen["PRETTY_NAME"])
	if chosen == "" {
		chosen = strings.TrimSpace(seen["VERSION_ID"])
	}
	if chosen == "" || containsControl(chosen) {
		return ""
	}
	return chosen
}

func parseOSReleaseValue(raw string) string {
	v := strings.TrimSpace(raw)
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1]
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		inner := v[1 : len(v)-1]
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			c := inner[i]
			if c == '\\' && i+1 < len(inner) {
				next := inner[i+1]
				switch next {
				case '"', '\\', '$', '`':
					b.WriteByte(next)
					i++
					continue
				}
			}
			b.WriteByte(c)
		}
		return b.String()
	}
	return v
}

// parseKernelRelease returns the trimmed whole content, or "" for empty,
// oversized, invalid UTF-8 or control-character content.
func parseKernelRelease(data []byte) string {
	if len(data) == 0 || len(data) > maxKernelRel {
		return ""
	}
	if !utf8.Valid(data) {
		return ""
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || containsControl(trimmed) {
		return ""
	}
	return trimmed
}

// parseUptime parses the first whitespace-separated field of /proc/uptime
// as a float, rejecting missing, unparsable, negative, NaN or Inf values.
// The result is floored to whole seconds.
func parseUptime(data []byte) (int64, bool) {
	if len(data) == 0 || len(data) > maxUptimeBytes {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	if v >= float64(math.MaxInt64) {
		return 0, false
	}
	return int64(math.Floor(v)), true
}

// parseBootTime returns the btime from /proc/stat (first line starting
// exactly with "btime " at line start) as a UTC time. Missing,
// unparsable or <= 0 values are failures.
func parseBootTime(data []byte) (time.Time, bool) {
	if len(data) == 0 || len(data) > maxProcStat {
		return time.Time{}, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "btime ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return time.Time{}, false
		}
		sec, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || sec <= 0 {
			return time.Time{}, false
		}
		return time.Unix(sec, 0).UTC(), true
	}
	return time.Time{}, false
}
