// The terminate_process typed parameters, process-name and
// start-time grammars, compiled critical-process lists and
// lock-key derivation (issue #71). This leaf package is shared
// by the agent pipeline and the privileged helper so both
// sides enforce byte-identical rules; neither side imports
// the other's implementation package.
package helperipc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

// TerminateParams is the strict typed parameter object for
// process.terminate / terminate_process. SessionID is present
// only when the caller supplied session_id; omission is the
// no-session-constraint form (an explicit null never reaches
// here: it fails the strict extractors below).
type TerminateParams struct {
	PID         int64
	ProcessName string
	StartedAt   string
	Force       bool
	SessionID   uint64
	HasSession  bool
}

var terminateParamFields = map[string]bool{
	"pid":          true,
	"process_name": true,
	"started_at":   true,
	"force":        true,
	"session_id":   true,
}

// OperationTerminateParams strictly extracts the typed
// terminate parameters: exactly pid (plain integer, 2..4194304),
// process_name (grammar below), started_at (exact RFC 3339 UTC
// second form, year at least 2000), force (strict boolean) and
// optional session_id (plain unsigned integer, at most
// 4294967295). Nulls, unknown fields, duplicates and wrong
// types all reject. The caller applies the future bound on
// started_at with StartedAtValid using its own clock.
func OperationTerminateParams(raw json.RawMessage) (TerminateParams, bool) {
	fields, ok := strictParamsObject(raw, terminateParamFields)
	if !ok {
		return TerminateParams{}, false
	}
	for _, required := range []string{"pid", "process_name", "started_at", "force"} {
		if _, present := fields[required]; !present {
			return TerminateParams{}, false
		}
	}
	pid, okPID := strictInt64Field(fields["pid"])
	if !okPID || pid < 2 || pid > 4194304 {
		return TerminateParams{}, false
	}
	name, okName := strictStringField(fields["process_name"])
	if !okName || !ProcessNameValid(name) {
		return TerminateParams{}, false
	}
	started, okStarted := strictStringField(fields["started_at"])
	if !okStarted || !StartedAtFormValid(started) {
		return TerminateParams{}, false
	}
	forceText := strings.TrimSpace(string(fields["force"]))
	var force bool
	switch forceText {
	case "true":
		force = true
	case "false":
		force = false
	default:
		return TerminateParams{}, false
	}
	out := TerminateParams{PID: pid, ProcessName: name, StartedAt: started, Force: force}
	if rawSession, present := fields["session_id"]; present {
		session, okSession := strictUint64Field(rawSession)
		if !okSession || session > 4294967295 {
			return TerminateParams{}, false
		}
		out.SessionID = session
		out.HasSession = true
	}
	return out, true
}

// ProcessNameValid reports whether s satisfies the pinned
// process_name grammar: valid UTF-8, 1..256 code points, no
// '/', no '\', no control character (U+0000..U+001F, U+007F),
// neither "." nor "..", and no leading or trailing space.
// Interior spaces and other printable characters are allowed.
func ProcessNameValid(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	count := utf8.RuneCountInString(s)
	if count < 1 || count > 256 {
		return false
	}
	if s == "." || s == ".." {
		return false
	}
	if strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
		return false
	}
	for _, r := range s {
		if r == '/' || r == '\\' {
			return false
		}
		if r <= 0x1F || r == 0x7F {
			return false
		}
	}
	return true
}

// ProcessAllowlistNameValid reports whether s matches the
// pinned allowlist grammar ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$
// used by policy sensitive_processes and by the helper
// allowed_processes list.
func ProcessAllowlistNameValid(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		if i == 0 {
			if !alpha {
				return false
			}
			continue
		}
		if !alpha && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ParseStartedAt parses the exact RFC 3339 UTC second form
// (strict parse plus reformat equality) and returns the time.
func ParseStartedAt(s string) (time.Time, bool) {
	if len(s) == 0 || s[len(s)-1] != 'Z' {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Format(time.RFC3339) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// StartedAtFormValid reports whether s is the exact RFC 3339
// UTC second form with a year of at least 2000 (no clock
// needed). Fractional seconds, non-Z offsets and dates before
// 2000-01-01 reject.
func StartedAtFormValid(s string) bool {
	t, ok := ParseStartedAt(s)
	return ok && t.Year() >= 2000
}

// StartedAtValid reports whether s satisfies StartedAtFormValid
// and is not more than 300 seconds after now.
func StartedAtValid(s string, now time.Time) bool {
	t, ok := ParseStartedAt(s)
	if !ok || t.Year() < 2000 {
		return false
	}
	if now.IsZero() {
		return true
	}
	return !t.After(now.Add(300 * time.Second))
}

// TerminateLockKey derives the raw family lock key for
// process_terminate from the REAL identity fields of a
// parameter object: decimal PID, started_at, process_name and
// session_id when supplied. Parsing is tolerant for lock
// purposes: a missing or malformed component renders as "?",
// mirroring the merged style, so two admissions built from
// the same effective parameters always agree. The raw key is
// only ever stored hashed agent-side.
func TerminateLockKey(raw json.RawMessage) string {
	fields := tolerantTerminateFields(raw)
	comp := func(name string) string {
		if v, present := fields[name]; present && v != "" {
			return v
		}
		return "?"
	}
	key := "process_terminate:" + comp("pid") + ":" +
		comp("started_at") + ":" + comp("process_name")
	if session, present := fields["session_id"]; present {
		if session == "" {
			session = "?"
		}
		key += ":" + session
	}
	return key
}

// tolerantTerminateFields extracts lock components without
// failing: plain-integer pid/session_id and string
// process_name/started_at when strictly typed, "" otherwise.
func tolerantTerminateFields(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return out
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return out
	}
	if v, ok := strictInt64Field(obj["pid"]); ok {
		out["pid"] = fmt.Sprintf("%d", v)
	}
	for _, name := range []string{"process_name", "started_at"} {
		if s, ok := strictStringField(obj[name]); ok {
			out[name] = s
		}
	}
	if rawSession, present := obj["session_id"]; present {
		if v, ok := strictUint64Field(rawSession); ok {
			out["session_id"] = fmt.Sprintf("%d", v)
		} else {
			out["session_id"] = ""
		}
	}
	return out
}

// ProcessNameDenied reports whether name is on the compiled
// critical-process list for the running platform. Other
// platforms fail closed with the union of both lists. The
// comparison is bytewise; the list cannot be shortened by any
// catalogue, policy, allowlist or authorisation.
func ProcessNameDenied(name string) bool {
	return ProcessNameDeniedFor(runtime.GOOS, name)
}

// ProcessNameDeniedFor is the GOOS-parameterised core, kept
// pure so tests can exercise both platform lists on any host.
func ProcessNameDeniedFor(goos, name string) bool {
	switch goos {
	case "linux":
		return processDeniedLinux(name)
	case "windows":
		return processDeniedWindows(name)
	default:
		return processDeniedLinux(name) || processDeniedWindows(name)
	}
}

func processDeniedLinux(name string) bool {
	switch name {
	case "init", "systemd", "kthreadd", "systemd-journal",
		"systemd-udevd", "systemd-logind", "dbus-daemon":
		return true
	}
	// Enumerated kernel prefixes, compared against the
	// truncated comm form exactly as reported.
	for _, prefix := range []string{
		"kworker/", "ksoftirqd/", "migration/", "rcu_",
		"watchdog/", "kcompactd", "khugepaged",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

var processDeniedWindowsNames = map[string]bool{
	"System": true, "Registry": true,
	"smss.exe": true, "csrss.exe": true, "wininit.exe": true,
	"winlogon.exe": true, "services.exe": true, "lsass.exe": true,
	"svchost.exe": true, "fontdrvhost.exe": true,
	"Memory Compression": true, "Secure System": true,
}

func processDeniedWindows(name string) bool {
	return processDeniedWindowsNames[name]
}

// AncestorOverlaps walks native parent PIDs from startPID (at
// most 64 steps, stopping at PID 1, PID 0 or a missing parent)
// and reports whether targetPID is on the chain. A cycle, an
// unreadable parent link or a walk exceeding the bound reports
// failed=true: ancestry that cannot be proven disjoint from
// the target is treated as overlapping it by callers.
func AncestorOverlaps(parentOf func(pid int64) (int64, bool), startPID, targetPID int64) (overlaps, failed bool) {
	if parentOf == nil {
		return false, true
	}
	seen := map[int64]struct{}{}
	cur := startPID
	for step := 0; step <= 64; step++ {
		if cur == targetPID {
			return true, false
		}
		if cur <= 1 {
			return false, false
		}
		if _, dup := seen[cur]; dup {
			return false, true
		}
		seen[cur] = struct{}{}
		ppid, ok := parentOf(cur)
		if !ok {
			return false, true
		}
		if ppid <= 0 {
			return false, false
		}
		cur = ppid
	}
	return false, true
}
