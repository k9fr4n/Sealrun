package winservice

// Event Log reporting (phase 3, issue #43 amendment I'):
// pinned event IDs with insertion strings and no message
// file. Event Viewer may show the generic wrapper around
// the insertion strings; that cosmetic limitation is
// documented in docs/windows-packaging.md. Messages carry
// lifecycle state and reason codes only — never secrets or
// parameter values. Reporting is best-effort: a failure to
// write an event (for example an unregistered source in a
// foreground unit test) never changes program behaviour.
const (
	EventError   = 0x0001 // EVENTLOG_ERROR_TYPE
	EventWarning = 0x0002 // EVENTLOG_WARNING_TYPE
	EventInfo    = 0x0004 // EVENTLOG_INFORMATION_TYPE
)

// LogEvent writes one event with insertion strings to the
// Application log under source. It never returns an error.
func LogEvent(source string, id uint32, severity uint16, strings ...string) {
	logEventPlatform(source, id, severity, strings)
}
