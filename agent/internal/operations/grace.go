// The updates_install completion-grace predicate (issue #69
// iteration 2, minor 10): an installation that started inside
// a maintenance window may complete up to
// UpdatesCompletionGrace (120 minutes) after that window ends.
// The jobs pipeline checks window containment of the start
// instant directly at admission (step 20e); CompletionAllowed
// is the predicate 4B.4 will consume for completion grace
// inside a running installation, which pins the per-platform
// start point.
package operations

import (
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/policy"
)

// CompletionAllowed reports whether an updates installation
// that started at startedAt may still be completing at at:
// startedAt must lie inside at least one configured window,
// and at must not be after that window's end (the latest end
// among containing windows) plus UpdatesCompletionGrace.
func CompletionAllowed(windows []policy.MaintenanceWindow, startedAt, at time.Time) bool {
	if startedAt.IsZero() {
		return false
	}
	var deadline time.Time
	for _, w := range windows {
		if !w.Contains(startedAt) {
			continue
		}
		end, ok := windowEndInstant(w, startedAt)
		if !ok {
			continue
		}
		if end.After(deadline) {
			deadline = end
		}
	}
	if deadline.IsZero() {
		return false
	}
	return !at.After(deadline.Add(UpdatesCompletionGrace))
}

func windowEndInstant(w policy.MaintenanceWindow, day time.Time) (time.Time, bool) {
	if len(w.End) != 5 || w.End[2] != ':' {
		return time.Time{}, false
	}
	digit := func(c byte) bool { return '0' <= c && c <= '9' }
	if !digit(w.End[0]) || !digit(w.End[1]) || !digit(w.End[3]) || !digit(w.End[4]) {
		return time.Time{}, false
	}
	hour := int(w.End[0]-'0')*10 + int(w.End[1]-'0')
	minute := int(w.End[3]-'0')*10 + int(w.End[4]-'0')
	utc := day.UTC()
	return time.Date(utc.Year(), utc.Month(), utc.Day(), hour, minute, 0, 0, time.UTC), true
}
