package logsquery

import (
	"fmt"
	"strings"
	"time"
)

// windowsChannelFor maps an effective source to its fixed
// Windows Event Log channel. The mapping is compiled in
// and exhaustive; journal has no Windows backend.
func windowsChannelFor(source string) (string, bool) {
	switch source {
	case "system":
		return "System", true
	case "security", "auth":
		return "Security", true
	case "application":
		return "Application", true
	case "journal":
		return "", false
	}
	return "", false
}

// authEventIDs is the compiled logon/logoff identifier set
// for the auth source on Windows.
var authEventIDs = []int{4624, 4625, 4634, 4647, 4648, 4672, 4776, 4778, 4779}

// windowsLevelBound returns the compiled XPath level bound
// for a minimum level rank (debug=5 down to critical=1).
func windowsLevelBound(minLevel int) (int, bool) {
	switch minLevel {
	case levelCritical:
		return 1, true
	case levelError:
		return 2, true
	case levelWarning:
		return 3, true
	case levelInfo:
		return 4, true
	case levelDebug:
		return 5, true
	}
	return 0, false
}

// levelRankFromWindows maps an event Level property value
// to the normalised rank. Level 0 ("log always") and any
// out-of-range value normalise to info and are never
// promoted.
func levelRankFromWindows(level int) int {
	switch level {
	case 1:
		return levelCritical
	case 2:
		return levelError
	case 3:
		return levelWarning
	case 5:
		return levelDebug
	default:
		return levelInfo
	}
}

// buildXPath compiles the fixed query shape locally from
// the validated source enum, level floor and window only:
// no server-supplied string ever enters the predicate.
// Level 0 is treated as info: it is included exactly when
// the bound admits info (minLevel info or debug), which
// the predicate encodes explicitly.
func buildXPath(source string, minLevel int, start, end time.Time) (string, bool) {
	if source == "journal" {
		return "", false
	}
	if _, ok := windowsChannelFor(source); !ok {
		return "", false
	}
	bound, ok := windowsLevelBound(minLevel)
	if !ok {
		return "", false
	}
	if !start.Before(end) {
		return "", false
	}
	var levelPredicate string
	if bound >= 4 {
		levelPredicate = fmt.Sprintf("((Level>=1 and Level<=%d) or Level=0)", bound)
	} else {
		levelPredicate = fmt.Sprintf("(Level>=1 and Level<=%d)", bound)
	}
	startText := start.UTC().Format(time.RFC3339)
	endText := end.UTC().Format(time.RFC3339)
	predicate := fmt.Sprintf("%s and TimeCreated[@SystemTime>='%s' and @SystemTime<'%s']",
		levelPredicate, startText, endText)
	if source == "auth" {
		ids := make([]string, len(authEventIDs))
		for i, id := range authEventIDs {
			ids[i] = fmt.Sprintf("EventID=%d", id)
		}
		predicate += " and (" + strings.Join(ids, " or ") + ")"
	}
	return "*[System[" + predicate + "]]", true
}
