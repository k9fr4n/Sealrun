package logsquery

import (
	"strconv"
	"strings"
	"time"
)

// parsedLine is one successfully parsed syslog line. The
// hostname is consumed for shape and discarded; it is
// never retained.
type parsedLine struct {
	ts       time.Time
	provider string
	level    int
	hasLevel bool
	message  string
}

// parseSyslogLine parses exactly the two pinned line
// shapes: RFC 3164 style and ISO 8601 (rsyslog
// RSYSLOG_FileFormat) style, each with an optional <PRI>
// prefix. Anything else is unparseable. The RFC 3164 year
// is inferred as the most recent year placing the
// timestamp at or before windowEnd.
func parseSyslogLine(line []byte, windowEnd time.Time) (parsedLine, bool) {
	rest := line
	priLevel := 0
	hasPRI := false
	if len(rest) > 0 && rest[0] == '<' {
		end := 1
		for end < len(rest) && rest[end] != '>' {
			end++
		}
		if end >= len(rest) || end == 1 || end-1 > 3 {
			return parsedLine{}, false
		}
		for _, c := range rest[1:end] {
			if c < '0' || c > '9' {
				return parsedLine{}, false
			}
		}
		pri, err := strconv.Atoi(string(rest[1:end]))
		if err != nil || pri > 191 {
			return parsedLine{}, false
		}
		priLevel = priLevelToRank(pri % 8)
		hasPRI = true
		rest = rest[end+1:]
	}
	text := string(rest)
	// A zero timestamp is never a real collected time: the
	// ISO path parses "0001-01-01T00:00:00Z" to Go's zero
	// Time, which the fuzz invariant rejects. Guard both
	// paths uniformly at this layer.
	if parsed, ok := parseISO8601Body(text); ok && !parsed.ts.IsZero() {
		parsed.level = priLevel
		parsed.hasLevel = hasPRI
		if !hasPRI {
			parsed.level = keywordLevel(parsed.message)
		}
		return parsed, true
	}
	if parsed, ok := parseRFC3164Body(text, windowEnd); ok && !parsed.ts.IsZero() {
		parsed.level = priLevel
		parsed.hasLevel = hasPRI
		if !hasPRI {
			parsed.level = keywordLevel(parsed.message)
		}
		return parsed, true
	}
	return parsedLine{}, false
}

// priLevelToRank maps a PRI severity (0-7) to a rank:
// 0-2 critical, 3 error, 4 warning, 5-6 info, 7 debug.
func priLevelToRank(severity int) int {
	switch {
	case severity <= 2:
		return levelCritical
	case severity == 3:
		return levelError
	case severity == 4:
		return levelWarning
	case severity == 7:
		return levelDebug
	default:
		return levelInfo
	}
}

var keywordLevels = []struct {
	word  string
	level int
}{
	{"emerg", levelCritical},
	{"alert", levelCritical},
	{"crit", levelCritical},
	{"error", levelError},
	{"err", levelError},
	{"warning", levelWarning},
	{"warn", levelWarning},
	{"notice", levelInfo},
	{"info", levelInfo},
	{"debug", levelDebug},
}

// keywordLevel determines the level from a compiled
// keyword table matched at the start of the remainder,
// case-insensitively, followed by a non-letter. Unknown
// starts normalise to info and are never promoted.
func keywordLevel(message string) int {
	for _, entry := range keywordLevels {
		word := entry.word
		if len(message) < len(word) {
			continue
		}
		if !strings.EqualFold(message[:len(word)], word) {
			continue
		}
		if len(message) > len(word) {
			next := message[len(word)]
			if (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') {
				continue
			}
		}
		return entry.level
	}
	return levelInfo
}

var monthByAbbrev = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March,
	"Apr": time.April, "May": time.May, "Jun": time.June,
	"Jul": time.July, "Aug": time.August, "Sep": time.September,
	"Oct": time.October, "Nov": time.November, "Dec": time.December,
}

// parseRFC3164Body parses "Mmm dd hh:mm:ss host tag[pid]: msg".
func parseRFC3164Body(text string, windowEnd time.Time) (parsedLine, bool) {
	// Fixed 15-byte timestamp prefix: "Mmm dd hh:mm:ss".
	if len(text) < 16 {
		return parsedLine{}, false
	}
	month, ok := monthByAbbrev[text[0:3]]
	if !ok || text[3] != ' ' {
		return parsedLine{}, false
	}
	dayText := text[4:6]
	var day int
	if dayText[0] == ' ' {
		if dayText[1] < '0' || dayText[1] > '9' {
			return parsedLine{}, false
		}
		day = int(dayText[1] - '0')
	} else {
		if dayText[0] < '0' || dayText[0] > '9' || dayText[1] < '0' || dayText[1] > '9' {
			return parsedLine{}, false
		}
		day = int(dayText[0]-'0')*10 + int(dayText[1]-'0')
	}
	if day < 1 || day > 31 || text[6] != ' ' || text[9] != ':' || text[12] != ':' || text[15] != ' ' {
		return parsedLine{}, false
	}
	hour, okHour := twoDigits(text[7:9])
	minute, okMinute := twoDigits(text[10:12])
	second, okSecond := twoDigits(text[13:15])
	if !okHour || !okMinute || !okSecond || hour > 23 || minute > 59 || second > 59 {
		return parsedLine{}, false
	}
	rest := text[16:]
	tag, message, ok := splitHostTagMessage(rest)
	if !ok {
		return parsedLine{}, false
	}
	// Most recent year placing the timestamp at or before
	// windowEnd. RFC 3164 carries no zone; the value is
	// treated as UTC like every other collected time.
	year := windowEnd.Year()
	ts := time.Date(year, month, day, hour, minute, second, 0, time.UTC)
	if ts.After(windowEnd.UTC()) {
		year--
		ts = time.Date(year, month, day, hour, minute, second, 0, time.UTC)
	}
	if ts.Month() != month || ts.Day() != day {
		return parsedLine{}, false
	}
	return parsedLine{ts: ts, provider: tag, message: message}, true
}

// parseISO8601Body parses "RFC3339 host tag[pid]: msg".
func parseISO8601Body(text string) (parsedLine, bool) {
	space := strings.IndexByte(text, ' ')
	if space < 0 {
		return parsedLine{}, false
	}
	stampText := text[:space]
	if !strings.Contains(stampText, "T") {
		return parsedLine{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, stampText)
	if err != nil {
		return parsedLine{}, false
	}
	tag, message, ok := splitHostTagMessage(text[space+1:])
	if !ok {
		return parsedLine{}, false
	}
	return parsedLine{ts: ts.UTC(), provider: tag, message: message}, true
}

// splitHostTagMessage consumes "host tag[pid]: message".
// The hostname is validated in shape and discarded; the
// provider is the tag without an optional [pid]. Exactly
// one leading space of the message is the separator and
// is stripped when present.
func splitHostTagMessage(rest string) (string, string, bool) {
	space := strings.IndexByte(rest, ' ')
	if space <= 0 {
		return "", "", false
	}
	rest = rest[space+1:]
	colon := strings.IndexByte(rest, ':')
	if colon <= 0 {
		return "", "", false
	}
	tagField := rest[:colon]
	message := strings.TrimPrefix(rest[colon+1:], " ")
	tag := tagField
	if bracket := strings.IndexByte(tagField, '['); bracket >= 0 {
		if !strings.HasSuffix(tagField, "]") || bracket == 0 {
			return "", "", false
		}
		pidText := tagField[bracket+1 : len(tagField)-1]
		if pidText == "" {
			return "", "", false
		}
		for _, c := range pidText {
			if c < '0' || c > '9' {
				return "", "", false
			}
		}
		tag = tagField[:bracket]
	}
	if tag == "" || strings.ContainsAny(tag, " \t\r\n[]") {
		return "", "", false
	}
	for i := 0; i < len(tag); i++ {
		if tag[i] < 0x20 || tag[i] == 0x7f {
			return "", "", false
		}
	}
	return tag, message, true
}

func twoDigits(text string) (int, bool) {
	if len(text) != 2 || text[0] < '0' || text[0] > '9' || text[1] < '0' || text[1] > '9' {
		return 0, false
	}
	return int(text[0]-'0')*10 + int(text[1]-'0'), true
}
