package updatespending

// Bounded streaming parser for RFC-822-style Debian
// paragraphs (dpkg status and apt lists share the format).
// Only caller-retained fields are stored; every field name
// is remembered folded for duplicate detection, and once a
// paragraph is malformed its remaining lines are consumed
// without storing anything. A malformed paragraph is
// reported through the callback with malformed=true and
// parsing resynchronises at the next blank line.

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
)

const (
	maxDebLineBytes      = 8192
	maxDebParagraphBytes = 64 << 10
)

// debLimits bounds one streamed source.
type debLimits struct {
	maxTotalBytes int64 // expanded bytes across the stream; 0 = unbounded here
}

// debParagraph is one parsed paragraph. fields holds only
// retained values (folded field name -> trimmed value).
type debParagraph struct {
	fields    map[string]string
	malformed bool
}

func asciiFold(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

type debScanner struct {
	retain func(folded string) bool
	fields map[string]string
	seen   map[string]bool
	// lastField is the folded name of the previous field;
	// empty when none or unknown. lastKept marks a retained
	// field (continuations of retained fields malformed).
	lastField string
	lastKept  bool
	malformed bool
	bytes     int
	hasAny    bool
}

func newDebScanner(retain func(string) bool) *debScanner {
	return &debScanner{retain: retain, fields: map[string]string{}, seen: map[string]bool{}}
}

func (p *debScanner) reset() {
	p.fields = map[string]string{}
	p.seen = map[string]bool{}
	p.lastField = ""
	p.lastKept = false
	p.malformed = false
	p.bytes = 0
	p.hasAny = false
}

func (p *debScanner) feed(line string, tooLong bool) {
	p.hasAny = true
	p.bytes += len(line) + 1
	if p.bytes > maxDebParagraphBytes {
		p.malformed = true
	}
	if tooLong {
		p.malformed = true
		p.lastField = ""
		p.lastKept = false
		return
	}
	if p.malformed {
		return
	}
	if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
		// Continuation: retained fields are single-line and
		// never appended to; skipped-field continuations
		// (multi-line Description) are consumed silently.
		if p.lastField == "" || p.lastKept {
			p.malformed = true
		}
		return
	}
	colon := strings.IndexByte(line, ':')
	if colon <= 0 {
		p.malformed = true
		p.lastField = ""
		p.lastKept = false
		return
	}
	name := line[:colon]
	if strings.ContainsAny(name, " \t") {
		p.malformed = true
		p.lastField = ""
		p.lastKept = false
		return
	}
	folded := asciiFold(name)
	if p.seen[folded] {
		p.malformed = true
	}
	p.seen[folded] = true
	p.lastField = folded
	p.lastKept = p.retain(folded)
	if p.lastKept && !p.malformed {
		p.fields[folded] = strings.Trim(line[colon+1:], " \t")
	}
}

func (p *debScanner) paragraph() debParagraph {
	return debParagraph{fields: p.fields, malformed: p.malformed}
}

// boundedLineReader streams lines under a line cap with a
// whole-stream expanded-byte counter.
type boundedLineReader struct {
	reader     *bufio.Reader
	totalBytes int64
	maxBytes   int64
	capped     bool
	counted    *int64
}

func (l *boundedLineReader) readLine() (string, bool, bool, error) {
	var buf []byte
	tooLong := false
	for {
		fragment, err := l.reader.ReadSlice('\n')
		l.totalBytes += int64(len(fragment))
		if l.counted != nil {
			*l.counted += int64(len(fragment))
		}
		if l.maxBytes > 0 && l.totalBytes > l.maxBytes {
			l.capped = true
			return "", false, false, nil
		}
		if !tooLong {
			if len(buf)+len(fragment) > maxDebLineBytes {
				tooLong = true
				buf = buf[:0]
			} else {
				buf = append(buf, fragment...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buf) == 0 && !tooLong {
					return "", tooLong, true, nil
				}
				return trimLineEnding(string(buf)), tooLong, false, nil
			}
			return "", tooLong, false, err
		}
		return trimLineEnding(string(buf)), tooLong, false, nil
	}
}

func trimLineEnding(line string) string {
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return line
}

// parseDebianStream streams paragraphs from r, invoking
// onParagraph for each completed paragraph (malformed ones
// included, flagged). It returns the malformed count,
// whether any cap truncated the stream, and any stream
// error (context expiry returned as-is; the paragraph
// being read at a stream error is not delivered).
func parseDebianStream(ctx context.Context, r io.Reader, retain func(string) bool, limits debLimits, counted *int64, onParagraph func(debParagraph) bool) (int, bool, error) {
	lines := &boundedLineReader{reader: bufio.NewReaderSize(r, 32<<10), maxBytes: limits.maxTotalBytes, counted: counted}
	scanner := newDebScanner(retain)
	malformed := 0
	flush := func() bool {
		if !scanner.hasAny {
			return true
		}
		para := scanner.paragraph()
		if para.malformed {
			malformed++
		}
		scanner.reset()
		return onParagraph(para)
	}
	for {
		if err := ctx.Err(); err != nil {
			return malformed, false, err
		}
		line, tooLong, eof, err := lines.readLine()
		if lines.capped {
			return malformed, true, nil
		}
		if err != nil {
			return malformed, false, err
		}
		if eof {
			_ = flush()
			return malformed, false, nil
		}
		if tooLong {
			scanner.feed(line, true)
			continue
		}
		if line == "" {
			if !flush() {
				return malformed, true, nil
			}
			continue
		}
		scanner.feed(line, false)
	}
}
