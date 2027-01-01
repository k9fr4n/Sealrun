package softwareinventory

// The Linux backend: a bounded streaming parser for the
// dpkg status database plus the pinned RPM-source rule.
// Only /var/lib/dpkg/status is read; only the Package,
// Status, Version and Architecture fields are retained —
// every other field (Maintainer included) is skipped
// without being stored. The status file is opened read-only
// and never locked.

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"syscall"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Parser and collection caps.
const (
	maxDpkgStatusBytes    = 64 << 20
	maxDpkgLineBytes      = 8192
	maxDpkgParagraphBytes = 64 << 10
	maxLinuxItems         = 20000
)

// dpkgSource is the Linux file seam. openStatus opens the
// status database read-only; rpmDBPresent reports (stat
// only, never a read) whether an RPM database directory
// exists on this host.
type dpkgSource interface {
	openStatus() (io.ReadCloser, error)
	rpmDBPresent() bool
}

type linuxBackend struct {
	source dpkgSource
}

func (b *linuxBackend) List(ctx context.Context, source string, _ requestOptions) ([]record, []datacontract.Unavailable, error) {
	if b.source == nil {
		return nil, nil, errSourceFailed
	}
	switch source {
	case sourceWindowsRegistry:
		return nil, []datacontract.Unavailable{{Field: "items", Reason: datacontract.ReasonNotSupported}}, nil
	case sourceRPM:
		// No safe standard-library RPM database reader
		// exists (preflight evidence in the pull request);
		// the pinned behaviour is an honest partial.
		return nil, []datacontract.Unavailable{{Field: "items", Reason: datacontract.ReasonSourceUnavailable}}, nil
	}

	records, aggregated, err := b.readDebian(ctx)
	if err != nil {
		return nil, nil, err
	}
	if source == sourceAll && b.source.rpmDBPresent() {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonSourceUnavailable})
	}
	return records, aggregated, nil
}

var errSourceFailed = errors.New("software source failed")

func dpkgSourceReason(err error) datacontract.Reason {
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}

func (b *linuxBackend) readDebian(ctx context.Context) ([]record, []datacontract.Unavailable, error) {
	reader, err := b.source.openStatus()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}
		return nil, []datacontract.Unavailable{{Field: "items", Reason: dpkgSourceReason(err)}}, nil
	}
	defer func() { _ = reader.Close() }()

	records, malformed, truncated, parseErr := parseDpkgStatus(ctx, reader)
	if parseErr != nil {
		if errors.Is(parseErr, context.Canceled) || errors.Is(parseErr, context.DeadlineExceeded) {
			return nil, nil, parseErr
		}
	}
	var aggregated []datacontract.Unavailable
	if malformed > 0 {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
	}
	if truncated {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	if parseErr != nil {
		// A torn mid-stream read surfaces as partial, with
		// the paragraphs collected so far still reported.
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonSourceUnavailable})
	}
	return records, aggregated, nil
}

// dpkgParagraph accumulates one RFC-822-style paragraph.
// Only retained field values are stored; every field name
// is remembered (folded) for duplicate detection.
type dpkgParagraph struct {
	retained  map[string]string
	seen      map[string]bool
	lastField string
	lastKept  bool
	malformed bool
	bytes     int
	hasAny    bool
}

func newDpkgParagraph() dpkgParagraph {
	return dpkgParagraph{retained: map[string]string{}, seen: map[string]bool{}}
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

func isRetainedField(folded string) bool {
	switch folded {
	case "package", "status", "version", "architecture":
		return true
	}
	return false
}

// feed consumes one line (without its newline). It reports
// false when the paragraph ended at this line.
func (p *dpkgParagraph) feed(line string, tooLong bool) {
	p.hasAny = true
	p.bytes += len(line) + 1
	if p.bytes > maxDpkgParagraphBytes {
		p.malformed = true
	}
	if tooLong {
		p.malformed = true
		p.lastField = ""
		p.lastKept = false
		return
	}
	if p.malformed {
		// Consume the rest of a malformed paragraph without
		// storing anything: seen/retained state stops
		// growing, and the blank-line resync is unchanged.
		return
	}
	if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
		// Continuation of the previous field. Continuations
		// of retained fields are malformed because retained
		// values are single-line and never appended to;
		// continuations of skipped fields (the normal
		// multi-line Description) are consumed silently. An
		// orphan continuation is malformed.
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
		// Any duplicate field makes the whole paragraph
		// malformed; the first occurrence does not win.
		p.malformed = true
	}
	p.seen[folded] = true
	p.lastField = folded
	p.lastKept = isRetainedField(folded)
	if p.lastKept {
		p.retained[folded] = strings.Trim(line[colon+1:], " \t")
	}
}

// finish converts a complete paragraph into a record. The
// second return says whether the paragraph was malformed.
func (p *dpkgParagraph) finish() (record, bool, bool) {
	if p.malformed {
		return record{}, false, true
	}
	if p.retained["status"] != "install ok installed" {
		return record{}, false, false
	}
	arch, archInvalid := mapDebianArch(p.retained["architecture"], p.seen["architecture"])
	rec := record{
		arch:        arch,
		archInvalid: archInvalid,
		source:      sourceDebian,
	}
	if value, ok := p.retained["package"]; ok {
		rec.name, rec.nameKnown = value, true
	}
	if value, ok := p.retained["version"]; ok {
		rec.version, rec.versionKnown = value, true
	}
	return rec, true, false
}

// mapDebianArch maps a dpkg Architecture value to the
// result vocabulary. present distinguishes a missing field
// (treated as an unmappable value) from the known-null
// "all".
func mapDebianArch(value string, present bool) (string, bool) {
	if !present {
		return "", true
	}
	switch value {
	case "amd64":
		return "x86_64", false
	case "arm64":
		return "arm64", false
	case "i386":
		return "x86", false
	case "all":
		return "", false
	}
	return "", true
}

// boundedLineReader streams lines under the line cap and
// the whole-file cap without ever holding an unbounded
// line in memory.
type boundedLineReader struct {
	reader     *bufio.Reader
	totalBytes int64
	truncated  bool
}

func (l *boundedLineReader) readLine() (string, bool, bool, error) {
	// Returns line (newline stripped), tooLong, eof.
	var buf []byte
	tooLong := false
	for {
		fragment, err := l.reader.ReadSlice('\n')
		l.totalBytes += int64(len(fragment))
		if l.totalBytes > maxDpkgStatusBytes {
			l.truncated = true
			return "", false, false, nil
		}
		if !tooLong {
			if len(buf)+len(fragment) > maxDpkgLineBytes {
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

// parseDpkgStatus stream-parses dpkg status content. It
// returns the collected installed records in file order,
// the malformed paragraph count, whether a cap truncated
// the walk, and any stream error (context expiry is
// returned as-is).
func parseDpkgStatus(ctx context.Context, r io.Reader) ([]record, int, bool, error) {
	lines := &boundedLineReader{reader: bufio.NewReaderSize(r, 32<<10)}
	records := make([]record, 0, 256)
	malformed := 0
	paragraph := newDpkgParagraph()
	flush := func() bool {
		// Returns false when the item cap stops the walk.
		if !paragraph.hasAny {
			return true
		}
		rec, emit, bad := paragraph.finish()
		if bad {
			malformed++
		} else if emit {
			if len(records) >= maxLinuxItems {
				return false
			}
			records = append(records, rec)
		}
		paragraph = newDpkgParagraph()
		return true
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, 0, false, err
		}
		line, tooLong, eof, err := lines.readLine()
		if lines.truncated {
			return records, malformed, true, nil
		}
		if err != nil {
			return records, malformed, false, err
		}
		if eof {
			if !flush() {
				return records, malformed, true, nil
			}
			return records, malformed, false, nil
		}
		if tooLong {
			paragraph.feed(line, true)
			continue
		}
		if line == "" {
			if !flush() {
				return records, malformed, true, nil
			}
			continue
		}
		paragraph.feed(line, tooLong)
	}
}
