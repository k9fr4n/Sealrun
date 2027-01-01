package logsquery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// The Linux backend: bounded tail reading of enumerated
// files only, with the two pinned syslog parsers. No
// path component is ever influenced by the caller.

const (
	tailBytes    = 16 << 20
	maxLines     = 200000
	maxLineBytes = 8192
)

var authTags = map[string]bool{
	"sshd": true, "sudo": true, "su": true, "login": true,
	"systemd-logind": true, "PAM": true, "polkitd": true,
}

type linuxBackend struct {
	root string
	// readOnce performs one tail read attempt. Tests may
	// substitute it to drive the inconsistency retry path
	// in readTailWithRetry.
	readOnce func(path string) ([]byte, int64, readOutcome)
}

func newLinuxBackend() *linuxBackend {
	backend := &linuxBackend{root: "/var/log"}
	backend.readOnce = readTailOnce
	return backend
}

// sourceFiles maps an effective source to its ordered
// candidate file names. The fallback applies only when
// the first candidate does not exist.
func sourceFiles(source string) ([]string, bool) {
	switch source {
	case "system", "application":
		return []string{"syslog", "messages"}, true
	case "security", "auth":
		return []string{"auth.log", "secure"}, true
	case "journal":
		return nil, true
	}
	return nil, false
}

type resolveStatus int

const (
	resolveOK resolveStatus = iota
	resolveNotExist
	resolveUnavailable
)

// resolveCandidate lstats one candidate under the root:
// a regular file, or a symlink whose resolved target is a
// regular file under the root. Everything else (device,
// FIFO, socket, directory, symlink escape) is refused.
func (b *linuxBackend) resolveCandidate(name string) (string, resolveStatus) {
	full := filepath.Join(b.root, name)
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", resolveNotExist
		}
		return "", resolveUnavailable
	}
	if info.Mode().IsRegular() {
		return full, resolveOK
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", resolveUnavailable
	}
	target, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", resolveUnavailable
	}
	rootAbs, err := filepath.Abs(b.root)
	if err != nil {
		return "", resolveUnavailable
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil {
		return "", resolveUnavailable
	}
	if targetAbs != rootAbs && !strings.HasPrefix(targetAbs, rootAbs+string(filepath.Separator)) {
		return "", resolveUnavailable
	}
	targetInfo, err := os.Stat(targetAbs)
	if err != nil || !targetInfo.Mode().IsRegular() {
		return "", resolveUnavailable
	}
	return targetAbs, resolveOK
}

type readOutcome int

const (
	readOK readOutcome = iota
	readPermissionDenied
	readUnavailable
	readInconsistent
)

// readTailOnce reads at most the last tailBytes of path
// and reports whether the file changed incompatibly
// (inode replacement or size shrink) during the read.
func readTailOnce(path string) ([]byte, int64, readOutcome) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, 0, readPermissionDenied
		}
		return nil, 0, readUnavailable
	}
	defer func() { _ = file.Close() }()
	before, err := file.Stat()
	if err != nil {
		return nil, 0, readUnavailable
	}
	size := before.Size()
	start := int64(0)
	if size > tailBytes {
		start = size - tailBytes
	}
	if start > 0 {
		if _, err := file.Seek(start, io.SeekStart); err != nil {
			return nil, 0, readUnavailable
		}
	}
	data, err := io.ReadAll(io.LimitReader(file, tailBytes))
	if err != nil {
		return nil, 0, readUnavailable
	}
	after, err := file.Stat()
	if err != nil {
		return nil, 0, readUnavailable
	}
	if !os.SameFile(before, after) || after.Size() < start+int64(len(data)) {
		return nil, start, readInconsistent
	}
	return data, start, readOK
}

// readTailWithRetry retries an inconsistent read exactly
// once, re-resolving the candidate first.
func (b *linuxBackend) readTailWithRetry(name string) ([]byte, int64, readOutcome) {
	path, status := b.resolveCandidate(name)
	if status != resolveOK {
		if status == resolveNotExist {
			return nil, 0, readUnavailable
		}
		return nil, 0, readUnavailable
	}
	data, start, outcome := b.readOnce(path)
	if outcome != readInconsistent {
		return data, start, outcome
	}
	path, status = b.resolveCandidate(name)
	if status != resolveOK {
		return nil, 0, readInconsistent
	}
	data, start, outcome = b.readOnce(path)
	if outcome == readInconsistent {
		return nil, start, readInconsistent
	}
	return data, start, outcome
}

type segmentOutcome struct {
	entries    []rawEntry
	hasParsed  bool
	oldest     time.Time
	invalid    int
	truncated  bool
	hitLineCap bool
	timedOut   bool
}

// parseSegment scans one tail buffer. A partial first
// line left by the tail cut is discarded uncounted.
func parseSegment(ctx context.Context, data []byte, offset int64, source string, start, end time.Time, minLevel int, includeMessage bool) segmentOutcome {
	out := segmentOutcome{}
	lines := splitTailLines(data, offset > 0)
	examined := 0
	for _, line := range lines {
		examined++
		if examined > maxLines {
			out.hitLineCap = true
			out.truncated = true
			break
		}
		if examined%1024 == 0 && ctx.Err() != nil {
			out.timedOut = true
			return out
		}
		if len(line) > maxLineBytes {
			out.truncated = true
			continue
		}
		parsed, ok := parseSyslogLine(line, end)
		if !ok {
			out.invalid++
			continue
		}
		if !out.hasParsed || parsed.ts.Before(out.oldest) {
			out.oldest = parsed.ts
		}
		out.hasParsed = true
		if parsed.ts.After(end.Add(clockSkewTolerate)) {
			out.invalid++
			continue
		}
		if parsed.ts.Before(start) || !parsed.ts.Before(end) {
			continue
		}
		if parsed.level < minLevel {
			continue
		}
		if source == "auth" && !authTags[parsed.provider] {
			continue
		}
		entry := rawEntry{
			ts:       parsed.ts,
			level:    parsed.level,
			provider: strPtr(parsed.provider),
			fp:       fingerprintOf(line),
		}
		if includeMessage {
			entry.message = strPtr(parsed.message)
		}
		out.entries = append(out.entries, entry)
	}
	return out
}

// splitTailLines splits a tail buffer on LF, stripping a
// trailing CR per line. The fragment before the first LF
// of a tail-cut buffer is a partial line and is dropped.
func splitTailLines(data []byte, dropFirst bool) [][]byte {
	var lines [][]byte
	start := 0
	first := true
	for i := 0; i < len(data); i++ {
		if data[i] != '\n' {
			continue
		}
		line := data[start:i]
		if !(dropFirst && first) {
			lines = append(lines, bytes.TrimSuffix(line, []byte{'\r'}))
		}
		first = false
		start = i + 1
	}
	if start < len(data) && !(dropFirst && first) {
		lines = append(lines, bytes.TrimSuffix(data[start:], []byte{'\r'}))
	}
	return lines
}

// Query implements Backend for the enumerated Linux files.
func (b *linuxBackend) Query(ctx context.Context, source string, start, end time.Time, minLevel int, includeMessage bool) (backendResult, error) {
	if source == "journal" {
		// The systemd journal binary format is not read
		// in version 1; there is no fallback source.
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
	}
	candidates, known := sourceFiles(source)
	if !known {
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
	}
	// The fallback applies only when the first candidate
	// does not exist; an existing but refused candidate
	// (FIFO, directory, symlink escape) is selected and
	// reported, never skipped for the fallback.
	selected := ""
	selectedStatus := resolveNotExist
	for _, name := range candidates {
		_, status := b.resolveCandidate(name)
		if status == resolveNotExist {
			continue
		}
		selected = name
		selectedStatus = status
		break
	}
	if selectedStatus == resolveNotExist {
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonNotFound)}, nil
	}
	if selectedStatus != resolveOK {
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
	}
	data, offset, outcome := b.readTailWithRetry(selected)
	switch outcome {
	case readPermissionDenied:
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonPermissionDenied)}, nil
	case readInconsistent, readUnavailable:
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
	}
	segment := parseSegment(ctx, data, offset, source, start, end, minLevel, includeMessage)
	if segment.timedOut {
		return backendResult{entries: segment.entries, timedOut: true}, nil
	}
	result := backendResult{entries: segment.entries, scanCapped: segment.hitLineCap}
	truncated := segment.truncated
	oldest := segment.oldest
	hasParsed := segment.hasParsed
	tailCut := offset > 0
	// Rotation: read the single plain .1 sibling when the
	// current file's coverage does not reach window start.
	// Compressed rotations are never opened.
	if !hasParsed || oldest.After(start) {
		rotName := selected + ".1"
		if _, status := b.resolveCandidate(rotName); status == resolveOK {
			rotData, rotOffset, rotOutcome := b.readTailWithRetry(rotName)
			switch rotOutcome {
			case readPermissionDenied:
				result.unavailable = append(result.unavailable, itemsUnavailable(datacontract.ReasonPermissionDenied)...)
			case readInconsistent, readUnavailable:
				result.unavailable = append(result.unavailable, itemsUnavailable(datacontract.ReasonSourceUnavailable)...)
			case readOK:
				rot := parseSegment(ctx, rotData, rotOffset, source, start, end, minLevel, includeMessage)
				if rot.timedOut {
					result.entries = append(result.entries, rot.entries...)
					result.timedOut = true
					return result, nil
				}
				result.entries = append(result.entries, rot.entries...)
				if rot.hasParsed && (!hasParsed || rot.oldest.Before(oldest)) {
					oldest = rot.oldest
					hasParsed = true
				}
				if rot.truncated {
					truncated = true
				}
				if rot.hitLineCap {
					result.scanCapped = true
				}
				if rot.invalid > 0 {
					result.unavailable = append(result.unavailable, itemsUnavailable(datacontract.ReasonInvalidSourceData)...)
				}
				if rotOffset > 0 {
					tailCut = true
				}
			}
		}
	}
	if tailCut && (!hasParsed || oldest.After(start)) {
		truncated = true
	}
	if truncated {
		result.scanCapped = true
		result.unavailable = append(result.unavailable, itemsUnavailable(datacontract.ReasonTruncated)...)
	}
	if segment.invalid > 0 {
		result.unavailable = append(result.unavailable, itemsUnavailable(datacontract.ReasonInvalidSourceData)...)
	}
	return result, nil
}
