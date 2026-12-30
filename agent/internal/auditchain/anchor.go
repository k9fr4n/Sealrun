package auditchain

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// Anchor is the parsed head-anchor file ({format_version: 1,
// seq, entry_hash, updated_at}).
type Anchor struct {
	Seq       uint64
	EntryHash string
	UpdatedAt string
}

// ReadAnchor reads and strictly validates the anchor file at
// path. A missing file reports present=false (an empty
// anchor). A present but malformed, truncated or
// schema-invalid file reports malformed=true and never falls
// back to missing; seqForCoord carries the anchor seq when it
// could be extracted, else 0.
func ReadAnchor(path string) (anchor Anchor, present bool, seqForCoord uint64, malformed bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Anchor{}, false, 0, false
		}
		return Anchor{}, false, 0, true
	}
	if len(data) > 8<<10 {
		return Anchor{}, true, bestEffortAnchorSeq(data), true
	}
	fields, ok := strictObject(data, map[string]bool{
		"format_version": true, "seq": true, "entry_hash": true, "updated_at": true,
	})
	if !ok || len(fields) != 4 {
		return Anchor{}, true, bestEffortAnchorSeq(data), true
	}
	version, okV := strictIntField(fields["format_version"])
	hash, okH := strictStringField(fields["entry_hash"])
	seqText := strings.TrimSpace(string(fields["seq"]))
	seq, perr := strconv.ParseUint(seqText, 10, 64)
	updated, okU := strictStringField(fields["updated_at"])
	if !okV || version != 1 || !okH || !IsLowerHex64(hash) || perr != nil || !isDecimalText(seqText, false) || !okU {
		if perr == nil {
			seqForCoord = seq
		} else {
			seqForCoord = bestEffortAnchorSeq(data)
		}
		return Anchor{}, true, seqForCoord, true
	}
	if _, ok := parseTS(updated); !ok {
		return Anchor{}, true, seq, true
	}
	return Anchor{Seq: seq, EntryHash: hash, UpdatedAt: updated}, true, seq, false
}

func bestEffortAnchorSeq(data []byte) uint64 {
	var probe struct {
		Seq *uint64 `json:"seq"`
	}
	if err := json.Unmarshal(data, &probe); err == nil && probe.Seq != nil {
		return *probe.Seq
	}
	return 0
}

func strictObject(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := ktok.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		out[key] = raw
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err == nil {
		return nil, false
	}
	return out, true
}

func strictIntField(raw json.RawMessage) (int64, bool) {
	text := strings.TrimSpace(string(raw))
	if !isDecimalText(text, true) {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil
}

func strictStringField(raw json.RawMessage) (string, bool) {
	text := strings.TrimSpace(string(raw))
	if len(text) < 2 || text[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// WriteAnchorAtomic rewrites the anchor file atomically:
// temporary file in the same directory (0600 at creation),
// full write, fsync, rename into place, directory fsync where
// supported (Linux).
func WriteAnchorAtomic(path string, seq uint64, entryHash, updatedAt string) error {
	content := []byte("{\"format_version\":1,\"seq\":" + strconv.FormatUint(seq, 10) +
		",\"entry_hash\":" + EscapeJSONString(entryHash) +
		",\"updated_at\":" + EscapeJSONString(updatedAt) + "}\n")
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".audit-head.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	renamed = true
	SyncDir(dir)
	return nil
}

// SyncDir best-effort fsyncs dir where supported (Linux).
func SyncDir(dir string) {
	if runtime.GOOS != "linux" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// RetainedFiles returns the retained audit file set for
// logPath oldest to newest: <name>.<highest> … <name>.1, then
// the active file. Non-numeric suffixes are not ours and are
// ignored. The active path is always the last element (its
// existence is the caller's check).
func RetainedFiles(logPath string) ([]string, error) {
	dir := filepath.Dir(logPath)
	base := filepath.Base(logPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	suffixes := []int{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, base+".") {
			continue
		}
		suffix := name[len(base)+1:]
		k, ok := parseNumericSuffix(suffix)
		if !ok {
			continue
		}
		suffixes = append(suffixes, k)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(suffixes)))
	out := make([]string, 0, len(suffixes)+1)
	for _, k := range suffixes {
		out = append(out, logPath+"."+strconv.Itoa(k))
	}
	out = append(out, logPath)
	return out, nil
}

func parseNumericSuffix(suffix string) (int, bool) {
	if suffix == "" {
		return 0, false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false
		}
	}
	k, err := strconv.Atoi(suffix)
	if err != nil {
		return 0, false
	}
	return k, true
}
