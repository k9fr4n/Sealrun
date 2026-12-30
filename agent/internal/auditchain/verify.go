package auditchain

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"
)

// Failure reasons (closed set).
const (
	ReasonHashMismatch          = "hash_mismatch"
	ReasonPrevHashMismatch      = "prev_hash_mismatch"
	ReasonSeqGap                = "seq_gap"
	ReasonSeqDuplicate          = "seq_duplicate"
	ReasonSchemaInvalid         = "schema_invalid"
	ReasonCheckpointSigInvalid  = "checkpoint_signature_invalid"
	ReasonHeadAnchorMismatch    = "head_anchor_mismatch"
	ReasonExpectedHeadMismatch  = "expected_head_mismatch"
	ReasonPartialLine           = "partial_line"
	ReasonLegacySegmentMismatch = "legacy_segment_mismatch"
)

// Error is a chain-verification failure with pinned failure
// coordinates: base file name, 1-based line within that file
// (0 for whole-file failures), the offending entry's seq when
// parseable (otherwise the expected next seq; see the pinned
// per-reason rules), and a closed-set reason.
type Error struct {
	File   string
	Line   int
	Seq    uint64
	Reason string
}

func (e *Error) Error() string {
	return fmt.Sprintf("audit chain invalid: %s line %d seq %d: %s", e.File, e.Line, e.Seq, e.Reason)
}

// IsInvalid reports whether err is a chain *Error.
func IsInvalid(err error) bool {
	if err == nil {
		return false
	}
	_, ok := err.(*Error)
	return ok
}

// AsError extracts a chain *Error, or nil.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	if ce, ok := err.(*Error); ok {
		return ce
	}
	return nil
}

// File is one retained audit file to verify, in oldest-first
// order. Open is called once; Path is the filesystem path for
// the active file (anchor checks), empty for bundle members.
type File struct {
	Name string
	Path string
	Open func() (io.ReadCloser, error)
}

// FileStat accumulates per-file verification statistics.
type FileStat struct {
	Name   string
	Bytes  int64
	SHA256 string
	Lines  int
}

// Result is a successful verification summary.
type Result struct {
	Entries           int
	HeadSeq           uint64
	HeadHash          string
	CheckpointsSigned int
	CheckpointsTotal  int
	ClockSkewWarnings int
	LegacyEntries     int
	LegacyOnly        bool
	LegacyLastLine    []byte
	UsedSigners       map[string]ed25519.PublicKey
	FileStats         []FileStat
	SegmentStartSeq   uint64
}

// VerifyOptions carries verification inputs.
type VerifyOptions struct {
	Schema      *Schema
	Keys        map[string]ed25519.PublicKey
	CheckAnchor bool
	AnchorPath  string
	HasExpect   bool
	ExpectSeq   uint64
	ExpectHash  string
	ActiveBase  string // base name for expected_head_mismatch coordinates
}

// VerifyFiles verifies the retained set streaming, file by
// file in the given (oldest-first) order, with constant memory
// beyond one capped line buffer. A chain failure returns a
// *Error; an I/O failure returns a plain error (third value).
func VerifyFiles(files []File, opts VerifyOptions) (*Result, *Error, error) {
	v := newVerifier(opts)
	for _, f := range files {
		rc, err := f.Open()
		if err != nil {
			return nil, nil, err
		}
		cerr, ioErr := v.processFile(f, rc)
		_ = rc.Close()
		if ioErr != nil {
			return nil, nil, ioErr
		}
		if cerr != nil {
			return nil, cerr, nil
		}
	}
	res, cerr := v.finish()
	if cerr != nil {
		return nil, cerr, nil
	}
	return res, nil, nil
}

type verifier struct {
	opts VerifyOptions

	legacyCount     int
	lastLegacy      []byte
	legacyEnded     bool
	seenV2          bool
	segmentStart    uint64
	enrolSeen       bool
	prevSeq         uint64
	prevHash        string
	headSeq         uint64
	headHash        string
	prevTS          time.Time
	hasPrevTS       bool
	skew            int
	entries         int
	cpSigned        int
	cpTotal         int
	usedSigners     map[string]ed25519.PublicKey
	anchor          Anchor
	anchorPresent   bool
	anchorMalformed bool
	anchorSeq       uint64
	anchorHash      string
	anchorFound     bool
	stats           []FileStat
}

func newVerifier(opts VerifyOptions) *verifier {
	v := &verifier{opts: opts, usedSigners: map[string]ed25519.PublicKey{}, headHash: ZeroHash}
	if opts.CheckAnchor && opts.AnchorPath != "" {
		anchor, present, seqForCoord, malformed := ReadAnchor(opts.AnchorPath)
		if malformed {
			// Recorded and surfaced at finish before any
			// other terminal check, but after the chain
			// scan would mask a line failure; anchor
			// malformation is reported first by finish
			// only when the chain itself is clean. To
			// keep failure precedence deterministic we
			// fail in finish (see anchorMalformed).
			v.anchorMalformed = true
			v.anchorSeq = seqForCoord
			v.anchorPresent = true
		} else {
			v.anchor = anchor
			v.anchorPresent = present
			if present {
				v.anchorSeq = anchor.Seq
			}
		}
	}
	return v
}

func (v *verifier) expectedNextSeq() uint64 {
	if v.legacyCount > 0 && !v.seenV2 {
		return uint64(v.legacyCount + 1)
	}
	if !v.seenV2 {
		return 1
	}
	return v.prevSeq + 1
}

// processFile streams one retained file line by line with a
// bounded buffer: the accumulated line is capped at
// MaxLineBytes+1 bytes including LF, and any remainder of an
// over-cap line is drained (hashed for statistics) but not
// retained. A mid-stream reader failure is a plain I/O error.
func (v *verifier) processFile(f File, rc io.Reader) (*Error, error) {
	reader := bufio.NewReaderSize(rc, 64*1024)
	hash := sha256.New()
	var statBytes int64
	lines := 0
	var buf []byte
	overCap := false
	flushLine := func(hasLF bool) *Error {
		lines++
		if overCap {
			return &Error{File: f.Name, Line: lines, Seq: v.expectedNextSeq(), Reason: ReasonSchemaInvalid}
		}
		if !hasLF {
			return &Error{File: f.Name, Line: lines, Seq: v.expectedNextSeq(), Reason: ReasonPartialLine}
		}
		line := buf[:len(buf)-1] // strip LF; flush only called with LF
		return v.processLine(f.Name, lines, line)
	}
	for {
		chunk, rerr := reader.ReadSlice('\n')
		if len(chunk) > 0 {
			hash.Write(chunk)
			statBytes += int64(len(chunk))
		}
		if rerr == bufio.ErrBufferFull {
			if !overCap {
				buf = append(buf, chunk...)
				if len(buf) > MaxLineBytes+1 {
					overCap = true
					buf = buf[:0]
				}
			}
			continue
		}
		if rerr != nil && rerr != io.EOF {
			return nil, rerr
		}
		hasLF := len(chunk) > 0 && chunk[len(chunk)-1] == '\n'
		if !overCap {
			buf = append(buf, chunk...)
		}
		atEOF := rerr == io.EOF
		if len(buf) > 0 || overCap {
			if cerr := flushLine(hasLF); cerr != nil {
				return cerr, nil
			}
			buf = buf[:0]
			overCap = false
		} else if atEOF && !hasLF && len(chunk) > 0 {
			// Unreachable with the accumulation above, kept
			// for clarity: a final partial chunk flushes
			// through the len(buf)>0 path.
		}
		if atEOF {
			break
		}
		if !hasLF {
			// ReadSlice without ErrBufferFull always ends
			// at a delimiter or error; defensive only.
			return nil, io.ErrUnexpectedEOF
		}
	}
	v.stats = append(v.stats, FileStat{Name: f.Name, Bytes: statBytes, SHA256: hex.EncodeToString(hash.Sum(nil)), Lines: lines})
	return nil, nil
}

func (v *verifier) processLine(file string, lineNo int, line []byte) *Error {
	sch := v.opts.Schema
	if len(line) == 0 {
		return &Error{File: file, Line: lineNo, Seq: v.expectedNextSeq(), Reason: ReasonSchemaInvalid}
	}
	e, ok := ParseLine(sch, line)
	if !ok {
		if !v.seenV2 && !v.legacyEnded {
			// Unparseable inside the legacy prefix (or a
			// legacy-only file set): legacy mismatch.
			// In the v2 segment it is schema_invalid.
			return &Error{File: file, Line: lineNo, Seq: v.expectedNextSeq(), Reason: ReasonLegacySegmentMismatch}
		}
		return &Error{File: file, Line: lineNo, Seq: v.expectedNextSeq(), Reason: ReasonSchemaInvalid}
	}
	version := e.Int("schema_version")
	if version == LegacySchemaVersion {
		return v.processLegacy(file, lineNo, line, e)
	}
	if version != SchemaVersion {
		reason := ReasonSchemaInvalid
		if !v.seenV2 && v.legacyCount == 0 && !v.legacyEnded {
			// A first line that is neither version: still
			// schema_invalid (not legacy), seq 1.
			reason = ReasonSchemaInvalid
		}
		return &Error{File: file, Line: lineNo, Seq: v.expectedNextSeq(), Reason: reason}
	}
	return v.processV2(file, lineNo, line, e)
}

func (v *verifier) processLegacy(file string, lineNo int, line []byte, e *Entry) *Error {
	sch := v.opts.Schema
	coordSeq := uint64(v.legacyCount + 1)
	if v.seenV2 {
		return &Error{File: file, Line: lineNo, Seq: coordSeq, Reason: ReasonSchemaInvalid}
	}
	if !keysEqual(e.Keys, sch.LegacyFields) {
		return &Error{File: file, Line: lineNo, Seq: coordSeq, Reason: ReasonLegacySegmentMismatch}
	}
	if !sch.Validate(e, true) {
		return &Error{File: file, Line: lineNo, Seq: coordSeq, Reason: ReasonLegacySegmentMismatch}
	}
	v.noteTimestamp(e)
	v.legacyCount++
	v.entries++
	v.lastLegacy = append(v.lastLegacy[:0], line...)
	return nil
}

func (v *verifier) processV2(file string, lineNo int, line []byte, e *Entry) *Error {
	sch := v.opts.Schema
	seq := e.Uint("seq")
	isCheckpoint := e.Str("event") == "audit_checkpoint"

	// Legacy -> v2 transition: the first v2 entry after a
	// legacy segment must be the migration checkpoint
	// binding count and final legacy line.
	if v.legacyCount > 0 && !v.seenV2 {
		coord := uint64(v.legacyCount + 1)
		if !isCheckpoint || e.Str("command_id") != CheckpointMigration {
			return &Error{File: file, Line: lineNo, Seq: coord, Reason: ReasonSchemaInvalid}
		}
		if seq <= uint64(v.legacyCount) {
			return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonSeqDuplicate}
		}
		if seq != coord {
			return &Error{File: file, Line: lineNo, Seq: coord, Reason: ReasonSeqGap}
		}
		if e.Str("prev_hash") != BindingHash(v.legacyCount, v.lastLegacy) {
			return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonLegacySegmentMismatch}
		}
		v.legacyEnded = true
		if cerr := v.checkV2Common(file, lineNo, line, e, true); cerr != nil {
			return cerr
		}
		v.afterV2Entry(e, true)
		return nil
	}

	if !v.seenV2 {
		// Segment start with no retained legacy segment.
		if cerr := v.checkSegmentStart(file, lineNo, e); cerr != nil {
			return cerr
		}
		if cerr := v.checkV2Common(file, lineNo, line, e, true); cerr != nil {
			return cerr
		}
		v.afterV2Entry(e, true)
		return nil
	}

	// Established segment: strict key order first.
	if !keysEqual(e.Keys, sch.Fields) {
		return &Error{File: file, Line: lineNo, Seq: seqCoord(e, v.expectedNextSeq()), Reason: ReasonSchemaInvalid}
	}
	if cerr := v.checkV2Common(file, lineNo, line, e, false); cerr != nil {
		return cerr
	}
	v.afterV2Entry(e, false)
	return nil
}

func seqCoord(e *Entry, expected uint64) uint64 {
	if e != nil && e.Has("seq") {
		if s := e.Uint("seq"); s != 0 {
			return s
		}
		// seq present but zero: the offending entry's seq
		// is 0; pinned rule says parseable seq wins.
		return 0
	}
	return expected
}

func (v *verifier) checkSegmentStart(file string, lineNo int, e *Entry) *Error {
	seq := e.Uint("seq")
	if e.Str("event") != "audit_checkpoint" {
		if seq <= 1 {
			return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonSchemaInvalid}
		}
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonPrevHashMismatch}
	}
	kind, _ := CheckpointKindSuffix(e.Str("command_id"))
	switch kind {
	case "genesis":
		if seq == 0 {
			return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonSchemaInvalid}
		}
		if seq != 1 {
			return &Error{File: file, Line: lineNo, Seq: 1, Reason: ReasonSeqGap}
		}
		if e.Str("prev_hash") != ZeroHash {
			return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonPrevHashMismatch}
		}
	case "migration", "rotation", "startup":
		if seq == 0 {
			return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonSchemaInvalid}
		}
	default:
		return &Error{File: file, Line: lineNo, Seq: seqCoord(e, 1), Reason: ReasonSchemaInvalid}
	}
	return nil
}

// checkV2Common validates one v2 entry past segment handling:
// key order (for migrated/segment-start entries too), field
// formats, semantics, seq continuity (unless segmentStart),
// prev linkage (unless segmentStart), hash recomputation,
// canonical byte equality, and checkpoint signature. The
// enrolment-success flag updates in afterV2Entry.
func (v *verifier) checkV2Common(file string, lineNo int, line []byte, e *Entry, segmentStart bool) *Error {
	sch := v.opts.Schema
	seq := e.Uint("seq")
	if !keysEqual(e.Keys, sch.Fields) {
		return &Error{File: file, Line: lineNo, Seq: seqCoord(e, v.expectedNextSeq()), Reason: ReasonSchemaInvalid}
	}
	if !sch.Validate(e, false) {
		return &Error{File: file, Line: lineNo, Seq: seqCoord(e, v.expectedNextSeq()), Reason: ReasonSchemaInvalid}
	}
	prevHash := e.Str("prev_hash")
	entryHash := e.Str("entry_hash")
	sig := e.Str("checkpoint_signature")
	if !IsLowerHex64(prevHash) || !IsLowerHex64(entryHash) {
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonSchemaInvalid}
	}
	if sig != "" && !IsLowerHex128(sig) {
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonSchemaInvalid}
	}
	if !segmentStart {
		if seq <= v.prevSeq {
			return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonSeqDuplicate}
		}
		if seq != v.prevSeq+1 {
			return &Error{File: file, Line: lineNo, Seq: v.prevSeq + 1, Reason: ReasonSeqGap}
		}
		if prevHash != v.prevHash {
			return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonPrevHashMismatch}
		}
	}
	canonical := CanonicalBytes(sch, e.Values, true)
	recomputed := EntryHashHex(prevHash, canonical)
	if recomputed != entryHash {
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonHashMismatch}
	}
	if stored := StoredLine(sch, e.Values); !bytes.Equal(stored, line) {
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonHashMismatch}
	}
	if e.Str("event") == "audit_checkpoint" {
		v.cpTotal++
		if cerr := v.checkCheckpointSig(file, lineNo, e, recomputed); cerr != nil {
			return cerr
		}
	} else if sig != "" {
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonSchemaInvalid}
	}
	return nil
}

func (v *verifier) checkCheckpointSig(file string, lineNo int, e *Entry, entryHash string) *Error {
	sch := v.opts.Schema
	seq := e.Uint("seq")
	sig := e.Str("checkpoint_signature")
	signerFP := e.Str(sch.SignerField)
	kind, _ := CheckpointKindSuffix(e.Str("command_id"))
	if sig == "" && signerFP == "" {
		// Unsigned checkpoint: accepted only before the
		// successful-enrolment entry (agent schema).
		if sch.EnrolmentSuccessEvent != "" && !v.enrolSeen {
			return nil
		}
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonCheckpointSigInvalid}
	}
	if sig == "" || signerFP == "" || !IsLowerHex64(signerFP) {
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonCheckpointSigInvalid}
	}
	pub, ok := v.opts.Keys[signerFP]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonCheckpointSigInvalid}
	}
	version := e.Str(sch.VersionField)
	if !VerifyCheckpointSignature(pub, sch.VersionField, kind, seq, e.Str("prev_hash"), entryHash, e.Str("ts"), version, sig) {
		return &Error{File: file, Line: lineNo, Seq: seq, Reason: ReasonCheckpointSigInvalid}
	}
	v.cpSigned++
	v.usedSigners[signerFP] = pub
	return nil
}

func (v *verifier) afterV2Entry(e *Entry, segmentStart bool) {
	seq := e.Uint("seq")
	if segmentStart && !v.seenV2 {
		v.segmentStart = seq
	}
	v.seenV2 = true
	v.legacyEnded = true
	v.prevSeq = seq
	v.prevHash = e.Str("entry_hash")
	v.headSeq = seq
	v.headHash = v.prevHash
	v.entries++
	if v.anchorPresent && v.anchorSeq == seq {
		v.anchorHash = v.headHash
		v.anchorFound = true
	}
	v.noteTimestamp(e)
	if v.opts.Schema.EnrolmentSuccessEvent != "" && e.Str("event") == v.opts.Schema.EnrolmentSuccessEvent {
		v.enrolSeen = true
	}
}

func (v *verifier) noteTimestamp(e *Entry) {
	ts, ok := parseTS(e.Str("ts"))
	if !ok {
		return
	}
	if v.hasPrevTS && ts.Before(v.prevTS) {
		v.skew++
	}
	v.prevTS = ts
	v.hasPrevTS = true
}

func (v *verifier) finish() (*Result, *Error) {
	sch := v.opts.Schema
	_ = sch
	res := &Result{
		Entries:           v.entries,
		HeadSeq:           v.headSeq,
		HeadHash:          v.headHash,
		CheckpointsSigned: v.cpSigned,
		CheckpointsTotal:  v.cpTotal,
		ClockSkewWarnings: v.skew,
		LegacyEntries:     v.legacyCount,
		UsedSigners:       v.usedSigners,
		FileStats:         v.stats,
		SegmentStartSeq:   v.segmentStart,
		LegacyLastLine:    append([]byte(nil), v.lastLegacy...),
	}
	if v.legacyCount > 0 && !v.seenV2 {
		res.LegacyOnly = true
		res.HeadSeq = uint64(v.legacyCount)
		res.HeadHash = ZeroHash
	}
	// Anchor checks (after a clean chain scan).
	if v.opts.CheckAnchor && v.opts.AnchorPath != "" {
		if v.anchorMalformed {
			return nil, &Error{File: filepath.Base(v.opts.AnchorPath), Line: 0, Seq: v.anchorSeq, Reason: ReasonHeadAnchorMismatch}
		}
		if v.anchorPresent && v.anchor.Seq > 0 {
			if v.anchor.Seq > res.HeadSeq || !v.anchorFound || v.anchorHash != v.anchor.EntryHash {
				// Legacy-only logs have no entry hashes;
				// an anchor can only exist after v2
				// writes, so anchorFound is false and
				// any positive anchor seq mismatches.
				return nil, &Error{File: filepath.Base(v.opts.AnchorPath), Line: 0, Seq: v.anchor.Seq, Reason: ReasonHeadAnchorMismatch}
			}
		}
	}
	if v.opts.HasExpect {
		if res.HeadSeq != v.opts.ExpectSeq || res.HeadHash != v.opts.ExpectHash {
			active := v.opts.ActiveBase
			// The active file is the last verified file.
			if len(v.stats) > 0 {
				active = v.stats[len(v.stats)-1].Name
			}
			if active == "" {
				active = "audit.log"
			}
			return nil, &Error{File: active, Line: 0, Seq: v.opts.ExpectSeq, Reason: ReasonExpectedHeadMismatch}
		}
	}
	return res, nil
}

// BaseName returns the base name of a path for coordinates.
func BaseName(path string) string {
	if strings.Contains(path, "/") || strings.Contains(path, `\`) {
		return filepath.Base(path)
	}
	return path
}
