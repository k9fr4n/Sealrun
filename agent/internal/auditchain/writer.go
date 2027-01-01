package auditchain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// WriterConfig configures a chain Writer.
type WriterConfig struct {
	Schema       *Schema
	LogPath      string
	MaxSizeBytes int64
	MaxFiles     int
	// Keys is the verification keyring used for the Open scan
	// (signer fingerprint -> public key). Genesis/migration
	// and later checkpoints are signed when a signer resolves.
	Keys              map[string]ed25519.PublicKey
	Signer            ed25519.PrivateKey
	SignerFingerprint string
	ReloadSigner      func() (priv ed25519.PrivateKey, fingerprint string, ok bool)
	RequireSigner     bool
	Version           string
	Now               func() time.Time
	NewCheckpointID   func() string
}

func (c WriterConfig) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Writer appends chained entries to one audit log under a
// single mutex: sequence allocation, hashing, append, fsync,
// head-anchor update, rotation and the external-tail check
// are one serialised discipline. Genesis is deferred to the
// first write (never at file creation); migration from a
// legacy v1 set happens at Open; an empty active file with a
// retained tail resumes with a rotation checkpoint.
type Writer struct {
	mu        sync.Mutex
	cfg       WriterConfig
	file      *os.File
	closed    bool
	headSeq   uint64
	headHash  string
	size      int64 // active file size at the verified/written head
	lastStart int64 // offset of the last line in the active file; -1 when unknown/empty
	lastHash  [32]byte
	fresh     bool // no retained entries: genesis at first write
	pendRot   bool // empty active with retained tail: rotation checkpoint at first write
	anchor    string
}

// OpenWriter opens the active file, verifies the retained
// set (including the head anchor), migrates a legacy-only set
// by appending its binding checkpoint, repairs a stale or
// missing anchor forward, and returns a ready writer. A
// broken chain returns a *Error and appends nothing (beyond
// the pinned benign anchor repair, which never touches the
// log). I/O failures return plain wrapped errors.
func OpenWriter(cfg WriterConfig) (*Writer, error) {
	if cfg.LogPath == "" {
		return nil, fmt.Errorf("auditchain: log path is empty")
	}
	if cfg.Schema == nil {
		return nil, fmt.Errorf("auditchain: schema is nil")
	}
	if cfg.MaxSizeBytes <= 0 || cfg.MaxFiles < 1 {
		return nil, fmt.Errorf("auditchain: rotation limits are invalid")
	}
	anchorPath := paths.HeadAnchorPath(cfg.LogPath)
	file, err := os.OpenFile(cfg.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("auditchain: cannot open audit log: %w", err)
	}
	w := &Writer{
		cfg: cfg, file: file, headHash: ZeroHash, anchor: anchorPath, lastStart: -1,
	}
	retained, err := RetainedFiles(cfg.LogPath)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("auditchain: cannot list audit files: %w", err)
	}
	files := make([]File, 0, len(retained))
	for _, p := range retained {
		path := p
		files = append(files, File{
			Name: filepath.Base(path),
			Path: path,
			Open: func() (io.ReadCloser, error) { return os.Open(path) },
		})
	}
	res, cerr, ioErr := VerifyFiles(files, VerifyOptions{
		Schema: cfg.Schema, Keys: cfg.Keys,
		CheckAnchor: true, AnchorPath: anchorPath,
	})
	if ioErr != nil {
		_ = file.Close()
		return nil, fmt.Errorf("auditchain: cannot read audit log: %w", ioErr)
	}
	if cerr != nil {
		_ = file.Close()
		return nil, cerr
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("auditchain: cannot stat audit log: %w", err)
	}
	w.size = info.Size()
	if res.LegacyOnly {
		w.headSeq = res.HeadSeq // legacy count; headHash stays zero
		w.headHash = ZeroHash
		if err := w.appendMigrationLocked(res); err != nil {
			_ = file.Close()
			return nil, err
		}
	} else {
		w.headSeq = res.HeadSeq
		w.headHash = res.HeadHash
		w.fresh = res.Entries == 0
		if !w.fresh && w.size == 0 {
			w.pendRot = true
		}
	}
	w.computeTailLocked()
	// Repair a stale or missing anchor forward (never for an
	// empty fresh log: the first entry's update creates it).
	if w.headSeq > 0 {
		anchor, present, _, malformed := ReadAnchor(w.anchor)
		if malformed {
			_ = file.Close()
			return nil, &Error{File: filepath.Base(w.anchor), Line: 0, Seq: w.headSeq, Reason: ReasonHeadAnchorMismatch}
		}
		if !present || anchor.Seq != w.headSeq || anchor.EntryHash != w.headHash {
			if err := WriteAnchorAtomic(w.anchor, w.headSeq, w.headHash, w.cfg.now().UTC().Format(time.RFC3339Nano)); err != nil {
				_ = file.Close()
				return nil, fmt.Errorf("auditchain: cannot repair audit head anchor: %w", err)
			}
		}
	}
	SyncDir(filepath.Dir(cfg.LogPath))
	return w, nil
}

// appendMigrationLocked appends the binding migration
// checkpoint for a verified legacy-only set, rotating first
// when the pinned rotation rule requires it.
func (w *Writer) appendMigrationLocked(res *Result) error {
	seq := res.HeadSeq + 1
	prev := BindingHash(res.LegacyEntries, res.LegacyLastLine)
	vals, err := w.buildCheckpointLocked(CheckpointMigration, seq, prev)
	if err != nil {
		return err
	}
	stored := StoredLine(w.cfg.Schema, vals)
	if w.size > 0 && w.size+int64(len(stored))+1 > w.cfg.MaxSizeBytes {
		if err := w.rotateRenamesLocked(); err != nil {
			return err
		}
	}
	return w.appendValsLocked(vals)
}

func (w *Writer) resolveSigner() (ed25519.PrivateKey, string, bool) {
	priv, fp, ok := w.cfg.Signer, w.cfg.SignerFingerprint, false
	if w.cfg.ReloadSigner != nil {
		priv, fp, ok = w.cfg.ReloadSigner()
	} else if len(w.cfg.Signer) == ed25519.PrivateKeySize {
		ok = true
	}
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, "", false
	}
	pub, isPub := priv.Public().(ed25519.PublicKey)
	if !isPub || len(pub) != ed25519.PublicKeySize {
		return nil, "", false
	}
	_ = fp
	return priv, Fingerprint(pub), true
}

// buildCheckpointLocked builds and signs one checkpoint entry
// values map. The caller appends it (after any rotation).
func (w *Writer) buildCheckpointLocked(kind string, seq uint64, prevHash string) (map[string]any, error) {
	priv, fp, ok := w.resolveSigner()
	if !ok && w.cfg.RequireSigner {
		return nil, &Error{File: filepath.Base(w.cfg.LogPath), Line: 0, Seq: seq, Reason: ReasonCheckpointSigInvalid}
	}
	now := w.cfg.now().UTC().Format(time.RFC3339Nano)
	version := w.cfg.Version
	if version == "" {
		version = "0.1.0-dev"
	}
	signerFP := ""
	if ok {
		signerFP = fp
	}
	vals := w.cfg.Schema.CheckpointBase(kind, now, version, signerFP, w.cfg.NewCheckpointID)
	vals["seq"] = seq
	vals["prev_hash"] = prevHash
	vals["checkpoint_signature"] = ""
	vals["entry_hash"] = ""
	canonical := CanonicalBytes(w.cfg.Schema, vals, true)
	entryHash := EntryHashHex(prevHash, canonical)
	vals["entry_hash"] = entryHash
	if ok {
		suffix, _ := CheckpointKindSuffix(kind)
		vals["checkpoint_signature"] = SignCheckpoint(priv, w.cfg.Schema.VersionField, suffix, seq, prevHash, entryHash, now, version)
	}
	return vals, nil
}

// appendCheckpointLocked builds, appends and anchors one
// checkpoint entry. The writer mutex must be held, or the
// writer must not yet be published (Open migration path).
func (w *Writer) appendCheckpointLocked(kind string, seq uint64, prevHash string) error {
	vals, err := w.buildCheckpointLocked(kind, seq, prevHash)
	if err != nil {
		return err
	}
	return w.appendValsLocked(vals)
}

// appendValsLocked appends one fully-stamped entry: write,
// fsync, in-memory head advance, then the head anchor. An
// anchor failure is reported after the entry is durable and
// chained in memory; the next startup repairs it forward.
func (w *Writer) appendValsLocked(vals map[string]any) error {
	stored := StoredLine(w.cfg.Schema, vals)
	line := append(stored, '\n')
	start := w.size
	if _, err := w.file.Write(line); err != nil {
		return fmt.Errorf("auditchain: cannot write audit entry: %w", err)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("auditchain: cannot sync audit entry: %w", err)
	}
	seq := vals["seq"].(uint64)
	w.headSeq = seq
	w.headHash = vals["entry_hash"].(string)
	w.lastStart = start
	w.lastHash = sha256.Sum256(line)
	w.size += int64(len(line))
	if err := WriteAnchorAtomic(w.anchor, seq, w.headHash, w.cfg.now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("auditchain: cannot update audit head anchor: %w", err)
	}
	return nil
}

// tailCheckLocked verifies the active file still ends where
// the writer left it: same size and same last-line bytes.
// A mismatch is external modification: a chain *Error.
func (w *Writer) tailCheckLocked() error {
	info, err := w.file.Stat()
	if err != nil {
		return fmt.Errorf("auditchain: cannot stat audit log: %w", err)
	}
	if info.Size() != w.size {
		return &Error{File: filepath.Base(w.cfg.LogPath), Line: 0, Seq: w.headSeq + 1, Reason: ReasonHashMismatch}
	}
	if w.lastStart < 0 || w.size == 0 {
		return nil
	}
	rf, err := os.Open(w.cfg.LogPath)
	if err != nil {
		return fmt.Errorf("auditchain: cannot reopen audit log for tail check: %w", err)
	}
	defer func() { _ = rf.Close() }()
	h := sha256.New()
	if _, err := rf.Seek(w.lastStart, io.SeekStart); err != nil {
		return fmt.Errorf("auditchain: cannot seek audit log: %w", err)
	}
	if _, err := io.CopyN(h, rf, w.size-w.lastStart); err != nil {
		return fmt.Errorf("auditchain: cannot read audit tail: %w", err)
	}
	if !bytes.Equal(h.Sum(nil), w.lastHash[:]) {
		return &Error{File: filepath.Base(w.cfg.LogPath), Line: 0, Seq: w.headSeq + 1, Reason: ReasonHashMismatch}
	}
	return nil
}

// computeTailLocked locates the active file's last line start
// and hash after the Open scan. Files are opened write-only,
// so a short-lived read handle is used, as before.
func (w *Writer) computeTailLocked() {
	if w.size == 0 {
		w.lastStart = -1
		return
	}
	rf, err := os.Open(w.cfg.LogPath)
	if err != nil {
		w.lastStart = -1
		return
	}
	defer func() { _ = rf.Close() }()
	start, ok := findLastLineStart(rf, w.size)
	if !ok {
		w.lastStart = -1
		return
	}
	h := sha256.New()
	if _, err := rf.Seek(start, io.SeekStart); err != nil {
		w.lastStart = -1
		return
	}
	if _, err := io.CopyN(h, rf, w.size-start); err != nil {
		w.lastStart = -1
		return
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	w.lastStart = start
	w.lastHash = sum
}

func findLastLineStart(f *os.File, size int64) (int64, bool) {
	// Scan backwards in blocks for the LF that starts the
	// last line (the file ends with LF; the last line starts
	// just after the previous LF). Bounded scan: entries are
	// capped at 1 MiB for verification, but tolerate up to
	// 8 MiB here before giving up (size-only tail check).
	const maxScan = 8 << 20
	scanFrom := size - maxScan
	if scanFrom < 0 {
		scanFrom = 0
	}
	buf := make([]byte, 64*1024)
	end := size
	for end > scanFrom {
		startPos := end - int64(len(buf))
		if startPos < scanFrom {
			startPos = scanFrom
		}
		n, err := f.ReadAt(buf[:end-startPos], startPos)
		if err != nil && !errors.Is(err, io.EOF) && n == 0 {
			return 0, false
		}
		for i := n - 2; i >= 0; i-- {
			if buf[i] == '\n' {
				return startPos + int64(i) + 1, true
			}
		}
		end = startPos
	}
	if scanFrom == 0 {
		// Single-line file: the last line starts at 0. The
		// loop above searched for a preceding LF and found
		// none within the file.
		return 0, true
	}
	return 0, false
}

// preambleLocked writes the genesis or rotation-resume
// checkpoint when the log state requires it, before the
// caller's entry. Mutex held.
func (w *Writer) preambleLocked() error {
	if w.fresh {
		if err := w.appendCheckpointLocked(CheckpointGenesis, 1, ZeroHash); err != nil {
			return err
		}
		w.fresh = false
		return nil
	}
	if w.pendRot {
		if err := w.appendCheckpointLocked(CheckpointRotation, w.headSeq+1, w.headHash); err != nil {
			return err
		}
		w.pendRot = false
	}
	return nil
}

// Write stamps and appends one outcome entry. The chain
// fields in vals are overwritten: seq from the in-memory
// head, prev_hash linkage, empty checkpoint_signature, and
// the recomputed entry_hash. The schema's Validate callback
// is the caller's responsibility on the typed side; the
// writer re-validates the values view here.
func (w *Writer) Write(vals map[string]any) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return fmt.Errorf("auditchain: log is closed")
	}
	if err := w.tailCheckLocked(); err != nil {
		return err
	}
	if err := w.preambleLocked(); err != nil {
		return err
	}
	// Provisional stamp for the rotation size decision.
	prov := cloneVals(vals)
	prov["seq"] = w.headSeq + 1
	prov["prev_hash"] = w.headHash
	prov["checkpoint_signature"] = ""
	prov["entry_hash"] = EntryHashHex(w.headHash, CanonicalBytes(w.cfg.Schema, prov, true))
	entryLen := int64(len(StoredLine(w.cfg.Schema, prov))) + 1
	if w.size > 0 && w.size+entryLen > w.cfg.MaxSizeBytes {
		if err := w.rotateRenamesLocked(); err != nil {
			return err
		}
		if err := w.appendCheckpointLocked(CheckpointRotation, w.headSeq+1, w.headHash); err != nil {
			return err
		}
	}
	out := cloneVals(vals)
	out["seq"] = w.headSeq + 1
	out["prev_hash"] = w.headHash
	out["checkpoint_signature"] = ""
	out["entry_hash"] = EntryHashHex(w.headHash, CanonicalBytes(w.cfg.Schema, out, true))
	return w.appendValsLocked(out)
}

// WriteCheckpoint appends one checkpoint of the given kind
// (genesis/migration run through the preamble and Open paths;
// startup and rotation are explicit here). It first writes
// any required genesis/rotation-resume checkpoint.
func (w *Writer) WriteCheckpoint(kind string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return fmt.Errorf("auditchain: log is closed")
	}
	if err := w.tailCheckLocked(); err != nil {
		return err
	}
	if err := w.preambleLocked(); err != nil {
		return err
	}
	if kind == CheckpointGenesis && w.headSeq > 0 {
		return nil // genesis already exists; preamble handled it
	}
	return w.appendCheckpointLocked(kind, w.headSeq+1, w.headHash)
}

// Check reports whether the log is still open and its tail
// is exactly where the writer left it. It writes nothing.
func (w *Writer) Check() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return fmt.Errorf("auditchain: log is closed")
	}
	return w.tailCheckLocked()
}

// Head returns the in-memory head seq/hash.
func (w *Writer) Head() (uint64, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.headSeq, w.headHash
}

// SetLimits replaces the rotation limits under the writer
// mutex. Validation is the caller's (the audit wrapper keeps
// its pinned bounds check). A closed writer refuses.
func (w *Writer) SetLimits(maxSizeBytes int64, maxFiles int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return fmt.Errorf("auditchain: log is closed")
	}
	w.cfg.MaxSizeBytes = maxSizeBytes
	w.cfg.MaxFiles = maxFiles
	return nil
}

// Close closes the writer. Idempotent.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	file := w.file
	w.file = nil
	if file == nil {
		return nil
	}
	return file.Close()
}

func cloneVals(vals map[string]any) map[string]any {
	out := make(map[string]any, len(vals)+4)
	for k, v := range vals {
		out[k] = v
	}
	return out
}

// rotateRenamesLocked performs the pinned rotation renames
// (delete excess and oldest, descending renames, active to
// .1, reopen fresh) without writing any entry. On failure it
// attempts to reopen the active path so the writer stays
// usable, mirroring the merged algorithm. Mutex held.
func (w *Writer) rotateRenamesLocked() error {
	if err := w.deleteExcessRotatedLocked(); err != nil {
		return err
	}
	_ = w.file.Close()
	w.file = nil
	fail := func(err error) error {
		if reopenErr := w.reopenActiveLocked(); reopenErr != nil {
			return err
		}
		return err
	}
	maxFiles := w.cfg.MaxFiles
	maxPath := w.cfg.LogPath + "." + strconv.Itoa(maxFiles)
	if err := os.Remove(maxPath); err != nil && !os.IsNotExist(err) {
		return fail(fmt.Errorf("auditchain: cannot delete oldest rotated log: %w", err))
	}
	for k := maxFiles - 1; k >= 1; k-- {
		src := w.cfg.LogPath + "." + strconv.Itoa(k)
		dst := w.cfg.LogPath + "." + strconv.Itoa(k+1)
		if _, err := os.Stat(src); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fail(fmt.Errorf("auditchain: cannot stat rotated log: %w", err))
		}
		if err := os.Rename(src, dst); err != nil {
			return fail(fmt.Errorf("auditchain: cannot rotate log: %w", err))
		}
	}
	if err := os.Rename(w.cfg.LogPath, w.cfg.LogPath+".1"); err != nil {
		return fail(fmt.Errorf("auditchain: cannot rotate active log: %w", err))
	}
	file, err := os.OpenFile(w.cfg.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(fmt.Errorf("auditchain: cannot reopen audit log after rotation: %w", err))
	}
	w.file = file
	w.size = 0
	w.lastStart = -1
	SyncDir(filepath.Dir(w.cfg.LogPath))
	return nil
}

func (w *Writer) reopenActiveLocked() error {
	file, err := os.OpenFile(w.cfg.LogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w.file = file
	info, err := file.Stat()
	if err != nil {
		return err
	}
	w.size = info.Size()
	w.computeTailLocked()
	return nil
}

func (w *Writer) deleteExcessRotatedLocked() error {
	dir := filepath.Dir(w.cfg.LogPath)
	base := filepath.Base(w.cfg.LogPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("auditchain: cannot list audit directory: %w", err)
	}
	prefix := base + "."
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		k, ok := parseNumericSuffix(name[len(prefix):])
		if !ok {
			continue
		}
		if k > w.cfg.MaxFiles {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("auditchain: cannot delete excess rotated log: %w", err)
			}
		}
	}
	return nil
}
