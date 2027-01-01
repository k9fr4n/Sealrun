package auditchain

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// ErrOutputExists reports an export output path that already
// exists; export never overwrites.
var ErrOutputExists = errors.New("auditchain: export output already exists")

const (
	bundleManifestName = "manifest.json"
	bundleKeyDir       = "machine-public-keys"
	maxManifestBytes   = 8 << 20
)

// ExportOptions carries one export-bundle write.
type ExportOptions struct {
	Schema    *Schema
	LogPath   string
	Keys      map[string]ed25519.PublicKey
	SignPriv  ed25519.PrivateKey // nil: unsigned manifest
	MachineID string
	Now       time.Time
}

// ExportResult summarizes a written bundle.
type ExportResult struct {
	HeadSeq        uint64
	HeadHash       string
	Files          int
	PublicKeys     int
	ManifestSigned bool
}

// ExportBundle verifies the retained set exactly as local
// verification does (including the head anchor), then writes
// the signed bundle atomically: manifest.json DSSE envelope,
// retained files oldest to newest, and one
// machine-public-keys/<fingerprint>.pub per key that signed a
// retained checkpoint (plus the manifest signer when signed,
// whose key the verifier must be able to select). The output
// path must not already exist.
func ExportBundle(opts ExportOptions, outPath string) (*ExportResult, *Error, error) {
	if _, err := os.Lstat(outPath); err == nil {
		return nil, nil, ErrOutputExists
	} else if !os.IsNotExist(err) {
		return nil, nil, fmt.Errorf("auditchain: cannot stat export output: %w", err)
	}
	retained, err := RetainedFiles(opts.LogPath)
	if err != nil {
		return nil, nil, fmt.Errorf("auditchain: cannot list audit files: %w", err)
	}
	if !fileExists(opts.LogPath) {
		return nil, nil, errNotExist(opts.LogPath)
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
	anchorPath := paths.HeadAnchorPath(opts.LogPath)
	res, cerr, ioErr := VerifyFiles(files, VerifyOptions{
		Schema: opts.Schema, Keys: opts.Keys,
		CheckAnchor: true, AnchorPath: anchorPath,
	})
	if ioErr != nil {
		return nil, nil, fmt.Errorf("auditchain: cannot read audit log: %w", ioErr)
	}
	if cerr != nil {
		return nil, cerr, nil
	}
	bundled := map[string]ed25519.PublicKey{}
	for fp, pub := range res.UsedSigners {
		bundled[fp] = pub
	}
	signed := false
	signerFP := ""
	if len(opts.SignPriv) == ed25519.PrivateKeySize {
		pub, ok := opts.SignPriv.Public().(ed25519.PublicKey)
		if ok && len(pub) == ed25519.PublicKeySize {
			signed = true
			signerFP = Fingerprint(pub)
			bundled[signerFP] = pub
		}
	}
	exportedAt := opts.Now.UTC().Format(time.RFC3339Nano)

	keyFPs := sortedKeys(bundled)
	type keyEntry struct {
		fp     string
		name   string
		pub    ed25519.PublicKey
		formed []byte
		sha    string
	}
	keyEntries := make([]keyEntry, 0, len(keyFPs))
	manifestKeys := make([]manifestPublicKey, 0, len(keyFPs))
	for _, fp := range keyFPs {
		formed, ok := FormatPublicKey(bundled[fp])
		if !ok {
			return nil, nil, fmt.Errorf("auditchain: cannot form bundled public key")
		}
		name := bundleKeyDir + "/" + fp + ".pub"
		sum := sha256.Sum256(formed)
		keyEntries = append(keyEntries, keyEntry{fp: fp, name: name, pub: bundled[fp], formed: formed, sha: hex.EncodeToString(sum[:])})
		manifestKeys = append(manifestKeys, manifestPublicKey{SignerKeyID: fp, Name: name, SHA256: hex.EncodeToString(sum[:])})
	}
	manifestPayload := buildManifestPayloadWithKeys(opts.MachineID, exportedAt, res, manifestKeys)
	manifestBytes := encodeManifestEnvelope(getSignPriv(opts), signerFP, manifestPayload)

	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".audit-export-*")
	if err != nil {
		return nil, nil, fmt.Errorf("auditchain: cannot create export temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	tw := tar.NewWriter(tmp)
	writeMember := func(name string, size int64, mode int64, writeFn func(w *tar.Writer) error) error {
		hdr := &tar.Header{Name: name, Mode: mode, Size: size, ModTime: time.Unix(0, 0).UTC()}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		return writeFn(tw)
	}
	if err := writeMember(bundleManifestName, int64(len(manifestBytes)), 0o600, func(w *tar.Writer) error {
		_, err := w.Write(manifestBytes)
		return err
	}); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("auditchain: cannot write export manifest: %w", err)
	}
	for i, p := range retained {
		stat := res.FileStats[i]
		src, err := os.Open(p)
		if err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("auditchain: cannot read audit file for export: %w", err)
		}
		h := sha256.New()
		writeErr := writeMember(filepath.Base(p), stat.Bytes, 0o600, func(w *tar.Writer) error {
			_, err := io.Copy(io.MultiWriter(w, h), src)
			return err
		})
		_ = src.Close()
		if writeErr != nil {
			cleanup()
			return nil, nil, fmt.Errorf("auditchain: cannot write export audit file: %w", writeErr)
		}
		if hex.EncodeToString(h.Sum(nil)) != stat.SHA256 {
			cleanup()
			return nil, &Error{File: filepath.Base(p), Line: 0, Seq: 0, Reason: ReasonHashMismatch}, nil
		}
	}
	for _, ke := range keyEntries {
		if err := writeMember(ke.name, int64(len(ke.formed)), 0o640, func(w *tar.Writer) error {
			_, err := w.Write(ke.formed)
			return err
		}); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("auditchain: cannot write export public key: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("auditchain: cannot finish export bundle: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("auditchain: cannot sync export bundle: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, nil, fmt.Errorf("auditchain: cannot close export bundle: %w", err)
	}
	// Link-or-rename that never replaces an existing output.
	if err := os.Link(tmpName, outPath); err != nil {
		if os.IsExist(err) {
			_ = os.Remove(tmpName)
			return nil, nil, ErrOutputExists
		}
		// Filesystems without hard links: re-check absence,
		// then rename the preserved temp into place.
		if _, serr := os.Lstat(outPath); serr == nil {
			_ = os.Remove(tmpName)
			return nil, nil, ErrOutputExists
		} else if !os.IsNotExist(serr) {
			_ = os.Remove(tmpName)
			return nil, nil, fmt.Errorf("auditchain: cannot stat export output: %w", serr)
		}
		if rerr := os.Rename(tmpName, outPath); rerr != nil {
			_ = os.Remove(tmpName)
			return nil, nil, fmt.Errorf("auditchain: cannot install export bundle: %w", rerr)
		}
	} else {
		_ = os.Remove(tmpName)
	}
	SyncDir(dir)
	return &ExportResult{
		HeadSeq: res.HeadSeq, HeadHash: res.HeadHash,
		Files: len(retained), PublicKeys: len(keyEntries),
		ManifestSigned: signed,
	}, nil, nil
}

func getSignPriv(opts ExportOptions) ed25519.PrivateKey {
	if len(opts.SignPriv) == ed25519.PrivateKeySize {
		return opts.SignPriv
	}
	return nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

type notExistError struct{ path string }

func (e *notExistError) Error() string { return "auditchain: audit log not found: " + e.path }
func errNotExist(p string) error       { return &notExistError{path: p} }

// IsNotExist reports the export/verify missing-log sentinel.
func IsNotExist(err error) bool {
	_, ok := err.(*notExistError)
	return ok
}

func sortedKeys(m map[string]ed25519.PublicKey) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type manifestPublicKey struct {
	SignerKeyID string `json:"signer_key_id"`
	Name        string `json:"name"`
	SHA256      string `json:"sha256"`
}

type manifestFile struct {
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
	Entries int    `json:"entries"`
}

type manifestPayload struct {
	FormatVersion int                 `json:"format_version"`
	MachineID     string              `json:"machine_id"`
	ExportedAt    string              `json:"exported_at"`
	HeadSeq       uint64              `json:"head_seq"`
	HeadHash      string              `json:"head_hash"`
	Files         []manifestFile      `json:"files"`
	PublicKeys    []manifestPublicKey `json:"public_keys"`
}

func buildManifestPayloadWithKeys(machineID, exportedAt string, res *Result, keys []manifestPublicKey) []byte {
	files := make([]manifestFile, 0, len(res.FileStats))
	for _, st := range res.FileStats {
		files = append(files, manifestFile{Name: st.Name, SHA256: st.SHA256, Bytes: st.Bytes, Entries: st.Lines})
	}
	if keys == nil {
		keys = []manifestPublicKey{}
	}
	payload := manifestPayload{
		FormatVersion: 1,
		MachineID:     machineID,
		ExportedAt:    exportedAt,
		HeadSeq:       res.HeadSeq,
		HeadHash:      res.HeadHash,
		Files:         files,
		PublicKeys:    keys,
	}
	raw, _ := json.Marshal(payload)
	return raw
}

type dsseSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type dsseEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

func encodeManifestEnvelope(priv ed25519.PrivateKey, signerFP string, payload []byte) []byte {
	env := dsseEnvelope{
		PayloadType: PayloadTypeExport,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSignature{},
	}
	if len(priv) == ed25519.PrivateKeySize {
		sig := ed25519.Sign(priv, PAE(PayloadTypeExport, payload))
		env.Signatures = []dsseSignature{{
			KeyID: signerFP,
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}}
	}
	raw, _ := json.Marshal(env)
	return append(raw, '\n')
}

// VerifyBundleOptions carries bundle verification inputs.
type VerifyBundleOptions struct {
	Schema     *Schema
	ExtraKeys  map[string]ed25519.PublicKey
	HasExpect  bool
	ExpectSeq  uint64
	ExpectHash string
}

// VerifyBundle verifies an export bundle file: manifest
// envelope and signature, member sequence and hashes, every
// bundled public key against its manifest hash and name,
// then the full chain across the bundled files selecting
// checkpoint keys by signer_key_id, then --expect-head. The
// bundle is read twice over its seekable file (pass 1
// collects the manifest and public keys; pass 2 streams the
// audit members through the chain verifier), keeping memory
// constant in the audit bytes.
func VerifyBundle(bundlePath string, opts VerifyBundleOptions) (*Result, *Error, error) {
	if _, err := os.Stat(bundlePath); err != nil {
		if os.IsNotExist(err) {
			return nil, nil, errNotExist(bundlePath)
		}
		return nil, nil, fmt.Errorf("auditchain: cannot stat bundle: %w", err)
	}
	// Pass 1: manifest + public keys + member sequence.
	manifestBytes, bundledKeys, auditMembers, keyMembers, cerr := scanBundlePass1(bundlePath)
	if cerr != nil {
		return nil, cerr, nil
	}
	manifest, sigFP, cerr := parseManifest(manifestBytes, bundledKeys)
	if cerr != nil {
		return nil, cerr, nil
	}
	if len(manifest.Files) != len(auditMembers) {
		bad := bundleManifestName
		if len(auditMembers) > len(manifest.Files) {
			bad = auditMembers[len(manifest.Files)]
		} else if len(manifest.Files) > 0 {
			bad = manifest.Files[len(manifest.Files)-1].Name
		}
		return nil, &Error{File: bad, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}, nil
	}
	for i, mf := range manifest.Files {
		if mf.Name != auditMembers[i] {
			return nil, &Error{File: auditMembers[i], Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}, nil
		}
	}
	// Manifest key entries must match the bundled members
	// exactly (sorted by signer_key_id, name and hash).
	if cerr := checkManifestKeys(manifest, bundledKeys, keyMembers); cerr != nil {
		return nil, cerr, nil
	}
	// Pass 2: stream audit members through the chain verifier.
	keyring := map[string]ed25519.PublicKey{}
	for fp, pub := range bundledKeys {
		keyring[fp] = pub
	}
	for fp, pub := range opts.ExtraKeys {
		keyring[fp] = pub
	}
	f, err := os.Open(bundlePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, errNotExist(bundlePath)
		}
		return nil, nil, fmt.Errorf("auditchain: cannot open bundle: %w", err)
	}
	defer func() { _ = f.Close() }()
	v := newVerifier(VerifyOptions{Schema: opts.Schema, Keys: keyring})
	tr := tar.NewReader(f)
	memberIdx := -1
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("auditchain: cannot read bundle: %w", err)
		}
		if hdr.Name == bundleManifestName || strings.HasPrefix(hdr.Name, bundleKeyDir+"/") {
			continue
		}
		memberIdx++
		if memberIdx >= len(auditMembers) || hdr.Name != auditMembers[memberIdx] {
			return nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}, nil
		}
		cerr, ioErr := v.processFile(File{Name: hdr.Name}, tr)
		if ioErr != nil {
			return nil, nil, fmt.Errorf("auditchain: cannot read bundle member: %w", ioErr)
		}
		if cerr != nil {
			return nil, cerr, nil
		}
	}
	res, cerr := v.finish()
	if cerr != nil {
		return nil, cerr, nil
	}
	// Cross-check manifest file hashes/sizes/counts and head.
	for i, mf := range manifest.Files {
		st := res.FileStats[i]
		if mf.SHA256 != st.SHA256 || mf.Bytes != st.Bytes {
			return nil, &Error{File: mf.Name, Line: 0, Seq: 0, Reason: ReasonHashMismatch}, nil
		}
		if mf.Entries != st.Lines {
			return nil, &Error{File: mf.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}, nil
		}
	}
	if manifest.HeadSeq != res.HeadSeq || manifest.HeadHash != res.HeadHash {
		return nil, &Error{File: bundleManifestName, Line: 0, Seq: res.HeadSeq, Reason: ReasonHashMismatch}, nil
	}
	// Key-set exactness: every used signer bundled; bundled
	// keys all used (or the manifest signer).
	for fp := range res.UsedSigners {
		if _, ok := bundledKeys[fp]; !ok {
			return nil, &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}, nil
		}
	}
	for fp := range bundledKeys {
		if _, used := res.UsedSigners[fp]; !used && fp != sigFP {
			return nil, &Error{File: bundleKeyDir + "/" + fp + ".pub", Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}, nil
		}
	}
	if opts.HasExpect {
		if res.HeadSeq != opts.ExpectSeq || res.HeadHash != opts.ExpectHash {
			active := "audit.log"
			if len(auditMembers) > 0 {
				active = auditMembers[len(auditMembers)-1]
			}
			return nil, &Error{File: active, Line: 0, Seq: opts.ExpectSeq, Reason: ReasonExpectedHeadMismatch}, nil
		}
	}
	return res, nil, nil
}

func scanBundlePass1(bundlePath string) (manifest []byte, keys map[string]ed25519.PublicKey, auditMembers []string, keyMembers []string, cerr *Error) {
	f, err := os.Open(bundlePath)
	if err != nil {
		return nil, nil, nil, nil, &Error{File: bundlePath, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
	}
	defer func() { _ = f.Close() }()
	keys = map[string]ed25519.PublicKey{}
	tr := tar.NewReader(f)
	phase := 0 // 0 manifest expected, 1 audit files, 2 keys
	seenManifest := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, nil, nil, &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != 0 {
			return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
		}
		switch {
		case hdr.Name == bundleManifestName:
			if seenManifest || phase != 0 {
				return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
			}
			seenManifest = true
			phase = 1
			data, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
			if err != nil || len(data) > maxManifestBytes {
				return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
			}
			manifest = data
		case strings.HasPrefix(hdr.Name, bundleKeyDir+"/"):
			phase = 2
			keyMembers = append(keyMembers, hdr.Name)
			stem := strings.TrimSuffix(strings.TrimPrefix(hdr.Name, bundleKeyDir+"/"), ".pub")
			if !IsLowerHex64(stem) || hdr.Name != bundleKeyDir+"/"+stem+".pub" {
				return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
			}
			data, err := io.ReadAll(io.LimitReader(tr, 4096))
			if err != nil || len(data) > 45 {
				return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
			}
			pub, ok := ParsePublicKey(data)
			if !ok || Fingerprint(pub) != stem {
				return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonHashMismatch}
			}
			if _, dup := keys[stem]; dup {
				return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
			}
			keys[stem] = pub
		default:
			if phase == 2 {
				return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
			}
			if !seenManifest {
				return nil, nil, nil, nil, &Error{File: hdr.Name, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
			}
			auditMembers = append(auditMembers, hdr.Name)
		}
	}
	if !seenManifest {
		return nil, nil, nil, nil, &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
	}
	_ = manifest
	return manifest, keys, auditMembers, keyMembers, nil
}

func parseManifest(data []byte, bundledKeys map[string]ed25519.PublicKey) (*manifestPayload, string, *Error) {
	fields, ok := strictObject(bytes.TrimSpace(data), map[string]bool{
		"payloadType": true, "payload": true, "signatures": true,
	})
	if !ok || len(fields) != 3 {
		return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
	}
	pt, okPT := strictStringField(fields["payloadType"])
	payloadB64, okPB := strictStringField(fields["payload"])
	if !okPT || pt != PayloadTypeExport || !okPB {
		return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
	}
	payload, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil || base64.StdEncoding.EncodeToString(payload) != payloadB64 {
		return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
	}
	// Decode signatures strictly as an array of {keyid,sig}.
	var rawSigs []json.RawMessage
	if err := json.Unmarshal(fields["signatures"], &rawSigs); err != nil || len(rawSigs) > 1 {
		return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
	}
	signerFP := ""
	if len(rawSigs) == 1 {
		sigFields, ok := strictObject(rawSigs[0], map[string]bool{"keyid": true, "sig": true})
		if !ok || len(sigFields) != 2 {
			return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
		}
		keyID, okK := strictStringField(sigFields["keyid"])
		sigB64, okS := strictStringField(sigFields["sig"])
		if !okK || !okS {
			return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
		}
		pub, exists := bundledKeys[keyID]
		if !exists {
			return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
		}
		sig, err := base64.StdEncoding.DecodeString(sigB64)
		if err != nil || len(sig) != ed25519.SignatureSize {
			return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
		}
		if !ed25519.Verify(pub, PAE(PayloadTypeExport, payload), sig) {
			return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonCheckpointSigInvalid}
		}
		signerFP = keyID
	}
	// Strict payload decode: exact keys per section.
	var mp manifestPayload
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&mp); err != nil {
		return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
	}
	if mp.FormatVersion != 1 || !IsLowerHex64(mp.HeadHash) || mp.Files == nil || mp.PublicKeys == nil {
		return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
	}
	if _, ok := parseTS(mp.ExportedAt); !ok {
		return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
	}
	for _, mf := range mp.Files {
		if !IsLowerHex64(mf.SHA256) || mf.Name == "" || strings.Contains(mf.Name, "/") || strings.Contains(mf.Name, `\`) {
			return nil, "", &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
		}
	}
	return &mp, signerFP, nil
}

func checkManifestKeys(manifest *manifestPayload, bundledKeys map[string]ed25519.PublicKey, keyMembers []string) *Error {
	if len(manifest.PublicKeys) != len(bundledKeys) {
		return &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
	}
	prev := ""
	for _, mk := range manifest.PublicKeys {
		if mk.SignerKeyID <= prev {
			return &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
		}
		prev = mk.SignerKeyID
		pub, ok := bundledKeys[mk.SignerKeyID]
		if !ok || mk.Name != bundleKeyDir+"/"+mk.SignerKeyID+".pub" {
			return &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
		}
		formed, _ := FormatPublicKey(pub)
		sum := sha256.Sum256(formed)
		if hex.EncodeToString(sum[:]) != mk.SHA256 {
			return &Error{File: mk.Name, Line: 0, Seq: 0, Reason: ReasonHashMismatch}
		}
	}
	if len(keyMembers) != len(bundledKeys) {
		return &Error{File: bundleManifestName, Line: 0, Seq: 0, Reason: ReasonSchemaInvalid}
	}
	return nil
}
