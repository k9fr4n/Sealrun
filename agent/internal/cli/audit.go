// The audit CLI forms (phase 3, audit-log protection):
// sealrun audit verify [--audit-log PATH] [--state-dir PATH]
// [--bundle PATH] [--expect-head SEQ:HASH]
// [--public-key PATH]... [--json] and
// sealrun audit export --output PATH [--audit-log PATH]
// [--state-dir PATH]. Verification is read-only and
// streaming over the retained set or an export bundle;
// export verifies first and writes the signed bundle
// atomically, refusing an invalid chain or an existing
// output. Exit codes: 0 valid/exported, 3 chain invalid
// (including not_found), 2 usage, 1 internal I/O.
package cli

import (
	"archive/tar"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

func runAuditGroup(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	if len(rest) == 0 {
		return usageError(stderr, "audit requires a subcommand")
	}
	switch rest[0] {
	case "verify":
		return runAuditVerify(rest[1:], stdout, stderr, seams)
	case "export":
		return runAuditExport(rest[1:], stdout, stderr, seams)
	default:
		return usageError(stderr, fmt.Sprintf("unknown argument %q", rest[0]))
	}
}

// auditFlagValues is the parse result for audit forms:
// single-value flags, the repeatable --public-key list, and
// the boolean --json flag.
type auditFlagValues struct {
	single     map[string]string
	publicKeys []string
	jsonOut    bool
}

// parseAuditFlags parses audit flags with the merged CLI
// grammar discipline (unknown/duplicated flags and extra
// positional arguments are usage errors; values must be
// non-empty; a separate value is consumed even when it
// starts with "-"), extended with one boolean flag (--json,
// no value accepted) and one repeatable flag (--public-key).
func parseAuditFlags(rest []string, allowed, repeatable, boolean map[string]bool, stderr io.Writer) (*auditFlagValues, bool, int) {
	out := &auditFlagValues{single: map[string]string{}}
	seen := map[string]bool{}
	for i := 0; i < len(rest); i++ {
		token := rest[i]
		if !strings.HasPrefix(token, "--") {
			if strings.HasPrefix(token, "-") {
				return nil, false, usageError(stderr, fmt.Sprintf("unknown flag %q", token))
			}
			return nil, false, usageError(stderr, fmt.Sprintf("extra positional argument %q", token))
		}
		nameValue := token[2:]
		name, value, hasEq := nameValue, "", false
		if idx := strings.Index(nameValue, "="); idx >= 0 {
			name, value, hasEq = nameValue[:idx], nameValue[idx+1:], true
		}
		display := "--" + name
		if !allowed[name] {
			return nil, false, usageError(stderr, fmt.Sprintf("unknown flag %q", display))
		}
		if boolean[name] {
			if hasEq {
				return nil, false, usageError(stderr, fmt.Sprintf("flag %q takes no value", display))
			}
			if seen[name] {
				return nil, false, usageError(stderr, fmt.Sprintf("duplicated flag %q", display))
			}
			seen[name] = true
			out.jsonOut = true
			continue
		}
		if !repeatable[name] {
			if seen[name] {
				return nil, false, usageError(stderr, fmt.Sprintf("duplicated flag %q", display))
			}
			seen[name] = true
		}
		if hasEq {
			if value == "" {
				return nil, false, usageError(stderr, fmt.Sprintf("flag %q requires a non-empty value", display))
			}
		} else {
			if i+1 >= len(rest) || rest[i+1] == "" {
				return nil, false, usageError(stderr, fmt.Sprintf("flag %q requires a non-empty value", display))
			}
			value = rest[i+1]
			i++
		}
		if repeatable[name] {
			out.publicKeys = append(out.publicKeys, value)
		} else {
			out.single[name] = value
		}
	}
	return out, true, 0
}

// resolveAuditPaths resolves the state directory (flag or OS
// default, exactly as run) and the audit log path (explicit
// --audit-log wins, else <state-dir>/audit.log).
func resolveAuditPaths(values *auditFlagValues, seams phase2Seams) (logPath, stateDir string, ok bool) {
	var present bool
	stateDir, present = values.single["state-dir"]
	if !present {
		dir, err := seams.defaultStateDir()
		if err != nil || dir == "" {
			return "", "", false
		}
		stateDir = dir
	}
	logPath, present = values.single["audit-log"]
	if !present {
		logPath = filepath.Join(stateDir, paths.AuditLogFileName)
	}
	return logPath, stateDir, true
}

// detectAuditSchema peeks at the first stored line's keys:
// helper entries carry audit_id. Empty or unreadable logs
// default to the agent schema (an empty chain is valid
// under either; the keyring choice is then driven by any
// --public-key flags).
func detectAuditSchema(firstLine []byte) *auditchain.Schema {
	if bytesContains(firstLine, []byte(`"audit_id"`)) {
		return auditchain.HelperSchema()
	}
	return auditchain.AgentSchema()
}

func bytesContains(b, sub []byte) bool {
	return len(sub) == 0 || (len(b) >= len(sub) && indexBytes(b, sub) >= 0)
}

func indexBytes(b, sub []byte) int {
	for i := 0; i+len(sub) <= len(b); i++ {
		match := true
		for j := range sub {
			if b[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func peekFirstLine(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 8192)
	n, _ := f.Read(buf)
	return buf[:n]
}

func peekBundleFirstLine(bundlePath string) []byte {
	f, err := os.Open(bundlePath)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil
		}
		if hdr.Name == "manifest.json" || strings.HasPrefix(hdr.Name, "machine-public-keys/") {
			continue
		}
		buf := make([]byte, 8192)
		n, _ := tr.Read(buf)
		return buf[:n]
	}
}

// parseExpectHead parses SEQ:HASH strictly: canonical
// decimal seq (no sign, no leading zeros except "0") and 64
// lowercase hex.
func parseExpectHead(s string) (uint64, string, bool) {
	idx := strings.Index(s, ":")
	if idx <= 0 {
		return 0, "", false
	}
	seqText, hash := s[:idx], s[idx+1:]
	for i := 0; i < len(seqText); i++ {
		if seqText[i] < '0' || seqText[i] > '9' {
			return 0, "", false
		}
	}
	if len(seqText) > 1 && seqText[0] == '0' {
		return 0, "", false
	}
	seq, err := strconv.ParseUint(seqText, 10, 64)
	if err != nil || !auditchain.IsLowerHex64(hash) {
		return 0, "", false
	}
	return seq, hash, true
}

// loadPublicKeyFlag parses one --public-key file in the
// canonical form. It returns (key, exitCode, handled): when
// handled, the caller returns exitCode immediately (the
// failure line was already written).
func loadPublicKeyFlag(path string, jsonOut bool, stdout, stderr io.Writer) (ed25519.PublicKey, int, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			printAuditNotFound(path, jsonOut, stdout, stderr)
			return nil, 3, true
		}
		fmt.Fprintf(stderr, "sealrun audit verify: %v\n", err)
		return nil, 1, true
	}
	pub, ok := auditchain.ParsePublicKey(data)
	if !ok {
		ce := &auditchain.Error{File: filepath.Base(path), Line: 0, Seq: 0, Reason: auditchain.ReasonCheckpointSigInvalid}
		printAuditFailure(ce, jsonOut, stdout, stderr, nil)
		return nil, 3, true
	}
	return pub, 0, false
}

// localKeyring resolves the verification keyring for a local
// (non-bundle) verification: explicit --public-key files if
// any, else the identity history (agent) or the published
// helper key (helper).
func localKeyring(sch *auditchain.Schema, values *auditFlagValues, stateDir string, jsonOut bool, stdout, stderr io.Writer) (map[string]ed25519.PublicKey, int, bool) {
	if len(values.publicKeys) > 0 {
		out := map[string]ed25519.PublicKey{}
		for _, p := range values.publicKeys {
			pub, code, handled := loadPublicKeyFlag(p, jsonOut, stdout, stderr)
			if handled {
				return nil, code, true
			}
			out[auditchain.Fingerprint(pub)] = pub
		}
		return out, 0, false
	}
	if sch.Name == "helper" {
		out := map[string]ed25519.PublicKey{}
		pubPath, err := paths.HelperPublicKeyPath()
		if err == nil {
			if data, rerr := os.ReadFile(pubPath); rerr == nil {
				if pub, ok := auditchain.ParsePublicKey(data); ok {
					out[auditchain.Fingerprint(pub)] = pub
				}
			}
		}
		return out, 0, false
	}
	return identity.PublicKeyHistory(stateDir), 0, false
}

type auditVerifyJSON struct {
	Valid             bool              `json:"valid"`
	Entries           int               `json:"entries"`
	HeadSeq           uint64            `json:"head_seq"`
	HeadHash          string            `json:"head_hash"`
	CheckpointsSigned int               `json:"checkpoints_signed"`
	CheckpointsTotal  int               `json:"checkpoints_total"`
	ClockSkewWarnings int               `json:"clock_skew_warnings"`
	Failure           *auditFailureJSON `json:"failure,omitempty"`
}

type auditFailureJSON struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Seq    uint64 `json:"seq"`
	Reason string `json:"reason"`
}

func printAuditSuccess(res *auditchain.Result, hasExpect bool, jsonOut bool, stdout io.Writer) int {
	if jsonOut {
		out := auditVerifyJSON{
			Valid: true, Entries: res.Entries, HeadSeq: res.HeadSeq,
			HeadHash: res.HeadHash, CheckpointsSigned: res.CheckpointsSigned,
			CheckpointsTotal: res.CheckpointsTotal, ClockSkewWarnings: res.ClockSkewWarnings,
		}
		raw, _ := json.Marshal(out)
		fmt.Fprintf(stdout, "%s\n", raw)
		return 0
	}
	fmt.Fprintf(stdout, "audit chain valid\n")
	fmt.Fprintf(stdout, "entries: %d\n", res.Entries)
	fmt.Fprintf(stdout, "head_seq: %d\n", res.HeadSeq)
	fmt.Fprintf(stdout, "head_hash: %s\n", res.HeadHash)
	fmt.Fprintf(stdout, "checkpoints: %d/%d signed\n", res.CheckpointsSigned, res.CheckpointsTotal)
	fmt.Fprintf(stdout, "clock_skew_warnings: %d\n", res.ClockSkewWarnings)
	if hasExpect {
		fmt.Fprintf(stdout, "expected_head: matched\n")
	}
	return 0
}

func printAuditFailure(ce *auditchain.Error, jsonOut bool, stdout, stderr io.Writer, res *auditchain.Result) int {
	if jsonOut {
		out := auditVerifyJSON{
			Valid:   false,
			Failure: &auditFailureJSON{File: ce.File, Line: ce.Line, Seq: ce.Seq, Reason: ce.Reason},
		}
		if res != nil {
			out.Entries = res.Entries
			out.HeadSeq = res.HeadSeq
			out.HeadHash = res.HeadHash
			out.CheckpointsSigned = res.CheckpointsSigned
			out.CheckpointsTotal = res.CheckpointsTotal
			out.ClockSkewWarnings = res.ClockSkewWarnings
		} else {
			out.HeadHash = auditchain.ZeroHash
		}
		raw, _ := json.Marshal(out)
		fmt.Fprintf(stdout, "%s\n", raw)
		return 3
	}
	fmt.Fprintf(stderr, "%s\n", ce.Error())
	return 3
}

func printAuditNotFound(path string, jsonOut bool, stdout, stderr io.Writer) int {
	if jsonOut {
		out := auditVerifyJSON{
			Valid:    false,
			HeadHash: auditchain.ZeroHash,
			Failure:  &auditFailureJSON{File: path, Line: 0, Seq: 0, Reason: "not_found"},
		}
		raw, _ := json.Marshal(out)
		fmt.Fprintf(stdout, "%s\n", raw)
		return 3
	}
	fmt.Fprintf(stderr, "audit chain invalid: %s: not_found\n", path)
	return 3
}

var auditVerifyFlags = map[string]bool{
	"audit-log": true, "state-dir": true, "bundle": true,
	"expect-head": true, "public-key": true, "json": true,
}

func runAuditVerify(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parseAuditFlags(rest, auditVerifyFlags,
		map[string]bool{"public-key": true}, map[string]bool{"json": true}, stderr)
	if !ok {
		return code
	}
	bundlePath, hasBundle := values.single["bundle"]
	_, hasAuditLog := values.single["audit-log"]
	if hasBundle && hasAuditLog {
		return usageError(stderr, "flags --bundle and --audit-log are mutually exclusive")
	}
	var expectSeq uint64
	var expectHash string
	var hasExpect bool
	if raw, present := values.single["expect-head"]; present {
		seq, hash, valid := parseExpectHead(raw)
		if !valid {
			return usageError(stderr, "flag --expect-head requires SEQ:HASH")
		}
		expectSeq, expectHash, hasExpect = seq, hash, true
	}
	logPath, stateDir, resolved := resolveAuditPaths(values, seams)
	if !resolved {
		fmt.Fprintf(stderr, "sealrun audit verify: state directory cannot be determined\n")
		return 1
	}

	if hasBundle {
		if _, err := os.Stat(bundlePath); err != nil {
			if os.IsNotExist(err) {
				return printAuditNotFound(bundlePath, values.jsonOut, stdout, stderr)
			}
			fmt.Fprintf(stderr, "sealrun audit verify: %v\n", err)
			return 1
		}
		sch := detectAuditSchema(peekBundleFirstLine(bundlePath))
		var extra map[string]ed25519.PublicKey
		if len(values.publicKeys) > 0 {
			extra = map[string]ed25519.PublicKey{}
			for _, p := range values.publicKeys {
				pub, ecode, handled := loadPublicKeyFlag(p, values.jsonOut, stdout, stderr)
				if handled {
					return ecode
				}
				extra[auditchain.Fingerprint(pub)] = pub
			}
		}
		res, cerr, ioErr := auditchain.VerifyBundle(bundlePath, auditchain.VerifyBundleOptions{
			Schema: sch, ExtraKeys: extra,
			HasExpect: hasExpect, ExpectSeq: expectSeq, ExpectHash: expectHash,
		})
		if ioErr != nil {
			if auditchain.IsNotExist(ioErr) {
				return printAuditNotFound(bundlePath, values.jsonOut, stdout, stderr)
			}
			fmt.Fprintf(stderr, "sealrun audit verify: %v\n", ioErr)
			return 1
		}
		if cerr != nil {
			return printAuditFailure(cerr, values.jsonOut, stdout, stderr, res)
		}
		return printAuditSuccess(res, hasExpect, values.jsonOut, stdout)
	}

	if _, err := os.Stat(logPath); err != nil {
		if os.IsNotExist(err) {
			return printAuditNotFound(logPath, values.jsonOut, stdout, stderr)
		}
		fmt.Fprintf(stderr, "sealrun audit verify: %v\n", err)
		return 1
	}
	sch := detectAuditSchema(peekFirstLine(logPath))
	keys, ecode, handled := localKeyring(sch, values, stateDir, values.jsonOut, stdout, stderr)
	if handled {
		return ecode
	}
	retained, err := auditchain.RetainedFiles(logPath)
	if err != nil {
		fmt.Fprintf(stderr, "sealrun audit verify: %v\n", err)
		return 1
	}
	files := make([]auditchain.File, 0, len(retained))
	for _, p := range retained {
		path := p
		files = append(files, auditchain.File{
			Name: filepath.Base(path),
			Path: path,
			Open: func() (io.ReadCloser, error) { return os.Open(path) },
		})
	}
	res, cerr, ioErr := auditchain.VerifyFiles(files, auditchain.VerifyOptions{
		Schema: sch, Keys: keys,
		CheckAnchor: true, AnchorPath: paths.HeadAnchorPath(logPath),
		HasExpect: hasExpect, ExpectSeq: expectSeq, ExpectHash: expectHash,
	})
	if ioErr != nil {
		fmt.Fprintf(stderr, "sealrun audit verify: %v\n", ioErr)
		return 1
	}
	if cerr != nil {
		return printAuditFailure(cerr, values.jsonOut, stdout, stderr, res)
	}
	return printAuditSuccess(res, hasExpect, values.jsonOut, stdout)
}

var auditExportFlags = map[string]bool{
	"output": true, "audit-log": true, "state-dir": true,
}

func runAuditExport(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parseAuditFlags(rest, auditExportFlags, nil, nil, stderr)
	if !ok {
		return code
	}
	outPath, present := values.single["output"]
	if !present {
		return usageError(stderr, "export requires --output PATH")
	}
	logPath, stateDir, resolved := resolveAuditPaths(values, seams)
	if !resolved {
		fmt.Fprintf(stderr, "sealrun audit export: state directory cannot be determined\n")
		return 1
	}
	if _, err := os.Stat(logPath); err != nil {
		if os.IsNotExist(err) {
			return printAuditNotFound(logPath, false, stdout, stderr)
		}
		fmt.Fprintf(stderr, "sealrun audit export: %v\n", err)
		return 1
	}
	sch := detectAuditSchema(peekFirstLine(logPath))
	var keys map[string]ed25519.PublicKey
	var signPriv ed25519.PrivateKey
	machineID := ""
	if sch.Name == "helper" {
		keys = map[string]ed25519.PublicKey{}
		if pubPath, err := paths.HelperPublicKeyPath(); err == nil {
			if data, rerr := os.ReadFile(pubPath); rerr == nil {
				if pub, pok := auditchain.ParsePublicKey(data); pok {
					keys[auditchain.Fingerprint(pub)] = pub
				}
			}
		}
		// Unsigned manifest: the agent can never hold the
		// helper private key, so no signer exists for a
		// helper-log bundle (the pinned unsigned-manifest
		// warning path).
	} else {
		keys = identity.PublicKeyHistory(stateDir)
		if id, err := identity.Load(stateDir); err == nil {
			signPriv = id.PrivateKey
			machineID = id.MachineID
		}
	}
	_, cerr, ioErr := auditchain.ExportBundle(auditchain.ExportOptions{
		Schema: sch, LogPath: logPath, Keys: keys,
		SignPriv: signPriv, MachineID: machineID, Now: time.Now(),
	}, outPath)
	if ioErr != nil {
		if auditchain.IsNotExist(ioErr) {
			return printAuditNotFound(logPath, false, stdout, stderr)
		}
		if errors.Is(ioErr, auditchain.ErrOutputExists) {
			fmt.Fprintf(stderr, "sealrun audit export: output already exists\n")
			return 3
		}
		fmt.Fprintf(stderr, "sealrun audit export: %v\n", ioErr)
		return 1
	}
	if cerr != nil {
		return printAuditFailure(cerr, false, stdout, stderr, nil)
	}
	return 0
}
