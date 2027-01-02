// Package evidence is lab evidence tooling for the phase 4C
// installed-system proofs (issue #75). It is test-only tooling:
// never shipped in any package, never invoked by the agent or
// the helper at runtime. It defines the pinned evidence manifest
// record, its validator (including artefact hash verification
// against files on disk) and the redaction scan that must pass
// before evidence leaves a lab machine.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Verdicts. The set is closed: exactly pass, fail or blocked.
const (
	VerdictPass    = "pass"
	VerdictFail    = "fail"
	VerdictBlocked = "blocked"
)

// Substrates. The set is closed: exactly machine, vm,
// container or ci-runner. Only machine and vm records can
// settle a correspondence criterion as proven (the substrate
// settling rule, docs/installed-system-proofs.md); a pass on
// container or ci-runner is a valid record but never settling.
const (
	SubstrateMachine   = "machine"
	SubstrateVM        = "vm"
	SubstrateContainer = "container"
	SubstrateCIRunner  = "ci-runner"
)

// ArtefactRef is one evidence file named by a manifest record:
// a path relative to the evidence directory and the SHA-256 of
// the exact file bytes.
type ArtefactRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Record is one evidence manifest record: exactly one per
// scenario execution. The JSON field names are the pinned names
// of the issue #75 evidence manifest, in the pinned order.
// policy_sha256 is the one additive field beside policy_version
// (disclosed in docs/installed-system-proofs.md): the hash of
// the policy file actually provisioned, never its contents.
// substrate is the second disclosed additive field (iteration
// 2): the execution substrate the record was produced on,
// which gates whether a pass can settle a criterion.
type Record struct {
	ScenarioID        string        `json:"scenario_id"`
	MatrixRow         string        `json:"matrix_row"`
	Substrate         string        `json:"substrate"`
	RunStartedAt      string        `json:"run_started_at"`
	RunFinishedAt     string        `json:"run_finished_at"`
	BaseCommit        string        `json:"base_commit"`
	ArtefactName      string        `json:"artefact_name"`
	ArtefactVersion   string        `json:"artefact_version"`
	ArtefactSHA256    string        `json:"artefact_sha256"`
	OSName            string        `json:"os_name"`
	OSVersion         string        `json:"os_version"`
	OSBuild           string        `json:"os_build"`
	Arch              string        `json:"arch"`
	AgentVersion      string        `json:"agent_version"`
	HelperVersion     string        `json:"helper_version"`
	CatalogueVersion  uint64        `json:"catalogue_version"`
	PolicyVersion     int           `json:"policy_version"`
	PolicySHA256      string        `json:"policy_sha256"`
	SnapshotID        string        `json:"snapshot_id"`
	Expected          string        `json:"expected"`
	Observed          string        `json:"observed"`
	Verdict           string        `json:"verdict"`
	Artefacts         []ArtefactRef `json:"artefacts"`
	RedactionAttested bool          `json:"redaction_attested"`
	DeferredCriteria  []string      `json:"deferred_criteria"`
}

// pinnedFields is the exact top-level key set of one record.
var pinnedFields = map[string]bool{
	"scenario_id": true, "matrix_row": true, "substrate": true,
	"run_started_at": true, "run_finished_at": true,
	"base_commit": true, "artefact_name": true,
	"artefact_version": true, "artefact_sha256": true,
	"os_name": true, "os_version": true, "os_build": true,
	"arch": true, "agent_version": true, "helper_version": true,
	"catalogue_version": true, "policy_version": true,
	"policy_sha256": true, "snapshot_id": true,
	"expected": true, "observed": true, "verdict": true,
	"artefacts": true, "redaction_attested": true,
	"deferred_criteria": true,
}

// requiredValueFields must be present (as keys) in every record
// and non-empty as values. os_build is the one pinned field that
// must be present as a key but may hold the empty string on
// platforms that report no build identifier.
var requiredValueFields = []string{
	"scenario_id", "matrix_row", "substrate", "run_started_at", "run_finished_at",
	"base_commit", "artefact_name", "artefact_version",
	"artefact_sha256", "os_name", "os_version", "arch",
	"agent_version", "helper_version", "snapshot_id",
	"expected", "observed", "verdict",
}

var (
	sha256HexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitHexRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	scenarioIDRe = regexp.MustCompile(`^P-([0-9]{2})$`)
	// rowIDRe is the correspondence row-ID format (iteration
	// 2): C-<origin>-<sequence>, origin-scoped to the
	// harvested origins 4A.2-4A.11 and 4B.1-4B.4. Format only;
	// membership in the catalogue is an operator rule (see
	// docs/evidence/phase4c/correspondence.md).
	rowIDRe = regexp.MustCompile(`^C-(4A([2-9]|10|11)|4B[1-4])-([1-9][0-9]*)$`)
)

var substrateValues = map[string]bool{
	SubstrateMachine: true, SubstrateVM: true,
	SubstrateContainer: true, SubstrateCIRunner: true,
}

// CanSettle reports whether the record's substrate may settle
// a correspondence criterion as proven: only machine and vm
// records can. Container and ci-runner passes are valid
// records but are non-settling preparation evidence.
func (r *Record) CanSettle() bool {
	if r == nil {
		return false
	}
	return r.Substrate == SubstrateMachine || r.Substrate == SubstrateVM
}

var matrixRows = map[string]bool{
	"W1": true, "W2": true, "W3": true, "W4": true,
	"L1": true, "L2": true, "L3": true, "L4": true,
	"L5": true, "L6": true,
}

var archValues = map[string]bool{
	"amd64": true, "arm64": true, "x86_64": true, "aarch64": true,
}

// Marshal encodes the record as indented JSON with a trailing
// newline. Nil slices encode as empty arrays, never null, so a
// record with no artefacts or no settled criteria still carries
// the pinned keys.
func (r Record) Marshal() ([]byte, error) {
	if r.Artefacts == nil {
		r.Artefacts = []ArtefactRef{}
	}
	if r.DeferredCriteria == nil {
		r.DeferredCriteria = []string{}
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Load strictly decodes one manifest record from data: unknown
// or duplicate top-level fields are rejected, every pinned key
// must be present, and the record must then pass Validate.
func Load(data []byte) (*Record, error) {
	fields, err := strictTopLevel(data)
	if err != nil {
		return nil, err
	}
	for key := range pinnedFields {
		if _, present := fields[key]; !present {
			return nil, fmt.Errorf("manifest: missing field %q", key)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rec Record
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	// Nested artefacts objects are decoded strictly: duplicate
	// keys inside an artefact object are rejected (the struct
	// decode above would silently keep the last value), and
	// null is not an accepted array spelling.
	artefacts, err := strictArtefactRefs(fields["artefacts"])
	if err != nil {
		return nil, err
	}
	rec.Artefacts = artefacts
	if err := strictStringArray("deferred_criteria", fields["deferred_criteria"]); err != nil {
		return nil, err
	}
	if err := Validate(&rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// strictArtefactRefs strict-decodes one artefacts array: every
// element is an object with exactly the keys path and sha256,
// duplicate keys refused, no trailing data.
func strictArtefactRefs(raw json.RawMessage) ([]ArtefactRef, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("manifest: artefacts: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("manifest: artefacts is not an array")
	}
	out := []ArtefactRef{}
	for dec.More() {
		elemTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("manifest: artefacts element: %w", err)
		}
		if delim, ok := elemTok.(json.Delim); !ok || delim != '{' {
			return nil, fmt.Errorf("manifest: artefacts element is not an object")
		}
		fields := map[string]json.RawMessage{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("manifest: artefacts element: %w", err)
			}
			key, ok := keyTok.(string)
			if !ok || (key != "path" && key != "sha256") {
				return nil, fmt.Errorf("manifest: artefacts element unknown field %q", key)
			}
			if _, dup := fields[key]; dup {
				return nil, fmt.Errorf("manifest: artefacts element duplicate field %q", key)
			}
			var value json.RawMessage
			if err := dec.Decode(&value); err != nil {
				return nil, fmt.Errorf("manifest: artefacts element field %q: %w", key, err)
			}
			fields[key] = value
		}
		if err := consumeClose(dec, '}'); err != nil {
			return nil, fmt.Errorf("manifest: artefacts element: %w", err)
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("manifest: artefacts element must carry exactly path and sha256")
		}
		var ref ArtefactRef
		if err := json.Unmarshal(fields["path"], &ref.Path); err != nil {
			return nil, fmt.Errorf("manifest: artefacts path is not a string")
		}
		if err := json.Unmarshal(fields["sha256"], &ref.SHA256); err != nil {
			return nil, fmt.Errorf("manifest: artefacts sha256 is not a string")
		}
		out = append(out, ref)
	}
	if err := consumeClose(dec, ']'); err != nil {
		return nil, fmt.Errorf("manifest: artefacts: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("manifest: artefacts has trailing data")
	}
	return out, nil
}

// strictStringArray requires raw to be a JSON array of
// strings (null and non-arrays refused).
func strictStringArray(field string, raw json.RawMessage) error {
	text := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(text, "[") {
		return fmt.Errorf("manifest: %s is not an array", field)
	}
	var values []string
	if err := json.Unmarshal(raw, &values); err != nil {
		return fmt.Errorf("manifest: %s: %w", field, err)
	}
	return nil
}

// consumeClose consumes the next decoder token and requires
// the closing delimiter want (mirroring the agent delivery
// strictObject pattern).
func consumeClose(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != want {
		return fmt.Errorf("expected closing %s", want)
	}
	return nil
}

// strictTopLevel decodes data as exactly one JSON object with
// no duplicate keys and no trailing data, returning the raw
// field values.
func strictTopLevel(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("manifest: not a JSON object: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("manifest: not a JSON object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("manifest: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("manifest: non-string key")
		}
		if !pinnedFields[key] {
			return nil, fmt.Errorf("manifest: unknown field %q", key)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("manifest: duplicate field %q", key)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("manifest: field %q: %w", key, err)
		}
		fields[key] = raw
	}
	// Consume the closing brace, then require EOF (the
	// agent/internal/checks/delivery.go strictObject pattern):
	// any further token, or a decode error other than EOF,
	// means trailing data.
	if err := consumeClose(dec, '}'); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("manifest: trailing data after object")
	}
	return fields, nil
}

// Validate checks one decoded record against every pinned rule
// that does not need the filesystem:
//
//   - required value fields are non-empty after trimming
//     surrounding whitespace;
//   - scenario_id is P-01..P-25, matrix_row one of W1-W4/L1-L6,
//     substrate one of machine/vm/container/ci-runner;
//   - timestamps are RFC 3339 UTC at second precision and
//     finished is not before started;
//   - base_commit is exactly 40 lowercase hex characters;
//   - artefact_sha256 and policy_sha256 are required
//     lowercase hex SHA-256;
//   - arch is a strict lowercase enum value;
//   - catalogue_version >= 1, policy_version in 1..3;
//   - verdict is exactly pass, fail or blocked;
//   - consistency: pass requires redaction_attested=true and
//     at least one artefact; fail and blocked require at
//     least one deferred_criteria entry naming the affected
//     correspondence rows (row-ID format checked here;
//     catalogue membership is an operator rule);
//   - artefact paths are relative, stay inside the evidence
//     directory, and carry valid hashes; deferred_criteria
//     entries are non-empty and duplicate-free.
func Validate(r *Record) error {
	if r == nil {
		return fmt.Errorf("manifest: nil record")
	}
	values := map[string]string{
		"scenario_id": r.ScenarioID, "matrix_row": r.MatrixRow,
		"substrate":      r.Substrate,
		"run_started_at": r.RunStartedAt, "run_finished_at": r.RunFinishedAt,
		"base_commit": r.BaseCommit, "artefact_name": r.ArtefactName,
		"artefact_version": r.ArtefactVersion,
		"artefact_sha256":  r.ArtefactSHA256, "os_name": r.OSName,
		"os_version": r.OSVersion, "arch": r.Arch,
		"agent_version": r.AgentVersion, "helper_version": r.HelperVersion,
		"snapshot_id": r.SnapshotID, "expected": r.Expected,
		"observed": r.Observed, "verdict": r.Verdict,
	}
	for _, field := range requiredValueFields {
		if strings.TrimSpace(values[field]) == "" {
			return fmt.Errorf("manifest: field %q is empty", field)
		}
	}
	if !substrateValues[r.Substrate] {
		return fmt.Errorf("manifest: substrate %q is not one of machine, vm, container, ci-runner", r.Substrate)
	}
	if m := scenarioIDRe.FindStringSubmatch(r.ScenarioID); m == nil {
		return fmt.Errorf("manifest: scenario_id %q is not P-NN", r.ScenarioID)
	} else if num, _ := strconv.Atoi(m[1]); num < 1 || num > 25 {
		return fmt.Errorf("manifest: scenario_id %q outside P-01..P-25", r.ScenarioID)
	}
	if !matrixRows[r.MatrixRow] {
		return fmt.Errorf("manifest: matrix_row %q is not one of W1-W4, L1-L6", r.MatrixRow)
	}
	started, err := parsePinnedTime(r.RunStartedAt)
	if err != nil {
		return fmt.Errorf("manifest: run_started_at: %v", err)
	}
	finished, err := parsePinnedTime(r.RunFinishedAt)
	if err != nil {
		return fmt.Errorf("manifest: run_finished_at: %v", err)
	}
	if finished.Before(started) {
		return fmt.Errorf("manifest: run_finished_at is before run_started_at")
	}
	if !commitHexRe.MatchString(r.BaseCommit) {
		return fmt.Errorf("manifest: base_commit %q is not a full lowercase hex commit hash", r.BaseCommit)
	}
	if !sha256HexRe.MatchString(r.ArtefactSHA256) {
		return fmt.Errorf("manifest: artefact_sha256 is not lowercase hex SHA-256")
	}
	if !sha256HexRe.MatchString(r.PolicySHA256) {
		return fmt.Errorf("manifest: policy_sha256 is not lowercase hex SHA-256")
	}
	if !archValues[r.Arch] {
		return fmt.Errorf("manifest: arch %q is not a recognised lowercase architecture", r.Arch)
	}
	if r.CatalogueVersion < 1 {
		return fmt.Errorf("manifest: catalogue_version must be at least 1")
	}
	if r.PolicyVersion < 1 || r.PolicyVersion > 3 {
		return fmt.Errorf("manifest: policy_version %d is outside 1..3", r.PolicyVersion)
	}
	switch r.Verdict {
	case VerdictPass:
		if !r.RedactionAttested {
			return fmt.Errorf("manifest: verdict pass requires redaction_attested=true")
		}
		if len(r.Artefacts) == 0 {
			return fmt.Errorf("manifest: verdict pass requires at least one artefact")
		}
	case VerdictFail, VerdictBlocked:
		if len(r.DeferredCriteria) == 0 {
			return fmt.Errorf("manifest: verdict %s requires at least one deferred_criteria entry", r.Verdict)
		}
	default:
		return fmt.Errorf("manifest: verdict %q is not pass, fail or blocked", r.Verdict)
	}
	seenArtefacts := map[string]bool{}
	for i, a := range r.Artefacts {
		if strings.TrimSpace(a.Path) == "" {
			return fmt.Errorf("manifest: artefacts[%d] has an empty path", i)
		}
		// Backslashes are refused outright (S-NEW7): on Windows
		// they are separators, so `..\outside` would escape on
		// a Windows reader while looking like one harmless
		// filename on POSIX. Pinned paths use `/` only.
		if strings.Contains(a.Path, "\\") {
			return fmt.Errorf("manifest: artefacts[%d] path %q contains a backslash, want slash-separated relative path", i, a.Path)
		}
		if filepath.IsAbs(a.Path) {
			return fmt.Errorf("manifest: artefacts[%d] path %q is absolute, want relative to the evidence directory", i, a.Path)
		}
		cleaned := filepath.Clean(a.Path)
		if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			return fmt.Errorf("manifest: artefacts[%d] path %q escapes the evidence directory", i, a.Path)
		}
		if seenArtefacts[cleaned] {
			return fmt.Errorf("manifest: artefacts[%d] duplicates path %q", i, a.Path)
		}
		seenArtefacts[cleaned] = true
		if !sha256HexRe.MatchString(a.SHA256) {
			return fmt.Errorf("manifest: artefacts[%d] sha256 is not lowercase hex SHA-256", i)
		}
	}
	seenCriteria := map[string]bool{}
	for i, c := range r.DeferredCriteria {
		if strings.TrimSpace(c) == "" {
			return fmt.Errorf("manifest: deferred_criteria[%d] is empty", i)
		}
		if !rowIDRe.MatchString(c) {
			return fmt.Errorf("manifest: deferred_criteria[%d] %q is not a correspondence row ID (C-<origin>-<n>)", i, c)
		}
		if seenCriteria[c] {
			return fmt.Errorf("manifest: deferred_criteria[%d] duplicates %q", i, c)
		}
		seenCriteria[c] = true
	}
	return nil
}

// parsePinnedTime parses an RFC 3339 UTC timestamp at second
// precision: trailing Z, no fractional seconds, no offsets.
func parsePinnedTime(s string) (time.Time, error) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, fmt.Errorf("%q does not end in Z", s)
	}
	if strings.Contains(s, ".") {
		return time.Time{}, fmt.Errorf("%q has fractional seconds, want second precision", s)
	}
	return time.Parse("2006-01-02T15:04:05Z", s)
}

// VerifyArtefacts checks every artefact hash against the files
// on disk under evidenceDir (paths in the record are relative
// to it). Containment is enforced on symlink-resolved paths
// (S-NEW7, mirroring the labserver update-artefact guard): a
// backslash path is refused outright, and an artefact whose
// resolved path escapes the resolved evidence directory —
// including via a symlink placed inside it — is refused before
// any bytes are read. A missing file or a hash mismatch is an
// error naming the artefact path.
func (r *Record) VerifyArtefacts(evidenceDir string) error {
	if r == nil {
		return fmt.Errorf("manifest: nil record")
	}
	resolvedDir, err := filepath.EvalSymlinks(evidenceDir)
	if err != nil {
		return fmt.Errorf("manifest: evidence dir %q: %w", evidenceDir, err)
	}
	for i, a := range r.Artefacts {
		if strings.Contains(a.Path, "\\") {
			return fmt.Errorf("manifest: artefacts[%d] %q contains a backslash, want slash-separated relative path", i, a.Path)
		}
		joined := filepath.Join(evidenceDir, filepath.FromSlash(a.Path))
		resolved, err := filepath.EvalSymlinks(joined)
		if err != nil {
			return fmt.Errorf("manifest: artefacts[%d] %q: %w", i, a.Path, err)
		}
		rel, err := filepath.Rel(resolvedDir, resolved)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("manifest: artefacts[%d] %q resolves outside the evidence directory", i, a.Path)
		}
		data, err := os.ReadFile(resolved)
		if err != nil {
			return fmt.Errorf("manifest: artefacts[%d] %q: %w", i, a.Path, err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != a.SHA256 {
			return fmt.Errorf("manifest: artefacts[%d] %q sha256 mismatch: record has %s, file hashes to %s", i, a.Path, a.SHA256, got)
		}
	}
	return nil
}

// SortedDeferred returns a sorted copy of the deferred criteria
// identifiers, for deterministic evidence indexes.
func (r *Record) SortedDeferred() []string {
	out := append([]string(nil), r.DeferredCriteria...)
	sort.Strings(out)
	return out
}
