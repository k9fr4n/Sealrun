package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Pinned stamps asserted in every result envelope and audit entry, so
// the scenarios prove they talk to the binary TestMain just built and
// not to a stale artefact found on the machine.
const (
	stampedVersion = "0.1.0-e2e"
	stampedCommit  = "0123456789abcdef0123456789abcdef01234567"
)

// pinnedPayloadType is the only accepted DSSE payload type for a
// v0.1 catalogue (41 bytes).
const pinnedPayloadType = "application/vnd.sealrun.catalogue.v1+json"

const pinnedIssuedAt = "2026-01-01T00:00:00Z"

// binaryUnderTest is the path of the sealrun binary built once by
// TestMain for the whole package.
var binaryUnderTest string

// binaryUnderTestUpdate is a second build of the same binary
// stamped with a release version and build number, for the
// signed-update scenarios whose coordinator refuses to run
// from a development build. It is built by TestMain from the
// same source tree as binaryUnderTest.
var binaryUnderTestUpdate string

// TestMain builds the real sealrun binary once for the whole package,
// located from this file's location (never from the working
// directory), into a temporary directory that is removed afterwards.
// A build failure prints the compiler output and exits 1; there is
// no skip and no fallback to a prebuilt binary.
func TestMain(m *testing.M) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		fmt.Fprintln(os.Stderr, "e2e: cannot locate harness_test.go via runtime.Caller")
		os.Exit(1)
	}
	repoRoot := filepath.Dir(filepath.Dir(thisFile))

	tmpDir, err := os.MkdirTemp("", "sealrun-e2e-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e: cannot create temp dir for the binary build: %v\n", err)
		os.Exit(1)
	}

	binaryName := "sealrun"
	if runtime.GOOS == "windows" {
		binaryName = "sealrun.exe"
	}
	binaryUnderTest = filepath.Join(tmpDir, binaryName)

	ldflags := "-X github.com/sealrun/sealrun-agent/agent/internal/buildinfo.Version=" + stampedVersion +
		" -X github.com/sealrun/sealrun-agent/agent/internal/buildinfo.Commit=" + stampedCommit
	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", binaryUnderTest, "./agent/cmd/sealrun")
	buildCmd.Dir = repoRoot
	buildCmd.Env = buildEnvironment()
	buildOutput, buildErr := buildCmd.CombinedOutput()
	if buildErr != nil {
		fmt.Fprintf(os.Stderr, "e2e: building the sealrun binary failed: %v\n%s\n", buildErr, buildOutput)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	updateName := "sealrun-update"
	if runtime.GOOS == "windows" {
		updateName = "sealrun-update.exe"
	}
	binaryUnderTestUpdate = filepath.Join(tmpDir, updateName)
	updateLdflags := "-X github.com/sealrun/sealrun-agent/agent/internal/buildinfo.Version=0.1.0" +
		" -X github.com/sealrun/sealrun-agent/agent/internal/buildinfo.BuildNumber=1000" +
		" -X github.com/sealrun/sealrun-agent/agent/internal/buildinfo.Commit=" + stampedCommit
	updateCmd := exec.Command("go", "build", "-trimpath", "-ldflags", updateLdflags, "-o", binaryUnderTestUpdate, "./agent/cmd/sealrun")
	updateCmd.Dir = repoRoot
	updateCmd.Env = buildEnvironment()
	updateOutput, updateErr := updateCmd.CombinedOutput()
	if updateErr != nil {
		fmt.Fprintf(os.Stderr, "e2e: building the update-stamped sealrun binary failed: %v\n%s\n", updateErr, updateOutput)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

// buildEnvironment returns the inherited environment with any
// inherited CGO_ENABLED removed and CGO_ENABLED=0 appended.
func buildEnvironment() []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "CGO_ENABLED=") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "CGO_ENABLED=0")
}

// runEnvironment returns the inherited environment minus every
// SEALRUN_* variable. Everything else (PATH, SystemRoot on Windows
// and so on) is inherited so subprocess creation keeps working.
func runEnvironment() []string {
	env := make([]string, 0, len(os.Environ()))
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "SEALRUN_") {
			continue
		}
		env = append(env, entry)
	}
	return env
}

// --- fixture types (test-local, written from the specifications) ---

type catalogueParamSchema struct {
	Type                 string                     `json:"type"`
	Properties           map[string]json.RawMessage `json:"properties"`
	Required             []string                   `json:"required"`
	AdditionalProperties bool                       `json:"additional_properties"`
}

type catalogueCommandEntry struct {
	ID                string               `json:"id"`
	Platforms         []string             `json:"platforms"`
	Risk              string               `json:"risk"`
	MaxTimeoutSeconds int                  `json:"max_timeout_seconds"`
	Parameters        catalogueParamSchema `json:"parameters"`
}

type cataloguePayloadBody struct {
	FormatVersion int                     `json:"format_version"`
	Version       uint64                  `json:"version"`
	IssuedAt      string                  `json:"issued_at"`
	Commands      []catalogueCommandEntry `json:"commands"`
}

type dsseSignatureEntry struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type dsseEnvelopeBody struct {
	PayloadType string               `json:"payloadType"`
	Payload     string               `json:"payload"`
	Signatures  []dsseSignatureEntry `json:"signatures"`
}

// fixture is one isolated scenario directory: catalogue, trust store,
// policy, state directory and audit log location. The trusted key
// pair exists only in memory; only its public key touches disk.
type fixture struct {
	dir           string
	cataloguePath string
	trustDir      string
	policyPath    string
	stateDir      string
	auditPath     string

	trustedPriv  ed25519.PrivateKey
	trustedPub   ed25519.PublicKey
	trustedKeyID string
}

// resultErrorBody mirrors the envelope error object.
type resultErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// resultEnvelopeBody mirrors the #5 result envelope.
type resultEnvelopeBody struct {
	JobID        string           `json:"job_id"`
	Status       string           `json:"status"`
	ExitCode     int              `json:"exit_code"`
	StartedAt    string           `json:"started_at"`
	FinishedAt   string           `json:"finished_at"`
	Stdout       string           `json:"stdout"`
	Stderr       string           `json:"stderr"`
	Data         json.RawMessage  `json:"data"`
	AgentVersion string           `json:"agent_version"`
	Error        *resultErrorBody `json:"error,omitempty"`
}

// runOutcome is one finished subprocess invocation plus the audit
// lines it appended.
type runOutcome struct {
	argv          []string
	exitCode      int
	stdout        string
	stderr        string
	newAuditLines []string
	auditContent  string
}

// contextString renders everything needed to diagnose a failure from
// the test log alone.
func (out *runOutcome) contextString() string {
	return fmt.Sprintf("argv=%q exit=%d stdout=%q stderr=%q new_audit_lines=%q",
		out.argv, out.exitCode, out.stdout, out.stderr, out.newAuditLines)
}

// auditEntryBody mirrors the exact audit schema: 18 fields, no
// omitempty, always in this order (phase-3 chain fields last).
type auditEntryBody struct {
	SchemaVersion       int      `json:"schema_version"`
	TS                  string   `json:"ts"`
	JobID               string   `json:"job_id"`
	Event               string   `json:"event"`
	CommandID           string   `json:"command_id"`
	CatalogueVersion    uint64   `json:"catalogue_version"`
	SignerKeyID         string   `json:"signer_key_id"`
	ParameterNames      []string `json:"parameter_names"`
	ParametersSHA256    string   `json:"parameters_sha256"`
	Status              string   `json:"status"`
	ReasonCode          string   `json:"reason_code"`
	ExitCode            int      `json:"exit_code"`
	DurationMs          int64    `json:"duration_ms"`
	AgentVersion        string   `json:"agent_version"`
	Seq                 uint64   `json:"seq"`
	PrevHash            string   `json:"prev_hash"`
	CheckpointSignature string   `json:"checkpoint_signature"`
	EntryHash           string   `json:"entry_hash"`
}

// pinnedAuditKeys is the exact key set and order of one audit line.
var pinnedAuditKeys = []string{
	"schema_version", "ts", "job_id", "event", "command_id",
	"catalogue_version", "signer_key_id", "parameter_names",
	"parameters_sha256", "status", "reason_code", "exit_code",
	"duration_ms", "agent_version", "seq", "prev_hash",
	"checkpoint_signature", "entry_hash",
}

// catalogueStateBody mirrors the anti-rollback state file.
type catalogueStateBody struct {
	LastAcceptedVersion uint64 `json:"last_accepted_version"`
	CatalogueSHA256     string `json:"catalogue_sha256"`
	SignerKeyID         string `json:"signer_key_id"`
	AcceptedAt          string `json:"accepted_at"`
}

// --- small crypto/encoding helpers ---

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// keyIDForPublicKey computes the keyid independently: lowercase hex
// SHA-256 of the raw 32-byte public key.
func keyIDForPublicKey(pub ed25519.PublicKey) string {
	return sha256Hex(pub)
}

// paeForPayload builds the DSSE Pre-Auth-Encoding independently:
// "DSSEv1" SP len(payloadType) SP payloadType SP len(payload) SP
// payload, with decimal ASCII lengths.
func paeForPayload(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1 ")
	buf.WriteString(strconv.Itoa(len(payloadType)))
	buf.WriteString(" ")
	buf.WriteString(payloadType)
	buf.WriteString(" ")
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteString(" ")
	buf.Write(payload)
	return buf.Bytes()
}

// newKeyPair generates a fresh Ed25519 key pair from crypto/rand. No
// fixed seed and no published test-only key material is ever used.
func newKeyPair(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("%s: generating an Ed25519 key pair: %v", t.Name(), err)
	}
	return priv, pub, keyIDForPublicKey(pub)
}

// emptyParameterSchema is the pinned empty schema: no properties, no
// required names, additional properties refused.
func emptyParameterSchema() catalogueParamSchema {
	return catalogueParamSchema{
		Type:                 "object",
		Properties:           map[string]json.RawMessage{},
		Required:             []string{},
		AdditionalProperties: false,
	}
}

// commandEntry builds one catalogue command declaration. Both CI
// platforms are always declared so no scenario can pass or fail
// through the platform check on either operating system.
func commandEntry(id, risk string, maxTimeoutSeconds int) catalogueCommandEntry {
	return catalogueCommandEntry{
		ID:                id,
		Platforms:         []string{"windows", "linux"},
		Risk:              risk,
		MaxTimeoutSeconds: maxTimeoutSeconds,
		Parameters:        emptyParameterSchema(),
	}
}

// marshalCataloguePayload serialises a catalogue payload with
// exactly the pinned field names.
func marshalCataloguePayload(t *testing.T, version uint64, commands []catalogueCommandEntry) []byte {
	t.Helper()
	payload := cataloguePayloadBody{
		FormatVersion: 1,
		Version:       version,
		IssuedAt:      pinnedIssuedAt,
		Commands:      commands,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("%s: marshalling the catalogue payload: %v", t.Name(), err)
	}
	return raw
}

// signedCatalogue carries one independently signed envelope plus the
// facts the assertions need about it.
type signedCatalogue struct {
	envelope    []byte
	keyID       string
	sig         []byte
	payloadHash string
}

// buildEnvelope assembles a DSSE envelope JSON document with
// standard padded base64 and exactly one signature.
func buildEnvelope(t *testing.T, keyID string, sig []byte, payload []byte) []byte {
	t.Helper()
	envelope := dsseEnvelopeBody{
		PayloadType: pinnedPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []dsseSignatureEntry{
			{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("%s: marshalling the DSSE envelope: %v", t.Name(), err)
	}
	return raw
}

// signCatalogue signs payload bytes with priv over the independent
// PAE and returns the envelope and its keyid/signature facts.
func signCatalogue(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, payload []byte) signedCatalogue {
	t.Helper()
	keyID := keyIDForPublicKey(pub)
	sig := ed25519.Sign(priv, paeForPayload(pinnedPayloadType, payload))
	return signedCatalogue{
		envelope:    buildEnvelope(t, keyID, sig, payload),
		keyID:       keyID,
		sig:         sig,
		payloadHash: sha256Hex(payload),
	}
}

// policyYAML builds a literal policy document from a mode and an
// allowed-command list. The limits and audit sections are omitted so
// the shipped defaults apply.
func policyYAML(mode string, allowed []string) string {
	var buf strings.Builder
	buf.WriteString("version: 1\n")
	buf.WriteString("mode: " + mode + "\n")
	if len(allowed) == 0 {
		buf.WriteString("allowed_commands: []\n")
	} else {
		quoted := make([]string, 0, len(allowed))
		for _, id := range allowed {
			quoted = append(quoted, strconv.Quote(id))
		}
		buf.WriteString("allowed_commands: [" + strings.Join(quoted, ", ") + "]\n")
	}
	return buf.String()
}

// effectiveParamsString returns the params bytes the agent will hash:
// the exact --params value, or {} when the flag is omitted.
func effectiveParamsString(params *string) string {
	if params == nil {
		return "{}"
	}
	return *params
}

func paramsHashFor(params *string) string {
	return sha256Hex([]byte(effectiveParamsString(params)))
}

// --- fixture construction ---

// newFixture creates one isolated scenario directory with the pinned
// layout: catalogue.json (written by the scenario), trust/<keyid>.pub
// holding only the fresh trusted key, policy.yaml (written by the
// scenario), an empty state/ directory and an audit/ parent
// directory (the agent creates the audit file itself).
func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()

	priv, pub, keyID := newKeyPair(t)
	fx := &fixture{
		dir:           dir,
		cataloguePath: filepath.Join(dir, "catalogue.json"),
		trustDir:      filepath.Join(dir, "trust"),
		policyPath:    filepath.Join(dir, "policy.yaml"),
		stateDir:      filepath.Join(dir, "state"),
		auditPath:     filepath.Join(dir, "audit", "audit.log"),
		trustedPriv:   priv,
		trustedPub:    pub,
		trustedKeyID:  keyID,
	}

	if err := os.MkdirAll(fx.trustDir, 0o755); err != nil {
		t.Fatalf("%s: creating the trust dir: %v", t.Name(), err)
	}
	trustContent := base64.StdEncoding.EncodeToString(pub) + "\n"
	trustPath := filepath.Join(fx.trustDir, keyID+".pub")
	if err := os.WriteFile(trustPath, []byte(trustContent), 0o644); err != nil {
		t.Fatalf("%s: writing the trusted public key: %v", t.Name(), err)
	}
	if err := os.MkdirAll(fx.stateDir, 0o755); err != nil {
		t.Fatalf("%s: creating the state dir: %v", t.Name(), err)
	}
	if err := os.MkdirAll(filepath.Dir(fx.auditPath), 0o755); err != nil {
		t.Fatalf("%s: creating the audit dir: %v", t.Name(), err)
	}
	return fx
}

func (fx *fixture) writeCatalogue(t *testing.T, envelope []byte) {
	t.Helper()
	if err := os.WriteFile(fx.cataloguePath, envelope, 0o644); err != nil {
		t.Fatalf("%s: writing the catalogue: %v", t.Name(), err)
	}
}

func (fx *fixture) writePolicy(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(fx.policyPath, []byte(content), 0o644); err != nil {
		t.Fatalf("%s: writing the policy: %v", t.Name(), err)
	}
}

// --- audit and state readers ---

// readAuditFile returns the audit file's lines and its full content.
// An absent file is zero lines and empty content.
func readAuditFile(t *testing.T, path string) ([]string, string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ""
		}
		t.Fatalf("%s: reading the audit file: %v", t.Name(), err)
	}
	content := string(data)
	if content == "" {
		return nil, content
	}
	return strings.Split(strings.TrimSuffix(content, "\n"), "\n"), content
}

func stateFilePath(fx *fixture) string {
	return filepath.Join(fx.stateDir, "catalogue-state.json")
}

// stateRawBytes returns the exact bytes of the state file, failing
// the test if it cannot be read.
func stateRawBytes(t *testing.T, fx *fixture) []byte {
	t.Helper()
	raw, err := os.ReadFile(stateFilePath(fx))
	if err != nil {
		t.Fatalf("%s: reading the state file: %v", t.Name(), err)
	}
	return raw
}

// --- invocation ---

// runSealrun executes the real binary once: argument slice only
// (never a shell), 30-second context timeout, working directory set
// to the scenario directory, environment inherited minus SEALRUN_*.
// Audit lines are snapshotted before the run so the outcome carries
// exactly the lines this run appended. A timeout, a signal death or
// a start failure is a test failure carrying the captured output,
// never a retry.
func runSealrun(t *testing.T, fx *fixture, commandID string, params *string) *runOutcome {
	t.Helper()

	beforeLines, _ := readAuditFile(t, fx.auditPath)

	argv := []string{
		"run", commandID,
		"--catalogue", fx.cataloguePath,
		"--trust-dir", fx.trustDir,
		"--policy", fx.policyPath,
		"--state-dir", fx.stateDir,
		"--audit-log", fx.auditPath,
	}
	if params != nil {
		argv = append(argv, "--params", *params)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binaryUnderTest, argv...)
	cmd.Dir = fx.dir
	cmd.Env = runEnvironment()
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	runErr := cmd.Run()
	out := &runOutcome{
		argv:   append([]string{cmd.Path}, argv...),
		stdout: stdoutBuf.String(),
		stderr: stderrBuf.String(),
	}

	if ctx.Err() != nil {
		t.Fatalf("%s: sealrun timed out after 30s: %s", t.Name(), out.contextString())
	}
	switch {
	case runErr == nil:
		out.exitCode = 0
	default:
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			t.Fatalf("%s: starting sealrun: %v: %s", t.Name(), runErr, out.contextString())
		}
		out.exitCode = exitErr.ExitCode()
		if out.exitCode < 0 {
			t.Fatalf("%s: sealrun died by signal: %v: %s", t.Name(), runErr, out.contextString())
		}
	}

	afterLines, afterContent := readAuditFile(t, fx.auditPath)
	out.auditContent = afterContent
	if len(afterLines) >= len(beforeLines) {
		out.newAuditLines = afterLines[len(beforeLines):]
	} else {
		out.newAuditLines = afterLines
	}
	return out
}

// --- result parsing ---

// parsedResult is one decoded envelope plus its raw fields (needed
// to prove error is absent rather than null on success, and data is
// exactly null on rejection).
type parsedResult struct {
	envelope  resultEnvelopeBody
	rawFields map[string]json.RawMessage
}

// parseResultEnvelope decodes stdout asserting it is exactly one
// JSON object, newline-terminated, with nothing before or after:
// decode once, then assert only whitespace remains.
func parseResultEnvelope(t *testing.T, out *runOutcome) parsedResult {
	t.Helper()

	if !strings.HasSuffix(out.stdout, "\n") {
		t.Fatalf("%s: stdout is not newline-terminated: %s", t.Name(), out.contextString())
	}
	dec := json.NewDecoder(strings.NewReader(out.stdout))
	var envelope resultEnvelopeBody
	if err := dec.Decode(&envelope); err != nil {
		t.Fatalf("%s: decoding the result envelope: %v: %s", t.Name(), err, out.contextString())
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("%s: stdout holds more than one JSON value (second decode err=%v): %s", t.Name(), err, out.contextString())
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out.stdout), &rawFields); err != nil {
		t.Fatalf("%s: decoding the raw result fields: %v: %s", t.Name(), err, out.contextString())
	}
	return parsedResult{envelope: envelope, rawFields: rawFields}
}

// objectKeysInOrder returns the top-level object keys of one JSON
// document in their raw order, via a token-stream decode.
func objectKeysInOrder(raw string) ([]string, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("top-level value is not an object")
	}
	keys := []string{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("object key is not a string")
		}
		keys = append(keys, key)
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// --- small shape helpers ---

// isUUIDv4Shape reports whether s is 8-4-4-4-12 lowercase hex with
// version nibble 4 and variant nibble in 8|9|a|b.
func isUUIDv4Shape(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// parseRFC3339UTC parses an RFC 3339 (nano) UTC timestamp rendered
// with a trailing Z.
func parseRFC3339UTC(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return parsed, true
}

// checkTimes asserts started_at/finished_at parse as RFC 3339 UTC
// with finished_at >= started_at.
func checkTimes(t *testing.T, out *runOutcome, env resultEnvelopeBody) {
	t.Helper()
	started, startedOK := parseRFC3339UTC(env.StartedAt)
	if !startedOK {
		t.Errorf("%s: started_at %q is not RFC 3339 UTC: %s", t.Name(), env.StartedAt, out.contextString())
	}
	finished, finishedOK := parseRFC3339UTC(env.FinishedAt)
	if !finishedOK {
		t.Errorf("%s: finished_at %q is not RFC 3339 UTC: %s", t.Name(), env.FinishedAt, out.contextString())
	}
	if startedOK && finishedOK && finished.Before(started) {
		t.Errorf("%s: finished_at %q is before started_at %q: %s", t.Name(), env.FinishedAt, env.StartedAt, out.contextString())
	}
}

// singleAuditEntry asserts exactly one new audit line carrying
// exactly the 18 pinned keys in the pinned order, and parses it.
func singleAuditEntry(t *testing.T, out *runOutcome) (auditEntryBody, bool) {
	t.Helper()
	// Phase-3 chain checkpoints (genesis on first write) may
	// precede the outcome in the same invocation; exactly one
	// outcome entry is still pinned.
	var outcomeLines []string
	for _, l := range out.newAuditLines {
		if strings.Contains(l, `"event":"audit_checkpoint"`) {
			continue
		}
		outcomeLines = append(outcomeLines, l)
	}
	if len(outcomeLines) != 1 {
		t.Errorf("%s: got %d new outcome audit lines, want exactly 1: %s", t.Name(), len(outcomeLines), out.contextString())
		return auditEntryBody{}, false
	}
	raw := outcomeLines[0]
	keys, err := objectKeysInOrder(raw)
	if err != nil {
		t.Errorf("%s: audit line keys: %v: %s", t.Name(), err, out.contextString())
		return auditEntryBody{}, false
	}
	if !slices.Equal(keys, pinnedAuditKeys) {
		t.Errorf("%s: audit keys %q, want exactly %q in order: %s", t.Name(), keys, pinnedAuditKeys, out.contextString())
		return auditEntryBody{}, false
	}
	var entry auditEntryBody
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		t.Errorf("%s: decoding the audit entry: %v: %s", t.Name(), err, out.contextString())
		return auditEntryBody{}, false
	}
	return entry, true
}

// checkAuditEnvelope asserts the audit facts that must hold for
// every outcome in this suite, correlated with the envelope.
func checkAuditEnvelope(t *testing.T, out *runOutcome, entry auditEntryBody, env resultEnvelopeBody) {
	t.Helper()
	if entry.SchemaVersion != 2 {
		t.Errorf("%s: audit schema_version %d, want 2: %s", t.Name(), entry.SchemaVersion, out.contextString())
	}
	if entry.JobID != env.JobID {
		t.Errorf("%s: audit job_id %q != result job_id %q: %s", t.Name(), entry.JobID, env.JobID, out.contextString())
	}
	if !isUUIDv4Shape(entry.JobID) {
		t.Errorf("%s: audit job_id %q is not UUIDv4 shape: %s", t.Name(), entry.JobID, out.contextString())
	}
	if _, ok := parseRFC3339UTC(entry.TS); !ok {
		t.Errorf("%s: audit ts %q is not RFC 3339 nano UTC: %s", t.Name(), entry.TS, out.contextString())
	}
	if entry.DurationMs < 0 {
		t.Errorf("%s: audit duration_ms %d < 0: %s", t.Name(), entry.DurationMs, out.contextString())
	}
	if entry.AgentVersion != stampedVersion {
		t.Errorf("%s: audit agent_version %q, want %q: %s", t.Name(), entry.AgentVersion, stampedVersion, out.contextString())
	}
}

// checkParameterFacts asserts parameter_names is [] (never null)
// with exactly the expected names, and parameters_sha256 is the
// expected hash of the effective params bytes.
func checkParameterFacts(t *testing.T, out *runOutcome, entry auditEntryBody, wantNames []string, wantHash string) {
	t.Helper()
	if entry.ParameterNames == nil {
		t.Errorf("%s: audit parameter_names is null, want a JSON array: %s", t.Name(), out.contextString())
	} else if !slices.Equal(entry.ParameterNames, wantNames) {
		t.Errorf("%s: audit parameter_names %q, want %q: %s", t.Name(), entry.ParameterNames, wantNames, out.contextString())
	}
	if entry.ParametersSHA256 != wantHash {
		t.Errorf("%s: audit parameters_sha256 %q, want %q: %s", t.Name(), entry.ParametersSHA256, wantHash, out.contextString())
	}
}

// --- state assertions ---

func assertStateAbsent(t *testing.T, out *runOutcome, fx *fixture) {
	t.Helper()
	if _, err := os.Stat(stateFilePath(fx)); err == nil {
		t.Errorf("%s: state file exists, want it absent: %s", t.Name(), out.contextString())
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s: stating the state file: %v: %s", t.Name(), err, out.contextString())
	}
}

func assertStateAdvanced(t *testing.T, out *runOutcome, fx *fixture, wantVersion uint64, wantPayloadHash, wantSigner string) {
	t.Helper()
	raw, err := os.ReadFile(stateFilePath(fx))
	if err != nil {
		t.Errorf("%s: state file missing, want version %d: %v: %s", t.Name(), wantVersion, err, out.contextString())
		return
	}
	var state catalogueStateBody
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Errorf("%s: decoding the state file: %v: %s", t.Name(), err, out.contextString())
		return
	}
	if state.LastAcceptedVersion != wantVersion {
		t.Errorf("%s: state last_accepted_version %d, want %d: %s", t.Name(), state.LastAcceptedVersion, wantVersion, out.contextString())
	}
	if state.CatalogueSHA256 != wantPayloadHash {
		t.Errorf("%s: state catalogue_sha256 %q, want harness-computed %q: %s", t.Name(), state.CatalogueSHA256, wantPayloadHash, out.contextString())
	}
	if state.SignerKeyID != wantSigner {
		t.Errorf("%s: state signer_key_id %q, want %q: %s", t.Name(), state.SignerKeyID, wantSigner, out.contextString())
	}
	if _, ok := parseRFC3339UTC(state.AcceptedAt); !ok {
		t.Errorf("%s: state accepted_at %q is not RFC 3339 UTC: %s", t.Name(), state.AcceptedAt, out.contextString())
	}
}

func assertStateUnchanged(t *testing.T, out *runOutcome, fx *fixture, wantRaw []byte) {
	t.Helper()
	gotRaw, err := os.ReadFile(stateFilePath(fx))
	if err != nil {
		t.Errorf("%s: state file missing, want it byte-for-byte unchanged: %v: %s", t.Name(), err, out.contextString())
		return
	}
	if !bytes.Equal(gotRaw, wantRaw) {
		t.Errorf("%s: state file changed: got %q, want unchanged %q: %s", t.Name(), gotRaw, wantRaw, out.contextString())
	}
}

// --- secret canary ---

// checkSecretAbsent asserts a marker value appears in neither
// stdout, stderr nor the audit file, in raw, base64 or hex form.
func checkSecretAbsent(t *testing.T, out *runOutcome, marker string) {
	t.Helper()
	forms := []string{
		marker,
		base64.StdEncoding.EncodeToString([]byte(marker)),
		base64.RawStdEncoding.EncodeToString([]byte(marker)),
		hex.EncodeToString([]byte(marker)),
	}
	targets := []struct {
		name string
		text string
	}{
		{"stdout", out.stdout},
		{"stderr", out.stderr},
		{"audit file", out.auditContent},
	}
	for _, form := range forms {
		for _, target := range targets {
			if strings.Contains(target.text, form) {
				t.Errorf("%s: secret marker form %q found in %s: %s", t.Name(), form, target.name, out.contextString())
			}
		}
	}
}

// --- common rejection assertions ---

// rejectionExpectation pins every fact one rejection scenario must
// prove beyond the shared assertions. Exactly one state mode
// applies: stateUnchanged non-nil wins, then stateAbsent, otherwise
// the state must have advanced to stateVersion.
type rejectionExpectation struct {
	code             string
	commandID        string
	catalogueVersion uint64
	signerKeyID      string
	parameterNames   []string
	parametersHash   string
	secretMarker     string

	stateAbsent      bool
	stateUnchanged   []byte
	stateVersion     uint64
	statePayloadHash string
	stateSignerKeyID string
}

// assertRejection proves the full observable rejection contract:
// process and envelope exit 3, status rejected with the exact code,
// non-execution (data null, no system.info fields anywhere in raw
// stdout, empty result stdout/stderr, an audit rejection entry),
// exactly one audit entry with the pinned facts, the pinned state
// assertion and (where required) the secret canary.
func assertRejection(t *testing.T, fx *fixture, out *runOutcome, want rejectionExpectation) {
	t.Helper()
	parsed := parseResultEnvelope(t, out)
	env := parsed.envelope

	if out.exitCode != 3 {
		t.Errorf("%s: process exit code %d, want 3: %s", t.Name(), out.exitCode, out.contextString())
	}
	if env.ExitCode != 3 {
		t.Errorf("%s: result exit_code %d, want 3: %s", t.Name(), env.ExitCode, out.contextString())
	}
	if env.Status != "rejected" {
		t.Errorf("%s: result status %q, want %q: %s", t.Name(), env.Status, "rejected", out.contextString())
	}
	if _, present := parsed.rawFields["error"]; !present {
		t.Errorf("%s: result error field absent on a rejection: %s", t.Name(), out.contextString())
	}
	if env.Error == nil {
		t.Errorf("%s: result error is nil on a rejection: %s", t.Name(), out.contextString())
	} else {
		if env.Error.Code != want.code {
			t.Errorf("%s: error.code %q, want %q: %s", t.Name(), env.Error.Code, want.code, out.contextString())
		}
		if env.Error.Message == "" {
			t.Errorf("%s: error.message is empty: %s", t.Name(), out.contextString())
		}
	}
	if env.AgentVersion != stampedVersion {
		t.Errorf("%s: result agent_version %q, want %q: %s", t.Name(), env.AgentVersion, stampedVersion, out.contextString())
	}
	if !isUUIDv4Shape(env.JobID) {
		t.Errorf("%s: result job_id %q is not UUIDv4 shape: %s", t.Name(), env.JobID, out.contextString())
	}
	checkTimes(t, out, env)

	// Non-execution proof.
	if dataRaw, present := parsed.rawFields["data"]; !present || string(dataRaw) != "null" {
		t.Errorf("%s: result data is not JSON null (raw=%q present=%v): %s", t.Name(), dataRaw, present, out.contextString())
	}
	for _, fieldName := range []string{"hostname", "os_version", "kernel_version", "uptime_seconds", "boot_time"} {
		if strings.Contains(out.stdout, fieldName) {
			t.Errorf("%s: raw stdout contains system.info field name %q: %s", t.Name(), fieldName, out.contextString())
		}
	}
	if env.Stdout != "" || env.Stderr != "" {
		t.Errorf("%s: result stdout/stderr fields %q/%q, want both empty: %s", t.Name(), env.Stdout, env.Stderr, out.contextString())
	}
	if out.stderr != "" {
		t.Errorf("%s: process stderr %q, want empty: %s", t.Name(), out.stderr, out.contextString())
	}

	// Exactly one audit entry with the pinned facts.
	if entry, ok := singleAuditEntry(t, out); ok {
		checkAuditEnvelope(t, out, entry, env)
		if entry.Event != "rejection" {
			t.Errorf("%s: audit event %q, want %q: %s", t.Name(), entry.Event, "rejection", out.contextString())
		}
		if entry.CommandID != want.commandID {
			t.Errorf("%s: audit command_id %q, want %q: %s", t.Name(), entry.CommandID, want.commandID, out.contextString())
		}
		if entry.CatalogueVersion != want.catalogueVersion {
			t.Errorf("%s: audit catalogue_version %d, want %d: %s", t.Name(), entry.CatalogueVersion, want.catalogueVersion, out.contextString())
		}
		if entry.SignerKeyID != want.signerKeyID {
			t.Errorf("%s: audit signer_key_id %q, want %q: %s", t.Name(), entry.SignerKeyID, want.signerKeyID, out.contextString())
		}
		checkParameterFacts(t, out, entry, want.parameterNames, want.parametersHash)
		if entry.Status != "rejected" {
			t.Errorf("%s: audit status %q, want %q: %s", t.Name(), entry.Status, "rejected", out.contextString())
		}
		if env.Error != nil && entry.ReasonCode != env.Error.Code {
			t.Errorf("%s: audit reason_code %q != error.code %q: %s", t.Name(), entry.ReasonCode, env.Error.Code, out.contextString())
		}
		if entry.ReasonCode != want.code {
			t.Errorf("%s: audit reason_code %q, want %q: %s", t.Name(), entry.ReasonCode, want.code, out.contextString())
		}
		if entry.ExitCode != 3 {
			t.Errorf("%s: audit exit_code %d, want 3: %s", t.Name(), entry.ExitCode, out.contextString())
		}
	}

	// Pinned state assertion.
	switch {
	case want.stateUnchanged != nil:
		assertStateUnchanged(t, out, fx, want.stateUnchanged)
	case want.stateAbsent:
		assertStateAbsent(t, out, fx)
	default:
		assertStateAdvanced(t, out, fx, want.stateVersion, want.statePayloadHash, want.stateSignerKeyID)
	}

	if want.secretMarker != "" {
		checkSecretAbsent(t, out, want.secretMarker)
	}
}

// --- positive-run assertions ---

// dataStringField extracts a string field from system.info data,
// reporting a type failure against the run context.
func dataStringField(t *testing.T, out *runOutcome, data map[string]json.RawMessage, name string) (string, bool) {
	t.Helper()
	raw, present := data[name]
	if !present {
		t.Errorf("%s: data field %q missing: %s", t.Name(), name, out.contextString())
		return "", false
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Errorf("%s: data field %q is not a string (%q): %v: %s", t.Name(), name, raw, err, out.contextString())
		return "", false
	}
	return value, true
}

// assertPositiveRun proves a successful system.info execution: exit
// 0, the exact eight-field data contract, one audit execution entry
// and the state advanced to the presented catalogue version. It is
// used for the positive control and for step 1 of the downgrade
// sequence (whose presented version and payload hash differ).
// Machine-specific values are never asserted beyond the contract.
func assertPositiveRun(t *testing.T, fx *fixture, out *runOutcome, wantVersion uint64, wantPayloadHash string) {
	t.Helper()
	parsed := parseResultEnvelope(t, out)
	env := parsed.envelope

	if out.exitCode != 0 {
		t.Errorf("%s: process exit code %d, want 0: %s", t.Name(), out.exitCode, out.contextString())
	}
	if out.stderr != "" {
		t.Errorf("%s: process stderr %q, want empty: %s", t.Name(), out.stderr, out.contextString())
	}
	if env.ExitCode != 0 {
		t.Errorf("%s: result exit_code %d, want 0: %s", t.Name(), env.ExitCode, out.contextString())
	}
	if env.Status != "success" {
		t.Errorf("%s: result status %q, want %q: %s", t.Name(), env.Status, "success", out.contextString())
	}
	if _, present := parsed.rawFields["error"]; present {
		t.Errorf("%s: result error field present on success, want absent: %s", t.Name(), out.contextString())
	}
	if env.Error != nil {
		t.Errorf("%s: result error non-nil on success: %s", t.Name(), out.contextString())
	}
	if env.AgentVersion != stampedVersion {
		t.Errorf("%s: result agent_version %q, want %q: %s", t.Name(), env.AgentVersion, stampedVersion, out.contextString())
	}
	if !isUUIDv4Shape(env.JobID) {
		t.Errorf("%s: result job_id %q is not UUIDv4 shape: %s", t.Name(), env.JobID, out.contextString())
	}
	checkTimes(t, out, env)
	if env.Stdout != "" || env.Stderr != "" {
		t.Errorf("%s: result stdout/stderr fields %q/%q, want both empty: %s", t.Name(), env.Stdout, env.Stderr, out.contextString())
	}

	// The exact eight-field system.info data contract.
	var data map[string]json.RawMessage
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Errorf("%s: decoding data: %v: %s", t.Name(), err, out.contextString())
		return
	}
	wantFields := []string{
		"hostname", "os", "os_version", "arch",
		"kernel_version", "agent_version", "uptime_seconds", "boot_time",
	}
	if len(data) != len(wantFields) {
		t.Errorf("%s: data has %d fields %v, want exactly %v: %s", t.Name(), len(data), data, wantFields, out.contextString())
	}
	for _, field := range wantFields {
		if _, present := data[field]; !present {
			t.Errorf("%s: data field %q missing, want exactly %v: %s", t.Name(), field, wantFields, out.contextString())
		}
	}
	if hostname, ok := dataStringField(t, out, data, "hostname"); ok && hostname == "" {
		t.Errorf("%s: data hostname is empty, want non-empty: %s", t.Name(), out.contextString())
	}
	if osValue, ok := dataStringField(t, out, data, "os"); ok && osValue != runtime.GOOS {
		t.Errorf("%s: data os %q, want runtime.GOOS %q: %s", t.Name(), osValue, runtime.GOOS, out.contextString())
	}
	// os_version: presence and string type only; its value (possibly
	// empty) is machine-specific and governed by #5's per-field rules.
	_, _ = dataStringField(t, out, data, "os_version")
	if arch, ok := dataStringField(t, out, data, "arch"); ok && arch != runtime.GOARCH {
		t.Errorf("%s: data arch %q, want runtime.GOARCH %q: %s", t.Name(), arch, runtime.GOARCH, out.contextString())
	}
	_, _ = dataStringField(t, out, data, "kernel_version")
	if agentVersion, ok := dataStringField(t, out, data, "agent_version"); ok && agentVersion != stampedVersion {
		t.Errorf("%s: data agent_version %q, want %q: %s", t.Name(), agentVersion, stampedVersion, out.contextString())
	}
	if raw, present := data["uptime_seconds"]; present {
		uptime, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
		if err != nil {
			t.Errorf("%s: data uptime_seconds %q is not an integer: %v: %s", t.Name(), raw, err, out.contextString())
		} else if uptime < 0 {
			t.Errorf("%s: data uptime_seconds %d < 0: %s", t.Name(), uptime, out.contextString())
		}
	}
	if bootTime, ok := dataStringField(t, out, data, "boot_time"); ok {
		if _, parseOK := parseRFC3339UTC(bootTime); !parseOK {
			t.Errorf("%s: data boot_time %q is not RFC 3339 UTC: %s", t.Name(), bootTime, out.contextString())
		}
	}

	// Exactly one audit execution entry.
	if entry, ok := singleAuditEntry(t, out); ok {
		checkAuditEnvelope(t, out, entry, env)
		if entry.Event != "execution" {
			t.Errorf("%s: audit event %q, want %q: %s", t.Name(), entry.Event, "execution", out.contextString())
		}
		if entry.CommandID != "system.info" {
			t.Errorf("%s: audit command_id %q, want %q: %s", t.Name(), entry.CommandID, "system.info", out.contextString())
		}
		if entry.CatalogueVersion != wantVersion {
			t.Errorf("%s: audit catalogue_version %d, want %d: %s", t.Name(), entry.CatalogueVersion, wantVersion, out.contextString())
		}
		if entry.SignerKeyID != fx.trustedKeyID {
			t.Errorf("%s: audit signer_key_id %q, want trusted %q: %s", t.Name(), entry.SignerKeyID, fx.trustedKeyID, out.contextString())
		}
		checkParameterFacts(t, out, entry, []string{}, sha256Hex([]byte("{}")))
		if entry.ReasonCode != "" {
			t.Errorf("%s: audit reason_code %q, want empty on success: %s", t.Name(), entry.ReasonCode, out.contextString())
		}
		if entry.Status != "success" {
			t.Errorf("%s: audit status %q, want %q: %s", t.Name(), entry.Status, "success", out.contextString())
		}
		if entry.ExitCode != 0 {
			t.Errorf("%s: audit exit_code %d, want 0: %s", t.Name(), entry.ExitCode, out.contextString())
		}
	}

	assertStateAdvanced(t, out, fx, wantVersion, wantPayloadHash, fx.trustedKeyID)
}
