package results

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// independentPAE builds the DSSE Pre-Auth-Encoding from the spec
// text, not via production code.
func independentPAE(payloadType string, payload []byte) []byte {
	head := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append([]byte(head), payload...)
}

func TestPayloadExactFieldsOrderSuccessAndFailure(t *testing.T) {
	env := newTestEnv(t)
	started := fixtureBase.Add(-2 * time.Second)

	successView := env.makeTerminal(t, fixtureJobID(1), fixtureBase,
		successResult(fixtureJobID(1), started, fixtureBase, `{"os":"linux"}`))
	_, raw, err := buildPayload(successView, env.machineID)
	if err != nil {
		t.Fatalf("build success payload: %v", err)
	}
	expectedSuccess := fmt.Sprintf(
		`{"protocol_version":"1","job_id":%q,"machine_id":%q,"command_id":"system.info","catalogue_version":1,"status":"success","exit_code":0,"started_at":%q,"finished_at":%q,"stdout":"","stderr":"","data":{"os":"linux"},"agent_version":%q,"error":null}`,
		fixtureJobID(1), env.machineID,
		formatUTC(started), formatUTC(fixtureBase), fixtureAgentVersion)
	if string(raw) != expectedSuccess {
		t.Errorf("success payload bytes\n got: %s\nwant: %s", raw, expectedSuccess)
	}
	if !strings.Contains(string(raw), `"error":null`) {
		t.Errorf("success payload must carry error exactly null, never absent: %s", raw)
	}
	if n := strings.Count(string(raw), `"error"`); n != 1 {
		t.Errorf("error field occurrences = %d, want 1", n)
	}

	fin2 := fixtureBase.Add(time.Minute)
	rejectedView := env.makeTerminal(t, fixtureJobID(2), fin2,
		rejectedResult(fixtureJobID(2), fin2, "command_not_in_catalogue", "command is not declared in the catalogue"))
	_, raw2, err := buildPayload(rejectedView, env.machineID)
	if err != nil {
		t.Fatalf("build rejected payload: %v", err)
	}
	expectedRejected := fmt.Sprintf(
		`{"protocol_version":"1","job_id":%q,"machine_id":%q,"command_id":"system.info","catalogue_version":1,"status":"rejected","exit_code":3,"started_at":%q,"finished_at":%q,"stdout":"","stderr":"","data":null,"agent_version":%q,"error":{"code":"command_not_in_catalogue","message":"command is not declared in the catalogue"}}`,
		fixtureJobID(2), env.machineID, formatUTC(fin2), formatUTC(fin2), fixtureAgentVersion)
	if string(raw2) != expectedRejected {
		t.Errorf("rejected payload bytes\n got: %s\nwant: %s", raw2, expectedRejected)
	}

	// Field order is the pinned table order, asserted by offsets.
	fields := []string{
		`"protocol_version"`, `"job_id"`, `"machine_id"`, `"command_id"`,
		`"catalogue_version"`, `"status"`, `"exit_code"`, `"started_at"`,
		`"finished_at"`, `"stdout"`, `"stderr"`, `"data"`, `"agent_version"`, `"error"`,
	}
	last := -1
	for _, f := range fields {
		idx := strings.Index(string(raw), f)
		if idx < 0 {
			t.Fatalf("field %s missing from success payload", f)
		}
		if idx < last {
			t.Errorf("field %s out of pinned order in %s", f, raw)
		}
		last = idx
	}
	// Exactly 14 fields and a strict round-trip decode.
	p, err := decodePayload(raw)
	if err != nil {
		t.Fatalf("decodePayload(success): %v", err)
	}
	if p.JobID != fixtureJobID(1) || p.Error != nil {
		t.Errorf("decoded success payload wrong: %+v", p)
	}
}

func TestDSSESigningExactAndIndependentVerify(t *testing.T) {
	env := newTestEnv(t)
	started := fixtureBase.Add(-2 * time.Second)
	view := env.makeTerminal(t, fixtureJobID(1), fixtureBase,
		successResult(fixtureJobID(1), started, fixtureBase, `{"os":"linux"}`))
	_, raw, err := buildPayload(view, env.machineID)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := signEnvelope(env.priv, env.pub, raw)
	if err != nil {
		t.Fatal(err)
	}
	var envJSON struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(envelope, &envJSON); err != nil {
		t.Fatal(err)
	}
	if envJSON.PayloadType != "application/vnd.sealrun.result.v1+json" {
		t.Errorf("payloadType = %q", envJSON.PayloadType)
	}
	decoded, err := base64.StdEncoding.DecodeString(envJSON.Payload)
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatalf("payload base64 does not round-trip exact bytes (err %v)", err)
	}
	if len(envJSON.Signatures) != 1 {
		t.Fatalf("signatures = %d, want exactly 1", len(envJSON.Signatures))
	}
	wantKeyID := sha256Hex(env.pub)
	if envJSON.Signatures[0].KeyID != wantKeyID {
		t.Errorf("keyid = %q, want machine fingerprint %q", envJSON.Signatures[0].KeyID, wantKeyID)
	}
	sig, err := base64.StdEncoding.DecodeString(envJSON.Signatures[0].Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("sig decode err=%v len=%d", err, len(sig))
	}
	if !ed25519.Verify(env.pub, independentPAE("application/vnd.sealrun.result.v1+json", raw), sig) {
		t.Errorf("signature does not verify under independently built PAE")
	}
	// result_sha256 computed independently in the test.
	if got, want := payloadSHA256(raw), sha256Hex(raw); got != want {
		t.Errorf("result_sha256 = %q, want %q", got, want)
	}
	// Deterministic: re-signing the same payload is byte-identical.
	again, err := signEnvelope(env.priv, env.pub, raw)
	if err != nil || !bytes.Equal(again, envelope) {
		t.Errorf("re-signing must be byte-identical (err %v)", err)
	}
	// Tamper: flipping payload bytes breaks verification.
	tampered := append([]byte(nil), raw...)
	tampered[10] ^= 1
	if ed25519.Verify(env.pub, independentPAE("application/vnd.sealrun.result.v1+json", tampered), sig) {
		t.Errorf("tampered payload must not verify")
	}
	// Published protocol vector shape: the same field set exists
	// in spec/protocol (result-payload.json requires all 14).
	schema, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "protocol", "schemas", "result-payload.json"))
	if err != nil {
		t.Fatalf("read protocol schema: %v", err)
	}
	for _, f := range []string{"protocol_version", "job_id", "machine_id", "command_id", "catalogue_version", "status", "exit_code", "started_at", "finished_at", "stdout", "stderr", "data", "agent_version", "error"} {
		if !strings.Contains(string(schema), `"`+f+`"`) {
			t.Errorf("protocol schema missing field %s", f)
		}
	}
}

func TestPayloadBuildValidationTable(t *testing.T) {
	env := newTestEnv(t)
	started := fixtureBase.Add(-2 * time.Second)
	base := env.makeTerminal(t, fixtureJobID(1), fixtureBase,
		successResult(fixtureJobID(1), started, fixtureBase, `{"os":"linux"}`))

	cases := []struct {
		name   string
		mutate func(v *RecordView)
	}{
		{"wrong machine", func(v *RecordView) { v.MachineID = fixtureJobID(9) }},
		{"bad job id", func(v *RecordView) { v.JobID = "not-a-uuid"; v.Result.JobID = "not-a-uuid" }},
		{"result job mismatch", func(v *RecordView) { v.Result.JobID = fixtureJobID(7) }},
		{"non-terminal", func(v *RecordView) { v.State = "running" }},
		{"exit mismatch", func(v *RecordView) { v.Result.ExitCode = 3 }},
		{"success with error", func(v *RecordView) {
			v.Result.Error = &StoredError{Code: "execution_failed", Message: "boom"}
		}},
		{"success data not object", func(v *RecordView) { v.Result.Data = json.RawMessage(`[1,2]`) }},
		{"bad finished_at", func(v *RecordView) { v.Result.FinishedAt = "2026-12-29 10:00:00" }},
		{"finished before started", func(v *RecordView) { v.Result.FinishedAt = formatUTC(started.Add(-time.Second)) }},
		{"empty agent_version", func(v *RecordView) { v.Result.AgentVersion = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := base
			v.Result = base.Result
			v.Result.Data = append(json.RawMessage(nil), base.Result.Data...)
			tc.mutate(&v)
			if _, _, err := buildPayload(v, env.machineID); err == nil {
				t.Errorf("buildPayload succeeded, want error")
			}
		})
	}
	// Failure without an error object, and with an unpinned code.
	failView := env.makeTerminal(t, fixtureJobID(2), fixtureBase.Add(time.Minute),
		failedResult(fixtureJobID(2), started, fixtureBase.Add(time.Minute), "execution_failed", "command execution failed"))
	v := failView
	v.Result.Error = nil
	if _, _, err := buildPayload(v, env.machineID); err == nil {
		t.Errorf("failure without error must fail build")
	}
	v = failView
	v.Result.Error = &StoredError{Code: "not_a_real_code", Message: "x"}
	if _, _, err := buildPayload(v, env.machineID); err == nil {
		t.Errorf("failure with unpinned code must fail build")
	}
	// Non-success with non-null data.
	v = failView
	v.Result.Data = json.RawMessage(`{"os":"linux"}`)
	if _, _, err := buildPayload(v, env.machineID); err == nil {
		t.Errorf("failure with object data must fail build")
	}
}

func TestPayloadDecodeStrictTable(t *testing.T) {
	env := newTestEnv(t)
	started := fixtureBase.Add(-2 * time.Second)
	view := env.makeTerminal(t, fixtureJobID(1), fixtureBase,
		successResult(fixtureJobID(1), started, fixtureBase, `{"os":"linux"}`))
	_, raw, err := buildPayload(view, env.machineID)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"missing error":      strings.Replace(string(raw), `,"error":null`, ``, 1),
		"extra field":        string(raw[:len(raw)-1]) + `,"extra":1}`,
		"wrong protocol":     strings.Replace(string(raw), `"protocol_version":"1"`, `"protocol_version":"2"`, 1),
		"success with error": strings.Replace(string(raw), `"error":null`, `"error":{"code":"execution_failed","message":"x"}`, 1),
		"exit code 2":        strings.Replace(string(raw), `"exit_code":0`, `"exit_code":2`, 1),
		"duplicate key":      strings.Replace(string(raw), `"job_id":`, `"job_id":"00000000-0000-4000-8000-000000000099","job_id":`, 1),
		"trailing data":      string(raw) + `{}`,
	}
	for name, mutated := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := decodePayload([]byte(mutated)); err == nil {
				t.Errorf("decodePayload succeeded on %s, want rejection", name)
			}
		})
	}
	if _, err := decodePayload(raw); err != nil {
		t.Errorf("valid payload rejected: %v", err)
	}
}

func TestValidateSigningKeyTable(t *testing.T) {
	priv := fixtureKey(t)
	pub, keyID, err := ValidateSigningKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, priv.Public().(ed25519.PublicKey)) {
		t.Errorf("derived public key mismatch")
	}
	if keyID != sha256Hex(pub) {
		t.Errorf("keyID = %q, want sha256 hex of pub", keyID)
	}
	if _, _, err := ValidateSigningKey(nil); err == nil ||
		!strings.Contains(err.Error(), "identity_invalid") {
		t.Errorf("nil key err = %v, want identity_invalid", err)
	}
	if _, _, err := ValidateSigningKey(priv[:32]); err == nil {
		t.Errorf("truncated key must fail")
	}
	// Corrupted public half: seed intact, stored pub bytes wrong.
	bad := append(ed25519.PrivateKey(nil), priv...)
	bad[40] ^= 0xff
	if _, _, err := ValidateSigningKey(bad); err == nil {
		t.Errorf("corrupted key halves must fail")
	}
	// Hex helper sanity (fingerprint format used across tests).
	if got := hex.EncodeToString([]byte{0xab}); got != "ab" {
		t.Errorf("hex helper broken")
	}
}

// TestResultsImportDirection proves the pinned import direction:
// production files in this package import rejection only (plus
// stdlib) — never catalogue/policy/commands/runner/jobstate/
// audit/transport/os/exec.
func TestResultsImportDirection(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(thisFile)
	forbidden := []string{
		"github.com/sealrun/sealrun-agent/agent/internal/catalogue",
		"github.com/sealrun/sealrun-agent/agent/internal/policy",
		"github.com/sealrun/sealrun-agent/agent/internal/commands",
		"github.com/sealrun/sealrun-agent/agent/internal/runner",
		"github.com/sealrun/sealrun-agent/agent/internal/jobstate",
		"github.com/sealrun/sealrun-agent/agent/internal/audit",
		"github.com/sealrun/sealrun-agent/agent/internal/transport",
		"github.com/sealrun/sealrun-agent/agent/internal/jobs",
		"github.com/sealrun/sealrun-agent/agent/internal/identity",
		"os/" + "exec",
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files++
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbidden {
				if path == bad {
					t.Errorf("%s imports forbidden %s", name, bad)
				}
			}
			if strings.HasPrefix(path, "github.com/sealrun/sealrun-agent/agent/internal/") &&
				path != "github.com/sealrun/sealrun-agent/agent/internal/rejection" {
				t.Errorf("%s imports non-rejection internal package %s", name, path)
			}
		}
	}
	if files == 0 {
		t.Fatal("no production files found")
	}
}
