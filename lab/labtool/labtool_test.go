package labtool_test

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/lab/labtool"
	"gopkg.in/yaml.v3"
)

type dsseWire struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

func decodeEnvelope(t *testing.T, raw []byte) (dsseWire, []byte) {
	t.Helper()
	var env dsseWire
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return env, payload
}

func TestInitRootsCatalogueAndPolicies(t *testing.T) {
	dir := t.TempDir()
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := roots.WriteRoots(dir, 1, false); err != nil {
		t.Fatal(err)
	}
	if err := roots.WriteRoots(dir, 1, false); err == nil {
		t.Fatal("second WriteRoots without force accepted")
	}
	for _, role := range []string{"catalogue", "job-signing", "operator", "update", "enrolment-ca"} {
		info, err := os.Stat(filepath.Join(dir, "keys", role+".key.pem"))
		if err != nil {
			t.Fatalf("%s key: %v", role, err)
		}
		// Mode bits are not enforced by the Windows
		// filesystem (files report 0666 regardless of
		// Chmod; ACLs are the Windows mechanism), so the
		// 0600 assertion applies only on non-Windows. The
		// writer's Chmod remains correct for unix.
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("%s key mode %o, want 0600", role, info.Mode().Perm())
		}
	}
	// Catalogue: DSSE signature verifies with the catalogue
	// root; payload declares exactly the 20 lab contracts at
	// format_version 2. (The merged agent's own consistency
	// check is exercised by the sealrun smoke run.)
	envBytes, err := os.ReadFile(filepath.Join(dir, "catalogue.json"))
	if err != nil {
		t.Fatal(err)
	}
	env, payload := decodeEnvelope(t, envBytes)
	if env.PayloadType != labtool.PayloadTypeCatalogue {
		t.Fatalf("payloadType %q", env.PayloadType)
	}
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if !ed25519.Verify(roots.Catalogue.Pub, labtool.PAE(env.PayloadType, payload), sig) {
		t.Fatal("catalogue signature does not verify")
	}
	if env.Signatures[0].KeyID != roots.Catalogue.KeyID {
		t.Fatal("catalogue keyid mismatch")
	}
	var cat struct {
		FormatVersion int `json:"format_version"`
		Version       int `json:"version"`
		Commands      []struct {
			ID                string          `json:"id"`
			SchemaVersion     int             `json:"schema_version"`
			Risk              string          `json:"risk"`
			DataSensitivity   string          `json:"data_sensitivity"`
			Platforms         []string        `json:"platforms"`
			MaxTimeoutSeconds int             `json:"max_timeout_seconds"`
			MaxOutputBytes    int             `json:"max_output_bytes"`
			Parameters        json.RawMessage `json:"parameters"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(payload, &cat); err != nil {
		t.Fatal(err)
	}
	if cat.FormatVersion != 2 || cat.Version != 1 {
		t.Fatalf("format/version = %d/%d, want 2/1", cat.FormatVersion, cat.Version)
	}
	if len(cat.Commands) != 20 {
		t.Fatalf("catalogue declares %d commands, want 20", len(cat.Commands))
	}
	wantIDs := labtool.ContractIDs()
	gotIDs := make([]string, len(cat.Commands))
	for i, c := range cat.Commands {
		gotIDs[i] = c.ID
		if c.SchemaVersion != 1 || len(c.Platforms) != 2 {
			t.Fatalf("%s declaration wrong: %+v", c.ID, c)
		}
	}
	for i := range wantIDs {
		if gotIDs[i] != wantIDs[i] {
			t.Fatalf("command order mismatch at %d: %s vs %s", i, gotIDs[i], wantIDs[i])
		}
	}
	// Trust anchor file matches the catalogue public key.
	trustRaw, err := os.ReadFile(filepath.Join(dir, "trust", roots.Catalogue.KeyID+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(trustRaw)) != base64.StdEncoding.EncodeToString(roots.Catalogue.Pub) {
		t.Fatal("trust anchor content mismatch")
	}
	// LoadRoots round-trips.
	loaded, err := labtool.LoadRoots(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Catalogue.KeyID != roots.Catalogue.KeyID || loaded.JobSigning.KeyID != roots.JobSigning.KeyID {
		t.Fatal("LoadRoots key IDs differ")
	}
	// Server certificate SANs chain to the CA.
	pool := x509.NewCertPool()
	pool.AddCert(roots.CAcert)
	for _, dns := range []string{"localhost", "127.0.0.1"} {
		if _, err := roots.ServerCert.Verify(x509.VerifyOptions{DNSName: dns, Roots: pool}); err != nil {
			t.Fatalf("server cert verify %s: %v", dns, err)
		}
	}
	// Policies: YAML structure carries the pinned T5 defaults.
	defText, err := os.ReadFile(filepath.Join(dir, "policy-default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	def := parsePolicyYAML(t, defText)
	if def["version"] != 3 {
		t.Fatalf("default policy version = %v", def["version"])
	}
	dataSec, _ := def["data"].(map[string]any)
	if dataSec["max_sensitivity"] != "operational" {
		t.Fatalf("default ceiling = %v", dataSec["max_sensitivity"])
	}
	for _, opt := range []string{"allow_process_owner", "allow_process_command_line", "allow_session_identity", "allow_log_messages", "allow_mount_paths", "allow_install_paths"} {
		if dataSec[opt] != false {
			t.Fatalf("default opt-in %s = %v, want false", opt, dataSec[opt])
		}
	}
	checksSec, _ := def["checks"].(map[string]any)
	if types, _ := checksSec["allowed_types"].([]any); len(types) != 0 {
		t.Fatalf("default allowed_types = %v, want empty", types)
	}
	opsSec, _ := def["operations"].(map[string]any)
	if opsSec["max_concurrent"] != 1 {
		t.Fatalf("default max_concurrent = %v", opsSec["max_concurrent"])
	}
	if windows, _ := opsSec["maintenance_windows"].([]any); len(windows) != 0 {
		t.Fatalf("default windows = %v, want empty", windows)
	}
	updSec, _ := def["updates"].(map[string]any)
	if updSec["allow_reboot"] != false {
		t.Fatalf("default allow_reboot = %v", updSec["allow_reboot"])
	}
	allowed, _ := def["allowed_commands"].([]any)
	if len(allowed) != 20 {
		t.Fatalf("default allowed_commands = %d entries, want 20", len(allowed))
	}
	optText, err := os.ReadFile(filepath.Join(dir, "policy-optin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	opt := parsePolicyYAML(t, optText)
	optData, _ := opt["data"].(map[string]any)
	if optData["max_sensitivity"] != "sensitive-data" {
		t.Fatalf("optin ceiling = %v", optData["max_sensitivity"])
	}
	for _, key := range []string{"allow_process_owner", "allow_process_command_line", "allow_session_identity", "allow_log_messages", "allow_mount_paths", "allow_install_paths"} {
		if optData[key] != true {
			t.Fatalf("optin opt-in %s = %v, want true", key, optData[key])
		}
	}
	optChecks, _ := opt["checks"].(map[string]any)
	if types, _ := optChecks["allowed_types"].([]any); len(types) != 9 {
		t.Fatalf("optin allowed_types = %d, want 9", len(types))
	}
	optOps, _ := opt["operations"].(map[string]any)
	windows, _ := optOps["maintenance_windows"].([]any)
	if len(windows) != 1 {
		t.Fatalf("optin windows = %d, want 1", len(windows))
	}
	// Revocation lists verify per role.
	revRaw, err := os.ReadFile(filepath.Join(dir, "revocations.json"))
	if err != nil {
		t.Fatal(err)
	}
	var lists []json.RawMessage
	if err := json.Unmarshal(revRaw, &lists); err != nil {
		t.Fatal(err)
	}
	if len(lists) != 5 {
		t.Fatalf("revocations.json holds %d lists, want 5", len(lists))
	}
	verifyRevocations(t, lists, roots)
}

func parsePolicyYAML(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("policy yaml: %v", err)
	}
	return doc
}

func verifyRevocations(t *testing.T, lists []json.RawMessage, roots *labtool.Roots) {
	t.Helper()
	keys := map[string]ed25519.PublicKey{
		"catalogue": roots.Catalogue.Pub, "job-signing": roots.JobSigning.Pub,
		"operator": roots.Operator.Pub, "update": roots.Update.Pub,
		"ca": roots.EnrolmentCA.Pub,
	}
	wantKeyIDs := map[string]string{
		"catalogue": roots.Catalogue.KeyID, "job-signing": roots.JobSigning.KeyID,
		"operator": roots.Operator.KeyID, "update": roots.Update.KeyID,
		"ca": roots.CAKeyID(),
	}
	seen := map[string]bool{}
	for _, raw := range lists {
		env, payload := decodeEnvelope(t, raw)
		var body struct {
			RootRole    string `json:"root_role"`
			SignerKeyID string `json:"signer_key_id"`
			ListVersion int    `json:"list_version"`
			Entries     []any  `json:"entries"`
		}
		if err := json.Unmarshal(payload, &body); err != nil {
			t.Fatal(err)
		}
		seen[body.RootRole] = true
		if body.SignerKeyID != wantKeyIDs[body.RootRole] {
			t.Fatalf("role %s signer_key_id %s, want %s", body.RootRole, body.SignerKeyID, wantKeyIDs[body.RootRole])
		}
		if body.ListVersion != 1 || len(body.Entries) != 0 {
			t.Fatalf("role %s list version/entries wrong", body.RootRole)
		}
		sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
		if !ed25519.Verify(keys[body.RootRole], labtool.PAE(env.PayloadType, payload), sig) {
			t.Fatalf("revocation list %s signature invalid", body.RootRole)
		}
	}
	for role := range keys {
		if !seen[role] {
			t.Fatalf("revocation list for %s missing", role)
		}
	}
}

func TestOperatorAuthorisationSignsAndBinds(t *testing.T) {
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	machineID, _ := labtool.NewUUIDv4()
	jobID, _ := labtool.NewUUIDv4()
	issued := time.Now().UTC().Add(-time.Minute)
	envBytes, err := labtool.SignOperatorAuthorisation(roots.Operator, labtool.OperatorAuthOptions{
		MachineID: machineID, JobID: jobID, CommandID: "service.restart",
		Parameters:       json.RawMessage(`{"service_name":"fixture-svc"}`),
		CatalogueVersion: 1, IssuedAt: issued, ValiditySeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	env, payload := decodeEnvelope(t, envBytes)
	if env.PayloadType != labtool.PayloadTypeOperatorAuth {
		t.Fatalf("payloadType %q", env.PayloadType)
	}
	var body struct {
		ProtocolVersion  string `json:"protocol_version"`
		AuthorisationID  string `json:"authorisation_id"`
		MachineID        string `json:"machine_id"`
		JobID            string `json:"job_id"`
		CommandID        string `json:"command_id"`
		ParametersSHA256 string `json:"parameters_sha256"`
		CatalogueVersion int    `json:"catalogue_version"`
		IssuedAt         string `json:"issued_at"`
		ExpiresAt        string `json:"expires_at"`
		Nonce            string `json:"nonce"`
		OperatorKeyID    string `json:"operator_key_id"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	if body.MachineID != machineID || body.JobID != jobID || body.CommandID != "service.restart" || body.CatalogueVersion != 1 {
		t.Fatalf("binding mismatch: %+v", body)
	}
	wantDigest, err := labtool.ParametersDigest(json.RawMessage(`{"service_name":"fixture-svc"}`))
	if err != nil {
		t.Fatal(err)
	}
	if body.ParametersSHA256 != wantDigest {
		t.Fatalf("digest %s, want %s", body.ParametersSHA256, wantDigest)
	}
	if body.OperatorKeyID != roots.Operator.KeyID {
		t.Fatal("operator_key_id mismatch")
	}
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if !ed25519.Verify(roots.Operator.Pub, labtool.PAE(env.PayloadType, payload), sig) {
		t.Fatal("signature does not verify")
	}
	if _, err := labtool.SignOperatorAuthorisation(roots.Operator, labtool.OperatorAuthOptions{
		MachineID: machineID, JobID: jobID, CommandID: "service.restart",
		CatalogueVersion: 1, ValiditySeconds: 901,
	}); err == nil {
		t.Fatal("901s validity accepted")
	}
	if _, err := labtool.SignOperatorAuthorisation(roots.Operator, labtool.OperatorAuthOptions{
		MachineID: machineID, JobID: jobID, CommandID: "invented.command",
		CatalogueVersion: 1,
	}); err == nil {
		t.Fatal("unknown command accepted")
	}
	// Defaults materialise before hashing: system.reboot with
	// omitted optional params digests as {delay_seconds:300,
	// reason_code:"operator_request"}.
	_, err = labtool.SignOperatorAuthorisation(roots.Operator, labtool.OperatorAuthOptions{
		MachineID: machineID, JobID: jobID, CommandID: "system.reboot",
		Parameters: json.RawMessage(`{}`), CatalogueVersion: 1,
	})
	if err != nil {
		t.Fatalf("system.reboot auth: %v", err)
	}
}

func TestCanonicalKnownAnswers(t *testing.T) {
	// Vectors transcribed from agent/internal/operatorauth
	// canonical known-answer tests (computed independently of
	// the Go implementation there).
	cases := []struct {
		name       string
		raw        string
		wantCanon  string
		wantDigest string
	}{
		{"key ordering", `{"b":2,"a":1}`, `{"a":1,"b":2}`, "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"},
		{"negative zero", `{"n":-0}`, `{"n":0}`, "f3013f933b9fb80ab6d995e7ad9da36f683837ba1d81e950c943d40111eac2f0"},
		{"empty object", `{}`, `{}`, "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
		{"absent optional", `{"name":"svc"}`, `{"name":"svc"}`, "7e6a8f2cd01c403b863fae03341d370154bfb9a5c8d55c2dc8b41fdac244821b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			canon, err := labtool.CanonicalParameters(json.RawMessage(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			if string(canon) != tc.wantCanon {
				t.Fatalf("canonical %q, want %q", canon, tc.wantCanon)
			}
			digest, err := labtool.ParametersDigest(json.RawMessage(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			if digest != tc.wantDigest {
				t.Fatalf("digest %s, want %s", digest, tc.wantDigest)
			}
		})
	}
	if _, err := labtool.CanonicalParameters(json.RawMessage(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("duplicate keys accepted")
	}
	if _, err := labtool.CanonicalParameters(json.RawMessage(`{"a":1.5}`)); err == nil {
		t.Fatal("non-integer number accepted")
	}
}

func TestHelperAllowlistShape(t *testing.T) {
	machineID, _ := labtool.NewUUIDv4()
	raw, err := labtool.BuildHelperAllowlist(labtool.HelperAllowlistOptions{
		MachineID: machineID,
		Services:  []string{"fixture-svc"},
		Processes: []string{"fixture-proc"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version          int      `json:"version"`
		MachineID        string   `json:"machine_id"`
		Operations       []string `json:"allowed_operations"`
		Services         []string `json:"allowed_services"`
		Processes        []string `json:"allowed_processes"`
		Force            bool     `json:"allow_force_terminate"`
		CatalogueVersion *uint64  `json:"catalogue_version"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != 1 || doc.MachineID != machineID {
		t.Fatalf("allowlist header wrong: %+v", doc)
	}
	want := []string{"restart_service", "start_service", "stop_service", "schedule_reboot", "cancel_reboot", "terminate_process", "install_updates", "apply_update"}
	if len(doc.Operations) != 8 {
		t.Fatalf("operations = %v, want 8", doc.Operations)
	}
	for i, op := range want {
		if doc.Operations[i] != op {
			t.Fatalf("operations[%d] = %s, want %s", i, doc.Operations[i], op)
		}
	}
	if _, err := labtool.BuildHelperAllowlist(labtool.HelperAllowlistOptions{
		MachineID: machineID, Services: []string{"*"},
	}); err == nil {
		t.Fatal("wildcard service accepted")
	}
	if _, err := labtool.BuildHelperAllowlist(labtool.HelperAllowlistOptions{
		MachineID: machineID, Services: []string{"bad/name"},
	}); err == nil {
		t.Fatal("out-of-grammar service accepted")
	}
}

func TestOptInWindowValidation(t *testing.T) {
	opts := labtool.DefaultOptInOptions()
	opts.WindowEnd = "00:00"
	if err := labtool.ValidateOptInOptions(opts); err == nil {
		t.Fatal("end<=start accepted")
	}
	opts = labtool.DefaultOptInOptions()
	opts.WindowDays = []string{"funday"}
	if err := labtool.ValidateOptInOptions(opts); err == nil {
		t.Fatal("unknown weekday accepted")
	}
}
