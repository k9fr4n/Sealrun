package labtool_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/lab/labtool"
)

// B3: force regeneration drops managed outputs (stale trust
// anchor and old keys gone).
func TestWriteRootsForceRegenDropsStaleTrust(t *testing.T) {
	dir := t.TempDir()
	first, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := first.WriteRoots(dir, 1, false); err != nil {
		t.Fatal(err)
	}
	second, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := second.WriteRoots(dir, 1, true); err != nil {
		t.Fatal(err)
	}
	trustEntries, err := os.ReadDir(filepath.Join(dir, "trust"))
	if err != nil {
		t.Fatal(err)
	}
	if len(trustEntries) != 1 || trustEntries[0].Name() != second.Catalogue.KeyID+".pub" {
		names := []string{}
		for _, e := range trustEntries {
			names = append(names, e.Name())
		}
		t.Fatalf("trust/ after force regen = %v, want exactly the new anchor %s.pub", names, second.Catalogue.KeyID)
	}
	loaded, err := labtool.LoadRoots(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Catalogue.KeyID != second.Catalogue.KeyID {
		t.Fatal("LoadRoots after force regen returned the old catalogue key")
	}
}

// S5: a bad catalogue version leaves an existing roots dir
// completely untouched (validation before any write/removal).
func TestWriteRootsBadVersionLeavesDirUntouched(t *testing.T) {
	dir := t.TempDir()
	good, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := good.WriteRoots(dir, 1, false); err != nil {
		t.Fatal(err)
	}
	catalogueBefore, err := os.ReadFile(filepath.Join(dir, "catalogue.json"))
	if err != nil {
		t.Fatal(err)
	}
	bad, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.WriteRoots(dir, 0, true); err == nil {
		t.Fatal("WriteRoots with catalogue version 0 accepted")
	}
	catalogueAfter, err := os.ReadFile(filepath.Join(dir, "catalogue.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(catalogueBefore) != string(catalogueAfter) {
		t.Fatal("bad-version WriteRoots modified catalogue.json")
	}
	if _, err := os.Stat(filepath.Join(dir, "trust", good.Catalogue.KeyID+".pub")); err != nil {
		t.Fatalf("good trust anchor removed by bad-version attempt: %v", err)
	}
	loaded, err := labtool.LoadRoots(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Catalogue.KeyID != good.Catalogue.KeyID {
		t.Fatal("keys changed by bad-version attempt")
	}
}

// S6: WriteFile0600 tightens a pre-existing 0644 file to
// 0600, and the keys dir is created 0700.
func TestWriteFile0600TightensAndKeysDirMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes are meaningless on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "keys", "pre.key.pem")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := labtool.WriteFile0600(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode after WriteFile0600 = %o, want 0600", info.Mode().Perm())
	}
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "roots")
	if err := roots.WriteRoots(out, 1, false); err != nil {
		t.Fatal(err)
	}
	kinfo, err := os.Stat(filepath.Join(out, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if kinfo.Mode().Perm() != 0o700 {
		t.Fatalf("keys dir mode = %o, want 0700", kinfo.Mode().Perm())
	}
}

// S8: OptInPolicyYAML errors instead of silently falling back.
func TestOptInPolicyYAMLErrors(t *testing.T) {
	base := labtool.DefaultOptInOptions()
	cases := []struct {
		name   string
		mutate func(o *labtool.OptInOptions)
	}{
		{"bad service grammar", func(o *labtool.OptInOptions) { o.Services = []string{"bad/name"} }},
		{"duplicate service", func(o *labtool.OptInOptions) { o.Services = []string{"svc-a", "svc-a"} }},
		{"bad process grammar", func(o *labtool.OptInOptions) { o.Processes = []string{"-lead-dash"} }},
		{"process too long", func(o *labtool.OptInOptions) { o.Processes = []string{strings.Repeat("a", 65)} }},
		{"unknown check type", func(o *labtool.OptInOptions) { o.ChecksAllowed = []string{"invented_check"} }},
		{"duplicate check type", func(o *labtool.OptInOptions) { o.ChecksAllowed = []string{"cpu_used_percent", "cpu_used_percent"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := base
			tc.mutate(&opts)
			if _, err := labtool.OptInPolicyYAML(opts); err == nil {
				t.Fatal("invalid opt-in options accepted (silent fallback?)")
			}
		})
	}
	many := base
	for i := 0; i < 65; i++ {
		many.Processes = append(many.Processes, "proc")
	}
	if _, err := labtool.OptInPolicyYAML(many); err == nil {
		t.Fatal("65 processes accepted past the 64 cap")
	}
	// Valid restricted check list renders exactly.
	opts := base
	opts.ChecksAllowed = []string{"disk_free_percent", "service_state"}
	text, err := labtool.OptInPolicyYAML(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `"disk_free_percent"`) || strings.Contains(text, `"cpu_used_percent"`) {
		t.Fatalf("restricted checks list not rendered:\n%s", text)
	}
}

// S7: allowlist operations subset + update fields + process
// grammar/cap.
func TestAllowlistSubsetAndUpdateFields(t *testing.T) {
	machineID, _ := labtool.NewUUIDv4()
	pinned := uint64(2000)
	window := 900
	raw, err := labtool.BuildHelperAllowlist(labtool.HelperAllowlistOptions{
		MachineID:                 machineID,
		Operations:                []string{"restart_service", "start_service", "stop_service"},
		Services:                  []string{"fixture-svc"},
		UpdateMode:                "manual",
		UpdatePinnedBuild:         &pinned,
		UpdateHealthWindowSeconds: &window,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Operations []string `json:"allowed_operations"`
		UpdateMode string   `json:"update_mode"`
		Pinned     uint64   `json:"update_pinned_build"`
		Window     int      `json:"update_health_window_seconds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Operations) != 3 || doc.UpdateMode != "manual" || doc.Pinned != 2000 || doc.Window != 900 {
		t.Fatalf("allowlist subset/update fields wrong: %+v\n%s", doc, raw)
	}
	bad := []labtool.HelperAllowlistOptions{
		{MachineID: machineID, Operations: []string{"invented_op"}},
		{MachineID: machineID, Operations: []string{"start_service", "start_service"}},
		{MachineID: machineID, UpdateMode: "always"},
		{MachineID: machineID, UpdateHealthWindowSeconds: func() *int { v := 179; return &v }()},
		{MachineID: machineID, Processes: []string{"bad/name"}},
		{MachineID: machineID, Processes: []string{strings.Repeat("p", 65)}},
	}
	for i, opts := range bad {
		if _, err := labtool.BuildHelperAllowlist(opts); err == nil {
			t.Fatalf("bad allowlist case %d accepted: %+v", i, opts)
		}
	}
	tooMany := labtool.HelperAllowlistOptions{MachineID: machineID}
	for i := 0; i < 65; i++ {
		tooMany.Processes = append(tooMany.Processes, "proc")
	}
	if _, err := labtool.BuildHelperAllowlist(tooMany); err == nil {
		t.Fatal("65 processes accepted past MaxAllowlistProcesses")
	}
}

// S9: server certificate validity >= 90 days; revocation
// lists carry the agent-capped 24h next_update window
// (agent ValidateSemantics refuses wider windows — verified
// live in the managed smoke, where +30d lists were refused
// trust_store_invalid).
func TestValidityWindows(t *testing.T) {
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := roots.ServerCert.NotAfter.Sub(roots.ServerCert.NotBefore); got < 90*24*time.Hour {
		t.Fatalf("server cert validity %v, want >= 90d", got)
	}
	lists, err := roots.RevocationLists(3, roots.GeneratedAt, roots.GeneratedAt.Add(labtool.RevocationNextUpdateDelta))
	if err != nil {
		t.Fatal(err)
	}
	_, payload := decodeEnvelope(t, lists[0])
	var body struct {
		IssuedAt   time.Time `json:"issued_at"`
		NextUpdate time.Time `json:"next_update"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	if got := body.NextUpdate.Sub(body.IssuedAt); got != 24*time.Hour {
		t.Fatalf("revocation window %v, want the agent-capped 24h", got)
	}
	if _, err := roots.RevocationLists(0, roots.GeneratedAt, roots.GeneratedAt.Add(time.Hour)); err == nil {
		t.Fatal("revocation version 0 accepted")
	}
}

// E3: checks catalogue carries the nine types with lab-safe
// params; the reserved volume shorthand refuses.
func TestCatalogueWithChecks(t *testing.T) {
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	checks, err := labtool.DefaultLabChecks("vol-1234", "SealrunLabSvc")
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 9 {
		t.Fatalf("DefaultLabChecks = %d checks, want 9", len(checks))
	}
	env, _, err := labtool.BuildCatalogueWithOptions(roots.Catalogue, 2, time.Now(), labtool.CatalogueOptions{Checks: checks})
	if err != nil {
		t.Fatal(err)
	}
	_, payload := decodeEnvelope(t, env)
	var cat struct {
		Checks []struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(payload, &cat); err != nil {
		t.Fatal(err)
	}
	if len(cat.Checks) != 9 {
		t.Fatalf("catalogue checks = %d, want 9", len(cat.Checks))
	}
	if _, err := labtool.DefaultLabChecks("system", "SealrunLabSvc"); err == nil {
		t.Fatal("reserved volume shorthand accepted")
	}
	badParams := []labtool.CheckDecl{{
		ID: "lab-x", Type: "disk_free_percent", Severity: "warning",
		Params: json.RawMessage(`{"volume_id":"system"}`),
	}}
	if _, _, err := labtool.BuildCatalogueWithOptions(roots.Catalogue, 2, time.Now(), labtool.CatalogueOptions{Checks: badParams}); err == nil {
		t.Fatal("catalogue with system volume shorthand accepted")
	}
}

// E3/S4: job envelope signs and verifies; minted operator
// auth binds machine/job/command/params/catalogue.
func TestBuildJobEnvelopeAndMintedAuth(t *testing.T) {
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	machineID, _ := labtool.NewUUIDv4()
	jobID, _ := labtool.NewUUIDv4()
	envBytes, resolved, err := labtool.BuildJobWithMintedAuth(roots.JobSigning, roots.Operator, labtool.JobOptions{
		MachineID:        machineID,
		JobID:            jobID,
		CommandID:        "service.restart",
		Parameters:       json.RawMessage(`{"service_name":"fixture-svc"}`),
		CatalogueVersion: 1,
	}, 600)
	if err != nil {
		t.Fatal(err)
	}
	if resolved != jobID {
		t.Fatalf("resolved job id %s, want %s", resolved, jobID)
	}
	env, payload := decodeEnvelope(t, envBytes)
	if env.PayloadType != labtool.PayloadTypeJob {
		t.Fatalf("payloadType %q", env.PayloadType)
	}
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if !ed25519.Verify(roots.JobSigning.Pub, labtool.PAE(env.PayloadType, payload), sig) {
		t.Fatal("job envelope signature does not verify")
	}
	var body struct {
		JobID                 string          `json:"job_id"`
		MachineID             string          `json:"machine_id"`
		CommandID             string          `json:"command_id"`
		OperatorAuthorisation json.RawMessage `json:"operator_authorisation"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	if body.JobID != jobID || body.MachineID != machineID || body.CommandID != "service.restart" {
		t.Fatalf("job binding mismatch: %+v", body)
	}
	authEnv, authPayload := decodeEnvelope(t, body.OperatorAuthorisation)
	if authEnv.PayloadType != labtool.PayloadTypeOperatorAuth {
		t.Fatalf("auth payloadType %q", authEnv.PayloadType)
	}
	var authBody struct {
		MachineID        string `json:"machine_id"`
		JobID            string `json:"job_id"`
		CommandID        string `json:"command_id"`
		ParametersSHA256 string `json:"parameters_sha256"`
		OperatorKeyID    string `json:"operator_key_id"`
	}
	if err := json.Unmarshal(authPayload, &authBody); err != nil {
		t.Fatal(err)
	}
	wantDigest, err := labtool.ParametersDigest(json.RawMessage(`{"service_name":"fixture-svc"}`))
	if err != nil {
		t.Fatal(err)
	}
	if authBody.MachineID != machineID || authBody.JobID != jobID ||
		authBody.CommandID != "service.restart" || authBody.ParametersSHA256 != wantDigest ||
		authBody.OperatorKeyID != roots.Operator.KeyID {
		t.Fatalf("auth binding mismatch: %+v", authBody)
	}
	authSig, _ := base64.StdEncoding.DecodeString(authEnv.Signatures[0].Sig)
	if !ed25519.Verify(roots.Operator.Pub, labtool.PAE(authEnv.PayloadType, authPayload), authSig) {
		t.Fatal("minted auth signature does not verify")
	}
	// JobIDFromEnvelope round-trips (static raw mode).
	gotJob, gotMachine, err := labtool.JobIDFromEnvelope(envBytes)
	if err != nil || gotJob != jobID || gotMachine != machineID {
		t.Fatalf("JobIDFromEnvelope = %s/%s err=%v", gotJob, gotMachine, err)
	}
}

// E3: update manifest signing + bundle hashing + hostile
// wrong-root shape.
func TestBuildUpdateManifest(t *testing.T) {
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sealrun.exe"), []byte("agent-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sealrun-helper.exe"), []byte("helper-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	envBytes, payloadHash, err := labtool.BuildUpdateManifest(roots.Update, labtool.UpdateManifestOptions{
		Version: "0.2.0", OldVersion: "0.1.0",
		ArtefactsDir: dir, OS: "windows", Arch: "amd64",
	})
	if err != nil {
		t.Fatal(err)
	}
	env, payload := decodeEnvelope(t, envBytes)
	if env.PayloadType != labtool.PayloadTypeUpdate {
		t.Fatalf("payloadType %q", env.PayloadType)
	}
	if env.Signatures[0].KeyID != roots.Update.KeyID {
		t.Fatalf("signer keyid %s, want update root %s", env.Signatures[0].KeyID, roots.Update.KeyID)
	}
	sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if !ed25519.Verify(roots.Update.Pub, labtool.PAE(env.PayloadType, payload), sig) {
		t.Fatal("update manifest signature does not verify")
	}
	var body struct {
		Version     string `json:"version"`
		BuildNumber uint64 `json:"build_number"`
		Artefacts   []struct {
			OS    string `json:"os"`
			Arch  string `json:"arch"`
			Agent struct {
				SHA256 string `json:"sha256"`
				URL    string `json:"url"`
			} `json:"agent"`
			Helper struct {
				URL string `json:"url"`
			} `json:"helper"`
		} `json:"artefacts"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	if body.Version != "0.2.0" || body.BuildNumber != 2000 || len(body.Artefacts) != 1 ||
		body.Artefacts[0].Agent.URL != "sealrun.exe" || body.Artefacts[0].Helper.URL != "sealrun-helper.exe" {
		t.Fatalf("update payload mismatch: %+v", body)
	}
	if payloadHash == "" {
		t.Fatal("empty payload hash")
	}
	// Hostile: job-signed manifest carries the job key id.
	hostile, _, err := labtool.BuildUpdateManifest(roots.Update, labtool.UpdateManifestOptions{
		Version: "0.2.0", ArtefactsDir: dir, OS: "windows", Arch: "amd64",
		SignWithJobKey: true, JobKey: roots.JobSigning,
	})
	if err != nil {
		t.Fatal(err)
	}
	hEnv, _ := decodeEnvelope(t, hostile)
	if hEnv.Signatures[0].KeyID != roots.JobSigning.KeyID {
		t.Fatalf("hostile signer %s, want job key %s", hEnv.Signatures[0].KeyID, roots.JobSigning.KeyID)
	}
	// Version/build mismatches refuse.
	if _, _, err := labtool.BuildUpdateManifest(roots.Update, labtool.UpdateManifestOptions{
		Version: "0.2.0", BuildNumber: 9999, ArtefactsDir: dir, OS: "windows", Arch: "amd64",
	}); err == nil {
		t.Fatal("build/version mismatch accepted")
	}
	if _, _, err := labtool.BuildUpdateManifest(roots.Update, labtool.UpdateManifestOptions{
		Version: "0.2.0", OldVersion: "0.3.0", ArtefactsDir: dir, OS: "windows", Arch: "amd64",
	}); err == nil {
		t.Fatal("old version not below new accepted")
	}
}

// S1 (contracts): trailing garbage after a strict JSON value
// refuses (the old probe accepted undecodable trailing data).
func TestCanonicalTrailingGarbageRefused(t *testing.T) {
	for _, raw := range []string{`{"a":1} garbage`, `{"a":1} {}`, `{"a":1} 123`, `[1,2] trailing`} {
		if _, err := labtool.CanonicalParameters(json.RawMessage(raw)); err == nil {
			t.Fatalf("trailing data accepted in %q", raw)
		}
	}
	if _, err := labtool.CanonicalParameters(json.RawMessage(`{"a":1}`)); err != nil {
		t.Fatalf("clean value refused: %v", err)
	}
}
