package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validRecord() Record {
	return Record{
		ScenarioID:        "P-06",
		MatrixRow:         "L1",
		Substrate:         SubstrateMachine,
		RunStartedAt:      "2027-01-02T10:00:00Z",
		RunFinishedAt:     "2027-01-02T10:05:00Z",
		BaseCommit:        strings.Repeat("a", 40),
		ArtefactName:      "sealrun_0.1.0_arm64.deb",
		ArtefactVersion:   "0.1.0",
		ArtefactSHA256:    strings.Repeat("b", 64),
		OSName:            "Debian",
		OSVersion:         "13",
		OSBuild:           "",
		Arch:              "arm64",
		AgentVersion:      "0.1.0",
		HelperVersion:     "0.1.0",
		CatalogueVersion:  1,
		PolicyVersion:     3,
		PolicySHA256:      strings.Repeat("c", 64),
		SnapshotID:        "snap-001",
		Expected:          "sensitive-data commands refused with policy_data_not_allowed",
		Observed:          "process.list refused policy_data_not_allowed; system.info succeeded",
		Verdict:           VerdictPass,
		Artefacts:         []ArtefactRef{{Path: "logs/run.log", SHA256: strings.Repeat("d", 64)}},
		RedactionAttested: true,
		DeferredCriteria:  []string{"C-4A5-1"},
	}
}

func TestValidateAcceptsValidRecord(t *testing.T) {
	rec := validRecord()
	if err := Validate(&rec); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}
}

func TestValidateRejects(t *testing.T) {
	// A genuinely OS-absolute artefact path: "/etc/passwd" is
	// not absolute on Windows (no volume), so filepath.IsAbs
	// in the validator does not fire there. Build the path
	// with filepath.Abs and normalise separators to "/" so
	// the result is absolute on both OSes without tripping
	// the backslash check that runs before the IsAbs check
	// (a native Windows absolute path uses backslashes).
	absArtefactPath, err := filepath.Abs(filepath.Join("etc", "passwd"))
	if err != nil {
		t.Fatal(err)
	}
	absArtefactPath = strings.ReplaceAll(absArtefactPath, `\`, "/")
	cases := []struct {
		name   string
		mutate func(r *Record)
		want   string
	}{
		{"empty scenario", func(r *Record) { r.ScenarioID = "" }, "scenario_id"},
		{"scenario out of range", func(r *Record) { r.ScenarioID = "P-26" }, "outside P-01..P-25"},
		{"bad matrix row", func(r *Record) { r.MatrixRow = "L7" }, "matrix_row"},
		{"offset timestamp", func(r *Record) { r.RunStartedAt = "2027-01-02T10:00:00+01:00" }, "run_started_at"},
		{"fractional timestamp", func(r *Record) { r.RunStartedAt = "2027-01-02T10:00:00.5Z" }, "fractional"},
		{"finished before started", func(r *Record) { r.RunFinishedAt = "2027-01-02T09:00:00Z" }, "before"},
		{"short commit", func(r *Record) { r.BaseCommit = "abc123" }, "base_commit"},
		{"uppercase artefact hash", func(r *Record) { r.ArtefactSHA256 = strings.Repeat("B", 64) }, "artefact_sha256"},
		{"bad policy hash", func(r *Record) { r.PolicySHA256 = "xyz" }, "policy_sha256"},
		{"bad arch", func(r *Record) { r.Arch = "sparc" }, "arch"},
		{"catalogue version zero", func(r *Record) { r.CatalogueVersion = 0 }, "catalogue_version"},
		{"policy version 4", func(r *Record) { r.PolicyVersion = 4 }, "policy_version"},
		{"unknown verdict", func(r *Record) { r.Verdict = "passed" }, "verdict"},
		{"pass without redaction", func(r *Record) { r.RedactionAttested = false }, "redaction_attested"},
		{"fail without criteria", func(r *Record) { r.Verdict = VerdictFail; r.DeferredCriteria = nil }, "deferred_criteria"},
		{"blocked without criteria", func(r *Record) { r.Verdict = VerdictBlocked; r.DeferredCriteria = nil }, "deferred_criteria"},
		{"absolute artefact path", func(r *Record) { r.Artefacts[0].Path = absArtefactPath }, "absolute"},
		{"escaping artefact path", func(r *Record) { r.Artefacts[0].Path = "../outside.log" }, "escapes"},
		{"backslash artefact path", func(r *Record) { r.Artefacts[0].Path = `..\outside.log` }, "backslash"},
		{"backslash separator artefact path", func(r *Record) { r.Artefacts[0].Path = `logs\run.log` }, "backslash"},
		{"bad artefact hash", func(r *Record) { r.Artefacts[0].SHA256 = "zz" }, "sha256"},
		{"duplicate criteria", func(r *Record) { r.DeferredCriteria = []string{"C-4A5-1", "C-4A5-1"} }, "duplicates"},
		{"empty expected", func(r *Record) { r.Expected = "" }, "expected"},
		{"whitespace-only expected", func(r *Record) { r.Expected = "   " }, "expected"},
		{"whitespace-only observed", func(r *Record) { r.Observed = " \t" }, "observed"},
		{"empty substrate", func(r *Record) { r.Substrate = "" }, "substrate"},
		{"bad substrate", func(r *Record) { r.Substrate = "bare-metal" }, "substrate"},
		{"64-hex base commit", func(r *Record) { r.BaseCommit = strings.Repeat("a", 64) }, "base_commit"},
		{"empty policy hash", func(r *Record) { r.PolicySHA256 = "" }, "policy_sha256"},
		{"uppercase arch", func(r *Record) { r.Arch = "AMD64" }, "arch"},
		{"pass without artefacts", func(r *Record) { r.Artefacts = nil }, "at least one artefact"},
		{"legacy criteria format", func(r *Record) { r.DeferredCriteria = []string{"4A.5-1"} }, "row ID"},
		{"criterion origin out of scope", func(r *Record) { r.DeferredCriteria = []string{"C-4A1-1"} }, "row ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := validRecord()
			tc.mutate(&rec)
			err := Validate(&rec)
			if err == nil {
				t.Fatalf("record accepted, want rejection mentioning %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestLoadRoundTripAndStrictness(t *testing.T) {
	rec := validRecord()
	raw, err := rec.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Pinned field names must all be present.
	for _, key := range []string{
		`"scenario_id"`, `"matrix_row"`, `"substrate"`, `"run_started_at"`,
		`"run_finished_at"`, `"base_commit"`, `"artefact_name"`,
		`"artefact_version"`, `"artefact_sha256"`, `"os_name"`,
		`"os_version"`, `"os_build"`, `"arch"`, `"agent_version"`,
		`"helper_version"`, `"catalogue_version"`, `"policy_version"`,
		`"policy_sha256"`,
		`"snapshot_id"`, `"expected"`, `"observed"`, `"verdict"`,
		`"artefacts"`, `"redaction_attested"`, `"deferred_criteria"`,
	} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("marshalled record missing pinned key %s:\n%s", key, raw)
		}
	}
	loaded, err := Load(raw)
	if err != nil {
		t.Fatalf("round-trip load: %v", err)
	}
	if loaded.ScenarioID != rec.ScenarioID || loaded.Verdict != rec.Verdict {
		t.Fatalf("round-trip mismatch: %+v", loaded)
	}
	// Unknown fields are rejected.
	unknown := strings.Replace(string(raw), `"verdict": "pass"`, `"verdict": "pass", "invented_field": true`, 1)
	if _, err := Load([]byte(unknown)); err == nil {
		t.Fatal("record with unknown field accepted")
	}
	// A missing pinned key is rejected.
	missing := strings.Replace(string(raw), `"os_build": "",`, ``, 1)
	if _, err := Load([]byte(missing)); err == nil {
		t.Fatal("record missing os_build accepted")
	}
	// Duplicate keys are rejected.
	dup := strings.Replace(string(raw), `"matrix_row": "L1"`, `"matrix_row": "L1", "matrix_row": "L1"`, 1)
	if _, err := Load([]byte(dup)); err == nil {
		t.Fatal("record with duplicate key accepted")
	}
}

func TestVerifyArtefacts(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("redacted lab log line\n")
	if err := os.WriteFile(filepath.Join(dir, "logs", "run.log"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	rec := validRecord()
	rec.Artefacts[0].SHA256 = hex.EncodeToString(sum[:])
	if err := rec.VerifyArtefacts(dir); err != nil {
		t.Fatalf("verify matching artefact: %v", err)
	}
	rec.Artefacts[0].SHA256 = strings.Repeat("e", 64)
	if err := rec.VerifyArtefacts(dir); err == nil {
		t.Fatal("verify mismatched artefact accepted")
	}
	rec.Artefacts[0].SHA256 = hex.EncodeToString(sum[:])
	rec.Artefacts[0].Path = "logs/missing.log"
	if err := rec.VerifyArtefacts(dir); err == nil {
		t.Fatal("verify missing artefact accepted")
	}
}

// S-NEW7: an artefact symlink escaping the evidence dir is
// refused by VerifyArtefacts even when the hash matches the
// outside target; a backslash path is refused outright.
func TestVerifyArtefactsRefusesEscape(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.log")
	content := []byte("outside content\n")
	if err := os.WriteFile(outside, content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	rec := validRecord()
	rec.Artefacts[0].Path = "logs/linked.log"
	rec.Artefacts[0].SHA256 = hex.EncodeToString(sum[:])
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "logs", "linked.log")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := rec.VerifyArtefacts(dir); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("symlink-escaping artefact accepted, err = %v", err)
	}
	rec.Artefacts[0].Path = `logs\linked.log`
	if err := rec.VerifyArtefacts(dir); err == nil || !strings.Contains(err.Error(), "backslash") {
		t.Fatalf("backslash artefact accepted, err = %v", err)
	}
}

func TestScanArtefactsFindsPlantedSecret(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("ordinary\napi_key = abcdef0123456789abcdef\n")
	if err := os.WriteFile(filepath.Join(dir, "logs", "run.log"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	refs := []ArtefactRef{{Path: "logs/run.log", SHA256: hex.EncodeToString(sum[:])}}
	findings, err := ScanArtefacts(dir, refs)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("planted labelled secret in artefact not flagged")
	}
	// Extra path (the record file inside the dir) is scanned
	// once even when listed twice.
	extra := filepath.Join(dir, "logs", "run.log")
	findings, err = ScanArtefacts(dir, refs, extra, extra)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("dedupe scan findings = %v, want exactly the labelled-secret hit", findings)
	}
}

func TestScanPositiveControls(t *testing.T) {
	cases := []struct {
		name    string
		content string
		pattern string
	}{
		{"private key pem", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n", "pem-private-key"},
		{"ed25519 private key pem", "-----BEGIN PRIVATE KEY-----\nabc\n", "pem-private-key"},
		{"dsse envelope", `{"payloadType":"application/vnd.sealrun.job.v1+json","payload":"AA==","signatures":[]}`, "dsse-envelope"},
		{"operator authorisation type", `application/vnd.sealrun.operator-authorisation.v1+json`, "operator-authorisation"},
		{"authorisation id field", `{"authorisation_id":"3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"}`, "authorisation-payload-field"},
		{"jwt", "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3AAAA\n", "jwt"},
		{"bearer token", "Authorization: Bearer abcdef0123456789ABCDEF0123\n", "bearer-token"},
		{"labelled secret", "api_key = abcdef0123456789abcdef\n", "labelled-secret"},
		{"private key label", "private_key: abcdef0123456789abcdef\n", "labelled-secret"},
		{"signing key label", "signing_key = abcdef0123456789abcdef\n", "labelled-secret"},
		{"seed label", "seed: abcdef0123456789abcdef0123456789\n", "labelled-secret"},
		{"apikey label", "apikey=abcdef0123456789abcdef\n", "labelled-secret"},
		{"enrolment token label", "enrolment_token: deadbeefdeadbeefdeadbeef\n", "labelled-secret"},
		{"long base64 blob", strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldZWg", 6) + "\n", "long-base64-blob"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := ScanBytes("fixture.txt", []byte(tc.content))
			found := false
			for _, f := range findings {
				if f.Pattern == tc.pattern {
					found = true
				}
				// Findings must never carry the matched bytes.
				if strings.Contains(f.String(), "QUJD") || strings.Contains(f.String(), "deadbeef") {
					t.Fatalf("finding leaks matched bytes: %s", f)
				}
			}
			if !found {
				t.Fatalf("pattern %s not flagged in %q (findings=%v)", tc.pattern, tc.content, findings)
			}
		})
	}
}

func TestScanCleanFixturePasses(t *testing.T) {
	clean := "system.info succeeded on lab row\n" +
		"artefact sha256 " + strings.Repeat("a", 64) + "\n" +
		"parameters_sha256 hash-only audit field " + strings.Repeat("b", 64) + "\n" +
		"-----BEGIN CERTIFICATE-----\nMIIBshortpublicmaterial\n-----END CERTIFICATE-----\n" +
		"short base64 QUJDRA== and a bearer of news\n"
	if findings := ScanBytes("clean.log", []byte(clean)); len(findings) != 0 {
		t.Fatalf("clean fixture flagged: %v", findings)
	}
}

func TestLoadTrailingDataAndNestedStrictness(t *testing.T) {
	rec := validRecord()
	raw, err := rec.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Trailing scalar, trailing object and trailing garbage
	// after the closing brace are all rejected (S1 probe).
	for name, mutated := range map[string]string{
		"trailing scalar":  strings.TrimSpace(string(raw)) + " 123\n",
		"trailing object":  strings.TrimSpace(string(raw)) + " {}\n",
		"trailing garbage": strings.TrimSpace(string(raw)) + " garbage\n",
	} {
		if _, err := Load([]byte(mutated)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// Duplicate keys inside a nested artefacts object refuse.
	dupNested := strings.Replace(string(raw),
		`"path": "logs/run.log"`, `"path": "logs/run.log", "path": "logs/other.log"`, 1)
	if _, err := Load([]byte(dupNested)); err == nil {
		t.Fatal("duplicate key inside artefacts element accepted")
	}
	// Unknown nested field refuses.
	unknownNested := strings.Replace(string(raw),
		`"path": "logs/run.log"`, `"path": "logs/run.log", "note": "x"`, 1)
	if _, err := Load([]byte(unknownNested)); err == nil {
		t.Fatal("unknown field inside artefacts element accepted")
	}
	// Missing substrate key refuses at load.
	noSubstrate := strings.Replace(string(raw), `  "substrate": "machine",`+"\n", ``, 1)
	if _, err := Load([]byte(noSubstrate)); err == nil {
		t.Fatal("record without substrate accepted")
	}
	// Null artefacts array refuses (strict array spelling).
	nullArtefacts := strings.Replace(string(raw),
		`"artefacts": [`+"\n"+`    {`+"\n"+`      "path": "logs/run.log",`+"\n"+`      "sha256": "`+strings.Repeat("d", 64)+`"`+"\n"+`    }`+"\n"+`  ]`,
		`"artefacts": null`, 1)
	if nullArtefacts == string(raw) {
		t.Fatal("null-artefacts mutation did not apply")
	}
	if _, err := Load([]byte(nullArtefacts)); err == nil {
		t.Fatal("null artefacts accepted")
	}
}

func TestBlockedMayHaveZeroArtefactsAndSubstrateSettling(t *testing.T) {
	rec := validRecord()
	rec.Verdict = VerdictBlocked
	rec.Artefacts = nil
	rec.RedactionAttested = false
	if err := Validate(&rec); err != nil {
		t.Fatalf("blocked record with zero artefacts rejected: %v", err)
	}
	// Container/ci-runner passes validate as records but do
	// not settle; machine/vm passes settle (B1).
	for _, tc := range []struct {
		substrate string
		settles   bool
	}{
		{SubstrateMachine, true},
		{SubstrateVM, true},
		{SubstrateContainer, false},
		{SubstrateCIRunner, false},
	} {
		r := validRecord()
		r.Substrate = tc.substrate
		if err := Validate(&r); err != nil {
			t.Fatalf("substrate %s record rejected: %v", tc.substrate, err)
		}
		if got := r.CanSettle(); got != tc.settles {
			t.Fatalf("substrate %s CanSettle=%t, want %t", tc.substrate, got, tc.settles)
		}
	}
}

func TestScanPlantedKeyInTempFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "planted.log")
	content := "ordinary log line\n-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, err := ScanFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("planted private key not flagged")
	}
	if findings[0].Line != 2 {
		t.Fatalf("finding line = %d, want 2 (%v)", findings[0].Line, findings)
	}
}
