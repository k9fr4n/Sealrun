package enrol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func snapshotEnrolment(t *testing.T, stateDir string) map[string]string {
	t.Helper()
	dir := paths.EnrolmentDir(stateDir)
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("snapshot enrolment: %v", err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		out[e.Name()] = hex.EncodeToString(sum[:]) + ":" + string(data)
	}
	return out
}

func assertSnapshotsEqual(t *testing.T, want, got map[string]string, what string) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("%s: file count %d -> %d (want %v got %v)", what, len(want), len(got), want, got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s changed", what, k)
		}
	}
}

func snapshotTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, _ := filepath.Rel(root, path)
		out[rel] = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertTreeEqual(t *testing.T, want, got map[string][]byte, what string) {
	t.Helper()
	for k, v := range want {
		gv, ok := got[k]
		if !ok || string(gv) != string(v) {
			t.Errorf("%s: %s changed or missing", what, k)
		}
	}
}

func TestHappyPathArtefactsAuditAndRequest(t *testing.T) {
	fx := newFixture(t)
	stateDir := t.TempDir()

	// Pre-existing local files enrolment must never touch.
	keepDir := filepath.Join(stateDir, "trust")
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keepFiles := map[string]string{
		"catalogue.json":                  `{"keep":true}`,
		"policy.yaml":                     "version: 1\n",
		"catalogue-state.json":            `{"version":3}`,
		filepath.Join("trust", "key.pub"): "keep-key\n",
	}
	for name, content := range keepFiles {
		if err := os.WriteFile(filepath.Join(stateDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	opts := baseOptions(stateDir)
	opts.Config.Server.URL = fx.url()
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	res := Run(context.Background(), opts)

	if res.ExitCode != 0 || res.Status != "enrolled" {
		t.Fatalf("result = %+v, want enrolled exit 0", res)
	}
	id, err := identity.Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if res.MachineID != id.MachineID || res.Fingerprint != id.Fingerprint {
		t.Errorf("result identity = %s/%s, want %s/%s", res.MachineID, res.Fingerprint, id.MachineID, id.Fingerprint)
	}
	if res.JobSigningKeyID != fx.jobKeyID {
		t.Errorf("job key id = %s, want %s", res.JobSigningKeyID, fx.jobKeyID)
	}
	if res.EnrolmentDir != paths.EnrolmentDir(stateDir) {
		t.Errorf("enrolment_dir = %q, want %q", res.EnrolmentDir, paths.EnrolmentDir(stateDir))
	}
	if res.CertificateNotAfter == "" {
		t.Error("certificate_not_after empty")
	}

	// Request: exactly one, pinned path/method/headers/body.
	if got := fx.requestCount(); got != 1 {
		t.Fatalf("fixture requests = %d, want exactly 1", got)
	}
	auth, path, method, ct, body, csr := fx.snapshot()
	if auth != "Bearer "+testToken {
		t.Errorf("Authorization = %q", auth)
	}
	if path != "/v1/enrol" || method != "POST" {
		t.Errorf("request = %s %s, want POST /v1/enrol", method, path)
	}
	if ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	var reqMap map[string]any
	if err := json.Unmarshal(body, &reqMap); err != nil {
		t.Fatal(err)
	}
	if len(reqMap) != 6 {
		t.Errorf("request fields = %d, want exactly 6: %v", len(reqMap), reqMap)
	}
	for _, key := range []string{"protocol_version", "machine_id", "csr_pem", "agent_version", "platform", "arch"} {
		if _, ok := reqMap[key]; !ok {
			t.Errorf("request missing field %q", key)
		}
	}
	for _, banned := range []string{"hostname", "policy", "inventory"} {
		if _, ok := reqMap[banned]; ok {
			t.Errorf("request carries banned field %q", banned)
		}
	}
	if reqMap["protocol_version"] != "1" || reqMap["machine_id"] != id.MachineID {
		t.Errorf("request protocol/machine = %v/%v", reqMap["protocol_version"], reqMap["machine_id"])
	}
	if csr == nil {
		t.Fatal("fixture did not capture CSR")
	}
	if csr.Subject.CommonName != id.MachineID {
		t.Errorf("CSR CN = %q, want %q", csr.Subject.CommonName, id.MachineID)
	}
	if len(csr.URIs) != 1 || csr.URIs[0].String() != "urn:sealrun:machine:"+id.MachineID {
		t.Errorf("CSR URIs = %v", csr.URIs)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Errorf("CSR signature: %v", err)
	}

	// Artefacts.
	mdBytes, err := os.ReadFile(filepath.Join(paths.EnrolmentDir(stateDir), enrolmentFileName))
	if err != nil {
		t.Fatal(err)
	}
	md, ok := parseEnrolmentJSON(mdBytes)
	if !ok {
		t.Fatalf("enrolment.json does not validate: %s", mdBytes)
	}
	// Amendment C: new enrolments write exactly the seven
	// static fields; fingerprint/certificate window are not
	// written (current.json is the authority after migration).
	if md.MachineID != id.MachineID || md.CAFingerprint != fx.fingerprint() ||
		md.ServerURL != fx.url() || md.JobSigningKeyID != fx.jobKeyID {
		t.Errorf("enrolment.json = %+v", md)
	}
	if md.hasLegacy {
		t.Errorf("new enrolment.json carries legacy fields: %+v", md)
	}
	var rawMD map[string]any
	if err := json.Unmarshal(mdBytes, &rawMD); err != nil {
		t.Fatal(err)
	}
	if len(rawMD) != 7 {
		t.Errorf("enrolment.json field count = %d, want exactly 7 static fields", len(rawMD))
	}
	for _, banned := range []string{"machine_fingerprint", "certificate_not_after"} {
		if _, present := rawMD[banned]; present {
			t.Errorf("enrolment.json carries superseded field %q", banned)
		}
	}
	crtBytes, _ := os.ReadFile(filepath.Join(paths.EnrolmentDir(stateDir), clientCertName))
	bundleBytes, _ := os.ReadFile(filepath.Join(paths.EnrolmentDir(stateDir), caBundleName))
	if string(bundleBytes) != string(fx.ca.pemBytes) {
		t.Errorf("ca-bundle.pem does not equal the delivered CA PEM")
	}
	st, _, _ := checkExisting(stateDir)
	if st != enrolmentValid {
		t.Errorf("checkExisting after happy path = %v, want valid", st)
	}
	_ = crtBytes

	// Permissions (Linux asserted; Windows behaviour only).
	if runtime.GOOS == "linux" {
		dirInfo, _ := os.Stat(paths.EnrolmentDir(stateDir))
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("enrolment dir perm = %o, want 700", perm)
		}
		for _, name := range []string{enrolmentFileName, clientCertName, caBundleName} {
			info, _ := os.Stat(filepath.Join(paths.EnrolmentDir(stateDir), name))
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("%s perm = %o, want 600", name, perm)
			}
		}
	}

	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_success", status: "success", reason: "", exit: 0})
	assertTokenAbsent(t, res, stateDir)

	// Catalogue/policy/trust byte-identical.
	for name, content := range keepFiles {
		data, err := os.ReadFile(filepath.Join(stateDir, name))
		if err != nil || string(data) != content {
			t.Errorf("local file %s changed: %q err %v", name, data, err)
		}
	}
}

func TestHappyPathTokenFile(t *testing.T) {
	fx := newFixture(t)
	stateDir := t.TempDir()
	tokenPath := filepath.Join(t.TempDir(), "token.txt")
	if err := os.WriteFile(tokenPath, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(tokenPath)
	opts := baseOptions(stateDir)
	opts.Config.Server.URL = fx.url()
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	opts.TokenReader = nil
	opts.TokenFilePath = tokenPath
	res := Run(context.Background(), opts)
	if res.ExitCode != 0 {
		t.Fatalf("result = %+v, want enrolled", res)
	}
	after, _ := os.ReadFile(tokenPath)
	if string(after) != string(before) {
		t.Errorf("token file modified by agent")
	}
}

func TestAlreadyEnrolledRefusalNoNetwork(t *testing.T) {
	fx := newFixture(t)
	res, stateDir := runAgainstFixture(t, fx, nil)
	if res.ExitCode != 0 {
		t.Fatalf("first enrolment = %+v", res)
	}
	before := snapshotEnrolment(t, stateDir)
	beforeIdentity := snapshotTree(t, identity.Dir(stateDir))
	requestsBefore := fx.requestCount()

	opts := baseOptions(stateDir)
	opts.Config.Server.URL = fx.url()
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	opts.TokenReader = strings.NewReader(strings.Repeat("z", 24))
	res2 := Run(context.Background(), opts)
	if res2.ExitCode != 3 || res2.Code != rejection.CodeEnrolmentRejected {
		t.Fatalf("second result = %+v, want exit 3 enrolment_rejected", res2)
	}
	if got := fx.requestCount(); got != requestsBefore {
		t.Errorf("fixture requests %d -> %d, want no new network", requestsBefore, got)
	}
	assertSnapshotsEqual(t, before, snapshotEnrolment(t, stateDir), "already-enrolled refusal")
	assertTreeEqual(t, beforeIdentity, snapshotTree(t, identity.Dir(stateDir)), "identity")
	assertAuditLines(t, stateDir, 2, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeEnrolmentRejected, exit: 3})
}

func TestForceReenrolSwapsAndReusesIdentity(t *testing.T) {
	fx := newFixture(t)
	res, stateDir := runAgainstFixture(t, fx, nil)
	if res.ExitCode != 0 {
		t.Fatalf("first = %+v", res)
	}
	before := snapshotEnrolment(t, stateDir)
	beforeIdentity := snapshotTree(t, identity.Dir(stateDir))
	firstMachine := res.MachineID

	newJobPub := otherEd25519Pub(t, "rotated-job-key")
	fx.setJobKey(newJobPub)

	opts := baseOptions(stateDir)
	opts.Config.Server.URL = fx.url()
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	opts.ForceReenrol = true
	res2 := Run(context.Background(), opts)
	if res2.ExitCode != 0 || res2.MachineID != firstMachine {
		t.Fatalf("force result = %+v, want enrolled same machine", res2)
	}
	if res2.JobSigningKeyID == "" || res2.JobSigningKeyID == res.JobSigningKeyID {
		t.Errorf("job key id not rotated: %q -> %q", res.JobSigningKeyID, res2.JobSigningKeyID)
	}
	after := snapshotEnrolment(t, stateDir)
	if before[clientCertName] == after[clientCertName] {
		t.Errorf("client cert unchanged after force re-enrol (want a fresh certificate)")
	}
	assertTreeEqual(t, beforeIdentity, snapshotTree(t, identity.Dir(stateDir)), "identity after force")
	assertAuditLines(t, stateDir, 2, auditExpect{event: "enrolment_success", status: "success", reason: "", exit: 0})
	if st, _, _ := checkExisting(stateDir); st != enrolmentValid {
		t.Errorf("existing after force = %v, want valid", st)
	}
	// No staging/previous leftovers.
	entries, _ := os.ReadDir(stateDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) || strings.HasPrefix(e.Name(), previousPrefix) {
			t.Errorf("leftover %s after force", e.Name())
		}
	}
}

func TestFailedForceLeavesOldIntact(t *testing.T) {
	cases := []struct {
		name  string
		setup func(fx *enrolFixture)
	}{
		{"transport 500", func(fx *enrolFixture) { fx.setStatus(500, "") }},
		{"server 409", func(fx *enrolFixture) { fx.setStatus(409, "") }},
		{"validation wrong machine", func(fx *enrolFixture) {
			fx.setMutate(func(m map[string]any) {
				m["machine_id"] = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
			})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t)
			res, stateDir := runAgainstFixture(t, fx, nil)
			if res.ExitCode != 0 {
				t.Fatalf("first = %+v", res)
			}
			before := snapshotEnrolment(t, stateDir)
			tc.setup(fx)
			opts := baseOptions(stateDir)
			opts.Config.Server.URL = fx.url()
			opts.Config.Server.CAFingerprint = fx.fingerprint()
			opts.ForceReenrol = true
			res2 := Run(context.Background(), opts)
			if res2.ExitCode == 0 {
				t.Fatalf("force result = %+v, want failure", res2)
			}
			assertSnapshotsEqual(t, before, snapshotEnrolment(t, stateDir), "failed force")
			if st, _, _ := checkExisting(stateDir); st != enrolmentValid {
				t.Errorf("existing after failed force = %v, want valid old", st)
			}
		})
	}
}

func TestCorruptEnrolmentVariants(t *testing.T) {
	tamperFingerprint := func(t *testing.T, stateDir string) {
		path := filepath.Join(paths.EnrolmentDir(stateDir), enrolmentFileName)
		data, _ := os.ReadFile(path)
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		m["machine_fingerprint"] = strings.Repeat("0", 64)
		out, _ := json.Marshal(m)
		if err := os.WriteFile(path, out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name   string
		tamper func(t *testing.T, stateDir string)
	}{
		{"fingerprint mismatch", tamperFingerprint},
		{"missing client cert", func(t *testing.T, stateDir string) {
			_ = os.Remove(filepath.Join(paths.EnrolmentDir(stateDir), clientCertName))
		}},
		{"extra file", func(t *testing.T, stateDir string) {
			_ = os.WriteFile(filepath.Join(paths.EnrolmentDir(stateDir), "extra.txt"), []byte("x"), 0o600)
		}},
		{"malformed json", func(t *testing.T, stateDir string) {
			_ = os.WriteFile(filepath.Join(paths.EnrolmentDir(stateDir), enrolmentFileName), []byte("{oops"), 0o600)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t)
			res, stateDir := runAgainstFixture(t, fx, nil)
			if res.ExitCode != 0 {
				t.Fatalf("first = %+v", res)
			}
			tc.tamper(t, stateDir)
			before := snapshotEnrolment(t, stateDir)
			requestsBefore := fx.requestCount()
			opts := baseOptions(stateDir)
			opts.Config.Server.URL = fx.url()
			opts.Config.Server.CAFingerprint = fx.fingerprint()
			res2 := Run(context.Background(), opts)
			if res2.ExitCode != 3 || res2.Code != rejection.CodeIdentityInvalid {
				t.Fatalf("result = %+v, want exit 3 identity_invalid", res2)
			}
			if got := fx.requestCount(); got != requestsBefore {
				t.Errorf("requests changed %d -> %d, want no network", requestsBefore, got)
			}
			assertSnapshotsEqual(t, before, snapshotEnrolment(t, stateDir), "corrupt no-repair")
			assertAuditLines(t, stateDir, 2, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeIdentityInvalid, exit: 3})
		})
	}
}

func TestCorruptForceRecovery(t *testing.T) {
	fx := newFixture(t)
	res, stateDir := runAgainstFixture(t, fx, nil)
	if res.ExitCode != 0 {
		t.Fatalf("first = %+v", res)
	}
	// Corrupt the recorded fingerprint, then --force-reenrol as
	// the documented administrator recovery.
	path := filepath.Join(paths.EnrolmentDir(stateDir), enrolmentFileName)
	data, _ := os.ReadFile(path)
	var m map[string]any
	_ = json.Unmarshal(data, &m)
	m["machine_fingerprint"] = strings.Repeat("0", 64)
	out, _ := json.Marshal(m)
	_ = os.WriteFile(path, out, 0o600)
	beforeIdentity := snapshotTree(t, identity.Dir(stateDir))

	opts := baseOptions(stateDir)
	opts.Config.Server.URL = fx.url()
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	opts.ForceReenrol = true
	res2 := Run(context.Background(), opts)
	if res2.ExitCode != 0 {
		t.Fatalf("force recovery = %+v, want enrolled", res2)
	}
	if st, _, _ := checkExisting(stateDir); st != enrolmentValid {
		t.Errorf("existing after recovery = %v, want valid", st)
	}
	assertTreeEqual(t, beforeIdentity, snapshotTree(t, identity.Dir(stateDir)), "identity after corrupt-force")
}

func TestStagingAndPreviousRecovery(t *testing.T) {
	t.Run("staging without enrolment is removed and enrolment proceeds", func(t *testing.T) {
		fx := newFixture(t)
		stateDir := t.TempDir()
		staging := filepath.Join(stateDir, stagingPrefix+"deadbeef")
		if err := os.MkdirAll(staging, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(staging, "junk"), []byte("x"), 0o600)
		opts := baseOptions(stateDir)
		opts.Config.Server.URL = fx.url()
		opts.Config.Server.CAFingerprint = fx.fingerprint()
		res := Run(context.Background(), opts)
		if res.ExitCode != 0 {
			t.Fatalf("res = %+v", res)
		}
		if _, err := os.Stat(staging); !os.IsNotExist(err) {
			t.Errorf("staging leftover not removed (stat err %v)", err)
		}
	})
	t.Run("previous restored when enrolment missing", func(t *testing.T) {
		fx := newFixture(t)
		res, stateDir := runAgainstFixture(t, fx, nil)
		if res.ExitCode != 0 {
			t.Fatalf("first = %+v", res)
		}
		before := snapshotEnrolment(t, stateDir)
		previous := filepath.Join(stateDir, previousPrefix+"cafe")
		if err := os.Rename(paths.EnrolmentDir(stateDir), previous); err != nil {
			t.Fatal(err)
		}
		opts := baseOptions(stateDir)
		opts.Config.Server.URL = fx.url()
		opts.Config.Server.CAFingerprint = fx.fingerprint()
		res2 := Run(context.Background(), opts)
		if res2.ExitCode != 3 || res2.Code != rejection.CodeEnrolmentRejected {
			t.Fatalf("res2 = %+v, want already-enrolled refusal after restore", res2)
		}
		assertSnapshotsEqual(t, before, snapshotEnrolment(t, stateDir), "previous restore")
		if _, err := os.Stat(previous); !os.IsNotExist(err) {
			t.Errorf("previous still exists after restore")
		}
	})
	t.Run("previous removed when enrolment exists", func(t *testing.T) {
		fx := newFixture(t)
		res, stateDir := runAgainstFixture(t, fx, nil)
		if res.ExitCode != 0 {
			t.Fatalf("first = %+v", res)
		}
		before := snapshotEnrolment(t, stateDir)
		previous := filepath.Join(stateDir, previousPrefix+"cafe")
		if err := os.MkdirAll(previous, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(previous, "old"), []byte("x"), 0o600)
		opts := baseOptions(stateDir)
		opts.Config.Server.URL = fx.url()
		opts.Config.Server.CAFingerprint = fx.fingerprint()
		res2 := Run(context.Background(), opts)
		if res2.ExitCode != 3 || res2.Code != rejection.CodeEnrolmentRejected {
			t.Fatalf("res2 = %+v, want refusal", res2)
		}
		if _, err := os.Stat(previous); !os.IsNotExist(err) {
			t.Errorf("previous not removed")
		}
		assertSnapshotsEqual(t, before, snapshotEnrolment(t, stateDir), "previous removal")
	})
	t.Run("multiple previous with no enrolment is identity_invalid", func(t *testing.T) {
		fx := newFixture(t)
		stateDir := t.TempDir()
		for _, suffix := range []string{"aaaa", "bbbb"} {
			dir := filepath.Join(stateDir, previousPrefix+suffix)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		opts := baseOptions(stateDir)
		opts.Config.Server.URL = fx.url()
		opts.Config.Server.CAFingerprint = fx.fingerprint()
		res := Run(context.Background(), opts)
		if res.ExitCode != 3 || res.Code != rejection.CodeIdentityInvalid {
			t.Fatalf("res = %+v, want identity_invalid", res)
		}
		if got := fx.requestCount(); got != 0 {
			t.Errorf("requests = %d, want 0", got)
		}
		entries, _ := os.ReadDir(stateDir)
		remaining := 0
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), previousPrefix) {
				remaining++
			}
		}
		if remaining != 2 {
			t.Errorf("previous dirs remaining = %d, want 2 untouched", remaining)
		}
	})
}

func TestPersistenceFailureInjection(t *testing.T) {
	failAt := func(point string) func(string) error {
		return func(p string) error {
			if p == point {
				return errors.New("injected persistence failure")
			}
			return nil
		}
	}
	t.Run("initial write-files failure leaves nothing", func(t *testing.T) {
		fx := newFixture(t)
		stateDir := t.TempDir()
		opts := baseOptions(stateDir)
		opts.Config.Server.URL = fx.url()
		opts.Config.Server.CAFingerprint = fx.fingerprint()
		opts.persistHook = failAt("write-files")
		res := Run(context.Background(), opts)
		if res.ExitCode != 1 || res.Code != rejection.CodeEnrolmentRejected {
			t.Fatalf("res = %+v, want exit 1 failed", res)
		}
		assertNoEnrolment(t, stateDir)
		assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "failed", reason: rejection.CodeEnrolmentRejected, exit: 1})
	})
	t.Run("swap-new failure during force leaves old intact", func(t *testing.T) {
		fx := newFixture(t)
		res, stateDir := runAgainstFixture(t, fx, nil)
		if res.ExitCode != 0 {
			t.Fatalf("first = %+v", res)
		}
		before := snapshotEnrolment(t, stateDir)
		opts := baseOptions(stateDir)
		opts.Config.Server.URL = fx.url()
		opts.Config.Server.CAFingerprint = fx.fingerprint()
		opts.ForceReenrol = true
		opts.persistHook = failAt("swap-new")
		res2 := Run(context.Background(), opts)
		if res2.ExitCode != 1 {
			t.Fatalf("res2 = %+v, want exit 1", res2)
		}
		assertSnapshotsEqual(t, before, snapshotEnrolment(t, stateDir), "swap-new rollback")
		entries, _ := os.ReadDir(stateDir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), stagingPrefix) || strings.HasPrefix(e.Name(), previousPrefix) {
				t.Errorf("leftover %s after rollback", e.Name())
			}
		}
	})
}

type failingAuditWriter struct{ inner *audit.Log }

func (w *failingAuditWriter) Write(ev audit.Event) error {
	return errors.New("injected audit write failure")
}
func (w *failingAuditWriter) Close() error { return w.inner.Close() }

func TestSuccessAuditWriteFailure(t *testing.T) {
	fx := newFixture(t)
	stateDir := t.TempDir()
	opts := baseOptions(stateDir)
	opts.Config.Server.URL = fx.url()
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	opts.openAudit = func(path string) (auditWriter, error) {
		real, err := audit.Open(path, audit.DefaultConfig())
		if err != nil {
			return nil, err
		}
		return &failingAuditWriter{inner: real}, nil
	}
	res := Run(context.Background(), opts)
	if res.ExitCode != 1 || res.Code != rejection.CodeAuditUnavailable {
		t.Fatalf("res = %+v, want exit 1 audit_unavailable", res)
	}
	if !strings.Contains(res.Message, "persisted but could not be audited") {
		t.Errorf("message = %q, want plain persisted-but-not-audited statement", res.Message)
	}
	if st, _, _ := checkExisting(stateDir); st != enrolmentValid {
		t.Errorf("artefacts after audit-write failure = %v, want valid persisted", st)
	}
	if got := fx.requestCount(); got != 1 {
		t.Errorf("requests = %d, want 1", got)
	}
	// Re-run without force (working audit) refuses as enrolled:
	// the artefacts really were persisted.
	opts2 := baseOptions(stateDir)
	opts2.Config.Server.URL = fx.url()
	opts2.Config.Server.CAFingerprint = fx.fingerprint()
	res2 := Run(context.Background(), opts2)
	if res2.ExitCode != 3 || res2.Code != rejection.CodeEnrolmentRejected {
		t.Fatalf("rerun = %+v, want already-enrolled refusal", res2)
	}
}

func TestAuditUnavailableFixtureSeesNoRequest(t *testing.T) {
	fx := newFixture(t)
	stateDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(stateDir, "audit.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	opts := baseOptions(stateDir)
	opts.Config.Server.URL = fx.url()
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	res := Run(context.Background(), opts)
	if res.ExitCode != 3 || res.Code != rejection.CodeAuditUnavailable {
		t.Fatalf("res = %+v, want exit 3 audit_unavailable", res)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("fixture requests = %d, want 0 (token unconsumed)", got)
	}
}
