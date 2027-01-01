package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// managedEnrolmentFixture writes a valid enrolment material set
// (CA bundle, client certificate bound to id, enrolment.json with
// the job-signing pin) under stateDir/enrolment and returns the
// CA fingerprint and job key.
func managedEnrolmentFixture(t *testing.T, stateDir string, id identity.Identity, serverURL string) (string, ed25519.PrivateKey) {
	t.Helper()
	ca := makeManagedCA(t)
	der, cert := mintManagedClientCert(t, ca, id)
	_, jobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := paths.EnrolmentDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "client.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})
	if err := os.WriteFile(filepath.Join(dir, "ca-bundle.pem"), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	md := map[string]any{
		"protocol_version":       "1",
		"machine_id":             id.MachineID,
		"server_url":             serverURL,
		"ca_fingerprint":         ca.fingerprint,
		"job_signing_public_key": base64.StdEncoding.EncodeToString(managedPub(jobPriv)),
		"job_signing_key_id":     catalogueKeyIDForManaged(jobPriv),
		"machine_fingerprint":    id.Fingerprint,
		"enrolled_at":            time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		"certificate_not_after":  cert.NotAfter.UTC().Format(time.RFC3339),
	}
	raw, err := json.Marshal(md)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "enrolment.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return ca.fingerprint, jobPriv
}

func catalogueKeyIDForManaged(priv ed25519.PrivateKey) string {
	sum := sha256.Sum256(managedPub(priv))
	return hex.EncodeToString(sum[:])
}

// managedServeEnv builds config+identity+enrolment fixtures and
// seams with a recording stub serveRun.
func managedServeEnv(t *testing.T) (configDir, stateDir string, id identity.Identity, seams phase2Seams, calls *serveCallLog) {
	t.Helper()
	configDir = t.TempDir()
	stateDir = t.TempDir()
	var err error
	id, _, err = identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	serverURL := "https://127.0.0.1:1"
	fp, _ := managedEnrolmentFixture(t, stateDir, id, serverURL)
	content := "version: 1\nserver:\n  url: " + serverURL + "\n  ca_fingerprint: " + fp +
		"\npaths:\n  state_dir: '" + stateDir + "'\n"
	writePhase2Config(t, filepath.Join(configDir, "config.yaml"), content)
	seams, calls = serveTestSeams(t, configDir, stateDir)
	seams.serveRun = func(ctx context.Context, opts transport.ServeOptions) int {
		calls.record(opts)
		return 0
	}
	return configDir, stateDir, id, seams, calls
}

func TestServePreflightLiveLockExits1(t *testing.T) {
	_, stateDir, _, seams, calls := managedServeEnv(t)
	lk, err := jobstate.AcquireLock(stateDir, jobstate.LockConfig{AgentVersion: "test", HeartbeatInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Release()
	_, stderr, code := runPhase2(t, []string{"serve"}, seams)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stderr, strconv.Itoa(os.Getpid())) {
		t.Errorf("stderr %q does not name owner pid %d", stderr, os.Getpid())
	}
	if calls.count() != 0 {
		t.Errorf("serveRun called despite live lock owner")
	}
}

func TestServePreflightAmbiguousLockExits1(t *testing.T) {
	_, stateDir, _, seams, calls := managedServeEnv(t)
	lockDir := filepath.Join(stateDir, jobstate.LockDirName)
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runPhase2(t, []string{"serve"}, seams)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stderr, lockDir) {
		t.Errorf("stderr %q does not name lock path %s", stderr, lockDir)
	}
	if calls.count() != 0 {
		t.Errorf("serveRun called despite ambiguous lock")
	}
}

func TestServePreflightCorruptStoreExits3(t *testing.T) {
	_, stateDir, _, seams, calls := managedServeEnv(t)
	jobsDir := filepath.Join(stateDir, jobstate.JobsDirName)
	if err := os.MkdirAll(jobsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(jobsDir, managedJobID(1)+".json")
	if err := os.WriteFile(badPath, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(badPath)
	_, stderr, code := runPhase2(t, []string{"serve"}, seams)
	if code != 3 {
		t.Fatalf("exit = %d, want 3 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stderr, "job_state_invalid") || !strings.Contains(stderr, badPath) {
		t.Errorf("stderr %q must carry job_state_invalid and the offending path", stderr)
	}
	if calls.count() != 0 {
		t.Errorf("serveRun called despite corrupt store")
	}
	after, _ := os.ReadFile(badPath)
	if string(before) != string(after) {
		t.Errorf("corrupt record modified by refused startup")
	}
	if _, err := os.Stat(filepath.Join(stateDir, jobstate.LockDirName)); !os.IsNotExist(err) {
		t.Errorf("lock left behind after corrupt-store refusal")
	}
}

func TestServePreflightAuditUnavailableExits3(t *testing.T) {
	_, stateDir, _, seams, calls := managedServeEnv(t)
	if err := os.Mkdir(filepath.Join(stateDir, paths.AuditLogFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runPhase2(t, []string{"serve"}, seams)
	if code != 3 {
		t.Fatalf("exit = %d, want 3 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stderr, "audit_unavailable") {
		t.Errorf("stderr %q lacks audit_unavailable", stderr)
	}
	if calls.count() != 0 {
		t.Errorf("serveRun called despite unavailable audit log")
	}
}

func TestServePreflightRecoversBeforeServeRun(t *testing.T) {
	_, stateDir, id, seams, calls := managedServeEnv(t)
	// Seed a running record (crash during execution) with the
	// real store for this machine.
	store, err := jobstate.Open(jobstate.Config{StateDir: stateDir, MachineID: id.MachineID})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	in := jobstate.Input{
		JobID: managedJobID(1), MachineID: id.MachineID, CommandID: "system.info",
		Nonce: managedNonce(1), PayloadSHA256: managedHash(1),
		SignerKeyID: strings.Repeat("b", 64), CatalogueVersion: 1,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(9 * time.Minute),
	}
	if _, err := store.DecideAndPersist(in, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkRunning(managedJobID(1)); err != nil {
		t.Fatal(err)
	}
	// Abandon the instance (no cleanup beyond dropping it).
	_, stderr, code := runPhase2(t, []string{"serve"}, seams)
	if code != 0 {
		t.Fatalf("exit = %d, want 0 via stub (stderr %q)", code, stderr)
	}
	if calls.count() != 1 {
		t.Fatalf("serveRun calls = %d, want 1", calls.count())
	}
	// Recovery already ran before serveRun: the record is
	// interrupted with exactly one audit entry.
	store2, err := jobstate.Open(jobstate.Config{StateDir: stateDir, MachineID: id.MachineID})
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := store2.Get(managedJobID(1))
	if !ok || rec.State != jobstate.StateInterrupted {
		t.Fatalf("record after preflight = %+v ok=%v, want interrupted", rec, ok)
	}
	if rec.Result == nil || rec.Result.Error == nil ||
		rec.Result.Error.Message != jobstate.InterruptedResultMessage {
		t.Errorf("interrupted result wrong: %+v", rec.Result)
	}
	entries := auditForJob(readManagedAudit(t, filepath.Join(stateDir, paths.AuditLogFileName)), managedJobID(1))
	if len(entries) != 1 || entries[0].Event != "execution" || entries[0].ReasonCode != "execution_failed" {
		t.Errorf("recovery audit = %+v, want one execution/execution_failed", entries)
	}
	if _, err := os.Stat(filepath.Join(stateDir, jobstate.LockDirName)); !os.IsNotExist(err) {
		t.Errorf("lock not released after serve returned")
	}
}
