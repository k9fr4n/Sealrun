package e2e

// Phase-3 black-box suite, second half: audit tampering and
// corrupt-state behaviour per family (amendment D shapes),
// the expired-certificate startup refusal, and malicious
// update offers against the real binary. Each scenario
// asserts the observable outcome on the real subprocess
// (exit code, stderr code, server-observed traffic, audit
// and state files), never an error string alone.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// phase3WaitExited waits for the serve subprocess to exit
// and returns its code, failing with diagnostics on timeout.
func phase3WaitExited(t *testing.T, ag *p2Agent) int {
	t.Helper()
	code := -1
	ag.waitFor("serve process exit", func() bool {
		exited, c := ag.procExited()
		if exited {
			code = c
			return true
		}
		return false
	})
	return code
}

func TestPhase3AuditTamperStartupRefusal(t *testing.T) {
	t.Parallel()
	env := newPhase3Env(t)
	phase3Recover(t, env)
	env.ag.stopServe()

	auditPath := env.ag.auditPath()
	original, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("%s: reading audit log: %v", t.Name(), err)
	}
	// Tamper one retained outcome entry in place: change a
	// timestamp digit. The line stays valid JSON; only the
	// hash chain can catch it.
	lines := strings.Split(strings.TrimSuffix(string(original), "\n"), "\n")
	tampered := false
	for i, line := range lines {
		if strings.Contains(line, `"event":"execution"`) {
			lines[i] = strings.Replace(line, `"ts":"20`, `"ts":"29`, 1)
			tampered = true
			break
		}
	}
	if !tampered {
		t.Fatalf("%s: no execution entry found to tamper in audit log:\n%s", t.Name(), original)
	}
	tamperedBytes := []byte(strings.Join(lines, "\n") + "\n")
	if err := os.WriteFile(auditPath, tamperedBytes, 0o644); err != nil {
		t.Fatalf("%s: writing tampered audit log: %v", t.Name(), err)
	}
	heartbeatsBefore := len(env.srv.heartbeatLog())

	env.ag.startServe()
	code := phase3WaitExited(t, env.ag)
	if code != 3 {
		t.Fatalf("%s: tampered-log serve exit = %d, want 3; diagnostics:\n%s", t.Name(), code, env.ag.diagnosticBundle())
	}
	if stderr := env.ag.serveStderr(); !strings.Contains(stderr, "audit_chain_invalid") {
		t.Fatalf("%s: tampered-log serve stderr = %q, want audit_chain_invalid", t.Name(), stderr)
	}
	// Nothing was appended or repaired, and no heartbeat was
	// attempted after the refusal.
	after, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("%s: re-reading audit log: %v", t.Name(), err)
	}
	if !bytes.Equal(after, tamperedBytes) {
		t.Fatalf("%s: audit log changed across the refused startup", t.Name())
	}
	if got := len(env.srv.heartbeatLog()); got != heartbeatsBefore {
		t.Fatalf("%s: heartbeats after refused startup = %d, want unchanged %d", t.Name(), got, heartbeatsBefore)
	}
}

func TestPhase3CorruptJobStateStartupRefusal(t *testing.T) {
	t.Parallel()
	env := newPhase3Env(t)
	env.ag.stopServe()

	jobsDir := filepath.Join(env.ag.stateDir, "jobs")
	if err := os.MkdirAll(jobsDir, 0o755); err != nil {
		t.Fatalf("%s: creating jobs dir: %v", t.Name(), err)
	}
	corruptPath := filepath.Join(jobsDir, newRefUUID(t)+".json")
	if err := os.WriteFile(corruptPath, []byte("this is not a job record"), 0o644); err != nil {
		t.Fatalf("%s: planting corrupt job state: %v", t.Name(), err)
	}
	heartbeatsBefore := len(env.srv.heartbeatLog())

	env.ag.startServe()
	code := phase3WaitExited(t, env.ag)
	if code != 3 {
		t.Fatalf("%s: corrupt-job-state serve exit = %d, want 3; diagnostics:\n%s", t.Name(), code, env.ag.diagnosticBundle())
	}
	if stderr := env.ag.serveStderr(); !strings.Contains(stderr, "job_state_invalid") {
		t.Fatalf("%s: stderr = %q, want job_state_invalid", t.Name(), stderr)
	}
	// Never auto-reset: the corrupt bytes are untouched.
	still, err := os.ReadFile(corruptPath)
	if err != nil || string(still) != "this is not a job record" {
		t.Fatalf("%s: corrupt job state changed across refused startup: %q err=%v", t.Name(), still, err)
	}
	if got := len(env.srv.heartbeatLog()); got != heartbeatsBefore {
		t.Fatalf("%s: heartbeats = %d, want unchanged %d (no heartbeat before refusal)", t.Name(), got, heartbeatsBefore)
	}
}

func TestPhase3CorruptUpdateStateDisablesUpdatesOnly(t *testing.T) {
	t.Parallel()
	srv := newRefServer(t)
	roots := newRefOfflineRoots(t)
	cat := phase3Catalogue(t, srv)
	srv.serveCatalogueBytes(cat.envelope)
	ag := newP2Agent(t, srv, "operate", []string{"system.info", "service.restart"})
	ag.binary = binaryUnderTestUpdate
	if err := os.WriteFile(filepath.Join(ag.stateDir, "update-state.json"), []byte("not update state"), 0o644); err != nil {
		t.Fatalf("%s: planting corrupt update state: %v", t.Name(), err)
	}
	ag.enrolOK()
	ag.startServe()
	p2WaitSynced(t, ag, catVersionOf(cat), cat.payloadHash, cat.keyID)
	p2WaitHeartbeats(t, ag, 1)
	if !ag.serveAlive() {
		t.Fatalf("%s: serve exited despite corrupt update state; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
	}
	if stderr := ag.serveStderr(); !strings.Contains(stderr, "signed update state is corrupt; updates disabled") {
		t.Fatalf("%s: stderr = %q, want the corrupt-update-state line", t.Name(), stderr)
	}
	// Serve continues: a legitimate read-only job executes.
	ag.recoveryJob(1)
	_ = roots
}

func TestPhase3CorruptRevocationStateStopsAdmissionOnly(t *testing.T) {
	t.Parallel()
	srv := newRefServer(t)
	newRefOfflineRoots(t)
	cat := phase3Catalogue(t, srv)
	srv.serveCatalogueBytes(cat.envelope)
	ag := newP2Agent(t, srv, "read-only", []string{"system.info"})
	if err := os.WriteFile(filepath.Join(ag.stateDir, "revocation-state.json"), []byte("not revocation state"), 0o644); err != nil {
		t.Fatalf("%s: planting corrupt revocation state: %v", t.Name(), err)
	}
	ag.enrolOK()
	ag.startServe()
	p2WaitSynced(t, ag, catVersionOf(cat), cat.payloadHash, cat.keyID)
	p2WaitHeartbeats(t, ag, 1)
	if !ag.serveAlive() {
		t.Fatalf("%s: serve exited despite corrupt revocation state; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
	}
	if stderr := ag.serveStderr(); !strings.Contains(stderr, "revocation state is corrupt; admission stopped") {
		t.Fatalf("%s: stderr = %q, want the corrupt-revocation-state line", t.Name(), stderr)
	}
	// Admission is stopped: a read-only job is refused
	// trust_store_invalid with no execution, while heartbeat
	// continues. (The merged loop short-circuits fetch
	// attempts while the store is corrupt, so no list can be
	// accepted into corrupt state; that is the behaviour
	// asserted here.)
	jobID := newRefUUID(t)
	payload, _ := buildJobPayload(t, p2JobSpec{JobID: jobID, MachineID: ag.machineID})
	srv.serveJobs([][]byte{signJob(t, srv, payload)})
	p2WaitAudit(t, ag, "read-only job refused on corrupt revocation state", func(e auditEntryBody) bool {
		return e.JobID == jobID && e.ReasonCode == "trust_store_invalid"
	})
	ag.assertNonExecution(jobID)
	after := srv.countRequests("GET", "/v1/jobs")
	srv.clearJobs()
	p2WaitNextJobsPoll(t, ag, after)
	if !ag.serveAlive() {
		t.Fatalf("%s: serve exited after corrupt-state refusal; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
	}
	if got := srv.countRequests("POST", "/v1/heartbeat"); got == 0 {
		t.Fatalf("%s: no heartbeat observed while admission stopped", t.Name())
	}
}

func TestPhase3ExpiredClientCertificateRefused(t *testing.T) {
	t.Parallel()
	srv := newRefServer(t)
	cat := phase3Catalogue(t, srv)
	srv.serveCatalogueBytes(cat.envelope)
	ag := newP2Agent(t, srv, "read-only", []string{"system.info"})
	ag.enrolOK()

	// Replace the enrolled client certificate with an
	// expired one for the same machine identity key.
	keyPEM, err := os.ReadFile(filepath.Join(ag.stateDir, "identity", "identity.key"))
	if err != nil {
		t.Fatalf("%s: reading identity key: %v", t.Name(), err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatalf("%s: identity key PEM undecodable", t.Name())
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("%s: parsing identity key: %v", t.Name(), err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("%s: identity key is not Ed25519", t.Name())
	}
	now := time.Now()
	uri, _ := url.Parse(refMachineURIPrefix + ag.machineID)
	tmpl := &x509.Certificate{
		SerialNumber: refRandomSerial(t),
		Subject:      pkix.Name{CommonName: ag.machineID},
		NotBefore:    now.Add(-48 * time.Hour),
		NotAfter:     now.Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, srv.ca.cert, priv.Public(), srv.ca.key)
	if err != nil {
		t.Fatalf("%s: creating expired certificate: %v", t.Name(), err)
	}
	certPath := filepath.Join(ag.stateDir, "enrolment", "client.crt")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatalf("%s: planting expired certificate: %v", t.Name(), err)
	}

	ag.startServe()
	code := phase3WaitExited(t, ag)
	if code != 3 {
		t.Fatalf("%s: expired-cert serve exit = %d, want 3; diagnostics:\n%s", t.Name(), code, ag.diagnosticBundle())
	}
	if stderr := ag.serveStderr(); !strings.Contains(stderr, "identity_invalid") {
		t.Fatalf("%s: stderr = %q, want identity_invalid", t.Name(), stderr)
	}
	if got := len(srv.heartbeatLog()); got != 0 {
		t.Fatalf("%s: heartbeats = %d, want 0 before the refusal", t.Name(), got)
	}
}

// phase3RunUpdateCheck runs `sealrun update check` with the
// build-stamped binary and returns exit code and stdout.
func phase3RunUpdateCheck(t *testing.T, ag *p2Agent) (int, string) {
	t.Helper()
	argv := []string{"update", "check", "--config", ag.configPath}
	code, stdout, _ := runBinaryOnce(t, ag, argv)
	return code, stdout
}

func phase3BinaryHash(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: reading installed binary %s: %v", t.Name(), path, err)
	}
	return sha256Hex(data)
}

func TestPhase3MaliciousUpdateOffers(t *testing.T) {
	t.Parallel()
	env := newPhase3Env(t)
	env.ag.stopServe()
	// From here the update CLI binary is the stamped build;
	// enrolment, identity and revocation state already exist
	// in the fixture from the serve run above.
	env.ag.binary = binaryUnderTestUpdate
	installedBefore := phase3BinaryHash(t, binaryUnderTestUpdate)

	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	pairs := phase3FixturePairs()
	validManifest, _, validArtefacts := buildUpdateManifest(t, env.roots.updatePriv, env.roots.updatePub, "0.1.1", 1001, now, now.Add(24*time.Hour), pairs)
	env.srv.serveUpdateArtefacts(validArtefacts)

	reject := func(name string, manifest []byte) {
		t.Helper()
		env.srv.serveUpdateManifest(manifest)
		code, stdout := phase3RunUpdateCheck(t, env.ag)
		if code != 3 || !strings.Contains(stdout, `"outcome":"rejected"`) || !strings.Contains(stdout, `"reason_code":"update_invalid"`) {
			t.Fatalf("%s: %s update check = exit %d stdout %q, want exit 3 rejected/update_invalid", t.Name(), name, code, stdout)
		}
		if got := phase3BinaryHash(t, binaryUnderTestUpdate); got != installedBefore {
			t.Fatalf("%s: %s changed the installed binary hash", t.Name(), name)
		}
	}

	t.Run("unsigned manifest", func(t *testing.T) { reject("unsigned", []byte(`{"nonsense":true}`)) })
	t.Run("operator-signed manifest", func(t *testing.T) {
		env2Manifest, _, _ := buildUpdateManifest(t, env.roots.operatorPriv, env.roots.operatorPub, "0.1.1", 1001, now, now.Add(24*time.Hour), pairs)
		reject("operator-signed", env2Manifest)
	})
	t.Run("job-key-signed manifest", func(t *testing.T) {
		m, _, _ := buildUpdateManifest(t, env.srv.jobPriv, env.srv.jobPub, "0.1.1", 1001, now, now.Add(24*time.Hour), pairs)
		reject("job-key-signed", m)
	})
	t.Run("downgraded build", func(t *testing.T) {
		m, _, _ := buildUpdateManifest(t, env.roots.updatePriv, env.roots.updatePub, "0.0.9", 9, now, now.Add(24*time.Hour), pairs)
		reject("downgraded", m)
	})
	t.Run("expired manifest", func(t *testing.T) {
		m, _, _ := buildUpdateManifest(t, env.roots.updatePriv, env.roots.updatePub, "0.1.1", 1001, now.Add(-48*time.Hour), now.Add(-24*time.Hour), pairs)
		reject("expired", m)
	})
	t.Run("tampered artefact", func(t *testing.T) {
		tampered := make(map[string][]byte, len(validArtefacts))
		for path, data := range validArtefacts {
			cp := append([]byte(nil), data...)
			if len(cp) > 0 {
				cp[0] ^= 0xff
			}
			tampered[path] = cp
		}
		env.srv.serveUpdateArtefacts(tampered)
		env.srv.serveUpdateManifest(validManifest)
		code, stdout := phase3RunUpdateCheck(t, env.ag)
		if code != 3 || !strings.Contains(stdout, `"reason_code":"update_invalid"`) {
			t.Fatalf("%s: tampered artefact check = exit %d stdout %q, want rejected update_invalid", t.Name(), code, stdout)
		}
		env.srv.serveUpdateArtefacts(validArtefacts)
	})

	// Courier-only trust in the positive direction: a
	// genuine update-root manifest served by the same
	// hostile server verifies, stages its artefacts with
	// exact hashes, and holds for manual approval without
	// touching the installed binary.
	env.srv.serveUpdateManifest(validManifest)
	code, stdout := phase3RunUpdateCheck(t, env.ag)
	if code != 0 || !strings.Contains(stdout, `"outcome":"held"`) {
		t.Fatalf("%s: valid manifest check = exit %d stdout %q, want exit 0 held", t.Name(), code, stdout)
	}
	if got := phase3BinaryHash(t, binaryUnderTestUpdate); got != installedBefore {
		t.Fatalf("%s: held update changed the installed binary hash", t.Name())
	}
	agentName := "sealrun"
	helperName := "sealrun-helper"
	if strings.HasSuffix(binaryUnderTestUpdate, ".exe") {
		agentName = "sealrun.exe"
		helperName = "sealrun-helper.exe"
	}
	staging := filepath.Join(env.ag.stateDir, "update", "staging-1001")
	agentStaged, err := os.ReadFile(filepath.Join(staging, agentName))
	if err != nil {
		t.Fatalf("%s: staged agent missing: %v", t.Name(), err)
	}
	helperStaged, err := os.ReadFile(filepath.Join(staging, helperName))
	if err != nil {
		t.Fatalf("%s: staged helper missing: %v", t.Name(), err)
	}
	var wantAgent, wantHelper []byte
	for _, pair := range pairs {
		if pair.OS == runtime.GOOS && pair.Arch == runtime.GOARCH {
			wantAgent = pair.Agent
			wantHelper = pair.Helper
		}
	}
	if !bytes.Equal(agentStaged, wantAgent) || !bytes.Equal(helperStaged, wantHelper) {
		t.Fatalf("%s: staged pair does not match the manifest artefacts", t.Name())
	}
	p2WaitAudit(t, env.ag, "update staged and held audit entries", func(e auditEntryBody) bool {
		return e.Event == "update_staged"
	})
	p2WaitAudit(t, env.ag, "update held audit entry", func(e auditEntryBody) bool {
		return e.Event == "update_held"
	})
}
