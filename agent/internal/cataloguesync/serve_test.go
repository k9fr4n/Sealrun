package cataloguesync

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// writeEnrolmentFilesForServe materialises a valid enrolment directory for
// id under stateDir with enrolment-shaped artefacts (the same layout
// transport.LoadMaterial re-validates): enrolment.json bound to the
// fixture server URL and CA fingerprint, client.crt, ca-bundle.pem.
func writeEnrolmentFilesForServe(t *testing.T, stateDir string, ca testCA, id identity.Identity, cert *x509.Certificate, serverURL string) {
	t.Helper()
	jobPub := pubOf(jobSigningTestKey())
	md := map[string]string{
		"protocol_version":       "1",
		"machine_id":             id.MachineID,
		"server_url":             serverURL,
		"ca_fingerprint":         ca.fingerprint,
		"job_signing_public_key": base64.StdEncoding.EncodeToString(jobPub),
		"job_signing_key_id":     keyIDOf(jobSigningTestKey()),
		"machine_fingerprint":    id.Fingerprint,
		"enrolled_at":            time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
		"certificate_not_after":  cert.NotAfter.UTC().Format(time.RFC3339),
	}
	raw, err := json.Marshal(md)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	dir := paths.EnrolmentDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	for name, content := range map[string][]byte{
		"enrolment.json": raw,
		"client.crt":     certPEM,
		"ca-bundle.pem":  ca.pemBytes,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestServeIntegrationHeartbeatAndCatalogueSync runs the real
// transport.Serve with the production factory: the catalogue is
// synchronised over mTLS, installed, and a subsequent heartbeat
// truthfully reports the new catalogue_version via the holder.
// Serve still executes nothing from the network (no jobs exist in
// this build) and shuts down cleanly.
func TestServeIntegrationHeartbeatAndCatalogueSync(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	trustDir := filepath.Join(configDir, paths.TrustDirName)
	if err := os.MkdirAll(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	catKey := catalogueTestKey()
	writeTrustKey(t, trustDir, pubOf(catKey))

	ca := makeTestCA(t)
	fx := newFixture(t, ca)
	envV3 := signEnvelope(t, catKey, payloadBytes(3, systemInfoCommands()))
	fx.serveEnvelope(envV3)
	fx.setHint(3)

	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, cert := mintClientCert(t, ca, id)
	writeEnrolmentFilesForServe(t, stateDir, ca, id, cert, fx.url())

	cfg := config.Config{
		Version: 1,
		Server:  config.Server{URL: fx.url(), CAFingerprint: ca.fingerprint},
		Polling: config.Polling{
			HeartbeatIntervalSeconds:     1,
			JobPollIntervalSeconds:       30,
			CatalogueSyncIntervalSeconds: 300,
			RequestTimeoutSeconds:        10,
			BackoffInitialSeconds:        5,
			BackoffMaxSeconds:            300,
		},
		Paths: config.Paths{StateDir: stateDir},
	}
	stderr := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- transport.Serve(ctx, transport.ServeOptions{
			Config:    cfg,
			ConfigDir: configDir,
			CatalogueFactory: func(deps transport.ServeDeps) (transport.CatalogueLoop, error) {
				return New(deps)
			},
			Stderr: stderr,
		})
	}()

	// The catalogue lands on disk with the exact served bytes.
	waitFor(t, "catalogue synced during serve", func() bool {
		data, err := os.ReadFile(filepath.Join(stateDir, paths.CatalogueFileName))
		return err == nil && bytes.Equal(data, envV3)
	})
	// A later heartbeat reports catalogue_version 3 from the holder.
	waitFor(t, "heartbeat reporting synced version", func() bool {
		for _, body := range fx.heartbeatBodies() {
			if strings.Contains(string(body), `"catalogue_version":3`) {
				return true
			}
		}
		return false
	})
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve exit = %d, want 0 on clean shutdown", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop after cancellation")
	}
	if !strings.Contains(stderr.String(), "heartbeat and catalogue sync") {
		t.Errorf("stderr lacks sync startup line: %q", stderr.String())
	}
	if events := readAuditEvents(t, filepath.Join(stateDir, paths.AuditLogFileName)); len(events) != 0 {
		t.Errorf("audit events = %d, want 0 (successful heartbeat + sync)", len(events))
	}
}
