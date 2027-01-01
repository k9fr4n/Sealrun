package enrol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// Issue #45 amendment F/C: first-seen creation at enrolment
// and fresh-key re-enrolment keeping the same machine_id.
func TestEnrolFreshKeyReenrolAndFirstSeen(t *testing.T) {
	fx := newFixture(t)
	stateDir := t.TempDir()
	run := func(mutate func(*Options)) Result {
		opts := baseOptions(stateDir)
		opts.Config.Server.URL = fx.url()
		opts.Config.Server.CAFingerprint = fx.fingerprint()
		opts.Config.Polling.RequestTimeoutSeconds = 5
		opts.StateDir = stateDir
		opts.Config.Paths.StateDir = stateDir
		if mutate != nil {
			mutate(&opts)
		}
		return Run(context.Background(), opts)
	}
	res := run(nil)
	if res.Status != "enrolled" {
		t.Fatalf("first enrol = %+v, want enrolled", res)
	}
	id1, err := identity.Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	// First-seen marker + initial revocation state created
	// at enrolment (amendment C).
	for _, name := range []string{paths.RevocationFirstSeenFileName, paths.RevocationStateFileName} {
		if _, err := os.Stat(filepath.Join(stateDir, name)); err != nil {
			t.Fatalf("after enrolment, %s missing: %v", name, err)
		}
	}
	// Plain force-reenrol reuses the key (merged behaviour).
	res = run(func(o *Options) {
		o.ForceReenrol = true
		o.TokenReader = strings.NewReader(testToken)
	})
	if res.Status != "enrolled" {
		t.Fatalf("force reenrol = %+v", res)
	}
	id2, err := identity.Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if id2.Fingerprint != id1.Fingerprint {
		t.Fatalf("plain force-reenrol changed the key, want reuse")
	}
	// Fresh-key re-enrolment: fresh key, same machine_id.
	res = run(func(o *Options) {
		o.ForceReenrol = true
		o.FreshIdentityKey = true
		o.TokenReader = strings.NewReader(testToken)
	})
	if res.Status != "enrolled" {
		t.Fatalf("fresh-key reenrol = %+v", res)
	}
	id3, err := identity.Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if id3.MachineID != id1.MachineID {
		t.Fatalf("machine_id changed: %q want %q", id3.MachineID, id1.MachineID)
	}
	if id3.Fingerprint == id1.Fingerprint {
		t.Fatalf("fresh-key reenrol reused the old key")
	}
	if res.Fingerprint != id3.Fingerprint {
		t.Fatalf("result fingerprint = %q, want %q", res.Fingerprint, id3.Fingerprint)
	}
	// The enrolment client certificate binds the fresh key.
	certPEM, err := os.ReadFile(filepath.Join(paths.EnrolmentDir(stateDir), "client.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("client.crt does not decode")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	certPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(certPub, id3.PublicKey) {
		t.Fatalf("enrolment certificate does not bind the fresh key")
	}
	// ActiveCertificate (generation or legacy) resolves.
	active, machineID, err := identity.ActiveCertificate(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if machineID != id1.MachineID {
		t.Fatalf("active machine_id = %q", machineID)
	}
	if active.PublicKey == nil {
		t.Fatal("active certificate has no public key")
	}
}
