package trustanchor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

type keypair struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   string
}

func newKey(t *testing.T) keypair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{priv: priv, pub: pub, id: RawKeyID(pub)}
}

type entrySpec struct {
	key         keypair
	cert        *x509.Certificate // ca entries
	status      string
	notBefore   time.Time
	notAfter    time.Time
	retireAfter *time.Time
	keyID       string // override (wrong-id tests)
}

func (s entrySpec) keyIDValue() string {
	if s.keyID != "" {
		return s.keyID
	}
	if s.cert != nil {
		return DERKeyID(s.cert)
	}
	return s.key.id
}

func bundlePayloadBytes(t *testing.T, role string, version uint64, issued, expires time.Time, entries []entrySpec) []byte {
	t.Helper()
	keys := []map[string]any{}
	for _, e := range entries {
		m := map[string]any{
			"key_id":     e.keyIDValue(),
			"not_before": e.notBefore.UTC().Format(time.RFC3339),
			"not_after":  e.notAfter.UTC().Format(time.RFC3339),
			"status":     e.status,
		}
		if e.cert != nil {
			m["certificate_pem"] = pemEncodeCert(e.cert)
		} else {
			m["public_key"] = base64.StdEncoding.EncodeToString(e.key.pub)
		}
		if e.retireAfter != nil {
			m["retire_after"] = e.retireAfter.UTC().Format(time.RFC3339)
		}
		keys = append(keys, m)
	}
	payload := map[string]any{
		"protocol_version": "1",
		"role":             role,
		"bundle_version":   version,
		"issued_at":        issued.UTC().Format(time.RFC3339),
		"expires_at":       expires.UTC().Format(time.RFC3339),
		"keys":             keys,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func signEnvelope(t *testing.T, payload []byte, signer keypair, signerKeyIDOverride string) []byte {
	t.Helper()
	kid := signer.id
	if signerKeyIDOverride != "" {
		kid = signerKeyIDOverride
	}
	sig := ed25519.Sign(signer.priv, pae(BundlePayloadType, payload))
	env := map[string]any{
		"payloadType": BundlePayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{
			{"keyid": kid, "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func pemEncodeCert(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func activeEntry(k keypair) entrySpec {
	return entrySpec{key: k, status: "active", notBefore: testNow.Add(-time.Hour), notAfter: testNow.Add(365 * 24 * time.Hour)}
}

func retiringEntry(k keypair, issued time.Time) entrySpec {
	ra := issued.Add(30 * 24 * time.Hour)
	return entrySpec{key: k, status: "retiring", notBefore: testNow.Add(-time.Hour), notAfter: testNow.Add(365 * 24 * time.Hour), retireAfter: &ra}
}

func rotationEnvelope(t *testing.T, role string, version uint64, issued time.Time, entries []entrySpec, signer keypair) []byte {
	t.Helper()
	payload := bundlePayloadBytes(t, role, version, issued, issued.Add(180*24*time.Hour), entries)
	return signEnvelope(t, payload, signer, "")
}

func newStore(t *testing.T) Store {
	t.Helper()
	return Store{StateDir: t.TempDir()}
}

func bootstrapOf(k keypair) EffectiveSet {
	return NewEffectiveSet([]Entry{{KeyID: k.id, PublicKey: k.pub}})
}

func expectCode(t *testing.T, rej *Rejection, code string) {
	t.Helper()
	if rej == nil {
		t.Fatalf("accepted, want rejection %s", code)
	}
	if rej.Code != code {
		t.Fatalf("rejection code = %s, want %s (msg %s)", rej.Code, code, rej.Msg)
	}
}

func TestAcceptFirstBundleAndEffectiveSet(t *testing.T) {
	store := newStore(t)
	k1, k2 := newKey(t), newKey(t)
	env := rotationEnvelope(t, RoleCatalogue, 1, testNow, []entrySpec{activeEntry(k2), retiringEntry(k1, testNow)}, k1)
	res, rej := store.Accept(RoleCatalogue, env, bootstrapOf(k1), testNow)
	if rej != nil {
		t.Fatalf("rejected: %v", rej)
	}
	if !res.Accepted || res.BundleVersion != 1 || res.SignerKeyID != k1.id {
		t.Fatalf("result = %+v", res)
	}
	set, err := store.Effective(RoleCatalogue, bootstrapOf(k1))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Lookup(k2.id); !ok {
		t.Fatal("successor missing from effective set")
	}
	if _, ok := set.Lookup(k1.id); !ok {
		t.Fatal("retiring predecessor missing during overlap")
	}
	data, err := os.ReadFile(filepath.Join(store.TrustDir(), BundleFileName(RoleCatalogue)))
	if err != nil || !bytes.Equal(data, env) {
		t.Fatalf("bundle file = %q err %v", data, err)
	}
	if v := store.BundleVersion(RoleCatalogue); v != 1 {
		t.Fatalf("version = %d, want 1", v)
	}
}

func TestIdempotentAndRollbackVersions(t *testing.T) {
	store := newStore(t)
	k1, k2 := newKey(t), newKey(t)
	// Overlap bundle: predecessor k1 stays trusted as
	// retiring, so signer checks keep passing by design.
	env := rotationEnvelope(t, RoleOperator, 3, testNow, []entrySpec{activeEntry(k2), retiringEntry(k1, testNow)}, k1)
	if _, rej := store.Accept(RoleOperator, env, bootstrapOf(k1), testNow); rej != nil {
		t.Fatalf("first accept rejected: %v", rej)
	}
	res, rej := store.Accept(RoleOperator, env, bootstrapOf(k1), testNow)
	if rej != nil || !res.Idempotent {
		t.Fatalf("re-fetch = %+v rej %v, want idempotent", res, rej)
	}
	older := rotationEnvelope(t, RoleOperator, 2, testNow, []entrySpec{activeEntry(k2), retiringEntry(k1, testNow)}, k1)
	_, rej = store.Accept(RoleOperator, older, bootstrapOf(k1), testNow)
	expectCode(t, rej, "trust_anchor_revoked")
	// Equal version, different bytes (issued_at differs).
	other := rotationEnvelope(t, RoleOperator, 3, testNow.Add(time.Minute), []entrySpec{activeEntry(k2), retiringEntry(k1, testNow.Add(time.Minute))}, k1)
	_, rej = store.Accept(RoleOperator, other, bootstrapOf(k1), testNow.Add(time.Minute))
	expectCode(t, rej, "trust_anchor_revoked")
}

func TestSignerRules(t *testing.T) {
	k1, k2, kx := newKey(t), newKey(t), newKey(t)
	entries := []entrySpec{activeEntry(k2), retiringEntry(k1, testNow)}
	cases := []struct {
		name   string
		signer keypair
		code   string
	}{
		{"self-signed by successor", k2, "catalogue_unknown_key"},
		{"unknown signer", kx, "catalogue_unknown_key"},
	}
	for _, tc := range cases {
		store := newStore(t)
		env := rotationEnvelope(t, RoleCatalogue, 1, testNow, entries, tc.signer)
		_, rej := store.Accept(RoleCatalogue, env, bootstrapOf(k1), testNow)
		expectCode(t, rej, tc.code)
		// Previous (bootstrap) set still in force.
		set, err := store.Effective(RoleCatalogue, bootstrapOf(k1))
		if err != nil {
			t.Fatalf("%s: effective error after rejection: %v", tc.name, err)
		}
		if _, ok := set.Lookup(k1.id); !ok {
			t.Fatalf("%s: effective set changed after rejection", tc.name)
		}
	}
	// Corrupted signature bytes: valid signer id, wrong sig.
	store := newStore(t)
	env := rotationEnvelope(t, RoleCatalogue, 1, testNow, entries, k1)
	var decoded map[string]any
	if err := json.Unmarshal(env, &decoded); err != nil {
		t.Fatal(err)
	}
	sigs := decoded["signatures"].([]any)
	sigs[0].(map[string]any)["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	bad, _ := json.Marshal(decoded)
	_, rej := store.Accept(RoleCatalogue, bad, bootstrapOf(k1), testNow)
	expectCode(t, rej, "catalogue_signature_invalid")
}

func TestStructuralRejections(t *testing.T) {
	k1, k2, k3 := newKey(t), newKey(t), newKey(t)
	longWindow := entrySpec{key: k2, status: "active", notBefore: testNow.Add(-time.Hour), notAfter: testNow.Add(3 * 365 * 24 * time.Hour)}
	dup := entrySpec{key: k2, status: "active", notBefore: testNow.Add(-time.Hour), notAfter: testNow.Add(365 * 24 * time.Hour)}
	cases := []struct {
		name    string
		entries []entrySpec
		role    string
	}{
		{"three keys", []entrySpec{activeEntry(k2), retiringEntry(k1, testNow), activeEntry(k3)}, RoleJobSigning},
		{"zero active", []entrySpec{retiringEntry(k2, testNow)}, RoleJobSigning},
		{"duplicate key_id", []entrySpec{dup, retiringEntry(k2, testNow)}, RoleJobSigning},
		{"window over two years", []entrySpec{longWindow}, RoleJobSigning},
	}
	for _, tc := range cases {
		store := newStore(t)
		env := rotationEnvelope(t, tc.role, 1, testNow, tc.entries, k1)
		_, rej := store.Accept(tc.role, env, bootstrapOf(k1), testNow)
		expectCode(t, rej, "job_invalid")
	}
	// Wrong role in payload for the stream.
	store := newStore(t)
	env := rotationEnvelope(t, RoleCatalogue, 1, testNow, []entrySpec{activeEntry(k2)}, k1)
	_, rej := store.Accept(RoleOperator, env, bootstrapOf(k1), testNow)
	expectCode(t, rej, "operator_authorisation_invalid")
	// key_id not matching material.
	store = newStore(t)
	badID := activeEntry(k2)
	badID.keyID = k3.id
	env = rotationEnvelope(t, RoleJobSigning, 1, testNow, []entrySpec{badID}, k1)
	_, rej = store.Accept(RoleJobSigning, env, bootstrapOf(k1), testNow)
	expectCode(t, rej, "job_invalid")
}

func TestTemporalRejections(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	// issued_at more than 300s in the future.
	store := newStore(t)
	env := rotationEnvelope(t, RoleUpdate, 1, testNow.Add(time.Hour), []entrySpec{activeEntry(k2)}, k1)
	_, rej := store.Accept(RoleUpdate, env, bootstrapOf(k1), testNow)
	expectCode(t, rej, "update_invalid")
	// Expired bundle (expires_at in the past; issued 200d ago,
	// expiry 180d cap keeps payload valid structurally).
	store = newStore(t)
	payload := bundlePayloadBytes(t, RoleUpdate, 1, testNow.Add(-200*24*time.Hour), testNow.Add(-20*24*time.Hour), []entrySpec{activeEntry(k2)})
	env = signEnvelope(t, payload, k1, "")
	_, rej = store.Accept(RoleUpdate, env, bootstrapOf(k1), testNow)
	expectCode(t, rej, "update_invalid")
}

func TestNoFirstAnchorForUpdate(t *testing.T) {
	store := newStore(t)
	k1, k2 := newKey(t), newKey(t)
	env := rotationEnvelope(t, RoleUpdate, 1, testNow, []entrySpec{activeEntry(k2)}, k1)
	_, rej := store.Accept(RoleUpdate, env, NewEffectiveSet(nil), testNow)
	expectCode(t, rej, "update_invalid")
	if _, err := os.Stat(filepath.Join(store.TrustDir(), BundleFileName(RoleUpdate))); !os.IsNotExist(err) {
		t.Fatal("bundle file created without bootstrap anchor")
	}
}

func TestRemovalWindowsAndResurrection(t *testing.T) {
	store := newStore(t)
	k1, k2 := newKey(t), newKey(t)
	boot := bootstrapOf(k1)
	// v1: k2 active, k1 retiring (retire_after = issued+30d).
	env1 := rotationEnvelope(t, RoleOperator, 1, testNow, []entrySpec{activeEntry(k2), retiringEntry(k1, testNow)}, k1)
	if _, rej := store.Accept(RoleOperator, env1, boot, testNow); rej != nil {
		t.Fatalf("v1 rejected: %v", rej)
	}
	// Removal before retire_after (day 10) rejected.
	envEarly := rotationEnvelope(t, RoleOperator, 2, testNow.Add(10*24*time.Hour), []entrySpec{activeEntry(k2)}, k2)
	_, rej := store.Accept(RoleOperator, envEarly, boot, testNow.Add(10*24*time.Hour))
	expectCode(t, rej, "trust_anchor_revoked")
	// Overlap past 90 days still listing k1 (with the exact
	// retire_after for this bundle's issued_at, isolating
	// the staleness rule) rejected stale.
	envStale := rotationEnvelope(t, RoleOperator, 2, testNow.Add(91*24*time.Hour), []entrySpec{activeEntry(k2), retiringEntry(k1, testNow.Add(91*24*time.Hour))}, k2)
	_, rej = store.Accept(RoleOperator, envStale, boot, testNow.Add(91*24*time.Hour))
	expectCode(t, rej, "trust_anchor_revoked")
	// Removal at day 31 accepted; k1 recorded removed.
	env2 := rotationEnvelope(t, RoleOperator, 2, testNow.Add(31*24*time.Hour), []entrySpec{activeEntry(k2)}, k2)
	res, rej := store.Accept(RoleOperator, env2, boot, testNow.Add(31*24*time.Hour))
	if rej != nil || !res.Accepted {
		t.Fatalf("removal rejected: %v res %+v", rej, res)
	}
	// Resurrection of k1 in v3 rejected.
	env3 := rotationEnvelope(t, RoleOperator, 3, testNow.Add(32*24*time.Hour), []entrySpec{activeEntry(k2), retiringEntry(k1, testNow.Add(32*24*time.Hour))}, k2)
	_, rej = store.Accept(RoleOperator, env3, boot, testNow.Add(32*24*time.Hour))
	expectCode(t, rej, "trust_anchor_revoked")
	// Artefact signed by removed k1: signer no longer usable.
	set, err := store.Effective(RoleOperator, boot)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.UsableSigner(k1.id, testNow.Add(32*24*time.Hour)); ok {
		t.Fatal("removed key still usable")
	}
}

func TestRetireAfterExactness(t *testing.T) {
	store := newStore(t)
	k1, k2 := newKey(t), newKey(t)
	wrong := retiringEntry(k1, testNow)
	ra := testNow.Add(29 * 24 * time.Hour)
	wrong.retireAfter = &ra
	env := rotationEnvelope(t, RoleOperator, 1, testNow, []entrySpec{activeEntry(k2), wrong}, k1)
	_, rej := store.Accept(RoleOperator, env, bootstrapOf(k1), testNow)
	expectCode(t, rej, "trust_anchor_revoked")
}

func TestCatalogueStandbySignerAndDrop(t *testing.T) {
	store := newStore(t)
	k1, k2, k3 := newKey(t), newKey(t), newKey(t)
	boot := NewEffectiveSet([]Entry{
		{KeyID: k1.id, PublicKey: k1.pub},
		{KeyID: k3.id, PublicKey: k3.pub},
	})
	// Bundle signed by standby k3 (trusted bootstrap key).
	env := rotationEnvelope(t, RoleCatalogue, 1, testNow, []entrySpec{activeEntry(k2), retiringEntry(k3, testNow)}, k3)
	if _, rej := store.Accept(RoleCatalogue, env, boot, testNow); rej != nil {
		t.Fatalf("standby-signed bundle rejected: %v", rej)
	}
	set, err := store.Effective(RoleCatalogue, boot)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Lookup(k1.id); ok {
		t.Fatal("unlisted standby key survived acceptance")
	}
	if _, ok := set.Lookup(k3.id); !ok {
		t.Fatal("retiring signer dropped during overlap")
	}
}

func TestOperatorFreshnessBound(t *testing.T) {
	store := newStore(t)
	k1, k2 := newKey(t), newKey(t)
	if accepted, stale := store.OperatorFreshnessBound(testNow); accepted || stale {
		t.Fatal("bootstrap-only must have no freshness bound")
	}
	env := rotationEnvelope(t, RoleOperator, 1, testNow, []entrySpec{activeEntry(k2)}, k1)
	if _, rej := store.Accept(RoleOperator, env, bootstrapOf(k1), testNow); rej != nil {
		t.Fatal(rej)
	}
	if _, stale := store.OperatorFreshnessBound(testNow.Add(29 * 24 * time.Hour)); stale {
		t.Fatal("stale at day 29")
	}
	accepted, stale := store.OperatorFreshnessBound(testNow.Add(30 * 24 * time.Hour))
	if !accepted || !stale {
		t.Fatalf("day 30: accepted=%v stale=%v, want true/true", accepted, stale)
	}
}

func makeCA(t *testing.T, cn string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv
}

func TestCABundleRotation(t *testing.T) {
	ca1, ca1Priv := makeCA(t, "root-one")
	ca2, _ := makeCA(t, "root-two")
	store := newStore(t)
	boot := CABundleBootstrap([]*x509.Certificate{ca1})
	signer := keypair{priv: ca1Priv, pub: ca1.PublicKey.(ed25519.PublicKey), id: DERKeyID(ca1)}
	entries := []entrySpec{
		{cert: ca2, status: "active", notBefore: testNow.Add(-time.Hour), notAfter: testNow.Add(365 * 24 * time.Hour)},
		{cert: ca1, status: "retiring", notBefore: testNow.Add(-time.Hour), notAfter: testNow.Add(365 * 24 * time.Hour), retireAfter: func() *time.Time { r := testNow.Add(30 * 24 * time.Hour); return &r }()},
	}
	env := rotationEnvelope(t, RoleCA, 1, testNow, entries, signer)
	res, rej := store.Accept(RoleCA, env, boot, testNow)
	if rej != nil || !res.Accepted {
		t.Fatalf("ca bundle rejected: %v res %+v", rej, res)
	}
	pool, accepted, err := store.EffectiveCA([]*x509.Certificate{ca1})
	if err != nil || !accepted || len(pool) != 2 {
		t.Fatalf("pool accepted=%v len=%d err=%v", accepted, len(pool), err)
	}
	// Non-Ed25519 CA certificate entry rejected structurally:
	// covered by decode (certificate_pem branch requires
	// Ed25519); exercise via a second store with a tampered
	// key_id instead (DER mismatch).
	store2 := newStore(t)
	bad := entries[0]
	bad.keyID = DERKeyID(ca1)
	env2 := rotationEnvelope(t, RoleCA, 1, testNow, []entrySpec{bad}, signer)
	_, rej = store2.Accept(RoleCA, env2, boot, testNow)
	expectCode(t, rej, "server_untrusted")
}

func TestCorruptStateAndBundleFailClosed(t *testing.T) {
	store := newStore(t)
	k1, k2 := newKey(t), newKey(t)
	env := rotationEnvelope(t, RoleCatalogue, 1, testNow, []entrySpec{activeEntry(k2)}, k1)
	if _, rej := store.Accept(RoleCatalogue, env, bootstrapOf(k1), testNow); rej != nil {
		t.Fatal(rej)
	}
	// Tamper bundle file: hash mismatch must fail closed.
	path := filepath.Join(store.TrustDir(), BundleFileName(RoleCatalogue))
	data, _ := os.ReadFile(path)
	data[0] = ' '
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Effective(RoleCatalogue, bootstrapOf(k1)); err == nil {
		t.Fatal("tampered bundle accepted by Effective")
	}
	// Corrupt state.json.
	store2 := newStore(t)
	if err := os.MkdirAll(store2.TrustDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store2.TrustDir(), StateFileName), []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store2.Effective(RoleCatalogue, bootstrapOf(k1)); err == nil {
		t.Fatal("corrupt state accepted by Effective")
	}
	_, rej := store2.Accept(RoleCatalogue, env, bootstrapOf(k1), testNow)
	expectCode(t, rej, "catalogue_unknown_key")
}
