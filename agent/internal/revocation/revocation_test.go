package revocation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

var testNow = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

type fakeAudit struct {
	mu            sync.Mutex
	events        []audit.Event
	failWrites    bool
	writeAttempts int
}

func (f *fakeAudit) Write(ev audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writeAttempts++
	if f.failWrites {
		return errors.New("audit unavailable (test)")
	}
	f.events = append(f.events, ev)
	return nil
}

func (f *fakeAudit) snapshot() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]audit.Event(nil), f.events...)
}

func (f *fakeAudit) count(event string) int {
	n := 0
	for _, ev := range f.snapshot() {
		if ev.Event == event {
			n++
		}
	}
	return n
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func testKey(t *testing.T, seed string) ed25519.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	return ed25519.NewKeyFromSeed(s[:])
}

func rawKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

type lookupEntry struct {
	pub  ed25519.PublicKey
	role string
}

type testEnv struct {
	t         *testing.T
	stateDir  string
	configDir string
	now       time.Time
	audit     *fakeAudit
	stderr    *syncBuffer
	lookup    map[string]lookupEntry
	ownSerial string
	ownMID    string
	terminal  int
	caPriv    ed25519.PrivateKey
	caCert    *x509.Certificate
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	caPriv := testKey(t, "test-ca")
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pubOf(caPriv), caPriv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{
		t: t, stateDir: t.TempDir(), configDir: t.TempDir(),
		now: testNow, audit: &fakeAudit{}, stderr: &syncBuffer{},
		lookup: map[string]lookupEntry{}, caPriv: caPriv, caCert: cert,
	}
	return e
}

func (e *testEnv) nowFn() time.Time { return e.now }

func (e *testEnv) addKey(role string, priv ed25519.PrivateKey) string {
	id := rawKeyID(pubOf(priv))
	e.lookup[id] = lookupEntry{pub: pubOf(priv), role: role}
	return id
}

func (e *testEnv) caKeyID() string {
	sum := sha256.Sum256(e.caCert.Raw)
	return hex.EncodeToString(sum[:])
}

func (e *testEnv) addCA() string {
	id := e.caKeyID()
	e.lookup[id] = lookupEntry{pub: pubOf(e.caPriv), role: verify.RoleCA}
	return id
}

func (e *testEnv) lookupFn(keyID string) (ed25519.PublicKey, string, bool) {
	le, ok := e.lookup[keyID]
	if !ok {
		return nil, "", false
	}
	return le.pub, le.role, true
}

func (e *testEnv) newStore() *Store {
	e.t.Helper()
	st := NewStore(Config{
		StateDir:  e.stateDir,
		ConfigDir: e.configDir,
		Audit:     e.audit,
		Stderr:    e.stderr,
		Now:       e.nowFn,
		Lookup:    e.lookupFn,
		OwnCert: func() (string, string, bool) {
			if e.ownSerial == "" {
				return "", "", false
			}
			return e.ownSerial, e.ownMID, true
		},
		OnTerminal: func() { e.terminal++ },
	})
	if err := st.LoadOrCreate(); err != nil {
		e.t.Fatalf("LoadOrCreate: %v", err)
	}
	return st
}

func entryMap(keyID, serial, machine, reason, at string) map[string]any {
	return map[string]any{
		"key_id": keyID, "certificate_serial": serial, "machine_id": machine,
		"reason": reason, "revoked_at": at,
	}
}

func (e *testEnv) signList(t *testing.T, role string, signerPriv ed25519.PrivateKey, signerID string, version uint64, issued, next time.Time, entries []map[string]any) []byte {
	t.Helper()
	if entries == nil {
		entries = []map[string]any{}
	}
	payloadObj := map[string]any{
		"format_version": 1,
		"root_role":      role,
		"signer_key_id":  signerID,
		"list_version":   version,
		"issued_at":      issued.UTC().Format("2006-01-02T15:04:05Z"),
		"next_update":    next.UTC().Format("2006-01-02T15:04:05Z"),
		"entries":        entries,
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(signerPriv, verify.PAE(verify.PayloadType, payload))
	env := map[string]any{
		"payloadType": verify.PayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]any{{"keyid": signerID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (e *testEnv) issued() time.Time { return testNow.Add(-2 * time.Hour) }
func (e *testEnv) next() time.Time   { return testNow.Add(22 * time.Hour) }

func readState(t *testing.T, e *testEnv) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.stateDir, "revocation-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAcceptFiveRolesPersistRestart(t *testing.T) {
	e := newTestEnv(t)
	catPriv := testKey(t, "cat")
	jobPriv := testKey(t, "job")
	opPriv := testKey(t, "op")
	updPriv := testKey(t, "upd")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	jobID := e.addKey(verify.RoleJobSigning, jobPriv)
	opID := e.addKey(verify.RoleOperator, opPriv)
	updID := e.addKey(verify.RoleUpdate, updPriv)
	caID := e.addCA()
	revokedCat := strings.Repeat("b", 64)

	st := e.newStore()
	bundle := [][]byte{
		e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), []map[string]any{
			entryMap(revokedCat, "", "", "key_compromise", "2026-12-29T09:00:00Z"),
		}),
		e.signList(t, verify.RoleJobSigning, jobPriv, jobID, 1, e.issued(), e.next(), nil),
		e.signList(t, verify.RoleOperator, opPriv, opID, 1, e.issued(), e.next(), nil),
		e.signList(t, verify.RoleUpdate, updPriv, updID, 1, e.issued(), e.next(), nil),
		e.signList(t, verify.RoleCA, e.caPriv, caID, 1, e.issued(), e.next(), []map[string]any{
			entryMap("", "ab12", "", "superseded", "2026-12-29T09:00:00Z"),
		}),
	}
	outcomes := st.AcceptBundle(bundle)
	for i, oc := range outcomes {
		if !oc.Accepted || oc.Code != "" {
			t.Fatalf("envelope %d outcome %+v, want accepted", i, oc)
		}
	}
	if !st.IsKeyRevoked(verify.RoleCatalogue, revokedCat) {
		t.Fatalf("catalogue revocation not enforced")
	}
	if !st.IsServerCertRevoked("ab12") {
		t.Fatalf("server serial revocation not enforced")
	}
	if !st.SensitiveAllowed([]string{verify.RoleCatalogue, verify.RoleCA}, testNow) {
		t.Fatalf("sensitive should be allowed with fresh lists")
	}
	// Restart with an empty lookup: recorded signer keys must
	// re-verify persisted envelopes (signer rotation survival).
	e.lookup = map[string]lookupEntry{}
	st2 := e.newStore()
	if !st2.IsKeyRevoked(verify.RoleCatalogue, revokedCat) {
		t.Fatalf("revocation lost across restart")
	}
	if !st2.IsServerCertRevoked("ab12") {
		t.Fatalf("server serial revocation lost across restart")
	}
	if v := st2.Versions()[verify.RoleCatalogue]; v != 1 {
		t.Fatalf("restarted catalogue version = %d, want 1", v)
	}
}

func TestAcceptanceNegatives(t *testing.T) {
	e := newTestEnv(t)
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	opPriv := testKey(t, "op")
	opID := e.addKey(verify.RoleOperator, opPriv)
	revoked := strings.Repeat("b", 64)
	st := e.newStore()
	good := e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), []map[string]any{
		entryMap(revoked, "", "", "key_compromise", "2026-12-29T09:00:00Z"),
	})
	if oc := st.AcceptBundle([][]byte{good}); !oc[0].Accepted {
		t.Fatalf("good list rejected: %+v", oc[0])
	}
	before := readState(t, e)
	at := "2026-12-29T09:00:00Z"
	cases := []struct {
		name string
		env  []byte
	}{
		{"cross-role", e.signList(t, verify.RoleOperator, catPriv, catID, 2, e.issued(), e.next(), nil)},
		{"unknown signer", e.signList(t, verify.RoleCatalogue, testKey(t, "unknown"), rawKeyID(pubOf(testKey(t, "unknown"))), 2, e.issued(), e.next(), nil)},
		{"signer naming entry", e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.next(), []map[string]any{entryMap(catID, "", "", "unspecified", at)})},
		{"duplicate entries", e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.next(), []map[string]any{entryMap(revoked, "", "", "unspecified", at), entryMap(revoked, "", "", "key_compromise", at)})},
		{"unsorted entries", e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.next(), []map[string]any{entryMap(strings.Repeat("c", 64), "", "", "unspecified", at), entryMap(revoked, "", "", "unspecified", at)})},
		{"window over 24h", e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.issued().Add(25*time.Hour), nil)},
		{"issued future", e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, testNow.Add(time.Hour), testNow.Add(2*time.Hour), nil)},
		{"wrong payloadType", func() []byte {
			raw := e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.next(), nil)
			return bytes.Replace(raw, []byte("revocations"), []byte("catalogueXX"), 1)
		}()},
	}
	_ = opID
	_ = opPriv
	for _, tc := range cases {
		outcomes := st.AcceptBundle([][]byte{tc.env})
		if outcomes[0].Accepted || outcomes[0].Code != rejection.CodeTrustStoreInvalid {
			t.Errorf("%s: outcome %+v, want trust_store_invalid rejection", tc.name, outcomes[0])
		}
		if after := readState(t, e); !bytes.Equal(before, after) {
			t.Errorf("%s: state bytes changed after rejection", tc.name)
		}
	}
	// Tampered payload: sign payload A, present payload B base64.
	tampered := func() []byte {
		goodEnv := e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.next(), nil)
		var m map[string]any
		if err := json.Unmarshal(goodEnv, &m); err != nil {
			t.Fatal(err)
		}
		other := e.signList(t, verify.RoleCatalogue, catPriv, catID, 3, e.issued(), e.next(), nil)
		var m2 map[string]any
		if err := json.Unmarshal(other, &m2); err != nil {
			t.Fatal(err)
		}
		m["payload"] = m2["payload"]
		raw, _ := json.Marshal(m)
		return raw
	}()
	if oc := st.AcceptBundle([][]byte{tampered}); oc[0].Accepted || oc[0].Code != rejection.CodeTrustStoreInvalid {
		t.Errorf("tampered: outcome %+v, want rejection", oc[0])
	}
}

func TestSignerAlreadyRevokedRejected(t *testing.T) {
	e := newTestEnv(t)
	keyA := testKey(t, "op-a")
	keyB := testKey(t, "op-b")
	idA := e.addKey(verify.RoleOperator, keyA)
	idB := e.addKey(verify.RoleOperator, keyB)
	st := e.newStore()
	at := "2026-12-29T09:00:00Z"
	// B revokes A.
	oc := st.AcceptBundle([][]byte{
		e.signList(t, verify.RoleOperator, keyB, idB, 1, e.issued(), e.next(), []map[string]any{entryMap(idA, "", "", "key_compromise", at)}),
	})
	if !oc[0].Accepted {
		t.Fatalf("revoking list rejected: %+v", oc[0])
	}
	// A (now revoked) tries to publish v2.
	oc = st.AcceptBundle([][]byte{
		e.signList(t, verify.RoleOperator, keyA, idA, 2, e.issued(), e.next(), nil),
	})
	if oc[0].Accepted || oc[0].Code != rejection.CodeTrustStoreInvalid {
		t.Fatalf("revoked-signer list outcome %+v, want rejection", oc[0])
	}
}

func TestDuplicateRoleBothRejectedSiblingsApply(t *testing.T) {
	e := newTestEnv(t)
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	opPriv := testKey(t, "op")
	opID := e.addKey(verify.RoleOperator, opPriv)
	st := e.newStore()
	outcomes := st.AcceptBundle([][]byte{
		e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), nil),
		e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.next(), nil),
		e.signList(t, verify.RoleOperator, opPriv, opID, 1, e.issued(), e.next(), nil),
	})
	if outcomes[0].Accepted || outcomes[1].Accepted {
		t.Fatalf("duplicate-role outcomes %+v, want both rejected", outcomes)
	}
	if !outcomes[2].Accepted {
		t.Fatalf("sibling outcome %+v, want accepted", outcomes[2])
	}
	if v := st.Versions()[verify.RoleCatalogue]; v != 0 {
		t.Fatalf("catalogue version = %d, want 0 (neither applied)", v)
	}
}

func TestAntiRollback(t *testing.T) {
	e := newTestEnv(t)
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	st := e.newStore()
	v2 := e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.next(), nil)
	if oc := st.AcceptBundle([][]byte{v2}); !oc[0].Accepted {
		t.Fatalf("v2 rejected")
	}
	before := readState(t, e)
	// Lower version.
	lower := e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), nil)
	if oc := st.AcceptBundle([][]byte{lower}); oc[0].Accepted {
		t.Fatalf("lower version accepted")
	}
	// Equal version different payload (different next_update).
	diffNext := e.signList(t, verify.RoleCatalogue, catPriv, catID, 2, e.issued(), e.next().Add(time.Hour), nil)
	if oc := st.AcceptBundle([][]byte{diffNext}); oc[0].Accepted {
		t.Fatalf("equal version different hash accepted")
	}
	if after := readState(t, e); !bytes.Equal(before, after) {
		t.Fatalf("state changed after rollback rejections")
	}
	// Equal version same hash idempotent.
	if oc := st.AcceptBundle([][]byte{v2}); !oc[0].Accepted || !oc[0].Idempotent {
		t.Fatalf("idempotent redelivery outcome %+v", oc[0])
	}
	if after := readState(t, e); !bytes.Equal(before, after) {
		t.Fatalf("state rewritten on idempotent redelivery")
	}
	// Newer but already-past next_update: accepted, not fresh.
	staleNext := testNow.Add(-time.Hour)
	v3 := e.signList(t, verify.RoleCatalogue, catPriv, catID, 3, staleNext.Add(-time.Hour), staleNext, nil)
	if oc := st.AcceptBundle([][]byte{v3}); !oc[0].Accepted {
		t.Fatalf("newer past-next list rejected: %+v", oc[0])
	}
	if st.SensitiveAllowed([]string{verify.RoleCatalogue}, testNow) {
		t.Fatalf("past next_update restored freshness")
	}
}

func TestStalenessBoundaries(t *testing.T) {
	e := newTestEnv(t)
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	st := e.newStore()
	// Never fetched: sensitive blocked, read-only inside grace.
	if st.SensitiveAllowed([]string{verify.RoleCatalogue}, testNow) {
		t.Fatalf("never-fetched sensitive allowed")
	}
	if !st.ReadOnlyAllowed([]string{verify.RoleCatalogue}, testNow) {
		t.Fatalf("never-fetched read-only should be inside first_seen+7d grace")
	}
	firstSeen := st.snapshot().firstSeen
	if st.ReadOnlyAllowed([]string{verify.RoleCatalogue}, firstSeen.Add(7*24*time.Hour).Add(time.Second)) {
		t.Fatalf("never-fetched read-only allowed past grace")
	}
	if !st.ReadOnlyAllowed([]string{verify.RoleCatalogue}, firstSeen.Add(7*24*time.Hour)) {
		t.Fatalf("never-fetched read-only refused at exact grace deadline")
	}
	next := testNow.Add(2 * time.Hour)
	v1 := e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, testNow.Add(-time.Hour), next, nil)
	if oc := st.AcceptBundle([][]byte{v1}); !oc[0].Accepted {
		t.Fatalf("v1 rejected")
	}
	if !st.SensitiveAllowed([]string{verify.RoleCatalogue}, next) {
		t.Fatalf("sensitive refused at next_update")
	}
	if st.SensitiveAllowed([]string{verify.RoleCatalogue}, next.Add(time.Second)) {
		t.Fatalf("sensitive allowed 1s past next_update")
	}
	graceEnd := next.Add(7 * 24 * time.Hour)
	if !st.ReadOnlyAllowed([]string{verify.RoleCatalogue}, graceEnd) {
		t.Fatalf("read-only refused at grace deadline")
	}
	if st.ReadOnlyAllowed([]string{verify.RoleCatalogue}, graceEnd.Add(time.Second)) {
		t.Fatalf("read-only allowed 1s past grace")
	}
	// Stale update role blocks updates only (CheckUpdateKey).
	updPriv := testKey(t, "upd")
	updID := e.addKey(verify.RoleUpdate, updPriv)
	_ = updID
	d := st.CheckUpdateKey(updID, testNow)
	if d.Revoked || !d.Stale || d.ListVersion != 0 {
		t.Fatalf("update decision = %+v, want stale never-fetched", d)
	}
}

func TestCheckUpdateKeyRevokedBeatsStale(t *testing.T) {
	e := newTestEnv(t)
	updPriv := testKey(t, "upd")
	updID := e.addKey(verify.RoleUpdate, updPriv)
	otherPriv := testKey(t, "upd-other")
	otherID := e.addKey(verify.RoleUpdate, otherPriv)
	st := e.newStore()
	// other revokes upd; list already past next_update.
	next := testNow.Add(-time.Hour)
	env := e.signList(t, verify.RoleUpdate, otherPriv, otherID, 1, next.Add(-time.Hour), next, []map[string]any{
		entryMap(updID, "", "", "key_compromise", "2026-12-29T09:00:00Z"),
	})
	if oc := st.AcceptBundle([][]byte{env}); !oc[0].Accepted {
		t.Fatalf("update list rejected: %+v", oc[0])
	}
	d := st.CheckUpdateKey(updID, testNow)
	if !d.Revoked || !d.Stale || d.ListVersion != 1 || !d.NextUpdate.Equal(next) {
		t.Fatalf("decision = %+v, want revoked+stale v1", d)
	}
	d2 := st.CheckUpdateKey(otherID, testNow)
	if d2.Revoked || !d2.Stale {
		t.Fatalf("signer decision = %+v, want stale only", d2)
	}
}

func TestEmergencyUnionMalformedAndTransitions(t *testing.T) {
	e := newTestEnv(t)
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	_ = catID
	revoked := strings.Repeat("d", 64)
	path := filepath.Join(e.configDir, "revocations-emergency.json")
	write := func(body string) {
		e.t.Helper()
		if err := os.WriteFile(path, []byte(body), 0640); err != nil {
			e.t.Fatal(err)
		}
	}
	good := `{"format_version":1,"entries":[{"root_role":"catalogue","key_id":"` + revoked + `","certificate_serial":"","machine_id":"","reason":"key_compromise","revoked_at":"2026-12-29T09:00:00Z"}]}`
	// File present before the store's baseline load: enforced
	// with no transition audit.
	write(good)
	st := e.newStore()
	if !st.IsKeyRevoked(verify.RoleCatalogue, revoked) {
		t.Fatalf("emergency entry not enforced")
	}
	if n := e.audit.count(audit.EventRevocationEmergency); n != 0 {
		t.Fatalf("baseline emergency load audited %d entries, want 0", n)
	}
	// Reload again unchanged: still no audit (mtime cache path
	// in ReloadEmergency is a forced read; hash unchanged).
	st.ReloadEmergency()
	if n := e.audit.count(audit.EventRevocationEmergency); n != 0 {
		t.Fatalf("unchanged reload audited %d entries", n)
	}
	// Malformed: admission stops both classes, one audit.
	_ = os.Chtimes(path, time.Now(), time.Now().Add(2*time.Second))
	write(`{"format_version":1,"entries":[{"root_role":"catalogue","key_id":123}]}`)
	st.ReloadEmergency()
	if !st.EmergencyMalformed() {
		t.Fatalf("malformed emergency not flagged")
	}
	if st.SensitiveAllowed([]string{verify.RoleCatalogue}, testNow) || st.ReadOnlyAllowed([]string{verify.RoleCatalogue}, testNow) {
		t.Fatalf("malformed emergency must stop all admission")
	}
	if n := e.audit.count(audit.EventRevocationEmergency); n != 1 {
		t.Fatalf("malformed transition audited %d, want 1", n)
	}
	// Fix the file: transition out audited once, entry back.
	write(good)
	st.ReloadEmergency()
	if st.EmergencyMalformed() || !st.IsKeyRevoked(verify.RoleCatalogue, revoked) {
		t.Fatalf("fixed emergency not enforced")
	}
	if n := e.audit.count(audit.EventRevocationEmergency); n != 2 {
		t.Fatalf("transition-out audited total %d, want 2", n)
	}
	// Remove the entry: transition audited, no longer revoked
	// via emergency, and a signed revocation would persist
	// (covered by signed tests; here it simply un-revokes).
	write(`{"format_version":1,"entries":[]}`)
	st.ReloadEmergency()
	if st.IsKeyRevoked(verify.RoleCatalogue, revoked) {
		t.Fatalf("removed emergency entry still enforced")
	}
	if n := e.audit.count(audit.EventRevocationEmergency); n != 3 {
		t.Fatalf("removal audited total %d, want 3", n)
	}
}

func TestOwnCertificateSignedTerminal(t *testing.T) {
	e := newTestEnv(t)
	e.ownSerial = "0a"
	e.ownMID = "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
	caID := e.addCA()
	st := e.newStore()
	// Wrong machine_id: no local effect.
	wrong := e.signList(t, verify.RoleCA, e.caPriv, caID, 1, e.issued(), e.next(), []map[string]any{
		entryMap("", "0a", "11111111-2222-4333-8444-555555555555", "key_compromise", "2026-12-29T09:00:00Z"),
	})
	if oc := st.AcceptBundle([][]byte{wrong}); !oc[0].Accepted {
		t.Fatalf("ca list rejected")
	}
	if st.OwnFlagged() || e.terminal != 0 {
		t.Fatalf("wrong machine_id triggered terminal state")
	}
	// Correct pair in v2: terminal fires exactly once.
	right := e.signList(t, verify.RoleCA, e.caPriv, caID, 2, e.issued(), e.next(), []map[string]any{
		entryMap("", "0a", e.ownMID, "key_compromise", "2026-12-29T09:00:00Z"),
	})
	if oc := st.AcceptBundle([][]byte{right}); !oc[0].Accepted {
		t.Fatalf("ca v2 rejected: %+v", oc[0])
	}
	if !st.OwnFlagged() {
		t.Fatalf("terminal flag not set")
	}
	if e.terminal != 1 {
		t.Fatalf("OnTerminal fired %d times, want 1", e.terminal)
	}
	if n := e.audit.count(audit.EventRevocationCA); n != 1 {
		t.Fatalf("revocation_ca audit entries = %d, want 1", n)
	}
	// Restart re-enters from disk with no network.
	st2 := e.newStore()
	if !st2.OwnFlagged() {
		t.Fatalf("terminal flag lost across restart")
	}
	if n := e.audit.count(audit.EventRevocationCA); n != 1 {
		t.Fatalf("restart wrote another transition entry (total %d)", n)
	}
}

func TestOwnCertificateEmergencyTerminal(t *testing.T) {
	e := newTestEnv(t)
	e.ownSerial = "0a"
	e.ownMID = "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
	st := e.newStore()
	body := `{"format_version":1,"entries":[{"root_role":"ca","key_id":"","certificate_serial":"0a","machine_id":"` + e.ownMID + `","reason":"key_compromise","revoked_at":"2026-12-29T09:00:00Z"}]}`
	if err := os.WriteFile(st.EmergencyPath(), []byte(body), 0640); err != nil {
		t.Fatal(err)
	}
	st.ReloadEmergency()
	if !st.OwnFlagged() {
		t.Fatalf("emergency own-cert entry did not fire terminal state")
	}
	if e.terminal != 1 {
		t.Fatalf("OnTerminal fired %d times", e.terminal)
	}
}

func TestCorruptStateFailClosed(t *testing.T) {
	e := newTestEnv(t)
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	_ = catID
	st := e.newStore()
	_ = st
	// Corrupt the state file with a parseable first_seen_at:
	// no salvaged grace may be computed.
	statePath := filepath.Join(e.stateDir, "revocation-state.json")
	if err := os.WriteFile(statePath, []byte(`{"format_version":1,"first_seen_at":"2999-01-01T00:00:00Z","roles":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(statePath)
	st2 := NewStore(Config{StateDir: e.stateDir, ConfigDir: e.configDir, Audit: e.audit, Stderr: e.stderr, Now: e.nowFn, Lookup: e.lookupFn})
	if err := st2.LoadOrCreate(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("LoadOrCreate err = %v, want corrupt", err)
	}
	if !st2.Corrupt() {
		t.Fatalf("snapshot not corrupt")
	}
	if st2.ReadOnlyAllowed([]string{verify.RoleCatalogue}, testNow) {
		t.Fatalf("corrupt state computed salvaged grace")
	}
	after, _ := os.ReadFile(statePath)
	if !bytes.Equal(before, after) {
		t.Fatalf("corrupt state file modified")
	}
	// Marker-only absence asymmetry: remove state, keep marker.
	e2 := newTestEnv(t)
	_ = e2.newStore()
	_ = os.Remove(filepath.Join(e2.stateDir, "revocation-state.json"))
	st4 := NewStore(Config{StateDir: e2.stateDir, ConfigDir: e2.configDir, Audit: e2.audit, Stderr: e2.stderr, Now: e2.nowFn, Lookup: e2.lookupFn})
	if err := st4.LoadOrCreate(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("marker-present/state-absent err = %v, want corrupt", err)
	}
}

func TestMissingPersistedEnvelopeCorrupt(t *testing.T) {
	e := newTestEnv(t)
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	st := e.newStore()
	env := e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), nil)
	if oc := st.AcceptBundle([][]byte{env}); !oc[0].Accepted {
		t.Fatalf("accept failed")
	}
	if err := os.Remove(st.envelopePath(verify.RoleCatalogue)); err != nil {
		t.Fatal(err)
	}
	st2 := NewStore(Config{StateDir: e.stateDir, ConfigDir: e.configDir, Audit: e.audit, Stderr: e.stderr, Now: e.nowFn, Lookup: e.lookupFn})
	if err := st2.LoadOrCreate(); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("missing envelope err = %v, want corrupt", err)
	}
}

func TestMaximalBundleFitsCaps(t *testing.T) {
	e := newTestEnv(t)
	roles := []struct {
		role string
		priv ed25519.PrivateKey
		id   string
	}{
		{verify.RoleCatalogue, testKey(t, "mc"), ""},
		{verify.RoleJobSigning, testKey(t, "mj"), ""},
		{verify.RoleOperator, testKey(t, "mo"), ""},
		{verify.RoleUpdate, testKey(t, "mu"), ""},
	}
	var bundle [][]byte
	for _, r := range roles {
		id := e.addKey(r.role, r.priv)
		entries := make([]map[string]any, 0, 512)
		for i := 0; i < 512; i++ {
			entries = append(entries, entryMap(fmt.Sprintf("%064x", i+1), "", "", "cessation_of_operation", "2026-12-29T09:00:00Z"))
		}
		env := e.signList(t, r.role, r.priv, id, 1, e.issued(), e.next(), entries)
		if len(env) > verify.MaxEnvelopeBytes {
			t.Fatalf("%s maximal envelope %d > cap", r.role, len(env))
		}
		bundle = append(bundle, env)
	}
	caID := e.addCA()
	caEntries := make([]map[string]any, 0, 512)
	for i := 0; i < 512; i++ {
		caEntries = append(caEntries, entryMap("", fmt.Sprintf("1%063x", i), "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b", "cessation_of_operation", "2026-12-29T09:00:00Z"))
	}
	caEnv := e.signList(t, verify.RoleCA, e.caPriv, caID, 1, e.issued(), e.next(), caEntries)
	if len(caEnv) > verify.MaxEnvelopeBytes {
		t.Fatalf("ca maximal envelope %d > cap", len(caEnv))
	}
	bundle = append(bundle, caEnv)
	total := 0
	for _, b := range bundle {
		total += len(b)
	}
	if total > (1 << 20) {
		t.Fatalf("maximal bundle frames %d bytes > 1 MiB response cap", total)
	}
	st := e.newStore()
	for i, oc := range st.AcceptBundle(bundle) {
		if !oc.Accepted {
			t.Fatalf("maximal envelope %d rejected: %+v", i, oc)
		}
	}
}

// --- fetch loop over a test mTLS server ---

type loopFixture struct {
	server  *httptest.Server
	holder  *transport.Holder
	env     *testEnv
	handler func(w http.ResponseWriter, r *http.Request)

	mu       sync.Mutex
	requests int
	headers  []http.Header
	maxConc  int
	curConc  int
	blockCh  chan struct{}
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func newLoopFixture(t *testing.T) *loopFixture {
	t.Helper()
	e := newTestEnv(t)
	stateDir := e.stateDir
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("urn:sealrun:machine:" + id.MachineID)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: id.MachineID},
		URIs:         []*url.URL{uri},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(365 * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, e.caCert, id.PublicKey, e.caPriv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	srvPub, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(365 * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, e.caCert, srvPub, e.caPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvPrivDER, _ := x509.MarshalPKCS8PrivateKey(srvPriv)
	srvCert, err := tls.X509KeyPair(pemBlock("CERTIFICATE", srvDER), pemBlock("PRIVATE KEY", srvPrivDER))
	if err != nil {
		t.Fatal(err)
	}
	fx := &loopFixture{env: e}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/revocations", func(w http.ResponseWriter, r *http.Request) {
		fx.mu.Lock()
		fx.requests++
		fx.headers = append(fx.headers, r.Header.Clone())
		fx.curConc++
		if fx.curConc > fx.maxConc {
			fx.maxConc = fx.curConc
		}
		block := fx.blockCh
		fx.mu.Unlock()
		if block != nil {
			<-block
		}
		fx.mu.Lock()
		fx.curConc--
		handler := fx.handler
		fx.mu.Unlock()
		handler(w, r)
	})
	pool := x509.NewCertPool()
	pool.AddCert(e.caCert)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	fx.server = srv
	cfg := config.Config{}
	cfg.Server.URL = srv.URL
	sum := sha256.Sum256(e.caCert.Raw)
	cfg.Server.CAFingerprint = hex.EncodeToString(sum[:])
	cfg.Polling.BackoffInitialSeconds = 5
	cfg.Polling.BackoffMaxSeconds = 300
	material := transport.Material{
		Identity: id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{leafDER},
			PrivateKey:  id.PrivateKey,
			Leaf:        leaf,
		},
		Leaf:   leaf,
		Bundle: []*x509.Certificate{e.caCert},
	}
	client, err := transport.NewClient(cfg, material)
	if err != nil {
		t.Fatal(err)
	}
	fx.holder = transport.NewHolder(transport.Snapshot{
		Client: client, Material: material,
		SigningKey: id.PrivateKey, SignerKeyID: id.Fingerprint,
	})
	return fx
}

func (fx *loopFixture) newLoop(t *testing.T, store *Store) *Loop {
	t.Helper()
	loop, err := NewLoop(LoopConfig{
		Store: store, Holder: fx.holder, Audit: fx.env.audit,
		Stderr: fx.env.stderr, Now: fx.env.nowFn,
		BackoffRand: mrand.New(mrand.NewSource(1)),
		JitterRand:  strings.NewReader(strings.Repeat("\x00", 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return loop
}

func (fx *loopFixture) serveBundle(lists [][]byte) {
	fx.handler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		rawLists := make([]json.RawMessage, len(lists))
		for i, l := range lists {
			rawLists[i] = l
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"protocol_version": "1", "lists": rawLists})
	}
}

func TestLoopFetchAcceptsAndHeaders(t *testing.T) {
	fx := newLoopFixture(t)
	e := fx.env
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	st := e.newStore()
	revoked := strings.Repeat("b", 64)
	fx.serveBundle([][]byte{
		e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), []map[string]any{
			entryMap(revoked, "", "", "key_compromise", "2026-12-29T09:00:00Z"),
		}),
	})
	loop := fx.newLoop(t, st)
	out := loop.AttemptOnce(context.Background())
	if !out.success {
		t.Fatalf("attempt failed")
	}
	if !st.IsKeyRevoked(verify.RoleCatalogue, revoked) {
		t.Fatalf("fetched revocation not enforced")
	}
	if n := e.audit.count(audit.EventRevocationCatalogue); n != 1 {
		t.Fatalf("acceptance audit entries = %d, want 1", n)
	}
	ev := e.audit.snapshot()[0]
	if ev.Status != "success" || ev.CatalogueVersion != 0 || ev.SignerKeyID != catID {
		t.Fatalf("acceptance audit shape = %+v", ev)
	}
	fx.mu.Lock()
	hdr := fx.headers[0]
	fx.mu.Unlock()
	for _, name := range []string{"Accept", "User-Agent", "X-Request-Id"} {
		if hdr.Get(name) == "" {
			t.Errorf("request header %s missing", name)
		}
	}
	if hdr.Get("If-None-Match") != "" {
		t.Errorf("conditional header sent")
	}
}

func TestLoopFramingAndStatusTable(t *testing.T) {
	cases := []struct {
		name        string
		handler     func(w http.ResponseWriter, r *http.Request)
		wantAudits  int
		wantSuccess bool
	}{
		{"unknown wrapper field", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"protocol_version":"1","lists":[],"extra":1}`))
		}, 1, false},
		{"304 no audit", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotModified)
		}, 0, false},
		{"redirect no audit", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://example.invalid/x")
			w.WriteHeader(http.StatusFound)
		}, 0, false},
		{"404 transport no audit", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}, 0, false},
		{"500 transport no audit", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}, 0, false},
		{"other 4xx protocol no audit", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
		}, 0, false},
		{"oversized transport no audit", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.Repeat([]byte("a"), (1<<20)+10))
		}, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			st := fx.env.newStore()
			fx.handler = tc.handler
			loop := fx.newLoop(t, st)
			out := loop.AttemptOnce(context.Background())
			if out.success != tc.wantSuccess {
				t.Fatalf("success = %v, want %v", out.success, tc.wantSuccess)
			}
			if got := len(fx.env.audit.snapshot()); got != tc.wantAudits {
				t.Fatalf("audit entries = %d, want %d (%+v)", got, tc.wantAudits, fx.env.audit.snapshot())
			}
			if v := st.Versions()[verify.RoleCatalogue]; v != 0 {
				t.Fatalf("version advanced to %d on failure", v)
			}
		})
	}
}

func TestLoopAuditFailureAtAcceptanceKeepsList(t *testing.T) {
	fx := newLoopFixture(t)
	e := fx.env
	e.audit.failWrites = true
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	st := e.newStore()
	revoked := strings.Repeat("b", 64)
	fx.serveBundle([][]byte{
		e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), []map[string]any{
			entryMap(revoked, "", "", "key_compromise", "2026-12-29T09:00:00Z"),
		}),
	})
	loop := fx.newLoop(t, st)
	loop.AttemptOnce(context.Background())
	if !st.IsKeyRevoked(verify.RoleCatalogue, revoked) {
		t.Fatalf("list not enforced after audit failure (accept-then-audit)")
	}
	if !strings.Contains(e.stderr.String(), "audit_unavailable") {
		t.Fatalf("stderr missing audit_unavailable report: %q", e.stderr.String())
	}
	// Idempotent re-fetch writes no duplicate audit attempt.
	attempts := e.audit.writeAttempts
	loop.AttemptOnce(context.Background())
	if e.audit.writeAttempts != attempts {
		t.Fatalf("idempotent re-fetch audited again (attempts %d -> %d)", attempts, e.audit.writeAttempts)
	}
}

func TestLoopSingleFlightConcurrentAttemptOnce(t *testing.T) {
	fx := newLoopFixture(t)
	e := fx.env
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	st := e.newStore()
	fx.serveBundle([][]byte{
		e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), nil),
	})
	fx.mu.Lock()
	fx.blockCh = make(chan struct{})
	block := fx.blockCh
	fx.mu.Unlock()
	loop := fx.newLoop(t, st)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loop.AttemptOnce(context.Background())
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		fx.mu.Lock()
		reqs := fx.requests
		fx.mu.Unlock()
		if reqs >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(block)
	wg.Wait()
	fx.mu.Lock()
	maxConc := fx.maxConc
	fx.mu.Unlock()
	if maxConc != 1 {
		t.Fatalf("max concurrent fetches = %d, want single-flight 1", maxConc)
	}
}

func TestLoopHintStormClamped(t *testing.T) {
	fx := newLoopFixture(t)
	e := fx.env
	catPriv := testKey(t, "cat")
	catID := e.addKey(verify.RoleCatalogue, catPriv)
	st := e.newStore()
	fx.serveBundle([][]byte{
		e.signList(t, verify.RoleCatalogue, catPriv, catID, 1, e.issued(), e.next(), nil),
	})
	loop := fx.newLoop(t, st)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		loop.Run(ctx)
		close(done)
	}()
	// Wait for the first fetch, then storm hints advertising
	// a newer version: the 60s clamp must hold.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		fx.mu.Lock()
		reqs := fx.requests
		fx.mu.Unlock()
		if reqs >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := 0; i < 20; i++ {
		loop.OnRevocationHints(map[string]uint64{verify.RoleCatalogue: 99})
	}
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done
	fx.mu.Lock()
	reqs := fx.requests
	fx.mu.Unlock()
	if reqs != 1 {
		t.Fatalf("requests after hint storm = %d, want 1 (60s clamp)", reqs)
	}
}

// The playbook checklist: docs/revocation.md must carry a
// playbook per root plus the pinned special cases.
func TestRevocationPlaybookChecklist(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "revocation.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, want := range []string{
		"**Operator**", "**Catalogue**", "**Job-signing**", "**Update**",
		"**Machine certificate**", "**Server certificate**",
		"**Non-Ed25519 bootstrap CA**", "**Helper mirror refresh**",
		"**The only key of a role**",
		"revoke first, rotate second",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/revocation.md missing playbook element %q", want)
		}
	}
}
