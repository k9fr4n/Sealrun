// Package renewal implements machine-certificate renewal
// with identity-key rotation (issue #44): at two-thirds of
// the active certificate's lifetime it generates a fresh
// Ed25519 identity key, proves possession with signatures
// by both the old and the new key over POST /v1/renew,
// validates the issued certificate fail-closed, proves
// the candidate with a dedicated heartbeat over a fresh
// mTLS connection, and commits by the pinned order
// candidate-proof -> current.json -> holder swap ->
// retirement. Every failure before the commit leaves the
// old generation active and byte-identical and deletes
// the candidate; the server is a courier here too — the
// new certificate binds only to the locally generated
// key, the same machine_id and the trusted CA set.
package renewal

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
	"io"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/trustanchor"
)

const (
	proofPayloadType        = "application/vnd.sealrun.identity-rotation.v1+json"
	maxRenewRequestBytes    = 64 << 10
	maxRenewResponseBytes   = 64 << 10
	maxLeafLifetime         = 398 * 24 * time.Hour
	proofLifetime           = 600 * time.Second
	retirementWindow        = 24 * time.Hour
	defaultBackoffInitial   = 5 * time.Second
	defaultBackoffMax       = 300 * time.Second
	defaultHeartbeatResolve = 60 * time.Second
)

// AuditWriter is the audit sink (transport.AuditWriter shape).
type AuditWriter interface {
	Write(ev audit.Event) error
}

// Config carries renewal dependencies. Holder and Provider
// are required; the provider also supplies the proof
// heartbeat's catalogue version and job counters.
type Config struct {
	StateDir    string
	AgentConfig config.Config
	Holder      *transport.Holder
	Store       trustanchor.Store
	Audit       AuditWriter
	Provider    transport.StatusProvider
	Stderr      io.Writer
	Now         func() time.Time
	BackoffRand io.Reader
	JitterRand  io.Reader
	// RevocationGuard, when set, reports whether a
	// certificate serial (canonical) + machine_id is
	// revoked (issue #45 amendment F). Nil disables it.
	RevocationGuard func(serialCanon, machineID string) bool
	// OnOwnRevoked, when set, is invoked when the guard
	// finds the active certificate revoked (terminal
	// transition owned by the revocation store wiring).
	OnOwnRevoked func()
	// SerialGate, when set, is installed in the candidate
	// proof client (issue #45 amendment E).
	SerialGate *transport.SerialRevocationGate
}

// Manager is the renewal loop state. Construct with
// NewManager, run Run beside the other serve loops, and
// call CheckDue from the heartbeat loop's BeforeHeartbeat
// hook (single-flight, a no-op while not due).
type Manager struct {
	stateDir   string
	cfg        config.Config
	holder     *transport.Holder
	store      trustanchor.Store
	audit      AuditWriter
	provider   transport.StatusProvider
	stderr     io.Writer
	nowFn      func() time.Time
	backoff    transport.Backoff
	jitterRand io.Reader
	startedAt  time.Time

	inFlight atomic.Bool
	stopped  atomic.Bool

	nextAttempt atomic.Value // time.Time; zero means uninitialised
	failures    atomic.Int64

	// Test seams (same-package tests only; no production
	// wiring sets them): crash injection at the pinned
	// commit-order steps.
	hookAfterCandidateWrite func() error
	hookAfterCommit         func() error

	revocationGuard func(serialCanon, machineID string) bool
	onOwnRevoked    func()
	serialGate      *transport.SerialRevocationGate
}

// NewManager builds a renewal manager.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("renewal: state directory is empty")
	}
	if cfg.Holder == nil {
		return nil, errors.New("renewal: holder is nil")
	}
	if cfg.Audit == nil {
		return nil, errors.New("renewal: audit writer is nil")
	}
	if cfg.Provider == nil {
		return nil, errors.New("renewal: status provider is nil")
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	initial := secondsOr(cfg.AgentConfig.Polling.BackoffInitialSeconds, defaultBackoffInitial)
	maximum := secondsOr(cfg.AgentConfig.Polling.BackoffMaxSeconds, defaultBackoffMax)
	if maximum < initial {
		maximum = initial
	}
	backoff, err := transport.NewBackoff(initial, maximum, cfg.BackoffRand)
	if err != nil {
		return nil, err
	}
	jitterRand := cfg.JitterRand
	if jitterRand == nil {
		jitterRand = rand.Reader
	}
	m := &Manager{
		stateDir:   cfg.StateDir,
		cfg:        cfg.AgentConfig,
		holder:     cfg.Holder,
		store:      cfg.Store,
		audit:      cfg.Audit,
		provider:   cfg.Provider,
		stderr:     stderr,
		nowFn:      nowFn,
		backoff:    backoff,
		jitterRand: jitterRand,
		startedAt:  nowFn(),

		revocationGuard: cfg.RevocationGuard,
		onOwnRevoked:    cfg.OnOwnRevoked,
		serialGate:      cfg.SerialGate,
	}
	m.nextAttempt.Store(time.Time{})
	return m, nil
}

func secondsOr(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

// DueInstant is the pinned renewal trigger: two-thirds of
// the certificate lifetime.
func DueInstant(notBefore, notAfter time.Time) time.Time {
	return notBefore.Add(notAfter.Sub(notBefore) * 2 / 3)
}

// Run executes the hourly renewal/retirement loop under
// the serve shutdown context. Startup performs candidate
// recovery, legacy migration, an immediate due check (the
// heartbeat hook checks again before the first heartbeat)
// and a retirement sweep.
func (m *Manager) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	identity.RecoverCandidates(m.stateDir)
	_, _ = identity.MigrateLegacy(m.stateDir)
	m.sweepRetirement()
	m.CheckDue(ctx)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.sweepRetirement()
			m.CheckDue(ctx)
		}
	}
}

// CheckDue attempts one renewal when due (jittered
// two-thirds instant reached and backoff elapsed). It is
// single-flight and never blocks a heartbeat beyond the
// attempt itself. After expiry it stops silently: the
// heartbeat loop owns the pinned exit-3 identity_invalid
// audit.
func (m *Manager) CheckDue(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	if m.stopped.Load() {
		return
	}
	if !m.inFlight.CompareAndSwap(false, true) {
		return
	}
	defer m.inFlight.Store(false)

	gen, err := identity.LoadGeneration(m.stateDir)
	if err != nil {
		m.logLine("certificate_renewal rejected (identity_invalid)")
		m.writeAudit(audit.EventCertificateRenewal, "", false, rejection.CodeIdentityInvalid, 3, 0)
		m.stopped.Store(true)
		return
	}
	if gen.Legacy {
		if _, merr := identity.MigrateLegacy(m.stateDir); merr != nil {
			m.logLine("certificate_renewal rejected (identity_invalid)")
			m.writeAudit(audit.EventCertificateRenewal, "", false, rejection.CodeIdentityInvalid, 3, 0)
			m.stopped.Store(true)
			return
		}
		gen, err = identity.LoadGeneration(m.stateDir)
		if err != nil || gen.Legacy {
			m.logLine("certificate_renewal rejected (identity_invalid)")
			m.writeAudit(audit.EventCertificateRenewal, "", false, rejection.CodeIdentityInvalid, 3, 0)
			m.stopped.Store(true)
			return
		}
	}
	now := m.nowFn()
	if !now.Before(gen.CertNotAfter) {
		m.stopped.Store(true)
		return
	}
	next := m.nextAttempt.Load().(time.Time)
	if next.IsZero() {
		next = DueInstant(gen.CertNotBefore, gen.CertNotAfter).Add(m.jitter())
		m.nextAttempt.Store(next)
	}
	if now.Before(next) {
		return
	}
	committed, retryAfter := m.attempt(ctx, gen, now)
	if committed {
		m.failures.Store(0)
		m.nextAttempt.Store(time.Time{})
		return
	}
	if m.stopped.Load() {
		return
	}
	failures := m.failures.Add(1)
	delay := m.backoff.Delay(int(failures), retryAfter)
	m.nextAttempt.Store(m.nowFn().Add(delay))
}

// jitter returns a deterministic-testable ±1 hour offset.
func (m *Manager) jitter() time.Duration {
	var buf [8]byte
	if _, err := io.ReadFull(m.jitterRand, buf[:]); err != nil {
		return 0
	}
	v := int64(buf[0]) | int64(buf[1])<<8 | int64(buf[2])<<16 | int64(buf[3])<<24 |
		int64(buf[4])<<32 | int64(buf[5])<<40 | int64(buf[6])<<48 | int64(buf[7])<<56
	if v < 0 {
		v = -v
	}
	return time.Duration(v%7201-3600) * time.Second
}

// attempt performs one renewal series. It returns whether
// the commit completed. Transport-class failures produce
// no audit entry; every audited outcome writes exactly
// one certificate_renewal entry, plus one
// identity_rotation entry when a written candidate swaps
// or rolls back.
func (m *Manager) attempt(ctx context.Context, gen identity.Generation, now time.Time) (bool, time.Duration) {
	start := time.Now()
	durationMs := func() int64 { return time.Since(start).Milliseconds() }
	oldID := gen.Identity
	// Revocation guard before any renewal attempt (issue
	// #45 amendment F): a revoked active certificate enters
	// the terminal state instead of renewing — renewal must
	// never launder a revoked identity.
	if m.revocationGuard != nil && gen.Certificate != nil &&
		m.revocationGuard(canonicalSerialOf(gen.Certificate.SerialNumber), oldID.MachineID) {
		m.logLine("certificate_renewal refused (certificate_revoked); terminal state")
		if m.onOwnRevoked != nil {
			m.onOwnRevoked()
		}
		m.stopped.Store(true)
		return false, 0
	}
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		m.logLine("certificate_renewal rejected (identity_invalid)")
		m.writeAudit(audit.EventCertificateRenewal, "", false, rejection.CodeIdentityInvalid, 3, durationMs())
		return false, 0
	}
	newKeyID := trustanchor.RawKeyID(newPub)
	csrPEM, csrDER, err := buildCSR(oldID.MachineID, newPriv)
	if err != nil {
		m.logLine("certificate_renewal rejected (identity_invalid)")
		m.writeAudit(audit.EventCertificateRenewal, newKeyID, false, rejection.CodeIdentityInvalid, 3, durationMs())
		return false, 0
	}
	proof, err := buildProof(oldID, newPriv, newPub, csrDER, m.cfg, now)
	if err != nil {
		m.logLine("certificate_renewal rejected (identity_invalid)")
		m.writeAudit(audit.EventCertificateRenewal, newKeyID, false, rejection.CodeIdentityInvalid, 3, durationMs())
		return false, 0
	}
	requestBody, err := json.Marshal(renewRequestBody{
		ProtocolVersion: "1",
		MachineID:       oldID.MachineID,
		CSRPEM:          string(csrPEM),
		Proof:           proof,
	})
	if err != nil {
		m.logLine("certificate_renewal rejected (identity_invalid)")
		m.writeAudit(audit.EventCertificateRenewal, newKeyID, false, rejection.CodeIdentityInvalid, 3, durationMs())
		return false, 0
	}
	res, err := m.holder.Do(ctx, transport.Call{
		Method:      "POST",
		Path:        "/v1/renew",
		Body:        requestBody,
		RequestCap:  maxRenewRequestBytes,
		ResponseCap: maxRenewResponseBytes,
	})
	if err != nil {
		typed, _ := transport.AsError(err)
		var retryAfter time.Duration
		if typed != nil {
			retryAfter = typed.RetryAfter
		}
		m.logLine("certificate_renewal transport failure; backing off")
		return false, retryAfter
	}
	if res.StatusCode != 200 {
		if code, ok := parseRevokedError(res.Body); ok && code == rejection.CodeCertificateRevoked {
			m.logLine("certificate_renewal rejected (certificate_revoked); renewal stopped")
			m.writeAudit(audit.EventCertificateRenewal, newKeyID, false, rejection.CodeCertificateRevoked, 3, durationMs())
			m.stopped.Store(true)
			return false, 0
		}
		m.logLine("certificate_renewal refused by server; backing off")
		return false, 0
	}
	if !transport.ValidResponseContentType(res.Header.Get("Content-Type")) {
		m.logLine("certificate_renewal rejected (identity_invalid)")
		m.writeAudit(audit.EventCertificateRenewal, newKeyID, false, rejection.CodeIdentityInvalid, 3, durationMs())
		return false, 0
	}
	leaf, chainCerts, code := m.validateResponse(res.Body, gen, newPub, now)
	if code != "" {
		m.logLine(fmt.Sprintf("certificate_renewal rejected (%s)", code))
		m.writeAudit(audit.EventCertificateRenewal, newKeyID, false, code, 3, durationMs())
		return false, 0
	}
	// Candidate flow, pinned commit order steps 1-2.
	candidateN := gen.Number + 1
	chainPEM := canonicalCertPEM(chainCerts)
	if err := identity.WriteCandidate(m.stateDir, candidateN, newPriv, canonicalCertPEM([]*x509.Certificate{leaf}), chainPEM); err != nil {
		m.logLine("certificate_renewal rejected (identity_invalid)")
		m.writeAudit(audit.EventCertificateRenewal, newKeyID, false, rejection.CodeIdentityInvalid, 3, durationMs())
		return false, 0
	}
	if m.hookAfterCandidateWrite != nil {
		if herr := m.hookAfterCandidateWrite(); herr != nil {
			// Simulated crash: leave every byte as-is.
			m.stopped.Store(true)
			return false, 0
		}
	}
	rollback := func(code string) (bool, time.Duration) {
		identity.DeleteGeneration(m.stateDir, candidateN)
		m.logLine(fmt.Sprintf("identity_rotation rollback (%s)", code))
		m.writeAudit(audit.EventIdentityRotation, newKeyID, false, code, 3, durationMs())
		m.writeAudit(audit.EventCertificateRenewal, newKeyID, false, code, 3, durationMs())
		return false, 0
	}
	if err := m.verifyCandidateFiles(candidateN, newPub); err != nil {
		return rollback(rejection.CodeIdentityInvalid)
	}
	pool, ok := m.effectiveCAPool()
	if !ok {
		return rollback(rejection.CodeServerUntrusted)
	}
	candidateMaterial := m.candidateMaterial(gen, newPriv, newPub, leaf, pool)
	candidateClient, err := transport.NewClientWithGate(m.cfg, candidateMaterial, m.serialGate)
	if err != nil {
		return rollback(rejection.CodeIdentityInvalid)
	}
	// Step 2: dedicated proof heartbeat on a fresh
	// connection. The candidate becomes the holder client
	// only after commit, so it is closed on rollback.
	committedClient := false
	defer func() {
		if !committedClient {
			candidateClient.CloseIdleConnections()
		}
	}()
	if _, herr := candidateClient.Heartbeat(ctx, m.provider, m.startedAt, defaultHeartbeatResolve); herr != nil {
		code := rejection.CodeIdentityInvalid
		if kind, _ := transport.KindOf(herr); kind == transport.KindUntrusted {
			code = rejection.CodeServerUntrusted
		}
		return rollback(code)
	}
	// Step 3: the atomic current.json replace is the commit.
	keyPEM, ok := canonicalKeyPEM(newPriv)
	if !ok {
		return rollback(rejection.CodeIdentityInvalid)
	}
	retireAfter := gen.CertNotAfter
	if swapRetire := now.Add(retirementWindow); swapRetire.Before(retireAfter) {
		retireAfter = swapRetire
	}
	// Revocation guard again before commit (amendment F):
	// a renewed certificate already named by the ca list or
	// the emergency file is never committed.
	if m.revocationGuard != nil && m.revocationGuard(canonicalSerialOf(leaf.SerialNumber), oldID.MachineID) {
		return rollback(rejection.CodeCertificateRevoked)
	}
	// Amendment A (audit-log protection): persist the outgoing
	// generation's public-only record before the commit point,
	// so checkpoints it signed stay verifiable after the
	// private key is destroyed at retirement. Failure rolls
	// back before anything is committed.
	if err := identity.RecordRetiredPublicKey(m.stateDir, gen.Identity.PublicKey); err != nil {
		return rollback(rejection.CodeIdentityInvalid)
	}
	prev := gen.Number
	cur := identity.CurrentFor(candidateN, newKeyID, leaf, keyPEM, canonicalCertPEM([]*x509.Certificate{leaf}), chainPEM, &prev, &retireAfter)
	if err := identity.CommitCurrent(m.stateDir, cur); err != nil {
		return rollback(rejection.CodeIdentityInvalid)
	}
	if m.hookAfterCommit != nil {
		if herr := m.hookAfterCommit(); herr != nil {
			// Simulated crash after commit, before the
			// holder swap: indistinguishable from a clean
			// restart on the new generation.
			m.stopped.Store(true)
			return false, 0
		}
	}
	// Step 4: atomic holder swap (client + signer pair).
	snap := m.holder.Get()
	snap.Client = candidateClient
	snap.Material = candidateMaterial
	snap.SigningKey = newPriv
	snap.SignerKeyID = newKeyID
	m.holder.Swap(snap)
	committedClient = true
	m.logLine("certificate_renewal success (identity rotated)")
	m.writeAudit(audit.EventCertificateRenewal, newKeyID, true, "", 0, durationMs())
	m.writeAudit(audit.EventIdentityRotation, newKeyID, true, "", 0, durationMs())
	return true, 0
}

// sweepRetirement deletes the previous generation once its
// retire_after instant passes, rewriting current.json with
// null previous fields in the same step sequence.
func (m *Manager) sweepRetirement() {
	gen, err := identity.LoadGeneration(m.stateDir)
	if err != nil || gen.Legacy || gen.Current == nil {
		return
	}
	if gen.PreviousGeneration == nil || gen.RetireAfter == nil {
		return
	}
	now := m.nowFn()
	if now.Before(*gen.RetireAfter) {
		return
	}
	start := time.Now()
	prevN := *gen.PreviousGeneration
	signer := ""
	if gen.PreviousPublicKey != nil {
		signer = trustanchor.RawKeyID(gen.PreviousPublicKey)
	}
	// Amendment A: the public-only record was persisted at
	// swap time; persist again (idempotent) in case the swap
	// predates it, and never destroy the private key without
	// a record in place.
	if len(gen.PreviousPublicKey) == ed25519.PublicKeySize {
		if err := identity.RecordRetiredPublicKey(m.stateDir, gen.PreviousPublicKey); err != nil {
			m.logLine("identity retirement failed (identity_invalid)")
			return
		}
	}
	if err := identity.DeleteGeneration(m.stateDir, prevN); err != nil {
		m.logLine("identity retirement failed (identity_invalid)")
		return
	}
	cur := *gen.Current
	cur.PreviousGeneration = nil
	cur.RetireAfter = nil
	if err := identity.CommitCurrent(m.stateDir, cur); err != nil {
		m.logLine("identity retirement commit failed (identity_invalid)")
		return
	}
	m.logLine("identity_rotation retired previous generation")
	m.writeAudit(audit.EventIdentityRotation, signer, true, "", 0, time.Since(start).Milliseconds())
}

func (m *Manager) effectiveCAPool() ([]*x509.Certificate, bool) {
	data, err := readFileCapped(filepath.Join(paths.EnrolmentDir(m.stateDir), "ca-bundle.pem"), 24<<10)
	if err != nil {
		return nil, false
	}
	bootstrap, err := trustanchor.ParseCertBundle(data, 8)
	if err != nil {
		return nil, false
	}
	pool, _, err := m.store.EffectiveCA(bootstrap)
	if err != nil {
		return nil, false
	}
	return pool, true
}

func (m *Manager) candidateMaterial(gen identity.Generation, newPriv ed25519.PrivateKey, newPub ed25519.PublicKey, leaf *x509.Certificate, pool []*x509.Certificate) transport.Material {
	snap := m.holder.Get()
	candidateID := identity.Identity{
		MachineID:   gen.MachineID,
		PrivateKey:  newPriv,
		PublicKey:   newPub,
		Fingerprint: trustanchor.RawKeyID(newPub),
	}
	return transport.Material{
		Identity: candidateID,
		Certificate: tls.Certificate{
			Certificate: [][]byte{leaf.Raw},
			PrivateKey:  newPriv,
			Leaf:        leaf,
		},
		Leaf:                leaf,
		Bundle:              pool,
		JobSigningPublicKey: snap.Material.JobSigningPublicKey,
		JobSigningKeyID:     snap.Material.JobSigningKeyID,
	}
}

// verifyCandidateFiles reloads the candidate generation
// files and checks the bound key and certificate.
func (m *Manager) verifyCandidateFiles(n int, newPub ed25519.PublicKey) error {
	genDirPath := filepath.Join(identity.Dir(m.stateDir), fmt.Sprintf("gen-%d", n))
	keyBytes, err := os.ReadFile(filepath.Join(genDirPath, "identity.key"))
	if err != nil {
		return err
	}
	block, _ := pemDecodeSingle(keyBytes, "PRIVATE KEY")
	if block == nil {
		return errors.New("renewal: candidate key unreadable")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return errors.New("renewal: candidate key type invalid")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal([]byte(pub), []byte(newPub)) {
		return errors.New("renewal: candidate key mismatch")
	}
	certBytes, err := os.ReadFile(filepath.Join(genDirPath, "client.crt"))
	if err != nil {
		return err
	}
	certs, err := trustanchor.ParseCertBundle(certBytes, 1)
	if err != nil || len(certs) != 1 {
		return errors.New("renewal: candidate certificate unreadable")
	}
	if !certBinds(certs[0], genMachineID(m.stateDir), newPub) {
		return errors.New("renewal: candidate certificate does not bind")
	}
	return nil
}

func genMachineID(stateDir string) string {
	gen, err := identity.LoadGeneration(stateDir)
	if err != nil {
		return ""
	}
	return gen.MachineID
}

// validateResponse strictly decodes and fail-closed
// validates a 200 renewal response. It returns the leaf
// and chain, or the pinned rejection code (""/non-empty).
func (m *Manager) validateResponse(body []byte, gen identity.Generation, newPub ed25519.PublicKey, now time.Time) (*x509.Certificate, []*x509.Certificate, string) {
	fields, ok := strictObjectMap(body, renewResponseFields)
	if !ok || len(fields) != len(renewResponseFields) {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	get := func(name string) (string, bool) { return strictString(fields[name]) }
	protocolVersion, ok1 := get("protocol_version")
	machineID, ok2 := get("machine_id")
	certText, ok3 := get("certificate_pem")
	chainText, ok4 := get("chain_pem")
	notAfterText, ok5 := get("not_after")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || protocolVersion != "1" {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	if machineID != gen.MachineID {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	certs, err := trustanchor.ParseCertBundle([]byte(certText), 1)
	if err != nil || len(certs) != 1 {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	leaf := certs[0]
	chainCerts, err := trustanchor.ParseCertBundle([]byte(chainText), 8)
	if err != nil {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	if !certBinds(leaf, gen.MachineID, newPub) {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	bodyNotAfter, ok := parseUTCText(notAfterText)
	if !ok || !bodyNotAfter.Equal(leaf.NotAfter) {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	if leaf.NotAfter.Sub(leaf.NotBefore) > maxLeafLifetime {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	if gen.CertNotAfter.IsZero() || !leaf.NotAfter.After(gen.CertNotAfter) {
		return nil, nil, rejection.CodeIdentityInvalid
	}
	pool, ok := m.effectiveCAPool()
	if !ok || len(pool) == 0 {
		return nil, nil, rejection.CodeServerUntrusted
	}
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	for _, ca := range pool {
		roots.AddCert(ca)
		intermediates.AddCert(ca)
	}
	for _, c := range chainCerts {
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, nil, rejection.CodeServerUntrusted
	}
	return leaf, chainCerts, ""
}

func certBinds(cert *x509.Certificate, machineID string, pub ed25519.PublicKey) bool {
	certPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(certPub) != ed25519.PublicKeySize || !bytes.Equal([]byte(certPub), []byte(pub)) {
		return false
	}
	if cert.Subject.CommonName != machineID {
		return false
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:sealrun:machine:"+machineID {
		return false
	}
	return len(cert.DNSNames) == 0 && len(cert.IPAddresses) == 0 && len(cert.EmailAddresses) == 0
}

// buildCSR builds the pinned enrolment-encoding CSR for
// the new key (CN machine_id, single SAN URI, self-checked).
func buildCSR(machineID string, priv ed25519.PrivateKey) ([]byte, []byte, error) {
	uriText := "urn:sealrun:machine:" + machineID
	uri, err := url.Parse(uriText)
	if err != nil || uri.String() != uriText {
		return nil, nil, fmt.Errorf("renewal: invalid SAN URI")
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: machineID},
		SignatureAlgorithm: x509.PureEd25519,
		URIs:               []*url.URL{uri},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, nil, err
	}
	if err := parsed.CheckSignature(); err != nil {
		return nil, nil, err
	}
	pub, ok := parsed.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("renewal: CSR key type invalid")
	}
	expected := priv.Public().(ed25519.PublicKey)
	if !bytes.Equal([]byte(pub), []byte(expected)) {
		return nil, nil, fmt.Errorf("renewal: CSR key mismatch")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if pemBytes == nil {
		return nil, nil, fmt.Errorf("renewal: CSR PEM encoding failed")
	}
	return pemBytes, der, nil
}

type renewRequestBody struct {
	ProtocolVersion string          `json:"protocol_version"`
	MachineID       string          `json:"machine_id"`
	CSRPEM          string          `json:"csr_pem"`
	Proof           json.RawMessage `json:"proof"`
}

type proofPayloadBody struct {
	ProtocolVersion string `json:"protocol_version"`
	MachineID       string `json:"machine_id"`
	OldKeyID        string `json:"old_key_id"`
	NewKeyID        string `json:"new_key_id"`
	CSRSHA256       string `json:"csr_sha256"`
	ServerURL       string `json:"server_url"`
	CAFP            string `json:"ca_fingerprint"`
	Nonce           string `json:"nonce"`
	IssuedAt        string `json:"issued_at"`
	ExpiresAt       string `json:"expires_at"`
}

type proofEnvelope struct {
	PayloadType string           `json:"payloadType"`
	Payload     string           `json:"payload"`
	Signatures  []proofSignature `json:"signatures"`
}

type proofSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

func buildProof(oldID identity.Identity, newPriv ed25519.PrivateKey, newPub ed25519.PublicKey, csrDER []byte, cfg config.Config, now time.Time) (json.RawMessage, error) {
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return nil, err
	}
	csrSum := sha256.Sum256(csrDER)
	payloadBody := proofPayloadBody{
		ProtocolVersion: "1",
		MachineID:       oldID.MachineID,
		OldKeyID:        oldID.Fingerprint,
		NewKeyID:        trustanchor.RawKeyID(newPub),
		CSRSHA256:       hex.EncodeToString(csrSum[:]),
		ServerURL:       cfg.Server.URL,
		CAFP:            cfg.Server.CAFingerprint,
		Nonce:           base64.RawURLEncoding.EncodeToString(nonceBytes[:]),
		IssuedAt:        now.UTC().Truncate(time.Second).Format(time.RFC3339),
		ExpiresAt:       now.UTC().Truncate(time.Second).Add(proofLifetime).Format(time.RFC3339),
	}
	payloadBytes, err := json.Marshal(payloadBody)
	if err != nil {
		return nil, err
	}
	paeBytes := pae(proofPayloadType, payloadBytes)
	oldSig := ed25519.Sign(oldID.PrivateKey, paeBytes)
	newSig := ed25519.Sign(newPriv, paeBytes)
	env := proofEnvelope{
		PayloadType: proofPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []proofSignature{
			{KeyID: oldID.Fingerprint, Sig: base64.StdEncoding.EncodeToString(oldSig)},
			{KeyID: trustanchor.RawKeyID(newPub), Sig: base64.StdEncoding.EncodeToString(newSig)},
		},
	}
	return json.Marshal(env)
}

func pae(payloadType string, payload []byte) []byte {
	var out []byte
	out = append(out, "DSSEv1 "...)
	out = append(out, []byte(fmt.Sprintf("%d", len(payloadType)))...)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = append(out, []byte(fmt.Sprintf("%d", len(payload)))...)
	out = append(out, ' ')
	out = append(out, payload...)
	return out
}

// parseRevokedError recognises the pinned protocol error
// body whose error.code is certificate_revoked.
func parseRevokedError(body []byte) (string, bool) {
	var decoded struct {
		ProtocolVersion string `json:"protocol_version"`
		RequestID       string `json:"request_id"`
		Error           struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			Retryable bool   `json:"retryable"`
		} `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		return "", false
	}
	if decoded.ProtocolVersion != "1" || decoded.Error.Code == "" {
		return "", false
	}
	return decoded.Error.Code, true
}

func (m *Manager) writeAudit(event, signerKeyID string, success bool, code string, exitCode int, durationMs int64) {
	status := "rejected"
	if success {
		status = "success"
		code = ""
	}
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               m.nowFn().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            event,
		CommandID:        "",
		CatalogueVersion: 0,
		SignerKeyID:      signerKeyID,
		ParameterNames:   []string{},
		ParametersSHA256: "",
		Status:           status,
		ReasonCode:       code,
		ExitCode:         exitCode,
		DurationMs:       durationMs,
		AgentVersion:     buildinfo.Version,
	}
	if err := m.audit.Write(ev); err != nil {
		m.logLine("audit_unavailable (rotation outcome could not be recorded)")
	}
}

func (m *Manager) logLine(message string) {
	fmt.Fprintf(m.stderr, "sealrun serve: %s\n", message)
}

func canonicalKeyPEM(priv ed25519.PrivateKey) ([]byte, bool) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, false
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return out, out != nil
}

func canonicalCertPEM(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func pemDecodeSingle(data []byte, wantType string) (*pem.Block, []byte) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != wantType {
		return nil, rest
	}
	return block, rest
}

func readFileCapped(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("renewal: %s is not a readable capped file", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("renewal: %s is oversize", filepath.Base(path))
	}
	return data, nil
}

var renewResponseFields = map[string]bool{
	"protocol_version": true,
	"machine_id":       true,
	"certificate_pem":  true,
	"chain_pem":        true,
	"not_after":        true,
}

// strictObjectMap decodes one strict JSON object (duplicate
// and unknown keys rejected, no trailing data).
func strictObjectMap(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		out[key] = raw
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}

func strictString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// canonicalSerialOf renders a serial in the pinned
// canonical form (minimal big-endian hex, zero as "00").
func canonicalSerialOf(n *big.Int) string {
	if n == nil {
		return "00"
	}
	b := n.Bytes()
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return "00"
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexdigits[c>>4], hexdigits[c&0x0f])
	}
	return string(out)
}

func parseUTCText(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}
