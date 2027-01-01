// One synchronisation attempt: conditional fetch, pinned response
// handling, verification through catalogue.VerifyAndAccept, atomic
// installation, snapshot swap, and exactly-once audit of rejections.
//
// Response handling (exhaustive, issue #25):
//
//   - 200 with a complete body within the 1 MiB cap: the body is
//     exactly one DSSE catalogue envelope, verified and installed.
//     A wrong Content-Type, or a complete body that is not a strict
//     envelope, is a catalogue_invalid rejection (one audit entry).
//   - 304 with an empty body: not modified; last-good kept, failure
//     counter resets, no audit entry. A 304 with a body is a
//     protocol violation (no audit entry).
//   - 404/401/403/429/5xx, redirects, oversized bodies and truncated
//     bodies: transport-class failures (shared backoff, no audit
//     entry, last-good kept). The truncated-versus-invalid line is
//     pinned: an I/O error while the transport reads the body means
//     the bytes never arrived (transport); a completely received
//     body that then fails strict decoding or verification is a
//     catalogue rejection.
//   - Other 4xx: protocol violation (backoff, no audit entry).
//   - TLS trust failure against the pinned bundle (the transport
//     layer's server_untrusted kind): exactly one server_untrusted
//     audit entry for the attempt, then backoff — the same rule the
//     heartbeat loop applies, written by this calling loop.
//
// Installation order is pinned: write the exact received bytes to a
// 0600 temporary file in the state directory (fsync, close), run
// verification-and-acceptance on the in-memory bytes (acceptance
// persists anti-rollback state before the catalogue file changes),
// rename over catalogue.json inside the state directory (the
// agent-writable location since amendment J'), fsync the directory
// where supported, and only then swap the snapshot and update
// status. Every failure removes the temporary file and keeps the
// last-good catalogue byte-identical.

package cataloguesync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/winservice"
)

type attemptKind int

const (
	kindAccepted attemptKind = iota
	kindNotModified
	kindRejected
	kindTransport
	kindProtocol
)

type attemptOutcome struct {
	kind       attemptKind
	reasonCode string
	retryAfter time.Duration
	startedAt  time.Time
}

// attempt runs one fetch-verify-install sequence. It is
// single-flight: the fetch mutex guarantees at most one attempt at
// a time however it was triggered. The parent shutdown context
// bounds the fetch with the grace behaviour matching the transport
// sibling (shutdown cancels the request after the grace period);
// install steps are abandoned only at step boundaries.
func (s *Syncer) attempt(parent context.Context) attemptOutcome {
	s.fetchMu.Lock()
	defer s.fetchMu.Unlock()

	realStart := time.Now()
	startedAt := s.nowFn()
	s.recordAttempt(startedAt)

	finish := func(o attemptOutcome) attemptOutcome {
		o.startedAt = startedAt
		prev := s.recordOutcome(o, s.nowFn())
		s.logOutcome(o, prev)
		return o
	}
	reject := func(code string, version uint64, signer string) attemptOutcome {
		s.auditRejection(code, version, signer, time.Since(realStart).Milliseconds())
		return finish(attemptOutcome{kind: kindRejected, reasonCode: code})
	}

	ctx, cancel := s.graceContext(parent)
	defer cancel()

	headers := map[string]string{}
	if etag := s.ifNoneMatch(); etag != "" {
		headers["If-None-Match"] = etag
	}
	res, err := s.client.Do(ctx, transport.Call{
		Method:       http.MethodGet,
		Path:         "/v1/catalogue",
		ResponseCap:  maxCatalogueResponseBytes,
		ExtraHeaders: headers,
	})
	if err != nil {
		kind, _ := transport.KindOf(err)
		switch kind {
		case transport.KindUntrusted:
			if te, ok := transport.AsError(err); ok && te != nil && transport.IsCertificateRevokedDetail(te.Detail) {
				// Amendment E: gate audited the transition.
				return finish(attemptOutcome{kind: kindTransport})
			}
			return reject(rejection.CodeServerUntrusted, 0, "")
		case transport.KindProtocol:
			return finish(attemptOutcome{kind: kindProtocol})
		default:
			// Includes truncated bodies, oversized bodies and
			// round-trip failures: the bytes never arrived
			// complete, so there is nothing to verify or reject.
			var retryAfter time.Duration
			if typed, ok := transport.AsError(err); ok {
				retryAfter = typed.RetryAfter
			}
			return finish(attemptOutcome{kind: kindTransport, retryAfter: retryAfter})
		}
	}

	switch {
	case res.StatusCode == http.StatusOK:
		// Continue to verification below.
	case res.StatusCode == http.StatusNotModified:
		if len(res.Body) != 0 || declaredContentLength(res.Header) > 0 {
			// A 304 with a body is a protocol violation. The
			// declared-length arm matters because Go's HTTP
			// transport discards wire bytes on 304 before they
			// reach the caller (verified by test probe): the
			// Content-Length header is the observable signal.
			// Sealrun's protocol pins an empty-body 304, so a
			// declared non-zero length is a body. An undeclared
			// (chunked) 304 body is discarded by the standard
			// library before it can be observed; it is inert —
			// never parsed, verified or installed — and is
			// documented as a residual in docs/catalogue-sync.md.
			return finish(attemptOutcome{kind: kindProtocol})
		}
		return finish(attemptOutcome{kind: kindNotModified})
	default:
		if res.StatusCode == http.StatusNotFound {
			// Pinned catalogue row: 404 is transport-class (this
			// server currently offers no catalogue), unlike the
			// heartbeat mapping's other-4xx protocol class.
			return finish(attemptOutcome{kind: kindTransport})
		}
		cerr := transport.ClassifyStatus(res.StatusCode, res.Header.Get("Retry-After"))
		if cerr == nil {
			return finish(attemptOutcome{kind: kindProtocol})
		}
		kind, _ := transport.KindOf(cerr)
		if kind == transport.KindProtocol {
			return finish(attemptOutcome{kind: kindProtocol})
		}
		var retryAfter time.Duration
		if typed, ok := transport.AsError(cerr); ok {
			retryAfter = typed.RetryAfter
		}
		return finish(attemptOutcome{kind: kindTransport, retryAfter: retryAfter})
	}

	// 200. A wrong Content-Type is a catalogue rejection, exactly
	// like a complete non-envelope body: the pinned table puts both
	// in the catalogue_invalid row, audited once.
	if !transport.ValidResponseContentType(res.Header.Get("Content-Type")) {
		return reject(rejection.CodeCatalogueInvalid, 0, "")
	}

	// Step 1: write the exact received bytes to a temporary file in
	// the state directory (amendment J': the same directory as
	// the destination, so the rename is atomic and needs no
	// write access to the read-only config directory). Any
	// failure removes it; the existing catalogue.json is
	// untouched.
	tmpPath, err := writeTempCatalogue(s.stateDir, res.Body)
	if err != nil {
		return reject(rejection.CodeCatalogueStateInvalid, 0, "")
	}
	removeTemp := func() { _ = os.Remove(tmpPath) }
	if parent.Err() != nil {
		removeTemp()
		return finish(attemptOutcome{kind: kindTransport})
	}

	// Step 2: load the trust store fresh from the local trust
	// directory (fail-closed v0.1 loader), then verify-and-accept.
	// Acceptance persists anti-rollback state before the catalogue
	// file changes. The trust store is loaded here — after the
	// fetch — exactly as the pinned verification order states:
	// trust lookup and signature verification precede any payload
	// parsing, inside VerifyAndAccept.
	var trustStore *catalogue.TrustStore
	var terr error
	if s.trustStoreFunc != nil {
		// Amendment I: the effective set (bootstrap or
		// bundle) is consulted per attempt, never captured
		// at startup. Expired bundle anchors are excluded
		// by the provider, so no new catalogue is accepted
		// under an expired catalogue key.
		trustStore, terr = s.trustStoreFunc()
	} else {
		trustStore, terr = catalogue.LoadTrustStore(s.trustDir)
	}
	if terr != nil {
		removeTemp()
		code := rejection.CodeOf(terr)
		if code != rejection.CodeCatalogueUnknownKey && code != rejection.CodeTrustStoreInvalid {
			code = rejection.CodeTrustStoreInvalid
		}
		return reject(code, 0, "")
	}
	var revokedFn func(keyID string) bool
	if s.revocationRevoked != nil {
		revokedFn = func(keyID string) bool { return s.revocationRevoked("catalogue", keyID) }
	}
	cat, verr := catalogue.VerifyAndAcceptWithVerifiedRevoked(res.Body, trustStore, s.stateDir, revokedFn)
	if verr != nil {
		removeTemp()
		code := rejection.CodeOf(verr)
		version, signer := uint64(0), ""
		if code == rejection.CodeTrustAnchorRevoked {
			// Amendment J: the signed catalogue's key is
			// revoked; audit the verified signer like the
			// rollback exposure (signature verified).
			if signerID := extractEnvelopeKeyID(res.Body); signerID != "" {
				signer = signerID
			}
		}
		if code == rejection.CodeCatalogueRollback && cat != nil {
			// The signature verified; only the version was
			// refused. Audit the attempted version and the
			// verified signer (the v0.1 rule).
			version, signer = cat.Version, cat.SignerKeyID
		} else if !knownCatalogueCode(code) {
			code = rejection.CodeCatalogueInvalid
		}
		return reject(code, version, signer)
	}

	// Accepted. Step boundary: abandon before the rename leaves
	// the new state persisted and the old file in force; the next
	// sync repairs via idempotent re-acceptance.
	if parent.Err() != nil {
		removeTemp()
		return finish(attemptOutcome{kind: kindTransport})
	}

	// Step 3: rename over catalogue.json, then fsync the directory
	// where supported. A failure here, after state persisted,
	// audits catalogue_state_invalid, keeps the old snapshot, and
	// never rewrites state backwards.
	if err := os.Rename(tmpPath, s.cataloguePath); err != nil {
		removeTemp()
		return reject(rejection.CodeCatalogueStateInvalid, cat.Version, cat.SignerKeyID)
	}
	syncStateDir(s.stateDir)

	// Step 4: swap the snapshot and update status — only now does
	// the new catalogue become visible.
	prev := s.holder.Current()
	snap := &Snapshot{
		Catalogue:     cat,
		Version:       cat.Version,
		PayloadSHA256: cat.PayloadSHA256,
		SignerKeyID:   cat.SignerKeyID,
		AcceptedAt:    s.nowFn(),
	}
	s.holder.publish(snap)
	s.setLastEnvelope(res.Body)
	s.recordPublished(snap)
	out := finish(attemptOutcome{kind: kindAccepted})
	s.logAccepted(snap, prev)
	return out
}

// logOutcome writes the transition stderr lines for one attempt
// outcome. Success after failures and the first failure of a run
// are transitions; a routine 304 writes no line. Rejection lines
// are written by auditRejection's caller path below via reject(),
// which goes through finish as kindRejected.
func (s *Syncer) logOutcome(out attemptOutcome, prevFailures int) {
	switch out.kind {
	case kindAccepted, kindNotModified:
		if prevFailures > 0 {
			s.logLine("catalogue sync recovered")
			winservice.LogEvent("Sealrun", 1004, winservice.EventInfo, "recovered")
		}
	case kindRejected:
		s.logLine(fmt.Sprintf("catalogue sync rejected (%s)", out.reasonCode))
	case kindTransport:
		if prevFailures == 0 {
			s.logLine("catalogue sync degraded (transport failure)")
			winservice.LogEvent("Sealrun", 1003, winservice.EventWarning, "degraded")
		}
	case kindProtocol:
		if prevFailures == 0 {
			s.logLine("catalogue sync degraded (protocol violation)")
			winservice.LogEvent("Sealrun", 1003, winservice.EventWarning, "degraded")
		}
	}
}

func (s *Syncer) logAccepted(snap *Snapshot, prev *Snapshot) {
	if prev == nil {
		s.logLine(fmt.Sprintf("catalogue accepted (version %d)", snap.Version))
		return
	}
	if prev.Version != snap.Version {
		s.logLine(fmt.Sprintf("catalogue changed (version %d -> %d)", prev.Version, snap.Version))
	}
}

func knownCatalogueCode(code string) bool {
	switch code {
	case rejection.CodeCatalogueInvalid,
		rejection.CodeCatalogueUnknownKey,
		rejection.CodeCatalogueSignatureInvalid,
		rejection.CodeCatalogueRollback,
		rejection.CodeCatalogueStateInvalid,
		rejection.CodeTrustStoreInvalid,
		rejection.CodeTrustAnchorRevoked:
		return true
	}
	return false
}

// extractEnvelopeKeyID pulls the signer keyid from a
// signature-verified envelope for audit correlation.
func extractEnvelopeKeyID(envelope []byte) string {
	var env struct {
		Signatures []struct {
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil || len(env.Signatures) != 1 {
		return ""
	}
	return env.Signatures[0].KeyID
}

// auditRejection writes exactly one rejection entry in the pinned
// empty job/command shape. A write failure is reported as
// audit_unavailable on stderr; the caller still refuses and backs
// off, and nothing is installed or swapped for that attempt.
func (s *Syncer) auditRejection(code string, version uint64, signer string, durationMs int64) {
	if durationMs < 0 {
		durationMs = 0
	}
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               s.nowFn().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            audit.EventRejection,
		CommandID:        "",
		CatalogueVersion: version,
		SignerKeyID:      signer,
		ParameterNames:   []string{},
		ParametersSHA256: "",
		Status:           "rejected",
		ReasonCode:       code,
		ExitCode:         3,
		DurationMs:       durationMs,
		AgentVersion:     buildinfo.Version,
	}
	if err := s.audit.Write(ev); err != nil {
		s.logLine("catalogue sync audit_unavailable (rejection could not be recorded)")
	}
}

// graceContext derives the per-attempt context the way the
// transport heartbeat loop does: the attempt runs under its own
// context, and when the parent shutdown context is cancelled the
// attempt gets the grace period to finish before cancellation (the
// client's configured request timeout still bounds it throughout).
func (s *Syncer) graceContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	stop := make(chan struct{})
	go func() {
		select {
		case <-parent.Done():
			timer := time.NewTimer(s.grace)
			defer timer.Stop()
			select {
			case <-timer.C:
				cancel()
			case <-stop:
			}
		case <-stop:
		}
	}()
	return ctx, func() {
		close(stop)
		cancel()
	}
}

// writeTempCatalogue writes body to a temporary file in dir created
// 0600, fully written, fsynced and closed. On any failure the
// temporary file is removed and no existing file is touched.
func writeTempCatalogue(dir string, body []byte) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, "catalogue.json.tmp-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	fail := func(err error) (string, error) {
		_ = tmp.Close()
		_ = os.Remove(name)
		return "", err
	}
	if _, err := tmp.Write(body); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// syncStateDir fsyncs the state directory where supported
// (Linux), as in v0.1 state persistence. Errors are deliberately
// ignored: the rename has already happened.
func syncStateDir(dir string) {
	if runtime.GOOS != "linux" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// ifNoneMatch returns the pinned conditional header value, or ""
// when it must be omitted. The value is exactly the quoted
// catalogue_sha256 from local accepted state — never a
// server-supplied ETag, which is ignored. It is sent only when a
// snapshot is in force and the on-disk catalogue.json is still the
// envelope that snapshot was installed from: after a crash between
// state persistence and installation, or after an administrator
// deletes the file, the usable catalogue is not what state claims,
// so the validator is omitted and the re-delivery repairs the
// file. On first sync (nothing accepted) it is always omitted.
func (s *Syncer) ifNoneMatch() string {
	if s.holder.Current() == nil {
		return ""
	}
	s.envelopeMu.RLock()
	last := append([]byte(nil), s.lastEnvelope...)
	s.envelopeMu.RUnlock()
	if len(last) == 0 {
		return ""
	}
	data, err := readCatalogueFileBounded(s.cataloguePath)
	if err != nil || !bytes.Equal(data, last) {
		return ""
	}
	sha, ok := readAcceptedSHA256(s.stateDir)
	if !ok {
		return ""
	}
	return `"` + sha + `"`
}

func readCatalogueFileBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxCatalogueResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCatalogueResponseBytes {
		return nil, errors.New("cataloguesync: catalogue file exceeds cap")
	}
	return data, nil
}

// readAcceptedSHA256 strictly reads catalogue_sha256 from the
// anti-rollback state file. Any defect (missing, corrupt, oversize,
// unknown fields, malformed hash/version/timestamp) reports false:
// the caller omits the validator and the following verification
// fails closed on its own terms.
func readAcceptedSHA256(stateDir string) (string, bool) {
	path := filepath.Join(stateDir, paths.CatalogueStateFileName)
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, (4<<10)+1))
	if err != nil || len(data) > 4<<10 {
		return "", false
	}
	var state struct {
		LastAcceptedVersion uint64 `json:"last_accepted_version"`
		CatalogueSHA256     string `json:"catalogue_sha256"`
		SignerKeyID         string `json:"signer_key_id"`
		AcceptedAt          string `json:"accepted_at"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		return "", false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", false
	}
	if state.LastAcceptedVersion == 0 ||
		!isLowerHex64(state.CatalogueSHA256) || !isLowerHex64(state.SignerKeyID) {
		return "", false
	}
	if _, err := time.Parse(time.RFC3339Nano, state.AcceptedAt); err != nil {
		return "", false
	}
	return state.CatalogueSHA256, true
}

// declaredContentLength parses the Content-Length response header
// as a plain non-negative decimal, or 0 when absent or malformed.
func declaredContentLength(h http.Header) int64 {
	v := h.Get("Content-Length")
	if v == "" {
		return 0
	}
	var n int64
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return 0
		}
		if n <= (1 << 20) {
			n = n*10 + int64(v[i]-'0')
		}
	}
	return n
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
