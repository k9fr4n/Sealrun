// Package trustsync polls GET /v1/trust-anchors and
// feeds each role bundle to the trustanchor store
// (issue #44): startup, every 6 hours, and on heartbeat
// bundle-version hints (clamped, never trusted). The
// server is only a courier: acceptance decisions and
// audit entries happen per bundle against locally held
// trust, exactly one entry per acceptance or rejection;
// transport failures and idempotent re-fetches produce
// no entry.
package trustsync

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/trustanchor"
)

const (
	maxTrustAnchorsResponseBytes = 256 << 10
	pollInterval                 = 6 * time.Hour
	minHintInterval              = 60 * time.Second
	defaultBackoffInitial        = 5 * time.Second
	defaultBackoffMax            = 300 * time.Second
)

// AuditWriter is the audit sink (transport.AuditWriter shape).
type AuditWriter interface {
	Write(ev audit.Event) error
}

// BootstrapFunc supplies the version-0 effective set for
// a role, consulted per fetch (never captured once).
type BootstrapFunc func(role string) trustanchor.EffectiveSet

// Config carries trustsync dependencies.
type Config struct {
	StateDir    string
	AgentConfig config.Config
	Holder      *transport.Holder
	Store       trustanchor.Store
	Bootstrap   BootstrapFunc
	Audit       AuditWriter
	Stderr      io.Writer
	Now         func() time.Time
	BackoffRand io.Reader
	JitterRand  io.Reader
	GracePeriod time.Duration
	// SerialGate, when set, is preserved across the
	// CA-pool client rebuild (issue #45 amendment E).
	SerialGate *transport.SerialRevocationGate
}

// Loop is the trust-anchor polling loop.
type Loop struct {
	stateDir   string
	cfg        config.Config
	holder     *transport.Holder
	store      trustanchor.Store
	bootstrap  BootstrapFunc
	audit      AuditWriter
	stderr     io.Writer
	nowFn      func() time.Time
	grace      time.Duration
	backoff    transport.Backoff
	jitterRand io.Reader
	serialGate *transport.SerialRevocationGate

	mu        sync.Mutex
	etag      string
	failures  int
	lastStart time.Time

	triggerCh chan struct{}
	fetchMu   sync.Mutex // single-flight
}

// NewLoop builds a polling loop.
func NewLoop(cfg Config) (*Loop, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("trustsync: state directory is empty")
	}
	if cfg.Holder == nil {
		return nil, errors.New("trustsync: holder is nil")
	}
	if cfg.Bootstrap == nil {
		return nil, errors.New("trustsync: bootstrap func is nil")
	}
	if cfg.Audit == nil {
		return nil, errors.New("trustsync: audit writer is nil")
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	grace := cfg.GracePeriod
	if grace <= 0 {
		grace = 5 * time.Second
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
	return &Loop{
		stateDir:   cfg.StateDir,
		cfg:        cfg.AgentConfig,
		holder:     cfg.Holder,
		store:      cfg.Store,
		bootstrap:  cfg.Bootstrap,
		audit:      cfg.Audit,
		stderr:     stderr,
		nowFn:      nowFn,
		grace:      grace,
		backoff:    backoff,
		jitterRand: jitterRand,
		serialGate: cfg.SerialGate,
		triggerCh:  make(chan struct{}, 1),
	}, nil
}

func secondsOr(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

// Run polls at startup, every 6 hours, and on clamped
// heartbeat hints, under the serve shutdown context.
func (l *Loop) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if ctx.Err() != nil {
			return
		}
		out := l.attempt(ctx)
		if ctx.Err() != nil {
			return
		}
		delay := l.postAttemptDelay(out)
		if !l.wait(ctx, out.startedAt, delay) {
			return
		}
	}
}

type attemptOutcome struct {
	startedAt  time.Time
	success    bool
	retryAfter time.Duration
}

func (l *Loop) postAttemptDelay(out attemptOutcome) time.Duration {
	if out.success {
		delay := transport.JitterTenPercent(pollInterval, l.jitterRand)
		if floor := out.startedAt.Add(minHintInterval).Sub(l.nowFn()); floor > delay {
			delay = floor
		}
		if delay < 0 {
			delay = 0
		}
		return delay
	}
	l.mu.Lock()
	failures := l.failures
	l.mu.Unlock()
	return l.backoff.Delay(failures, out.retryAfter)
}

func (l *Loop) wait(ctx context.Context, lastStart time.Time, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	remaining := delay
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-l.triggerCh:
			floor := lastStart.Add(minHintInterval).Sub(l.nowFn())
			if floor <= 0 {
				return true
			}
			if floor < remaining {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(floor)
				remaining = floor
			}
		}
	}
}

// OnTrustBundleHints queues a fetch when any hinted
// version exceeds the accepted version. The hint is never
// trusted beyond triggering (clamped in wait).
func (l *Loop) OnTrustBundleHints(hints transport.TrustBundleVersions) {
	versions := l.store.Versions()
	trigger := hints.Catalogue > versions[trustanchor.RoleCatalogue] ||
		hints.JobSigning > versions[trustanchor.RoleJobSigning] ||
		hints.Operator > versions[trustanchor.RoleOperator] ||
		hints.Update > versions[trustanchor.RoleUpdate] ||
		hints.CA > versions[trustanchor.RoleCA]
	if !trigger {
		return
	}
	select {
	case l.triggerCh <- struct{}{}:
	default:
	}
}

// attempt runs one fetch-accept sequence, single-flight.
func (l *Loop) attempt(parent context.Context) attemptOutcome {
	l.fetchMu.Lock()
	defer l.fetchMu.Unlock()
	startedAt := l.nowFn()
	l.mu.Lock()
	l.lastStart = startedAt
	etag := l.etag
	l.mu.Unlock()

	ctx, cancel := l.graceContext(parent)
	defer cancel()

	headers := map[string]string{}
	if etag != "" {
		headers["If-None-Match"] = etag
	}
	res, err := l.holder.Do(ctx, transport.Call{
		Method:       http.MethodGet,
		Path:         "/v1/trust-anchors",
		ResponseCap:  maxTrustAnchorsResponseBytes,
		ExtraHeaders: headers,
	})
	if err != nil {
		kind, _ := transport.KindOf(err)
		if kind == transport.KindUntrusted {
			if te, ok := transport.AsError(err); ok && te != nil && transport.IsCertificateRevokedDetail(te.Detail) {
				// Amendment E: gate audited the transition.
			} else {
				// Exactly one server_untrusted entry for the
				// fetch attempt, mirroring catalogue sync.
				l.writeRejectionEvent(rejection.CodeServerUntrusted, "")
				l.logLine("trust-anchor fetch server_untrusted")
			}
		}
		return l.failOutcome(startedAt, retryAfterOf(err))
	}
	switch {
	case res.StatusCode == http.StatusOK:
		// Process below.
	case res.StatusCode == http.StatusNotModified:
		if len(res.Body) != 0 {
			return l.failOutcome(startedAt, 0)
		}
		return l.succeedOutcome(startedAt)
	default:
		if res.StatusCode == http.StatusNotFound {
			// Pinned row: 404 is backoff, current material
			// stays in force, no audit entry.
			return l.failOutcome(startedAt, 0)
		}
		cerr := transport.ClassifyStatus(res.StatusCode, res.Header.Get("Retry-After"))
		if cerr != nil {
			if kind, _ := transport.KindOf(cerr); kind == transport.KindUntrusted {
				l.writeRejectionEvent(rejection.CodeServerUntrusted, "")
			}
		}
		return l.failOutcome(startedAt, retryAfterOf(cerr))
	}
	if !transport.ValidResponseContentType(res.Header.Get("Content-Type")) {
		return l.failOutcome(startedAt, 0)
	}
	bundles, ok := decodeTrustAnchorsResponse(res.Body)
	if !ok {
		return l.failOutcome(startedAt, 0)
	}
	l.mu.Lock()
	l.etag = res.Header.Get("ETag")
	l.mu.Unlock()

	roles := make([]string, 0, len(bundles))
	for role := range bundles {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	anyRejected := false
	for _, role := range roles {
		if l.processBundle(role, bundles[role]) {
			anyRejected = true
		}
	}
	if anyRejected {
		return l.failOutcome(startedAt, 0)
	}
	return l.succeedOutcome(startedAt)
}

func (l *Loop) succeedOutcome(startedAt time.Time) attemptOutcome {
	l.mu.Lock()
	l.failures = 0
	l.mu.Unlock()
	return attemptOutcome{startedAt: startedAt, success: true}
}

func (l *Loop) failOutcome(startedAt time.Time, retryAfter time.Duration) attemptOutcome {
	l.mu.Lock()
	l.failures++
	l.mu.Unlock()
	return attemptOutcome{startedAt: startedAt, retryAfter: retryAfter}
}

func retryAfterOf(err error) time.Duration {
	if err == nil {
		return 0
	}
	if typed, ok := transport.AsError(err); ok {
		return typed.RetryAfter
	}
	return 0
}

// processBundle accepts or rejects one role bundle,
// auditing exactly one entry on acceptance (non-idempotent
// only) or rejection. It reports whether rejected.
func (l *Loop) processBundle(role string, envelope json.RawMessage) bool {
	start := time.Now()
	result, rej := l.store.Accept(role, envelope, l.bootstrap(role), l.nowFn())
	durationMs := time.Since(start).Milliseconds()
	if rej != nil {
		l.writeTrustEvent(role, rej.SignerKeyID, false, rej.Code, 3, durationMs)
		l.logLine(fmt.Sprintf("trust_rotation_%s rejected (%s)", role, rej.Code))
		return true
	}
	if result.Idempotent {
		return false
	}
	l.writeTrustEvent(role, result.SignerKeyID, true, "", 0, durationMs)
	l.logLine(fmt.Sprintf("trust_rotation_%s accepted (bundle_version %d)", role, result.BundleVersion))
	if role == trustanchor.RoleCA {
		l.rebuildClientOnCA()
	}
	return false
}

// rebuildClientOnCA rebuilds the holder client on the
// accepted CA pool (amendment D), preserving the signer
// pair. A rebuild failure keeps the previous client; the
// new pool takes effect on the next restart through
// LoadMaterial.
func (l *Loop) rebuildClientOnCA() {
	snap := l.holder.Get()
	if snap.Client == nil {
		return
	}
	bootstrap := l.bootstrap(trustanchor.RoleCA)
	poolEntries := bootstrap.Entries()
	var bootstrapCerts []*x509.Certificate
	for _, e := range poolEntries {
		if e.Certificate != nil {
			bootstrapCerts = append(bootstrapCerts, e.Certificate)
		}
	}
	pool, accepted, err := l.store.EffectiveCA(bootstrapCerts)
	if err != nil || !accepted {
		l.logLine("trust_rotation_ca accepted but pool rebuild unavailable; previous client kept")
		return
	}
	material := snap.Material
	material.Bundle = pool
	client, err := transport.NewClientWithGate(l.cfg, material, l.serialGate)
	if err != nil {
		l.logLine("trust_rotation_ca accepted but client rebuild failed; previous client kept")
		return
	}
	old := snap.Client
	snap.Client = client
	snap.Material = material
	l.holder.Swap(snap)
	old.CloseIdleConnections()
}

func (l *Loop) graceContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		select {
		case <-parent.Done():
			timer := time.NewTimer(l.grace)
			defer timer.Stop()
			select {
			case <-timer.C:
				cancel()
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func eventForRole(role string) string {
	switch role {
	case trustanchor.RoleCatalogue:
		return audit.EventTrustRotationCatalogue
	case trustanchor.RoleJobSigning:
		return audit.EventTrustRotationJobSigning
	case trustanchor.RoleOperator:
		return audit.EventTrustRotationOperator
	case trustanchor.RoleUpdate:
		return audit.EventTrustRotationUpdate
	default:
		return audit.EventTrustRotationCA
	}
}

func (l *Loop) writeTrustEvent(role, signerKeyID string, success bool, code string, exitCode int, durationMs int64) {
	status := "rejected"
	if success {
		status = "success"
		code = ""
	}
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               l.nowFn().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            eventForRole(role),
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
	if err := l.audit.Write(ev); err != nil {
		l.logLine("audit_unavailable (trust rotation outcome could not be recorded)")
	}
}

func (l *Loop) writeRejectionEvent(code, signerKeyID string) {
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               l.nowFn().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            audit.EventRejection,
		CommandID:        "",
		CatalogueVersion: 0,
		SignerKeyID:      signerKeyID,
		ParameterNames:   []string{},
		ParametersSHA256: "",
		Status:           "rejected",
		ReasonCode:       code,
		ExitCode:         3,
		DurationMs:       0,
		AgentVersion:     buildinfo.Version,
	}
	if err := l.audit.Write(ev); err != nil {
		l.logLine("audit_unavailable (trust fetch refusal could not be recorded)")
	}
}

func (l *Loop) logLine(message string) {
	fmt.Fprintf(l.stderr, "sealrun serve: %s\n", message)
}

var trustAnchorsFields = map[string]bool{
	"protocol_version": true,
	"bundles":          true,
}

// decodeTrustAnchorsResponse strictly decodes the fetch
// response: exactly protocol_version plus bundles, a map
// from pinned role names to envelope objects. Unknown
// roles reject the whole response as a protocol violation
// (no partial acceptance).
func decodeTrustAnchorsResponse(body []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	fields, ok := strictObjectMap(body, trustAnchorsFields)
	if !ok || len(fields) != len(trustAnchorsFields) {
		return nil, false
	}
	version, ok := strictString(fields["protocol_version"])
	if !ok || version != "1" {
		return nil, false
	}
	var bundles map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(fields["bundles"]))
	if err := dec.Decode(&bundles); err != nil || bundles == nil {
		return nil, false
	}
	if err := decTrailing(dec); err != nil {
		return nil, false
	}
	for role := range bundles {
		if !trustanchor.IsRole(role) {
			return nil, false
		}
	}
	return bundles, true
}

func decTrailing(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}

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
