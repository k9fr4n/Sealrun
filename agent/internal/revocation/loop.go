package revocation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

const (
	maxRevocationsResponseBytes = 1 << 20
	pollInterval                = time.Hour
	minHintInterval             = 60 * time.Second
	defaultBackoffInitial       = 5 * time.Second
	defaultBackoffMax           = 300 * time.Second
)

// LoopConfig carries fetch-loop dependencies.
type LoopConfig struct {
	Store       *Store
	Holder      *transport.Holder
	AgentConfig config.Config
	Audit       AuditWriter
	Stderr      io.Writer
	Now         func() time.Time
	BackoffRand io.Reader
	JitterRand  io.Reader
	GracePeriod time.Duration
}

// Loop is the single-flight GET /v1/revocations polling
// loop: first fetch at startup (the caller may run
// AttemptOnce before admitting work), hourly with jitter,
// heartbeat-hint acceleration clamped to one fetch per 60
// seconds across all triggers.
type Loop struct {
	store      *Store
	holder     *transport.Holder
	cfg        config.Config
	audit      AuditWriter
	stderr     io.Writer
	nowFn      func() time.Time
	grace      time.Duration
	backoff    transport.Backoff
	jitterRand io.Reader

	mu        sync.Mutex
	failures  int
	lastStart time.Time

	triggerCh chan struct{}
	fetchMu   sync.Mutex
}

// NewLoop builds the fetch loop.
func NewLoop(cfg LoopConfig) (*Loop, error) {
	if cfg.Store == nil {
		return nil, errors.New("revocation: store is nil")
	}
	if cfg.Holder == nil {
		return nil, errors.New("revocation: holder is nil")
	}
	if cfg.Audit == nil {
		return nil, errors.New("revocation: audit writer is nil")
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
	if jitterRand == nil {
		jitterRand = cfg.BackoffRand
	}
	return &Loop{
		store: cfg.Store, holder: cfg.Holder, cfg: cfg.AgentConfig,
		audit: cfg.Audit, stderr: stderr, nowFn: nowFn, grace: grace,
		backoff: backoff, jitterRand: jitterRand,
		triggerCh: make(chan struct{}, 1),
	}, nil
}

func secondsOr(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

func (l *Loop) logLine(message string) {
	fmt.Fprintf(l.stderr, "sealrun serve: %s\n", message)
}

// OnRevocationHints queues a fetch when any hinted version
// exceeds the accepted version. The hint is never trusted
// beyond triggering (clamped in wait).
func (l *Loop) OnRevocationHints(versions map[string]uint64) {
	accepted := l.store.Versions()
	trigger := false
	for role, v := range versions {
		if v > accepted[role] {
			trigger = true
			break
		}
	}
	if !trigger {
		return
	}
	select {
	case l.triggerCh <- struct{}{}:
	default:
	}
}

// Run polls until ctx is cancelled: an immediate first
// attempt, then the pinned schedule.
func (l *Loop) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if ctx.Err() != nil {
			return
		}
		out := l.AttemptOnce(ctx)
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

func (l *Loop) succeedOutcome(startedAt time.Time) attemptOutcome {
	l.mu.Lock()
	l.failures = 0
	l.mu.Unlock()
	l.store.SetLastFetch(startedAt, "success")
	return attemptOutcome{startedAt: startedAt, success: true}
}

func (l *Loop) failOutcome(startedAt time.Time, retryAfter time.Duration, result string) attemptOutcome {
	l.mu.Lock()
	l.failures++
	l.mu.Unlock()
	l.store.SetLastFetch(startedAt, result)
	return attemptOutcome{startedAt: startedAt, retryAfter: retryAfter}
}

// AttemptOnce runs one fetch-accept-audit sequence,
// single-flight. Exported so serve wiring can run the
// first fetch before the first job poll (pinned order).
func (l *Loop) AttemptOnce(parent context.Context) attemptOutcome {
	if parent == nil {
		parent = context.Background()
	}
	l.fetchMu.Lock()
	defer l.fetchMu.Unlock()
	startedAt := l.nowFn()
	l.mu.Lock()
	l.lastStart = startedAt
	l.mu.Unlock()
	if l.store.Corrupt() {
		return l.failOutcome(startedAt, 0, "corrupt_state")
	}
	ctx, cancel := l.graceContext(parent)
	defer cancel()
	res, err := l.holder.Do(ctx, transport.Call{
		Method:      http.MethodGet,
		Path:        "/v1/revocations",
		ResponseCap: maxRevocationsResponseBytes,
	})
	if err != nil {
		detail := ""
		if te, ok := transport.AsError(err); ok && te != nil {
			detail = te.Detail
		}
		kind, _ := transport.KindOf(err)
		if kind == transport.KindUntrusted && !transport.IsCertificateRevokedDetail(detail) {
			l.writeRejectionEvent(rejection.CodeServerUntrusted, "")
			l.logLine("revocation fetch server_untrusted")
		}
		return l.failOutcome(startedAt, retryAfterOf(err), "transport_failure")
	}
	switch {
	case res.StatusCode == http.StatusOK:
		// Process below.
	case res.StatusCode >= 300 && res.StatusCode < 400:
		// 304, redirects: protocol violations, no audit.
		return l.failOutcome(startedAt, 0, "protocol_violation")
	case res.StatusCode == 404 || res.StatusCode == 401 || res.StatusCode == 403 ||
		res.StatusCode == 429 || (res.StatusCode >= 500 && res.StatusCode < 600):
		cerr := transport.ClassifyStatus(res.StatusCode, res.Header.Get("Retry-After"))
		return l.failOutcome(startedAt, retryAfterOf(cerr), "transport_failure")
	default:
		return l.failOutcome(startedAt, 0, "protocol_violation")
	}
	if !transport.ValidResponseContentType(res.Header.Get("Content-Type")) {
		l.writeRejectionEvent(rejection.CodeTrustStoreInvalid, "")
		return l.failOutcome(startedAt, 0, rejection.CodeTrustStoreInvalid)
	}
	envelopes, ok := decodeRevocationsResponse(res.Body)
	if !ok {
		l.writeRejectionEvent(rejection.CodeTrustStoreInvalid, "")
		return l.failOutcome(startedAt, 0, rejection.CodeTrustStoreInvalid)
	}
	outcomes := l.store.AcceptBundle(envelopes)
	anyRejected := false
	for _, oc := range outcomes {
		l.auditOutcome(oc, startedAt)
		if oc.Code != "" {
			anyRejected = true
		}
	}
	if anyRejected {
		return l.failOutcome(startedAt, 0, "rejected")
	}
	return l.succeedOutcome(startedAt)
}

// auditOutcome writes the exactly-one audit entry for an
// acceptance (accept-then-audit) or a rejection.
func (l *Loop) auditOutcome(oc AcceptOutcome, startedAt time.Time) {
	now := l.nowFn()
	durationMs := now.Sub(startedAt).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}
	mk := func(event, status, code, signer string, exit int) audit.Event {
		return audit.Event{
			SchemaVersion:    2,
			TS:               now.UTC().Format(time.RFC3339Nano),
			JobID:            "",
			Event:            event,
			CommandID:        "",
			CatalogueVersion: 0,
			SignerKeyID:      signer,
			ParameterNames:   []string{},
			ParametersSHA256: "",
			Status:           status,
			ReasonCode:       code,
			ExitCode:         exit,
			DurationMs:       durationMs,
			AgentVersion:     agentVersion(),
		}
	}
	if oc.Idempotent {
		return
	}
	if oc.Accepted {
		ev := mk(RoleEvent(oc.Role), "success", "", oc.SignerKeyID, 0)
		if err := l.audit.Write(ev); err != nil {
			l.logLine("audit_unavailable (revocation acceptance could not be recorded)")
		}
		l.logLine(fmt.Sprintf("revocation_%s accepted (list_version %d)", oc.Role, oc.ListVersion))
		return
	}
	// Rejection: role event when the role is known after
	// phase 1, else the merged rejection shape.
	event := audit.EventRejection
	signer := ""
	if oc.Role != "" {
		event = RoleEvent(oc.Role)
		signer = oc.SignerKeyID
	}
	ev := mk(event, "rejected", oc.Code, signer, 3)
	if err := l.audit.Write(ev); err != nil {
		l.logLine("audit_unavailable (revocation rejection could not be recorded)")
	}
	roleLabel := oc.Role
	if roleLabel == "" {
		roleLabel = "unknown"
	}
	l.logLine(fmt.Sprintf("revocation_%s rejected (%s)", roleLabel, oc.Code))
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
		AgentVersion:     agentVersion(),
	}
	if err := l.audit.Write(ev); err != nil {
		l.logLine("audit_unavailable (revocation refusal could not be recorded)")
	}
}

func agentVersion() string { return buildinfo.Version }

func retryAfterOf(err error) time.Duration {
	if err == nil {
		return 0
	}
	if typed, ok := transport.AsError(err); ok && typed != nil {
		return typed.RetryAfter
	}
	return 0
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

var wrapperFields = map[string]bool{"protocol_version": true, "lists": true}

// decodeRevocationsResponse strictly decodes the courier
// wrapper: exactly protocol_version plus lists, at most
// five envelopes. Any framing defect rejects the bundle.
func decodeRevocationsResponse(body []byte) ([][]byte, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	fields, ok := strictObjectMap(body, wrapperFields)
	if !ok || len(fields) != len(wrapperFields) {
		return nil, false
	}
	pv, ok := strictString(fields["protocol_version"])
	if !ok || pv != "1" {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(fields["lists"]))
	var lists []json.RawMessage
	if err := dec.Decode(&lists); err != nil || lists == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	if len(lists) > 5 {
		return nil, false
	}
	out := make([][]byte, len(lists))
	for i, raw := range lists {
		out[i] = append([]byte(nil), raw...)
	}
	return out, true
}
