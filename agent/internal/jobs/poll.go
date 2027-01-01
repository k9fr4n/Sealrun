// The polling loop and one-poll exchange.
//
// Schedule (exact): first poll immediately at loop start;
// afterwards the configured job poll interval with ±10% jitter,
// with the 5-second floor across all triggers (schedule, hint,
// startup). Failures use the shared transport backoff unchanged
// (nominal min(300s, 5s·2^(n−1)) at the configured bounds, full
// jitter in [nominal/2, nominal], clamped Retry-After on 429
// replacing the computed delay for that retry). A successfully
// processed batch — including an empty one and a batch of
// rejections, which still proves the server reachable and
// speaking protocol — resets the failure counter. Whole-batch
// rejections are processed exchanges and likewise reset it; the
// pinned exceptions that back off are transport/protocol
// failures, store errors and audit-write failures.
//
// Single-flight: PollOnce serialises on a mutex and Run is one
// sequential goroutine. Triggers during a poll or a wait
// coalesce into at most one follow-up poll in the buffered
// trigger slot, subject to the floor. Verification is
// sequential in received order inside PollOnce.
package jobs

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// PollOutcome tokens recorded in status. They are fixed strings
// carrying no peer data.
const (
	outcomeSuccess           = "success"
	outcomeTransportFailure  = "transport_failure"
	outcomeProtocolViolation = "protocol_violation"
	outcomeServerUntrusted   = "server_untrusted"
	outcomeStoreError        = "store_error"
	outcomeAuditUnavailable  = "audit_unavailable"
	outcomeCancelled         = "cancelled"
)

// PollOnce performs exactly one poll: fetch GET /v1/jobs over
// the mTLS transport (no query, no body, no capacity hint),
// classify the HTTP exchange by the pinned transport rules,
// decode the batch strictly, verify envelopes sequentially and
// hand verified jobs to the Store. It is single-flight: concurrent
// calls serialise. The returned outcome token drives backoff in
// Run: "success" (including a batch of rejections and a
// whole-batch rejection) resets the failure counter; every
// other token increments it.
func (p *Poller) PollOnce(ctx context.Context) string {
	if ctx == nil {
		ctx = context.Background()
	}
	p.pollMu.Lock()
	defer p.pollMu.Unlock()
	return p.pollOnce(ctx).outcome
}

func (p *Poller) pollOnce(ctx context.Context) batchOutcome {
	realStart := time.Now()
	pollAt := p.nowFn()
	res, err := p.client.Do(ctx, transport.Call{
		Method:      http.MethodGet,
		Path:        "/v1/jobs",
		ResponseCap: maxBatchBodyBytes,
		Timeout:     p.timeout,
	})
	if err != nil {
		// An oversized complete 200 body is the pinned
		// whole-batch job_invalid (step 0), not a transport
		// failure: the transport refused it unparsed at the
		// 256 KiB cap, and this loop owns its audit entry. Any
		// other typed status keeps transport classification.
		if typed, ok := transport.AsError(err); ok && typed.Detail == "response-too-large" && typed.StatusCode == http.StatusOK {
			out := p.rejectWholeBatch(realStart)
			p.recordPoll(pollAt, out)
			return out
		}
		kind, _ := transport.KindOf(err)
		out := p.transportFailureOutcome(kind, err)
		p.recordPoll(pollAt, out)
		return out
	}
	if cerr := transport.ClassifyStatus(res.StatusCode, res.Header.Get("Retry-After")); cerr != nil {
		kind, _ := transport.KindOf(cerr)
		out := p.transportFailureOutcome(kind, cerr)
		p.recordPoll(pollAt, out)
		return out
	}
	// 200 from here. A wrong Content-Type on a complete 200 body
	// is the whole-batch rejection (the catalogue endpoint's
	// pinned analogue); no job in the batch is processed.
	if !transport.ValidResponseContentType(res.Header.Get("Content-Type")) {
		out := p.rejectWholeBatch(realStart)
		p.recordPoll(pollAt, out)
		return out
	}
	if enc := res.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		out := batchOutcome{outcome: outcomeProtocolViolation}
		p.logLine("job poll degraded (protocol violation)")
		p.recordPoll(pollAt, out)
		return out
	}
	envelopes, _, ok := decodeBatch(res.Body)
	if !ok {
		out := p.rejectWholeBatch(realStart)
		p.recordPoll(pollAt, out)
		return out
	}
	p.addBatch()
	out := p.processBatch(ctx, envelopes)
	p.recordPoll(pollAt, out)
	return out
}

// transportFailureOutcome maps a classified transport error to a
// poll outcome. server_untrusted deliberately adds NO audit
// entry here: the transport layer keeps its own entry for its
// attempts, and this issue adds none for the jobs exchange.
func (p *Poller) transportFailureOutcome(kind transport.Kind, err error) batchOutcome {
	var retryAfter time.Duration
	if typed, ok := transport.AsError(err); ok {
		retryAfter = typed.RetryAfter
	}
	switch kind {
	case transport.KindUntrusted:
		p.logLine("job poll degraded (server_untrusted)")
		return batchOutcome{outcome: outcomeServerUntrusted, retryAfter: retryAfter}
	case transport.KindProtocol:
		p.logLine("job poll degraded (protocol violation)")
		return batchOutcome{outcome: outcomeProtocolViolation, retryAfter: retryAfter}
	default:
		p.logLine("job poll degraded (transport failure)")
		return batchOutcome{outcome: outcomeTransportFailure, retryAfter: retryAfter}
	}
}

// recordPoll folds one poll outcome into status.
func (p *Poller) recordPoll(at time.Time, out batchOutcome) {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.LastPollAt = at
	p.status.LastOutcome = out.outcome
	if out.success() {
		p.status.ConsecutiveFailures = 0
	} else if out.outcome != outcomeCancelled {
		p.status.ConsecutiveFailures++
	}
}

func (p *Poller) failures() int {
	p.statusMu.RLock()
	defer p.statusMu.RUnlock()
	return p.status.ConsecutiveFailures
}

func (p *Poller) addBatch() {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.BatchesProcessed++
}

func (p *Poller) addAccepted() {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.JobsAccepted++
}

// sensitiveRefusalCodes are the phase-3 operator-authorisation
// refusal codes counted separately in SensitiveRefusals status.
// Sensitive jobs refused earlier (policy/parameters/state codes)
// are counted in JobsRejected, which covers every code.
var sensitiveRefusalCodes = map[string]bool{
	rejection.CodeOperatorAuthorisationMissing:    true,
	rejection.CodeOperatorAuthorisationInvalid:    true,
	rejection.CodeOperatorAuthorisationUnknownKey: true,
	rejection.CodeOperatorAuthorisationExpired:    true,
	rejection.CodeOperatorAuthorisationMismatch:   true,
	rejection.CodeOperatorAuthorisationReplayed:   true,
	rejection.CodeTrustAnchorRevoked:              true,
}

func (p *Poller) addRejected(code string) {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.JobsRejected[code]++
	if sensitiveRefusalCodes[code] {
		p.status.SensitiveRefusals[code]++
	}
}

func (p *Poller) addDuplicate() {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.JobsDuplicate++
}

func (p *Poller) addDeferred(n uint64) {
	if n == 0 {
		return
	}
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.JobsDeferred += n
}

func (p *Poller) setNextDelay(d time.Duration) {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.NextDelay = d
}

func (p *Poller) logLine(message string) {
	fmt.Fprintf(p.stderr, "sealrun serve: %s\n", message)
}

// --- scheduling -------------------------------------------------

// successDelay is the wait after a successfully processed poll:
// the jittered configured interval, never shorter than the poll
// floor measured from the poll start.
func (p *Poller) successDelay(startedAt, now time.Time) time.Duration {
	delay := transport.JitterTenPercent(p.interval, p.jitterRand)
	return p.applyFloor(delay, startedAt, now)
}

// failureDelay is the wait after a failed poll: the shared
// backoff for the current consecutive-failure count (Retry-After
// honoured when present), never shorter than the poll floor
// measured from the poll start.
func (p *Poller) failureDelay(failures int, retryAfter time.Duration, startedAt, now time.Time) time.Duration {
	delay := p.backoff.Delay(failures, retryAfter)
	return p.applyFloor(delay, startedAt, now)
}

func (p *Poller) applyFloor(delay time.Duration, startedAt, now time.Time) time.Duration {
	if floor := startedAt.Add(p.minInterval).Sub(now); floor > delay {
		delay = floor
	}
	if delay < 0 {
		delay = 0
	}
	return delay
}

// nextDelay computes the wait before the next poll from the
// just-finished poll's outcome.
func (p *Poller) nextDelay(out batchOutcome, startedAt, now time.Time) time.Duration {
	if out.success() {
		return p.successDelay(startedAt, now)
	}
	return p.failureDelay(p.failures(), out.retryAfter, startedAt, now)
}

// Run executes the polling loop until ctx is cancelled. The
// first poll runs immediately. Each attempt runs under a
// grace-aware context (shutdown cancels it after the grace
// period); waits are monotonic timers that a Trigger
// accelerates to the poll floor but never below it.
func (p *Poller) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if ctx.Err() != nil {
			return
		}
		startedAt := p.nowFn()
		attemptCtx, cancel := p.graceContext(ctx)
		out := p.runPoll(attemptCtx)
		cancel()
		if ctx.Err() != nil {
			return
		}
		delay := p.nextDelay(out, startedAt, p.nowFn())
		p.setNextDelay(delay)
		if !p.wait(ctx, startedAt, delay) {
			return
		}
	}
}

// runPoll is PollOnce returning the full scheduling outcome
// (including a 429 Retry-After) for Run.
func (p *Poller) runPoll(ctx context.Context) batchOutcome {
	p.pollMu.Lock()
	defer p.pollMu.Unlock()
	return p.pollOnce(ctx)
}

// wait blocks for delay or ctx cancellation, returning false on
// shutdown. A trigger received during the wait accelerates the
// next poll to the floor (last poll start + minimum interval)
// when that is sooner; it never postpones a scheduled poll and
// never fires before the floor.
func (p *Poller) wait(ctx context.Context, lastStart time.Time, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	remaining := delay
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-p.triggerCh:
			floor := lastStart.Add(p.minInterval).Sub(p.nowFn())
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

// graceContext mirrors the transport/catalogue loops: when the
// shutdown context is cancelled, the attempt gets the grace
// period to finish before its context is cancelled.
func (p *Poller) graceContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	stop := make(chan struct{})
	go func() {
		select {
		case <-parent.Done():
			timer := time.NewTimer(p.grace)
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
