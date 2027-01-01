// The scheduling loop: one goroutine under the serve shutdown
// context. The first attempt runs immediately. After a success
// (accepted or not modified) the next attempt waits the configured
// catalogue sync interval with ±10% uniform jitter, never less
// than the minimum trigger interval since the last attempt start.
// After any failure — transport failure, protocol violation or
// catalogue rejection alike — the shared transport backoff applies
// unchanged (nominal min(backoff_max, backoff_initial×2^(n−1)),
// full jitter, clamped Retry-After honoured on its 429 retry; the
// counter resets on success).
//
// Triggers (heartbeat hints and RequestSync) never pile up: the
// trigger channel holds at most one pending trigger, so triggers
// arriving during an attempt or a wait coalesce into at most one
// follow-up attempt. A hint-triggered follow-up fires promptly but
// never before the minimum trigger interval (60 seconds by
// default) has elapsed since the previous attempt started, across
// all trigger sources. A hint at or below the local snapshot
// version triggers nothing and is never obeyed as a downgrade.

package cataloguesync

import (
	"context"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// Run executes the scheduling loop until ctx is cancelled. The
// first sync attempt runs immediately (StartupLoad has already
// published any usable local catalogue before Run is called).
// Shutdown during a fetch cancels the request context after the
// grace period; shutdown during install abandons the sequence at
// a step boundary (see attempt).
func (s *Syncer) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if ctx.Err() != nil {
			return
		}
		out := s.attempt(ctx)
		if ctx.Err() != nil {
			return
		}
		delay := s.postAttemptDelay(out)
		s.setNextDelay(delay)
		if !s.wait(ctx, out, delay) {
			return
		}
	}
}

// postAttemptDelay computes the wait before the next scheduled
// attempt after out: the jittered configured interval after a
// success, the shared backoff after a failure.
func (s *Syncer) postAttemptDelay(out attemptOutcome) time.Duration {
	if out.kind == kindAccepted || out.kind == kindNotModified {
		delay := transport.JitterTenPercent(s.interval, s.jitterRand)
		// The minimum trigger interval bounds every non-backoff
		// attempt spacing, jitter included.
		if floor := out.startedAt.Add(s.minTrigger).Sub(s.nowFn()); floor > delay {
			delay = floor
		}
		if delay < 0 {
			delay = 0
		}
		return delay
	}
	return s.backoff.Delay(s.failures(), out.retryAfter)
}

// wait blocks for delay or until ctx is cancelled, returning false
// on shutdown. A trigger received during the wait accelerates the
// next attempt to the trigger floor (last attempt start plus the
// minimum trigger interval) when that is sooner than the scheduled
// time; it never postpones a scheduled attempt and never fires
// before the floor. It returns true when the next attempt should
// run now.
func (s *Syncer) wait(ctx context.Context, last attemptOutcome, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	remaining := delay
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-s.triggerCh:
			floor := last.startedAt.Add(s.minTrigger).Sub(s.nowFn())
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
			// Otherwise the scheduled attempt is sooner than
			// the floor and already satisfies this trigger;
			// further triggers keep coalescing into the same
			// buffered slot.
		}
	}
}

// RequestSync queues one synchronisation attempt at the next
// opportunity the schedule allows (subject to the minimum trigger
// interval after the previous attempt started). It never blocks
// and never spawns a goroutine: repeated calls while an attempt is
// in flight or a trigger is already pending coalesce into at most
// one follow-up attempt. Job verification (a later issue) uses
// this when a job needs a newer catalogue than the snapshot in
// force.
func (s *Syncer) RequestSync() {
	select {
	case s.triggerCh <- struct{}{}:
	default:
	}
}

// TriggerHint applies a heartbeat catalogue_version hint: a hint
// greater than the snapshot version in force queues a prompt sync
// attempt (subject to the minimum trigger interval in wait); a
// hint equal to or lower than the local version triggers nothing
// and is never obeyed as a downgrade. It never blocks.
func (s *Syncer) TriggerHint(hint uint64) {
	if hint <= s.CatalogueVersion() {
		return
	}
	s.RequestSync()
}

// OnCatalogueHint is the transport.Serve hint callback spelling of
// TriggerHint.
func (s *Syncer) OnCatalogueHint(hint uint64) {
	s.TriggerHint(hint)
}
