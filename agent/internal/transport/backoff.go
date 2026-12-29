// Shared exponential backoff with full jitter.
//
// One algorithm, used by the heartbeat loop now and by the
// catalogue-sync and job-polling loops later, unchanged: the
// nominal delay for consecutive failure n (1-based) is
// min(max, initial * 2^(n-1)) — at the defaults (5s, 300s) that is
// 5, 10, 20, 40, 80, 160, 300, 300, ... — and the actual delay is
// uniform in [nominal/2, nominal]. A clamped Retry-After replaces
// the computed delay for that one retry while the failure counter
// still increments (the caller owns the counter and resets it on
// success). Randomness comes from crypto/rand in production; the
// reader is injectable so tests are deterministic. math/rand with
// a time seed is never used.
//
// Timers are the caller's time.Timer values (monotonic), so wall
// clock changes never shorten or lengthen a pending delay.
package transport

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"time"
)

// Backoff computes capped exponential delays with full jitter.
// The zero value is not usable; construct with NewBackoff.
type Backoff struct {
	initial time.Duration
	max     time.Duration
	randSrc io.Reader // nil means crypto/rand.Reader
}

// NewBackoff returns a Backoff with the given initial and maximum
// nominal delays. randSrc supplies eight bytes per draw; nil uses
// crypto/rand. initial must be positive and max at least initial.
func NewBackoff(initial, max time.Duration, randSrc io.Reader) (Backoff, error) {
	if initial <= 0 {
		return Backoff{}, errors.New("transport: backoff initial delay must be positive")
	}
	if max < initial {
		return Backoff{}, errors.New("transport: backoff max delay must be at least the initial delay")
	}
	return Backoff{initial: initial, max: max, randSrc: randSrc}, nil
}

// Nominal returns the unjittered delay for the given 1-based
// consecutive failure count: min(max, initial * 2^(n-1)). Counts
// below 1 are treated as 1.
func (b Backoff) Nominal(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := b.initial
	for i := 1; i < failures; i++ {
		if d >= b.max || d > b.max/2 {
			return b.max
		}
		d *= 2
	}
	if d > b.max {
		return b.max
	}
	return d
}

// Delay returns the actual wait after the given 1-based
// consecutive failure count. A positive retryAfter (already parsed
// and clamped by parseRetryAfter; clamped again here defensively)
// replaces the computed delay for this one retry. Otherwise the
// delay is the nominal value with full jitter in
// [nominal/2, nominal). A randomness failure falls back to the
// lower bound, nominal/2, which is always a safe delay.
func (b Backoff) Delay(failures int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return clampDuration(retryAfter, 30*time.Second, 300*time.Second)
	}
	nominal := b.Nominal(failures)
	half := nominal / 2
	span := nominal - half
	offset, ok := drawFraction(b.randSrc, span)
	if !ok {
		return half
	}
	return half + offset
}

// JitterTenPercent applies the pinned ±10% uniform jitter used for
// successful-schedule delays (heartbeat hints and configured
// intervals): the result is uniform in [0.9d, 1.1d). A randomness
// failure returns d unchanged.
func JitterTenPercent(d time.Duration, randSrc io.Reader) time.Duration {
	if d <= 0 {
		return d
	}
	span := d / 5 // 20% of d, split as -10%..+10%
	base := d - span/2
	offset, ok := drawFraction(randSrc, span)
	if !ok {
		return d
	}
	return base + offset
}

// drawFraction returns a uniform value in [0, span) scaled from
// eight random bytes. ok is false when the source cannot supply
// eight bytes.
func drawFraction(randSrc io.Reader, span time.Duration) (time.Duration, bool) {
	if span <= 0 {
		return 0, true
	}
	u, ok := readUint64(randSrc)
	if !ok {
		return 0, false
	}
	// offset = floor(u * span / 2^64), computed with the 128-bit
	// product's high word; the result is < span for u < 2^64.
	_, hi := bits.Mul64(u, uint64(span))
	if hi >= uint64(span) {
		// span can exceed 2^63 only for absurd durations; the
		// high word then overflows the target range. Saturation
		// to just below span keeps the bound. (All pinned
		// durations are seconds-scale, so this is unreachable in
		// production wiring.)
		return span - 1, true
	}
	return time.Duration(hi), true
}

func readUint64(randSrc io.Reader) (uint64, bool) {
	if randSrc == nil {
		randSrc = rand.Reader
	}
	var buf [8]byte
	if _, err := io.ReadFull(randSrc, buf[:]); err != nil {
		return 0, false
	}
	return binary.LittleEndian.Uint64(buf[:]), true
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}
