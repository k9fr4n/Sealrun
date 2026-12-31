// Package ratelimit bounds how often managed jobs execute: a token
// bucket per command and a sliding one-hour window shared by every
// read-only command. State lives for the process lifetime only.
package ratelimit

import (
	"sync"
	"time"
)

// Burst is the capacity of each per-command bucket.
const Burst = 5

type bucket struct {
	tokens int
	last   time.Time
}

// Limiter is safe for concurrent use.
type Limiter struct {
	mu       sync.Mutex
	buckets  map[string]*bucket
	readOnly []time.Time
}

// New returns a limiter with full buckets.
func New() *Limiter { return &Limiter{buckets: map[string]*bucket{}} }

// Allow admits one execution of command id and consumes from every
// limit that applies, or consumes nothing and returns false. A zero
// interval means no per-command bucket; hourly caps read-only
// executions and is ignored unless readOnly is set.
func (l *Limiter) Allow(now time.Time, id string, interval time.Duration, readOnly bool, hourly int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if readOnly {
		expired := 0
		for expired < len(l.readOnly) && now.Sub(l.readOnly[expired]) >= time.Hour {
			expired++
		}
		l.readOnly = l.readOnly[expired:]
		if len(l.readOnly) >= hourly {
			return false
		}
	}
	if interval > 0 {
		b := l.buckets[id]
		if b == nil {
			b = &bucket{tokens: Burst, last: now}
			l.buckets[id] = b
		}
		if refill := int(now.Sub(b.last) / interval); refill > 0 {
			b.tokens = min(Burst, b.tokens+refill)
			b.last = b.last.Add(time.Duration(refill) * interval)
		}
		if b.tokens == Burst {
			b.last = now
		}
		if b.tokens == 0 {
			return false
		}
		b.tokens--
	}
	if readOnly {
		l.readOnly = append(l.readOnly, now)
	}
	return true
}
