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
	tokens   int
	capacity int
	last     time.Time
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
// executions and is ignored unless readOnly is set. The bucket
// capacity is the pinned Burst.
func (l *Limiter) Allow(now time.Time, id string, interval time.Duration, readOnly bool, hourly int) bool {
	return l.AllowBurst(now, id, interval, readOnly, hourly, Burst)
}

// AllowBurst is Allow with a per-command bucket capacity: a burst
// outside 1..5 falls back to Burst. The capacity recorded when a
// bucket is first used wins for that bucket's lifetime, except a
// later smaller capacity clamps its tokens immediately (a bucket
// can never hold more tokens than the current contract allows).
func (l *Limiter) AllowBurst(now time.Time, id string, interval time.Duration, readOnly bool, hourly int, burst int) bool {
	if burst < 1 || burst > Burst {
		burst = Burst
	}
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
			b = &bucket{tokens: burst, capacity: burst, last: now}
			l.buckets[id] = b
		}
		if burst < b.capacity {
			b.capacity = burst
			if b.tokens > b.capacity {
				b.tokens = b.capacity
			}
		}
		if refill := int(now.Sub(b.last) / interval); refill > 0 {
			b.tokens = min(b.capacity, b.tokens+refill)
			b.last = b.last.Add(time.Duration(refill) * interval)
		}
		if b.tokens == b.capacity {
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
