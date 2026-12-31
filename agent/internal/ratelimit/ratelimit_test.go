package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var start = time.Now()

func TestBucketBurstAndRefill(t *testing.T) {
	l := New()
	allow := func(at time.Duration) bool { return l.Allow(start.Add(at), "a.b", 10*time.Second, false, 0) }
	for i := range Burst {
		if !allow(0) {
			t.Fatalf("burst %d refused", i)
		}
	}
	if allow(0) || allow(9*time.Second) {
		t.Fatal("allowed beyond burst")
	}
	if !allow(10*time.Second) || allow(10*time.Second) {
		t.Fatal("want exactly one refill")
	}
	for range Burst {
		if !allow(time.Hour) {
			t.Fatal("bucket not refilled")
		}
	}
	if allow(time.Hour) {
		t.Fatal("refill exceeded capacity")
	}
}

func TestReadOnlyHourlyWindow(t *testing.T) {
	l := New()
	allow := func(at time.Duration, id string) bool { return l.Allow(start.Add(at), id, time.Second, true, 2) }
	if !allow(0, "a.a") || !allow(time.Minute, "b.b") {
		t.Fatal("refused under the cap")
	}
	if allow(2*time.Minute, "c.c") || allow(59*time.Minute, "c.c") {
		t.Fatal("allowed over the cap")
	}
	if !l.Allow(start.Add(2*time.Minute), "d.d", time.Second, false, 2) {
		t.Fatal("non read-only command counted")
	}
	if !allow(time.Hour, "c.c") || allow(time.Hour, "c.c") {
		t.Fatal("want one slot after the first admission expires")
	}
}

func TestConcurrentAllow(t *testing.T) {
	l := New()
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.Allow(start, "a.b", time.Hour, true, 120) {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != Burst {
		t.Fatalf("admitted = %d, want %d", admitted.Load(), Burst)
	}
}
