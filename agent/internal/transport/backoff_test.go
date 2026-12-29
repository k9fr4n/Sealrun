package transport

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

// zeroReader yields all-zero bytes: every draw is exactly 0.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// maxReader yields all-0xFF bytes: every draw is maximal.
type maxReader struct{}

func (maxReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0xff
	}
	return len(p), nil
}

// errReader always fails.
type errReader struct{}

func (errReader) Read(p []byte) (int, error) { return 0, errTestRand }

var errTestRand = errString("rand failure")

type errString string

func (e errString) Error() string { return string(e) }

func TestBackoffNominalTable(t *testing.T) {
	b, err := NewBackoff(5*time.Second, 300*time.Second, zeroReader{})
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{
		5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second,
		80 * time.Second, 160 * time.Second, 300 * time.Second, 300 * time.Second,
		300 * time.Second, 300 * time.Second,
	}
	for i, w := range want {
		if got := b.Nominal(i + 1); got != w {
			t.Errorf("Nominal(%d) = %v, want %v", i+1, got, w)
		}
	}
	// Counts below 1 behave as the first failure.
	if got := b.Nominal(0); got != 5*time.Second {
		t.Errorf("Nominal(0) = %v, want 5s", got)
	}
	// Custom bounds: doubling stops at the configured max.
	b2, err := NewBackoff(2*time.Second, 9*time.Second, zeroReader{})
	if err != nil {
		t.Fatal(err)
	}
	for n, w := range map[int]time.Duration{1: 2 * time.Second, 2: 4 * time.Second, 3: 8 * time.Second, 4: 9 * time.Second, 9: 9 * time.Second} {
		if got := b2.Nominal(n); got != w {
			t.Errorf("custom Nominal(%d) = %v, want %v", n, got, w)
		}
	}
	// Invalid construction is refused.
	if _, err := NewBackoff(0, time.Second, nil); err == nil {
		t.Error("NewBackoff(0, ...) succeeded, want error")
	}
	if _, err := NewBackoff(10*time.Second, 5*time.Second, nil); err == nil {
		t.Error("NewBackoff with max < initial succeeded, want error")
	}
}

func TestBackoffFullJitterBounds(t *testing.T) {
	// Zero draw: exactly nominal/2.
	b, err := NewBackoff(5*time.Second, 300*time.Second, zeroReader{})
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 8; n++ {
		nominal := b.Nominal(n)
		if got, want := b.Delay(n, 0), nominal/2; got != want {
			t.Errorf("Delay(%d) with zero draw = %v, want exactly nominal/2 %v", n, got, want)
		}
	}
	// Maximal draw: just below nominal, never above it.
	bMax, err := NewBackoff(5*time.Second, 300*time.Second, maxReader{})
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 8; n++ {
		nominal := bMax.Nominal(n)
		got := bMax.Delay(n, 0)
		if got < nominal/2 || got >= nominal {
			t.Errorf("Delay(%d) with max draw = %v, want in [%v, %v)", n, got, nominal/2, nominal)
		}
		if got < nominal-time.Millisecond {
			t.Errorf("Delay(%d) with max draw = %v, want within 1ms below nominal %v", n, got, nominal)
		}
	}
	// Real crypto/rand draws stay inside [nominal/2, nominal].
	bReal, err := NewBackoff(5*time.Second, 300*time.Second, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 8; n++ {
		nominal := bReal.Nominal(n)
		for i := 0; i < 50; i++ {
			got := bReal.Delay(n, 0)
			if got < nominal/2 || got >= nominal {
				t.Fatalf("Delay(%d) = %v outside [%v, %v)", n, got, nominal/2, nominal)
			}
		}
	}
	// A failing randomness source falls back to nominal/2.
	bErr, err := NewBackoff(5*time.Second, 300*time.Second, errReader{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := bErr.Delay(2, 0), 5*time.Second; got != want {
		t.Errorf("Delay with failing rand = %v, want nominal/2 %v", got, want)
	}
}

func TestBackoffRetryAfterReplacesOneDelay(t *testing.T) {
	b, err := NewBackoff(5*time.Second, 300*time.Second, maxReader{})
	if err != nil {
		t.Fatal(err)
	}
	// A clamped Retry-After wins exactly, at any failure count,
	// regardless of the draw.
	for _, n := range []int{1, 2, 7} {
		if got := b.Delay(n, 30*time.Second); got != 30*time.Second {
			t.Errorf("Delay(%d, 30s) = %v, want exactly 30s", n, got)
		}
		if got := b.Delay(n, 300*time.Second); got != 300*time.Second {
			t.Errorf("Delay(%d, 300s) = %v, want exactly 300s", n, got)
		}
	}
	// Defensive clamping of an out-of-range replacement.
	if got := b.Delay(1, time.Second); got != 30*time.Second {
		t.Errorf("Delay(1, 1s) = %v, want clamped 30s", got)
	}
	if got := b.Delay(1, time.Hour); got != 300*time.Second {
		t.Errorf("Delay(1, 1h) = %v, want clamped 300s", got)
	}
	// A zero replacement means normal backoff.
	if got := b.Delay(1, 0); got >= 5*time.Second || got < 2500*time.Millisecond {
		t.Errorf("Delay(1, 0) = %v, want jittered first backoff in [2.5s, 5s)", got)
	}
}

func TestParseRetryAfter(t *testing.T) {
	tests := []struct {
		header string
		want   time.Duration
	}{
		{"", 0},
		{"1", 30 * time.Second},
		{"29", 30 * time.Second},
		{"30", 30 * time.Second},
		{"42", 42 * time.Second},
		{"300", 300 * time.Second},
		{"301", 300 * time.Second},
		{"99999", 300 * time.Second},
		{"99999999999999999999999999", 300 * time.Second},
		{"0", 30 * time.Second},
		{" 42 ", 42 * time.Second},
		{"garbage", 0},
		{"-5", 0},
		{"+30", 0},
		{"30.5", 0},
		{"Wed, 21 Oct 2015 07:28:00 GMT", 0}, // HTTP-date form ignored
		{"30 seconds", 0},
	}
	for _, tc := range tests {
		if got := parseRetryAfter(tc.header); got != tc.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", tc.header, got, tc.want)
		}
	}
}

func TestJitterTenPercentBounds(t *testing.T) {
	d := 60 * time.Second
	// Zero draw: exactly d - (d/5)/2 = d - 6s = 54s.
	if got, want := JitterTenPercent(d, zeroReader{}), 54*time.Second; got != want {
		t.Errorf("JitterTenPercent with zero draw = %v, want %v", got, want)
	}
	// Maximal draw: just below 1.1d, never above.
	got := JitterTenPercent(d, maxReader{})
	if got < 54*time.Second || got >= 66*time.Second {
		t.Errorf("JitterTenPercent with max draw = %v, want in [54s, 66s)", got)
	}
	// Real draws stay within ±10%.
	for i := 0; i < 200; i++ {
		got := JitterTenPercent(d, rand.Reader)
		if got < 54*time.Second || got >= 66*time.Second {
			t.Fatalf("JitterTenPercent = %v outside [54s, 66s)", got)
		}
	}
	// Zero draw on a hint-scale duration: exact lower bound.
	if got, want := JitterTenPercent(30*time.Second, zeroReader{}), 27*time.Second; got != want {
		t.Errorf("JitterTenPercent(30s, zero) = %v, want %v", got, want)
	}
	// Failing randomness returns d unchanged; non-positive stays.
	if got := JitterTenPercent(d, errReader{}); got != d {
		t.Errorf("JitterTenPercent with failing rand = %v, want %v", got, d)
	}
	if got := JitterTenPercent(0, zeroReader{}); got != 0 {
		t.Errorf("JitterTenPercent(0) = %v, want 0", got)
	}
}

func TestClampHintSeconds(t *testing.T) {
	tests := []struct {
		hint int64
		want time.Duration
	}{
		{0, 30 * time.Second},
		{1, 30 * time.Second},
		{29, 30 * time.Second},
		{30, 30 * time.Second},
		{60, 60 * time.Second},
		{300, 300 * time.Second},
		{301, 300 * time.Second},
		{86400, 300 * time.Second},
	}
	for _, tc := range tests {
		if got := ClampHintSeconds(tc.hint); got != tc.want {
			t.Errorf("ClampHintSeconds(%d) = %v, want %v", tc.hint, got, tc.want)
		}
	}
}

func TestDeterministicReaderSequence(t *testing.T) {
	// A scripted reader makes the jitter sequence reproducible:
	// bytes are consumed eight at a time, little-endian.
	data := bytes.Repeat([]byte{0x00}, 8)
	data = append(data, bytes.Repeat([]byte{0xff}, 8)...)
	b, err := NewBackoff(10*time.Second, 10*time.Second, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := b.Delay(1, 0), 5*time.Second; got != want {
		t.Errorf("first scripted delay = %v, want exactly 5s (nominal/2)", got)
	}
	got := b.Delay(1, 0)
	if got <= 5*time.Second || got >= 10*time.Second {
		t.Errorf("second scripted delay = %v, want in (5s, 10s)", got)
	}
	// Exhausted source: fallback to nominal/2, still bounded.
	if got, want := b.Delay(1, 0), 5*time.Second; got != want {
		t.Errorf("exhausted-source delay = %v, want fallback %v", got, want)
	}
}
