package logsquery

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func sampleCursorState() cursorState {
	return cursorState{
		version:     1,
		bind:        strings.Repeat("a", 64),
		windowStart: testNow.Add(-time.Hour),
		windowEnd:   testNow,
		returned:    7,
		tupleCount:  2,
		tupleHash:   strings.Repeat("b", 64),
		prefixHash:  strings.Repeat("c", 64),
	}
}

func TestCursorRoundTrip(t *testing.T) {
	state := sampleCursorState()
	encoded, err := encodeCursor(state)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > 512 {
		t.Fatalf("cursor length %d > 512", len(encoded))
	}
	if strings.ContainsAny(encoded, "+/=\n") {
		t.Fatalf("cursor %q is not base64url", encoded)
	}
	decoded, err := decodeCursor(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.version != state.version || decoded.bind != state.bind ||
		!decoded.windowStart.Equal(state.windowStart) || !decoded.windowEnd.Equal(state.windowEnd) ||
		decoded.returned != state.returned || decoded.tupleCount != state.tupleCount ||
		decoded.tupleHash != state.tupleHash || decoded.prefixHash != state.prefixHash {
		t.Fatalf("round trip = %+v, want %+v", decoded, state)
	}
}

func TestCursorDecodeRejects(t *testing.T) {
	good, err := encodeCursor(sampleCursorState())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(good)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"empty":           "",
		"garbage":         "!!!not-base64!!!",
		"oversized":       strings.Repeat("a", 513),
		"padded":          good + "=",
		"truncated":       good[:len(good)-4],
		"trailing data":   base64.RawURLEncoding.EncodeToString(append(append([]byte{}, raw...), []byte(" {}")...)),
		"reordered keys":  base64.RawURLEncoding.EncodeToString([]byte(`{"b":"` + strings.Repeat("a", 64) + `","v":1,"ws":"2026-12-30T17:00:00Z","we":"2026-12-30T18:00:00Z","n":7,"c":2,"th":"` + strings.Repeat("b", 64) + `","ph":"` + strings.Repeat("c", 64) + `"}`)),
		"unknown version": base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"v":1`, `"v":2`, 1))),
		"zero returned":   base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"n":7`, `"n":0`, 1))),
		"count over n":    base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"c":2`, `"c":9`, 1))),
		"bad bind hex":    base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(raw), strings.Repeat("a", 64), strings.Repeat("A", 64), 1))),
		"unknown field":   base64.RawURLEncoding.EncodeToString([]byte(strings.TrimSuffix(string(raw), "}") + `,"x":1}`)),
		"not json":        base64.RawURLEncoding.EncodeToString([]byte("hello")),
	}
	for name, cursor := range cases {
		if _, err := decodeCursor(cursor); err == nil {
			t.Errorf("%s: decoded without error, want refusal", name)
		}
	}
}
