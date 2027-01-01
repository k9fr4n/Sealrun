package logsquery

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"
)

// cursorState is the decoded form of the opaque pagination
// cursor. It binds the exact filter set and the fixed
// first-page window by hash, and carries position counters
// only: no message text, no provider string and no path.
type cursorState struct {
	version     int
	bind        string
	windowStart time.Time
	windowEnd   time.Time
	// returned is the count of matching items already
	// returned across all earlier pages.
	returned int
	// tupleCount is the count of already-returned items
	// sharing the last returned item's exact sort tuple.
	tupleCount int
	// tupleHash identifies the last returned item's sort
	// tuple (timestamp, event_id, provider, level) by hash.
	tupleHash string
	// prefixHash chains the fingerprints of every returned
	// item in order.
	prefixHash string
}

type cursorWire struct {
	V  int    `json:"v"`
	B  string `json:"b"`
	WS string `json:"ws"`
	WE string `json:"we"`
	N  int    `json:"n"`
	C  int    `json:"c"`
	TH string `json:"th"`
	PH string `json:"ph"`
}

// encodeCursor serialises state as strict base64url JSON.
// The encoding is bounded by construction (fixed-size
// hashes and timestamps), well below the 512-character cap.
func encodeCursor(state cursorState) (string, error) {
	raw, err := json.Marshal(cursorWire{
		V:  state.version,
		B:  state.bind,
		WS: state.windowStart.UTC().Format(time.RFC3339),
		WE: state.windowEnd.UTC().Format(time.RFC3339),
		N:  state.returned,
		C:  state.tupleCount,
		TH: state.tupleHash,
		PH: state.prefixHash,
	})
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	if len(encoded) > maxCursorChars {
		return "", parametersInvalid()
	}
	return encoded, nil
}

// decodeCursor parses and strictly validates a cursor.
// Malformed, oversized and unknown-version cursors are
// parameters_invalid. The binding hash itself is checked
// by the caller against the effective filters and window.
func decodeCursor(encoded string) (cursorState, error) {
	invalid := func() (cursorState, error) { return cursorState{}, parametersInvalid() }
	if len(encoded) > maxCursorChars || encoded == "" {
		return invalid()
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return invalid()
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wire cursorWire
	if err := decoder.Decode(&wire); err != nil {
		return invalid()
	}
	if _, err := decoder.Token(); err != io.EOF {
		return invalid()
	}
	if wire.V != 1 {
		return invalid()
	}
	if !isLowerHex64(wire.B) || !isLowerHex64(wire.TH) || !isLowerHex64(wire.PH) {
		return invalid()
	}
	start, err := time.Parse(time.RFC3339, wire.WS)
	if err != nil {
		return invalid()
	}
	end, err := time.Parse(time.RFC3339, wire.WE)
	if err != nil {
		return invalid()
	}
	if !start.Before(end) || end.Sub(start) > 86400*time.Second {
		return invalid()
	}
	if wire.N < 1 || wire.C < 1 || wire.C > wire.N {
		return invalid()
	}
	// Canonical re-encoding must reproduce the input
	// exactly, so field order and number spellings are
	// pinned to what encodeCursor produces.
	canonical, err := json.Marshal(cursorWire{
		V: wire.V, B: wire.B, WS: wire.WS, WE: wire.WE,
		N: wire.N, C: wire.C, TH: wire.TH, PH: wire.PH,
	})
	if err != nil || !bytes.Equal(raw, canonical) {
		return invalid()
	}
	return cursorState{
		version:     wire.V,
		bind:        wire.B,
		windowStart: start.UTC().Truncate(time.Second),
		windowEnd:   end.UTC().Truncate(time.Second),
		returned:    wire.N,
		tupleCount:  wire.C,
		tupleHash:   wire.TH,
		prefixHash:  wire.PH,
	}, nil
}

func isLowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
