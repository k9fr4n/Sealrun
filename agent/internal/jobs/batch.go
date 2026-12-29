// Strict batch decoding (pipeline step 0).
//
// The poll response is exactly protocol_version ("1"),
// server_time (RFC 3339 UTC) and jobs (array of 0..10 envelope
// values). Unknown or duplicate top-level keys, trailing data,
// wrong types, a non-array jobs, more than 10 envelopes, a null
// required field, a bad server_time form or an over-long
// protocol_version reject the WHOLE batch: no job in it is
// processed, even a valid-looking prefix. Envelope internals are
// deliberately not judged here: each element's exact raw bytes
// are captured and judged independently at pipeline step 1.
//
// server_time is recorded for skew status only and is never
// used for any expiry decision; the local clock is the only
// clock. Its form is still strict batch framing.
package jobs

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
	"unicode/utf8"
)

var batchFields = map[string]bool{
	"protocol_version": true,
	"server_time":      true,
	"jobs":             true,
}

// decodeBatch strictly decodes a complete 200 body. It returns
// the exact raw bytes of each envelope element in received
// order plus the parsed server_time. ok=false is the whole-batch
// job_invalid rejection.
func decodeBatch(body []byte) (envelopes [][]byte, serverTime time.Time, ok bool) {
	if err := scanBatchShell(body); err != nil {
		return nil, time.Time{}, false
	}
	fields, parsed := objectFields(body, batchFields)
	if !parsed || len(fields) != len(batchFields) {
		return nil, time.Time{}, false
	}
	version, parsed := strictStringField(fields["protocol_version"])
	if !parsed || version != "1" {
		return nil, time.Time{}, false
	}
	serverTimeText, parsed := strictStringField(fields["server_time"])
	if !parsed {
		return nil, time.Time{}, false
	}
	serverTime, parsed = parseStrictUTC(serverTimeText)
	if !parsed {
		return nil, time.Time{}, false
	}
	envelopes, parsed = splitRawArray(fields["jobs"])
	if !parsed || len(envelopes) > maxBatchJobs {
		return nil, time.Time{}, false
	}
	return envelopes, serverTime, true
}

// scanBatchShell rejects BOM/invalid UTF-8, duplicate keys at the
// top level, and trailing data, without judging envelope
// internals (duplicate keys inside an envelope are that
// envelope's step-1 failure, not the batch's).
func scanBatchShell(body []byte) error {
	if len(body) == 0 {
		return errShell("empty")
	}
	if bytes.HasPrefix(body, utf8BOM) {
		return errShell("bom")
	}
	if !utf8.Valid(body) {
		return errShell("utf8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return errShell("token")
	}
	if delim, isDelim := tok.(json.Delim); !isDelim || delim != '{' {
		return errShell("not-object")
	}
	seen := map[string]struct{}{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return errShell("key")
		}
		key, isStr := keyTok.(string)
		if !isStr {
			return errShell("key-type")
		}
		if _, dup := seen[key]; dup {
			return errShell("duplicate-key")
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return errShell("value")
		}
	}
	tok, err = dec.Token()
	if err != nil {
		return errShell("close")
	}
	if delim, isDelim := tok.(json.Delim); !isDelim || delim != '}' {
		return errShell("close-type")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errShell("trailing")
	}
	return nil
}

type shellError string

func (e shellError) Error() string { return "jobs: batch shell: " + string(e) }

func errShell(s string) error { return shellError(s) }

// splitRawArray splits raw (exactly one JSON array, nothing
// before or after) into the exact raw bytes of each element, in
// order. A non-array value (object, string, number, null, bool)
// rejects.
func splitRawArray(raw []byte) ([][]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, false
	}
	var out [][]byte
	for dec.More() {
		// Decode one element: RawMessage carries the element's
		// exact bytes as they appear in the array (internal
		// whitespace preserved, surrounding whitespace and the
		// separator excluded).
		var elem json.RawMessage
		if err := dec.Decode(&elem); err != nil {
			return nil, false
		}
		out = append(out, append([]byte(nil), elem...))
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != ']' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	if out == nil {
		out = [][]byte{}
	}
	return out, true
}
