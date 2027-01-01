package datacontract

import (
	"bytes"
	"encoding/base64"
	"encoding/json"

	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	maxCursorChars   = 512
	maxCursorBytes   = 384
	maxLastKeyLength = 256
)

// Bounds of the limit parameter; commands may declare a lower maximum.
const (
	DefaultLimit = 100
	MaxLimit     = 500
)

// Paginate returns the page of items following cursor. items must be
// sorted by ascending key with unique keys; an empty cursor starts at
// the beginning.
func Paginate[T any](items []T, limit int, cursor string, binding CursorBinding, key func(T) string, validKey func(string) bool) ([]T, Page, error) {
	if limit < 1 || limit > MaxLimit {
		return nil, Page{}, rejection.New(rejection.CodeParametersInvalid, "limit is out of bounds")
	}
	start := 0
	if cursor != "" {
		lastKey, err := DecodeCursor(cursor, binding, validKey)
		if err != nil {
			return nil, Page{}, err
		}
		for start < len(items) && key(items[start]) <= lastKey {
			start++
		}
	}
	end := min(start+limit, len(items))
	out := append([]T{}, items[start:end]...)
	page := Page{Limit: limit, Returned: len(out), Truncated: end < len(items)}
	if page.Truncated {
		next, err := EncodeCursor(binding, key(items[end-1]))
		if err != nil {
			return nil, Page{}, err
		}
		page.NextCursor = &next
	}
	return out, page, nil
}

// Page is the pagination block of a paginated command.
type Page struct {
	Limit      int     `json:"limit"`
	Returned   int     `json:"returned"`
	NextCursor *string `json:"next_cursor"`
	Truncated  bool    `json:"truncated"`
}

// CursorBinding identifies what a cursor is valid for.
type CursorBinding struct {
	Command       string
	SchemaVersion int
	FilterSHA256  string
}

type cursor struct {
	V             int    `json:"v"`
	Command       string `json:"command"`
	SchemaVersion int    `json:"schema_version"`
	FilterSHA256  string `json:"filter_sha256"`
	LastKey       string `json:"last_key"`
}

func cursorInvalid() error {
	return rejection.New(rejection.CodeParametersInvalid, "cursor is invalid")
}

// FilterSHA256 hashes the canonical effective parameters without cursor
// and limit, so the page size may change between pages but filters may
// not.
func FilterSHA256(params json.RawMessage) (string, error) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(params, &fields); err != nil {
		return "", rejection.New(rejection.CodeParametersInvalid, "parameters are not an object")
	}
	delete(fields, "cursor")
	delete(fields, "limit")
	filters, err := json.Marshal(fields)
	if err != nil {
		return "", rejection.New(rejection.CodeParametersInvalid, "parameters cannot be encoded")
	}
	digest, _, err := operatorauth.ParametersDigest(filters)
	if err != nil {
		return "", rejection.New(rejection.CodeParametersInvalid, "parameters have no canonical form")
	}
	return digest, nil
}

// EncodeCursor returns the cursor resuming after lastKey.
func EncodeCursor(binding CursorBinding, lastKey string) (string, error) {
	raw, err := json.Marshal(cursor{1, binding.Command, binding.SchemaVersion, binding.FilterSHA256, lastKey})
	if err != nil || lastKey == "" || len(lastKey) > maxLastKeyLength || len(raw) > maxCursorBytes {
		return "", cursorInvalid()
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodeCursor returns the last key of a cursor. Only the exact
// encoding produced by EncodeCursor for this binding is accepted;
// validKey is the command's sort key grammar.
func DecodeCursor(encoded string, binding CursorBinding, validKey func(string) bool) (string, error) {
	if len(encoded) > maxCursorChars {
		return "", cursorInvalid()
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) > maxCursorBytes || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return "", cursorInvalid()
	}
	var decoded cursor
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return "", cursorInvalid()
	}
	canonical, err := json.Marshal(cursor{1, binding.Command, binding.SchemaVersion, binding.FilterSHA256, decoded.LastKey})
	if err != nil || !bytes.Equal(raw, canonical) || decoded.LastKey == "" ||
		len(decoded.LastKey) > maxLastKeyLength || validKey == nil || !validKey(decoded.LastKey) {
		return "", cursorInvalid()
	}
	return decoded.LastKey, nil
}
