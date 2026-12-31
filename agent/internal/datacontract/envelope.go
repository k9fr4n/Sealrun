// Package datacontract implements the common shape of command result
// data: the collection envelope and cursor pagination.
package datacontract

import (
	"cmp"
	"slices"
	"time"
)

// Reason explains why a field could not be collected.
type Reason string

// The closed set of reasons.
const (
	ReasonPermissionDenied  Reason = "permission_denied"
	ReasonNotSupported      Reason = "not_supported"
	ReasonSourceUnavailable Reason = "source_unavailable"
	ReasonNotFound          Reason = "not_found"
	ReasonTimeout           Reason = "timeout"
	ReasonTruncated         Reason = "truncated"
	ReasonInvalidSourceData Reason = "invalid_source_data"
)

const (
	maxUnavailable = 256
	maxFieldLength = 128
)

// Unavailable names one field that could not be collected.
type Unavailable struct {
	Field  string `json:"field"`
	Reason Reason `json:"reason"`
}

// Envelope is embedded in every command data object.
type Envelope struct {
	SchemaVersion int           `json:"schema_version"`
	CollectedAt   string        `json:"collected_at"`
	Partial       bool          `json:"partial"`
	Unavailable   []Unavailable `json:"unavailable"`
}

func validReason(r Reason) bool {
	switch r {
	case ReasonPermissionDenied, ReasonNotSupported, ReasonSourceUnavailable,
		ReasonNotFound, ReasonTimeout, ReasonTruncated, ReasonInvalidSourceData:
		return true
	}
	return false
}

// NewEnvelope builds the envelope for a finished collection. Entries
// are sorted and deduplicated; past 256 they collapse to one truncated
// entry. An entry outside the contract is reported the same way rather
// than published.
func NewEnvelope(schemaVersion int, collectedAt time.Time, missing []Unavailable) Envelope {
	list := append([]Unavailable{}, missing...)
	slices.SortFunc(list, func(a, b Unavailable) int {
		return cmp.Or(cmp.Compare(a.Field, b.Field), cmp.Compare(a.Reason, b.Reason))
	})
	list = slices.Compact(list)
	invalid := slices.ContainsFunc(list, func(u Unavailable) bool {
		return u.Field == "" || len(u.Field) > maxFieldLength || !validReason(u.Reason)
	})
	if invalid || len(list) > maxUnavailable {
		list = []Unavailable{{Field: "unavailable", Reason: ReasonTruncated}}
	}
	return Envelope{
		SchemaVersion: schemaVersion,
		CollectedAt:   collectedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		Partial:       len(list) > 0,
		Unavailable:   list,
	}
}
