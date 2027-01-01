// Package checks implements declarative local checks and signed
// outbound events (issue #68, amended pins A-J): the evaluation
// engine reusing the merged collectors internally, the per-check
// state machine, the persistent bounded event queue, and DSSE
// batch delivery over the existing mTLS transport. A check
// observes and reports only; this package executes nothing on the
// machine beyond the read-only collectors, contacts no helper,
// and opens no listener.
package checks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// Wire constants for POST /v1/events (issue #68 amended pin A/H).
const (
	ProtocolVersion   = "1"
	PayloadType       = "application/vnd.sealrun.event.v1+json"
	EventsPath        = "/v1/events"
	MaxBatchEvents    = 50
	MaxBatchBytes     = 262144
	MaxAckBytes       = 65536
	MaxQueueEvents    = 1000
	MaxQueueBytes     = 16 << 20
	MaxStateBytes     = 1 << 20
	MaxChecks         = 64
	UpdatedCooldown   = 6 * 60 * 60 // seconds; reminder cadence while open
	UnavailableStreak = 10
	MaxOccurrenceWire = 1000000
)

// Event states.
const (
	StateOpened   = "opened"
	StateUpdated  = "updated"
	StateResolved = "resolved"
)

// Summary codes: the closed compiled set. No other string can
// appear in an event.
const (
	SummaryThresholdCrossed      = "threshold_crossed"
	SummaryServiceNotRunning     = "service_not_running"
	SummaryServiceNotStopped     = "service_not_stopped"
	SummaryServiceNotFound       = "service_not_found"
	SummaryCertificateExpiring   = "certificate_expiring"
	SummaryCertificateExpired    = "certificate_expired"
	SummaryUpdatesPendingTooLong = "updates_pending_too_long"
	SummaryRebootPendingTooLong  = "reboot_pending_too_long"
	SummaryAntivirusDisabled     = "antivirus_disabled"
	SummaryServerContactLost     = "server_contact_lost"
	SummaryRecovered             = "recovered"
	SummaryCheckRemoved          = "check_removed"
	SummaryCheckDisabled         = "check_disabled"
	SummaryCheckRedefined        = "check_redefined"
	SummaryCheckUnavailable      = "check_unavailable"
	SummaryStillFailing          = "still_failing"
)

// Event is one signed outbound event: exactly these fifteen
// fields, enumerated codes and integer metrics only. Field order
// is the pinned JSON order.
type Event struct {
	ProtocolVersion  string           `json:"protocol_version"`
	MachineID        string           `json:"machine_id"`
	EventID          string           `json:"event_id"`
	CheckID          string           `json:"check_id"`
	CheckType        string           `json:"check_type"`
	State            string           `json:"state"`
	Severity         string           `json:"severity"`
	ObservedAt       string           `json:"observed_at"`
	FirstSeenAt      string           `json:"first_seen_at"`
	LastSeenAt       string           `json:"last_seen_at"`
	OccurrenceCount  int64            `json:"occurrence_count"`
	CatalogueVersion uint64           `json:"catalogue_version"`
	SummaryCode      string           `json:"summary_code"`
	Metrics          map[string]int64 `json:"metrics"`
	TargetID         *string          `json:"target_id"`
}

// TargetIDFor derives the opaque 64-hex target identifier: an
// HMAC-SHA256 over the check type and the raw target identifier,
// keyed by the per-machine salt held only in the check-state
// file. It is stable per target on one machine and irreversible
// from the event alone.
func TargetIDFor(salt []byte, checkType, rawTarget string) string {
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(checkType))
	mac.Write([]byte{0})
	mac.Write([]byte(rawTarget))
	return hex.EncodeToString(mac.Sum(nil))
}
