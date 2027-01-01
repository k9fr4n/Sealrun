// Package helperipc defines the typed IPC protocol between the
// unprivileged agent and the privileged helper (phase 3, issue
// #40): length-prefixed strict-JSON framing and the exact
// version-1 request/response schemas.
//
// Wire rules (pinned in docs/privileged-helper.md):
//
//   - One request and one response per connection, then close.
//   - A frame is a 4-byte big-endian unsigned length prefix
//     followed by exactly that many bytes of strict JSON; the
//     length must be 1..16384. Oversized lengths are refused
//     from the prefix alone, without reading the claimed body.
//   - JSON is strict: valid UTF-8, no duplicate keys, no unknown
//     fields, no null required fields, no trailing bytes, and
//     plain integer syntax for integer fields.
//   - The operation enum has exactly two values:
//     restart_service, bound to command service.restart with
//     its eleven-field request shape unchanged, and
//     apply_update (signed update, amendment C) with its own
//     eight-field request shape and no operator envelope. The
//     decoder discriminates on operation and rejects any field
//     set that is not exactly one of the two pinned shapes.
//     Any other operation is refused as helper_rejected.
//
// This package contains no listener, no dialer, no network
// client, no shell and no os/exec. The helper server and the
// agent-side client both consume these types; neither trusts
// the other's verdict.
package helperipc

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
)

// ProductionEndpointPath returns the pinned production
// endpoint for the running platform: the Unix socket on
// Linux, the named pipe on Windows.
func ProductionEndpointPath() string {
	if runtime.GOOS == "windows" {
		return WindowsPipePath
	}
	return LinuxSocketPath
}

// NewUUIDv4 returns a fresh lowercase hyphenated UUIDv4.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("helperipc: random source unavailable")
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:]), nil
}

// Pinned protocol constants (issue #40).
const (
	Version     = 1
	MaxFrame    = 16384
	FramePrefix = 4

	OperationRestartService = "restart_service"
	CommandServiceRestart   = "service.restart"

	StatusOK       = "ok"
	StatusRejected = "rejected"
	StatusFailed   = "failed"

	// LinuxSocketPath is the pinned production Unix socket.
	LinuxSocketPath = "/run/sealrun-helper/helper.sock"
	// WindowsPipePath is the pinned production named pipe.
	WindowsPipePath = `\\.\pipe\sealrun-helper`

	// WindowsPipeAgentAccessMask is the exact access mask
	// (phase 3, issue #43 amendment D') granted to the agent
	// service SID in the named-pipe DACL and requested by the
	// client on open: FILE_READ_DATA | FILE_WRITE_DATA |
	// FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
	// SYNCHRONIZE. It deliberately excludes
	// FILE_CREATE_PIPE_INSTANCE (0x0004), so the agent can talk
	// to the pipe but cannot create a competing instance to
	// impersonate the helper. Both sides consume this single
	// constant; tests on both sides pin its value.
	WindowsPipeAgentAccessMask uint32 = 0x00100183

	// NilUUIDv4 is the request_id echoed when a request frame
	// was too malformed to carry a valid one. It is a UUIDv4
	// in form so the response schema stays exact; it
	// authorises nothing.
	NilUUIDv4 = "00000000-0000-4000-8000-000000000000"
)

// WindowsPipeSDDL returns the pinned protected pipe
// security descriptor (amendment D'): owner and group
// SYSTEM, exactly three allow ACEs — SYSTEM full,
// Administrators full, and the agent service SID with
// exactly WindowsPipeAgentAccessMask. The helper builds
// its pipe security descriptor from this string; tests
// pin it byte-for-byte so the packaged DACL cannot drift.
func WindowsPipeSDDL(agentSID string) string {
	return fmt.Sprintf("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x%08x;;;%s)", WindowsPipeAgentAccessMask, agentSID)
}

// RestartServiceParameters is the typed parameter object for
// restart_service: exactly one field.
type RestartServiceParameters struct {
	ServiceName string `json:"service_name"`
}

// Request is one decoded IPC request (structural decode only;
// semantic checks live in ValidateSchema and in the helper
// pipeline). OperatorAuthorisation is the complete DSSE
// envelope object bytes exactly as they appeared in the frame.
type Request struct {
	Version               int64
	RequestID             string
	Operation             string
	Parameters            RestartServiceParameters
	JobID                 string
	MachineID             string
	CommandID             string
	CatalogueVersion      uint64
	ParametersSHA256      string
	OperatorAuthorisation json.RawMessage
	DeadlineAt            time.Time
	DeadlineAtText        string
}

// Marshal serialises the request as one strict-JSON frame body
// (without the length prefix). Field order is the pinned
// schema order; the envelope bytes are embedded verbatim.
func (r *Request) Marshal() ([]byte, error) {
	wire := struct {
		Version               int64                    `json:"version"`
		RequestID             string                   `json:"request_id"`
		Operation             string                   `json:"operation"`
		Parameters            RestartServiceParameters `json:"parameters"`
		JobID                 string                   `json:"job_id"`
		MachineID             string                   `json:"machine_id"`
		CommandID             string                   `json:"command_id"`
		CatalogueVersion      uint64                   `json:"catalogue_version"`
		ParametersSHA256      string                   `json:"parameters_sha256"`
		OperatorAuthorisation json.RawMessage          `json:"operator_authorisation"`
		DeadlineAt            string                   `json:"deadline_at"`
	}{
		Version:               r.Version,
		RequestID:             r.RequestID,
		Operation:             r.Operation,
		Parameters:            r.Parameters,
		JobID:                 r.JobID,
		MachineID:             r.MachineID,
		CommandID:             r.CommandID,
		CatalogueVersion:      r.CatalogueVersion,
		ParametersSHA256:      r.ParametersSHA256,
		OperatorAuthorisation: r.OperatorAuthorisation,
		DeadlineAt:            r.DeadlineAt.UTC().Format(time.RFC3339),
	}
	return json.Marshal(wire)
}

// ValidateSchema reports whether the decoded request satisfies
// the pinned step-3 schema rules that need no acceptance time
// and no local state: version 1, UUIDv4 identifiers, the single
// operation enum value bound to its command, the service-name
// grammar, catalogue_version at least 1, and a 64-lowercase-hex
// presented digest. The deadline bounds and the recomputed
// digest equality are pipeline checks, not schema checks.
func (r *Request) ValidateSchema() bool {
	if r == nil || r.Version != Version {
		return false
	}
	if !IsUUIDv4(r.RequestID) || !IsUUIDv4(r.JobID) || !IsUUIDv4(r.MachineID) {
		return false
	}
	if r.Operation != OperationRestartService || r.CommandID != CommandServiceRestart {
		return false
	}
	if !ServiceNameValid(r.Parameters.ServiceName) {
		return false
	}
	if r.CatalogueVersion < 1 {
		return false
	}
	if !IsLowerHex64(r.ParametersSHA256) {
		return false
	}
	return true
}

// Response is one decoded IPC response.
type Response struct {
	Version     int64
	RequestID   string
	Status      string
	ReasonCode  string // empty exactly when Status is ok
	AuditID     string
	CompletedAt time.Time
}

// Marshal serialises the response as one frame body.
func (r *Response) Marshal() ([]byte, error) {
	wire := struct {
		Version     int64  `json:"version"`
		RequestID   string `json:"request_id"`
		Status      string `json:"status"`
		ReasonCode  string `json:"reason_code"`
		AuditID     string `json:"audit_id"`
		CompletedAt string `json:"completed_at"`
	}{
		Version:     r.Version,
		RequestID:   r.RequestID,
		Status:      r.Status,
		ReasonCode:  r.ReasonCode,
		AuditID:     r.AuditID,
		CompletedAt: r.CompletedAt.UTC().Format(time.RFC3339),
	}
	return json.Marshal(wire)
}

// ParametersDigest recomputes the pinned canonical
// effective-parameter digest of {"service_name": name} using
// the issue-#39 canonicalisation, from the typed parameter —
// never from a presented serialisation.
func ParametersDigest(serviceName string) (string, error) {
	raw, err := json.Marshal(RestartServiceParameters{ServiceName: serviceName})
	if err != nil {
		return "", err
	}
	digest, _, err := operatorauth.ParametersDigest(raw)
	return digest, err
}

// ServiceNameValid reports whether s matches the pinned
// grammar ^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$: 1 to 128
// characters, first character alphanumeric or underscore, the
// rest alphanumeric or one of _ . @ -. No slash, backslash,
// colon, space, leading dash or dot, and no other
// metacharacter is possible. The bare name must also not carry
// the ".service" unit suffix (issue #41): the caller never
// supplies a unit type, so "sshd.service" is not a bare service
// name even though its characters match the grammar.
func ServiceNameValid(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	if len(s) > len(".service") && s[len(s)-len(".service"):] == ".service" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isServiceNameFirst(c) && i == 0 {
			continue
		}
		if i == 0 {
			return false
		}
		if !(isAlphaNum(c) || c == '_' || c == '.' || c == '@' || c == '-') {
			return false
		}
	}
	return true
}

func isAlphaNum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

func isServiceNameFirst(c byte) bool { return isAlphaNum(c) || c == '_' }

// IsUUIDv4 reports whether s is a lowercase hyphenated UUIDv4.
func IsUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// IsLowerHex64 reports whether s is 64 lowercase hex characters.
func IsLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
