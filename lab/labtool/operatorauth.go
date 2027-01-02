package labtool

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// MaxAuthorisationSeconds is the pinned 900-second maximum
// authorisation lifetime.
const MaxAuthorisationSeconds = 900

// OperatorAuthOptions parameterises one lab operator
// authorisation. ValiditySeconds must be within the pinned
// 900-second maximum; the authorisation is single-use, bound
// to machine, job, command, canonical effective parameters and
// catalogue version exactly as the merged pipeline verifies.
type OperatorAuthOptions struct {
	MachineID        string
	JobID            string
	CommandID        string
	Parameters       json.RawMessage // raw job parameters as presented
	CatalogueVersion uint64
	AuthorisationID  string    // default: fresh UUIDv4
	IssuedAt         time.Time // default: now (truncated to seconds)
	ValiditySeconds  int       // default 600; must be 1..900
}

// SignOperatorAuthorisation builds and signs one operator
// authorisation envelope with the operator root key. The
// parameter digest is computed over the effective parameters
// (compiled defaults materialised, exactly as the agent
// pipeline hashes them) with the canonicalisation of
// contracts.go. Parameter-schema validation stays with the
// agent pipeline; labtool checks only that the command is a
// compiled one.
func SignOperatorAuthorisation(rk RoleKey, opts OperatorAuthOptions) ([]byte, error) {
	if opts.MachineID == "" || opts.JobID == "" || opts.CommandID == "" {
		return nil, fmt.Errorf("labtool: machine_id, job_id and command_id are required")
	}
	if !IsUUIDv4(opts.MachineID) || !IsUUIDv4(opts.JobID) {
		return nil, fmt.Errorf("labtool: machine_id and job_id must be UUIDv4")
	}
	if opts.CatalogueVersion < 1 {
		return nil, fmt.Errorf("labtool: catalogue version must be at least 1")
	}
	validity := opts.ValiditySeconds
	if validity == 0 {
		validity = 600
	}
	if validity < 1 || validity > MaxAuthorisationSeconds {
		return nil, fmt.Errorf("labtool: validity %ds is outside 1..%d", validity, MaxAuthorisationSeconds)
	}
	if _, ok := lookupContract(opts.CommandID); !ok {
		return nil, fmt.Errorf("labtool: unknown compiled command %q", opts.CommandID)
	}
	params := opts.Parameters
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	effective := withDefaults(opts.CommandID, params)
	digest, err := ParametersDigest(effective)
	if err != nil {
		return nil, fmt.Errorf("labtool: hashing parameters: %w", err)
	}
	issuedAt := opts.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = time.Now()
	}
	issuedAt = issuedAt.UTC().Truncate(time.Second)
	expiresAt := issuedAt.Add(time.Duration(validity) * time.Second)
	authID := opts.AuthorisationID
	if authID == "" {
		authID, err = NewUUIDv4()
		if err != nil {
			return nil, err
		}
	}
	var nonceBytes [32]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return nil, fmt.Errorf("labtool: generating nonce: %w", err)
	}
	// Field order is the pinned payload order.
	payload := struct {
		ProtocolVersion  string `json:"protocol_version"`
		AuthorisationID  string `json:"authorisation_id"`
		MachineID        string `json:"machine_id"`
		JobID            string `json:"job_id"`
		CommandID        string `json:"command_id"`
		ParametersSHA256 string `json:"parameters_sha256"`
		CatalogueVersion uint64 `json:"catalogue_version"`
		IssuedAt         string `json:"issued_at"`
		ExpiresAt        string `json:"expires_at"`
		Nonce            string `json:"nonce"`
		OperatorKeyID    string `json:"operator_key_id"`
	}{
		ProtocolVersion:  "1",
		AuthorisationID:  authID,
		MachineID:        opts.MachineID,
		JobID:            opts.JobID,
		CommandID:        opts.CommandID,
		ParametersSHA256: digest,
		CatalogueVersion: opts.CatalogueVersion,
		IssuedAt:         RFC3339UTC(issuedAt),
		ExpiresAt:        RFC3339UTC(expiresAt),
		Nonce:            base64.StdEncoding.EncodeToString(nonceBytes[:]),
		OperatorKeyID:    rk.KeyID,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return SignDSSE(rk, PayloadTypeOperatorAuth, raw)
}
