package labtool

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// --- scenario job envelopes (labserver static-envelope mode) ---

// JobOptions parameterises BuildJobEnvelope. The payload
// mirrors the agent job payload field set exactly
// (agent/internal/jobs payload.go): protocol_version,
// job_id, machine_id, command_id, parameters, issued_at,
// expires_at, nonce, catalogue_version, and the optional
// requested_timeout_seconds / operator_authorisation.
type JobOptions struct {
	MachineID        string
	JobID            string // default: fresh UUIDv4
	CommandID        string
	Parameters       json.RawMessage // default {}
	CatalogueVersion uint64          // required >= 1
	IssuedAt         time.Time       // default now
	ExpiresInSeconds int             // default 3600; must be 1..3600 (agent job lifetime cap)
	Nonce            string          // default: 32 random bytes as 64 lowercase hex
	// RequestedTimeoutSeconds, when non-nil, emits the
	// optional requested_timeout_seconds (agent range 1..3600).
	RequestedTimeoutSeconds *int64
	// OperatorAuthorisation is a pre-signed raw DSSE
	// operator-authorisation envelope embedded verbatim
	// (produce with SignOperatorAuthorisation).
	OperatorAuthorisation json.RawMessage
}

// jobPayloadWire field order mirrors the served job payload.
type jobPayloadWire struct {
	ProtocolVersion         string          `json:"protocol_version"`
	JobID                   string          `json:"job_id"`
	MachineID               string          `json:"machine_id"`
	CommandID               string          `json:"command_id"`
	Parameters              json.RawMessage `json:"parameters"`
	IssuedAt                string          `json:"issued_at"`
	ExpiresAt               string          `json:"expires_at"`
	Nonce                   string          `json:"nonce"`
	CatalogueVersion        uint64          `json:"catalogue_version"`
	RequestedTimeoutSeconds *int64          `json:"requested_timeout_seconds,omitempty"`
	OperatorAuthorisation   json.RawMessage `json:"operator_authorisation,omitempty"`
}

// BuildJobEnvelope signs one job payload with the job-signing
// key rk. It returns the DSSE envelope bytes. Empty JobID and
// Nonce are generated fresh; the returned JobID is available
// via JobIDOf after signing (callers that must bind an
// operator authorisation to the job id should pin JobID and
// Nonce in opts, or use BuildJobWithMintedAuth).
func BuildJobEnvelope(rk RoleKey, opts JobOptions) ([]byte, error) {
	_, envelope, err := buildJobEnvelope(rk, opts)
	return envelope, err
}

// BuildJobWithMintedAuth builds a job envelope and mints its
// operator authorisation with operatorRK bound to the exact
// (machine, job, command, effective parameters, catalogue
// version) — the canonical-effective-params binding the agent
// verifies. authValiditySeconds defaults to 600 (agent cap
// 900). It returns the envelope and the resolved job ID.
func BuildJobWithMintedAuth(jobRK, operatorRK RoleKey, opts JobOptions, authValiditySeconds int) ([]byte, string, error) {
	if opts.JobID == "" {
		id, err := NewUUIDv4()
		if err != nil {
			return nil, "", err
		}
		opts.JobID = id
	}
	if opts.OperatorAuthorisation != nil {
		return nil, "", fmt.Errorf("labtool: OperatorAuthorisation and minted auth are mutually exclusive")
	}
	params := opts.Parameters
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	auth, err := SignOperatorAuthorisation(operatorRK, OperatorAuthOptions{
		MachineID:        opts.MachineID,
		JobID:            opts.JobID,
		CommandID:        opts.CommandID,
		Parameters:       params,
		CatalogueVersion: opts.CatalogueVersion,
		IssuedAt:         jobIssuedAt(opts.IssuedAt),
		ValiditySeconds:  authValiditySeconds,
	})
	if err != nil {
		return nil, "", err
	}
	opts.OperatorAuthorisation = json.RawMessage(auth)
	jobID, envelope, err := buildJobEnvelope(jobRK, opts)
	if err != nil {
		return nil, "", err
	}
	return envelope, jobID, nil
}

func jobIssuedAt(t time.Time) time.Time {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Truncate(time.Second)
}

func buildJobEnvelope(rk RoleKey, opts JobOptions) (string, []byte, error) {
	if !IsUUIDv4(opts.MachineID) {
		return "", nil, fmt.Errorf("labtool: job machine_id %q is not a UUIDv4", opts.MachineID)
	}
	if _, ok := lookupContract(opts.CommandID); !ok {
		return "", nil, fmt.Errorf("labtool: unknown compiled command %q", opts.CommandID)
	}
	if opts.CatalogueVersion < 1 {
		return "", nil, fmt.Errorf("labtool: job catalogue version must be at least 1")
	}
	jobID := opts.JobID
	if jobID == "" {
		id, err := NewUUIDv4()
		if err != nil {
			return "", nil, err
		}
		jobID = id
	}
	if !IsUUIDv4(jobID) {
		return "", nil, fmt.Errorf("labtool: job_id %q is not a UUIDv4", jobID)
	}
	nonce := opts.Nonce
	if nonce == "" {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", nil, fmt.Errorf("labtool: generating job nonce: %w", err)
		}
		nonce = hex.EncodeToString(b[:])
	}
	if len(nonce) != 64 || !isLowerHex64(nonce) {
		return "", nil, fmt.Errorf("labtool: job nonce must be 64 lowercase hex characters")
	}
	expiresIn := opts.ExpiresInSeconds
	if expiresIn == 0 {
		expiresIn = 3600
	}
	if expiresIn < 1 || expiresIn > 3600 {
		return "", nil, fmt.Errorf("labtool: job lifetime %ds is outside the agent 1..3600s cap", expiresIn)
	}
	if opts.RequestedTimeoutSeconds != nil &&
		(*opts.RequestedTimeoutSeconds < 1 || *opts.RequestedTimeoutSeconds > 3600) {
		return "", nil, fmt.Errorf("labtool: requested_timeout_seconds %d is outside 1..3600", *opts.RequestedTimeoutSeconds)
	}
	params := opts.Parameters
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	if !json.Valid(params) {
		return "", nil, fmt.Errorf("labtool: job parameters are not valid JSON")
	}
	issued := jobIssuedAt(opts.IssuedAt)
	payload, err := json.Marshal(jobPayloadWire{
		ProtocolVersion:         "1",
		JobID:                   jobID,
		MachineID:               opts.MachineID,
		CommandID:               opts.CommandID,
		Parameters:              params,
		IssuedAt:                RFC3339UTC(issued),
		ExpiresAt:               RFC3339UTC(issued.Add(time.Duration(expiresIn) * time.Second)),
		Nonce:                   nonce,
		CatalogueVersion:        opts.CatalogueVersion,
		RequestedTimeoutSeconds: opts.RequestedTimeoutSeconds,
		OperatorAuthorisation:   opts.OperatorAuthorisation,
	})
	if err != nil {
		return "", nil, err
	}
	env, err := SignDSSE(rk, PayloadTypeJob, payload)
	if err != nil {
		return "", nil, err
	}
	return jobID, env, nil
}

// JobIDFromEnvelope extracts the job_id from a signed job
// envelope's payload (labserver static-envelope mode uses it
// to track delivery without re-signing).
func JobIDFromEnvelope(envelope []byte) (string, string, error) {
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil {
		return "", "", fmt.Errorf("labtool: job envelope is not JSON: %w", err)
	}
	if env.PayloadType != PayloadTypeJob {
		return "", "", fmt.Errorf("labtool: job envelope payloadType %q, want %q", env.PayloadType, PayloadTypeJob)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "", "", fmt.Errorf("labtool: job envelope payload is not base64: %w", err)
	}
	var body struct {
		JobID     string `json:"job_id"`
		MachineID string `json:"machine_id"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return "", "", fmt.Errorf("labtool: job payload is not JSON: %w", err)
	}
	if !IsUUIDv4(body.JobID) || !IsUUIDv4(body.MachineID) {
		return "", "", fmt.Errorf("labtool: job payload job_id/machine_id are not UUIDv4")
	}
	return body.JobID, body.MachineID, nil
}

// --- signed update manifests (docs/update.md) ---

// EncodeVersionBuild mirrors agent/internal/buildinfo
// EncodeVersionBuild: MAJOR.MINOR.PATCH, each 0..999 with no
// leading zeros, encoded MAJOR*1000000+MINOR*1000+PATCH.
func EncodeVersionBuild(version string) (uint64, error) {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return 0, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", version)
	}
	var comps [3]uint64
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return 0, fmt.Errorf("version %q component %q is malformed", version, p)
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return 0, fmt.Errorf("version %q component %q is not decimal", version, p)
			}
		}
		if len(p) > 1 && p[0] == '0' {
			return 0, fmt.Errorf("version %q component %q has a leading zero", version, p)
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil || n > 999 {
			return 0, fmt.Errorf("version %q component %q is outside 0..999", version, p)
		}
		comps[i] = n
	}
	return comps[0]*1000000 + comps[1]*1000 + comps[2], nil
}

// StagedAgentName / StagedHelperName return the update
// staging file names the agent expects per target OS
// (agent/internal/paths UpdateAgentFileName and friends).
func StagedAgentName(goos string) string {
	if goos == "windows" {
		return "sealrun.exe"
	}
	return "sealrun"
}

func StagedHelperName(goos string) string {
	if goos == "windows" {
		return "sealrun-helper.exe"
	}
	return "sealrun-helper"
}

type updateArtefactWire struct {
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	URL       string `json:"url"`
}

type updateEntryWire struct {
	OS     string             `json:"os"`
	Arch   string             `json:"arch"`
	Agent  updateArtefactWire `json:"agent"`
	Helper updateArtefactWire `json:"helper"`
}

type updatePayloadWire struct {
	ProtocolVersion     string            `json:"protocol_version"`
	Version             string            `json:"version"`
	BuildNumber         uint64            `json:"build_number"`
	IssuedAt            string            `json:"issued_at"`
	ExpiresAt           string            `json:"expires_at"`
	MinCatalogueVersion uint64            `json:"min_catalogue_version"`
	MinProtocolVersion  string            `json:"min_protocol_version"`
	Artefacts           []updateEntryWire `json:"artefacts"`
}

// UpdateManifestOptions parameterises BuildUpdateManifest.
type UpdateManifestOptions struct {
	Version             string
	BuildNumber         uint64 // 0 = encode from Version; must equal the encoding when set
	IssuedAt            time.Time
	ExpiresAt           time.Time // default issued+30d; window must be <= 90d (agent cap)
	MinCatalogueVersion uint64    // default 0
	// ArtefactsDir holds files named by StagedAgentName(os) /
	// StagedHelperName(os) for the single (OS, Arch) entry.
	ArtefactsDir string
	OS           string // linux|windows
	Arch         string // amd64|arm64
	// OldVersion, when set, is validated to encode strictly
	// below BuildNumber (anti-downgrade sanity; not emitted —
	// the manifest has no old-version field).
	OldVersion string
	// SignWithJobKey is the hostile-lab switch: sign with
	// the job-signing root instead of the update root so the
	// agent must refuse (wrong-root update negative).
	SignWithJobKey bool
	JobKey         RoleKey // required iff SignWithJobKey
}

// HashRegularFile hashes one regular file, refusing symlinks
// and non-regular files (mirrors updateverify HashFileBytes).
func HashRegularFile(path string) (size int64, sha256Hex string, err error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return 0, "", fmt.Errorf("labtool: %s is not a regular file (symlinks refused)", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func updateArtefact(dir, name string) (updateArtefactWire, error) {
	path := filepath.Join(dir, name)
	// Reject backslash / traversal in the staged name itself
	// (names here are fixed constants, defence in depth).
	if strings.Contains(name, "\\") || strings.Contains(name, "/") {
		return updateArtefactWire{}, fmt.Errorf("labtool: artefact name %q is not a plain file name", name)
	}
	size, sum, err := HashRegularFile(path)
	if err != nil {
		return updateArtefactWire{}, err
	}
	if size <= 0 || size > 134217728 {
		return updateArtefactWire{}, fmt.Errorf("labtool: artefact %s size %d is outside the agent 1..128MiB cap", name, size)
	}
	return updateArtefactWire{SHA256: sum, SizeBytes: size, URL: name}, nil
}

// BuildUpdateManifest builds and signs one update manifest
// envelope for the single platform entry in opts, hashing
// the staged artefact files in ArtefactsDir. Signing uses
// the update root rk unless opts.SignWithJobKey (hostile).
// It returns the envelope bytes and the payload SHA-256 (the
// hash the manual-approval ceremony pins).
func BuildUpdateManifest(rk RoleKey, opts UpdateManifestOptions) ([]byte, string, error) {
	encoded, err := EncodeVersionBuild(opts.Version)
	if err != nil {
		return nil, "", fmt.Errorf("labtool: %w", err)
	}
	build := opts.BuildNumber
	if build == 0 {
		build = encoded
	}
	if build != encoded {
		return nil, "", fmt.Errorf("labtool: build_number %d does not encode version %q (%d)", build, opts.Version, encoded)
	}
	if build < 1 {
		return nil, "", fmt.Errorf("labtool: build_number must be at least 1 (0.0.0 cannot update)")
	}
	if opts.OldVersion != "" {
		oldBuild, err := EncodeVersionBuild(opts.OldVersion)
		if err != nil {
			return nil, "", fmt.Errorf("labtool: --old-version: %w", err)
		}
		if oldBuild >= build {
			return nil, "", fmt.Errorf("labtool: old version %s (build %d) is not below new build %d", opts.OldVersion, oldBuild, build)
		}
	}
	if opts.OS != "linux" && opts.OS != "windows" {
		return nil, "", fmt.Errorf("labtool: update os %q is not linux or windows", opts.OS)
	}
	if opts.Arch != "amd64" && opts.Arch != "arm64" {
		return nil, "", fmt.Errorf("labtool: update arch %q is not amd64 or arm64", opts.Arch)
	}
	signer := rk
	if opts.SignWithJobKey {
		if len(opts.JobKey.Priv) == 0 {
			return nil, "", fmt.Errorf("labtool: SignWithJobKey set but no job key supplied")
		}
		signer = opts.JobKey
	}
	agentArt, err := updateArtefact(opts.ArtefactsDir, StagedAgentName(opts.OS))
	if err != nil {
		return nil, "", err
	}
	helperArt, err := updateArtefact(opts.ArtefactsDir, StagedHelperName(opts.OS))
	if err != nil {
		return nil, "", err
	}
	issued := jobIssuedAt(opts.IssuedAt)
	expires := opts.ExpiresAt
	if expires.IsZero() {
		expires = issued.Add(30 * 24 * time.Hour)
	}
	expires = expires.UTC().Truncate(time.Second)
	if !expires.After(issued) || expires.Sub(issued) > 90*24*time.Hour {
		return nil, "", fmt.Errorf("labtool: manifest validity window is outside the agent cap (after issued, <= 90 days)")
	}
	payload, err := json.Marshal(updatePayloadWire{
		ProtocolVersion:     "1",
		Version:             opts.Version,
		BuildNumber:         build,
		IssuedAt:            RFC3339UTC(issued),
		ExpiresAt:           RFC3339UTC(expires),
		MinCatalogueVersion: opts.MinCatalogueVersion,
		MinProtocolVersion:  "1",
		Artefacts: []updateEntryWire{{
			OS: opts.OS, Arch: opts.Arch, Agent: agentArt, Helper: helperArt,
		}},
	})
	if err != nil {
		return nil, "", err
	}
	env, err := SignDSSE(signer, PayloadTypeUpdate, payload)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(payload)
	return env, hex.EncodeToString(sum[:]), nil
}

// CopiedArtefact records one file written by
// WriteUpdateArtefacts.
type CopiedArtefact struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// WriteUpdateArtefacts copies agentPath/helperPath into
// outDir under the staged names for goos (refusing symlinked
// sources), returning the written file summaries. The
// manifest builder then hashes the same directory, so the
// hashes it pins are the hashes of the files the labserver
// serves. URLs in the manifest are the staged file names;
// the labserver serves them under /v1/update/<name>.
func WriteUpdateArtefacts(agentPath, helperPath, outDir, goos string) ([]CopiedArtefact, error) {
	type pair struct {
		src, dstName string
	}
	pairs := []pair{
		{agentPath, StagedAgentName(goos)},
		{helperPath, StagedHelperName(goos)},
	}
	var out []CopiedArtefact
	for _, p := range pairs {
		size, sum, err := HashRegularFile(p.src)
		if err != nil {
			return nil, err
		}
		_ = size
		data, err := os.ReadFile(p.src)
		if err != nil {
			return nil, err
		}
		dst := filepath.Join(outDir, p.dstName)
		if err := WriteFile0644(dst, data); err != nil {
			return nil, err
		}
		out = append(out, CopiedArtefact{Path: dst, SHA256: sum, SizeBytes: int64(len(data))})
	}
	return out, nil
}
