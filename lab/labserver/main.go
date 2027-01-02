// labserver is the standalone phase 4C lab server (test-only):
// mTLS enrolment, heartbeat with events/operations opt-ins,
// signed catalogue and job delivery, result/event/operation
// capture to a JSONL out dir, plus the revocation, trust-anchor
// and update surfaces served as static files when supplied.
// Never shipped; the agent treats it as an untrusted courier
// and verifies everything exactly as in production.
//
// Usage:
//
//	labserver -listen 127.0.0.1:8911 -roots DIR -jobs FILE -out DIR
//	    [-catalogue FILE] [-enrol-token-file FILE | -enrol-token-out FILE]
//	    [-events-optin] [-operations-optin]
//	    [-revocations FILE] [-trust-anchors FILE]
//	    [-update-manifest FILE] [-update-dir DIR]
//	    [-hostile catalogue-widen,wrong-root-update,replay-job,forged-operator-auth]
//
// Jobs are signed by the labserver at serve time from plain
// specs (see jobsFile in README.md), bound to the enrolled
// machine. Restart the server to pick up a changed jobs file.
// The enrolment token is never accepted on argv and never
// printed: supply it via -enrol-token-file (0600) or have the
// server generate one into -enrol-token-out (0600); only its
// SHA-256 fingerprint is logged.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/lab/labtool"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("labserver", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8911", "mTLS listen address")
	rootsDir := fs.String("roots", "", "labtool roots directory (required)")
	jobsFile := fs.String("jobs", "", "jobs JSON file: [spec...] or {\"jobs\":[spec...]} (required)")
	outDir := fs.String("out", "", "capture output directory for JSONL files (required)")
	catalogueFile := fs.String("catalogue", "", "catalogue envelope file (default <roots>/catalogue.json)")
	enrolTokenFile := fs.String("enrol-token-file", "", "file (mode 0600) holding the single-use enrolment token")
	enrolTokenOut := fs.String("enrol-token-out", "", "write a generated single-use enrolment token to this file (0600, must not exist)")
	hostileFlag := fs.String("hostile", "", "comma-separated hostile modes: catalogue-widen,wrong-root-update,replay-job,forged-operator-auth")
	eventsOptIn := fs.Bool("events-optin", false, "opt in to POST /v1/events in heartbeat responses")
	operationsOptIn := fs.Bool("operations-optin", false, "opt in to POST /v1/operations in heartbeat responses")
	revocationsFile := fs.String("revocations", "", "revocations JSON array of envelopes (default <roots>/revocations.json if present)")
	trustAnchorsFile := fs.String("trust-anchors", "", "trust-anchors JSON object role->envelope (optional)")
	updateManifest := fs.String("update-manifest", "", "update manifest envelope file (optional)")
	updateDir := fs.String("update-dir", "", "directory of update artefacts served under /v1/update/ (optional)")
	tokenTTL := fs.Duration("token-ttl", 15*time.Minute, "enrolment token lifetime")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *rootsDir == "" || *jobsFile == "" || *outDir == "" {
		fmt.Fprintln(stderr, "usage: labserver -roots DIR -jobs FILE -out DIR [-listen ADDR] [options]")
		return 2
	}
	logger := log.New(stderr, "labserver: ", log.LstdFlags)
	roots, err := labtool.LoadRoots(*rootsDir)
	if err != nil {
		logger.Printf("loading roots: %v", err)
		return 1
	}
	catPath := *catalogueFile
	if catPath == "" {
		catPath = filepath.Join(*rootsDir, "catalogue.json")
	}
	catalogueBytes, err := os.ReadFile(catPath)
	if err != nil {
		logger.Printf("reading catalogue: %v", err)
		return 1
	}
	// Fail fast: the catalogue must decode, verify under the
	// catalogue root and carry version >= 1 before serving.
	catVersion, err := validateCatalogueEnvelope(roots, catalogueBytes)
	if err != nil {
		logger.Printf("catalogue validation: %v", err)
		return 1
	}
	jobs, err := loadJobsFile(*jobsFile)
	if err != nil {
		logger.Printf("loading jobs: %v", err)
		return 1
	}
	for i := range jobs {
		if jobs[i].RawEnvelope != "" {
			// Static-envelope mode: the envelope is delivered
			// byte-identical; identity comes from its payload.
			// A spec whose declared job_id/machine_id disagrees
			// with the envelope payload is a startup error
			// (fail fast instead of silently serving a job
			// bound elsewhere).
			resolved, rerr := resolveRawEnvelopeSpec(jobs[i])
			if rerr != nil {
				logger.Printf("jobs[%d] raw_envelope: %v", i, rerr)
				return 1
			}
			jobs[i] = resolved
			continue
		}
		if jobs[i].JobID == "" {
			id, err := labtool.NewUUIDv4()
			if err != nil {
				logger.Printf("generating job id: %v", err)
				return 1
			}
			jobs[i].JobID = id
		}
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			logger.Printf("generating nonce: %v", err)
			return 1
		}
		jobs[i].Nonce = hex.EncodeToString(nonce[:])
		if jobs[i].CommandID == "" {
			logger.Printf("job %s has no command_id", jobs[i].JobID)
			return 1
		}
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		logger.Printf("creating out dir: %v", err)
		return 1
	}
	revPath := *revocationsFile
	if revPath == "" {
		candidate := filepath.Join(*rootsDir, "revocations.json")
		if _, err := os.Stat(candidate); err == nil {
			revPath = candidate
		}
	}
	var revBody []byte
	if revPath != "" {
		raw, err := os.ReadFile(revPath)
		if err != nil {
			logger.Printf("reading revocations: %v", err)
			return 1
		}
		var lists []json.RawMessage
		if err := json.Unmarshal(raw, &lists); err != nil {
			logger.Printf("revocations file is not a JSON array: %v", err)
			return 1
		}
		revBody, _ = json.Marshal(map[string]any{"protocol_version": "1", "lists": lists})
	}
	var anchorsBody []byte
	if *trustAnchorsFile != "" {
		raw, err := os.ReadFile(*trustAnchorsFile)
		if err != nil {
			logger.Printf("reading trust anchors: %v", err)
			return 1
		}
		var bundles map[string]json.RawMessage
		if err := json.Unmarshal(raw, &bundles); err != nil {
			logger.Printf("trust anchors file is not a JSON object: %v", err)
			return 1
		}
		anchorsBody, _ = json.Marshal(map[string]any{"protocol_version": "1", "bundles": bundles})
	}
	var manifestBody []byte
	if *updateManifest != "" {
		manifestBody, err = os.ReadFile(*updateManifest)
		if err != nil {
			logger.Printf("reading update manifest: %v", err)
			return 1
		}
	}
	// Hostile lab modes.
	hostile, herr := parseHostileModes(*hostileFlag)
	if herr != nil {
		logger.Printf("%v", herr)
		return 2
	}
	var attacker *labtool.RoleKey
	if hostile["forged-operator-auth"] {
		ak, kerr := labtool.NewRoleKey("attacker")
		if kerr != nil {
			logger.Printf("generating attacker key: %v", kerr)
			return 1
		}
		attacker = &ak
		logger.Printf("HOSTILE forged-operator-auth: minted authorisations will be signed by an ephemeral attacker key (agent must refuse operator_authorisation_unknown_key)")
	}
	if hostile["catalogue-widen"] {
		widened, _, werr := labtool.BuildCatalogueWithOptions(roots.Catalogue, catVersion+1, time.Now(),
			labtool.CatalogueOptions{WidenTimeout: true})
		if werr != nil {
			logger.Printf("building widened catalogue: %v", werr)
			return 1
		}
		catalogueBytes = widened
		logger.Printf("HOSTILE catalogue-widen: serving a catalogue one past the compiled timeout cap at version %d (agent must refuse catalogue_invalid)", catVersion+1)
	}
	if hostile["wrong-root-update"] {
		if len(manifestBody) == 0 {
			logger.Printf("HOSTILE wrong-root-update: no -update-manifest supplied, mode has no effect")
		} else if resigned, rerr := resignUpdateManifestAsJobKey(roots, manifestBody); rerr != nil {
			logger.Printf("HOSTILE wrong-root-update: re-signing manifest: %v", rerr)
			return 1
		} else {
			manifestBody = resigned
			logger.Printf("HOSTILE wrong-root-update: update manifest re-signed with the job-signing key (agent must refuse update_invalid)")
		}
	}
	if hostile["replay-job"] {
		logger.Printf("HOSTILE replay-job: every job envelope will be delivered twice byte-identical (second copy must refuse job_replay)")
	}
	srv := newServer(roots, catalogueBytes, catVersion, jobs, *outDir, *eventsOptIn, *operationsOptIn, *updateDir, revBody, anchorsBody, manifestBody, hostile, attacker, logger)
	if err := srv.validateServerIdentity(); err != nil {
		logger.Printf("server identity validation: %v", err)
		return 1
	}

	// Enrolment token: generated-only by default, supplied
	// via -enrol-token-file (0600) or written via
	// -enrol-token-out (0600, exclusive). The value is never
	// printed; only its SHA-256 fingerprint is logged.
	if *enrolTokenFile != "" && *enrolTokenOut != "" {
		logger.Printf("-enrol-token-file and -enrol-token-out are mutually exclusive")
		return 2
	}
	var token string
	switch {
	case *enrolTokenFile != "":
		tok, terr := readTokenFile(*enrolTokenFile)
		if terr != nil {
			logger.Printf("%v", terr)
			return 1
		}
		token = tok
		logger.Printf("single-use enrolment token read from %s (fingerprint sha256:%s)", *enrolTokenFile, tokenFingerprint(token))
	default:
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			logger.Printf("generating enrolment token: %v", err)
			return 1
		}
		token = hex.EncodeToString(b[:])
		if *enrolTokenOut != "" {
			if err := writeTokenOut(*enrolTokenOut, token); err != nil {
				logger.Printf("%v", err)
				return 1
			}
			logger.Printf("single-use enrolment token written to %s (fingerprint sha256:%s)", *enrolTokenOut, tokenFingerprint(token))
		} else {
			logger.Printf("single-use enrolment token generated in memory only (fingerprint sha256:%s); restart with -enrol-token-file or -enrol-token-out to enrol a machine", tokenFingerprint(token))
		}
	}
	srv.addToken(token, *tokenTTL)

	tlsCfg, err := srv.tlsConfig()
	if err != nil {
		logger.Printf("tls config: %v", err)
		return 1
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Printf("listening on %s: %v", *listen, err)
		return 1
	}
	// Pinned server hygiene timeouts (S10).
	httpSrv := &http.Server{
		Handler:           srv.handler(),
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	tlsLn := tls.NewListener(ln, tlsCfg)
	logger.Printf("labserver listening on https://%s catalogue_version=%d jobs=%d events_optin=%t operations_optin=%t",
		ln.Addr().String(), catVersion, len(jobs), *eventsOptIn, *operationsOptIn)
	fmt.Fprintf(stdout, "labserver listening on https://%s\n", ln.Addr().String())
	if err := httpSrv.Serve(tlsLn); err != nil {
		logger.Printf("serve: %v", err)
		return 1
	}
	return 0
}

var knownHostileModes = map[string]bool{
	"catalogue-widen":      true,
	"wrong-root-update":    true,
	"replay-job":           true,
	"forged-operator-auth": true,
}

func parseHostileModes(flag string) (map[string]bool, error) {
	out := map[string]bool{}
	if strings.TrimSpace(flag) == "" {
		return out, nil
	}
	for _, part := range strings.Split(flag, ",") {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if !knownHostileModes[name] {
			return nil, fmt.Errorf("unknown hostile mode %q (known: catalogue-widen, wrong-root-update, replay-job, forged-operator-auth)", name)
		}
		out[name] = true
	}
	return out, nil
}

// resignUpdateManifestAsJobKey re-signs the payload of a
// signed update manifest with the job-signing key (hostile
// wrong-root-update mode).
func resignUpdateManifestAsJobKey(roots *labtool.Roots, envelope []byte) ([]byte, error) {
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil {
		return nil, fmt.Errorf("manifest is not an envelope: %w", err)
	}
	if env.PayloadType != labtool.PayloadTypeUpdate {
		return nil, fmt.Errorf("manifest payloadType %q is not the update type", env.PayloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("manifest payload is not base64: %w", err)
	}
	return labtool.SignDSSE(roots.JobSigning, labtool.PayloadTypeUpdate, payload)
}

func tokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// readTokenFile reads the enrolment token from a 0600
// regular file (symlinks refused; mode enforced off
// Windows), trimming surrounding whitespace/newlines.
func readTokenFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("reading enrol token file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("enrol token file %s is not a regular file (symlinks refused)", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("enrol token file %s mode %o is group/world accessible; chmod 0600 first", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading enrol token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if len(token) < 16 {
		return "", fmt.Errorf("enrol token file %s holds a token shorter than 16 characters", path)
	}
	return token, nil
}

// writeTokenOut writes a generated token exclusively (never
// overwriting) with mode 0600.
func writeTokenOut(path string, token string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("writing enrol token out: %w", err)
	}
	if _, err := f.WriteString(token + "\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("writing enrol token out: %w", err)
	}
	return f.Close()
}

// resolveRawEnvelopeSpec derives a raw_envelope spec's
// identity from its payload and fails fast when the spec
// declares a job_id/machine_id that disagrees with the
// envelope. Empty declared fields are filled from the payload.
func resolveRawEnvelopeSpec(spec jobSpec) (jobSpec, error) {
	jobID, machineID, err := labtool.JobIDFromEnvelope([]byte(spec.RawEnvelope))
	if err != nil {
		return spec, err
	}
	if spec.JobID != "" && spec.JobID != jobID {
		return spec, fmt.Errorf("declared job_id %s does not match raw_envelope payload job_id %s", spec.JobID, jobID)
	}
	if spec.MachineID != "" && spec.MachineID != machineID {
		return spec, fmt.Errorf("declared machine_id %s does not match raw_envelope payload machine_id %s", spec.MachineID, machineID)
	}
	if spec.JobID == "" {
		spec.JobID = jobID
	}
	if spec.MachineID == "" {
		spec.MachineID = machineID
	}
	return spec, nil
}

// jobSpecFields is the exact jobs-file spec field set.
var jobSpecFields = map[string]bool{
	"job_id": true, "machine_id": true, "command_id": true,
	"parameters": true, "catalogue_version": true,
	"expires_in_seconds": true, "operator_authorisation": true,
	"raw_envelope": true, "operator_auth_mint": true,
	"operator_auth_validity_seconds": true,
}

// loadJobsFile parses a jobs file strictly: either a bare
// array of specs or an object with exactly a jobs array.
// Unknown or duplicate fields (top level, wrapper, or per
// spec) and trailing data are startup errors.
func loadJobsFile(path string) ([]jobSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("jobs file is empty")
	}
	var elems []json.RawMessage
	switch trimmed[0] {
	case '[':
		elems, err = decodeStrictRawArray(raw)
		if err != nil {
			return nil, fmt.Errorf("jobs file array: %w", err)
		}
	case '{':
		fields, ok := strictObject(raw, map[string]bool{"jobs": true})
		if !ok || len(fields) != 1 {
			return nil, fmt.Errorf("jobs file object must carry exactly a jobs array")
		}
		elems, err = decodeStrictRawArray(fields["jobs"])
		if err != nil {
			return nil, fmt.Errorf("jobs file jobs array: %w", err)
		}
	default:
		return nil, fmt.Errorf("jobs file is neither an array nor {\"jobs\":[...]}")
	}
	specs := make([]jobSpec, 0, len(elems))
	for i, elem := range elems {
		if _, ok := strictObject(elem, jobSpecFields); !ok {
			return nil, fmt.Errorf("jobs[%d] has unknown, duplicate or malformed fields", i)
		}
		var spec jobSpec
		dec := json.NewDecoder(bytes.NewReader(elem))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&spec); err != nil {
			return nil, fmt.Errorf("jobs[%d]: %w", i, err)
		}
		if _, err := dec.Token(); err != io.EOF {
			return nil, fmt.Errorf("jobs[%d] has trailing data", i)
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

// decodeStrictRawArray decodes exactly one JSON array with
// no trailing data, returning the raw elements.
func decodeStrictRawArray(data []byte) ([]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var elems []json.RawMessage
	if err := dec.Decode(&elems); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing data after array")
	}
	if elems == nil {
		elems = []json.RawMessage{}
	}
	return elems, nil
}
