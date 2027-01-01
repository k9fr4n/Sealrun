package enrol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// Artefact file names inside <state>/enrolment/.
const (
	enrolmentFileName = "enrolment.json"
	clientCertName    = "client.crt"
	caBundleName      = "ca-bundle.pem"
	// currentJSONName is the identity generation authority
	// file (amendment C dual-read gate; owned by the
	// identity package, named here only for the stat).
	currentJSONName = "current.json"
)

const (
	stagingPrefix  = "enrolment.staging-"
	previousPrefix = "enrolment.previous-"
)

type enrolmentStatus int

const (
	enrolmentNone enrolmentStatus = iota
	enrolmentValid
	enrolmentCorrupt
)

// recoverState performs the pinned crash recovery on enrolment
// startup, before the existing-enrolment check:
//
//   - leftover enrolment.staging-* directories are removed (the
//     enrolment did not happen, or the existing enrolment stands);
//   - if enrolment/ exists, enrolment.previous-* leftovers are
//     removed (the swap completed);
//   - if enrolment/ is missing and exactly one
//     enrolment.previous-* directory exists, it is renamed back
//     (crash mid-swap);
//   - more than one previous directory with no enrolment/ is
//     outside the pinned recovery and is an error.
//
// Removal is limited to non-symlink directories matching the
// exact prefixes inside the state directory; anything else is
// left untouched.
func recoverState(stateDir string) error {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	_, enrolErr := os.Lstat(paths.EnrolmentDir(stateDir))
	enrolExists := enrolErr == nil
	if enrolErr != nil && !errors.Is(enrolErr, os.ErrNotExist) {
		return enrolErr
	}
	var previous []string
	for _, entry := range entries {
		name := entry.Name()
		isStaging := strings.HasPrefix(name, stagingPrefix)
		isPrevious := strings.HasPrefix(name, previousPrefix)
		if !isStaging && !isPrevious {
			continue
		}
		full := filepath.Join(stateDir, name)
		info, err := os.Lstat(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			// Not a directory we own: leave untouched.
			continue
		}
		if isStaging {
			if err := os.RemoveAll(full); err != nil {
				return err
			}
			continue
		}
		previous = append(previous, full)
	}
	if enrolExists {
		for _, prev := range previous {
			if err := os.RemoveAll(prev); err != nil {
				return err
			}
		}
		syncDir(stateDir)
		return nil
	}
	if len(previous) == 1 {
		if err := os.Rename(previous[0], paths.EnrolmentDir(stateDir)); err != nil {
			return err
		}
		syncDir(stateDir)
		return nil
	}
	if len(previous) > 1 {
		return errors.New("enrol: multiple previous enrolment directories")
	}
	return nil
}

// checkExisting classifies <state>/enrolment/ against the loaded
// identity. Absent is enrolmentNone. A complete, internally
// consistent set of artefacts bound to the identity is
// enrolmentValid. Everything else — missing or extra files,
// malformed JSON, fingerprint mismatches, a certificate that does
// not bind the identity public key, a bundle that does not
// contain the recorded CA — is enrolmentCorrupt. It never writes.
func checkExisting(stateDir string) (enrolmentStatus, identity.Identity, error) {
	dir := paths.EnrolmentDir(stateDir)
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return enrolmentNone, identity.Identity{}, nil
		}
		return enrolmentCorrupt, identity.Identity{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return enrolmentCorrupt, identity.Identity{}, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return enrolmentCorrupt, identity.Identity{}, err
	}
	if len(entries) != 3 {
		return enrolmentCorrupt, identity.Identity{}, nil
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Name()] = true
	}
	if !seen[enrolmentFileName] || !seen[clientCertName] || !seen[caBundleName] {
		return enrolmentCorrupt, identity.Identity{}, nil
	}
	id, err := identity.Load(stateDir)
	if err != nil {
		return enrolmentCorrupt, identity.Identity{}, nil
	}
	jsonBytes, ok := readArtefact(filepath.Join(dir, enrolmentFileName), 16<<10)
	if !ok {
		return enrolmentCorrupt, id, nil
	}
	crtBytes, ok := readArtefact(filepath.Join(dir, clientCertName), 32<<10)
	if !ok {
		return enrolmentCorrupt, id, nil
	}
	bundleBytes, ok := readArtefact(filepath.Join(dir, caBundleName), 24<<10)
	if !ok {
		return enrolmentCorrupt, id, nil
	}
	md, ok := parseEnrolmentJSON(jsonBytes)
	if !ok {
		return enrolmentCorrupt, id, nil
	}
	// Amendment C dual-read gate: once identity/current.json
	// exists it alone is authoritative for fingerprint and
	// certificate window; the legacy enrolment bindings are
	// checked only while it is absent.
	_, statErr := os.Lstat(filepath.Join(paths.IdentityDir(stateDir), currentJSONName))
	currentExists := statErr == nil
	if md.MachineID != id.MachineID {
		return enrolmentCorrupt, id, nil
	}
	if !currentExists && md.hasLegacy && md.legacyFingerprint != id.Fingerprint {
		return enrolmentCorrupt, id, nil
	}
	bundle, ok := parsePEMCertificates(bundleBytes, 8)
	if !ok {
		return enrolmentCorrupt, id, nil
	}
	if !bundleContainsFingerprint(bundle, md.CAFingerprint) {
		return enrolmentCorrupt, id, nil
	}
	certs, ok := parsePEMCertificates(crtBytes, 1)
	if !ok || len(certs) != 1 {
		return enrolmentCorrupt, id, nil
	}
	cert := certs[0]
	if !currentExists && !certBindsIdentity(cert, id) {
		return enrolmentCorrupt, id, nil
	}
	if !currentExists && md.hasLegacy && cert.NotAfter.UTC().Format(time.RFC3339) != md.legacyNotAfter {
		return enrolmentCorrupt, id, nil
	}
	if !verifyChainAtIssuance(cert, bundle) {
		return enrolmentCorrupt, id, nil
	}
	return enrolmentValid, id, nil
}

func readArtefact(path string, maxBytes int64) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return nil, false
	}
	if info.Size() > maxBytes {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false
	}
	return data, true
}

// enrolmentFile is the on-disk enrolment.json metadata:
// exactly the seven static fields, in this order, strict
// JSON (amendment C). The legacy nine-field form is still
// read (see parseEnrolmentJSON): its machine_fingerprint and
// certificate_not_after values land in the unexported legacy
// fields, are format-validated, and are binding-checked only
// while identity/current.json is absent.
type enrolmentFile struct {
	ProtocolVersion     string `json:"protocol_version"`
	MachineID           string `json:"machine_id"`
	ServerURL           string `json:"server_url"`
	CAFingerprint       string `json:"ca_fingerprint"`
	JobSigningPublicKey string `json:"job_signing_public_key"`
	JobSigningKeyID     string `json:"job_signing_key_id"`
	EnrolledAt          string `json:"enrolled_at"`

	legacyFingerprint string
	legacyNotAfter    string
	hasLegacy         bool
}

var enrolmentFileFields = map[string]bool{
	"protocol_version":       true,
	"machine_id":             true,
	"server_url":             true,
	"ca_fingerprint":         true,
	"job_signing_public_key": true,
	"job_signing_key_id":     true,
	"enrolled_at":            true,
	// Legacy nine-field form (dual-read, amendment C).
	"machine_fingerprint":   true,
	"certificate_not_after": true,
}

var enrolmentStaticFields = []string{
	"protocol_version",
	"machine_id",
	"server_url",
	"ca_fingerprint",
	"job_signing_public_key",
	"job_signing_key_id",
	"enrolled_at",
}

// parseEnrolmentJSON strictly parses and validates enrolment.json
// content (field set, fingerprint/key consistency between the
// fields themselves, timestamps). Binding to the identity and
// bundle is checkExisting's job.
func parseEnrolmentJSON(data []byte) (enrolmentFile, bool) {
	fields, ok := strictObject(data, enrolmentFileFields)
	if !ok {
		return enrolmentFile{}, false
	}
	for _, name := range enrolmentStaticFields {
		if _, present := fields[name]; !present {
			return enrolmentFile{}, false
		}
	}
	_, hasFingerprint := fields["machine_fingerprint"]
	_, hasNotAfter := fields["certificate_not_after"]
	if hasFingerprint != hasNotAfter {
		// Exactly one legacy field is neither pinned form.
		return enrolmentFile{}, false
	}
	get := func(name string) (string, bool) {
		return strictStringField(fields[name])
	}
	var md enrolmentFile
	var ok1 bool
	if md.ProtocolVersion, ok1 = get("protocol_version"); !ok1 || md.ProtocolVersion != "1" {
		return enrolmentFile{}, false
	}
	if md.MachineID, ok1 = get("machine_id"); !ok1 || !isCanonicalUUIDv4(md.MachineID) {
		return enrolmentFile{}, false
	}
	if md.ServerURL, ok1 = get("server_url"); !ok1 || !validServerURL(md.ServerURL) {
		return enrolmentFile{}, false
	}
	if md.CAFingerprint, ok1 = get("ca_fingerprint"); !ok1 || !isLowerHex64(md.CAFingerprint) {
		return enrolmentFile{}, false
	}
	if md.JobSigningPublicKey, ok1 = get("job_signing_public_key"); !ok1 || !isCanonicalBase64(md.JobSigningPublicKey) {
		return enrolmentFile{}, false
	}
	keyBytes, err := base64.StdEncoding.DecodeString(md.JobSigningPublicKey)
	if err != nil || len(keyBytes) != ed25519.PublicKeySize {
		return enrolmentFile{}, false
	}
	if md.JobSigningKeyID, ok1 = get("job_signing_key_id"); !ok1 || !isLowerHex64(md.JobSigningKeyID) {
		return enrolmentFile{}, false
	}
	sum := sha256.Sum256(keyBytes)
	if hex.EncodeToString(sum[:]) != md.JobSigningKeyID {
		return enrolmentFile{}, false
	}
	if md.EnrolledAt, ok1 = get("enrolled_at"); !ok1 {
		return enrolmentFile{}, false
	}
	if _, ok := parseStrictUTC(md.EnrolledAt); !ok {
		return enrolmentFile{}, false
	}
	if hasFingerprint {
		// Legacy nine-field form: format-validate only here;
		// binding is checkExisting's job, gated on
		// current.json absence (amendment C).
		md.hasLegacy = true
		if md.legacyFingerprint, ok1 = get("machine_fingerprint"); !ok1 || !isLowerHex64(md.legacyFingerprint) {
			return enrolmentFile{}, false
		}
		if md.legacyNotAfter, ok1 = get("certificate_not_after"); !ok1 {
			return enrolmentFile{}, false
		}
		if _, ok := parseStrictUTC(md.legacyNotAfter); !ok {
			return enrolmentFile{}, false
		}
	}
	return md, true
}

// strictObject decodes data as one JSON object with duplicate-key
// rejection, unknown-field rejection (against allowed), and
// trailing-data rejection. Values are returned raw.
func strictObject(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		out[key] = raw
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return nil, false
	}
	// Trailing data (other than whitespace) is rejected.
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}

// strictStringField reports whether raw is a JSON string and
// returns its decoded value. Numbers, booleans and null reject.
func strictStringField(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// parsePEMCertificates strictly parses data as 1..maxBlocks PEM
// CERTIFICATE blocks with nothing but whitespace between them.
func parsePEMCertificates(data []byte, maxBlocks int) ([]*x509.Certificate, bool) {
	var certs []*x509.Certificate
	rest := data
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, false
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		certs = append(certs, cert)
		if len(certs) > maxBlocks {
			return nil, false
		}
	}
	if len(certs) == 0 {
		return nil, false
	}
	return certs, true
}

func canonicalPEM(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func bundleContainsFingerprint(bundle []*x509.Certificate, fingerprint string) bool {
	for _, c := range bundle {
		sum := sha256.Sum256(c.Raw)
		if hex.EncodeToString(sum[:]) == fingerprint {
			return true
		}
	}
	return false
}

// certBindsIdentity checks the client-certificate identity
// binding: public key, CN and the single SAN URI, and no other
// SANs.
func certBindsIdentity(cert *x509.Certificate, id identity.Identity) bool {
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize || !bytes.Equal([]byte(pub), []byte(id.PublicKey)) {
		return false
	}
	if cert.Subject.CommonName != id.MachineID {
		return false
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:sealrun:machine:"+id.MachineID {
		return false
	}
	if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 {
		return false
	}
	return true
}

// verifyChainAtIssuance verifies the chain signature/EKU at a
// time inside the certificate validity window, so an expired but
// otherwise valid enrolment still classifies as enrolled (renewal
// is --force-reenrol). Response validation applies the pinned
// expiry-with-skew rule separately.
func verifyChainAtIssuance(cert *x509.Certificate, bundle []*x509.Certificate) bool {
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	for _, c := range bundle {
		roots.AddCert(c)
		intermediates.AddCert(c)
	}
	when := cert.NotBefore.Add(time.Second)
	if !when.Before(cert.NotAfter) {
		when = cert.NotBefore
	}
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   when,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}

func isLowerHex64(s string) bool {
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

func isCanonicalUUIDv4(s string) bool {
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

func isCanonicalBase64(s string) bool {
	if s == "" {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	return base64.StdEncoding.EncodeToString(decoded) == s
}

// parseStrictUTC parses an RFC 3339 UTC timestamp: Z suffix
// required, offsets rejected.
func parseStrictUTC(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// validServerURL reports whether s has the configured-server
// form: absolute https URL, host present, no userinfo/query/
// fragment, path empty or "/".
func validServerURL(s string) bool {
	if len(s) < 1 || len(s) > 2048 {
		return false
	}
	if !strings.HasPrefix(s, "https://") {
		return false
	}
	if strings.ContainsAny(s, "?#\\") || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u == nil || u.Opaque != "" || u.User != nil {
		return false
	}
	if u.Hostname() == "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	return true
}

// syncDir fsyncs dir where supported (Linux); elsewhere a no-op.
func syncDir(dir string) {
	syncDirPlatform(dir)
}
