package labtool

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// Role names for generated lab keys.
const (
	RoleCatalogue   = "catalogue"
	RoleJobSigning  = "job-signing"
	RoleOperator    = "operator"
	RoleUpdate      = "update"
	RoleRevocation  = "revocation"
	RoleEnrolmentCA = "enrolment-ca"
	RoleServer      = "server"
)

// DSSE payload types (mirroring the e2e fixtures exactly).
const (
	PayloadTypeCatalogue    = "application/vnd.sealrun.catalogue.v1+json"
	PayloadTypeJob          = "application/vnd.sealrun.job.v1+json"
	PayloadTypeOperatorAuth = "application/vnd.sealrun.operator-authorisation.v1+json"
	PayloadTypeRevocations  = "application/vnd.sealrun.revocations.v1+json"
	PayloadTypeUpdate       = "application/vnd.sealrun.update.v1+json"
)

// Roots is a complete generated lab trust-root set.
//
// Revocation is a custodied lab key with no envelope role: the
// merged revocation format signs each role's list with that
// role's own key (root_role = catalogue/job-signing/operator/
// update/ca, the ca exception signing with the certificate-DER
// key ID), so no free-standing revocation key verifies anything.
// It is generated for custody symmetry and documented here so
// its non-use is a decision, not an oversight.
type Roots struct {
	Catalogue   RoleKey
	JobSigning  RoleKey
	Operator    RoleKey
	Update      RoleKey
	Revocation  RoleKey
	EnrolmentCA RoleKey
	Server      RoleKey

	CAcert     *x509.Certificate
	CAcertDER  []byte
	ServerCert *x509.Certificate
	ServerDER  []byte

	GeneratedAt time.Time
}

// CAFingerprint is the lowercase hex SHA-256 of the enrolment
// CA certificate DER (the config ca_fingerprint pin).
func (r *Roots) CAFingerprint() string {
	sum := sha256.Sum256(r.CAcertDER)
	return hex.EncodeToString(sum[:])
}

// CAKeyID is the certificate-DER key ID used by the ca
// revocation role.
func (r *Roots) CAKeyID() string { return r.CAFingerprint() }

// GenerateRoots creates fresh lab keys and certificates. The
// enrolment CA is a self-signed Ed25519 CA; the server
// certificate carries SANs localhost and 127.0.0.1 for the lab
// server's mTLS listener.
func GenerateRoots(now time.Time) (*Roots, error) {
	now = now.UTC().Truncate(time.Second)
	r := &Roots{GeneratedAt: now}
	mk := func(role string) (RoleKey, error) {
		rk, err := NewRoleKey(role)
		if err != nil {
			return RoleKey{}, err
		}
		return rk, nil
	}
	var err error
	if r.Catalogue, err = mk(RoleCatalogue); err != nil {
		return nil, err
	}
	if r.JobSigning, err = mk(RoleJobSigning); err != nil {
		return nil, err
	}
	if r.Operator, err = mk(RoleOperator); err != nil {
		return nil, err
	}
	if r.Update, err = mk(RoleUpdate); err != nil {
		return nil, err
	}
	if r.Revocation, err = mk(RoleRevocation); err != nil {
		return nil, err
	}
	if r.EnrolmentCA, err = mk(RoleEnrolmentCA); err != nil {
		return nil, err
	}
	if r.Server, err = mk(RoleServer); err != nil {
		return nil, err
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sealrun lab enrolment CA"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, r.EnrolmentCA.Pub, r.EnrolmentCA.Priv)
	if err != nil {
		return nil, fmt.Errorf("labtool: creating enrolment CA: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("labtool: parsing enrolment CA: %w", err)
	}
	r.CAcert, r.CAcertDER = caCert, caDER

	serial, err = randomSerial()
	if err != nil {
		return nil, err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "sealrun lab server"},
		NotBefore:    now.Add(-time.Hour),
		// 180 days: at or above the 90-day client-certificate
		// validity (S9 alignment), so one lab root set covers
		// a whole campaign without re-enrolment churn.
		NotAfter:    now.Add(180 * 24 * time.Hour),
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, r.Server.Pub, r.EnrolmentCA.Priv)
	if err != nil {
		return nil, fmt.Errorf("labtool: creating lab server certificate: %w", err)
	}
	srvCert, err := x509.ParseCertificate(srvDER)
	if err != nil {
		return nil, fmt.Errorf("labtool: parsing lab server certificate: %w", err)
	}
	r.ServerCert, r.ServerDER = srvCert, srvDER
	return r, nil
}

// MachineURI is the SAN URI prefix of an enrolled machine
// certificate (protocol v1 enrolment).
func MachineURI(machineID string) string {
	return "urn:sealrun:machine:" + machineID
}

// IssueClientCertificate signs one enrolled machine's client
// certificate from its CSR public key (the labserver enrolment
// path). It returns the certificate DER.
func (r *Roots) IssueClientCertificate(pub ed25519.PublicKey, machineID string, now time.Time) ([]byte, time.Time, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}
	uri, err := url.Parse(MachineURI(machineID))
	if err != nil {
		return nil, time.Time{}, err
	}
	notAfter := now.UTC().Add(90 * 24 * time.Hour).Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: machineID},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, r.CAcert, pub, r.EnrolmentCA.Priv)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("labtool: issuing client certificate: %w", err)
	}
	return der, notAfter, nil
}

// anchorRecord is one provisioned trust-anchor store entry in
// the merged on-disk format.
type anchorRecord struct {
	Role          string `json:"role"`
	KeyID         string `json:"key_id"`
	PublicKey     string `json:"public_key"`
	ProvisionedAt string `json:"provisioned_at"`
	Revoked       bool   `json:"revoked"`
}

func anchorStoreBytes(role string, rk RoleKey, at time.Time) ([]byte, error) {
	store := map[string]any{
		"anchors": []anchorRecord{{
			Role:          role,
			KeyID:         rk.KeyID,
			PublicKey:     base64.StdEncoding.EncodeToString(rk.Pub),
			ProvisionedAt: RFC3339UTC(at),
			Revoked:       false,
		}},
	}
	raw, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// WriteRootsOptions parameterises WriteRootsWithOptions.
type WriteRootsOptions struct {
	// WithChecks emits the catalogue with the nine-type lab
	// checks[] section (DefaultLabChecks).
	WithChecks bool
	// ChecksVolumeID is a real collector volume identifier
	// for the disk_free_percent check (required when
	// WithChecks).
	ChecksVolumeID string
	// ChecksServiceName is the fixture service for the
	// service_state check (required when WithChecks).
	ChecksServiceName string
}

// managedOutputNames are the labtool-owned outputs under the
// roots directory. A forced WriteRoots removes exactly these
// paths before writing (never foreign files), so a forced
// regeneration cannot leave a stale trust anchor or key
// behind (B3).
var managedOutputNames = []string{
	"keys",
	"trust",
	"enrol-ca.crt.pem",
	"server.crt.pem",
	"operator-trust.json",
	"update-trust.json",
	"catalogue.json",
	"policy-default.yaml",
	"policy-optin.yaml",
	"revocations.json",
	"roots.json",
}

// RevocationNextUpdateDelta is the lab revocation validity
// window (S9): the agent's semantic validation
// (agent/internal/revocation/verify ValidateSemantics)
// refuses any list whose next_update is more than 24h after
// issued_at, so the campaign window is NOT operator-chosen —
// 24h is the agent cap. A live lab must regenerate lists at
// least daily with an incremented --version (never a silent
// reissue at one version); stale lists are refused.
const RevocationNextUpdateDelta = 24 * time.Hour

type rootsFile struct {
	rel      string
	data     []byte
	mode0600 bool
}

// WriteRoots writes the full lab root set under dir:
//
//	keys/<role>.key.pem   private keys, mode 0600 (never publish)
//	keys/<role>.pub       base64 public keys
//	enrol-ca.crt.pem      enrolment CA certificate
//	server.crt.pem        lab server certificate (SAN localhost/127.0.0.1)
//	trust/<keyid>.pub     catalogue trust anchor for sealrun --trust-dir
//	operator-trust.json   operator anchor store (agent config dir)
//	update-trust.json     update anchor store (agent config dir)
//	catalogue.json        signed format 2 catalogue
//	policy-default.yaml   lab default policy (T5 refusing defaults)
//	policy-optin.yaml     lab opt-in policy variant
//	revocations.json      five fresh empty revocation list envelopes
//	roots.json            public summary (no private material)
//
// It refuses to overwrite a non-empty directory unless force.
// With force it first removes the managed outputs above
// (keys/, trust/, ...), then writes. Atomicity (S5): every
// payload — catalogue, revocations, policies, anchors — is
// built and validated in memory BEFORE anything is removed
// or written, so a bad catalogue version leaves an existing
// directory completely untouched.
func (r *Roots) WriteRoots(dir string, catalogueVersion uint64, force bool) error {
	return r.WriteRootsWithOptions(dir, catalogueVersion, force, WriteRootsOptions{})
}

// WriteRootsWithOptions is WriteRoots with catalogue options.
func (r *Roots) WriteRootsWithOptions(dir string, catalogueVersion uint64, force bool, opts WriteRootsOptions) error {
	if dir == "" {
		return fmt.Errorf("labtool: output dir is empty")
	}
	if catalogueVersion < 1 {
		return fmt.Errorf("labtool: catalogue version must be at least 1")
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 && !force {
		return fmt.Errorf("labtool: output dir %s is not empty (use --force to overwrite lab files)", dir)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("labtool: stating output dir: %w", err)
	}
	// Phase 1 (S5): build and validate every payload in
	// memory. Nothing below this block runs on error.
	roles := []RoleKey{r.Catalogue, r.JobSigning, r.Operator, r.Update, r.Revocation, r.EnrolmentCA, r.Server}
	var files []rootsFile
	for _, rk := range roles {
		pemBytes, err := MarshalPrivateKeyPEM(rk.Priv)
		if err != nil {
			return err
		}
		files = append(files, rootsFile{filepath.Join("keys", rk.Role+".key.pem"), pemBytes, true})
		pub := base64.StdEncoding.EncodeToString(rk.Pub) + "\n"
		files = append(files, rootsFile{filepath.Join("keys", rk.Role+".pub"), []byte(pub), false})
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.CAcertDER})
	files = append(files, rootsFile{"enrol-ca.crt.pem", caPEM, false})
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.ServerDER})
	files = append(files, rootsFile{"server.crt.pem", srvPEM, false})
	catPub := base64.StdEncoding.EncodeToString(r.Catalogue.Pub) + "\n"
	files = append(files, rootsFile{filepath.Join("trust", r.Catalogue.KeyID+".pub"), []byte(catPub), false})
	opStore, err := anchorStoreBytes("operator", r.Operator, r.GeneratedAt)
	if err != nil {
		return err
	}
	files = append(files, rootsFile{"operator-trust.json", opStore, false})
	upStore, err := anchorStoreBytes("update", r.Update, r.GeneratedAt)
	if err != nil {
		return err
	}
	files = append(files, rootsFile{"update-trust.json", upStore, false})
	catOpts := CatalogueOptions{}
	if opts.WithChecks {
		checks, err := DefaultLabChecks(opts.ChecksVolumeID, opts.ChecksServiceName)
		if err != nil {
			return err
		}
		catOpts.Checks = checks
	}
	envelope, _, err := BuildCatalogueWithOptions(r.Catalogue, catalogueVersion, r.GeneratedAt, catOpts)
	if err != nil {
		return err
	}
	files = append(files, rootsFile{"catalogue.json", append(envelope, '\n'), false})
	files = append(files, rootsFile{"policy-default.yaml", []byte(DefaultPolicyYAML()), false})
	optinYAML, err := OptInPolicyYAML(DefaultOptInOptions())
	if err != nil {
		return err
	}
	files = append(files, rootsFile{"policy-optin.yaml", []byte(optinYAML), false})
	lists, err := r.RevocationLists(1, r.GeneratedAt, r.GeneratedAt.Add(RevocationNextUpdateDelta))
	if err != nil {
		return err
	}
	revRaw, err := marshalEnvelopeArray(lists)
	if err != nil {
		return err
	}
	files = append(files, rootsFile{"revocations.json", revRaw, false})
	summary := map[string]any{
		"generated_at": RFC3339UTC(r.GeneratedAt),
		"roles": map[string]any{
			RoleCatalogue:   roleSummary(r.Catalogue),
			RoleJobSigning:  roleSummary(r.JobSigning),
			RoleOperator:    roleSummary(r.Operator),
			RoleUpdate:      roleSummary(r.Update),
			RoleRevocation:  roleSummary(r.Revocation),
			RoleEnrolmentCA: roleSummary(r.EnrolmentCA),
			RoleServer:      roleSummary(r.Server),
		},
		"enrol_ca_fingerprint": r.CAFingerprint(),
		"catalogue_version":    catalogueVersion,
	}
	sumRaw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	files = append(files, rootsFile{"roots.json", append(sumRaw, '\n'), false})

	// Phase 2: remove managed outputs (force only), then write.
	if force {
		for _, name := range managedOutputNames {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return fmt.Errorf("labtool: removing managed output %s: %w", name, err)
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(dir, "keys"), 0o700); err != nil {
		return err
	}
	for _, f := range files {
		target := filepath.Join(dir, f.rel)
		var werr error
		if f.mode0600 {
			werr = WriteFile0600(target, f.data)
		} else {
			werr = WriteFile0644(target, f.data)
		}
		if werr != nil {
			return werr
		}
	}
	return nil
}

func roleSummary(rk RoleKey) map[string]any {
	return map[string]any{
		"key_id":     rk.KeyID,
		"public_key": base64.StdEncoding.EncodeToString(rk.Pub),
	}
}

func marshalEnvelopeArray(envs [][]byte) ([]byte, error) {
	objs := make([]json.RawMessage, len(envs))
	for i, e := range envs {
		objs[i] = json.RawMessage(e)
	}
	raw, err := json.MarshalIndent(objs, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// LoadRoots reads a lab roots directory written by WriteRoots
// (keys, enrolment CA certificate, server certificate). The
// public keys are re-derived from the private keys.
func LoadRoots(dir string) (*Roots, error) {
	load := func(role string) (RoleKey, error) {
		data, err := os.ReadFile(filepath.Join(dir, "keys", role+".key.pem"))
		if err != nil {
			return RoleKey{}, fmt.Errorf("labtool: loading %s key: %w", role, err)
		}
		priv, err := ParsePrivateKeyPEM(data)
		if err != nil {
			return RoleKey{}, fmt.Errorf("labtool: %s: %w", role, err)
		}
		pub, ok := priv.Public().(ed25519.PublicKey)
		if !ok {
			return RoleKey{}, fmt.Errorf("labtool: %s public key derivation failed", role)
		}
		return RoleKey{Role: role, Priv: priv, Pub: pub, KeyID: KeyID(pub)}, nil
	}
	r := &Roots{}
	var err error
	if r.Catalogue, err = load(RoleCatalogue); err != nil {
		return nil, err
	}
	if r.JobSigning, err = load(RoleJobSigning); err != nil {
		return nil, err
	}
	if r.Operator, err = load(RoleOperator); err != nil {
		return nil, err
	}
	if r.Update, err = load(RoleUpdate); err != nil {
		return nil, err
	}
	if r.Revocation, err = load(RoleRevocation); err != nil {
		return nil, err
	}
	if r.EnrolmentCA, err = load(RoleEnrolmentCA); err != nil {
		return nil, err
	}
	if r.Server, err = load(RoleServer); err != nil {
		return nil, err
	}
	parseCert := func(name string) (*x509.Certificate, []byte, error) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, fmt.Errorf("labtool: loading %s: %w", name, err)
		}
		block, _ := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("labtool: %s is not a CERTIFICATE PEM block", name)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("labtool: %s: %w", name, err)
		}
		return cert, block.Bytes, nil
	}
	if r.CAcert, r.CAcertDER, err = parseCert("enrol-ca.crt.pem"); err != nil {
		return nil, err
	}
	if r.ServerCert, r.ServerDER, err = parseCert("server.crt.pem"); err != nil {
		return nil, err
	}
	return r, nil
}

// RevocationLists builds the five-role EMPTY revocation list
// envelopes at one version, each signed by its own role key.
// Roles: catalogue, job-signing, operator, update, ca
// (certificate-DER key ID). Lab lists are empty by design
// (iteration 2: the entries plumbing was removed rather than
// kept as dead API); a revocation scenario must say so in
// its evidence instead of claiming entry support here.
// Regeneration under a fresh validity window is a version
// bump (--version), never a silent reissue at one version.
func (r *Roots) RevocationLists(version uint64, issuedAt, nextUpdate time.Time) ([][]byte, error) {
	if version < 1 {
		return nil, fmt.Errorf("labtool: revocation list version must be at least 1")
	}
	if !nextUpdate.After(issuedAt) {
		return nil, fmt.Errorf("labtool: revocation next_update must be after issued_at")
	}
	type emptyEntries struct{}
	type roleSigner struct {
		role string
		rk   RoleKey
	}
	signers := []roleSigner{
		{"catalogue", r.Catalogue},
		{"job-signing", r.JobSigning},
		{"operator", r.Operator},
		{"update", r.Update},
	}
	var out [][]byte
	for _, s := range signers {
		payloadObj := map[string]any{
			"format_version": 1,
			"root_role":      s.role,
			"signer_key_id":  s.rk.KeyID,
			"list_version":   version,
			"issued_at":      RFC3339UTC(issuedAt),
			"next_update":    RFC3339UTC(nextUpdate),
			"entries":        []emptyEntries{},
		}
		payload, err := json.Marshal(payloadObj)
		if err != nil {
			return nil, err
		}
		env, err := SignDSSE(s.rk, PayloadTypeRevocations, payload)
		if err != nil {
			return nil, err
		}
		out = append(out, env)
	}
	// ca role: signed by the enrolment CA key under the
	// certificate-DER key ID (the pinned exception).
	payloadObj := map[string]any{
		"format_version": 1,
		"root_role":      "ca",
		"signer_key_id":  r.CAKeyID(),
		"list_version":   version,
		"issued_at":      RFC3339UTC(issuedAt),
		"next_update":    RFC3339UTC(nextUpdate),
		"entries":        []emptyEntries{},
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		return nil, err
	}
	env, err := SignDSSEKeyID(r.EnrolmentCA.Priv, r.CAKeyID(), PayloadTypeRevocations, payload)
	if err != nil {
		return nil, err
	}
	out = append(out, env)
	return out, nil
}
