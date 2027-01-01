// Authenticated HTTP client construction: the pinned TLS profile,
// the pinned HTTP transport profile, the explicit CONNECT proxy
// dialer, enrolment material loading, and the generic capped call
// the heartbeat (now) and catalogue/job exchanges (later issues)
// travel over.
//
// Import direction: cli -> transport -> {config, identity, audit,
// rejection, buildinfo, paths} plus the standard library. This
// package never imports catalogue, policy, commands or runner: the
// channel layer knows nothing about authorisation, and a
// successful mTLS handshake authorises nothing by itself. There is
// no init() side effect, no package-level client and no global
// mutable state; every client is built explicitly from validated
// configuration and enrolment material.
package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/trustanchor"
)

// Pinned transport timeouts (issue #24, HTTP client profile).
const (
	dialTimeout             = 10 * time.Second
	tlsHandshakeTimeout     = 10 * time.Second
	responseHeaderTimeout   = 15 * time.Second
	expectContinueTimeout   = 1 * time.Second
	idleConnTimeout         = 90 * time.Second
	connectResponseCapBytes = 16 << 10 // 16 KiB CONNECT response head cap
)

// defaultRequestTimeout applies only when a Config reaches this
// package without polling defaults (production wiring always loads
// config.Config, which has already defaulted the field).
const defaultRequestTimeout = 30 * time.Second

// Enrolment artefact file names under <state>/enrolment/, consumed
// verbatim from the enrolment issue's persisted layout
// (docs/enrolment.md). Caps mirror the enrolment reader.
const (
	enrolmentFileName = "enrolment.json"
	clientCertName    = "client.crt"
	caBundleName      = "ca-bundle.pem"

	maxEnrolmentJSONBytes = 16 << 10
	maxClientCertBytes    = 32 << 10
	maxCABundleBytes      = 24 << 10
	maxBundleCerts        = 8
)

// Material is the validated enrolment material one client is built
// from: the machine identity, its issued client certificate and
// the pinned server CA bundle. LoadMaterial produces it from disk;
// tests may construct it directly from generated certificates.
type Material struct {
	Identity    identity.Identity
	Certificate tls.Certificate
	Leaf        *x509.Certificate
	Bundle      []*x509.Certificate
	// JobSigningPublicKey and JobSigningKeyID are the job-signing
	// trust root pinned at enrolment (enrolment.json), re-validated
	// by LoadMaterial (canonical base64, 32 bytes, keyid is its
	// SHA-256 fingerprint). Job verification consumes exactly this
	// pin; it is never accepted from the network, a job envelope,
	// the catalogue or a heartbeat. Directly constructed test
	// Material may leave them empty; LoadMaterial always sets them.
	JobSigningPublicKey ed25519.PublicKey
	JobSigningKeyID     string
}

// ClientCertificateValidAt reports whether the client certificate
// is inside its validity window at t. No grace period: certificate
// validity is checked against the local clock exactly.
func (m Material) ClientCertificateValidAt(t time.Time) bool {
	return m.Leaf != nil && !t.Before(m.Leaf.NotBefore) && !t.After(m.Leaf.NotAfter)
}

func identityMissing() error {
	return rejection.New(rejection.CodeIdentityMissing, "enrolment material is missing")
}

func identityInvalid(rule string) error {
	return rejection.New(rejection.CodeIdentityInvalid, "machine identity is invalid: %s", rule)
}

func configInvalid(rule string) error {
	return rejection.New(rejection.CodeConfigInvalid, "config is invalid: %s", rule)
}

// LoadMaterial loads and exhaustively re-validates the enrolment
// material under stateDir against the loaded identity and the
// configuration: enrolment.json (strict field set, job-key
// fingerprint recomputed, machine/server/CA bindings equal to the
// identity and config), the CA bundle (1..8 CA certificates
// containing the configured fingerprint CA) and the client
// certificate (exactly one, binding the identity key, CN and SAN
// URI, chaining to the bundle for clientAuth, currently valid).
//
// A missing directory or file is identity_missing. Everything else
// — malformed, mismatched, tampered or expired — is
// identity_invalid. It writes nothing and never repairs.
func LoadMaterial(stateDir string, cfg config.Config, id identity.Identity, now time.Time) (Material, error) {
	if stateDir == "" {
		return Material{}, identityInvalid("state directory is empty")
	}
	dir := paths.EnrolmentDir(stateDir)
	if info, err := os.Lstat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Material{}, identityMissing()
		}
		return Material{}, identityInvalid("enrolment directory is invalid")
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return Material{}, identityInvalid("enrolment directory is invalid")
	}

	// Amendment C dual-read gate: once identity/current.json
	// exists it alone is authoritative for the active
	// generation, fingerprint and certificate window; the
	// enrolment certificate and legacy bindings apply only
	// while it is absent.
	_, statErr := os.Lstat(filepath.Join(paths.IdentityDir(stateDir), "current.json"))
	currentExists := statErr == nil

	jsonBytes, missing, ok := readMaterialFile(filepath.Join(dir, enrolmentFileName), maxEnrolmentJSONBytes)
	if !ok {
		if missing {
			return Material{}, identityMissing()
		}
		return Material{}, identityInvalid("enrolment.json file is invalid")
	}
	var crtBytes []byte
	if !currentExists {
		crtBytes, missing, ok = readMaterialFile(filepath.Join(dir, clientCertName), maxClientCertBytes)
		if !ok {
			if missing {
				return Material{}, identityMissing()
			}
			return Material{}, identityInvalid("client certificate file is invalid")
		}
	}
	bundleBytes, missing, ok := readMaterialFile(filepath.Join(dir, caBundleName), maxCABundleBytes)
	if !ok {
		if missing {
			return Material{}, identityMissing()
		}
		return Material{}, identityInvalid("CA bundle file is invalid")
	}

	md, ok := parseEnrolmentJSON(jsonBytes)
	if !ok {
		return Material{}, identityInvalid("enrolment.json file is invalid")
	}
	if md.MachineID != id.MachineID {
		return Material{}, identityInvalid("enrolment does not match the machine identity")
	}
	if !currentExists && md.hasLegacy && md.MachineFingerprint != id.Fingerprint {
		return Material{}, identityInvalid("enrolment does not match the machine identity")
	}
	if md.ServerURL != cfg.Server.URL {
		return Material{}, identityInvalid("enrolment server does not match the configuration")
	}
	if md.CAFingerprint != cfg.Server.CAFingerprint {
		return Material{}, identityInvalid("enrolment CA does not match the configuration")
	}

	bundle, ok := parsePEMCertificates(bundleBytes, maxBundleCerts)
	if !ok {
		return Material{}, identityInvalid("CA bundle file is invalid")
	}
	for _, ca := range bundle {
		if !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			return Material{}, identityInvalid("CA bundle file is invalid")
		}
	}
	// Amendment D: once a CA bundle is accepted the root
	// pool is exactly the bundle's certificates and the
	// config fingerprint (the recorded bootstrap v0 anchor)
	// is no longer required to be present. Corrupt rotation
	// state fails closed here as identity_invalid.
	pool, caAccepted, perr := trustanchor.Store{StateDir: stateDir}.EffectiveCA(bundle)
	if perr != nil {
		return Material{}, identityInvalid("rotation trust state is invalid")
	}
	if !caAccepted && !bundleContainsFingerprint(bundle, cfg.Server.CAFingerprint) {
		return Material{}, identityInvalid("CA bundle does not contain the configured CA")
	}

	var cert *x509.Certificate
	if currentExists {
		gen, gerr := identity.LoadGeneration(stateDir)
		if gerr != nil || gen.Certificate == nil {
			return Material{}, identityInvalid("active identity generation is invalid")
		}
		cert = gen.Certificate
	} else {
		certs, ok := parsePEMCertificates(crtBytes, 1)
		if !ok || len(certs) != 1 {
			return Material{}, identityInvalid("client certificate file is invalid")
		}
		cert = certs[0]
	}
	if !certBindsIdentity(cert, id) {
		return Material{}, identityInvalid("client certificate does not match the machine identity")
	}
	if !currentExists && md.hasLegacy && cert.NotAfter.UTC().Format(time.RFC3339) != md.CertificateNotAfter {
		return Material{}, identityInvalid("client certificate does not match enrolment metadata")
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return Material{}, identityInvalid("client certificate is expired or not yet valid")
	}
	if !verifyClientChain(cert, pool, now) {
		return Material{}, identityInvalid("client certificate does not chain to the effective CA pool")
	}

	jobKeyBytes, err := base64.StdEncoding.DecodeString(md.JobSigningPublicKey)
	if err != nil || len(jobKeyBytes) != ed25519.PublicKeySize {
		return Material{}, identityInvalid("enrolment.json file is invalid")
	}
	return Material{
		Identity: id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{cert.Raw},
			PrivateKey:  id.PrivateKey,
			Leaf:        cert,
		},
		Leaf:                cert,
		Bundle:              pool,
		JobSigningPublicKey: ed25519.PublicKey(jobKeyBytes),
		JobSigningKeyID:     md.JobSigningKeyID,
	}, nil
}

// readMaterialFile reads one artefact file with the enrolment
// reader's rules (regular file, no symlink, capped). missing
// distinguishes the absent case (identity_missing) from every
// other defect (identity_invalid).
func readMaterialFile(path string, maxBytes int64) (data []byte, missing bool, ok bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, true, false
		}
		return nil, false, false
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return nil, false, false
	}
	if info.Size() > maxBytes {
		return nil, false, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, false
	}
	defer func() { _ = f.Close() }()
	data, err = io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false, false
	}
	return data, false, true
}

// enrolmentFile is the on-disk enrolment.json metadata:
// the seven static fields new enrolments write, plus the
// two legacy nine-field values (dual-read, amendment C),
// re-validated here on every load (see docs/enrolment.md).
type enrolmentMetadata struct {
	ProtocolVersion     string
	MachineID           string
	ServerURL           string
	CAFingerprint       string
	JobSigningPublicKey string
	JobSigningKeyID     string
	MachineFingerprint  string
	EnrolledAt          string
	CertificateNotAfter string
	hasLegacy           bool
}

var enrolmentStaticMetadataFields = []string{
	"protocol_version",
	"machine_id",
	"server_url",
	"ca_fingerprint",
	"job_signing_public_key",
	"job_signing_key_id",
	"enrolled_at",
}

var enrolmentMetadataFields = map[string]bool{
	"protocol_version":       true,
	"machine_id":             true,
	"server_url":             true,
	"ca_fingerprint":         true,
	"job_signing_public_key": true,
	"job_signing_key_id":     true,
	"machine_fingerprint":    true,
	"enrolled_at":            true,
	"certificate_not_after":  true,
}

func parseEnrolmentJSON(data []byte) (enrolmentMetadata, bool) {
	fields, ok := strictObject(data, enrolmentMetadataFields)
	if !ok {
		return enrolmentMetadata{}, false
	}
	for _, name := range enrolmentStaticMetadataFields {
		if _, present := fields[name]; !present {
			return enrolmentMetadata{}, false
		}
	}
	_, hasFingerprint := fields["machine_fingerprint"]
	_, hasNotAfter := fields["certificate_not_after"]
	if hasFingerprint != hasNotAfter {
		return enrolmentMetadata{}, false
	}
	get := func(name string) (string, bool) { return strictStringField(fields[name]) }
	var md enrolmentMetadata
	var ok1 bool
	if md.ProtocolVersion, ok1 = get("protocol_version"); !ok1 || md.ProtocolVersion != "1" {
		return enrolmentMetadata{}, false
	}
	if md.MachineID, ok1 = get("machine_id"); !ok1 || !isCanonicalUUIDv4(md.MachineID) {
		return enrolmentMetadata{}, false
	}
	if md.ServerURL, ok1 = get("server_url"); !ok1 || !validServerURL(md.ServerURL) {
		return enrolmentMetadata{}, false
	}
	if md.CAFingerprint, ok1 = get("ca_fingerprint"); !ok1 || !isLowerHex64(md.CAFingerprint) {
		return enrolmentMetadata{}, false
	}
	if md.JobSigningPublicKey, ok1 = get("job_signing_public_key"); !ok1 || !isCanonicalBase64(md.JobSigningPublicKey) {
		return enrolmentMetadata{}, false
	}
	keyBytes, err := base64.StdEncoding.DecodeString(md.JobSigningPublicKey)
	if err != nil || len(keyBytes) != 32 {
		return enrolmentMetadata{}, false
	}
	if md.JobSigningKeyID, ok1 = get("job_signing_key_id"); !ok1 || !isLowerHex64(md.JobSigningKeyID) {
		return enrolmentMetadata{}, false
	}
	sum := sha256.Sum256(keyBytes)
	if hex.EncodeToString(sum[:]) != md.JobSigningKeyID {
		return enrolmentMetadata{}, false
	}
	if md.EnrolledAt, ok1 = get("enrolled_at"); !ok1 {
		return enrolmentMetadata{}, false
	}
	if _, ok := parseStrictUTC(md.EnrolledAt); !ok {
		return enrolmentMetadata{}, false
	}
	if hasFingerprint {
		md.hasLegacy = true
		if md.MachineFingerprint, ok1 = get("machine_fingerprint"); !ok1 || !isLowerHex64(md.MachineFingerprint) {
			return enrolmentMetadata{}, false
		}
		if md.CertificateNotAfter, ok1 = get("certificate_not_after"); !ok1 {
			return enrolmentMetadata{}, false
		}
		if _, ok := parseStrictUTC(md.CertificateNotAfter); !ok {
			return enrolmentMetadata{}, false
		}
	}
	return md, true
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

func bundleContainsFingerprint(bundle []*x509.Certificate, fingerprint string) bool {
	for _, c := range bundle {
		sum := sha256.Sum256(c.Raw)
		if hex.EncodeToString(sum[:]) == fingerprint {
			return true
		}
	}
	return false
}

// certBindsIdentity is the enrolment binding, re-checked on load:
// public key equal to the identity key, CN exactly machine_id, a
// single SAN URI urn:sealrun:machine:<machine_id>, no other SANs.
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

// verifyClientChain verifies the client certificate against the
// bundle for clientAuth at the given time.
func verifyClientChain(cert *x509.Certificate, bundle []*x509.Certificate, now time.Time) bool {
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	for _, c := range bundle {
		roots.AddCert(c)
		intermediates.AddCert(c)
	}
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}

// Client is the pinned mTLS HTTP client. It is safe for concurrent
// use; the per-attempt verifier snapshot that backs untrusted
// classification is generation-scoped (see peerVerifier).
type Client struct {
	baseURL    string
	serverName string
	machineID  string
	leaf       *x509.Certificate

	httpClient *http.Client
	transport  *http.Transport
	tlsConfig  *tls.Config
	verifier   *peerVerifier

	timeout time.Duration
	nowFn   func() time.Time
}

// ServerName returns the configured server hostname the peer
// certificate must match exactly. It comes only from server.url.
func (c *Client) ServerName() string {
	return c.serverName
}

// ClientCertificateValidAt reports whether the presented client
// certificate is currently valid at t (no grace).
func (c *Client) ClientCertificateValidAt(t time.Time) bool {
	return c.leaf != nil && !t.Before(c.leaf.NotBefore) && !t.After(c.leaf.NotAfter)
}

// CloseIdleConnections closes idle connections of the underlying
// transport (serve shutdown).
func (c *Client) CloseIdleConnections() {
	if c != nil && c.transport != nil {
		c.transport.CloseIdleConnections()
	}
}

func (c *Client) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// NewClient builds the pinned client from validated configuration
// and enrolment material. The TLS profile is exact: TLS 1.2
// minimum, 1.3 preferred, the six ECDHE+AEAD suites, X25519/P256/
// P384 curves, renegotiation never, InsecureSkipVerify false
// unconditionally, a fresh root pool containing only the pinned
// CA bundle, ServerName from server.url, exactly one client
// certificate, ALPN http/1.1 only, and no session resumption.
func NewClient(cfg config.Config, mat Material) (*Client, error) {
	if mat.Leaf == nil || len(mat.Certificate.Certificate) == 0 || len(mat.Bundle) == 0 {
		return nil, identityInvalid("enrolment material is incomplete")
	}
	serverURL, err := url.Parse(cfg.Server.URL)
	if err != nil || serverURL.Scheme != "https" || serverURL.Hostname() == "" || serverURL.User != nil {
		return nil, configInvalid("server.url is invalid")
	}
	serverName := serverURL.Hostname()

	var proxyURL *url.URL
	if cfg.ProxyURL != "" {
		proxyURL, err = url.Parse(cfg.ProxyURL)
		if err != nil || proxyURL.Hostname() == "" || proxyURL.User != nil ||
			(proxyURL.Scheme != "http" && proxyURL.Scheme != "https") {
			return nil, configInvalid("proxy_url is invalid")
		}
	}

	roots := x509.NewCertPool()
	for _, ca := range mat.Bundle {
		roots.AddCert(ca)
	}

	verifier := &peerVerifier{
		serverName: serverName,
		roots:      roots,
		nowFn:      time.Now,
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
		Renegotiation:          tls.RenegotiateNever,
		InsecureSkipVerify:     false,
		RootCAs:                roots,
		ServerName:             serverName,
		Certificates:           []tls.Certificate{mat.Certificate},
		NextProtos:             []string{"http/1.1"},
		ClientSessionCache:     nil,
		SessionTicketsDisabled: true,
		VerifyConnection:       verifier.verifyConnection,
	}

	dialer := newPinnedDialer(proxyURL)
	transport := &http.Transport{
		// Proxy is nil unconditionally: environment proxy
		// variables are never consulted. When a proxy is
		// configured, DialContext is the pinned CONNECT dialer
		// and direct dialling never happens.
		Proxy:                 nil,
		DialContext:           dialer.dial,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: expectContinueTimeout,
		IdleConnTimeout:       idleConnTimeout,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
		MaxConnsPerHost:       2,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableCompression:    true,
		DisableKeepAlives:     false,
	}

	timeout := defaultRequestTimeout
	if cfg.Polling.RequestTimeoutSeconds > 0 {
		timeout = time.Duration(cfg.Polling.RequestTimeoutSeconds) * time.Second
	}

	return &Client{
		baseURL:    strings.TrimSuffix(cfg.Server.URL, "/"),
		serverName: serverName,
		machineID:  mat.Identity.MachineID,
		leaf:       mat.Leaf,
		httpClient: &http.Client{
			Transport: transport,
			// Redirects are never followed. ErrUseLastResponse
			// surfaces the 3xx to the caller, whose status
			// classification treats it as a transport failure;
			// the agent never re-targets trust material.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		transport: transport,
		tlsConfig: tlsCfg,
		verifier:  verifier,
		timeout:   timeout,
		nowFn:     time.Now,
	}, nil
}

// NewClientWithGate is NewClient with the shared
// serial-revocation gate installed in the peer verifier
// (amendment E). Production wiring passes the one gate
// whose transition state survives holder swaps; a nil gate
// is exactly NewClient.
func NewClientWithGate(cfg config.Config, mat Material, gate *SerialRevocationGate) (*Client, error) {
	c, err := NewClient(cfg, mat)
	if err != nil {
		return nil, err
	}
	if gate != nil {
		c.verifier.gate = gate
	}
	return c, nil
}

// peerVerifier is the VerifyConnection hook. Standard verification
// stays on (InsecureSkipVerify is false); this hook additionally
// enforces the exact-SAN, validity-window and EKU rules and fails
// closed on any doubt. Every failure records a fixed-token detail
// for the attempt snapshot and returns an error wrapping
// errServerUntrusted.
type peerVerifier struct {
	serverName string
	roots      *x509.CertPool
	nowFn      func() time.Time
	// gate, when set, refuses serial-revoked server
	// certificates after chain/SAN validation (amendment E).
	gate *SerialRevocationGate

	mu         sync.Mutex
	generation uint64
	failedGen  uint64
	detail     string
}

func (v *peerVerifier) begin() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.generation++
	v.detail = ""
	return v.generation
}

func (v *peerVerifier) snapshot(gen uint64) (bool, string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failedGen == gen && gen != 0 {
		return true, v.detail
	}
	return false, ""
}

func (v *peerVerifier) record(detail string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.failedGen = v.generation
	v.detail = detail
}

func (v *peerVerifier) verifyConnection(cs tls.ConnectionState) error {
	fail := func(detail string, cause error) error {
		v.record(detail)
		if cause != nil {
			return fmt.Errorf("%w: %s: %w", errServerUntrusted, detail, cause)
		}
		return fmt.Errorf("%w: %s", errServerUntrusted, detail)
	}
	if len(cs.PeerCertificates) == 0 {
		return fail("no-peer-certificate", nil)
	}
	leaf := cs.PeerCertificates[0]
	now := v.nowFn()

	if now.Before(leaf.NotBefore) {
		return fail("certificate-not-yet-valid", nil)
	}
	if now.After(leaf.NotAfter) {
		return fail("certificate-expired", nil)
	}
	if !exactSANMatches(leaf, v.serverName) {
		return fail("san-mismatch", nil)
	}
	if !ekuAllowsServerAuth(leaf) {
		return fail("eku-mismatch", nil)
	}

	intermediates := x509.NewCertPool()
	for _, cert := range cs.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.roots,
		Intermediates: intermediates,
		DNSName:       v.serverName,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fail(chainDetail(err), err)
	}
	// Amendment E: serial revocation is judged only after
	// standard chain and SAN validation succeeded, inside
	// this shared verifier, so every loop and every swapped
	// client enforces it identically.
	if v.gate != nil && v.gate.Revoked(canonicalSerial(leaf.SerialNumber)) {
		return fail(CertificateRevokedDetail, nil)
	}
	v.gate.Clear()
	return nil
}

// exactSANMatches reports whether the leaf carries a SAN exactly
// equal to the configured hostname: a DNS SAN equal-fold to the
// hostname (wildcards never match, because "*.example.net" is not
// string-equal to "agent.example.net"), or, for an IP-literal
// hostname, an exactly equal IP SAN. A CN-only certificate never
// matches.
func exactSANMatches(leaf *x509.Certificate, serverName string) bool {
	if ip := net.ParseIP(serverName); ip != nil {
		for _, candidate := range leaf.IPAddresses {
			if candidate.Equal(ip) {
				return true
			}
		}
		return false
	}
	for _, dns := range leaf.DNSNames {
		if strings.EqualFold(dns, serverName) {
			return true
		}
	}
	return false
}

// ekuAllowsServerAuth applies the pinned EKU rule: a leaf whose
// EKU extension is present must include serverAuth (or anyEKU); a
// leaf with no EKU extension is governed by what the pinned CA
// issued and passes this check (standard verification applies the
// same rule).
func ekuAllowsServerAuth(leaf *x509.Certificate) bool {
	if len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

func chainDetail(err error) string {
	var hostErr *x509.HostnameError
	if errors.As(err, &hostErr) {
		return "san-mismatch"
	}
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &invalidErr) && invalidErr.Reason == x509.Expired {
		return "certificate-expired"
	}
	return "certificate-chain"
}

// pinnedDialer dials directly or through the explicitly configured
// CONNECT proxy. Direct dialling uses the pinned net.Dialer
// (10s dial timeout, 30s keep-alive). When a proxy is configured
// there is no direct fallback: a proxy failure is a transport
// failure, never a bypass. For an https proxy, TLS to the proxy
// itself is validated against the system roots for the proxy
// hostname only; origin validation through the tunnel is the
// pinned profile above, unchanged.
type pinnedDialer struct {
	proxy  *url.URL // nil when unconfigured
	direct net.Dialer
}

func newPinnedDialer(proxy *url.URL) *pinnedDialer {
	return &pinnedDialer{
		proxy: proxy,
		direct: net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		},
	}
}

func (d *pinnedDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.proxy == nil {
		return d.direct.DialContext(ctx, "tcp", addr)
	}
	proxyAddr := hostPortWithDefault(d.proxy)
	conn, err := d.direct.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errProxyDial, err)
	}
	if d.proxy.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			MinVersion:    tls.VersionTLS12,
			ServerName:    d.proxy.Hostname(),
			NextProtos:    []string{"http/1.1"},
			Renegotiation: tls.RenegotiateNever,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: %w", errProxyDial, err)
		}
		conn = tlsConn
	}
	tunnel, err := connectTunnel(ctx, conn, addr)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", errProxyDial, err)
	}
	return tunnel, nil
}

func hostPortWithDefault(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	port := "80"
	if u.Scheme == "https" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// connectTunnel sends HTTP CONNECT for target and returns the
// tunnel on a 200 response. The response head is capped at 16 KiB;
// any non-200 response is an error (a transport failure for the
// caller). Buffered bytes past the head are preserved.
func connectTunnel(ctx context.Context, conn net.Conn, target string) (net.Conn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(&io.LimitedReader{R: conn, N: connectResponseCapBytes})
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("transport: proxy CONNECT status %s", strings.TrimSpace(resp.Status))
	}
	return &bufferedConn{Conn: conn, reader: br}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader != nil && c.reader.Buffered() > 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

// Call is one transport call. Timeout zero uses the client's
// configured request timeout; production wiring always passes the
// configured polling.request_timeout_seconds via the client.
// ResponseCap is enforced while reading with LimitReader(cap+1);
// an oversized body is refused unparsed as a transport failure.
// ExtraHeaders carries only caller-pinned conditional headers
// (for example a later issue's If-None-Match); the closed header
// set below can never be overridden through it.
type Call struct {
	Method       string
	Path         string
	Body         []byte
	RequestCap   int64
	ResponseCap  int64
	Timeout      time.Duration
	ExtraHeaders map[string]string
}

// Result is a received response whose body was within the cap and
// read completely. Status classification is the caller's, via
// classifyStatus (heartbeat now, catalogue/jobs later).
type Result struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// Do performs one call over the pinned client. On a round-trip
// failure it returns a typed *Error (see errors.go). On success it
// returns the status, headers and capped body; HTTP error statuses
// are not errors here — the calling exchange classifies them.
func (c *Client) Do(ctx context.Context, call Call) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if call.Method == "" {
		call.Method = http.MethodGet
	}
	if !strings.HasPrefix(call.Path, "/") {
		return Result{}, transportError("invalid-path", 0, 0, errors.New("transport: path must begin with /"))
	}
	if call.RequestCap > 0 && int64(len(call.Body)) > call.RequestCap {
		return Result{}, transportError("request-too-large", 0, 0, errors.New("transport: request exceeds its cap"))
	}
	if call.ResponseCap <= 0 {
		return Result{}, transportError("invalid-response-cap", 0, 0, errors.New("transport: response cap must be positive"))
	}
	// Closed extra-header set: reserved names are refused so no
	// caller can smuggle a token-bearing or trust-bearing header
	// (Authorization is reserved and never set by this client
	// outside enrolment, which is a different package).
	extraNames := make([]string, 0, len(call.ExtraHeaders))
	for name := range call.ExtraHeaders {
		if isReservedHeader(name) {
			return Result{}, transportError("reserved-header", 0, 0, errors.New("transport: extra header is reserved"))
		}
		extraNames = append(extraNames, name)
	}
	sort.Strings(extraNames)

	timeout := call.Timeout
	if timeout <= 0 {
		timeout = c.timeout
	}
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if call.Body != nil {
		bodyReader = bytes.NewReader(call.Body)
	}
	req, err := http.NewRequestWithContext(reqCtx, call.Method, c.baseURL+call.Path, bodyReader)
	if err != nil {
		return Result{}, transportError("request-build", 0, 0, err)
	}
	// No replay: the transport must never resend this call on its
	// own (loop-level retry owns resending).
	req.GetBody = nil
	if call.Body != nil {
		req.ContentLength = int64(len(call.Body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent())
	requestID, err := newUUIDv4()
	if err != nil {
		return Result{}, transportError("request-id-generation", 0, 0, err)
	}
	req.Header.Set("X-Request-Id", requestID)
	for _, name := range extraNames {
		req.Header.Set(name, call.ExtraHeaders[name])
	}

	gen := c.verifier.begin()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		failed, detail := c.verifier.snapshot(gen)
		return Result{}, classifyCallError(err, failed, detail)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, call.ResponseCap+1))
	if err != nil {
		detail := "body-read"
		if errors.Is(err, io.ErrUnexpectedEOF) {
			detail = "truncated-body"
		}
		return Result{}, transportError(detail, resp.StatusCode, 0, err)
	}
	if int64(len(data)) > call.ResponseCap {
		// Refused unparsed; the caller discards data. Closing
		// the body with unread bytes keeps the connection out
		// of the reuse pool.
		return Result{}, transportError("response-too-large", resp.StatusCode, 0, errors.New("transport: response exceeds its cap"))
	}
	return Result{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), Body: data}, nil
}

func isReservedHeader(name string) bool {
	switch {
	case strings.EqualFold(name, "Content-Type"),
		strings.EqualFold(name, "Accept"),
		strings.EqualFold(name, "User-Agent"),
		strings.EqualFold(name, "X-Request-Id"),
		strings.EqualFold(name, "Authorization"),
		strings.EqualFold(name, "Host"),
		strings.EqualFold(name, "Content-Length"),
		strings.EqualFold(name, "Content-Encoding"):
		return true
	}
	return false
}

// newUUIDv4 returns a canonical lowercase UUIDv4 from crypto/rand.
func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:]), nil
}

// userAgent returns the pinned User-Agent value.
func userAgent() string {
	return "sealrun/" + buildinfo.Version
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
