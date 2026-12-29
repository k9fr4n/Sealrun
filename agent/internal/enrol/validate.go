package enrol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/config"
	"github.com/k9fr4n/sealrun/agent/internal/identity"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

const (
	maxEnrolRequestBytes  = 16 << 10 // 16 KiB enrolment request cap
	maxEnrolResponseBytes = 32 << 10 // 32 KiB enrolment response cap
	maxCABundleBytes      = 24 << 10 // 24 KiB delivered bundle cap
	certClockSkewSeconds  = 120
	serverTimeSkew        = 24 * time.Hour
)

// validatedResponse is a 201 response that passed every pinned
// check, ready to persist.
type validatedResponse struct {
	machineID           string
	clientCert          *x509.Certificate
	bundle              []*x509.Certificate
	jobKey              []byte
	jobKeyID            string
	certNotAfter        string
	clientCertPEM       []byte
	caBundlePEM         []byte
	jobSigningPublicKey string
}

var enrolResponseFields = map[string]bool{
	"protocol_version":       true,
	"machine_id":             true,
	"client_certificate_pem": true,
	"ca_bundle_pem":          true,
	"job_signing_public_key": true,
	"job_signing_key_id":     true,
	"server_time":            true,
	"certificate_not_after":  true,
}

// validateResponse validates a 201 body exhaustively in the
// pinned order (schema, machine_id, bundle, certificate, job
// key, server_time); the first failure wins and nothing is
// persisted by the caller on any failure. Bundle failure to
// contain the configured CA is server_untrusted; every other
// validation failure is enrolment_rejected. The catalogue trust
// anchor is untouched by construction: this function reads no
// catalogue, policy or trust file, and a response field
// attempting delivery already failed strict-schema rejection.
func validateResponse(body []byte, cfg config.Config, id identity.Identity, now time.Time) (validatedResponse, *failure) {
	reject := func(code, msg string) *failure {
		f := rejectedFailure(code, msg)
		return &f
	}
	invalid := func(msg string) *failure { return reject(rejection.CodeEnrolmentRejected, msg) }

	// 1. Schema: exactly the pinned fields, strict types/formats.
	fields, ok := strictObject(body, enrolResponseFields)
	if !ok || len(fields) != len(enrolResponseFields) {
		return validatedResponse{}, invalid(msgResponseInvalid)
	}
	get := func(name string) (string, bool) { return strictStringField(fields[name]) }
	protocolVersion, ok1 := get("protocol_version")
	machineID, ok2 := get("machine_id")
	clientCertPEM, ok3 := get("client_certificate_pem")
	caBundlePEM, ok4 := get("ca_bundle_pem")
	jobKeyB64, ok5 := get("job_signing_public_key")
	jobKeyID, ok6 := get("job_signing_key_id")
	serverTimeText, ok7 := get("server_time")
	certNotAfter, ok8 := get("certificate_not_after")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 {
		return validatedResponse{}, invalid(msgResponseInvalid)
	}
	if protocolVersion != "1" || !isCanonicalUUIDv4(machineID) {
		return validatedResponse{}, invalid(msgResponseInvalid)
	}
	if clientCertPEM == "" || caBundlePEM == "" {
		return validatedResponse{}, invalid(msgResponseInvalid)
	}
	serverTime, okS := parseStrictUTC(serverTimeText)
	if !okS {
		return validatedResponse{}, invalid(msgResponseInvalid)
	}
	if _, ok := parseStrictUTC(certNotAfter); !ok {
		return validatedResponse{}, invalid(msgResponseInvalid)
	}
	if !isLowerHex64(jobKeyID) || !isCanonicalBase64(jobKeyB64) {
		return validatedResponse{}, invalid(msgResponseInvalid)
	}
	jobKey, err := base64.StdEncoding.DecodeString(jobKeyB64)
	if err != nil {
		return validatedResponse{}, invalid(msgResponseInvalid)
	}

	// 2. machine_id must be this machine's.
	if machineID != id.MachineID {
		return validatedResponse{}, invalid(msgResponseMachine)
	}

	// 3. CA bundle: 1..8 CA certs, total <= 24 KiB, containing
	// the configured-fingerprint CA.
	if len(caBundlePEM) > maxCABundleBytes {
		return validatedResponse{}, invalid(msgResponseBundle)
	}
	bundle, ok := parsePEMCertificates([]byte(caBundlePEM), 8)
	if !ok {
		return validatedResponse{}, invalid(msgResponseBundle)
	}
	for _, ca := range bundle {
		if !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			return validatedResponse{}, invalid(msgResponseBundle)
		}
	}
	if !bundleContainsFingerprint(bundle, cfg.Server.CAFingerprint) {
		return validatedResponse{}, reject(rejection.CodeServerUntrusted, msgBundleUntrusted)
	}

	// 4. Client certificate: exactly one, chains to the bundle,
	// binds this machine's key/CN/SAN, validity with 120 s skew,
	// certificate_not_after equals NotAfter.
	certs, ok := parsePEMCertificates([]byte(clientCertPEM), 1)
	if !ok || len(certs) != 1 {
		return validatedResponse{}, invalid(msgResponseCert)
	}
	cert := certs[0]
	if !certBindsIdentity(cert, id) {
		return validatedResponse{}, invalid(msgResponseCert)
	}
	skew := time.Duration(certClockSkewSeconds) * time.Second
	if now.Before(cert.NotBefore.Add(-skew)) || now.After(cert.NotAfter.Add(skew)) {
		return validatedResponse{}, invalid(msgResponseCert)
	}
	verifyTime := now
	if verifyTime.Before(cert.NotBefore) {
		verifyTime = cert.NotBefore
	}
	if verifyTime.After(cert.NotAfter) {
		verifyTime = cert.NotAfter
	}
	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	for _, ca := range bundle {
		roots.AddCert(ca)
		intermediates.AddCert(ca)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   verifyTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return validatedResponse{}, invalid(msgResponseCert)
	}
	if cert.NotAfter.UTC().Format(time.RFC3339) != certNotAfter {
		return validatedResponse{}, invalid(msgResponseCert)
	}

	// 5. Job-signing key: exactly 32 bytes, key_id is its
	// SHA-256 fingerprint.
	if len(jobKey) != ed25519.PublicKeySize {
		return validatedResponse{}, invalid(msgResponseJobKey)
	}
	sum := sha256.Sum256(jobKey)
	if hex.EncodeToString(sum[:]) != jobKeyID {
		return validatedResponse{}, invalid(msgResponseJobKey)
	}

	// 6. server_time within ±24 h of local time.
	if serverTime.Before(now.Add(-serverTimeSkew)) || serverTime.After(now.Add(serverTimeSkew)) {
		return validatedResponse{}, invalid(msgResponseTime)
	}

	return validatedResponse{
		machineID:           machineID,
		clientCert:          cert,
		bundle:              bundle,
		jobKey:              jobKey,
		jobKeyID:            jobKeyID,
		certNotAfter:        certNotAfter,
		jobSigningPublicKey: jobKeyB64,
	}, nil
}

// validResponseContentType reports whether a 201 response carries
// Content-Type application/json with at most a charset=utf-8
// parameter.
func validResponseContentType(ct string) bool {
	if ct == "" {
		return false
	}
	parts := strings.Split(ct, ";")
	media := strings.ToLower(strings.TrimSpace(parts[0]))
	if media != "application/json" {
		return false
	}
	for _, p := range parts[1:] {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if p != "charset=utf-8" && p != "charset=\"utf-8\"" {
			return false
		}
	}
	return true
}
