// Command provision is a TEST-ONLY smoke fixture generator
// for the Windows packaging smoke test
// (packaging/windows/smoke.ps1). It is built in CI, run once
// against the freshly installed %ProgramData%\Sealrun tree,
// and never installed by the MSI.
//
// provision <programDataRoot> generates throwaway test
// material labelled TEST ONLY: a machine identity (reusing
// the first run's identity on re-runs), enrolment artefacts
// (a test CA, a client certificate binding the identity,
// enrolment.json), an operator anchor in both trust copies,
// and the helper allowlist naming the machine. It prints
// machine_id=, ca_fingerprint= and server_url= lines for the
// smoke script to finish config.yaml with. Nothing here is
// a provisioning path for real machines: real enrolment is
// the administrator act documented in
// docs/windows-packaging.md.
//
// The acl modes (Windows only) print owner/group/
// protected/ACE lines for filesystem objects, a service
// object, or the live helper pipe (pipeacl opens it with
// READ_CONTROL; the helper peer-refuses the smoke process
// and audits that connection — expected), so the smoke
// test asserts DACLs numerically, including amendment D'
// against the running helper.
package main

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
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

const testServerURL = "https://127.0.0.1:9"

func main() {
	if len(os.Args) == 3 && os.Args[1] == "grantbatch" {
		os.Exit(runLSA(os.Args[2], true))
	}
	if len(os.Args) == 3 && os.Args[1] == "revokebatch" {
		os.Exit(runLSA(os.Args[2], false))
	}
	if len(os.Args) == 5 && os.Args[1] == "probe" {
		os.Exit(runProbe(os.Args[2], os.Args[3], os.Args[4]))
	}
	if len(os.Args) >= 2 && (os.Args[1] == "acl" || os.Args[1] == "servicedacl" || os.Args[1] == "pipeacl") {
		os.Exit(runACLMode(os.Args[1:]))
	}
	if len(os.Args) != 3 || os.Args[1] != "provision" {
		fmt.Fprintln(os.Stderr, "usage: provision <programDataRoot> | acl <path>... | servicedacl <service> | pipeacl")
		os.Exit(2)
	}
	if err := provision(os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "provision:", err)
		os.Exit(1)
	}
}

func provision(root string) error {
	stateDir := filepath.Join(root, "state")
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	now := time.Now().UTC()

	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	caSerial, err := randomSerial()
	if err != nil {
		return err
	}
	caTemplate := &x509.Certificate{
		SerialNumber: caSerial,
		Subject:      pkix.Name{CommonName: "Sealrun Smoke Test CA (TEST ONLY)"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		IsCA:         true,
		// BasicConstraintsValid must be true for IsCA to be
		// encoded (and LoadMaterial requires IsCA + CertSign).
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPub, caPriv)
	if err != nil {
		return fmt.Errorf("test CA: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	caFingerprintSum := sha256.Sum256(caDER)
	caFingerprint := hex.EncodeToString(caFingerprintSum[:])

	clientSerial, err := randomSerial()
	if err != nil {
		return err
	}
	machineURN, err := url.Parse("urn:sealrun:machine:" + id.MachineID)
	if err != nil {
		return err
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: clientSerial,
		Subject:      pkix.Name{CommonName: id.MachineID},
		URIs:         []*url.URL{machineURN},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(8760 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caCert, id.PublicKey, caPriv)
	if err != nil {
		return fmt.Errorf("client certificate: %w", err)
	}

	jobPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	jobKeyIDSum := sha256.Sum256(jobPub)
	enrolment := map[string]any{
		"protocol_version":       "1",
		"machine_id":             id.MachineID,
		"server_url":             testServerURL,
		"ca_fingerprint":         caFingerprint,
		"job_signing_public_key": base64.StdEncoding.EncodeToString(jobPub),
		"job_signing_key_id":     hex.EncodeToString(jobKeyIDSum[:]),
		"machine_fingerprint":    id.Fingerprint,
		"enrolled_at":            now.Format(time.RFC3339),
		"certificate_not_after":  clientTemplate.NotAfter.UTC().Format(time.RFC3339),
	}
	enrolBytes, err := json.MarshalIndent(enrolment, "", "  ")
	if err != nil {
		return err
	}
	enrolDir := paths.EnrolmentDir(stateDir)
	if err := os.MkdirAll(enrolDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(enrolDir, "enrolment.json"), append(enrolBytes, '\n'), 0o600); err != nil {
		return err
	}
	clientPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	if err := os.WriteFile(filepath.Join(enrolDir, "client.crt"), clientPEM, 0o600); err != nil {
		return err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(enrolDir, "ca-bundle.pem"), caPEM, 0o600); err != nil {
		return err
	}

	// Operator anchor (TEST ONLY key, discarded): same
	// record in the agent and helper trust copies.
	opPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	opSum := sha256.Sum256(opPub)
	anchors := map[string]any{
		"anchors": []any{
			map[string]any{
				"role":           "operator",
				"key_id":         hex.EncodeToString(opSum[:]),
				"public_key":     base64.StdEncoding.EncodeToString(opPub),
				"provisioned_at": now.Format(time.RFC3339),
				"revoked":        false,
			},
		},
	}
	anchorBytes, err := json.MarshalIndent(anchors, "", "  ")
	if err != nil {
		return err
	}
	anchorBytes = append(anchorBytes, '\n')
	helperDir := filepath.Join(root, "helper")
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, paths.OperatorTrustFileName), anchorBytes, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(helperDir, paths.HelperAnchorsFileName), anchorBytes, 0o600); err != nil {
		return err
	}

	allowlist := map[string]any{
		"version":            1,
		"machine_id":         id.MachineID,
		"allowed_operations": []any{},
		"allowed_services":   []any{},
	}
	allowBytes, err := json.MarshalIndent(allowlist, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(helperDir, paths.HelperAllowlistFileName), append(allowBytes, '\n'), 0o600); err != nil {
		return err
	}

	fmt.Printf("machine_id=%s\n", id.MachineID)
	fmt.Printf("ca_fingerprint=%s\n", caFingerprint)
	fmt.Printf("server_url=%s\n", testServerURL)
	return nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		serial, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if serial.Sign() > 0 {
			return serial, nil
		}
	}
}
