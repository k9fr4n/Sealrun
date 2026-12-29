package enrol

// Test-only httptest fixture for the enrolment client. This code
// lives only in _test.go files, is never shipped, and is not a
// reference server: it implements just enough of POST /v1/enrol
// (token check, CSR parsing, certificate issuance from the CSR,
// programmable corruption hooks) to prove the pinned client
// behaviour. All keys are generated per run or derived from the
// labelled TEST-ONLY seeds below; no production key material and
// no committed private keys are involved.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

type testCA struct {
	cert        *x509.Certificate
	key         ed25519.PrivateKey
	der         []byte
	pemBytes    []byte
	fingerprint string
}

func randomSerial(t *testing.T) *big.Int {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b[:])
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}

func makeTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             testNow.Add(-48 * time.Hour),
		NotAfter:              testNow.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return testCA{
		cert: cert, key: key, der: der,
		pemBytes:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		fingerprint: hex.EncodeToString(sum[:]),
	}
}

func signCert(t *testing.T, ca testCA, tmpl *x509.Certificate, pub any) ([]byte, *x509.Certificate) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, cert
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// makeServerCert builds a TLS server certificate (presented with
// its CA) with the given SANs/validity under ca.
func makeServerCert(t *testing.T, ca testCA, dnsNames []string, ips []net.IP, notBefore, notAfter time.Time, eku []x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: "test server"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	der, _ := signCert(t, ca, tmpl, key.Public())
	return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}
}

func goodServerCert(t *testing.T, ca testCA) tls.Certificate {
	return makeServerCert(t, ca,
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
		testNow.Add(-24*time.Hour), testNow.Add(365*24*time.Hour),
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
}

// signClientCert issues a client certificate under ca for pub
// with the given identity binding and validity (test helper for
// the pinned negatives).
func signClientCert(t *testing.T, ca testCA, pub any, cn, uri string, notBefore, notAfter time.Time) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if uri != "" {
		u, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = []*url.URL{u}
	}
	der, _ := signCert(t, ca, tmpl, pub)
	return certPEM(der)
}

func otherEd25519Pub(t *testing.T, label string) ed25519.PublicKey {
	t.Helper()
	seed := sha256.Sum256([]byte("sealrun-test-only-" + label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey)
}

// enrolFixture is the programmable test server.
type enrolFixture struct {
	ca            testCA // enrolment CA (signs client certs, delivered in bundle)
	server        *httptest.Server
	jobPub        ed25519.PublicKey
	jobKeyID      string
	expectedToken string

	mu             sync.Mutex
	requests       int
	lastAuth       string
	lastPath       string
	lastMethod     string
	lastCT         string
	lastBody       []byte
	lastCSR        *x509.CertificateRequest
	lastReqVersion map[string]any

	statusOverride     int
	statusLocation     string
	rawBodyOverride    []byte
	contentType        string // response Content-Type override for 201
	mutateResponse     func(map[string]any)
	clientCertOverride func(csrPub any, machineID string) string
	bundleOverride     string
}

func newFixture(t *testing.T) *enrolFixture {
	t.Helper()
	ca := makeTestCA(t, "test enrolment CA")
	return newFixtureWithCerts(t, ca, goodServerCert(t, ca))
}

func newFixtureWithCerts(t *testing.T, enrolCA testCA, serverCert tls.Certificate) *enrolFixture {
	t.Helper()
	jobPub := otherEd25519Pub(t, "fixture-job-key-v1")
	sum := sha256.Sum256(jobPub)
	fx := &enrolFixture{
		ca:            enrolCA,
		jobPub:        jobPub,
		jobKeyID:      hex.EncodeToString(sum[:]),
		expectedToken: testToken,
	}
	fx.server = httptest.NewUnstartedServer(http.HandlerFunc(fx.handle))
	fx.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	fx.server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
	}
	fx.server.StartTLS()
	t.Cleanup(fx.server.Close)
	return fx
}

func (fx *enrolFixture) url() string { return fx.server.URL }

func (fx *enrolFixture) fingerprint() string { return fx.ca.fingerprint }

func (fx *enrolFixture) setStatus(status int, location string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.statusOverride = status
	fx.statusLocation = location
}

func (fx *enrolFixture) setJobKey(pub []byte) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.jobPub = append([]byte(nil), pub...)
	sum := sha256.Sum256(pub)
	fx.jobKeyID = hex.EncodeToString(sum[:])
}

func (fx *enrolFixture) setMutate(fn func(map[string]any)) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.mutateResponse = fn
}

func (fx *enrolFixture) setCertOverride(fn func(csrPub any, machineID string) string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.clientCertOverride = fn
}

func (fx *enrolFixture) setBundleOverride(pemText string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.bundleOverride = pemText
}

func (fx *enrolFixture) setRawOverride(body []byte) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.rawBodyOverride = body
}

func (fx *enrolFixture) setContentType(ct string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.contentType = ct
}

func (fx *enrolFixture) requestCount() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.requests
}

func (fx *enrolFixture) lastAuthorization() string {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.lastAuth
}

func (fx *enrolFixture) snapshot() (auth, path, method, ct string, body []byte, csr *x509.CertificateRequest) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.lastAuth, fx.lastPath, fx.lastMethod, fx.lastCT, fx.lastBody, fx.lastCSR
}

func (fx *enrolFixture) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))

	fx.mu.Lock()
	fx.requests++
	fx.lastAuth = r.Header.Get("Authorization")
	fx.lastPath = r.URL.Path
	fx.lastMethod = r.Method
	fx.lastCT = r.Header.Get("Content-Type")
	fx.lastBody = append([]byte(nil), body...)
	statusOverride := fx.statusOverride
	location := fx.statusLocation
	rawOverride := fx.rawBodyOverride
	ctOverride := fx.contentType
	mutate := fx.mutateResponse
	certOverride := fx.clientCertOverride
	bundleOverride := fx.bundleOverride
	jobPub := append([]byte(nil), fx.jobPub...)
	jobKeyID := fx.jobKeyID
	fx.mu.Unlock()

	writeError := func(status int, code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"protocol_version": "1",
			"request_id":       "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b",
			"error":            map[string]any{"code": code, "message": "fixture error", "retryable": false},
		})
	}

	if statusOverride != 0 {
		if location != "" {
			w.Header().Set("Location", location)
		}
		if statusOverride == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "42")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusOverride)
		_, _ = w.Write([]byte(`{"protocol_version":"1","request_id":"3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b","error":{"code":"enrolment_rejected","message":"fixture","retryable":false}}`))
		return
	}

	// Parse the request enough to issue a certificate.
	var reqMap map[string]any
	_ = json.Unmarshal(body, &reqMap)
	machineID, _ := reqMap["machine_id"].(string)
	csrPEMText, _ := reqMap["csr_pem"].(string)
	var csr *x509.CertificateRequest
	if block, _ := pem.Decode([]byte(csrPEMText)); block != nil {
		if parsed, err := x509.ParseCertificateRequest(block.Bytes); err == nil {
			csr = parsed
		}
	}
	fx.mu.Lock()
	fx.lastCSR = csr
	fx.lastReqVersion = reqMap
	fx.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+fx.expectedToken {
		writeError(http.StatusUnauthorized, "enrolment_rejected")
		return
	}
	if csr == nil {
		writeError(http.StatusBadRequest, "enrolment_rejected")
		return
	}

	clientCertPEM := ""
	notAfter := testNow.Add(365 * 24 * time.Hour)
	if certOverride != nil {
		clientCertPEM = certOverride(csr.PublicKey, machineID)
	} else {
		serialBytes := make([]byte, 16)
		if _, err := rand.Read(serialBytes); err != nil {
			writeError(http.StatusInternalServerError, "enrolment_rejected")
			return
		}
		serialBytes[0] &= 0x7f
		tmpl := &x509.Certificate{
			SerialNumber: new(big.Int).SetBytes(serialBytes),
			Subject:      pkix.Name{CommonName: machineID},
			NotBefore:    testNow.Add(-time.Hour),
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		u, _ := url.Parse("urn:sealrun:machine:" + machineID)
		tmpl.URIs = []*url.URL{u}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, fx.ca.cert, csr.PublicKey, fx.ca.key)
		if err != nil {
			writeError(http.StatusInternalServerError, "enrolment_rejected")
			return
		}
		clientCertPEM = certPEM(der)
	}
	// certificate_not_after must equal the issued cert NotAfter;
	// when a cert override is used the tests set the field via
	// mutate when they replace the cert with a different expiry
	// (the fixture recomputes from the override PEM when parseable).
	certNotAfterText := notAfter.UTC().Format(time.RFC3339)
	if block, _ := pem.Decode([]byte(clientCertPEM)); block != nil {
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			certNotAfterText = c.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	bundle := string(fx.ca.pemBytes)
	if bundleOverride != "" {
		bundle = bundleOverride
	}
	resp := map[string]any{
		"protocol_version":       "1",
		"machine_id":             machineID,
		"client_certificate_pem": clientCertPEM,
		"ca_bundle_pem":          bundle,
		"job_signing_public_key": base64.StdEncoding.EncodeToString(jobPub),
		"job_signing_key_id":     jobKeyID,
		"server_time":            testNow.UTC().Format(time.RFC3339),
		"certificate_not_after":  certNotAfterText,
	}
	if mutate != nil {
		mutate(resp)
	}
	w.Header().Set("Content-Type", "application/json")
	if ctOverride != "" {
		w.Header().Set("Content-Type", ctOverride)
	}
	w.WriteHeader(http.StatusCreated)
	if rawOverride != nil {
		_, _ = w.Write(rawOverride)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
}
