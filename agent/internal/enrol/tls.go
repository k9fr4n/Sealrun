package enrol

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// errServerUntrusted is returned by the peer verifier for every
// origin trust failure. The verifier also records the failure on
// itself; classification after the HTTP call uses that record,
// never error-string matching.
var errServerUntrusted = errors.New("enrol: server untrusted")

// peerVerifier is the fingerprint-pinning VerifyConnection hook.
//
// InsecureSkipVerify is set on the TLS config ONLY as the
// mechanism that lets this hook perform verification itself (the
// configured fingerprint identifies the CA, but the CA
// certificate itself is not known before the handshake). It is
// never the final state: this hook performs the full checks on
// every connection — the presented chain must contain a CA whose
// DER SHA-256 equals the configured fingerprint, the leaf must
// verify to a root pool containing only that CA (standard
// expiry, EKU-serverAuth and SAN/hostname checks via
// x509.Verify), and any failure aborts the handshake before any
// HTTP request (and therefore before the Authorization header)
// exists. Session tickets are disabled, so resumption cannot
// bypass the hook. There is no TOFU, no system-pool fallback for
// the origin and no plaintext path.
type peerVerifier struct {
	originHostname string
	proxyHostname  string // https-proxy hostname, "" otherwise
	fingerprint    string
	nowFn          func() time.Time

	originFailed bool
	proxyFailed  bool
}

func (v *peerVerifier) verifyConnection(cs tls.ConnectionState) error {
	if v.proxyHostname != "" && strings.EqualFold(cs.ServerName, v.proxyHostname) {
		return v.verifyProxy(cs)
	}
	return v.verifyOrigin(cs)
}

// verifyOrigin enforces the pinned fingerprint trust for the
// origin server.
func (v *peerVerifier) verifyOrigin(cs tls.ConnectionState) error {
	fail := func(err error) error {
		v.originFailed = true
		if err == nil {
			return errServerUntrusted
		}
		return fmt.Errorf("%w: %v", errServerUntrusted, err)
	}
	if len(cs.PeerCertificates) == 0 {
		return fail(nil)
	}
	var pinned *x509.Certificate
	for _, cert := range cs.PeerCertificates {
		sum := sha256.Sum256(cert.Raw)
		if hex.EncodeToString(sum[:]) == v.fingerprint {
			pinned = cert
			break
		}
	}
	if pinned == nil {
		return fail(nil)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pinned)
	intermediates := x509.NewCertPool()
	for _, cert := range cs.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	leaf := cs.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       v.originHostname,
		CurrentTime:   v.nowFn(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fail(err)
	}
	return nil
}

// verifyProxy validates an https proxy's own certificate for the
// proxy hostname only (system roots). This never extends to the
// origin, whose fingerprint pinning above is unchanged. A proxy
// TLS failure is a transport failure, not server_untrusted.
func (v *peerVerifier) verifyProxy(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		v.proxyFailed = true
		return errors.New("enrol: proxy presented no certificate")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range cs.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	leaf := cs.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{
		Intermediates: intermediates,
		DNSName:       v.proxyHostname,
		CurrentTime:   v.nowFn(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		v.proxyFailed = true
		return fmt.Errorf("enrol: proxy TLS verification failed: %v", err)
	}
	return nil
}

// buildTransport constructs the pinned HTTP transport for the
// single enrolment request: TLS 1.2 minimum, ALPN http/1.1 only,
// explicit proxy only (never the environment), no compression,
// no keep-alives (one-shot connection), HTTP/2 never negotiated.
func buildTransport(proxyURL *url.URL, verifier *peerVerifier) *http.Transport {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		// InsecureSkipVerify is only the mechanism enabling the
		// mandatory VerifyConnection above; see peerVerifier.
		// The RootCAs pool is empty (never the system pool) as a
		// fail-closed defence if the hook were ever bypassed.
		InsecureSkipVerify:     true,
		RootCAs:                x509.NewCertPool(),
		VerifyConnection:       verifier.verifyConnection,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		ClientSessionCache:     nil,
		Renegotiation:          tls.RenegotiateNever,
	}
	return &http.Transport{
		Proxy:               nil, // explicit proxy dialer only; env never consulted
		DialContext:         newProxyDialer(proxyURL).dial,
		TLSClientConfig:     tlsCfg,
		DisableCompression:  true,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   false,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConns:        0,
		IdleConnTimeout:     0,
		TLSHandshakeTimeout: 0, // the request context governs
	}
}
