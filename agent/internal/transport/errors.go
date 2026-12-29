// Error classification for transport calls.
//
// Every failure of a transport call is classified into exactly one
// of three kinds (issue #24, "Error classification"):
//
//   - transport failure: backoff, no audit rejection entry;
//   - untrusted server: exactly one server_untrusted audit entry
//     per attempt (written by the calling loop), then backoff;
//   - protocol violation: backoff, no audit entry, no state change.
//
// Classification lives in this file only. TLS validation failures
// are detected with errors.As against tls.CertificateVerificationError
// and the x509 error types — never by matching error text — and
// status-code mapping is a pure function of the status and the
// Retry-After header. Callers outside this package switch on Kind
// (via KindOf); they never inspect error strings.
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Kind is the classification of a transport failure.
type Kind int

const (
	// KindTransport: DNS, refused/reset, timeouts, proxy CONNECT
	// failures, 429, 5xx, 401/403, truncated bodies, redirects and
	// oversized bodies. Drives backoff only.
	KindTransport Kind = iota
	// KindUntrusted: any server-validation failure (wrong CA, SAN
	// mismatch, expired leaf, EKU mismatch, certificate-validation
	// TLS failure). One audit rejection per attempt, then backoff.
	KindUntrusted
	// KindProtocol: the authenticated peer broke the protocol
	// (wrong Content-Type, malformed or non-strict JSON, wrong
	// protocol_version, unexpected status other than the transport
	// classes above). Backoff, no audit entry, no state change.
	KindProtocol
)

// String returns the fixed lowercase token for the kind, used in
// operator-visible stderr lines. It never contains peer data.
func (k Kind) String() string {
	switch k {
	case KindUntrusted:
		return "server_untrusted"
	case KindProtocol:
		return "protocol violation"
	default:
		return "transport failure"
	}
}

// errServerUntrusted is carried (wrapped) by the peer verifier
// whenever the presented server certificate fails validation. Its
// message text is never inspected for classification; errors.Is
// against the sentinel is.
var errServerUntrusted = errors.New("transport: server certificate rejected")

// errProxyDial marks failures of the proxy leg itself (dialling
// the proxy, its own TLS handshake, or CONNECT). A proxy TLS
// failure is a transport failure, never server_untrusted: the
// pinned origin validation is untouched, and classification must
// not confuse the proxy's certificate error (which has the same
// x509 shape) with an origin validation failure. The dialer wraps
// every proxy-leg error with this sentinel, checked first.
var errProxyDial = errors.New("transport: proxy dial failed")

// Error is a classified transport failure. Detail is a fixed token
// chosen by this package (for example "san-mismatch"); it and
// StatusCode are safe for stderr lines. Err is the wrapped
// underlying error for tests and debugging; it is never logged
// verbatim by the daemon loop.
type Error struct {
	Kind       Kind
	StatusCode int           // HTTP status when relevant, else 0
	RetryAfter time.Duration // clamped 429 delay when relevant, else 0
	Detail     string        // fixed internal token, no secret or peer value
	Err        error
}

func (e *Error) Error() string {
	if e == nil {
		return "transport: unknown failure"
	}
	if e.Err != nil {
		return fmt.Sprintf("transport: %s (%s): %v", e.Kind, e.Detail, e.Err)
	}
	return fmt.Sprintf("transport: %s (%s)", e.Kind, e.Detail)
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// KindOf returns the classification of err and whether err carries
// one. A nil error yields (KindTransport, false).
func KindOf(err error) (Kind, bool) {
	if err == nil {
		return KindTransport, false
	}
	var target *Error
	if errors.As(err, &target) && target != nil {
		return target.Kind, true
	}
	return KindTransport, false
}

// AsError returns the typed *Error inside err, if any.
func AsError(err error) (*Error, bool) {
	var target *Error
	if errors.As(err, &target) && target != nil {
		return target, true
	}
	return nil, false
}

func transportError(detail string, status int, retryAfter time.Duration, err error) *Error {
	return &Error{Kind: KindTransport, Detail: detail, StatusCode: status, RetryAfter: retryAfter, Err: err}
}

func protocolError(detail string, err error) *Error {
	return &Error{Kind: KindProtocol, Detail: detail, Err: err}
}

func untrustedError(detail string, err error) *Error {
	if detail == "" {
		detail = "certificate-validation"
	}
	return &Error{Kind: KindUntrusted, Detail: detail, Err: err}
}

// classifyCallError classifies a failed HTTP call (dial, TLS
// handshake or transport round trip). verifierFailed and
// verifierDetail come from the peerVerifier attempt snapshot: the
// hook records its own fixed-token detail because Go may wrap or
// replace the hook's error on its way out. Certificate-verification
// failures are additionally recognised structurally with errors.As,
// so a failure that never reaches the hook (standard verification
// aborting first) still classifies as untrusted. Everything else —
// DNS, refused, timeouts, proxy failures, alerts unrelated to
// certificate validation — is a transport failure.
func classifyCallError(err error, verifierFailed bool, verifierDetail string) error {
	if err == nil {
		return nil
	}
	if _, ok := AsError(err); ok {
		return err
	}
	if errors.Is(err, errProxyDial) {
		return transportError("proxy-dial", 0, 0, err)
	}
	if verifierFailed || errors.Is(err, errServerUntrusted) {
		return untrustedError(verifierDetail, err)
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return untrustedError(verifierDetail, err)
	}
	var hostErr *x509.HostnameError
	if errors.As(err, &hostErr) {
		return untrustedError("san-mismatch", err)
	}
	var authorityErr x509.UnknownAuthorityError
	if errors.As(err, &authorityErr) {
		return untrustedError("certificate-chain", err)
	}
	var invalidErr x509.CertificateInvalidError
	if errors.As(err, &invalidErr) {
		return untrustedError("certificate-invalid", err)
	}
	var rootsErr x509.SystemRootsError
	if errors.As(err, &rootsErr) {
		return untrustedError("certificate-chain", err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return transportError("timeout", 0, 0, err)
	}
	if errors.Is(err, context.Canceled) {
		return transportError("cancelled", 0, 0, err)
	}
	return transportError("dial-or-handshake", 0, 0, err)
}

// ClassifyStatus is the exported form of classifyStatus for the
// catalogue sync loop, which reuses the heartbeat status mapping
// unchanged for every status except its own pinned 200/304 handling
// (handled by the caller before classification). It returns nil for
// 200 and a typed *Error otherwise.
func ClassifyStatus(status int, retryAfterHeader string) error {
	return classifyStatus(status, retryAfterHeader)
}

// classifyStatus maps an HTTP status (and, for 429, the Retry-After
// header) to a typed error, or nil for 200, which the caller then
// validates. The mapping is the pinned heartbeat mapping and the
// shared part of the later catalogue/job mappings:
//
//	200               -> proceed (nil)
//	429               -> transport, Retry-After honoured when a
//	                     plain integer, clamped to 30..300s
//	401, 403, 5xx     -> transport
//	3xx               -> transport (redirects are never followed)
//	other 4xx         -> protocol violation
//	any other status  -> protocol violation (unexpected)
func classifyStatus(status int, retryAfterHeader string) error {
	switch {
	case status == 200:
		return nil
	case status == 429:
		return transportError("too-many-requests", status, parseRetryAfter(retryAfterHeader), nil)
	case status == 401 || status == 403:
		return transportError("unauthorized-or-forbidden", status, 0, nil)
	case status >= 300 && status < 400:
		return transportError("redirect-refused", status, 0, nil)
	case status >= 500 && status < 600:
		return transportError("server-error", status, 0, nil)
	case status >= 400 && status < 500:
		return &Error{Kind: KindProtocol, Detail: "unexpected-status", StatusCode: status, Err: fmt.Errorf("transport: unexpected HTTP status %d", status)}
	default:
		return &Error{Kind: KindProtocol, Detail: "unexpected-status", StatusCode: status, Err: fmt.Errorf("transport: unexpected HTTP status %d", status)}
	}
}

// parseRetryAfter parses a Retry-After header in its plain-integer
// seconds form, clamped to the pinned 30..300 second bounds. An
// absent or malformed header (including the HTTP-date form, which
// phase 2 ignores) yields 0, meaning "use the normal backoff".
func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	// Plain delay-seconds: digits only. Accumulated with an early
	// cap so arbitrarily long digit strings cannot overflow.
	var n int64
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < '0' || c > '9' {
			return 0
		}
		if n <= 300 {
			n = n*10 + int64(c-'0')
		}
	}
	return clampRetryAfterSeconds(n)
}

// clampRetryAfterSeconds clamps a parsed Retry-After value to the
// pinned 30..300 second bounds.
func clampRetryAfterSeconds(n int64) time.Duration {
	if n < 30 {
		return 30 * time.Second
	}
	if n > 300 {
		return 300 * time.Second
	}
	return time.Duration(n) * time.Second
}

// ValidResponseContentType is the exported form of
// validResponseContentType for the catalogue sync loop, which
// applies the same pinned content-type rule to its 200 responses.
func ValidResponseContentType(ct string) bool {
	return validResponseContentType(ct)
}

// validResponseContentType reports whether ct is exactly
// application/json with at most a charset=utf-8 parameter.
func validResponseContentType(ct string) bool {
	if ct == "" {
		return false
	}
	parts := strings.Split(ct, ";")
	if strings.ToLower(strings.TrimSpace(parts[0])) != "application/json" {
		return false
	}
	for _, p := range parts[1:] {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "charset=utf-8" && p != "charset=\"utf-8\"" {
			return false
		}
	}
	return true
}
