package transport

import (
	"math/big"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// CertificateRevokedDetail is the fixed peer-verifier detail
// token for a serial-revoked server certificate (amendment
// E). It rides KindUntrusted so backoff behaviour is the
// merged one; loops skip their per-attempt server_untrusted
// audit entry for this detail because the gate below audits
// the transition exactly once.
const CertificateRevokedDetail = "certificate-revoked"

// IsCertificateRevokedDetail reports whether a transport
// error detail token is the serial-revocation refusal.
func IsCertificateRevokedDetail(detail string) bool {
	return detail == CertificateRevokedDetail
}

// SerialRevocationGate is the shared serial-revocation
// provider inside the peer verifier (amendment E): it
// consults the injected checker (canonical serial →
// revoked) for every presented server certificate after
// standard chain and SAN validation, and audits exactly one
// certificate_revoked rejection per transition — when
// refusals begin for a serial, and not again until a
// connection succeeds or the refused serial changes. One
// gate pointer is shared across every client the holder
// swaps (renewal, CA-bundle rebuild), so the transition
// state survives client replacement.
type SerialRevocationGate struct {
	mu      sync.Mutex
	checker func(serialCanon string) bool
	audit   func(ev audit.Event) error
	refused string
}

// NewSerialRevocationGate builds a gate. A nil checker
// disables serial checking (the gate then never refuses);
// a nil audit writer drops transition entries (tests).
func NewSerialRevocationGate(checker func(serialCanon string) bool, auditWrite func(ev audit.Event) error) *SerialRevocationGate {
	return &SerialRevocationGate{checker: checker, audit: auditWrite}
}

// Revoked reports whether serialCanon is revoked right now,
// auditing the transition when refusals begin for it.
func (g *SerialRevocationGate) Revoked(serialCanon string) bool {
	if g == nil || g.checker == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.checker(serialCanon) {
		return false
	}
	if g.refused != serialCanon {
		g.refused = serialCanon
		if g.audit != nil {
			_ = g.audit(audit.Event{
				SchemaVersion:    2,
				TS:               time.Now().UTC().Format(time.RFC3339Nano),
				JobID:            "",
				Event:            audit.EventRejection,
				CommandID:        "",
				CatalogueVersion: 0,
				SignerKeyID:      "",
				ParameterNames:   []string{},
				ParametersSHA256: "",
				Status:           "rejected",
				ReasonCode:       rejection.CodeCertificateRevoked,
				ExitCode:         ExitRefused,
				DurationMs:       0,
				AgentVersion:     buildinfo.Version,
			})
		}
	}
	return true
}

// Clear resets the transition state after a successful
// connection (amendment E).
func (g *SerialRevocationGate) Clear() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.refused = ""
	g.mu.Unlock()
}

// canonicalSerial renders a certificate serial in the
// pinned canonical form (minimal big-endian hex, zero as
// "00") — a local copy of revocation/verify's rule so the
// transport stays free of the revocation graph.
func canonicalSerial(n *big.Int) string {
	if n == nil {
		return "00"
	}
	b := n.Bytes()
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return "00"
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexdigits[c>>4], hexdigits[c&0x0f])
	}
	return string(out)
}
