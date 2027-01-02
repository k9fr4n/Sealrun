package evidence

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// Finding is one redaction-scan hit. It names the pattern and
// the byte offset and line only; the matched bytes themselves
// are never copied into a finding, so a scan report is safe to
// keep with the evidence bundle.
type Finding struct {
	File    string
	Pattern string
	Offset  int64
	Line    int
}

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d: pattern %s at byte %d", f.File, f.Line, f.Pattern, f.Offset)
}

// scanPatterns are the pinned secret shapes. The direction of
// error is deliberate: when in doubt, flag. A finding means a
// human reviews that spot before the evidence leaves the lab;
// patterns are never loosened so that real evidence passes.
//
// Coverage honesty (iteration 2): this scan covers
// secret-shaped patterns ONLY. It does not detect identity
// material — hostnames, IP addresses, serial numbers,
// usernames, session identities or log message text. Redacting
// those is a separate manual checklist the operator completes
// per run (protocol doc, "Redaction rules"); a clean scan is
// necessary but never sufficient evidence of redaction.
//
// Deliberately NOT flagged: a bare 64-hex SHA-256 (evidence
// legitimately carries artefact hashes, and agent audit lines
// legitimately carry parameters_sha256 hashes), a
// "CERTIFICATE" PEM block or a bare public key (public
// material), and short base64 runs. Sealrun DSSE envelopes as a
// class ARE flagged:
// the operator-authorisation envelope shares the shape, and
// evidence bundles must not carry authorisation envelopes at
// all (issue #75 P-23).
var scanPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"pem-private-key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
	{"dsse-envelope", regexp.MustCompile(`"payloadType"\s*:\s*"application/vnd\.sealrun\.`)},
	{"operator-authorisation", regexp.MustCompile(`application/vnd\.sealrun\.operator-authorisation`)},
	{"authorisation-payload-field", regexp.MustCompile(`"(authorisation_id|operator_key_id)"\s*:`)},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"bearer-token", regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9\-._~+/]{20,}={0,2}`)},
	{"labelled-secret", regexp.MustCompile(`(?i)(api[_-]?key|apikey|client[_-]?secret|access[_-]?token|enrolment[_-]?token|password|passwd|secret|private[_-]?key|signing[_-]?key|seed)\s*[:=]\s*"?[A-Za-z0-9\-._~+/=]{16,}`)},
	{"long-base64-blob", regexp.MustCompile(`[A-Za-z0-9+/]{128,}={0,2}`)},
}

// ScanBytes scans data under the display name name and returns
// every finding, in pattern order. A nil result means clean.
func ScanBytes(name string, data []byte) []Finding {
	var findings []Finding
	for _, p := range scanPatterns {
		for _, loc := range p.re.FindAllIndex(data, -1) {
			findings = append(findings, Finding{
				File:    name,
				Pattern: p.name,
				Offset:  int64(loc[0]),
				Line:    1 + bytes.Count(data[:loc[0]], []byte("\n")),
			})
		}
	}
	return findings
}

// ScanFile reads path and scans its bytes.
func ScanFile(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ScanBytes(path, data), nil
}

// ScanArtefacts scans every listed artefact file under
// evidenceDir (paths in refs are relative to it, as in
// VerifyArtefacts) plus any extra files named by extraPaths
// (absolute OS paths, e.g. the manifest record itself when it
// lives inside the evidence directory). Duplicate files are
// scanned once. A read error is returned naming the path.
func ScanArtefacts(evidenceDir string, refs []ArtefactRef, extraPaths ...string) ([]Finding, error) {
	seen := map[string]bool{}
	var findings []Finding
	scan := func(path string) error {
		clean, err := filepath.Abs(path)
		if err == nil {
			clean = filepath.Clean(clean)
			if seen[clean] {
				return nil
			}
			seen[clean] = true
		}
		hits, err := ScanFile(path)
		if err != nil {
			return err
		}
		findings = append(findings, hits...)
		return nil
	}
	for _, a := range refs {
		if err := scan(filepath.Join(evidenceDir, filepath.FromSlash(a.Path))); err != nil {
			return nil, err
		}
	}
	for _, p := range extraPaths {
		if err := scan(p); err != nil {
			return nil, err
		}
	}
	return findings, nil
}
