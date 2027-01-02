package e2e

// Documentation consistency checks for the phase-3 operator
// documents and the README production-status section: every
// reason code named in prose exists in the pinned closed
// registry (parsed from the protocol specification, never a
// hand-copied list), every playbook names detection codes,
// internal links resolve, and every scenario named in the
// production-status table exists as a test or fuzz target in
// the tree. Checked here by test rather than by eye.

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

var (
	docsSnakeTokenRe  = regexp.MustCompile("`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`")
	docsRegistryRowRe = regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|")
	docsScenarioRe    = regexp.MustCompile("`((?:Test|Fuzz)[A-Za-z0-9]+)`")
	docsLinkRe        = regexp.MustCompile(`\]\(([^)]+)\)`)
)

// docsNonCodeTokens are snake-case backticked identifiers in
// the operator documents that are deliberately not reason
// codes: configuration and policy field names
// (ca_fingerprint, sensitive_services, allowed_processes,
// allow_force_terminate), a bundle field
// (retire_after), audit event names (update_staged,
// update_held, update_committed) and update outcome values
// (update_outcome, rolled_back). Any other snake-case token
// must be a registered reason code.
var docsNonCodeTokens = map[string]bool{
	"ca_fingerprint":        true,
	"sensitive_services":    true,
	"allowed_processes":     true,
	"allow_force_terminate": true,
	"retire_after":          true,
	"update_staged":         true,
	"update_held":           true,
	"update_committed":      true,
	"update_outcome":        true,
	"rolled_back":           true,
}

// docsDeclaredCodes is the exact set of reason codes the
// operator documents name. The test asserts the discovered
// set equals this list in both directions, so a code added
// to prose (or a typo) fails until the list is updated
// deliberately.
var docsDeclaredCodes = []string{
	"audit_chain_invalid",
	"catalogue_rollback",
	"catalogue_signature_invalid",
	"catalogue_unknown_key",
	"certificate_revoked",
	"command_not_in_catalogue",
	"helper_rejected",
	"helper_unavailable",
	"identity_invalid",
	"job_expired",
	"job_replay",
	"job_signature_invalid",
	"job_state_invalid",
	"job_unknown_key",
	"maintenance_window_closed",
	"operation_conflict",
	"operation_not_cancellable",
	"operation_not_found",
	"operator_authorisation_mismatch",
	"operator_authorisation_missing",
	"operator_authorisation_replayed",
	"parameters_invalid",
	"policy_command_not_allowed",
	"server_untrusted",
	"trust_anchor_revoked",
	"trust_store_invalid",
	"update_invalid",
	"update_rollback",
}

func docsRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("docs_test: runtime.Caller failed")
	}
	root, err := filepath.Abs(filepath.Join(filepath.Dir(file), ".."))
	if err != nil {
		t.Fatalf("docs_test: resolving repo root: %v", err)
	}
	return root
}

func readDocsFile(t *testing.T, root, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("docs_test: reading %s: %v", rel, err)
	}
	return string(data)
}

func TestPhase3DocsConsistency(t *testing.T) {
	root := docsRepoRoot(t)

	spec := readDocsFile(t, root, "spec/protocol/README.md")
	registry := map[string]bool{}
	for _, m := range docsRegistryRowRe.FindAllStringSubmatch(spec, -1) {
		registry[m[1]] = true
	}
	if len(registry) != 57 {
		t.Fatalf("protocol registry parsed %d codes, want exactly 57", len(registry))
	}

	operatorDocs := []string{
		"docs/runbook.md",
		"docs/key-ceremony.md",
		"docs/incident-playbooks.md",
	}
	readme := readDocsFile(t, root, "README.md")
	prodStart := strings.Index(readme, "## Production status")
	prodEnd := strings.Index(readme, "## Licence")
	if prodStart < 0 || prodEnd < 0 || prodEnd <= prodStart {
		t.Fatalf("README production-status section not found in order")
	}
	productionSection := readme[prodStart:prodEnd]
	texts := map[string]string{"README (production status)": productionSection}
	for _, rel := range operatorDocs {
		texts[rel] = readDocsFile(t, root, rel)
	}

	discovered := map[string]bool{}
	for name, text := range texts {
		for _, tok := range docsSnakeTokenRe.FindAllStringSubmatch(text, -1) {
			token := tok[1]
			switch {
			case registry[token]:
				discovered[token] = true
			case docsNonCodeTokens[token]:
				// Classified non-code identifier.
			default:
				t.Errorf("%s: backticked token %q is neither a registered reason code nor a classified non-code identifier", name, token)
			}
		}
	}
	var discoveredList []string
	for code := range discovered {
		discoveredList = append(discoveredList, code)
	}
	sort.Strings(discoveredList)
	declared := append([]string(nil), docsDeclaredCodes...)
	sort.Strings(declared)
	if strings.Join(discoveredList, ",") != strings.Join(declared, ",") {
		t.Errorf("reason codes named in operator docs = %v, want exactly the declared set %v", discoveredList, declared)
	}

	playbooks := texts["docs/incident-playbooks.md"]
	sections := strings.Split(playbooks, "\n## Playbook:")
	if len(sections) < 2 {
		t.Fatalf("incident playbooks: no ## Playbook sections found")
	}
	for i, section := range sections[1:] {
		found := false
		for _, tok := range docsSnakeTokenRe.FindAllStringSubmatch(section, -1) {
			if registry[tok[1]] {
				found = true
				break
			}
		}
		if !found {
			title := section
			if idx := strings.Index(title, "\n"); idx >= 0 {
				title = title[:idx]
			}
			t.Errorf("playbook %d (%s) names no registered reason code as a detection signal", i+1, strings.TrimSpace(title))
		}
	}

	for rel, text := range texts {
		if rel == "README (production status)" {
			continue
		}
		base := filepath.Join(root, filepath.FromSlash(filepath.Dir(rel)))
		for _, m := range docsLinkRe.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "#") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			if idx := strings.Index(target, "#"); idx >= 0 {
				target = target[:idx]
			}
			if target == "" {
				continue
			}
			resolved := filepath.Join(base, filepath.FromSlash(target))
			if _, err := os.Stat(resolved); err != nil {
				t.Errorf("%s: internal link %q does not resolve (%v)", rel, m[1], err)
			}
		}
	}

	// Every scenario named in the production-status table
	// must exist as a test or fuzz target in the tree.
	sourceText := ""
	for _, dir := range []string{"e2e", "agent"} {
		_ = filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			sourceText += string(data) + "\n"
			return nil
		})
	}
	for _, m := range docsScenarioRe.FindAllStringSubmatch(productionSection, -1) {
		name := m[1]
		if !strings.Contains(sourceText, "func "+name+"(") {
			t.Errorf("README production status cites %s, but no such test or fuzz target exists in the tree", name)
		}
	}
}
