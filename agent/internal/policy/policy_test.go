package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const canonicalPolicy = "version: 1\n" +
	"mode: read-only\n" +
	"allowed_commands:\n" +
	"  - system.info\n" +
	"limits:\n" +
	"  max_parallel_jobs: 1\n" +
	"  default_timeout_seconds: 30\n" +
	"  max_timeout_seconds: 300\n" +
	"  max_output_bytes: 1048576\n"

var defaultLimits = Limits{
	MaxParallelJobs:       1,
	DefaultTimeoutSeconds: 30,
	MaxTimeoutSeconds:     300,
	MaxOutputBytes:        1048576,
}

func mustParse(t *testing.T, data string) *Policy {
	t.Helper()
	p, err := Parse([]byte(data))
	if err != nil {
		t.Fatalf("Parse: unexpected error: %v", err)
	}
	if p == nil {
		t.Fatal("Parse: nil policy with nil error")
	}
	return p
}

func policyYAML(mode string, allowed []string) string {
	var b strings.Builder
	b.WriteString("version: 1\nmode: " + mode + "\nallowed_commands:\n")
	for _, id := range allowed {
		b.WriteString("  - " + id + "\n")
	}
	return b.String()
}

func commandIDs(n int) []string {
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ids = append(ids, fmt.Sprintf("cmd%d.info", i))
	}
	return ids
}

func paddedToSize(base string, size int) []byte {
	pad := size - len(base) - 2 // leading '#' and trailing '\n'
	if pad < 0 {
		panic("base is larger than requested size")
	}
	return []byte(base + "#" + strings.Repeat("a", pad) + "\n")
}

func rejectionMessage(t *testing.T, err error) *rejection.Error {
	t.Helper()
	var target *rejection.Error
	if !errors.As(err, &target) || target == nil {
		t.Fatalf("error %v is not a *rejection.Error", err)
	}
	return target
}

func assertRefusal(t *testing.T, decision Decision, err error, wantCode, wantMessage string) {
	t.Helper()
	if decision.Allowed {
		t.Fatalf("decision allowed, want refusal %q", wantCode)
	}
	if decision.ReasonCode != wantCode {
		t.Fatalf("decision reason code = %q, want %q", decision.ReasonCode, wantCode)
	}
	if got := rejection.CodeOf(err); got != wantCode {
		t.Fatalf("rejection.CodeOf(err) = %q, want %q (err=%v)", got, wantCode, err)
	}
	if msg := rejectionMessage(t, err); msg.Message != wantMessage {
		t.Fatalf("message = %q, want %q", msg.Message, wantMessage)
	}
}

func assertAllow(t *testing.T, decision Decision, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !decision.Allowed || decision.ReasonCode != "" {
		t.Fatalf("decision = %+v, want {true \"\"}", decision)
	}
}

func assertPolicyInvalid(t *testing.T, p *Policy, err error) {
	t.Helper()
	if p != nil {
		t.Fatalf("policy = %+v, want nil on error", p)
	}
	if got := rejection.CodeOf(err); got != rejection.CodePolicyInvalid {
		t.Fatalf("rejection.CodeOf(err) = %q, want %q (err=%v)", got, rejection.CodePolicyInvalid, err)
	}
	if msg := rejectionMessage(t, err); !strings.HasPrefix(msg.Message, "policy is invalid:") {
		t.Fatalf("message %q does not start with %q", msg.Message, "policy is invalid:")
	}
}

func TestValidLoads(t *testing.T) {
	limitsBlock := func(lines ...string) string {
		s := "limits:\n"
		for _, line := range lines {
			s += "  " + line + "\n"
		}
		return s
	}
	id128 := strings.Repeat("a", 126) + ".b"
	cases := []struct {
		name        string
		data        []byte
		wantMode    Mode
		wantAllowed []string
		wantLimits  Limits
	}{
		{"canonical example", []byte(canonicalPolicy), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"minimal file uses all limit defaults", []byte(policyYAML("read-only", []string{"system.info"})), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"empty allowlist", []byte("version: 1\nmode: read-only\nallowed_commands: []\n"), ModeReadOnly, []string{}, defaultLimits},
		{"empty limits mapping uses defaults", []byte(policyYAML("read-only", []string{"system.info"}) + "limits: {}\n"), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"partial limits defaults the rest", []byte(policyYAML("read-only", []string{"system.info"}) + limitsBlock("max_parallel_jobs: 4")), ModeReadOnly, []string{"system.info"}, Limits{MaxParallelJobs: 4, DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 300, MaxOutputBytes: 1048576}},
		{"parallel jobs lower bound", []byte(policyYAML("read-only", []string{"system.info"}) + limitsBlock("max_parallel_jobs: 1")), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"parallel jobs upper bound", []byte(policyYAML("read-only", []string{"system.info"}) + limitsBlock("max_parallel_jobs: 16")), ModeReadOnly, []string{"system.info"}, Limits{MaxParallelJobs: 16, DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 300, MaxOutputBytes: 1048576}},
		{"timeouts lower bound", []byte(policyYAML("read-only", []string{"system.info"}) + limitsBlock("default_timeout_seconds: 1", "max_timeout_seconds: 1")), ModeReadOnly, []string{"system.info"}, Limits{MaxParallelJobs: 1, DefaultTimeoutSeconds: 1, MaxTimeoutSeconds: 1, MaxOutputBytes: 1048576}},
		{"timeouts upper bound", []byte(policyYAML("read-only", []string{"system.info"}) + limitsBlock("default_timeout_seconds: 3600", "max_timeout_seconds: 3600")), ModeReadOnly, []string{"system.info"}, Limits{MaxParallelJobs: 1, DefaultTimeoutSeconds: 3600, MaxTimeoutSeconds: 3600, MaxOutputBytes: 1048576}},
		{"output lower bound", []byte(policyYAML("read-only", []string{"system.info"}) + limitsBlock("max_output_bytes: 1024")), ModeReadOnly, []string{"system.info"}, Limits{MaxParallelJobs: 1, DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 300, MaxOutputBytes: 1024}},
		{"output upper bound", []byte(policyYAML("read-only", []string{"system.info"}) + limitsBlock("max_output_bytes: 67108864")), ModeReadOnly, []string{"system.info"}, Limits{MaxParallelJobs: 1, DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 300, MaxOutputBytes: 67108864}},
		{"default above defaulted max with explicit max is valid", []byte(policyYAML("read-only", []string{"system.info"}) + limitsBlock("default_timeout_seconds: 400", "max_timeout_seconds: 900")), ModeReadOnly, []string{"system.info"}, Limits{MaxParallelJobs: 1, DefaultTimeoutSeconds: 400, MaxTimeoutSeconds: 900, MaxOutputBytes: 1048576}},
		{"exactly 65536 bytes padded with a comment", paddedToSize(canonicalPolicy, 65536), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"CRLF line endings", []byte(strings.ReplaceAll(canonicalPolicy, "\n", "\r\n")), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"quoted strings", []byte("version: 1\nmode: \"read-only\"\nallowed_commands:\n  - \"system.info\"\n"), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"single-quoted strings", []byte("version: 1\nmode: 'read-only'\nallowed_commands: ['system.info']\n"), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"comments and blank lines", []byte("# leading comment\n\nversion: 1 # trailing\n# standalone\nmode: read-only\n\nallowed_commands:\n  # entry comment\n  - system.info\n"), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"single leading document marker", []byte("---\n" + canonicalPolicy), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"flow style allowlist", []byte("version: 1\nmode: read-only\nallowed_commands: [system.info]\n"), ModeReadOnly, []string{"system.info"}, defaultLimits},
		{"flow style limits", []byte(policyYAML("read-only", []string{"system.info"}) + "limits: {max_parallel_jobs: 2}\n"), ModeReadOnly, []string{"system.info"}, Limits{MaxParallelJobs: 2, DefaultTimeoutSeconds: 30, MaxTimeoutSeconds: 300, MaxOutputBytes: 1048576}},
		{"operate mode loads", []byte(policyYAML("operate", []string{"system.info"})), ModeOperate, []string{"system.info"}, defaultLimits},
		{"well-formed ID absent from any catalogue loads", []byte(policyYAML("read-only", []string{"system.info", "future.command"})), ModeReadOnly, []string{"system.info", "future.command"}, defaultLimits},
		{"128 character entry loads", []byte(policyYAML("read-only", []string{id128})), ModeReadOnly, []string{id128}, defaultLimits},
		{"256 allowlist entries", []byte(policyYAML("read-only", commandIDs(256))), ModeReadOnly, commandIDs(256), defaultLimits},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse(tc.data)
			if err != nil {
				t.Fatalf("Parse: unexpected error: %v", err)
			}
			if p == nil {
				t.Fatal("Parse: nil policy with nil error")
			}
			if got := p.Mode(); got != tc.wantMode {
				t.Errorf("Mode() = %q, want %q", got, tc.wantMode)
			}
			if got := p.AllowedCommands(); !reflect.DeepEqual(got, tc.wantAllowed) {
				t.Errorf("AllowedCommands() = %q, want %q", got, tc.wantAllowed)
			}
			if got := p.Limits(); got != tc.wantLimits {
				t.Errorf("Limits() = %+v, want %+v", got, tc.wantLimits)
			}
		})
	}
}

func TestAuthorizeTable(t *testing.T) {
	cases := []struct {
		name        string
		mode        string
		risk        string
		listed      bool
		wantAllowed bool
		wantCode    string
		wantMessage string
	}{
		{"read-only read-only listed", "read-only", "read-only", true, true, "", ""},
		{"read-only read-only not listed", "read-only", "read-only", false, false, rejection.CodePolicyCommandNotAllowed, `command "system.info" is not allowed by local policy`},
		{"read-only sensitive listed", "read-only", "sensitive", true, false, rejection.CodePolicySensitiveNotAuthorised, `command "system.wipe" is sensitive and policy mode is read-only`},
		{"read-only sensitive not listed precedence allowlist wins", "read-only", "sensitive", false, false, rejection.CodePolicyCommandNotAllowed, `command "system.wipe" is not allowed by local policy`},
		{"operate read-only listed", "operate", "read-only", true, true, "", ""},
		{"operate read-only not listed", "operate", "read-only", false, false, rejection.CodePolicyCommandNotAllowed, `command "system.info" is not allowed by local policy`},
		{"operate sensitive listed", "operate", "sensitive", true, false, rejection.CodePolicySensitiveNotAuthorised, `command "system.wipe" is sensitive and operator authorisation is not available in this version`},
		{"operate sensitive not listed", "operate", "sensitive", false, false, rejection.CodePolicyCommandNotAllowed, `command "system.wipe" is not allowed by local policy`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := "system.info"
			if tc.risk == "sensitive" {
				id = "system.wipe"
			}
			allowed := []string{"other.command"}
			if tc.listed {
				allowed = []string{id}
			}
			p := mustParse(t, policyYAML(tc.mode, allowed))
			cmd := catalogue.Command{ID: id, Risk: tc.risk, MaxTimeoutSeconds: 10}
			decision, err := p.Authorize(cmd)
			if tc.wantAllowed {
				assertAllow(t, decision, err)
			} else {
				assertRefusal(t, decision, err, tc.wantCode, tc.wantMessage)
			}
		})
	}
}

func TestAuthorizeMalformedDescriptors(t *testing.T) {
	p := mustParse(t, policyYAML("read-only", []string{"system.info"}))
	cases := []struct {
		name string
		cmd  catalogue.Command
	}{
		{"empty ID", catalogue.Command{ID: "", Risk: "read-only", MaxTimeoutSeconds: 10}},
		{"wildcard ID", catalogue.Command{ID: "system.*", Risk: "read-only", MaxTimeoutSeconds: 10}},
		{"uppercase ID", catalogue.Command{ID: "System.info", Risk: "read-only", MaxTimeoutSeconds: 10}},
		{"ID without dot", catalogue.Command{ID: "system", Risk: "read-only", MaxTimeoutSeconds: 10}},
		{"risk readonly", catalogue.Command{ID: "system.info", Risk: "readonly", MaxTimeoutSeconds: 10}},
		{"risk empty", catalogue.Command{ID: "system.info", Risk: "", MaxTimeoutSeconds: 10}},
		{"risk read-only case", catalogue.Command{ID: "system.info", Risk: "Read-Only", MaxTimeoutSeconds: 10}},
		{"timeout zero", catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 0}},
		{"timeout negative", catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: -1}},
		{"timeout above bound", catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 3601}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := p.Authorize(tc.cmd)
			assertRefusal(t, decision, err, rejection.CodeCatalogueInvalid, "catalogue command descriptor is invalid")
			message := rejectionMessage(t, err).Message
			if tc.cmd.ID != "" && strings.Contains(message, tc.cmd.ID) {
				t.Errorf("message %q echoes unvalidated ID %q", message, tc.cmd.ID)
			}
			if tc.cmd.Risk != "" && !strings.Contains(message, "descriptor") && strings.Contains(message, tc.cmd.Risk) {
				t.Errorf("message %q echoes unvalidated risk %q", message, tc.cmd.Risk)
			}
		})
	}
}

func TestNilPolicySafety(t *testing.T) {
	var p *Policy
	cmd := catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 10}
	decision, err := p.Authorize(cmd)
	assertRefusal(t, decision, err, rejection.CodePolicyMissing, "policy file is missing")
	if got := p.Mode(); got != "" {
		t.Errorf("nil Mode() = %q, want \"\"", got)
	}
	if got := p.Limits(); got != (Limits{}) {
		t.Errorf("nil Limits() = %+v, want zero Limits", got)
	}
	if got := p.AllowedCommands(); got != nil {
		t.Errorf("nil AllowedCommands() = %q, want nil", got)
	}
	if got := p.EffectiveTimeout(cmd); got != 0 {
		t.Errorf("nil EffectiveTimeout = %v, want 0", got)
	}
}

func TestEffectiveTimeout(t *testing.T) {
	cases := []struct {
		name           string
		defaultTimeout int
		maxTimeout     int
		catalogueMax   int
		want           time.Duration
	}{
		{"catalogue binds below both policy values", 30, 300, 10, 10 * time.Second},
		{"policy max binds above catalogue below", 30, 300, 600, 300 * time.Second},
		{"catalogue binds with raised policy values", 400, 900, 600, 600 * time.Second},
		{"all values at upper bound", 3600, 3600, 3600, 3600 * time.Second},
		{"catalogue at lower bound", 30, 300, 1, 1 * time.Second},
		{"policy max at lower bound", 1, 1, 3600, 1 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := policyYAML("read-only", []string{"system.info"}) +
				fmt.Sprintf("limits:\n  default_timeout_seconds: %d\n  max_timeout_seconds: %d\n", tc.defaultTimeout, tc.maxTimeout)
			p := mustParse(t, data)
			cmd := catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: tc.catalogueMax}
			if got := p.EffectiveTimeout(cmd); got != tc.want {
				t.Errorf("EffectiveTimeout = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEffectiveTimeoutDefaultHasNoEffect(t *testing.T) {
	for _, def := range []int{1, 30, 400, 900} {
		data := policyYAML("read-only", []string{"system.info"}) +
			fmt.Sprintf("limits:\n  default_timeout_seconds: %d\n  max_timeout_seconds: 900\n", def)
		p := mustParse(t, data)
		cmd := catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 600}
		if got := p.EffectiveTimeout(cmd); got != 600*time.Second {
			t.Errorf("default %d: EffectiveTimeout = %v, want 600s", def, got)
		}
	}
}

func TestEffectiveTimeoutCannotWidenCatalogue(t *testing.T) {
	// Even the most permissive valid policy limits cannot make the
	// effective timeout exceed the catalogue maximum, and no policy
	// value authorises a sensitive or unlisted command.
	data := policyYAML("operate", []string{"system.info"}) +
		"limits:\n  default_timeout_seconds: 3600\n  max_timeout_seconds: 3600\n"
	p := mustParse(t, data)
	cmd := catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 10}
	if got := p.EffectiveTimeout(cmd); got != 10*time.Second {
		t.Errorf("EffectiveTimeout = %v, want 10s (catalogue binds)", got)
	}
	sensitive := catalogue.Command{ID: "system.info", Risk: "sensitive", MaxTimeoutSeconds: 10}
	decision, err := p.Authorize(sensitive)
	assertRefusal(t, decision, err, rejection.CodePolicySensitiveNotAuthorised,
		`command "system.info" is sensitive and operator authorisation is not available in this version`)
	unlisted := catalogue.Command{ID: "storage.volumes", Risk: "read-only", MaxTimeoutSeconds: 10}
	decision, err = p.Authorize(unlisted)
	assertRefusal(t, decision, err, rejection.CodePolicyCommandNotAllowed,
		`command "storage.volumes" is not allowed by local policy`)
}

func TestEffectiveTimeoutMalformedAndNil(t *testing.T) {
	p := mustParse(t, canonicalPolicy)
	bad := []catalogue.Command{
		{ID: "", Risk: "read-only", MaxTimeoutSeconds: 10},
		{ID: "system.*", Risk: "read-only", MaxTimeoutSeconds: 10},
		{ID: "System.info", Risk: "read-only", MaxTimeoutSeconds: 10},
		{ID: "system.info", Risk: "readonly", MaxTimeoutSeconds: 10},
		{ID: "system.info", Risk: "", MaxTimeoutSeconds: 10},
		{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 0},
		{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 3601},
	}
	for i, cmd := range bad {
		if got := p.EffectiveTimeout(cmd); got != 0 {
			t.Errorf("case %d: EffectiveTimeout = %v, want 0", i, got)
		}
	}
}

func TestCopySemanticsAndOrder(t *testing.T) {
	p := mustParse(t, policyYAML("read-only", []string{"storage.volumes", "system.info", "app.list"}))
	got := p.AllowedCommands()
	want := []string{"storage.volumes", "system.info", "app.list"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("AllowedCommands() = %q, want file order %q", got, want)
	}
	got[0] = "evil.command"
	if again := p.AllowedCommands(); !reflect.DeepEqual(again, want) {
		t.Errorf("after mutating returned slice, AllowedCommands() = %q, want %q", again, want)
	}
	decision, err := p.Authorize(catalogue.Command{ID: "storage.volumes", Risk: "read-only", MaxTimeoutSeconds: 5})
	assertAllow(t, decision, err)

	limits := p.Limits()
	limits.MaxTimeoutSeconds = 9999
	limits.MaxParallelJobs = 99
	if again := p.Limits(); again.MaxTimeoutSeconds != 300 || again.MaxParallelJobs != 1 {
		t.Errorf("after mutating returned Limits, Limits() = %+v, want defaults", again)
	}
	cmd := catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 600}
	if got := p.EffectiveTimeout(cmd); got != 300*time.Second {
		t.Errorf("EffectiveTimeout after mutating Limits copy = %v, want 300s", got)
	}
}

func TestLoadMissingAndUnreadable(t *testing.T) {
	dir := t.TempDir()

	t.Run("nonexistent path", func(t *testing.T) {
		p, err := Load(filepath.Join(dir, "no-such-policy.yaml"))
		if p != nil {
			t.Errorf("policy = %+v, want nil", p)
		}
		if got := rejection.CodeOf(err); got != rejection.CodePolicyMissing {
			t.Errorf("code = %q, want %q (err=%v)", got, rejection.CodePolicyMissing, err)
		}
		if msg := rejectionMessage(t, err).Message; msg != "policy file is missing" {
			t.Errorf("message = %q, want %q", msg, "policy file is missing")
		}
	})
	t.Run("missing parent directory", func(t *testing.T) {
		p, err := Load(filepath.Join(dir, "missing-dir", "policy.yaml"))
		if p != nil {
			t.Errorf("policy = %+v, want nil", p)
		}
		if got := rejection.CodeOf(err); got != rejection.CodePolicyMissing {
			t.Errorf("code = %q, want %q (err=%v)", got, rejection.CodePolicyMissing, err)
		}
	})
	t.Run("directory as path", func(t *testing.T) {
		p, err := Load(dir)
		assertPolicyInvalid(t, p, err)
	})
	t.Run("empty path", func(t *testing.T) {
		p, err := Load("")
		assertPolicyInvalid(t, p, err)
	})
	t.Run("65537 byte file", func(t *testing.T) {
		path := filepath.Join(dir, "policy.yaml")
		if err := os.WriteFile(path, paddedToSize(canonicalPolicy, 65537), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := Load(path)
		assertPolicyInvalid(t, p, err)
		if msg := rejectionMessage(t, err).Message; msg != "policy is invalid: file exceeds 65536 bytes" {
			t.Errorf("message = %q, want oversize rule", msg)
		}
	})
	t.Run("oversize bytes via Parse", func(t *testing.T) {
		p, err := Parse(paddedToSize(canonicalPolicy, 65537))
		assertPolicyInvalid(t, p, err)
	})
}

func TestInvalidYAMLStructure(t *testing.T) {
	bom := append([]byte{0xEF, 0xBB, 0xBF}, []byte(canonicalPolicy)...)
	cases := []struct {
		name string
		data []byte
	}{
		{"empty file", []byte("")},
		{"comments only", []byte("# hello\n# world\n")},
		{"whitespace only", []byte("  \n\n")},
		{"top-level list", []byte("- system.info\n")},
		{"top-level scalar", []byte("read-only\n")},
		{"top-level null", []byte("null\n")},
		{"bad indentation", []byte("version: 1\nmode: read-only\n  allowed_commands: []\n")},
		{"unclosed quote", []byte("version: 1\nmode: \"read-only\nallowed_commands: []\n")},
		{"tab indentation", []byte("version: 1\nmode: read-only\nallowed_commands:\n\t- system.info\n")},
		{"two documents", []byte(canonicalPolicy + "---\nmode: operate\n")},
		{"second empty document", []byte(canonicalPolicy + "---\n")},
		{"duplicate top-level mode key", []byte("version: 1\nmode: read-only\nmode: operate\nallowed_commands:\n  - system.info\n")},
		{"duplicate version key", []byte("version: 1\nversion: 1\nmode: read-only\nallowed_commands: []\n")},
		{"duplicate key inside limits", []byte(policyYAML("read-only", []string{"system.info"}) + "limits:\n  max_parallel_jobs: 1\n  max_parallel_jobs: 2\n")},
		{"anchor on a value", []byte("version: &v 1\nmode: read-only\nallowed_commands: []\n")},
		{"anchor on limits mapping", []byte(policyYAML("read-only", []string{"system.info"}) + "limits: &l\n  max_parallel_jobs: 1\n")},
		{"alias", []byte("version: 1\nmode: &m read-only\nallowed_commands:\n  - *m\n")},
		{"merge key", []byte(policyYAML("read-only", []string{"system.info"}) + "limits:\n  <<: {max_parallel_jobs: 2}\n")},
		{"explicit tag on mode", []byte("version: 1\nmode: !!str read-only\nallowed_commands: []\n")},
		{"explicit tag on version", []byte("version: !!int 1\nmode: read-only\nallowed_commands: []\n")},
		{"explicit custom tag", []byte("version: 1\nmode: !foo read-only\nallowed_commands: []\n")},
		{"complex mapping key", []byte("? [a, b]\n: 1\nversion: 1\nmode: read-only\nallowed_commands: []\n")},
		{"non-string mapping key", []byte("123: x\nversion: 1\nmode: read-only\nallowed_commands: []\n")},
		{"invalid UTF-8", []byte{'v', 0xFF, '\n'}},
		{"UTF-8 BOM", bom},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !utf8.Valid(tc.data) && tc.name != "invalid UTF-8" {
				t.Fatalf("test data for %q is not valid UTF-8", tc.name)
			}
			p, err := Parse(tc.data)
			assertPolicyInvalid(t, p, err)
		})
	}
}

func TestInvalidSchemaValues(t *testing.T) {
	doc := func(versionLine, modeLine, allowedBlock, limitsBlock string) string {
		s := ""
		if versionLine != "" {
			s += versionLine + "\n"
		}
		if modeLine != "" {
			s += modeLine + "\n"
		}
		s += allowedBlock
		s += limitsBlock
		return s
	}
	allowedOK := "allowed_commands:\n  - system.info\n"
	cases := []struct{ name, data string }{
		// version
		{"version missing", doc("", "mode: read-only", allowedOK, "")},
		{"version zero", doc("version: 0", "mode: read-only", allowedOK, "")},
		{"version three", doc("version: 3", "mode: read-only", allowedOK, "")},
		{"version negative", doc("version: -1", "mode: read-only", allowedOK, "")},
		{"version quoted", doc(`version: "1"`, "mode: read-only", allowedOK, "")},
		{"version float", doc("version: 1.0", "mode: read-only", allowedOK, "")},
		{"version boolean", doc("version: true", "mode: read-only", allowedOK, "")},
		{"version null", doc("version: null", "mode: read-only", allowedOK, "")},
		{"version empty value is null", doc("version:", "mode: read-only", allowedOK, "")},
		{"version hex", doc("version: 0x1", "mode: read-only", allowedOK, "")},
		{"version leading zero octal form", doc("version: 01", "mode: read-only", allowedOK, "")},
		{"version plus sign", doc("version: +1", "mode: read-only", allowedOK, "")},
		{"version underscore", doc("version: 1_0", "mode: read-only", allowedOK, "")},
		// mode
		{"mode missing", doc("version: 1", "", allowedOK, "")},
		{"mode empty string", doc("version: 1", `mode: ""`, allowedOK, "")},
		{"mode Read-Only", doc("version: 1", "mode: Read-Only", allowedOK, "")},
		{"mode readonly", doc("version: 1", "mode: readonly", allowedOK, "")},
		{"mode yes", doc("version: 1", "mode: yes", allowedOK, "")},
		{"mode trailing space quoted", doc("version: 1", `mode: "operate "`, allowedOK, "")},
		{"mode integer", doc("version: 1", "mode: 123", allowedOK, "")},
		{"mode null", doc("version: 1", "mode: null", allowedOK, "")},
		{"mode empty value is null", doc("version: 1", "mode:", allowedOK, "")},
		// allowed_commands
		{"allowed_commands missing", doc("version: 1", "mode: read-only", "", "")},
		{"allowed_commands null", doc("version: 1", "mode: read-only", "allowed_commands: null\n", "")},
		{"allowed_commands empty value is null", doc("version: 1", "mode: read-only", "allowed_commands:\n", "")},
		{"allowed_commands bare string", doc("version: 1", "mode: read-only", "allowed_commands: system.info\n", "")},
		{"allowed_commands mapping", doc("version: 1", "mode: read-only", "allowed_commands:\n  id: system.info\n", "")},
		{"allowed_commands integer entry", doc("version: 1", "mode: read-only", "allowed_commands:\n  - 123\n", "")},
		{"allowed_commands null entry", doc("version: 1", "mode: read-only", "allowed_commands:\n  - null\n", "")},
		{"allowed_commands bare star entry", doc("version: 1", "mode: read-only", "allowed_commands:\n  - \"*\"\n", "")},
		{"allowed_commands system star", doc("version: 1", "mode: read-only", "allowed_commands:\n  - system.*\n", "")},
		{"allowed_commands system double star", doc("version: 1", "mode: read-only", "allowed_commands:\n  - system.**\n", "")},
		{"allowed_commands suffix star", doc("version: 1", "mode: read-only", "allowed_commands:\n  - system.info*\n", "")},
		{"allowed_commands uppercase entry", doc("version: 1", "mode: read-only", "allowed_commands:\n  - System.info\n", "")},
		{"allowed_commands underscore entry", doc("version: 1", "mode: read-only", "allowed_commands:\n  - system_info\n", "")},
		{"allowed_commands entry without dot", doc("version: 1", "mode: read-only", "allowed_commands:\n  - system\n", "")},
		{"allowed_commands trailing dot entry", doc("version: 1", "mode: read-only", "allowed_commands:\n  - system.\n", "")},
		{"allowed_commands leading dot entry", doc("version: 1", "mode: read-only", "allowed_commands:\n  - .info\n", "")},
		{"allowed_commands duplicate entry", doc("version: 1", "mode: read-only", "allowed_commands:\n  - system.info\n  - system.info\n", "")},
		{"allowed_commands 257 entries", policyYAML("read-only", commandIDs(257))},
		{"allowed_commands 129 character entry", policyYAML("read-only", []string{strings.Repeat("a", 127) + ".b"})},
	}
	// Limits shape, bounds interactions and the generated cases below
	// are appended programmatically to keep the table readable.
	cases = append(cases,
		struct{ name, data string }{"limits null value", doc("version: 1", "mode: read-only", allowedOK, "limits: null\n")},
		struct{ name, data string }{"limits empty value is null", doc("version: 1", "mode: read-only", allowedOK, "limits:\n")},
		struct{ name, data string }{"limits is a list", doc("version: 1", "mode: read-only", allowedOK, "limits: []\n")},
		struct{ name, data string }{"limits is a scalar", doc("version: 1", "mode: read-only", allowedOK, "limits: pinned\n")},
		struct{ name, data string }{"limits unknown field", doc("version: 1", "mode: read-only", allowedOK, "limits:\n  unknown_limit: 1\n")},
		struct{ name, data string }{"limits roadmap field", doc("version: 1", "mode: read-only", allowedOK, "limits:\n  max_output_size: 1048576\n")},
		struct{ name, data string }{"default greater than explicit max", doc("version: 1", "mode: read-only", allowedOK, "limits:\n  default_timeout_seconds: 400\n  max_timeout_seconds: 300\n")},
		struct{ name, data string }{"default 400 alone defeats defaulted max", doc("version: 1", "mode: read-only", allowedOK, "limits:\n  default_timeout_seconds: 400\n")},
	)
	// Unknown top-level fields, including every roadmap example field.
	for _, field := range []string{"execution", "trust", "run_as", "agent", "server", "catalog", "logging"} {
		v := canonicalPolicy + field + ": true\n"
		cases = append(cases, struct{ name, data string }{"unknown top-level field " + field, v})
	}
	// Each limit: out-of-bounds numbers, string forms, float, bool, null.
	limitBounds := map[string][]int{
		"max_parallel_jobs":       {0, -1, 17},
		"default_timeout_seconds": {0, -1, 3601},
		"max_timeout_seconds":     {0, -1, 3601},
		"max_output_bytes":        {0, -1, 1023, 67108865},
	}
	for _, field := range []string{"max_parallel_jobs", "default_timeout_seconds", "max_timeout_seconds", "max_output_bytes"} {
		for _, value := range limitBounds[field] {
			data := doc("version: 1", "mode: read-only", allowedOK,
				fmt.Sprintf("limits:\n  %s: %d\n", field, value))
			cases = append(cases, struct{ name, data string }{
				fmt.Sprintf("%s value %d out of bounds", field, value), data})
		}
		for _, raw := range []string{`"30"`, `30s`, `10MB`, "30.0", "true", "null"} {
			data := doc("version: 1", "mode: read-only", allowedOK,
				fmt.Sprintf("limits:\n  %s: %s\n", field, raw))
			cases = append(cases, struct{ name, data string }{
				fmt.Sprintf("%s non-integer %s", field, raw), data})
		}
		// Explicit null via an empty value.
		data := doc("version: 1", "mode: read-only", allowedOK,
			fmt.Sprintf("limits:\n  %s:\n", field))
		cases = append(cases, struct{ name, data string }{
			field + " empty value is null", data})
	}
	// Non-decimal integer spellings on a limit field.
	for _, raw := range []string{"036", "0x1e", "+30", "3_0"} {
		data := doc("version: 1", "mode: read-only", allowedOK,
			fmt.Sprintf("limits:\n  max_timeout_seconds: %s\n", raw))
		cases = append(cases, struct{ name, data string }{
			"max_timeout_seconds non-decimal spelling " + raw, data})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse([]byte(tc.data))
			assertPolicyInvalid(t, p, err)
		})
	}
}

func TestImmutability(t *testing.T) {
	t.Run("Load leaves file bytes and directory unchanged", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "policy.yaml")
		before := []byte(canonicalPolicy)
		if err := os.WriteFile(path, before, 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if p == nil {
			t.Fatal("Load: nil policy with nil error")
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("policy file bytes changed after Load:\nbefore %q\nafter  %q", before, after)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Name() != "policy.yaml" {
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Errorf("temp dir contains %q after Load, want exactly [policy.yaml]", names)
		}
	})
	t.Run("Parse neither mutates nor retains the caller slice", func(t *testing.T) {
		data := []byte(canonicalPolicy)
		before := append([]byte(nil), data...)
		p, err := Parse(data)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if !bytes.Equal(data, before) {
			t.Errorf("Parse mutated the caller's slice")
		}
		for i := range data {
			data[i] = 'x'
		}
		if got := p.Mode(); got != ModeReadOnly {
			t.Errorf("after mutating input, Mode() = %q, want %q", got, ModeReadOnly)
		}
		if got := p.AllowedCommands(); !reflect.DeepEqual(got, []string{"system.info"}) {
			t.Errorf("after mutating input, AllowedCommands() = %q", got)
		}
		decision, err := p.Authorize(catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 10})
		assertAllow(t, decision, err)
	})
}

func TestExampleFile(t *testing.T) {
	// Path relative to the package directory (agent/internal/policy).
	relPath := filepath.Join("..", "..", "..", "docs", "examples", "policy.yaml")
	data, err := os.ReadFile(relPath)
	if err != nil {
		t.Fatalf("reading shipped example %s: %v", relPath, err)
	}
	p, err := Parse(data)
	if err != nil {
		t.Fatalf("parsing shipped example: %v", err)
	}
	if got := p.Mode(); got != ModeReadOnly {
		t.Errorf("example Mode() = %q, want %q", got, ModeReadOnly)
	}
	if got := p.AllowedCommands(); !reflect.DeepEqual(got, []string{"system.info"}) {
		t.Errorf("example AllowedCommands() = %q, want [system.info]", got)
	}
	if got := p.Limits(); got != defaultLimits {
		t.Errorf("example Limits() = %+v, want %+v", got, defaultLimits)
	}
	decision, err := p.Authorize(catalogue.Command{ID: "system.info", Risk: "read-only", MaxTimeoutSeconds: 10})
	assertAllow(t, decision, err)
	// The listed ID with a sensitive risk is refused in read-only mode.
	decision, err = p.Authorize(catalogue.Command{ID: "system.info", Risk: "sensitive", MaxTimeoutSeconds: 10})
	assertRefusal(t, decision, err, rejection.CodePolicySensitiveNotAuthorised,
		`command "system.info" is sensitive and policy mode is read-only`)
	// Load reaches the same policy through the file path.
	loaded, err := Load(relPath)
	if err != nil {
		t.Fatalf("Load(shipped example): %v", err)
	}
	if loaded.Mode() != ModeReadOnly || !reflect.DeepEqual(loaded.AllowedCommands(), []string{"system.info"}) {
		t.Errorf("Load(example) = mode %q allowed %q", loaded.Mode(), loaded.AllowedCommands())
	}
}

// Test 18: audit section defaults, per-field defaults, bounds,
// explicit-zero distinction, strict unknown-field rejection.
func TestAuditLimitsSection(t *testing.T) {
	base := policyYAML("read-only", []string{"system.info"})
	defaultAudit := AuditLimits{MaxSizeBytes: 10485760, MaxFiles: 5}
	valid := []struct {
		name string
		data string
		want AuditLimits
	}{
		{"absent audit uses defaults", base, defaultAudit},
		{"empty audit mapping uses defaults", base + "audit: {}\n", defaultAudit},
		{"both fields explicit", base + "audit:\n  max_size_bytes: 65536\n  max_files: 2\n", AuditLimits{MaxSizeBytes: 65536, MaxFiles: 2}},
		{"partial size only", base + "audit:\n  max_size_bytes: 131072\n", AuditLimits{MaxSizeBytes: 131072, MaxFiles: 5}},
		{"partial files only", base + "audit:\n  max_files: 7\n", AuditLimits{MaxSizeBytes: 10485760, MaxFiles: 7}},
		{"flow style", base + "audit: {max_size_bytes: 65536, max_files: 1}\n", AuditLimits{MaxSizeBytes: 65536, MaxFiles: 1}},
		{"lower bounds accepted", base + "audit:\n  max_size_bytes: 65536\n  max_files: 1\n", AuditLimits{MaxSizeBytes: 65536, MaxFiles: 1}},
		{"upper bounds accepted", base + "audit:\n  max_size_bytes: 1073741824\n  max_files: 50\n", AuditLimits{MaxSizeBytes: 1073741824, MaxFiles: 50}},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			p := mustParse(t, tc.data)
			if got := p.AuditLimits(); got != tc.want {
				t.Errorf("AuditLimits() = %+v, want %+v", got, tc.want)
			}
			if p.Mode() != ModeReadOnly {
				t.Errorf("mode changed by audit section: %q", p.Mode())
			}
		})
	}
	invalid := []struct {
		name string
		data string
	}{
		{"explicit zero size", base + "audit:\n  max_size_bytes: 0\n"},
		{"negative size", base + "audit:\n  max_size_bytes: -1\n"},
		{"size below bound", base + "audit:\n  max_size_bytes: 65535\n"},
		{"size above bound", base + "audit:\n  max_size_bytes: 1073741825\n"},
		{"explicit zero files", base + "audit:\n  max_files: 0\n"},
		{"negative files", base + "audit:\n  max_files: -1\n"},
		{"files above bound", base + "audit:\n  max_files: 51\n"},
		{"quoted size", base + "audit:\n  max_size_bytes: \"65536\"\n"},
		{"float size", base + "audit:\n  max_size_bytes: 65536.0\n"},
		{"unit suffix size", base + "audit:\n  max_size_bytes: 10MB\n"},
		{"boolean files", base + "audit:\n  max_files: true\n"},
		{"null size", base + "audit:\n  max_size_bytes: null\n"},
		{"empty size value is null", base + "audit:\n  max_size_bytes:\n"},
		{"hex size", base + "audit:\n  max_size_bytes: 0x10000\n"},
		{"audit null", base + "audit: null\n"},
		{"audit empty value is null", base + "audit:\n"},
		{"audit is a list", base + "audit: []\n"},
		{"audit is a scalar", base + "audit: pinned\n"},
		{"unknown field inside audit", base + "audit:\n  retention_days: 30\n"},
		{"roadmap style field inside audit", base + "audit:\n  max_size: 10485760\n"},
		{"duplicate key inside audit", base + "audit:\n  max_files: 2\n  max_files: 3\n"},
		{"anchor inside audit", base + "audit: &a\n  max_files: 2\n"},
		{"huge size overflows int64 bounds", base + "audit:\n  max_size_bytes: 99999999999999999999\n"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse([]byte(tc.data))
			assertPolicyInvalid(t, p, err)
		})
	}
	// Nil policy exposes the zero AuditLimits (like Limits).
	var nilPolicy *Policy
	if got := nilPolicy.AuditLimits(); got != (AuditLimits{}) {
		t.Errorf("nil AuditLimits() = %+v, want zero", got)
	}
	// Schema version is still exactly 1 with an audit section.
	p := mustParse(t, base+"audit:\n  max_files: 3\n")
	if got := p.AuditLimits(); got.MaxFiles != 3 || got.MaxSizeBytes != 10485760 {
		t.Errorf("AuditLimits after partial = %+v, want {10485760 3}", got)
	}
}
