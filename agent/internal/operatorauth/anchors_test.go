package operatorauth

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func anchorRecordJSON(t *testing.T, privName string, pub []byte, keyID string, revoked bool) string {
	t.Helper()
	rec := map[string]any{
		"role":           "operator",
		"key_id":         keyID,
		"public_key":     base64.StdEncoding.EncodeToString(pub),
		"provisioned_at": "2026-12-01T00:00:00Z",
		"revoked":        revoked,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func writeAnchorStore(t *testing.T, records ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operator-trust.json")
	content := `{"anchors":[` + joinComma(records) + `]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ","
		}
		out += p
	}
	return out
}

func TestLoadAnchorsValidAndAbsent(t *testing.T) {
	op := operatorTestKey()
	rev := revokedTestKey()
	path := writeAnchorStore(t,
		anchorRecordJSON(t, "op", pubOf(op), keyIDOf(op), false),
		anchorRecordJSON(t, "rev", pubOf(rev), keyIDOf(rev), true),
	)
	store, err := LoadAnchors(path)
	if err != nil {
		t.Fatal(err)
	}
	if store.Invalid() {
		t.Fatal("valid store flagged invalid")
	}
	provisioned, revoked := store.Counts()
	if provisioned != 2 || revoked != 1 || store.NonRevokedCount() != 1 {
		t.Errorf("counts = %d/%d nonrevoked %d, want 2/1/1", provisioned, revoked, store.NonRevokedCount())
	}
	if _, ok := store.Lookup(keyIDOf(op)); !ok {
		t.Error("operator anchor not found")
	}
	if _, ok := store.Lookup(keyIDOf(unknownTestKey())); ok {
		t.Error("unknown key found in store")
	}

	// Absent file: empty store, no error (read-only continues).
	absent, err := LoadAnchors(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("absent store err = %v, want nil", err)
	}
	if p, r := absent.Counts(); p != 0 || r != 0 || absent.Invalid() {
		t.Errorf("absent counts = %d/%d invalid=%v, want 0/0 false", p, r, absent.Invalid())
	}
}

func TestLoadAnchorsRejectsMalformed(t *testing.T) {
	op := operatorTestKey()
	good := anchorRecordJSON(t, "op", pubOf(op), keyIDOf(op), false)
	cases := []struct {
		name    string
		content string
	}{
		{"key id disagrees with public key", `{"anchors":[` + anchorRecordJSON(t, "op", pubOf(op), keyIDOf(unknownTestKey()), false) + `]}`},
		{"wrong role", `{"anchors":[` + stringsReplace(good, `"operator"`, `"catalogue"`) + `]}`},
		{"duplicate key id", `{"anchors":[` + good + `,` + good + `]}`},
		{"unknown record field", `{"anchors":[` + stringsReplace(good, `"revoked":false`, `"revoked":false,"ticket":"x"`) + `]}`},
		{"revoked not boolean", `{"anchors":[` + stringsReplace(good, `"revoked":false`, `"revoked":"false"`) + `]}`},
		{"short public key", `{"anchors":[` + anchorRecordJSON(t, "op", make([]byte, 31), keyIDOf(op), false) + `]}`},
		{"non-UTC provisioned_at", `{"anchors":[` + stringsReplace(good, `"2026-12-01T00:00:00Z"`, `"2026-12-01T01:00:00+01:00"`) + `]}`},
		{"unknown top-level field", `{"anchors":[],"extra":1}`},
		{"not JSON", `garbage`},
		{"anchors not array", `{"anchors":{}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "operator-trust.json")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := LoadAnchors(path)
			if err == nil {
				t.Fatalf("LoadAnchors accepted %s", tc.name)
			}
			if got := rejection.CodeOf(err); got != rejection.CodeTrustStoreInvalid {
				t.Errorf("code = %q, want trust_store_invalid", got)
			}
			if !store.Invalid() {
				t.Error("malformed store not flagged invalid")
			}
			if _, ok := store.Lookup(keyIDOf(op)); ok {
				t.Error("invalid store still resolves anchors")
			}
		})
	}
}

func stringsReplace(s, old, replacement string) string {
	out := ""
	for {
		i := indexOf(s, old)
		if i < 0 {
			return out + s
		}
		out += s[:i] + replacement
		s = s[i+len(old):]
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestLoadAnchorsRejectsWorldWritableOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("permission-bit check is Linux-only in this issue")
	}
	op := operatorTestKey()
	path := writeAnchorStore(t, anchorRecordJSON(t, "op", pubOf(op), keyIDOf(op), false))
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	store, err := LoadAnchors(path)
	if err == nil || !store.Invalid() {
		t.Errorf("world-writable store accepted (err=%v invalid=%v), want invalid", err, store.Invalid())
	}
}
