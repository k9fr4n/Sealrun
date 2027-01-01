package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const phase2Fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func phase2ConfigContent(stateDir string) string {
	return "version: 1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " +
		phase2Fingerprint + "\npaths:\n  state_dir: '" + stateDir + "'\n"
}

func writePhase2Config(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// seamLoadConfig wraps the real config.Load for seam tests:
// config.Load resolves an omitted paths.state_dir through the
// real OS default, so a test that injects a temp OS default
// substitutes it when the file sets no non-empty state_dir.
// Explicit state_dir values are always kept as loaded. This is
// test-only glue; production wiring uses config.Load directly
// and its effective Paths.StateDir is the pinned behaviour.
func seamLoadConfig(injectedDefault string) func(string) (config.Config, error) {
	return func(path string) (config.Config, error) {
		cfg, err := config.Load(path)
		if err != nil {
			return cfg, err
		}
		data, rerr := os.ReadFile(path)
		if rerr == nil && !configTextHasExplicitStateDir(string(data)) {
			cfg.Paths.StateDir = injectedDefault
		}
		return cfg, nil
	}
}

func configTextHasExplicitStateDir(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "state_dir:") {
			v := strings.TrimSpace(trimmed[len("state_dir:"):])
			return v != "" && v != `""`
		}
	}
	return false
}

func testPhase2Seams(configDir, defaultState string) phase2Seams {
	return phase2Seams{
		defaultConfigDir: func() (string, error) { return configDir, nil },
		defaultStateDir:  func() (string, error) { return defaultState, nil },
		loadConfig:       seamLoadConfig(defaultState),
		ensureIdentity:   identity.Ensure,
		loadIdentity:     identity.Load,
	}
}

func runPhase2(t *testing.T, args []string, seams phase2Seams) (string, string, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runFullWithPhase2(args, &stdout, &stderr, runtime.GOOS, runtime.GOARCH,
		seams.defaultConfigDir, seams.defaultStateDir, registerCommands, seams)
	return stdout.String(), stderr.String(), code
}

func decodeOneJSONObject(t *testing.T, stdout string) map[string]any {
	t.Helper()
	if !strings.HasSuffix(stdout, "\n") || strings.Count(strings.TrimSuffix(stdout, "\n"), "\n") != 0 {
		t.Fatalf("stdout is not exactly one newline-terminated line: %q", stdout)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &obj); err != nil {
		t.Fatalf("stdout does not parse as one JSON object: %v (%q)", err, stdout)
	}
	return obj
}

func assertKeysExactly(t *testing.T, obj map[string]any, keys ...string) {
	t.Helper()
	if len(obj) != len(keys) {
		t.Fatalf("object keys = %v, want exactly %v", obj, keys)
	}
	for _, k := range keys {
		if _, ok := obj[k]; !ok {
			t.Errorf("missing key %q in %v", k, obj)
		}
	}
}

func decodeRejected(t *testing.T, stdout string) (code, message string) {
	t.Helper()
	obj := decodeOneJSONObject(t, stdout)
	assertKeysExactly(t, obj, "status", "error")
	if obj["status"] != "rejected" {
		t.Fatalf("status = %v, want rejected", obj["status"])
	}
	errObj, ok := obj["error"].(map[string]any)
	if !ok {
		t.Fatalf("error is not an object: %v", obj["error"])
	}
	assertKeysExactly(t, errObj, "code", "message")
	code, _ = errObj["code"].(string)
	message, _ = errObj["message"].(string)
	if code == "" || message == "" {
		t.Fatalf("empty code/message: %q/%q", code, message)
	}
	return code, message
}

func treeEntries(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		if rel != "." {
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestConfigValidateValidExactShape(t *testing.T) {
	configDir := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	content := "version: 1\nserver:\n  url: https://sealrun.example.net:8443/\n  ca_fingerprint: " +
		phase2Fingerprint + "\nproxy_url: http://proxy.example.net:3128\npolling:\n" +
		"  heartbeat_interval_seconds: 120\n  job_poll_interval_seconds: 45\npaths:\n  state_dir: '" + stateDir + "'\n"
	writePhase2Config(t, filepath.Join(configDir, "config.yaml"), content)

	before := treeEntries(t, configDir)
	stdout, stderr, code := runPhase2(t, []string{"config", "validate"}, testPhase2Seams(configDir, "/unused-default"))
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", code, stdout, stderr)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}
	obj := decodeOneJSONObject(t, stdout)
	assertKeysExactly(t, obj, "status", "server_url", "ca_fingerprint", "proxy_configured",
		"state_dir", "heartbeat_interval_seconds", "job_poll_interval_seconds")
	if obj["status"] != "valid" || obj["server_url"] != "https://sealrun.example.net:8443/" ||
		obj["ca_fingerprint"] != phase2Fingerprint || obj["proxy_configured"] != true ||
		obj["state_dir"] != filepath.Clean(stateDir) ||
		obj["heartbeat_interval_seconds"] != float64(120) || obj["job_poll_interval_seconds"] != float64(45) {
		t.Errorf("valid object = %v", obj)
	}
	// Pinned field order in the raw line.
	order := []string{`"status"`, `"server_url"`, `"ca_fingerprint"`, `"proxy_configured"`,
		`"state_dir"`, `"heartbeat_interval_seconds"`, `"job_poll_interval_seconds"`}
	last := -1
	for _, key := range order {
		idx := strings.Index(stdout, key)
		if idx < 0 || idx < last {
			t.Errorf("key %s out of pinned order in %q", key, stdout)
		}
		last = idx
	}
	// The proxy URL itself is never echoed.
	if strings.Contains(stdout, "proxy.example.net") || strings.Contains(stdout, "3128") {
		t.Errorf("proxy_url echoed in validate output: %q", stdout)
	}
	// Creates nothing: no new files in the config dir and no
	// state or identity directory.
	if after := treeEntries(t, configDir); strings.Join(before, ",") != strings.Join(after, ",") {
		t.Errorf("config validate changed config dir: before %v after %v", before, after)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Errorf("config validate created the state dir (stat err %v)", err)
	}
}

func TestConfigValidateNoProxyAndDefaults(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	writePhase2Config(t, filepath.Join(configDir, "config.yaml"), phase2ConfigContent(stateDir))
	stdout, stderr, code := runPhase2(t, []string{"config", "validate"}, testPhase2Seams(configDir, "/unused"))
	if code != 0 {
		t.Fatalf("exit = %d (stdout %q stderr %q)", code, stdout, stderr)
	}
	obj := decodeOneJSONObject(t, stdout)
	if obj["proxy_configured"] != false {
		t.Errorf("proxy_configured = %v, want false", obj["proxy_configured"])
	}
	if obj["heartbeat_interval_seconds"] != float64(60) || obj["job_poll_interval_seconds"] != float64(30) {
		t.Errorf("defaults not applied: %v", obj)
	}
}

func TestConfigValidateExplicitConfigPath(t *testing.T) {
	defaultConfigDir := t.TempDir() // empty: default file does not exist
	customDir := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	customPath := filepath.Join(customDir, "custom.yaml")
	writePhase2Config(t, customPath, phase2ConfigContent(stateDir))

	for name, args := range map[string][]string{
		"space form":  {"config", "validate", "--config", customPath},
		"equals form": {"config", "validate", "--config=" + customPath},
	} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, code := runPhase2(t, args, testPhase2Seams(defaultConfigDir, "/unused"))
			if code != 0 {
				t.Fatalf("exit = %d (stdout %q stderr %q)", code, stdout, stderr)
			}
			obj := decodeOneJSONObject(t, stdout)
			// State dir comes from the config, never from
			// beside the --config file.
			if obj["state_dir"] != filepath.Clean(stateDir) {
				t.Errorf("state_dir = %v, want configured %q", obj["state_dir"], stateDir)
			}
			if _, err := os.Stat(filepath.Join(customDir, "identity")); !os.IsNotExist(err) {
				t.Error("identity dir created beside the config file")
			}
		})
	}
}

func TestConfigValidateRejectedCases(t *testing.T) {
	t.Run("missing explicit is config_missing", func(t *testing.T) {
		configDir := t.TempDir()
		missing := filepath.Join(configDir, "missing.yaml")
		stdout, stderr, code := runPhase2(t,
			[]string{"config", "validate", "--config", missing},
			testPhase2Seams(configDir, "/unused"))
		if code != 3 || stderr != "" {
			t.Fatalf("exit/stderr = %d/%q, want 3/empty", code, stderr)
		}
		gotCode, _ := decodeRejected(t, stdout)
		if gotCode != rejection.CodeConfigMissing {
			t.Errorf("code = %q, want config_missing", gotCode)
		}
		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Error("config validate created the missing config file")
		}
	})
	t.Run("missing default is config_missing", func(t *testing.T) {
		configDir := t.TempDir()
		stdout, _, code := runPhase2(t, []string{"config", "validate"}, testPhase2Seams(configDir, "/unused"))
		if code != 3 {
			t.Fatalf("exit = %d, want 3", code)
		}
		gotCode, _ := decodeRejected(t, stdout)
		if gotCode != rejection.CodeConfigMissing {
			t.Errorf("code = %q, want config_missing", gotCode)
		}
	})
	t.Run("invalid content is config_invalid", func(t *testing.T) {
		configDir := t.TempDir()
		path := filepath.Join(configDir, "config.yaml")
		writePhase2Config(t, path, phase2ConfigContent("/state")+"insecure_skip_verify: true\n")
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := runPhase2(t, []string{"config", "validate"}, testPhase2Seams(configDir, "/unused"))
		if code != 3 || stderr != "" {
			t.Fatalf("exit/stderr = %d/%q, want 3/empty", code, stderr)
		}
		gotCode, _ := decodeRejected(t, stdout)
		if gotCode != rejection.CodeConfigInvalid {
			t.Errorf("code = %q, want config_invalid", gotCode)
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Error("config validate rewrote the config file")
		}
	})
}

func TestIdentityInitCreatedThenExists(t *testing.T) {
	configDir := t.TempDir()
	defaultState := filepath.Join(t.TempDir(), "os-default-state")
	flagState := filepath.Join(t.TempDir(), "flag-state")
	seams := testPhase2Seams(configDir, defaultState)

	stdout, stderr, code := runPhase2(t, []string{"identity", "init", "--state-dir", flagState}, seams)
	if code != 0 || stderr != "" {
		t.Fatalf("exit/stderr = %d/%q (stdout %q)", code, stderr, stdout)
	}
	obj := decodeOneJSONObject(t, stdout)
	assertKeysExactly(t, obj, "status", "machine_id", "fingerprint", "identity_dir")
	if obj["status"] != "created" {
		t.Errorf("status = %v, want created", obj["status"])
	}
	machineID, _ := obj["machine_id"].(string)
	fingerprint, _ := obj["fingerprint"].(string)
	if obj["identity_dir"] != filepath.Join(flagState, "identity") {
		t.Errorf("identity_dir = %v", obj["identity_dir"])
	}
	if len(fingerprint) != 64 {
		t.Errorf("fingerprint length = %d", len(fingerprint))
	}
	loaded, err := identity.Load(flagState)
	if err != nil {
		t.Fatalf("identity.Load after init: %v", err)
	}
	if loaded.MachineID != machineID || loaded.Fingerprint != fingerprint {
		t.Errorf("init output does not match loaded identity")
	}
	if strings.Contains(stdout, "PRIVATE KEY") {
		t.Error("init output contains key material")
	}

	keyBytes, err := os.ReadFile(filepath.Join(flagState, "identity", "identity.key"))
	if err != nil {
		t.Fatal(err)
	}
	idBytes, err := os.ReadFile(filepath.Join(flagState, "identity", "machine-id"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout, strings.Split(string(keyBytes), "\n")[1]) {
		t.Error("init output contains a private key line")
	}

	// Second run: exists, byte-identical files.
	stdout2, stderr2, code2 := runPhase2(t, []string{"identity", "init", "--state-dir=" + flagState}, seams)
	if code2 != 0 || stderr2 != "" {
		t.Fatalf("second exit/stderr = %d/%q", code2, stderr2)
	}
	obj2 := decodeOneJSONObject(t, stdout2)
	if obj2["status"] != "exists" || obj2["machine_id"] != machineID || obj2["fingerprint"] != fingerprint {
		t.Errorf("second init = %v, want exists with same identity", obj2)
	}
	keyBytes2, _ := os.ReadFile(filepath.Join(flagState, "identity", "identity.key"))
	idBytes2, _ := os.ReadFile(filepath.Join(flagState, "identity", "machine-id"))
	if !bytes.Equal(keyBytes, keyBytes2) || !bytes.Equal(idBytes, idBytes2) {
		t.Error("second init rewrote identity files")
	}
}

func TestIdentityShowOutcomes(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, _, err := identity.Ensure(stateDir); err != nil {
		t.Fatal(err)
	}
	seams := testPhase2Seams(t.TempDir(), "/unused")

	t.Run("present", func(t *testing.T) {
		stdout, stderr, code := runPhase2(t, []string{"identity", "show", "--state-dir", stateDir}, seams)
		if code != 0 || stderr != "" {
			t.Fatalf("exit/stderr = %d/%q (stdout %q)", code, stderr, stdout)
		}
		obj := decodeOneJSONObject(t, stdout)
		assertKeysExactly(t, obj, "status", "machine_id", "fingerprint", "identity_dir")
		if obj["status"] != "present" {
			t.Errorf("status = %v, want present", obj["status"])
		}
		keyBytes, err := os.ReadFile(filepath.Join(stateDir, "identity", "identity.key"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(keyBytes), "\n") {
			if len(line) > 8 && strings.Contains(stdout, line) {
				t.Error("show output contains private key material")
			}
		}
	})
	t.Run("missing creates nothing not even directories", func(t *testing.T) {
		absent := filepath.Join(t.TempDir(), "absent", "state")
		stdout, stderr, code := runPhase2(t, []string{"identity", "show", "--state-dir", absent}, seams)
		if code != 3 || stderr != "" {
			t.Fatalf("exit/stderr = %d/%q, want 3/empty", code, stderr)
		}
		gotCode, _ := decodeRejected(t, stdout)
		if gotCode != rejection.CodeIdentityMissing {
			t.Errorf("code = %q, want identity_missing", gotCode)
		}
		if _, err := os.Stat(absent); !os.IsNotExist(err) {
			t.Errorf("show created the state directory (stat err %v)", err)
		}
	})
	t.Run("invalid creates nothing and rewrites nothing", func(t *testing.T) {
		// Corrupt the machine-id of the present identity.
		idPath := filepath.Join(stateDir, "identity", "machine-id")
		if err := os.WriteFile(idPath, []byte("bad\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		keyBefore, _ := os.ReadFile(filepath.Join(stateDir, "identity", "identity.key"))
		stdout, _, code := runPhase2(t, []string{"identity", "show", "--state-dir", stateDir}, seams)
		if code != 3 {
			t.Fatalf("exit = %d, want 3", code)
		}
		gotCode, _ := decodeRejected(t, stdout)
		if gotCode != rejection.CodeIdentityInvalid {
			t.Errorf("code = %q, want identity_invalid", gotCode)
		}
		keyAfter, _ := os.ReadFile(filepath.Join(stateDir, "identity", "identity.key"))
		if !bytes.Equal(keyBefore, keyAfter) {
			t.Error("show rewrote the identity key")
		}
	})
}

func TestIdentityInitInvalidNoWrites(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if _, _, err := identity.Ensure(stateDir); err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(stateDir, "identity", "machine-id")
	if err := os.WriteFile(idPath, []byte("bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforeKey, _ := os.ReadFile(filepath.Join(stateDir, "identity", "identity.key"))
	stdout, stderr, code := runPhase2(t, []string{"identity", "init", "--state-dir", stateDir},
		testPhase2Seams(t.TempDir(), "/unused"))
	if code != 3 || stderr != "" {
		t.Fatalf("exit/stderr = %d/%q, want 3/empty", code, stderr)
	}
	gotCode, _ := decodeRejected(t, stdout)
	if gotCode != rejection.CodeIdentityInvalid {
		t.Errorf("code = %q, want identity_invalid", gotCode)
	}
	afterKey, _ := os.ReadFile(filepath.Join(stateDir, "identity", "identity.key"))
	afterID, _ := os.ReadFile(idPath)
	if !bytes.Equal(beforeKey, afterKey) || string(afterID) != "bad\n" {
		t.Error("failed init rewrote identity files")
	}
}

func TestIdentityStateDirResolutionOrder(t *testing.T) {
	newCountingSeams := func(configDir, defaultState string) (phase2Seams, *int) {
		calls := new(int)
		seams := testPhase2Seams(configDir, defaultState)
		base := seams.loadConfig
		seams.loadConfig = func(path string) (config.Config, error) {
			*calls++
			return base(path)
		}
		return seams, calls
	}

	t.Run("flag wins over config and explicit config still must load", func(t *testing.T) {
		configDir := t.TempDir()
		configState := filepath.Join(t.TempDir(), "config-state")
		flagState := filepath.Join(t.TempDir(), "flag-state")
		cfgPath := filepath.Join(configDir, "config.yaml")
		writePhase2Config(t, cfgPath, phase2ConfigContent(configState))
		seams, _ := newCountingSeams(configDir, "/unused-default")

		stdout, _, code := runPhase2(t, []string{"identity", "init",
			"--config", cfgPath, "--state-dir", flagState}, seams)
		if code != 0 {
			t.Fatalf("exit = %d (stdout %q)", code, stdout)
		}
		obj := decodeOneJSONObject(t, stdout)
		if obj["identity_dir"] != filepath.Join(flagState, "identity") {
			t.Errorf("identity_dir = %v, want flag state", obj["identity_dir"])
		}
		if _, err := os.Stat(filepath.Join(configState, "identity")); !os.IsNotExist(err) {
			t.Error("identity created in config state despite flag")
		}
		if _, err := os.Stat(filepath.Join(flagState, "identity", "machine-id")); err != nil {
			t.Errorf("flag state identity missing: %v", err)
		}
	})
	t.Run("explicit broken config fails even with flag and writes nothing", func(t *testing.T) {
		configDir := t.TempDir()
		flagState := filepath.Join(t.TempDir(), "flag-state")
		cfgPath := filepath.Join(configDir, "config.yaml")
		writePhase2Config(t, cfgPath, "version: 2\n")
		seams, _ := newCountingSeams(configDir, "/unused-default")
		stdout, stderr, code := runPhase2(t, []string{"identity", "init",
			"--config", cfgPath, "--state-dir", flagState}, seams)
		if code != 3 || stderr != "" {
			t.Fatalf("exit/stderr = %d/%q, want 3/empty", code, stderr)
		}
		gotCode, _ := decodeRejected(t, stdout)
		if gotCode != rejection.CodeConfigInvalid {
			t.Errorf("code = %q, want config_invalid", gotCode)
		}
		if _, err := os.Stat(flagState); !os.IsNotExist(err) {
			t.Error("failed init created the flag state directory")
		}
	})
	t.Run("config wins over OS default and beside-config is never used", func(t *testing.T) {
		configDir := t.TempDir()
		configState := filepath.Join(t.TempDir(), "config-state")
		osDefault := filepath.Join(t.TempDir(), "os-default")
		cfgPath := filepath.Join(configDir, "config.yaml")
		writePhase2Config(t, cfgPath, phase2ConfigContent(configState))
		seams, _ := newCountingSeams(configDir, osDefault)
		stdout, _, code := runPhase2(t, []string{"identity", "init", "--config", cfgPath}, seams)
		if code != 0 {
			t.Fatalf("exit = %d (stdout %q)", code, stdout)
		}
		if _, err := os.Stat(filepath.Join(configState, "identity", "machine-id")); err != nil {
			t.Errorf("config state identity missing: %v", err)
		}
		if _, err := os.Stat(osDefault); !os.IsNotExist(err) {
			t.Error("OS default used despite config state_dir")
		}
		if _, err := os.Stat(filepath.Join(configDir, "identity")); !os.IsNotExist(err) {
			t.Error("identity created beside the config file")
		}
	})
	t.Run("empty config state_dir resolves to injected OS default", func(t *testing.T) {
		configDir := t.TempDir()
		osDefault := filepath.Join(t.TempDir(), "os-default")
		cfgPath := filepath.Join(configDir, "config.yaml")
		writePhase2Config(t, cfgPath, "version: 1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: "+phase2Fingerprint+"\n")
		seams, _ := newCountingSeams(configDir, osDefault)
		stdout, _, code := runPhase2(t, []string{"identity", "init", "--config", cfgPath}, seams)
		if code != 0 {
			t.Fatalf("exit = %d (stdout %q)", code, stdout)
		}
		obj := decodeOneJSONObject(t, stdout)
		if obj["identity_dir"] != filepath.Join(osDefault, "identity") {
			t.Errorf("identity_dir = %v, want injected OS default", obj["identity_dir"])
		}
	})
	t.Run("missing default config falls back to OS default", func(t *testing.T) {
		configDir := t.TempDir() // no config.yaml inside
		osDefault := filepath.Join(t.TempDir(), "os-default")
		seams, _ := newCountingSeams(configDir, osDefault)
		stdout, _, code := runPhase2(t, []string{"identity", "init"}, seams)
		if code != 0 {
			t.Fatalf("exit = %d (stdout %q)", code, stdout)
		}
		if _, err := os.Stat(filepath.Join(osDefault, "identity", "machine-id")); err != nil {
			t.Errorf("OS-default identity missing: %v", err)
		}
	})
	t.Run("invalid default config fails closed without flag", func(t *testing.T) {
		configDir := t.TempDir()
		osDefault := filepath.Join(t.TempDir(), "os-default")
		writePhase2Config(t, filepath.Join(configDir, "config.yaml"), "version: 1\nbogus: true\n")
		seams, _ := newCountingSeams(configDir, osDefault)
		stdout, _, code := runPhase2(t, []string{"identity", "init"}, seams)
		if code != 3 {
			t.Fatalf("exit = %d (stdout %q), want 3", code, stdout)
		}
		gotCode, _ := decodeRejected(t, stdout)
		if gotCode != rejection.CodeConfigInvalid {
			t.Errorf("code = %q, want config_invalid", gotCode)
		}
		if _, err := os.Stat(osDefault); !os.IsNotExist(err) {
			t.Error("identity created at OS default despite invalid default config")
		}
	})
	t.Run("flag without explicit config does not consult default config", func(t *testing.T) {
		configDir := t.TempDir()
		flagState := filepath.Join(t.TempDir(), "flag-state")
		// An invalid default config that would fail if consulted.
		writePhase2Config(t, filepath.Join(configDir, "config.yaml"), "version: 1\nbogus: true\n")
		seams, calls := newCountingSeams(configDir, "/unused-default")
		stdout, _, code := runPhase2(t, []string{"identity", "init", "--state-dir", flagState}, seams)
		if code != 0 {
			t.Fatalf("exit = %d (stdout %q), want 0", code, stdout)
		}
		if *calls != 0 {
			t.Errorf("loadConfig called %d times, want 0 when flag given without --config", *calls)
		}
	})
	t.Run("show with explicit broken config fails and creates nothing", func(t *testing.T) {
		configDir := t.TempDir()
		flagState := filepath.Join(t.TempDir(), "flag-state")
		cfgPath := filepath.Join(configDir, "config.yaml")
		writePhase2Config(t, cfgPath, "version: 1\nbogus: true\n")
		seams, _ := newCountingSeams(configDir, "/unused")
		stdout, _, code := runPhase2(t, []string{"identity", "show",
			"--config", cfgPath, "--state-dir", flagState}, seams)
		if code != 3 {
			t.Fatalf("exit = %d, want 3", code)
		}
		gotCode, _ := decodeRejected(t, stdout)
		if gotCode != rejection.CodeConfigInvalid {
			t.Errorf("code = %q, want config_invalid", gotCode)
		}
		if _, err := os.Stat(flagState); !os.IsNotExist(err) {
			t.Error("show created directories")
		}
	})
}

func TestPhase2UsageErrorsExit2(t *testing.T) {
	configDir := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "never-state")
	seams := testPhase2Seams(configDir, "/unused")
	cases := [][]string{
		{"config"},
		{"config", "foo"},
		{"identity"},
		{"identity", "foo"},
		{"config", "validate", "--bogus", "x"},
		{"config", "validate", "extra"},
		{"config", "validate", "--config"},
		{"config", "validate", "--config="},
		{"config", "validate", "--config", "a", "--config", "b"},
		{"config", "validate", "--state-dir", stateDir},
		{"identity", "init", "--state-dir"},
		{"identity", "init", "--state-dir="},
		{"identity", "init", "extra"},
		{"identity", "init", "--bogus", "x"},
		{"identity", "show", "--config", "a", "--config", "b"},
		{"identity", "show", "-h", "extra"},
		{"enrol"},
		{"status"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			stdout, stderr, code := runPhase2(t, args, seams)
			if code != 2 {
				t.Fatalf("exit = %d, want 2 (stdout %q stderr head %q)", code, stdout, firstLine(stderr))
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on usage error", stdout)
			}
			if !strings.Contains(stderr, "sealrun:") || !strings.Contains(stderr, "sealrun config validate") {
				t.Errorf("stderr does not carry usage text: %q", firstLine(stderr))
			}
		})
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Error("usage errors created the state directory")
	}
}

func firstLine(s string) string {
	if idx := strings.Index(s, "\n"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func TestPhase2HelpCreatesNothing(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	cases := [][]string{
		{"config", "--help"},
		{"config", "-h"},
		{"config", "validate", "--help"},
		{"identity", "--help"},
		{"identity", "init", "--help"},
		{"identity", "show", "-h"},
		{"serve", "--help"},
		{"--help"},
		{"--version"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if got := Run(args, &stdout, &stderr); got != 0 {
			t.Errorf("Run(%v) = %d, want 0 (stderr %q)", args, got, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("Run(%v) wrote stderr %q", args, stderr.String())
		}
		if args[0] == "config" || args[0] == "identity" {
			if stdout.String() != usageText {
				t.Errorf("Run(%v) stdout is not the usage text", args)
			}
		}
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("help/version created files in empty dir: %v", entries)
	}
	// Required new-command documentation is present.
	for _, want := range []string{
		"sealrun config validate [--config PATH]",
		"sealrun identity init [--config PATH] [--state-dir PATH]",
		"sealrun identity show [--config PATH] [--state-dir PATH]",
		"sealrun serve [--config PATH]",
		"never printed",
	} {
		if !strings.Contains(usageText, want) {
			t.Errorf("usage text does not contain %q", want)
		}
	}
}

func TestConfigValidateEnvironmentIgnoredAtCLI(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://evil-proxy.example.net:3128")
	t.Setenv("HTTP_PROXY", "http://evil-proxy.example.net:3128")
	configDir := t.TempDir()
	stateDir := t.TempDir()
	writePhase2Config(t, filepath.Join(configDir, "config.yaml"), phase2ConfigContent(stateDir))
	stdout, _, code := runPhase2(t, []string{"config", "validate"}, testPhase2Seams(configDir, "/unused"))
	if code != 0 {
		t.Fatalf("exit = %d (stdout %q)", code, stdout)
	}
	obj := decodeOneJSONObject(t, stdout)
	if obj["proxy_configured"] != false {
		t.Errorf("proxy_configured = %v, want false despite HTTPS_PROXY env", obj["proxy_configured"])
	}
	if strings.Contains(stdout, "evil-proxy") {
		t.Errorf("environment proxy leaked into output: %q", stdout)
	}
}

func TestPhase2ProductionRunExplicitPaths(t *testing.T) {
	// Exercises the real Run wiring (no seams) with explicit
	// paths only, so no real system location is ever touched.
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	stateDir := filepath.Join(t.TempDir(), "state")
	writePhase2Config(t, configPath, phase2ConfigContent(stateDir))

	var stdout, stderr bytes.Buffer
	if got := Run([]string{"config", "validate", "--config", configPath}, &stdout, &stderr); got != 0 {
		t.Fatalf("config validate exit = %d (stdout %q stderr %q)", got, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	obj := decodeOneJSONObject(t, stdout.String())
	if obj["state_dir"] != filepath.Clean(stateDir) {
		t.Errorf("state_dir = %v, want %q", obj["state_dir"], stateDir)
	}

	stdout.Reset()
	stderr.Reset()
	if got := Run([]string{"identity", "init", "--config", configPath}, &stdout, &stderr); got != 0 {
		t.Fatalf("identity init exit = %d (stdout %q stderr %q)", got, stdout.String(), stderr.String())
	}
	initObj := decodeOneJSONObject(t, stdout.String())
	if initObj["status"] != "created" ||
		initObj["identity_dir"] != filepath.Join(stateDir, "identity") {
		t.Errorf("init object = %v", initObj)
	}

	stdout.Reset()
	stderr.Reset()
	if got := Run([]string{"identity", "show", "--config=" + configPath}, &stdout, &stderr); got != 0 {
		t.Fatalf("identity show exit = %d (stdout %q stderr %q)", got, stdout.String(), stderr.String())
	}
	showObj := decodeOneJSONObject(t, stdout.String())
	if showObj["status"] != "present" || showObj["machine_id"] != initObj["machine_id"] {
		t.Errorf("show object = %v, want present with init machine_id", showObj)
	}
	// paths helper is the pinned source of the config file name.
	if paths.ConfigFile(filepath.Dir(configPath)) != filepath.Join(filepath.Dir(configPath), "config.yaml") {
		t.Error("paths.ConfigFile mismatch")
	}
}
