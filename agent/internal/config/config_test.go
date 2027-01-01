package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const testFingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// yamlSingleQuoted renders s as a single-quoted YAML scalar, in
// which backslashes are literal. Windows temp paths contain
// backslashes that a double-quoted scalar would reinterpret as
// escapes (corrupting or invalidating the value).
func yamlSingleQuoted(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func validYAML() string {
	return "version: 1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"
}

func defaultStateOK(s string) func() (string, error) {
	return func() (string, error) { return s, nil }
}

func parseOK(t *testing.T, data string, defaultState string) Config {
	t.Helper()
	cfg, err := parse([]byte(data), defaultStateOK(defaultState))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	return cfg
}

func parseErr(t *testing.T, data string, defaultState string) error {
	t.Helper()
	cfg, err := parse([]byte(data), defaultStateOK(defaultState))
	if err == nil {
		t.Fatalf("parse succeeded with %+v, want error", cfg)
	}
	return err
}

func expectCode(t *testing.T, err error, want string) {
	t.Helper()
	if got := rejection.CodeOf(err); got != want {
		t.Fatalf("code = %q, want %q (err %v)", got, want, err)
	}
}

func TestLoadValidMinimalDefaults(t *testing.T) {
	injected := filepath.Join("injected", "state")
	cfg := parseOK(t, validYAML(), injected)
	if cfg.Version != 1 {
		t.Errorf("Version = %d, want 1", cfg.Version)
	}
	if cfg.Server.URL != "https://sealrun.example.net" {
		t.Errorf("Server.URL = %q", cfg.Server.URL)
	}
	if cfg.Server.CAFingerprint != testFingerprint {
		t.Errorf("CAFingerprint = %q", cfg.Server.CAFingerprint)
	}
	if cfg.ProxyURL != "" {
		t.Errorf("ProxyURL = %q, want empty", cfg.ProxyURL)
	}
	want := Polling{
		HeartbeatIntervalSeconds:     60,
		JobPollIntervalSeconds:       30,
		CatalogueSyncIntervalSeconds: 300,
		RequestTimeoutSeconds:        30,
		BackoffInitialSeconds:        5,
		BackoffMaxSeconds:            300,
	}
	if cfg.Polling != want {
		t.Errorf("Polling = %+v, want %+v", cfg.Polling, want)
	}
	if cfg.Paths.StateDir != injected {
		t.Errorf("Paths.StateDir = %q, want injected default %q", cfg.Paths.StateDir, injected)
	}
}

func TestLoadValidFullExplicit(t *testing.T) {
	stateDir := t.TempDir()
	data := validYAML() +
		"proxy_url: http://proxy.example.net:3128\n" +
		"polling:\n" +
		"  heartbeat_interval_seconds: 10\n" +
		"  job_poll_interval_seconds: 5\n" +
		"  catalogue_sync_interval_seconds: 60\n" +
		"  request_timeout_seconds: 5\n" +
		"  backoff_initial_seconds: 1\n" +
		"  backoff_max_seconds: 3600\n" +
		"paths:\n" +
		"  state_dir: " + yamlSingleQuoted(stateDir) + "\n"
	// The injected default must be ignored when state_dir is set.
	cfg := parseOK(t, data, filepath.Join("unused", "default"))
	if cfg.ProxyURL != "http://proxy.example.net:3128" {
		t.Errorf("ProxyURL = %q", cfg.ProxyURL)
	}
	want := Polling{HeartbeatIntervalSeconds: 10, JobPollIntervalSeconds: 5,
		CatalogueSyncIntervalSeconds: 60, RequestTimeoutSeconds: 5,
		BackoffInitialSeconds: 1, BackoffMaxSeconds: 3600}
	if cfg.Polling != want {
		t.Errorf("Polling = %+v, want %+v", cfg.Polling, want)
	}
	if cfg.Paths.StateDir != filepath.Clean(stateDir) {
		t.Errorf("Paths.StateDir = %q, want %q", cfg.Paths.StateDir, filepath.Clean(stateDir))
	}
}

func TestPollingBoundaries(t *testing.T) {
	type field struct {
		name          string
		min, max, def int
		set           func(*Polling, int)
		get           func(Polling) int
	}
	fields := []field{
		{"heartbeat_interval_seconds", 10, 3600, 60,
			func(p *Polling, v int) { p.HeartbeatIntervalSeconds = v },
			func(p Polling) int { return p.HeartbeatIntervalSeconds }},
		{"job_poll_interval_seconds", 5, 3600, 30,
			func(p *Polling, v int) { p.JobPollIntervalSeconds = v },
			func(p Polling) int { return p.JobPollIntervalSeconds }},
		{"catalogue_sync_interval_seconds", 60, 86400, 300,
			func(p *Polling, v int) { p.CatalogueSyncIntervalSeconds = v },
			func(p Polling) int { return p.CatalogueSyncIntervalSeconds }},
		{"request_timeout_seconds", 5, 120, 30,
			func(p *Polling, v int) { p.RequestTimeoutSeconds = v },
			func(p Polling) int { return p.RequestTimeoutSeconds }},
		{"backoff_initial_seconds", 1, 60, 5,
			func(p *Polling, v int) { p.BackoffInitialSeconds = v },
			func(p Polling) int { return p.BackoffInitialSeconds }},
	}
	for _, f := range fields {
		for _, tc := range []struct {
			name  string
			value int
			valid bool
		}{
			{"min-1", f.min - 1, false},
			{"min", f.min, true},
			{"max", f.max, true},
			{"max+1", f.max + 1, false},
		} {
			t.Run(f.name+"/"+tc.name, func(t *testing.T) {
				data := validYAML() + "polling:\n  " + f.name + ": " + itoa(tc.value) + "\n"
				cfg, err := parse([]byte(data), defaultStateOK("/state"))
				if tc.valid {
					if err != nil {
						t.Fatalf("parse: %v", err)
					}
					if got := f.get(cfg.Polling); got != tc.value {
						t.Errorf("value = %d, want %d", got, tc.value)
					}
				} else {
					if err == nil {
						t.Fatalf("parse succeeded, want error")
					}
					expectCode(t, err, rejection.CodeConfigInvalid)
					if !strings.Contains(err.Error(), "polling."+f.name) {
						t.Errorf("error does not name field: %v", err)
					}
				}
			})
		}
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	if neg {
		return "-" + string(digits)
	}
	return string(digits)
}

func TestBackoffMaxEffectiveBound(t *testing.T) {
	tests := []struct {
		name  string
		poll  string
		valid bool
	}{
		{"max min-1 vs default initial", "  backoff_max_seconds: 4\n", false},
		{"max equals default initial", "  backoff_max_seconds: 5\n", true},
		{"max min", "  backoff_initial_seconds: 1\n  backoff_max_seconds: 1\n", true},
		{"max below explicit initial", "  backoff_initial_seconds: 10\n  backoff_max_seconds: 9\n", false},
		{"max equals explicit initial", "  backoff_initial_seconds: 10\n  backoff_max_seconds: 10\n", true},
		{"max max", "  backoff_max_seconds: 3600\n", true},
		{"max max+1", "  backoff_max_seconds: 3601\n", false},
		{"max zero", "  backoff_max_seconds: 0\n", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := validYAML() + "polling:\n" + tc.poll
			cfg, err := parse([]byte(data), defaultStateOK("/state"))
			if tc.valid && err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !tc.valid {
				if err == nil {
					t.Fatalf("parse succeeded with %+v, want error", cfg.Polling)
				}
				expectCode(t, err, rejection.CodeConfigInvalid)
			}
		})
	}
}

func TestServerURLRules(t *testing.T) {
	long2048 := "https://" + strings.Repeat("a", 2039) + "/"
	long2049 := "https://" + strings.Repeat("a", 2040) + "/"
	valid := []string{
		"https://sealrun.example.net",
		"https://sealrun.example.net/",
		"https://sealrun.example.net:8443/",
		"https://127.0.0.1:443",
		"https://[::1]:8443/",
		"https://h",
		long2048,
	}
	for _, u := range valid {
		t.Run("valid "+u[:min(len(u), 40)], func(t *testing.T) {
			data := "version: 1\nserver:\n  url: " + u + "\n  ca_fingerprint: " + testFingerprint + "\n"
			cfg := parseOK(t, data, "/state")
			if cfg.Server.URL != u {
				t.Errorf("URL = %q, want %q", cfg.Server.URL, u)
			}
		})
	}
	invalid := []struct{ name, url string }{
		{"http scheme", "http://sealrun.example.net"},
		{"uppercase scheme", "HTTPS://sealrun.example.net"},
		{"no scheme", "//sealrun.example.net"},
		{"no slashes", "https:sealrun.example.net"},
		{"empty host", "https:///"},
		{"userinfo", "https://user@sealrun.example.net"},
		{"userinfo password", "https://user:secretpass@sealrun.example.net"},
		{"query", "https://sealrun.example.net/?v=1"},
		{"empty query marker", "https://sealrun.example.net/?"},
		{"fragment", "https://sealrun.example.net/#frag"},
		{"empty fragment marker", "https://sealrun.example.net/#"},
		{"base path", "https://sealrun.example.net/v1"},
		{"double slash path", "https://sealrun.example.net//"},
		{"port zero", "https://sealrun.example.net:0/"},
		{"port too large", "https://sealrun.example.net:65536/"},
		{"port non numeric", "https://sealrun.example.net:abc/"},
		{"empty", ""},
		{"too long", long2049},
		{"space", "https://sealrun.example.net /"},
	}
	for _, tc := range invalid {
		t.Run("invalid "+tc.name, func(t *testing.T) {
			data := "version: 1\nserver:\n  url: \"" + tc.url + "\"\n  ca_fingerprint: " + testFingerprint + "\n"
			err := parseErr(t, data, "/state")
			expectCode(t, err, rejection.CodeConfigInvalid)
			if !strings.Contains(err.Error(), "server.url") {
				t.Errorf("error does not name server.url: %v", err)
			}
			if strings.Contains(err.Error(), "secretpass") {
				t.Errorf("error echoes credential value: %v", err)
			}
		})
	}
}

func TestCAFingerprintRules(t *testing.T) {
	invalid := []struct{ name, fp string }{
		{"uppercase", strings.ToUpper(testFingerprint)},
		{"colons", "01:23:45"},
		{"sha256 prefix", "sha256:" + testFingerprint},
		{"too short", testFingerprint[:63]},
		{"too long", testFingerprint + "a"},
		{"non hex", strings.Repeat("g", 64)},
		{"spaces inside", testFingerprint[:32] + " " + testFingerprint[33:]},
		{"empty", ""},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			data := "version: 1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: \"" + tc.fp + "\"\n"
			err := parseErr(t, data, "/state")
			expectCode(t, err, rejection.CodeConfigInvalid)
			if !strings.Contains(err.Error(), "server.ca_fingerprint") {
				t.Errorf("error does not name ca_fingerprint: %v", err)
			}
		})
	}
}

func TestProxyURLRules(t *testing.T) {
	valid := []string{
		"",
		"http://proxy.example.net:3128",
		"https://proxy.example.net:3128/",
		"http://127.0.0.1:8080",
	}
	for _, u := range valid {
		t.Run("valid "+u, func(t *testing.T) {
			data := validYAML() + "proxy_url: \"" + u + "\"\n"
			cfg := parseOK(t, data, "/state")
			if cfg.ProxyURL != u {
				t.Errorf("ProxyURL = %q, want %q", cfg.ProxyURL, u)
			}
		})
	}
	invalid := []struct{ name, url string }{
		{"ftp scheme", "ftp://proxy.example.net"},
		{"uppercase scheme", "HTTP://proxy.example.net"},
		{"credentials", "http://user:pass@proxy.example.net:3128"},
		{"userinfo only", "http://user@proxy.example.net"},
		{"query", "http://proxy.example.net:3128/?x=1"},
		{"fragment", "http://proxy.example.net:3128/#f"},
		{"path", "http://proxy.example.net:3128/tunnel"},
		{"no host", "http:///"},
		{"port zero", "http://proxy.example.net:0"},
		{"port too large", "http://proxy.example.net:65536"},
	}
	for _, tc := range invalid {
		t.Run("invalid "+tc.name, func(t *testing.T) {
			data := validYAML() + "proxy_url: \"" + tc.url + "\"\n"
			err := parseErr(t, data, "/state")
			expectCode(t, err, rejection.CodeConfigInvalid)
			if strings.Contains(err.Error(), "pass") && strings.Contains(tc.url, "pass") {
				// The word must never be echoed as the value;
				// generic messages contain no values at all.
				t.Errorf("error may echo proxy value: %v", err)
			}
		})
	}
}

func absRootPrefix() string {
	if runtime.GOOS == "windows" {
		return `C:\`
	}
	return "/"
}

func TestStateDirRules(t *testing.T) {
	temp := t.TempDir()
	t.Run("absolute valid", func(t *testing.T) {
		data := validYAML() + "paths:\n  state_dir: " + yamlSingleQuoted(temp) + "\n"
		cfg := parseOK(t, data, "/unused-default")
		if cfg.Paths.StateDir != filepath.Clean(temp) {
			t.Errorf("StateDir = %q, want %q", cfg.Paths.StateDir, filepath.Clean(temp))
		}
	})
	t.Run("empty means OS default injected", func(t *testing.T) {
		data := validYAML() + "paths:\n  state_dir: \"\"\n"
		cfg := parseOK(t, data, filepath.Join("injected", "default"))
		if cfg.Paths.StateDir != filepath.Join("injected", "default") {
			t.Errorf("StateDir = %q", cfg.Paths.StateDir)
		}
	})
	t.Run("dotdot resolved by cleaning", func(t *testing.T) {
		root := absRootPrefix()
		raw := root + "a" + string(filepath.Separator) + ".." + string(filepath.Separator) + "b"
		data := validYAML() + "paths:\n  state_dir: " + yamlSingleQuoted(raw) + "\n"
		cfg := parseOK(t, data, "/unused")
		want := filepath.Clean(raw)
		if cfg.Paths.StateDir != want {
			t.Errorf("StateDir = %q, want cleaned %q", cfg.Paths.StateDir, want)
			for _, part := range strings.Split(want, string(filepath.Separator)) {
				if part == ".." {
					t.Errorf("cleaned path still has .. component: %q", want)
				}
			}
		}
	})
	invalid := []struct{ name, value string }{
		{"relative", "relative/state"},
		{"dot relative", "./state"},
		{"parent relative", "../state"},
		{"nested relative with dotdot", "a/../../state"},
		{"too long", absRootPrefix() + strings.Repeat("a", 1024)},
	}
	for _, tc := range invalid {
		t.Run("invalid "+tc.name, func(t *testing.T) {
			data := validYAML() + "paths:\n  state_dir: " + yamlSingleQuoted(tc.value) + "\n"
			err := parseErr(t, data, "/state")
			expectCode(t, err, rejection.CodeConfigInvalid)
			if !strings.Contains(err.Error(), "paths.state_dir") {
				t.Errorf("error does not name paths.state_dir: %v", err)
			}
		})
	}
	t.Run("exactly 1024 valid", func(t *testing.T) {
		prefix := absRootPrefix()
		value := prefix + strings.Repeat("a", 1024-len(prefix))
		if len(value) != 1024 {
			t.Fatalf("test value length %d", len(value))
		}
		data := validYAML() + "paths:\n  state_dir: " + yamlSingleQuoted(value) + "\n"
		cfg := parseOK(t, data, "/unused")
		if cfg.Paths.StateDir != filepath.Clean(value) {
			t.Errorf("StateDir length %d mismatch", len(cfg.Paths.StateDir))
		}
	})
	t.Run("default resolver failure", func(t *testing.T) {
		_, err := parse([]byte(validYAML()), func() (string, error) {
			return "", os.ErrNotExist
		})
		if err == nil {
			t.Fatal("parse succeeded, want error")
		}
		expectCode(t, err, rejection.CodeConfigInvalid)
	})
	t.Run("default resolver failure ignored when explicit", func(t *testing.T) {
		data := validYAML() + "paths:\n  state_dir: " + yamlSingleQuoted(temp) + "\n"
		cfg, err := parse([]byte(data), func() (string, error) { return "", os.ErrNotExist })
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if cfg.Paths.StateDir != filepath.Clean(temp) {
			t.Errorf("StateDir = %q", cfg.Paths.StateDir)
		}
	})
}

func TestVersionRules(t *testing.T) {
	invalid := []struct{ name, doc string }{
		{"missing", "server:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"zero", "version: 0\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"two", "version: 2\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"negative", "version: -1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"string", "version: \"1\"\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"float", "version: 1.0\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"null", "version:\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			err := parseErr(t, tc.doc, "/state")
			expectCode(t, err, rejection.CodeConfigInvalid)
		})
	}
}

func TestRequiredServerFields(t *testing.T) {
	invalid := []string{
		"version: 1\n",
		"version: 1\nserver:\n  ca_fingerprint: " + testFingerprint + "\n",
		"version: 1\nserver:\n  url: https://sealrun.example.net\n",
		"version: 1\nserver: {}\n",
		"version: 1\nserver:\n",
		"version: 1\nserver: https://sealrun.example.net\n",
	}
	for i, doc := range invalid {
		t.Run(itoa(i), func(t *testing.T) {
			err := parseErr(t, doc, "/state")
			expectCode(t, err, rejection.CodeConfigInvalid)
		})
	}
}

func TestStrictnessRejections(t *testing.T) {
	invalid := []struct{ name, doc string }{
		{"unknown top insecure_skip_verify", validYAML() + "insecure_skip_verify: true\n"},
		{"unknown top catalogue_key", validYAML() + "catalogue_key: abc\n"},
		{"unknown top mode operate", validYAML() + "mode: operate\n"},
		{"unknown top agent.id", validYAML() + "agent:\n  id: auto\n"},
		{"unknown top catalog", validYAML() + "catalog:\n  url: https://example.net\n"},
		{"unknown top logging", validYAML() + "logging:\n  level: debug\n"},
		{"unknown top token", validYAML() + "token: abc\n"},
		{"unknown top identity", validYAML() + "identity:\n  certificate: x\n"},
		{"unknown server field", "version: 1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n  insecure_skip_verify: true\n"},
		{"unknown server catalogue_key", "version: 1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n  catalogue_key: abc\n"},
		{"unknown polling field", validYAML() + "polling:\n  mode: operate\n"},
		{"unknown paths field", validYAML() + "paths:\n  identity_dir: /elsewhere\n"},
		{"duplicate top key", validYAML() + "proxy_url: \"\"\nproxy_url: \"http://proxy.example.net\"\n"},
		{"duplicate server key", "version: 1\nserver:\n  url: https://a.example.net\n  url: https://b.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"duplicate polling key", validYAML() + "polling:\n  heartbeat_interval_seconds: 60\n  heartbeat_interval_seconds: 61\n"},
		{"duplicate paths key", validYAML() + "paths:\n  state_dir: /a\n  state_dir: /b\n"},
		{"anchor on version", "version: &v 1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"anchor on server mapping", "version: 1\nserver: &s\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"alias", "version: 1\nserver:\n  url: &u https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\nproxy_url: *u\n"},
		{"merge key", validYAML() + "polling:\n  <<: {heartbeat_interval_seconds: 60}\n"},
		{"explicit tag", "version: !!int 1\nserver:\n  url: https://sealrun.example.net\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"multiple documents", validYAML() + "---\nversion: 1\n"},
		{"top level sequence", "- version\n"},
		{"top level scalar", "hello\n"},
		{"top level null", "~\n"},
		{"empty document", ""},
		{"comments only", "# nothing here\n"},
		{"invalid syntax", "version: [\n"},
		{"polling string value", validYAML() + "polling:\n  heartbeat_interval_seconds: \"60\"\n"},
		{"polling float value", validYAML() + "polling:\n  heartbeat_interval_seconds: 60.0\n"},
		{"polling not mapping", validYAML() + "polling: 60\n"},
		{"paths not mapping", validYAML() + "paths: /var/lib/sealrun\n"},
		{"server url numeric", "version: 1\nserver:\n  url: 123\n  ca_fingerprint: " + testFingerprint + "\n"},
		{"huge polling integer", validYAML() + "polling:\n  heartbeat_interval_seconds: 99999999999999999999\n"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			err := parseErr(t, tc.doc, "/state")
			expectCode(t, err, rejection.CodeConfigInvalid)
		})
	}
	t.Run("BOM rejected", func(t *testing.T) {
		data := append([]byte{0xEF, 0xBB, 0xBF}, []byte(validYAML())...)
		_, err := parse(data, defaultStateOK("/state"))
		if err == nil {
			t.Fatal("parse succeeded, want error")
		}
		expectCode(t, err, rejection.CodeConfigInvalid)
	})
	t.Run("invalid UTF-8 rejected", func(t *testing.T) {
		data := append([]byte(validYAML()), 0xFF)
		_, err := parse(data, defaultStateOK("/state"))
		if err == nil {
			t.Fatal("parse succeeded, want error")
		}
		expectCode(t, err, rejection.CodeConfigInvalid)
	})
	t.Run("oversize bytes rejected", func(t *testing.T) {
		data := validYAML() + strings.Repeat("#", 70000) + "\n"
		_, err := parse([]byte(data), defaultStateOK("/state"))
		if err == nil {
			t.Fatal("parse succeeded, want error")
		}
		expectCode(t, err, rejection.CodeConfigInvalid)
	})
}

func TestLoadFileCases(t *testing.T) {
	dir := t.TempDir()
	t.Run("missing is config_missing and creates nothing", func(t *testing.T) {
		path := filepath.Join(dir, "missing.yaml")
		_, err := load(path, defaultStateOK("/state"))
		if err == nil {
			t.Fatal("load succeeded, want error")
		}
		expectCode(t, err, rejection.CodeConfigMissing)
		if _, serr := os.Stat(path); !os.IsNotExist(serr) {
			t.Errorf("load created the missing file (stat err %v)", serr)
		}
	})
	t.Run("missing parent is config_missing", func(t *testing.T) {
		_, err := load(filepath.Join(dir, "nope", "config.yaml"), defaultStateOK("/state"))
		expectCode(t, err, rejection.CodeConfigMissing)
	})
	t.Run("directory in place is config_invalid", func(t *testing.T) {
		_, err := load(dir, defaultStateOK("/state"))
		expectCode(t, err, rejection.CodeConfigInvalid)
	})
	t.Run("empty path is config_invalid", func(t *testing.T) {
		_, err := load("", defaultStateOK("/state"))
		expectCode(t, err, rejection.CodeConfigInvalid)
	})
	t.Run("valid file loads and is not rewritten", func(t *testing.T) {
		path := filepath.Join(dir, "config.yaml")
		content := validYAML() + "paths:\n  state_dir: " + yamlSingleQuoted(dir) + "\n"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if cfg.Paths.StateDir != filepath.Clean(dir) {
			t.Errorf("StateDir = %q", cfg.Paths.StateDir)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != content {
			t.Error("Load rewrote the config file")
		}
	})
	t.Run("oversize file is config_invalid", func(t *testing.T) {
		path := filepath.Join(dir, "big.yaml")
		big := validYAML() + strings.Repeat("#", 70000) + "\n"
		if err := os.WriteFile(path, []byte(big), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := load(path, defaultStateOK("/state"))
		expectCode(t, err, rejection.CodeConfigInvalid)
	})
	t.Run("exactly 64KiB file rejected only by content not size", func(t *testing.T) {
		// A valid document padded with a comment to exactly the
		// cap loads; one byte more is oversize.
		base := validYAML()
		padding := maxConfigBytes - len(base) - 2 // "#" + "\n"
		content := base + "#" + strings.Repeat("a", padding) + "\n"
		if len(content) != maxConfigBytes {
			t.Fatalf("test content %d bytes", len(content))
		}
		cfg, err := parse([]byte(content), defaultStateOK("/state"))
		if err != nil {
			t.Fatalf("parse at cap: %v", err)
		}
		if cfg.Version != 1 {
			t.Errorf("Version = %d", cfg.Version)
		}
		_, err = parse([]byte(content+"#"), defaultStateOK("/state"))
		expectCode(t, err, rejection.CodeConfigInvalid)
	})
	t.Run("symlink to regular file loads", func(t *testing.T) {
		target := filepath.Join(dir, "real.yaml")
		if err := os.WriteFile(target, []byte(validYAML()), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create symlink on this host: %v", err)
		}
		if _, err := load(link, defaultStateOK("/state")); err != nil {
			t.Fatalf("load via symlink: %v", err)
		}
	})
}

func TestEnvironmentVariablesIgnored(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://evil-proxy.example.net:3128")
	t.Setenv("HTTP_PROXY", "http://evil-proxy.example.net:3128")
	t.Setenv("https_proxy", "http://evil-proxy.example.net:3128")
	t.Setenv("http_proxy", "http://evil-proxy.example.net:3128")
	t.Setenv("NO_PROXY", "sealrun.example.net")
	t.Setenv("SEALRUN_SERVER_URL", "https://evil.example.net")
	t.Setenv("SEALRUN_STATE_DIR", "/evil/state")

	stateDir := t.TempDir()
	data := validYAML() + "paths:\n  state_dir: " + yamlSingleQuoted(stateDir) + "\n"
	cfg := parseOK(t, data, filepath.Join("injected", "default"))
	if cfg.ProxyURL != "" {
		t.Errorf("ProxyURL = %q, want empty despite proxy env", cfg.ProxyURL)
	}
	if cfg.Server.URL != "https://sealrun.example.net" {
		t.Errorf("Server.URL = %q, want configured value", cfg.Server.URL)
	}
	if cfg.Paths.StateDir != filepath.Clean(stateDir) {
		t.Errorf("Paths.StateDir = %q, want configured value", cfg.Paths.StateDir)
	}

	// With an explicit proxy_url the configured value wins too.
	data2 := validYAML() + "proxy_url: http://configured-proxy.example.net:3128\n"
	cfg2 := parseOK(t, data2, "/state")
	if cfg2.ProxyURL != "http://configured-proxy.example.net:3128" {
		t.Errorf("ProxyURL = %q, want configured value", cfg2.ProxyURL)
	}
}

func TestDefaultPathMatchesPaths(t *testing.T) {
	configDir, err := paths.DefaultConfigDir()
	got, derr := DefaultPath()
	if err != nil {
		if derr == nil {
			t.Fatalf("DefaultPath succeeded with %q, want error like DefaultConfigDir", got)
		}
		return
	}
	if derr != nil {
		t.Fatalf("DefaultPath: %v", derr)
	}
	want := filepath.Join(configDir, paths.ConfigFileName)
	if got != want {
		t.Errorf("DefaultPath = %q, want %q", got, want)
	}
}

func TestLoadEmptyStateUsesRealDefault(t *testing.T) {
	// The exported Load resolves an omitted state_dir through the
	// real paths default. This only computes the path string; it
	// touches no real directory.
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(validYAML()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	wantState, werr := paths.DefaultStateDir()
	if werr != nil {
		expectCode(t, err, rejection.CodeConfigInvalid)
		return
	}
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Paths.StateDir != wantState {
		t.Errorf("StateDir = %q, want OS default %q", cfg.Paths.StateDir, wantState)
	}
}
