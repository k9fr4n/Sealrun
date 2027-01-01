// Package config loads and strictly validates the agent
// configuration file: the local half of the phase-2 protocol
// specification's trust bootstrap.
//
// Loading is fail-closed and read-only. A missing file is
// config_missing; every other defect (unreadable or non-regular
// file, oversize file, invalid UTF-8 or BOM, YAML syntax or
// structure errors, unknown fields at any level, duplicate keys,
// anchors, aliases, merge keys, explicit tags, multiple documents,
// non-mapping top level, and every schema or bounds violation) is
// config_invalid. On any error Load returns the zero Config: there
// is no built-in default server, no partial configuration and no
// degraded mode. The configuration file is never auto-created,
// auto-repaired or rewritten by the agent.
//
// Strictness mirrors the v0.1 policy package: decoding uses only
// yaml.v3 (the sole external dependency), with a structural node
// pass plus a typed known-fields pass. Rejection messages name the
// offending field or rule but never echo a value, file content or
// raw parser error text.
//
// No configuration comes from environment variables, ever. In
// particular proxy_url unset means no proxy even when HTTPS_PROXY
// or HTTP_PROXY is set. The single exception is inherited from the
// paths package: on Windows the operating-system ProgramData
// location resolves the default configuration and state
// directories (an OS location, not user configuration).
//
// This package performs no network I/O: URLs are validated for
// form only, never resolved or contacted. It imports only paths,
// rejection and yaml.v3; it must not import identity, catalogue,
// policy, runner, commands or audit.
package config

import (
	"bytes"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
	"gopkg.in/yaml.v3"
)

// Config is a fully defaulted, validated agent configuration.
// Load returns it only when every field satisfies the pinned
// schema; callers never re-check bounds. Paths.StateDir is the
// effective state directory (the configured value, or the OS
// default resolved via paths), so downstream code has one source
// of truth. A failed Load returns the zero Config.
type Config struct {
	// Version is the configuration schema version; always 1 in a
	// successfully loaded Config.
	Version int
	// Server holds the required server location and trust anchor.
	Server Server
	// ProxyURL is "" when no proxy is configured. It comes only
	// from this file, never from the environment.
	ProxyURL string
	// Polling holds the timing configuration after per-field
	// defaults have been applied.
	Polling Polling
	// Update holds the signed-update local policy after defaults.
	Update Update
	// Paths holds the effective filesystem locations.
	Paths Paths
}

// UpdateModeManual and UpdateModeAuto are the two pinned local
// update policy modes. The server can never read or set the mode.
const (
	UpdateModeManual = "manual"
	UpdateModeAuto   = "auto"
)

// Update is the validated signed-update local policy. Mode is
// manual by default; a manifest with a higher build than
// PinnedBuild is staged and reported but never installed.
type Update struct {
	Mode                 string
	BaseURL              string
	PinnedBuild          int
	HealthWindowSeconds  int
	CheckIntervalSeconds int
}

// Server is the required server section of the configuration.
type Server struct {
	// URL is the https server base URL (no userinfo, query,
	// fragment or base path; the agent appends /v1/...).
	URL string
	// CAFingerprint is the administrator-provisioned SHA-256
	// fingerprint of the server CA root DER encoding, exactly 64
	// lowercase hex characters. It is the enrolment trust anchor:
	// no TOFU and no public-CA fallback.
	CAFingerprint string
}

// Polling holds validated polling and backoff intervals in
// seconds, after defaults have been applied to omitted fields.
type Polling struct {
	// HeartbeatIntervalSeconds (10..3600, default 60).
	HeartbeatIntervalSeconds int
	// JobPollIntervalSeconds (5..3600, default 30).
	JobPollIntervalSeconds int
	// CatalogueSyncIntervalSeconds (60..86400, default 300).
	CatalogueSyncIntervalSeconds int
	// RequestTimeoutSeconds (5..120, default 30).
	RequestTimeoutSeconds int
	// BackoffInitialSeconds (1..60, default 5).
	BackoffInitialSeconds int
	// BackoffMaxSeconds (effective backoff_initial..3600,
	// default 300).
	BackoffMaxSeconds int
}

// Paths holds effective filesystem locations. StateDir is always
// resolved: the configured paths.state_dir when non-empty,
// otherwise the OS default state directory.
type Paths struct {
	// StateDir is the effective state directory. Identity and
	// enrolment directories are always derived below it and are
	// deliberately not separately configurable.
	StateDir string
}

const (
	maxConfigBytes       = 65536 // 64 KiB, enforced before parsing
	maxURLLength         = 2048
	maxStateDirLength    = 1024
	defaultHeartbeat     = 60
	defaultJobPoll       = 30
	defaultCatalogue     = 300
	defaultTimeout       = 30
	defaultBackoffInit   = 5
	defaultBackoffMax    = 300
	defaultHealthWindow  = 600
	defaultCheckInterval = 3600
)

// Load reads, strictly validates and returns the configuration at
// path, applying the pinned defaults. It follows symlinks
// (configuration management legitimately symlinks config); the
// target must be a regular file of at most 64 KiB. A missing file
// (including a dangling symlink or a missing parent directory)
// fails with config_missing; an empty path, a non-regular file, an
// unreadable or oversize file and every content defect fail with
// config_invalid. Load creates nothing and rewrites nothing.
func Load(path string) (Config, error) {
	return load(path, paths.DefaultStateDir)
}

// load is Load with an injectable OS-default state directory
// resolver, so tests exercise the empty-state_dir resolution
// against injected roots on either CI operating system without
// touching real system paths.
func load(path string, defaultStateDir func() (string, error)) (Config, error) {
	if path == "" {
		return Config{}, configInvalid("path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Config{}, configMissing()
		}
		return Config{}, configInvalid("cannot stat config file")
	}
	// Stat follows symlinks, so a symlink to a regular file is
	// acceptable; a directory, device or FIFO is not.
	if info.IsDir() || !info.Mode().IsRegular() {
		return Config{}, configInvalid("config path is not a regular file")
	}
	if info.Size() > maxConfigBytes {
		return Config{}, configInvalid("file exceeds 65536 bytes")
	}
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return Config{}, configMissing()
		}
		return Config{}, configInvalid("cannot read config file")
	}
	defer func() { _ = file.Close() }()
	// Read at most one byte past the cap so the size limit holds
	// even if the file grows between stat and read.
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return Config{}, configInvalid("cannot read config file")
	}
	if len(data) > maxConfigBytes {
		return Config{}, configInvalid("file exceeds 65536 bytes")
	}
	return parse(data, defaultStateDir)
}

// DefaultPath returns the default configuration file path:
// paths.DefaultConfigDir plus config.yaml. It fails closed (a
// plain error from paths) on unsupported operating systems or,
// on Windows, when ProgramData is unset or not absolute; it never
// guesses a path and reads nothing.
func DefaultPath() (string, error) {
	configDir, err := paths.DefaultConfigDir()
	if err != nil {
		return "", err
	}
	return paths.ConfigFile(configDir), nil
}

// parse strictly validates config bytes and returns the defaulted
// configuration. It applies the same size, UTF-8, BOM and schema
// rules as Load. Internal tests use it through load; it is not
// exported because file loading is the pinned API.
func parse(data []byte, defaultStateDir func() (string, error)) (Config, error) {
	if len(data) > maxConfigBytes {
		return Config{}, configInvalid("file exceeds 65536 bytes")
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return Config{}, configInvalid("UTF-8 BOM is not allowed")
	}
	if !utf8.Valid(data) {
		return Config{}, configInvalid("invalid UTF-8")
	}
	copied := append([]byte(nil), data...)
	if err := structuralPass(copied); err != nil {
		return Config{}, err
	}
	raw, err := typedPass(copied)
	if err != nil {
		return Config{}, err
	}
	return validate(raw, defaultStateDir)
}

func configMissing() error {
	return rejection.New(rejection.CodeConfigMissing, "config file is missing")
}

// configInvalid builds a config_invalid rejection whose message
// names the field or rule but never the offending value, file
// content or raw parser error text.
func configInvalid(rule string) error {
	return rejection.New(rejection.CodeConfigInvalid, "config is invalid: %s", rule)
}

type rawServer struct {
	URL           *string `yaml:"url"`
	CAFingerprint *string `yaml:"ca_fingerprint"`
}

type rawPolling struct {
	HeartbeatIntervalSeconds     *int `yaml:"heartbeat_interval_seconds"`
	JobPollIntervalSeconds       *int `yaml:"job_poll_interval_seconds"`
	CatalogueSyncIntervalSeconds *int `yaml:"catalogue_sync_interval_seconds"`
	RequestTimeoutSeconds        *int `yaml:"request_timeout_seconds"`
	BackoffInitialSeconds        *int `yaml:"backoff_initial_seconds"`
	BackoffMaxSeconds            *int `yaml:"backoff_max_seconds"`
}

type rawPaths struct {
	StateDir *string `yaml:"state_dir"`
}

type rawUpdate struct {
	Mode                 *string `yaml:"mode"`
	BaseURL              *string `yaml:"base_url"`
	PinnedBuild          *int    `yaml:"pinned_build"`
	HealthWindowSeconds  *int    `yaml:"health_window_seconds"`
	CheckIntervalSeconds *int    `yaml:"check_interval_seconds"`
}

type rawConfig struct {
	Version  *int        `yaml:"version"`
	Server   *rawServer  `yaml:"server"`
	ProxyURL *string     `yaml:"proxy_url"`
	Polling  *rawPolling `yaml:"polling"`
	Update   *rawUpdate  `yaml:"update"`
	Paths    *rawPaths   `yaml:"paths"`
}

// structuralPass decodes the bytes into a YAML node tree and
// rejects every structural defect the typed decoder cannot
// reliably reject: syntax via the parser, empty or multiple
// documents, a non-mapping root, anchors, aliases, merge keys,
// explicit tags, non-string or complex mapping keys, duplicate
// keys, unknown fields at every pinned level, and field values
// whose YAML tag or spelling is not the pinned decimal-integer or
// string form (which also rejects explicit nulls, quoted numbers,
// floats, booleans and unit suffixes). This mirrors the v0.1
// policy structural pass with the config schema substituted.
func structuralPass(data []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if err == io.EOF {
			return configInvalid("empty document")
		}
		return configInvalid("invalid YAML syntax")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != nil && err != io.EOF {
		return configInvalid("invalid YAML syntax")
	} else if err == nil {
		return configInvalid("multiple documents are not allowed")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return configInvalid("top level must be a mapping")
	}
	root := doc.Content[0]
	if err := walkNodes(root); err != nil {
		return err
	}
	if root.Kind != yaml.MappingNode || root.Tag != "!!map" {
		return configInvalid("top level must be a mapping")
	}
	for i := 0; i < len(root.Content); i += 2 {
		key := root.Content[i].Value
		value := root.Content[i+1]
		switch key {
		case "version":
			if err := checkDecimalInt(value, "version must be a decimal integer"); err != nil {
				return err
			}
		case "server":
			if err := checkServer(value); err != nil {
				return err
			}
		case "proxy_url":
			if err := checkString(value, "proxy_url must be a string"); err != nil {
				return err
			}
		case "polling":
			if err := checkPolling(value); err != nil {
				return err
			}
		case "update":
			if err := checkUpdate(value); err != nil {
				return err
			}
		case "paths":
			if err := checkPaths(value); err != nil {
				return err
			}
		default:
			return configInvalid("unknown field")
		}
	}
	return nil
}

// walkNodes rejects anchors, aliases, explicit tags, merge keys,
// non-string or complex mapping keys and duplicate mapping keys
// anywhere in the tree.
func walkNodes(node *yaml.Node) error {
	if node == nil {
		return nil
	}
	if node.Anchor != "" {
		return configInvalid("anchor is not allowed")
	}
	if node.Kind == yaml.AliasNode || node.Alias != nil {
		return configInvalid("alias is not allowed")
	}
	if node.Style&yaml.TaggedStyle != 0 {
		return configInvalid("explicit tag is not allowed")
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			value := node.Content[i+1]
			if key.Tag == "!!merge" {
				return configInvalid("merge key is not allowed")
			}
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return configInvalid("mapping key must be a string")
			}
			if err := walkNodes(key); err != nil {
				return err
			}
			if _, dup := seen[key.Value]; dup {
				return configInvalid("duplicate key")
			}
			seen[key.Value] = struct{}{}
			if err := walkNodes(value); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			if err := walkNodes(child); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		// Leaf: anchor, alias and tag checks above suffice.
	default:
		return configInvalid("invalid YAML structure")
	}
	return nil
}

func checkDecimalInt(node *yaml.Node, rule string) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!int" || !isDecimalInteger(node.Value) {
		return configInvalid(rule)
	}
	return nil
}

func checkString(node *yaml.Node, rule string) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return configInvalid(rule)
	}
	return nil
}

func checkServer(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return configInvalid("server must be a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		value := node.Content[i+1]
		switch key {
		case "url":
			if err := checkString(value, "server.url must be a string"); err != nil {
				return err
			}
		case "ca_fingerprint":
			if err := checkString(value, "server.ca_fingerprint must be a string"); err != nil {
				return err
			}
		default:
			return configInvalid("unknown field")
		}
	}
	return nil
}

func checkPolling(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return configInvalid("polling must be a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		value := node.Content[i+1]
		switch key {
		case "heartbeat_interval_seconds", "job_poll_interval_seconds",
			"catalogue_sync_interval_seconds", "request_timeout_seconds",
			"backoff_initial_seconds", "backoff_max_seconds":
			if err := checkDecimalInt(value, "polling."+key+" must be a decimal integer"); err != nil {
				return err
			}
		default:
			return configInvalid("unknown field")
		}
	}
	return nil
}

func checkUpdate(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return configInvalid("update must be a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		value := node.Content[i+1]
		switch key {
		case "mode", "base_url":
			if err := checkString(value, "update."+key+" must be a string"); err != nil {
				return err
			}
		case "pinned_build", "health_window_seconds", "check_interval_seconds":
			if err := checkDecimalInt(value, "update."+key+" must be a decimal integer"); err != nil {
				return err
			}
		default:
			return configInvalid("unknown field")
		}
	}
	return nil
}

func checkPaths(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return configInvalid("paths must be a mapping")
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i].Value
		value := node.Content[i+1]
		switch key {
		case "state_dir":
			if err := checkString(value, "paths.state_dir must be a string"); err != nil {
				return err
			}
		default:
			return configInvalid("unknown field")
		}
	}
	return nil
}

// isDecimalInteger reports whether s matches ^-?(0|[1-9][0-9]*)$:
// decimal integers only, no hex, octal, signs other than a leading
// minus, underscores, fractions or unit suffixes.
func isDecimalInteger(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	if s[i] == '0' {
		return len(s) == i+1
	}
	if s[i] < '1' || s[i] > '9' {
		return false
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// typedPass decodes the same bytes with strict known-fields
// decoding into pointer fields (so presence vs absence is
// observable) and confirms there is no second document.
func typedPass(data []byte) (*rawConfig, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var raw rawConfig
	if err := dec.Decode(&raw); err != nil {
		if err == io.EOF {
			return nil, configInvalid("empty document")
		}
		return nil, configInvalid("invalid YAML syntax")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, configInvalid("multiple documents are not allowed")
		}
		return nil, configInvalid("invalid YAML syntax")
	}
	return &raw, nil
}

// validate applies required-field, URL, fingerprint, bounds and
// state-directory rules to the typed decoding, then defaults.
func validate(raw *rawConfig, defaultStateDir func() (string, error)) (Config, error) {
	if raw.Version == nil {
		return Config{}, configInvalid("version is required")
	}
	if *raw.Version != 1 {
		return Config{}, configInvalid("version must be 1")
	}
	if raw.Server == nil {
		return Config{}, configInvalid("server is required")
	}
	if raw.Server.URL == nil {
		return Config{}, configInvalid("server.url is required")
	}
	if raw.Server.CAFingerprint == nil {
		return Config{}, configInvalid("server.ca_fingerprint is required")
	}
	serverURL := *raw.Server.URL
	if !validURL(serverURL, "https") {
		return Config{}, configInvalid("server.url is invalid")
	}
	fingerprint := *raw.Server.CAFingerprint
	if !isLowerHex64(fingerprint) {
		return Config{}, configInvalid("server.ca_fingerprint must be 64 lowercase hex characters")
	}

	proxyURL := ""
	if raw.ProxyURL != nil {
		proxyURL = *raw.ProxyURL
		if proxyURL != "" && !validURL(proxyURL, "http", "https") {
			return Config{}, configInvalid("proxy_url is invalid")
		}
	}

	polling := Polling{
		HeartbeatIntervalSeconds:     defaultHeartbeat,
		JobPollIntervalSeconds:       defaultJobPoll,
		CatalogueSyncIntervalSeconds: defaultCatalogue,
		RequestTimeoutSeconds:        defaultTimeout,
		BackoffInitialSeconds:        defaultBackoffInit,
		BackoffMaxSeconds:            defaultBackoffMax,
	}
	if raw.Polling != nil {
		if err := applyPolling(raw.Polling, &polling); err != nil {
			return Config{}, err
		}
	}
	if polling.BackoffMaxSeconds < polling.BackoffInitialSeconds {
		return Config{}, configInvalid("polling.backoff_max_seconds must be at least polling.backoff_initial_seconds")
	}

	update := Update{
		Mode:                 UpdateModeManual,
		HealthWindowSeconds:  defaultHealthWindow,
		CheckIntervalSeconds: defaultCheckInterval,
	}
	if raw.Update != nil {
		if err := applyUpdate(raw.Update, &update); err != nil {
			return Config{}, err
		}
	}

	stateDir := ""
	configured := ""
	if raw.Paths != nil && raw.Paths.StateDir != nil {
		configured = *raw.Paths.StateDir
	}
	if configured != "" {
		cleaned, ok := validStateDir(configured)
		if !ok {
			return Config{}, configInvalid("paths.state_dir is invalid")
		}
		stateDir = cleaned
	} else {
		resolve := defaultStateDir
		if resolve == nil {
			resolve = paths.DefaultStateDir
		}
		resolved, err := resolve()
		if err != nil || resolved == "" {
			return Config{}, configInvalid("paths.state_dir default cannot be determined")
		}
		stateDir = resolved
	}

	return Config{
		Version: 1,
		Server: Server{
			URL:           serverURL,
			CAFingerprint: fingerprint,
		},
		ProxyURL: proxyURL,
		Polling:  polling,
		Update:   update,
		Paths:    Paths{StateDir: stateDir},
	}, nil
}

func applyUpdate(raw *rawUpdate, update *Update) error {
	if raw.Mode != nil {
		v := *raw.Mode
		if v != UpdateModeManual && v != UpdateModeAuto {
			return configInvalid("update.mode must be manual or auto")
		}
		update.Mode = v
	}
	if raw.BaseURL != nil {
		v := *raw.BaseURL
		if v != "" && !updateverify.ValidBaseURL(v) {
			return configInvalid("update.base_url is invalid")
		}
		update.BaseURL = v
	}
	if raw.PinnedBuild != nil {
		v := *raw.PinnedBuild
		if v < 0 || v > 999999999 {
			return configInvalid("update.pinned_build is outside 0..999999999")
		}
		update.PinnedBuild = v
	}
	if raw.HealthWindowSeconds != nil {
		v := *raw.HealthWindowSeconds
		if v < 180 || v > 3600 {
			return configInvalid("update.health_window_seconds is outside 180..3600")
		}
		update.HealthWindowSeconds = v
	}
	if raw.CheckIntervalSeconds != nil {
		v := *raw.CheckIntervalSeconds
		if v < 300 || v > 86400 {
			return configInvalid("update.check_interval_seconds is outside 300..86400")
		}
		update.CheckIntervalSeconds = v
	}
	return nil
}

func applyPolling(raw *rawPolling, polling *Polling) error {
	if raw.HeartbeatIntervalSeconds != nil {
		v := *raw.HeartbeatIntervalSeconds
		if v < 10 || v > 3600 {
			return configInvalid("polling.heartbeat_interval_seconds is outside 10..3600")
		}
		polling.HeartbeatIntervalSeconds = v
	}
	if raw.JobPollIntervalSeconds != nil {
		v := *raw.JobPollIntervalSeconds
		if v < 5 || v > 3600 {
			return configInvalid("polling.job_poll_interval_seconds is outside 5..3600")
		}
		polling.JobPollIntervalSeconds = v
	}
	if raw.CatalogueSyncIntervalSeconds != nil {
		v := *raw.CatalogueSyncIntervalSeconds
		if v < 60 || v > 86400 {
			return configInvalid("polling.catalogue_sync_interval_seconds is outside 60..86400")
		}
		polling.CatalogueSyncIntervalSeconds = v
	}
	if raw.RequestTimeoutSeconds != nil {
		v := *raw.RequestTimeoutSeconds
		if v < 5 || v > 120 {
			return configInvalid("polling.request_timeout_seconds is outside 5..120")
		}
		polling.RequestTimeoutSeconds = v
	}
	if raw.BackoffInitialSeconds != nil {
		v := *raw.BackoffInitialSeconds
		if v < 1 || v > 60 {
			return configInvalid("polling.backoff_initial_seconds is outside 1..60")
		}
		polling.BackoffInitialSeconds = v
	}
	if raw.BackoffMaxSeconds != nil {
		v := *raw.BackoffMaxSeconds
		if v < 1 || v > 3600 {
			return configInvalid("polling.backoff_max_seconds is outside 1..3600")
		}
		polling.BackoffMaxSeconds = v
	}
	return nil
}

// validURL reports whether s is an absolute URL with exactly one
// of the given schemes (lowercase, followed by "://"), a non-empty
// host, no userinfo, no query, no fragment, and a path that is
// empty or exactly "/". A port, when present, must be 1..65535.
// The length limit is 1..2048. No DNS resolution happens.
func validURL(s string, schemes ...string) bool {
	if len(s) < 1 || len(s) > maxURLLength {
		return false
	}
	schemeOK := false
	for _, scheme := range schemes {
		if strings.HasPrefix(s, scheme+"://") {
			schemeOK = true
			break
		}
	}
	if !schemeOK {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return false
		}
	}
	// Any query or fragment marker — even an empty one at the
	// end — is a query/fragment presence and is rejected.
	if strings.ContainsAny(s, "?#") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u == nil {
		return false
	}
	if u.Opaque != "" || u.User != nil {
		return false
	}
	if u.Host == "" || u.Hostname() == "" {
		return false
	}
	if u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	if u.RawPath != "" || u.EscapedPath() != u.Path {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// isLowerHex64 reports whether s is exactly 64 lowercase hex
// characters: the single canonical SHA-256 fingerprint form.
func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// validStateDir validates a configured paths.state_dir and
// returns its cleaned form. The configured value must be an
// absolute path per the running OS rules, at most 1024 characters,
// with no ".." component after filepath.Clean. Relative paths are
// invalid and are never resolved against the working directory.
func validStateDir(s string) (string, bool) {
	if len(s) > maxStateDirLength {
		return "", false
	}
	if !filepath.IsAbs(s) {
		return "", false
	}
	cleaned := filepath.Clean(s)
	for _, part := range strings.Split(cleaned, string(filepath.Separator)) {
		if part == ".." {
			return "", false
		}
	}
	return cleaned, true
}
