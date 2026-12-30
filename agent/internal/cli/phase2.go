// Phase-2 CLI forms: config validate, identity init, identity
// show and enrol (see enrol.go for the enrolment form).
//
// The local forms perform no network I/O. Their stdout
// discipline mirrors v0.1: exactly one JSON object line
// and nothing else on stdout, stderr empty for outcomes, exit 0
// on success, exit 3 on a rejection (config or identity) and
// exit 2 on a usage error (stderr only). The private key never
// appears in any output, and proxy_url is never echoed —
// config validate reports only whether a proxy is configured.
package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/commands"
	"github.com/k9fr4n/sealrun/agent/internal/config"
	"github.com/k9fr4n/sealrun/agent/internal/enrol"
	"github.com/k9fr4n/sealrun/agent/internal/identity"
	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

// phase2Seams carries the injectable dependencies of the phase-2
// forms so tests exercise every resolution case against
// t.TempDir() roots on either CI operating system. Production
// wiring (realPhase2Seams) uses the real config and identity
// packages; there is no global state.
type phase2Seams struct {
	defaultConfigDir func() (string, error)
	defaultStateDir  func() (string, error)
	loadConfig       func(path string) (config.Config, error)
	ensureIdentity   func(stateDir string) (identity.Identity, bool, error)
	loadIdentity     func(stateDir string) (identity.Identity, error)
	// stdin is the token-stdin source for enrol. Production
	// wiring uses os.Stdin; tests inject a reader (the default
	// for a nil field is an empty reader, never the process
	// stdin, so tests cannot block on a terminal).
	stdin io.Reader
	// enrolRun runs one enrolment attempt. Production wiring
	// uses enrol.Run; the seam exists so CLI wiring is testable
	// without reaching into enrol internals.
	enrolRun func(opts enrol.Options) enrol.Result
	// serveRun runs the transport serve sequence. Production
	// wiring uses transport.Serve.
	serveRun serveRunner
	// serveSignals supplies the OS signal channel for serve.
	// Production wiring registers Interrupt/SIGTERM; tests
	// inject a channel they feed directly (the default for a
	// nil field is the real signal registration, which tests
	// never reach because they always inject).
	serveSignals signalSource
}

func (s phase2Seams) withDefaults() phase2Seams {
	if s.defaultConfigDir == nil {
		s.defaultConfigDir = paths.DefaultConfigDir
	}
	if s.defaultStateDir == nil {
		s.defaultStateDir = paths.DefaultStateDir
	}
	if s.loadConfig == nil {
		s.loadConfig = config.Load
	}
	if s.ensureIdentity == nil {
		s.ensureIdentity = identity.Ensure
	}
	if s.loadIdentity == nil {
		s.loadIdentity = identity.Load
	}
	if s.stdin == nil {
		s.stdin = strings.NewReader("")
	}
	if s.enrolRun == nil {
		s.enrolRun = defaultEnrolRun
	}
	if s.serveRun == nil {
		s.serveRun = defaultServeRun
	}
	if s.serveSignals == nil {
		s.serveSignals = realServeSignals
	}
	return s
}

func realPhase2Seams(defaultConfigDir, defaultStateDir func() (string, error)) phase2Seams {
	return phase2Seams{
		defaultConfigDir: defaultConfigDir,
		defaultStateDir:  defaultStateDir,
		loadConfig:       config.Load,
		ensureIdentity:   identity.Ensure,
		loadIdentity:     identity.Load,
		stdin:            os.Stdin,
		enrolRun:         defaultEnrolRun,
	}.withDefaults()
}

// defaultConfigFile resolves the default configuration file
// through the injected config-dir seam.
func (s phase2Seams) defaultConfigFile() (string, error) {
	dir, err := s.defaultConfigDir()
	if err != nil {
		return "", err
	}
	return paths.ConfigFile(dir), nil
}

func runFullWithPhase2(args []string, stdout, stderr io.Writer, goos, goarch string,
	defaultConfigDir, defaultStateDir func() (string, error),
	register func(*commands.Registry) error,
	seams phase2Seams) int {
	seams = seams.withDefaults()
	// Tests inject the config/state seams through seams; the
	// defaultConfigDir/defaultStateDir parameters remain the
	// v0.1 run seams. Keep them authoritative for run.
	seams.defaultConfigDir = defaultConfigDir
	if seams.defaultConfigDir == nil {
		seams.defaultConfigDir = paths.DefaultConfigDir
	}
	seams.defaultStateDir = defaultStateDir
	if seams.defaultStateDir == nil {
		seams.defaultStateDir = paths.DefaultStateDir
	}

	if len(args) == 0 {
		fmt.Fprint(stdout, usageText)
		return 0
	}

	switch args[0] {
	case "--help", "-h", "help":
		if len(args) > 1 {
			return unexpectedArgument(stderr, args[1])
		}
		fmt.Fprint(stdout, usageText)
		return 0
	case "--version", "-version", "version":
		if len(args) > 1 {
			return unexpectedArgument(stderr, args[1])
		}
		fmt.Fprintln(stdout, buildinfo.VersionLine(goos, goarch))
		return 0
	case "run":
		return runCommand(args[1:], stdout, stderr, goos, defaultConfigDir, defaultStateDir, register)
	case "config":
		return runConfigGroup(args[1:], stdout, stderr, seams)
	case "identity":
		return runIdentityGroup(args[1:], stdout, stderr, seams)
	case "enrol":
		return runEnrol(args[1:], stdout, stderr, seams, goos, goarch)
	case "serve":
		return runServe(args[1:], stdout, stderr, seams, register)
	case "audit":
		return runAuditGroup(args[1:], stdout, stderr, seams)
	case "update":
		return runUpdateGroup(args[1:], stdout, stderr, seams)
	default:
		fmt.Fprintf(stderr, "sealrun: unknown argument %q\n", args[0])
		fmt.Fprint(stderr, usageText)
		return 2
	}
}

// helpHandled mirrors the v0.1 run --help behaviour for the
// phase-2 groups: a sole --help/-h prints the usage text to
// stdout and exits 0 (reading and creating nothing); extra
// arguments after it are a usage error.
func helpHandled(rest []string, stdout, stderr io.Writer) (bool, int) {
	if len(rest) == 0 || (rest[0] != "--help" && rest[0] != "-h") {
		return false, 0
	}
	if len(rest) > 1 {
		return true, usageError(stderr, fmt.Sprintf("unexpected argument %q", rest[1]))
	}
	fmt.Fprint(stdout, usageText)
	return true, 0
}

func runConfigGroup(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	if len(rest) == 0 {
		return usageError(stderr, "config requires a subcommand")
	}
	if rest[0] != "validate" {
		return usageError(stderr, fmt.Sprintf("unknown argument %q", rest[0]))
	}
	return runConfigValidate(rest[1:], stdout, stderr, seams)
}

func runIdentityGroup(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	if len(rest) == 0 {
		return usageError(stderr, "identity requires a subcommand")
	}
	switch rest[0] {
	case "init":
		return runIdentityInit(rest[1:], stdout, stderr, seams)
	case "show":
		return runIdentityShow(rest[1:], stdout, stderr, seams)
	default:
		return usageError(stderr, fmt.Sprintf("unknown argument %q", rest[0]))
	}
}

// parsePhase2Flags parses --name value / --name=value flags with
// exactly the v0.1 run grammar semantics: unknown and duplicated
// flags and extra positional arguments are usage errors, flag
// values must be non-empty, and a separate value is consumed even
// when it starts with "-". Problem messages are built from flag
// names only, never from flag values. On a usage error it has
// already written to stderr and returns ok=false with exit 2.
func parsePhase2Flags(rest []string, allowed map[string]bool, stderr io.Writer) (map[string]string, bool, int) {
	values := make(map[string]string, len(allowed))
	seen := make(map[string]bool, len(allowed))
	for i := 0; i < len(rest); i++ {
		token := rest[i]
		if !strings.HasPrefix(token, "--") {
			if strings.HasPrefix(token, "-") {
				return nil, false, usageError(stderr, fmt.Sprintf("unknown flag %q", token))
			}
			return nil, false, usageError(stderr, fmt.Sprintf("extra positional argument %q", token))
		}
		nameValue := token[2:]
		name, value, hasEq := nameValue, "", false
		if idx := strings.Index(nameValue, "="); idx >= 0 {
			name, value, hasEq = nameValue[:idx], nameValue[idx+1:], true
		}
		display := "--" + name
		if !allowed[name] {
			return nil, false, usageError(stderr, fmt.Sprintf("unknown flag %q", display))
		}
		if seen[name] {
			return nil, false, usageError(stderr, fmt.Sprintf("duplicated flag %q", display))
		}
		seen[name] = true
		if hasEq {
			if value == "" {
				return nil, false, usageError(stderr, fmt.Sprintf("flag %q requires a non-empty value", display))
			}
			values[name] = value
			continue
		}
		if i+1 >= len(rest) || rest[i+1] == "" {
			return nil, false, usageError(stderr, fmt.Sprintf("flag %q requires a non-empty value", display))
		}
		values[name] = rest[i+1]
		i++
	}
	return values, true, 0
}

// Output shapes. Field order is the pinned JSON order; structs
// marshal in declaration order.

// configValidOutput is the pinned config validate success shape.
// ProxyURL itself is never echoed, only ProxyConfigured.
type configValidOutput struct {
	Status                   string `json:"status"`
	ServerURL                string `json:"server_url"`
	CAFingerprint            string `json:"ca_fingerprint"`
	ProxyConfigured          bool   `json:"proxy_configured"`
	StateDir                 string `json:"state_dir"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
	JobPollIntervalSeconds   int    `json:"job_poll_interval_seconds"`
}

type identityOutput struct {
	Status      string `json:"status"`
	MachineID   string `json:"machine_id"`
	Fingerprint string `json:"fingerprint"`
	IdentityDir string `json:"identity_dir"`
}

// rejectedOutput is the pinned rejection shape for every phase-2
// form: one JSON object on stdout, exit 3.
type rejectedOutput struct {
	Status string `json:"status"`
	Error  struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func printPhase2JSON(stdout io.Writer, v any) int {
	raw, err := json.Marshal(v)
	if err != nil {
		// Statically shaped outputs cannot fail to marshal; the
		// fallback keeps stdout to exactly one object line.
		fmt.Fprintf(stdout, "%s\n", `{"status":"rejected","error":{"code":"config_invalid","message":"config is invalid"}}`)
		return 3
	}
	fmt.Fprintf(stdout, "%s\n", raw)
	return 0
}

// printRejected emits the pinned rejected object and returns exit
// 3. A rejection.Error keeps its code and (secret-free) message;
// any other error collapses to the fallback code and message so
// no path, value or parser text can leak.
func printRejected(stdout io.Writer, err error, fallbackCode, fallbackMessage string) int {
	code := fallbackCode
	message := fallbackMessage
	var rej *rejection.Error
	if errors.As(err, &rej) && rej != nil {
		if rej.Code != "" {
			code = rej.Code
		}
		if rej.Message != "" {
			message = rej.Message
		}
	}
	var out rejectedOutput
	out.Status = "rejected"
	out.Error.Code = code
	out.Error.Message = message
	raw, merr := json.Marshal(out)
	if merr != nil {
		fmt.Fprintf(stdout, "%s\n", `{"status":"rejected","error":{"code":"config_invalid","message":"config is invalid"}}`)
		return 3
	}
	fmt.Fprintf(stdout, "%s\n", raw)
	return 3
}

func runConfigValidate(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parsePhase2Flags(rest, map[string]bool{"config": true}, stderr)
	if !ok {
		return code
	}
	configPath, explicit := values["config"]
	if !explicit {
		p, err := seams.defaultConfigFile()
		if err != nil {
			return printRejected(stdout, err, rejection.CodeConfigInvalid,
				"config is invalid: default config path cannot be determined")
		}
		configPath = p
	}
	cfg, err := seams.loadConfig(configPath)
	if err != nil {
		return printRejected(stdout, err, rejection.CodeConfigInvalid, "config is invalid")
	}
	return printPhase2JSON(stdout, configValidOutput{
		Status:                   "valid",
		ServerURL:                cfg.Server.URL,
		CAFingerprint:            cfg.Server.CAFingerprint,
		ProxyConfigured:          cfg.ProxyURL != "",
		StateDir:                 cfg.Paths.StateDir,
		HeartbeatIntervalSeconds: cfg.Polling.HeartbeatIntervalSeconds,
		JobPollIntervalSeconds:   cfg.Polling.JobPollIntervalSeconds,
	})
}

// resolveIdentityStateDir pins the state-dir resolution order
// reused by the enrolment issue: an explicit --state-dir flag
// wins, then the config paths.state_dir (carried in the loaded
// Config's effective Paths.StateDir), then the OS default. An
// explicitly named --config must load or the command fails and
// writes nothing; when the flag is present and no --config was
// named, the default config file is not consulted at all. When
// neither flag nor explicit config is present, a missing default
// config falls back to the OS default, while a present-but-invalid
// default config fails closed. --config never implies a state
// directory beside the config file.
func resolveIdentityStateDir(values map[string]string, stdout io.Writer, seams phase2Seams) (string, int, bool) {
	explicitConfig, hasExplicitConfig := values["config"]
	flagStateDir, hasFlagStateDir := values["state-dir"]

	var cfg *config.Config
	if hasExplicitConfig {
		loaded, err := seams.loadConfig(explicitConfig)
		if err != nil {
			return "", printRejected(stdout, err, rejection.CodeConfigInvalid, "config is invalid"), false
		}
		cfg = &loaded
	}
	if hasFlagStateDir {
		return flagStateDir, 0, true
	}
	if cfg != nil {
		return cfg.Paths.StateDir, 0, true
	}
	defaultPath, err := seams.defaultConfigFile()
	if err != nil {
		return "", printRejected(stdout, err, rejection.CodeConfigInvalid,
			"config is invalid: default config path cannot be determined"), false
	}
	loaded, err := seams.loadConfig(defaultPath)
	if err != nil {
		if rejection.CodeOf(err) == rejection.CodeConfigMissing {
			stateDir, derr := seams.defaultStateDir()
			if derr != nil || stateDir == "" {
				if derr == nil {
					derr = fmt.Errorf("state directory cannot be determined")
				}
				return "", printRejected(stdout, derr, rejection.CodeConfigInvalid,
					"config is invalid: state directory cannot be determined"), false
			}
			return stateDir, 0, true
		}
		return "", printRejected(stdout, err, rejection.CodeConfigInvalid, "config is invalid"), false
	}
	return loaded.Paths.StateDir, 0, true
}

var identityFlagSet = map[string]bool{"config": true, "state-dir": true}

func runIdentityInit(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parsePhase2Flags(rest, identityFlagSet, stderr)
	if !ok {
		return code
	}
	stateDir, exitCode, resolved := resolveIdentityStateDir(values, stdout, seams)
	if !resolved {
		return exitCode
	}
	id, created, err := seams.ensureIdentity(stateDir)
	if err != nil {
		return printRejected(stdout, err, rejection.CodeIdentityInvalid, "machine identity is invalid")
	}
	status := "exists"
	if created {
		status = "created"
	}
	return printPhase2JSON(stdout, identityOutput{
		Status:      status,
		MachineID:   id.MachineID,
		Fingerprint: id.Fingerprint,
		IdentityDir: identity.Dir(stateDir),
	})
}

func runIdentityShow(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parsePhase2Flags(rest, identityFlagSet, stderr)
	if !ok {
		return code
	}
	stateDir, exitCode, resolved := resolveIdentityStateDir(values, stdout, seams)
	if !resolved {
		return exitCode
	}
	id, err := seams.loadIdentity(stateDir)
	if err != nil {
		return printRejected(stdout, err, rejection.CodeIdentityInvalid, "machine identity is invalid")
	}
	return printPhase2JSON(stdout, identityOutput{
		Status:      "present",
		MachineID:   id.MachineID,
		Fingerprint: id.Fingerprint,
		IdentityDir: identity.Dir(stateDir),
	})
}
