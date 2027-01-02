// Package cli implements the sealrun command-line interface.
//
// Help and version forms read no files, no environment variables and no
// stdin, and write no files. The run form reads the trust directory, the
// signed catalogue and the local policy, and writes only the
// anti-rollback state file and the audit log (via the runner). The CLI
// contains no audit logic: it passes the resolved audit path and its
// explicitness through to the runner.
//
// The phase-2 local forms are local only: config validate reads
// only the configuration file, identity init additionally writes
// the machine identity files under the resolved state directory,
// and identity show reads only the identity. The enrol form (in
// enrol.go) is the one network behaviour: a single foreground
// POST /v1/enrol over fingerprint-pinned TLS, with the token read
// only from --token-file or --token-stdin. No form reads
// configuration from the environment.
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/certificatesinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/logsquery"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/networkinterfaces"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/processlist"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/processterminate"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/securityposture"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/serviceinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/servicerestart"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/servicestart"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/servicestop"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/sessionlist"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/softwareinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/storagevolumes"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systeminfo"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systemreboot"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systemrebootcancel"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systemresources"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatesinstall"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatespending"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/runner"
)

const usageText = `Usage: sealrun [--help|--version]
       sealrun run <command-id> [--catalogue PATH] [--trust-dir PATH] [--policy PATH] [--state-dir PATH] [--audit-log PATH] [--params JSON]
       sealrun config validate [--config PATH]
       sealrun identity init [--config PATH] [--state-dir PATH]
       sealrun identity show [--config PATH] [--state-dir PATH]
       sealrun enrol (--token-file PATH | --token-stdin) [--config PATH] [--state-dir PATH] [--force-reenrol]
       sealrun serve [--config PATH]
       sealrun audit verify [--audit-log PATH] [--state-dir PATH] [--bundle PATH] [--expect-head SEQ:HASH] [--public-key PATH]... [--json]
       sealrun audit export --output PATH [--audit-log PATH] [--state-dir PATH]
       sealrun update check [--config PATH]
       sealrun update status [--config PATH]
       sealrun update export-revocation-mirror --output PATH [--config PATH]

Sealrun agent — standalone v0.1 development build

Options:
  --help     Show this help text
  --version  Show version information

Run:
  sealrun run <command-id> [--catalogue PATH] [--trust-dir PATH] [--policy PATH] [--state-dir PATH] [--audit-log PATH] [--params JSON]
  Execute one command from the signed catalogue. Execution requires a
  signed catalogue, a trust directory and a local policy (fail-closed).
  --audit-log defaults to <state-dir>/audit.log.
  For run, system.info is the only command in this build.

Configuration and machine identity (local only):
  sealrun config validate [--config PATH]
  Validate the agent configuration and print a one-line JSON summary.
  --config defaults to the OS default configuration file. Creates nothing.
  sealrun identity init [--config PATH] [--state-dir PATH]
  sealrun identity show [--config PATH] [--state-dir PATH]
  Create the machine identity if absent (init) or print its public
  summary (show). State directory resolution: --state-dir first, then
  config paths.state_dir, then the OS default. An explicitly named
  --config file must load or the command fails. The private key is
  never printed.

Enrolment (foreground, one attempt; the token is single-use):
  sealrun enrol (--token-file PATH | --token-stdin) [--config PATH] [--state-dir PATH] [--force-reenrol]
  Enrol this machine with the server over fingerprint-pinned TLS and
  store the enrolment artefacts under <state>/enrolment/. Exactly one
  token source is required: --token-file or --token-stdin. There is
  deliberately no --token VALUE flag and no environment token source:
  the token is read only from the file or stdin, is sent once in the
  Authorization header, and is never logged or stored. State
  directory resolution is as for identity above. Without
  --force-reenrol an already-enrolled machine is refused;
  --force-reenrol re-enrols reusing the same machine identity.
  After enrolment the process exits (renewal is re-enrolment);
  heartbeating is the serve form below.

Serve (foreground; heartbeat, catalogue sync and job execution):
  sealrun serve [--config PATH]
  Run in the foreground, heartbeat over mTLS, keep the signed
  catalogue current by synchronising GET /v1/catalogue, poll
  GET /v1/jobs, and execute verified jobs through the local
  trust pipeline exactly once each (persistent job state and
  anti-replay under <state>/jobs/; see docs/job-state.md).
  Results are stored durably but not yet transmitted.
  --config is the only flag and defaults to the OS default
  configuration file. Startup is fail-closed (config,
  identity/enrolment, audit log, job state, single-instance
  lock) with exit 3 (exit 1 for a live lock owner) and no
  network activity on refusal. Crash recovery completes before
  the first heartbeat or poll. A usable local catalogue is
  loaded first; the first heartbeat and the first catalogue
  sync run immediately. Serve has no inbound listener of any
  kind, and nothing is installed: a service manager (or an
  operator terminal) runs the process. SIGINT/SIGTERM shut it
  down cleanly (exit 0). Stdout stays empty; lifecycle lines go
  to stderr.

Signed update (local administrator actions only; never server-triggered):
  sealrun update check [--config PATH]
  One foreground check: fetch and verify the signed update manifest,
  stage it, and install only under local policy (manual approval file
  or auto mode). JSON outcome on stdout; exit 0 committed/held/staged/
  no-update, 3 rejection, 1 transport failure, 2 usage.
  sealrun update status [--config PATH]
  Print the local update state (builds, phase, last outcome). Read-only.
  sealrun update export-revocation-mirror --output PATH [--config PATH]
  Write the helper update-revocation mirror file for the administrator
  ceremony; refuses to overwrite an existing output.

Audit log verification and export (local only, read-only verify):
  sealrun audit verify [--audit-log PATH] [--state-dir PATH] [--bundle PATH] [--expect-head SEQ:HASH] [--public-key PATH]... [--json]
  Verify the audit hash chain (retained set or export bundle)
  with streaming checks and exact output/exit codes (0 valid,
  3 chain invalid, 2 usage, 1 internal I/O). Verification
  creates and modifies nothing.
  sealrun audit export --output PATH [--audit-log PATH] [--state-dir PATH]
  Verify, then write a signed export bundle (manifest, retained
  files, checkpoint public keys) atomically; refuses an
  invalid chain or an existing output path, writing nothing.
`

// RunFlagNames are the only flags accepted by the run grammar.
var runFlags = map[string]bool{
	"catalogue": true,
	"trust-dir": true,
	"policy":    true,
	"state-dir": true,
	"audit-log": true,
	"params":    true,
}

// Run executes the CLI with args (excluding the program name), writing to
// stdout and stderr, and returns the process exit code: 0 on success or
// help/version, 1 on execution failure, 2 on a usage error and 3 on a
// trust/policy/parameter rejection.
func Run(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr, runtime.GOOS, runtime.GOARCH)
}

func run(args []string, stdout, stderr io.Writer, goos, goarch string) int {
	return runFull(args, stdout, stderr, goos, goarch,
		paths.DefaultConfigDir, paths.DefaultStateDir, registerCommands)
}

// registerCommands wires the implemented commands explicitly. No init()
// self-registration, blank imports, reflection or plugin loading.
// service.restart's entry is inert in the agent process (its
// Execute always fails closed); sensitive dispatch goes only
// through the step-21 executor in managed serve wiring.
// identityFingerprintProvider resolves the SHA-256 hex
// fingerprint of the active machine identity certificate
// (DER body) for the certificates command's exclusion.
// ActiveCertificate never returns a nil certificate with
// a nil error; anything else is fail-closed by the caller.
func identityFingerprintProvider(stateDir string) func() (string, error) {
	return func() (string, error) {
		cert, _, err := identity.ActiveCertificate(stateDir)
		if err != nil {
			return "", err
		}
		if cert == nil {
			return "", errors.New("active identity certificate is missing")
		}
		sum := sha256.Sum256(cert.Raw)
		return hex.EncodeToString(sum[:]), nil
	}
}

// registerFunc wires the compiled commands into reg for
// the given state directory (the certificates command
// resolves the machine identity certificate from it).
type registerFunc func(stateDir string, reg *commands.Registry) error

func registerCommands(stateDir string, reg *commands.Registry) error {
	if err := reg.Register(systeminfo.New()); err != nil {
		return err
	}
	if err := reg.Register(systemresources.New()); err != nil {
		return err
	}
	if err := reg.Register(storagevolumes.New()); err != nil {
		return err
	}
	if err := reg.Register(networkinterfaces.New()); err != nil {
		return err
	}
	// service.list and service.status share one backend
	// instance (and its serialising mutex).
	inventory := serviceinventory.New()
	if err := reg.Register(inventory.ListCommand()); err != nil {
		return err
	}
	if err := reg.Register(inventory.StatusCommand()); err != nil {
		return err
	}
	if err := reg.Register(processlist.New()); err != nil {
		return err
	}
	if err := reg.Register(softwareinventory.New()); err != nil {
		return err
	}
	if err := reg.Register(updatespending.New()); err != nil {
		return err
	}
	if err := reg.Register(securityposture.New()); err != nil {
		return err
	}
	if err := reg.Register(certificatesinventory.New(identityFingerprintProvider(stateDir))); err != nil {
		return err
	}
	if err := reg.Register(sessionlist.New()); err != nil {
		return err
	}
	if err := reg.Register(logsquery.New()); err != nil {
		return err
	}
	if err := reg.Register(servicestart.New()); err != nil {
		return err
	}
	if err := reg.Register(servicestop.New()); err != nil {
		return err
	}
	if err := reg.Register(systemreboot.New()); err != nil {
		return err
	}
	if err := reg.Register(systemrebootcancel.New()); err != nil {
		return err
	}
	if err := reg.Register(processterminate.New()); err != nil {
		return err
	}
	if err := reg.Register(updatesinstall.New()); err != nil {
		return err
	}
	return reg.Register(servicerestart.New())
}

func runFull(args []string, stdout, stderr io.Writer, goos, goarch string,
	defaultConfigDir, defaultStateDir func() (string, error),
	register registerFunc) int {
	return runFullWithPhase2(args, stdout, stderr, goos, goarch,
		defaultConfigDir, defaultStateDir, register,
		realPhase2Seams(defaultConfigDir, defaultStateDir))
}

func unexpectedArgument(stderr io.Writer, arg string) int {
	fmt.Fprintf(stderr, "sealrun: unexpected argument %q\n", arg)
	fmt.Fprint(stderr, usageText)
	return 2
}

// usageError reports a grammar problem in #2 style: "sealrun: <problem>"
// followed by the usage text, on stderr, exit 2, nothing on stdout.
// Problems are built from flag names only, never from flag values.
func usageError(stderr io.Writer, problem string) int {
	fmt.Fprintf(stderr, "sealrun: %s\n", problem)
	fmt.Fprint(stderr, usageText)
	return 2
}

// flagName returns the "--name" display form of a flag token (the part
// before any "=", so a value is never echoed).
func flagName(token string) string {
	name := strings.TrimPrefix(token, "--")
	if idx := strings.Index(name, "="); idx >= 0 {
		name = name[:idx]
	}
	return "--" + name
}

func runCommand(rest []string, stdout, stderr io.Writer, goos string,
	defaultConfigDir, defaultStateDir func() (string, error),
	register registerFunc) int {
	if len(rest) == 0 {
		return usageError(stderr, "run requires a command ID")
	}
	if rest[0] == "--help" || rest[0] == "-h" {
		if len(rest) > 1 {
			return usageError(stderr, fmt.Sprintf("unexpected argument %q", rest[1]))
		}
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if strings.HasPrefix(rest[0], "-") {
		return usageError(stderr, fmt.Sprintf("flag before command ID %q", flagName(rest[0])))
	}
	commandID := rest[0]

	values := make(map[string]string, len(runFlags))
	seen := make(map[string]bool, len(runFlags))
	for i := 1; i < len(rest); i++ {
		token := rest[i]
		if !strings.HasPrefix(token, "--") {
			if strings.HasPrefix(token, "-") {
				return usageError(stderr, fmt.Sprintf("unknown flag %q", token))
			}
			return usageError(stderr, fmt.Sprintf("extra positional argument %q", token))
		}
		nameValue := token[2:]
		name, value, hasEq := nameValue, "", false
		if idx := strings.Index(nameValue, "="); idx >= 0 {
			name, value, hasEq = nameValue[:idx], nameValue[idx+1:], true
		}
		display := "--" + name
		if !runFlags[name] {
			return usageError(stderr, fmt.Sprintf("unknown flag %q", display))
		}
		if seen[name] {
			return usageError(stderr, fmt.Sprintf("duplicated flag %q", display))
		}
		seen[name] = true
		if hasEq {
			if value == "" {
				return usageError(stderr, fmt.Sprintf("flag %q requires a non-empty value", display))
			}
			values[name] = value
			continue
		}
		if i+1 >= len(rest) || rest[i+1] == "" {
			return usageError(stderr, fmt.Sprintf("flag %q requires a non-empty value", display))
		}
		// The next argument is consumed as the value even if it starts
		// with "-" (so --params -1 is a parameter value, not a usage
		// error).
		values[name] = rest[i+1]
		i++
	}

	_, auditLogExplicit := values["audit-log"]
	if err := resolvePaths(values, defaultConfigDir, defaultStateDir); err != nil {
		r := runner.New(runner.Config{AgentVersion: buildinfo.Version})
		return printResult(stdout, r.ImmediateFailure())
	}
	cataloguePath, trustDir, policyPath, stateDir, auditLogPath := resolvedPaths(values)

	reg := commands.NewRegistry()
	if err := register(stateDir, reg); err != nil {
		r := runner.New(runner.Config{AgentVersion: buildinfo.Version})
		return printResult(stdout, r.ImmediateFailure())
	}

	params := "{}"
	if v, ok := values["params"]; ok {
		params = v
	}
	cfg := runner.Config{
		CataloguePath:    cataloguePath,
		TrustDir:         trustDir,
		PolicyPath:       policyPath,
		StateDir:         stateDir,
		AuditLogPath:     auditLogPath,
		AuditLogExplicit: auditLogExplicit,
		Params:           json.RawMessage(params),
		Registry:         reg,
		GOOS:             goos,
		AgentVersion:     buildinfo.Version,
	}
	r := runner.New(cfg)
	res := r.Run(context.Background(), commandID)
	_ = r.Close()
	return printResult(stdout, res)
}

func resolvedPaths(values map[string]string) (cataloguePath, trustDir, policyPath, stateDir, auditLogPath string) {
	return values["catalogue"], values["trust-dir"], values["policy"], values["state-dir"], values["audit-log"]
}

// resolvePaths fills any absent path flag from the #3 paths defaults. A
// default that cannot be determined is an error (the caller emits a
// failed/execution_failed envelope); there is no working-directory
// fallback, ever.
func resolvePaths(values map[string]string,
	defaultConfigDir, defaultStateDir func() (string, error)) error {
	_, hasCatalogue := values["catalogue"]
	_, hasTrust := values["trust-dir"]
	_, hasPolicy := values["policy"]
	_, hasState := values["state-dir"]
	if !hasState {
		stateDir, err := defaultStateDir()
		if err != nil {
			return err
		}
		values["state-dir"] = stateDir
	}
	if !hasCatalogue || !hasTrust || !hasPolicy {
		configDir, err := defaultConfigDir()
		if err != nil {
			return err
		}
		if !hasCatalogue {
			// Amendment J': the default catalogue lives in
			// the (agent-writable) state directory, not the
			// read-only config directory. A legacy
			// config-location catalogue is migrated into
			// state first (verified downstream exactly like
			// a synced one; never overwriting, never
			// deleting the legacy file).
			values["catalogue"] = filepath.Join(values["state-dir"], paths.CatalogueFileName)
			_ = paths.MigrateLegacyCatalogue(configDir, values["state-dir"])
		}
		if !hasTrust {
			values["trust-dir"] = filepath.Join(configDir, paths.TrustDirName)
		}
		if !hasPolicy {
			values["policy"] = filepath.Join(configDir, paths.PolicyFileName)
		}
	}
	if _, hasAudit := values["audit-log"]; !hasAudit {
		values["audit-log"] = filepath.Join(values["state-dir"], paths.AuditLogFileName)
	}
	return nil
}

// printResult marshals the envelope as exactly one JSON object line on
// stdout and returns its exit code. A marshalling failure (which should
// be impossible: data is pre-marshalled by the runner) falls back to a
// static hand-written line with the same job ID and timestamps.
func printResult(stdout io.Writer, res runner.Result) int {
	raw, err := json.Marshal(res)
	if err != nil {
		line := fmt.Sprintf(`{"job_id":%q,"status":"failed","exit_code":1,"started_at":%q,"finished_at":%q,"stdout":"","stderr":"","data":null,"agent_version":%q,"error":{"code":"execution_failed","message":"command execution failed"}}`,
			res.JobID, res.StartedAt, res.FinishedAt, res.AgentVersion)
		fmt.Fprintln(stdout, line)
		return 1
	}
	fmt.Fprintf(stdout, "%s\n", raw)
	return res.ExitCode
}
