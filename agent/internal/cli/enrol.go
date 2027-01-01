// The enrolment CLI form: sealrun enrol.
//
// Pinned grammar (see docs/enrolment.md):
//
//	sealrun enrol (--token-file PATH | --token-stdin)
//		[--config PATH] [--state-dir PATH] [--force-reenrol [--fresh-key]]
//
// Exactly one token source is required (usage error exit 2
// otherwise). There is deliberately no --token VALUE flag: argv
// is world-visible. Unknown flags, extra positional arguments
// (whose values are never echoed) and duplicated flags are usage
// errors. Outcomes are exactly one JSON object on stdout, stderr
// empty, exit 0 on success, 1 on transport/local failure and 3
// on rejection. The token is read by the enrol package only
// after the audit log is open and identity is ensured, so an
// audit-unavailable refusal leaves it unconsumed.
package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/enrol"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// enrolSuccessOutput is the pinned enrol success shape, in field
// order.
type enrolSuccessOutput struct {
	Status              string `json:"status"`
	MachineID           string `json:"machine_id"`
	Fingerprint         string `json:"fingerprint"`
	JobSigningKeyID     string `json:"job_signing_key_id"`
	CertificateNotAfter string `json:"certificate_not_after"`
	EnrolmentDir        string `json:"enrolment_dir"`
}

func runEnrol(rest []string, stdout, stderr io.Writer, seams phase2Seams, goos, goarch string) int {
	// Help is handled locally (not via helpHandled) so an extra
	// argument after --help is never echoed: it could be a token
	// value mistakenly placed on the command line.
	if len(rest) > 0 && (rest[0] == "--help" || rest[0] == "-h") {
		if len(rest) > 1 {
			return usageError(stderr, "unexpected argument after --help")
		}
		fmt.Fprint(stdout, usageText)
		return 0
	}
	values, tokenStdin, forceReenrol, freshKey, ok, code := parseEnrolFlags(rest, stderr)
	if !ok {
		return code
	}
	hasTokenFile := false
	if _, present := values["token-file"]; present {
		hasTokenFile = true
	}
	if hasTokenFile == tokenStdin {
		// Both or neither: exactly one is required.
		return usageError(stderr, "enrol requires exactly one of --token-file or --token-stdin")
	}

	cfg, stateDir, auditStateDir, cfgErr := resolveEnrolConfig(values, seams)
	opts := enrol.Options{
		Config:           cfg,
		ConfigError:      cfgErr,
		AuditStateDir:    auditStateDir,
		StateDir:         stateDir,
		ForceReenrol:     forceReenrol,
		FreshIdentityKey: freshKey,
		AgentVersion:     buildinfo.Version,
		Platform:         goos,
		Arch:             goarch,
	}
	if hasTokenFile {
		opts.TokenFilePath = values["token-file"]
	} else {
		opts.TokenReader = seams.stdin
	}
	res := seams.enrolRun(opts)
	if res.Status == "enrolled" {
		return printEnrolSuccess(stdout, res)
	}
	codeStr := res.Code
	message := res.Message
	if codeStr == "" {
		codeStr = rejection.CodeEnrolmentRejected
	}
	if message == "" {
		message = "enrolment failed"
	}
	exit := res.ExitCode
	if exit != 1 && exit != 3 {
		exit = 3
	}
	var out rejectedOutput
	out.Status = "rejected"
	out.Error.Code = codeStr
	out.Error.Message = message
	raw, err := json.Marshal(out)
	if err != nil {
		fmt.Fprintf(stdout, "%s\n", `{"status":"rejected","error":{"code":"enrolment_rejected","message":"enrolment failed"}}`)
		return exit
	}
	fmt.Fprintf(stdout, "%s\n", raw)
	return exit
}

func printEnrolSuccess(stdout io.Writer, res enrol.Result) int {
	raw, err := json.Marshal(enrolSuccessOutput{
		Status:              "enrolled",
		MachineID:           res.MachineID,
		Fingerprint:         res.Fingerprint,
		JobSigningKeyID:     res.JobSigningKeyID,
		CertificateNotAfter: res.CertificateNotAfter,
		EnrolmentDir:        res.EnrolmentDir,
	})
	if err != nil {
		fmt.Fprintf(stdout, "%s\n", `{"status":"rejected","error":{"code":"enrolment_rejected","message":"enrolment failed"}}`)
		return 1
	}
	fmt.Fprintf(stdout, "%s\n", raw)
	return 0
}

// parseEnrolFlags parses the pinned enrol grammar. Value flags
// follow the v0.1 semantics (--name value or --name=value,
// non-empty, duplicated is an error, a separate value is consumed
// even when it starts with "-"). The boolean flags
// --token-stdin/--force-reenrol take no value. Problems are built
// from flag names only, never values — a token mistakenly passed
// on the command line is never echoed.
func parseEnrolFlags(rest []string, stderr io.Writer) (map[string]string, bool, bool, bool, bool, int) {
	valueFlags := map[string]bool{"token-file": true, "config": true, "state-dir": true}
	boolFlags := map[string]bool{"token-stdin": true, "force-reenrol": true, "fresh-key": true}
	values := make(map[string]string, len(valueFlags))
	seen := map[string]bool{}
	tokenStdin := false
	forceReenrol := false
	freshKey := false
	for i := 0; i < len(rest); i++ {
		token := rest[i]
		if !strings.HasPrefix(token, "--") {
			if strings.HasPrefix(token, "-") {
				return nil, false, false, false, false, usageError(stderr, "unknown flag")
			}
			// Never echo the positional value.
			return nil, false, false, false, false, usageError(stderr, "extra positional argument")
		}
		nameValue := token[2:]
		name, value, hasEq := nameValue, "", false
		if idx := strings.Index(nameValue, "="); idx >= 0 {
			name, value, hasEq = nameValue[:idx], nameValue[idx+1:], true
		}
		display := "--" + name
		if boolFlags[name] {
			if hasEq {
				return nil, false, false, false, false, usageError(stderr, fmt.Sprintf("flag %q does not take a value", display))
			}
			if seen[name] {
				return nil, false, false, false, false, usageError(stderr, fmt.Sprintf("duplicated flag %q", display))
			}
			seen[name] = true
			switch name {
			case "token-stdin":
				tokenStdin = true
			case "force-reenrol":
				forceReenrol = true
			case "fresh-key":
				freshKey = true
			}
			continue
		}
		if !valueFlags[name] {
			return nil, false, false, false, false, usageError(stderr, fmt.Sprintf("unknown flag %q", display))
		}
		if seen[name] {
			return nil, false, false, false, false, usageError(stderr, fmt.Sprintf("duplicated flag %q", display))
		}
		seen[name] = true
		if hasEq {
			if value == "" {
				return nil, false, false, false, false, usageError(stderr, fmt.Sprintf("flag %q requires a non-empty value", display))
			}
			values[name] = value
			continue
		}
		if i+1 >= len(rest) || rest[i+1] == "" {
			return nil, false, false, false, false, usageError(stderr, fmt.Sprintf("flag %q requires a non-empty value", display))
		}
		values[name] = rest[i+1]
		i++
	}
	return values, tokenStdin, forceReenrol, freshKey, true, 0
}

// resolveEnrolConfig loads the configuration (explicit --config
// or the OS default; explicitly named broken config fails, never
// ignored) and resolves the state directory: --state-dir flag,
// then config paths.state_dir, then the OS default (the last two
// are the loaded config's effective Paths.StateDir). Unlike the
// identity forms, enrolment always needs a config (server.url
// and ca_fingerprint exist nowhere else), so the default config
// is loaded even when --state-dir is given.
//
// On a config failure stateDir is empty and auditStateDir names
// a state directory known without the config, for the pinned
// audit-if-openable rule: the --state-dir flag value, or the OS
// default when the default config is simply missing (the
// identity fallback). When the config is present-but-invalid
// and no flag names the state, no directory is guessed.
func resolveEnrolConfig(values map[string]string, seams phase2Seams) (config.Config, string, string, error) {
	explicitConfig, hasExplicitConfig := values["config"]
	flagStateDir, hasFlagStateDir := values["state-dir"]

	configPath := explicitConfig
	if !hasExplicitConfig {
		p, err := seams.defaultConfigFile()
		if err != nil {
			return config.Config{}, "", "", rejection.New(rejection.CodeConfigInvalid,
				"config is invalid: default config path cannot be determined")
		}
		configPath = p
	}
	loaded, err := seams.loadConfig(configPath)
	if err != nil {
		auditStateDir := ""
		if hasFlagStateDir {
			auditStateDir = flagStateDir
		} else if !hasExplicitConfig && rejection.CodeOf(err) == rejection.CodeConfigMissing {
			if ds, derr := seams.defaultStateDir(); derr == nil {
				auditStateDir = ds
			}
		}
		return config.Config{}, "", auditStateDir, err
	}
	stateDir := loaded.Paths.StateDir
	if hasFlagStateDir {
		stateDir = flagStateDir
	}
	return loaded, stateDir, "", nil
}

// defaultEnrolRun is the production enrolment entry point.
func defaultEnrolRun(opts enrol.Options) enrol.Result {
	return enrol.Run(context.Background(), opts)
}
