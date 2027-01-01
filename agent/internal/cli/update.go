package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/helperclient"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/update"
)

// Signed-update CLI forms (amendment G): update check (one
// foreground attempt), update status (read-only state), and
// update export-revocation-mirror (the administrator ceremony
// export for the helper mirror). All local-only; server data
// never reaches these forms as policy.

func runUpdateGroup(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	if len(rest) == 0 {
		return usageError(stderr, "update requires a subcommand")
	}
	switch rest[0] {
	case "check":
		return runUpdateCheck(rest[1:], stdout, stderr, seams)
	case "status":
		return runUpdateStatus(rest[1:], stdout, stderr, seams)
	case "export-revocation-mirror":
		return runUpdateExportMirror(rest[1:], stdout, stderr, seams)
	default:
		return usageError(stderr, fmt.Sprintf("unknown argument %q", rest[0]))
	}
}

func resolveUpdateConfig(values map[string]string, seams phase2Seams, stdout, stderr io.Writer) (config.Config, string, bool) {
	configPath, explicit := values["config"]
	if !explicit {
		p, err := seams.defaultConfigFile()
		if err != nil {
			printRejected(stdout, err, rejection.CodeConfigInvalid, "config is invalid: default config path cannot be determined")
			return config.Config{}, "", false
		}
		configPath = p
	}
	cfg, err := seams.loadConfig(configPath)
	if err != nil {
		printRejected(stdout, err, rejection.CodeConfigInvalid, "config is invalid")
		return config.Config{}, "", false
	}
	var configDir string
	if explicit {
		absPath, aerr := filepath.Abs(configPath)
		if aerr != nil {
			printRejected(stdout, aerr, rejection.CodeConfigInvalid, "config is invalid: default config path cannot be determined")
			return config.Config{}, "", false
		}
		configDir = filepath.Dir(absPath)
	} else {
		resolved, derr := seams.defaultConfigDir()
		if derr != nil || resolved == "" {
			printRejected(stdout, derr, rejection.CodeConfigInvalid, "config is invalid: default config path cannot be determined")
			return config.Config{}, "", false
		}
		configDir = resolved
	}
	return cfg, configDir, true
}

type updateCheckOutput struct {
	Status     string `json:"status"`
	Outcome    string `json:"outcome"`
	Build      uint64 `json:"build,omitempty"`
	Version    string `json:"version,omitempty"`
	ReasonCode string `json:"reason_code,omitempty"`
}

func runUpdateCheck(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parsePhase2Flags(rest, map[string]bool{"config": true}, stderr)
	if !ok {
		return code
	}
	cfg, configDir, ok := resolveUpdateConfig(values, seams, stdout, stderr)
	if !ok {
		return 3
	}
	stateDir := cfg.Paths.StateDir
	id, err := seams.loadIdentity(stateDir)
	if err != nil {
		printRejected(stdout, err, rejection.CodeIdentityInvalid, "machine identity is unavailable")
		return 3
	}
	alog, err := audit.OpenWithOptions(
		filepath.Join(stateDir, paths.AuditLogFileName),
		audit.DefaultConfig(),
		audit.OpenOptions{
			Keys:              identity.PublicKeyHistory(stateDir),
			Signer:            id.PrivateKey,
			SignerFingerprint: id.Fingerprint,
			RequireSigner:     true,
			AgentVersion:      buildinfo.Version,
		})
	if err != nil {
		printRejected(stdout, err, rejection.CodeAuditChainInvalid, "audit log is unavailable")
		return 3
	}
	defer func() { _ = alog.Close() }()
	revStore := revocation.NewStore(revocation.Config{
		StateDir: stateDir, ConfigDir: configDir, Audit: alog, Stderr: stderr, Now: time.Now,
	})
	_ = revStore.LoadOrCreate()
	material, err := transport.LoadMaterial(stateDir, cfg, id, time.Now())
	if err != nil {
		printRejected(stdout, err, rejection.CodeIdentityInvalid, "enrolment material is unavailable")
		return 3
	}
	client, err := transport.NewClient(cfg, material)
	if err != nil {
		printRejected(stdout, err, rejection.CodeConfigInvalid, "transport client cannot be built")
		return 3
	}
	defer client.CloseIdleConnections()
	handoffDir, herr := paths.HandoffDir()
	if herr != nil {
		printRejected(stdout, herr, rejection.CodeConfigInvalid, "handoff directory cannot be determined")
		return 3
	}
	mirrorPath := updateMirrorPath()
	coord := update.NewCoordinator(update.Deps{
		Config: cfg, ConfigDir: configDir, StateDir: stateDir,
		HandoffDir: handoffDir, MirrorPath: mirrorPath,
		MachineID: id.MachineID, Audit: alog, AuditCheck: alog.Check,
		Now: time.Now, Stderr: stderr,
		Anchors:      update.FileAnchorLookup(stateDir, configDir),
		Revocation:   revStore,
		CatalogueVer: func() uint64 { return catalogueVersionAt(stateDir) },
		Helper:       helperclient.NewClient(),
		MTLSStream:   client.StreamGet,
	})
	res := coord.CheckNow(context.Background())
	out := updateCheckOutput{Status: res.Outcome, Outcome: res.Outcome, Build: res.Build, Version: res.Version, ReasonCode: res.ReasonCode}
	printPhase2JSON(stdout, out)
	switch {
	case res.Transport:
		return 1
	case res.Outcome == update.OutcomeRejected || res.Disabled:
		return 3
	default:
		return 0
	}
}

func runUpdateStatus(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parsePhase2Flags(rest, map[string]bool{"config": true}, stderr)
	if !ok {
		return code
	}
	cfg, _, ok := resolveUpdateConfig(values, seams, stdout, stderr)
	if !ok {
		return 3
	}
	ownBuild, ownValid := buildinfo.BuildNumberValue()
	st := update.ReadStatus(cfg.Paths.StateDir, updateMirrorPath(), ownBuild, ownValid)
	return printPhase2JSON(stdout, st)
}

type updateExportOutput struct {
	Status string `json:"status"`
	Bytes  int    `json:"bytes"`
}

func runUpdateExportMirror(rest []string, stdout, stderr io.Writer, seams phase2Seams) int {
	if handled, code := helpHandled(rest, stdout, stderr); handled {
		return code
	}
	values, ok, code := parsePhase2Flags(rest, map[string]bool{"config": true, "output": true}, stderr)
	if !ok {
		return code
	}
	output, present := values["output"]
	if !present || output == "" {
		return usageError(stderr, "update export-revocation-mirror requires --output PATH")
	}
	cfg, configDir, ok := resolveUpdateConfig(values, seams, stdout, stderr)
	if !ok {
		return 3
	}
	revStore := revocation.NewStore(revocation.Config{
		StateDir: cfg.Paths.StateDir, ConfigDir: configDir, Now: time.Now,
	})
	if err := revStore.LoadOrCreate(); err != nil {
		printRejected(stdout, err, rejection.CodeTrustStoreInvalid, "revocation state is corrupt")
		return 3
	}
	data, exported := revStore.ExportMirror("update")
	if !exported {
		printRejected(stdout, nil, rejection.CodeUpdateInvalid, "no accepted update revocation list to export")
		return 3
	}
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		printRejected(stdout, err, rejection.CodeUpdateInvalid, "mirror output cannot be created (refusing to overwrite)")
		return 3
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		printRejected(stdout, err, rejection.CodeUpdateInvalid, "mirror output cannot be written")
		return 3
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		printRejected(stdout, err, rejection.CodeUpdateInvalid, "mirror output cannot be synced")
		return 3
	}
	if err := f.Close(); err != nil {
		printRejected(stdout, err, rejection.CodeUpdateInvalid, "mirror output cannot be closed")
		return 3
	}
	return printPhase2JSON(stdout, updateExportOutput{Status: "exported", Bytes: len(data)})
}

func updateMirrorPath() string {
	dir, err := paths.HelperPublicKeyDir()
	if err != nil {
		return ""
	}
	return paths.HelperUpdateStatusPath(dir)
}

func catalogueVersionAt(stateDir string) uint64 {
	data, err := os.ReadFile(filepath.Join(stateDir, paths.CatalogueStateFileName))
	if err != nil {
		return 0
	}
	var parsed struct {
		LastAcceptedVersion uint64 `json:"last_accepted_version"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return 0
	}
	return parsed.LastAcceptedVersion
}
