// Package paths defines the default configuration and state locations.
//
// No configuration via environment variables is used in v0.1, except that
// on Windows the operating-system-defined ProgramData location is read
// from the environment: in standalone mode whoever controls the process
// environment is the local administrator (threat model section 3.5), and
// service packaging in a later phase fixes paths and ACLs. Standalone CLI
// flags added in a later issue may override paths explicitly.
//
// Defaults fail closed: unsupported operating systems and an unset or
// non-absolute ProgramData on Windows return a plain error, never a
// guessed path.
package paths

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// File and directory names used under the default locations.
const (
	CatalogueFileName      = "catalogue.json"
	TrustDirName           = "trust"
	PolicyFileName         = "policy.yaml"
	CatalogueStateFileName = "catalogue-state.json"
	AuditLogFileName       = "audit.log"

	// Local checks/events persistence (issue #68): the check
	// state file (definition hashes, counters, target hashes,
	// the target salt — never a target identifier) and the
	// signed-event queue file, both in the agent state directory.
	ChecksStateFileName = "checks-state.json"
	EventsQueueFileName = "events-queue.json"

	// ConfigFileName is the agent configuration file name inside
	// the default configuration directory.
	ConfigFileName = "config.yaml"
	// IdentityDirName is the machine identity directory name
	// inside a state directory.
	IdentityDirName = "identity"
	// EnrolmentDirName is the enrolment directory name inside a
	// state directory. The name is pinned now so the enrolment
	// issue does not invent a variant; creating that directory
	// is the enrolment issue's job, not this package's.
	EnrolmentDirName = "enrolment"

	// OperatorTrustFileName is the operator trust-anchor store file
	// inside a configuration directory (phase 3, issue #39). It is
	// provisioned locally by an administrator only; packaging
	// siblings install it root/administrator-owned beside the
	// catalogue trust directory. Absence means no operator anchor
	// is provisioned (read-only operation continues).
	OperatorTrustFileName = "operator-trust.json"

	// UpdateTrustFileName is the update trust-anchor store file
	// inside a configuration directory (phase 3, issue #44
	// amendment A). It shares the operator anchor record format
	// with role exactly "update"; packaging ships an .example
	// beside the operator example. Absence means no update
	// anchor is provisioned and no update bundle can create the
	// first anchor.
	UpdateTrustFileName = "update-trust.json"

	// OperatorReplayFileName is the persistent operator-authorisation
	// replay store file inside a state directory (phase 3, #39).
	OperatorReplayFileName = "operator-authorisation-replay.json"

	// Helper file names (phase 3, issue #40). The helper keeps
	// its own administrator-owned operator-anchor copy beside
	// its allowlist in the helper configuration location, one
	// combined JSON state file (replay + idempotency records)
	// and its append-only audit log in the helper state
	// location. Packaging siblings install the locations and
	// permissions; the helper verifies them at startup.
	HelperAllowlistFileName = "allowlist.json"
	HelperAnchorsFileName   = "operator-trust.json"
	HelperStateFileName     = "state.json"
	// HelperOperationsStateFileName is the helper operations
	// store file (issue #69) beside state.json in the helper
	// state directory; the agent has no access to either.
	HelperOperationsStateFileName = "operations-state.json"
	HelperAuditFileName           = "audit.log"
	HelperSocketFileName          = "helper.sock"

	// Revocation file names (phase 3, issue #45 amendments C/D/K).
	// The agent emergency copy lives beside the other agent
	// configuration files; the helper keeps its own emergency
	// copy and its mirrored operator revocation state beside
	// its allowlist and anchor copy. Revocation state and the
	// first-seen marker live directly under the agent state
	// directory; accepted envelopes live under RevocationDirName.
	RevocationStateFileName      = "revocation-state.json"
	RevocationFirstSeenFileName  = "revocation-first-seen.json"
	RevocationDirName            = "revocation"
	RevocationsEmergencyFileName = "revocations-emergency.json"
	HelperMirrorFileName         = "revocations-operator.json"

	// Signed-update file and directory names (amendments A–J). The
	// approval file lives in the administrator-owned configuration
	// directory, never in agent-writable state: the agent must not be
	// able to approve its own update. The helper keeps its own
	// administrator-provisioned update anchor copy and mirrored update
	// revocation list beside its allowlist, its authoritative update
	// state in its state directory, and an agent-readable status
	// mirror in the helper-public directory.
	UpdateStateFileName         = "update-state.json"
	UpdateDirName               = "update"
	UpdateApprovalFileName      = "update-approval.json"
	HelperUpdateTrustFileName   = "update-trust.json"
	HelperUpdateMirrorFileName  = "revocations-update.json"
	HelperUpdateStateFileName   = "update-state.json"
	HelperUpdateStatusFileName  = "update-status.json"
	HealthMarkerFileName        = "health-marker.json"
	UpdateManifestFileName      = "manifest.json"
	UpdateAgentFileName         = "sealrun"
	UpdateHelperFileName        = "sealrun-helper"
	UpdateAgentExeFileName      = "sealrun.exe"
	UpdateHelperExeFileName     = "sealrun-helper.exe"
	InstallCurrentLinkName      = "current"
	InstallPrevLinkName         = "prev"
	HelperPrevAgentExeFileName  = "sealrun.prev.exe"
	HelperPrevHelperExeFileName = "sealrun-helper.prev.exe"
	HelperNewAgentExeFileName   = "sealrun.new.exe"
	HelperNewHelperExeFileName  = "sealrun-helper.new.exe"
)

// ConfigFile returns the configuration file path inside configDir:
// <configDir>/config.yaml. It is a pure join: an empty configDir
// yields the bare file name, so callers must pass a resolved
// directory (DefaultConfigDir) when they mean the default location.
func ConfigFile(configDir string) string {
	return filepath.Join(configDir, ConfigFileName)
}

// MigrateLegacyCatalogue performs the one-time catalogue
// location migration (phase 3, issue #43 amendment J'): the
// signed catalogue moved from the configuration directory to
// the agent state directory, which is the only directory the
// agent identity may write (catalogue sync installs it by
// atomic temp-file-plus-rename). If state/catalogue.json is
// absent and a legacy config/catalogue.json exists within
// the 1 MiB catalogue cap, its bytes are copied atomically
// into the state directory (temp file in the same directory,
// then link-or-rename that never replaces an existing
// destination). The legacy file is never deleted (the config
// directory is read-only to the agent) and an existing state
// catalogue is never overwritten. Migration grants no trust:
// callers verify the copied catalogue exactly like a synced
// one. Best-effort by design: it reports whether a copy was
// installed and stays silent otherwise, because every caller
// proceeds to fail closed on a missing or unverifiable state
// catalogue with its pinned reason. It reports false for
// empty or identical directories.
func MigrateLegacyCatalogue(configDir, stateDir string) bool {
	if configDir == "" || stateDir == "" || configDir == stateDir {
		return false
	}
	dest := filepath.Join(stateDir, CatalogueFileName)
	if _, err := os.Stat(dest); err == nil {
		return false
	} else if !os.IsNotExist(err) {
		return false
	}
	legacy := filepath.Join(configDir, CatalogueFileName)
	f, err := os.Open(legacy)
	if err != nil {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	_ = f.Close()
	if err != nil || len(data) > 1<<20 {
		return false
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return false
	}
	tmp, err := os.CreateTemp(stateDir, CatalogueFileName+".tmp-*")
	if err != nil {
		return false
	}
	tmpName := tmp.Name()
	fail := func() bool {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false
	}
	if _, err := tmp.Write(data); err != nil {
		return fail()
	}
	if err := tmp.Sync(); err != nil {
		return fail()
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false
	}
	// Link first: it fails rather than replacing an existing
	// destination, which is the never-overwrite guarantee
	// even against a concurrent creator. Filesystems without
	// hard links fall back to a rename only after re-checking
	// that the destination is still absent (single-agent
	// process: the serve lock already serialises writers).
	if err := os.Link(tmpName, dest); err != nil {
		if _, serr := os.Stat(dest); serr == nil {
			_ = os.Remove(tmpName)
			return false
		}
		if err := os.Rename(tmpName, dest); err != nil {
			_ = os.Remove(tmpName)
			return false
		}
		syncCatalogueDir(stateDir)
		return true
	}
	_ = os.Remove(tmpName)
	syncCatalogueDir(stateDir)
	return true
}

// syncCatalogueDir fsyncs dir where supported (Linux), as in
// catalogue state persistence. Errors are ignored: the copy
// has already happened.
func syncCatalogueDir(dir string) {
	if runtime.GOOS != "linux" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// IdentityDir returns the machine identity directory inside
// stateDir: <stateDir>/identity. It is a pure join.
func IdentityDir(stateDir string) string {
	return filepath.Join(stateDir, IdentityDirName)
}

// EnrolmentDir returns the enrolled-material directory inside
// stateDir: <stateDir>/enrolment. It is a pure join and creates
// nothing.
func EnrolmentDir(stateDir string) string {
	return filepath.Join(stateDir, EnrolmentDirName)
}

// DefaultConfigDir returns the default configuration directory for the
// running operating system. It fails closed (a plain error) on unsupported
// systems or, on Windows, when ProgramData is unset or not absolute.
func DefaultConfigDir() (string, error) {
	configDir, _, err := decide(runtime.GOOS, os.Getenv("ProgramData"))
	return configDir, err
}

// DefaultStateDir returns the default state directory for the running
// operating system. It fails closed (a plain error) on unsupported systems
// or, on Windows, when ProgramData is unset or not absolute.
func DefaultStateDir() (string, error) {
	_, stateDir, err := decide(runtime.GOOS, os.Getenv("ProgramData"))
	return stateDir, err
}

// HelperConfigDir returns the privileged helper's administrator-owned
// configuration directory (allowlist + helper operator-anchor copy):
// Linux /etc/sealrun-helper, Windows
// %ProgramData%\Sealrun\helper. It fails closed like the agent
// defaults: unsupported systems and an unset or non-absolute
// ProgramData on Windows return a plain error, never a guessed path.
func HelperConfigDir() (string, error) {
	dir, _, _, err := helperDecide(runtime.GOOS, os.Getenv("ProgramData"))
	return dir, err
}

// HelperStateDir returns the privileged helper's state directory
// (combined replay/idempotency state file and audit log): Linux
// /var/lib/sealrun-helper, Windows %ProgramData%\Sealrun\helper\state.
func HelperStateDir() (string, error) {
	_, dir, _, err := helperDecide(runtime.GOOS, os.Getenv("ProgramData"))
	return dir, err
}

// HelperPublicKeyDir returns the agent-readable directory holding
// the helper's published audit-signing public key (phase 3,
// audit-log protection): Linux /var/lib/sealrun-helper-public,
// Windows %ProgramData%\Sealrun\helper-public. Packaging creates
// it with ACLs that let the agent read the public key file and
// nobody else write it; the helper state directory itself stays
// helper-only.
func HelperPublicKeyDir() (string, error) {
	_, _, dir, err := helperDecide(runtime.GOOS, os.Getenv("ProgramData"))
	return dir, err
}

// HelperPublicKeyPath returns the published helper audit-signing
// public key file path inside HelperPublicKeyDir.
func HelperPublicKeyPath() (string, error) {
	dir, err := HelperPublicKeyDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, HelperAuditPublicKeyFileName), nil
}

// HelperAuditPublicKeyFileName is the published helper
// audit-signing public key file name (canonical base64 form).
const HelperAuditPublicKeyFileName = "audit-public-key.pub"

// HeadAnchorPath returns the head-anchor sibling path for a log
// file (phase 3, audit-log protection): for audit.log exactly
// audit-head.json beside it; for any other base name the same
// name with a trailing .log replaced by -head.json, or
// -head.json appended when there is no .log suffix.
func HeadAnchorPath(logPath string) string {
	dir := filepath.Dir(logPath)
	base := filepath.Base(logPath)
	if strings.HasSuffix(base, ".log") {
		base = strings.TrimSuffix(base, ".log") + "-head.json"
	} else {
		base += "-head.json"
	}
	return filepath.Join(dir, base)
}

// HelperSocketPath returns the pinned Linux Unix socket path
// /run/sealrun-helper/helper.sock (the directory is created by
// packaging with owner sealrun-helper:sealrun and mode 0710;
// the socket itself is 0660 sealrun-helper:sealrun). On Windows
// the helper endpoint is the named pipe in
// github.com/sealrun/sealrun-agent/agent/internal/helperipc, so this
// returns the Linux path only on Linux.
func HelperSocketPath() (string, error) {
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("helper socket path is a Linux endpoint: unsupported operating system %q", runtime.GOOS)
	}
	return filepath.Join("/run", "sealrun-helper", HelperSocketFileName), nil
}

func helperDecide(goos, programData string) (string, string, string, error) {
	switch goos {
	case "linux":
		return filepath.Join("/etc", "sealrun-helper"), filepath.Join("/var", "lib", "sealrun-helper"), filepath.Join("/var", "lib", "sealrun-helper-public"), nil
	case "windows":
		if programData == "" {
			return "", "", "", fmt.Errorf("ProgramData environment variable is not set")
		}
		if !isWindowsAbs(programData) {
			return "", "", "", fmt.Errorf("ProgramData %q is not an absolute path", programData)
		}
		return filepath.Join(programData, "Sealrun", "helper"),
			filepath.Join(programData, "Sealrun", "helper", "state"),
			filepath.Join(programData, "Sealrun", "helper-public"), nil
	default:
		return "", "", "", fmt.Errorf("unsupported operating system %q: no default helper paths", goos)
	}
}

// decide is the pure (goos, programData) decision behind the defaults, so
// table-driven tests cover every case on either CI operating system.
// Paths are joined with path/filepath (native separators). Errors are
// plain fmt errors, not rejection errors: a missing default location is a
// local installation problem surfaced before any catalogue exists.
func decide(goos, programData string) (string, string, error) {
	switch goos {
	case "linux":
		return filepath.Join("/etc", "sealrun"), filepath.Join("/var", "lib", "sealrun"), nil
	case "windows":
		if programData == "" {
			return "", "", fmt.Errorf("ProgramData environment variable is not set")
		}
		if !isWindowsAbs(programData) {
			return "", "", fmt.Errorf("ProgramData %q is not an absolute path", programData)
		}
		return filepath.Join(programData, "Sealrun"), filepath.Join(programData, "Sealrun", "state"), nil
	default:
		return "", "", fmt.Errorf("unsupported operating system %q: no default paths", goos)
	}
}

// UpdateApprovalPath returns the manual-approval file path inside the
// agent configuration directory: <configDir>/update-approval.json. It is
// a pure join; the file is administrator-owned and never lives in agent
// state.
func UpdateApprovalPath(configDir string) string {
	return filepath.Join(configDir, UpdateApprovalFileName)
}

// HelperUpdateTrustPath returns the helper's own update anchor copy
// path inside its configuration directory:
// <helperConfigDir>/update-trust.json. Pure join.
func HelperUpdateTrustPath(helperConfigDir string) string {
	return filepath.Join(helperConfigDir, HelperUpdateTrustFileName)
}

// HelperUpdateMirrorPath returns the helper's mirrored update
// revocation list path inside its configuration directory:
// <helperConfigDir>/revocations-update.json. Pure join.
func HelperUpdateMirrorPath(helperConfigDir string) string {
	return filepath.Join(helperConfigDir, HelperUpdateMirrorFileName)
}

// HelperUpdateStatePath returns the helper authoritative update state
// path inside its state directory: <helperStateDir>/update-state.json.
// Pure join.
func HelperUpdateStatePath(helperStateDir string) string {
	return filepath.Join(helperStateDir, HelperUpdateStateFileName)
}

// HelperUpdateStatusPath returns the agent-readable status mirror path
// inside the helper-public directory:
// <helperPublicDir>/update-status.json. Pure join.
func HelperUpdateStatusPath(helperPublicDir string) string {
	return filepath.Join(helperPublicDir, HelperUpdateStatusFileName)
}

// UpdateStatePath returns the agent update state path inside its state
// directory: <stateDir>/update-state.json. Pure join.
func UpdateStatePath(stateDir string) string {
	return filepath.Join(stateDir, UpdateStateFileName)
}

// UpdateStagingDir returns the per-build staging directory inside the
// agent state directory: <stateDir>/update/staging-<build>. Pure join.
// The build suffix is decimal; callers pass a validated build number.
func UpdateStagingDir(stateDir string, build uint64) string {
	return filepath.Join(stateDir, UpdateDirName, fmt.Sprintf("staging-%d", build))
}

// HandoffDir returns the update handoff directory both sides share:
// Linux /var/lib/sealrun-update, Windows
// %ProgramData%\Sealrun\update-handoff. Packaging owns it; production
// wiring resolves it fail-closed like the other defaults.
func HandoffDir() (string, error) {
	return decideHandoff(runtime.GOOS, os.Getenv("ProgramData"))
}

func decideHandoff(goos, programData string) (string, error) {
	switch goos {
	case "linux":
		return filepath.Join("/var", "lib", "sealrun-update"), nil
	case "windows":
		if programData == "" {
			return "", fmt.Errorf("ProgramData environment variable is not set")
		}
		if !isWindowsAbs(programData) {
			return "", fmt.Errorf("ProgramData %q is not an absolute path", programData)
		}
		return filepath.Join(programData, "Sealrun", "update-handoff"), nil
	default:
		return "", fmt.Errorf("unsupported operating system %q: no handoff directory", goos)
	}
}

// InstallDir returns the helper-owned install tree root: Linux
// /usr/lib/sealrun, Windows %ProgramFiles%\Sealrun. Only the helper
// resolves it for installation; the agent never writes there.
func InstallDir() (string, error) {
	return decideInstall(runtime.GOOS, os.Getenv("ProgramFiles"))
}

func decideInstall(goos, programFiles string) (string, error) {
	switch goos {
	case "linux":
		return filepath.Join("/usr", "lib", "sealrun"), nil
	case "windows":
		if programFiles == "" {
			return "", fmt.Errorf("ProgramFiles environment variable is not set")
		}
		if !isWindowsAbs(programFiles) {
			return "", fmt.Errorf("ProgramFiles %q is not an absolute path", programFiles)
		}
		return filepath.Join(programFiles, "Sealrun"), nil
	default:
		return "", fmt.Errorf("unsupported operating system %q: no install directory", goos)
	}
}

// BuildDirName returns the Linux per-build pair directory name for a
// build number: build-<build>. Pure formatting; callers pass a
// validated build number.
func BuildDirName(build uint64) string {
	return fmt.Sprintf("build-%d", build)
}

// IsWindowsAbs reports whether p is an absolute Windows path. It works
// on any host operating system.
func IsWindowsAbs(p string) bool { return isWindowsAbs(p) }

// isWindowsAbs reports whether p is an absolute Windows path. It works on
// any host operating system (the pure decision is tested cross-platform):
// a drive-letter path with a separator after the colon, or a UNC path.
func isWindowsAbs(p string) bool {
	if len(p) >= 2 && p[0] == '\\' && p[1] == '\\' {
		return len(p) > 2
	}
	if len(p) >= 3 && isASCIILetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func isASCIILetter(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}
