// labtool is the lab signing CLI: fresh test trust roots,
// signed format 2 catalogues, policy v3 files, operator
// authorisations, helper allowlists and revocation lists for
// the phase 4C installed-system proofs. Test-only lab tooling:
// never shipped in any package and never invoked by the agent
// or the helper at runtime. Private keys are written only
// under the caller-chosen output directory (mode 0600).
//
// Usage:
//
//	labtool init --out DIR [--catalogue-version N] [--force]
//	    [--allow-in-repo] [--with-checks --checks-volume-id ID
//	    --checks-service NAME]
//	labtool policy --kind default|optin --out FILE [optin flags]
//	labtool operator-auth --roots DIR --machine-id ID --job-id ID
//	    --command ID [--params JSON] [--catalogue-version N]
//	    [--validity-seconds N] [--issued-at RFC3339] [--out FILE]
//	labtool helper-allowlist --machine-id ID --out FILE
//	    [--operations op,op] [--services a,b] [--processes a,b]
//	    [--update-categories security,critical]
//	    [--allow-force] [--allow-update-reboot] [--catalogue-version N]
//	    [--update-mode manual|auto] [--update-pinned-build N]
//	    [--update-health-window-seconds N]
//	labtool revocations --roots DIR --out FILE --version N (required)
//	labtool catalogue --roots DIR --out FILE --version N
//	    [--with-checks --checks-volume-id ID --checks-service NAME]
//	    [--widen] [--issued-at RFC3339]
//	labtool job-envelope --roots DIR --machine-id ID --command ID
//	    [--job-id ID] [--params JSON] [--catalogue-version N]
//	    [--expires-in-seconds N] [--issued-at RFC3339]
//	    [--mint-operator-auth] [--operator-auth-file FILE] [--out FILE]
//	labtool update-artefacts --agent PATH --helper PATH --out-dir DIR
//	    [--os linux|windows]
//	labtool update-manifest --roots DIR --artefacts-dir DIR
//	    --out FILE --version X.Y.Z [--build N] [--old-version X.Y.Z]
//	    [--os linux|windows] [--arch amd64|arm64]
//	    [--min-catalogue-version N] [--sign-with update|job]
//
// Exit codes: 0 ok, 1 generation/validation failure, 2 usage.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/lab/labtool"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: labtool init|policy|operator-auth|helper-allowlist|revocations|catalogue|job-envelope|update-artefacts|update-manifest (see subcommand flags)")
		return 2
	}
	switch args[0] {
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "policy":
		return runPolicy(args[1:], stdout, stderr)
	case "operator-auth":
		return runOperatorAuth(args[1:], stdout, stderr)
	case "helper-allowlist":
		return runAllowlist(args[1:], stdout, stderr)
	case "revocations":
		return runRevocations(args[1:], stdout, stderr)
	case "catalogue":
		return runCatalogue(args[1:], stdout, stderr)
	case "job-envelope":
		return runJobEnvelope(args[1:], stdout, stderr)
	case "update-artefacts":
		return runUpdateArtefacts(args[1:], stdout, stderr)
	case "update-manifest":
		return runUpdateManifest(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "labtool: unknown subcommand %q\n", args[0])
		return 2
	}
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func fail(stderr io.Writer, code int, format string, args ...any) int {
	fmt.Fprintf(stderr, "labtool: "+format+"\n", args...)
	return code
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("init", stderr)
	out := fs.String("out", "", "output directory for lab roots")
	version := fs.Uint64("catalogue-version", 1, "catalogue version")
	force := fs.Bool("force", false, "overwrite an existing lab output directory (managed outputs removed first)")
	allowInRepo := fs.Bool("allow-in-repo", false, "allow --out inside a git worktree (lab keys must not be committed; default refuses)")
	withChecks := fs.Bool("with-checks", false, "emit catalogue with the nine-type lab checks[] section")
	checksVolume := fs.String("checks-volume-id", "", "collector volume_id for disk_free_percent (required with --with-checks)")
	checksService := fs.String("checks-service", "", "fixture service name for service_state (required with --with-checks)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" || fs.NArg() != 0 {
		return fail(stderr, 2, "init requires --out DIR")
	}
	if *withChecks && (*checksVolume == "" || *checksService == "") {
		return fail(stderr, 2, "--with-checks requires --checks-volume-id and --checks-service")
	}
	if !*allowInRepo && inGitWorktree(*out) {
		return fail(stderr, 2, "--out %s is inside a git worktree; lab private keys must never land in a repository (use a temp dir outside any checkout, or pass --allow-in-repo deliberately)", *out)
	}
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	opts := labtool.WriteRootsOptions{
		WithChecks:        *withChecks,
		ChecksVolumeID:    *checksVolume,
		ChecksServiceName: *checksService,
	}
	if err := roots.WriteRootsWithOptions(*out, *version, *force, opts); err != nil {
		return fail(stderr, 1, "%v", err)
	}
	fmt.Fprintf(stdout, "ok: lab roots under %s (catalogue key_id %s, enrol CA fingerprint %s)\n",
		*out, roots.Catalogue.KeyID, roots.CAFingerprint())
	fmt.Fprintln(stdout, "ok: signed catalogue.json, policy-default.yaml, policy-optin.yaml, revocations.json written")
	return 0
}

// inGitWorktree reports whether path (resolved absolute) is
// inside a directory tree containing a .git entry. The path
// is symlink-resolved first (best effort for not-yet-existing
// tails: resolve the longest existing ancestor, then re-append
// the remainder), so a symlinked alias of a worktree cannot
// smuggle lab keys into a checkout.
func inGitWorktree(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	abs = resolveExistingPrefix(abs)
	dir := abs
	for {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}

// resolveExistingPrefix returns abs with its longest existing
// ancestor symlink-resolved and the non-existing tail
// re-appended unchanged.
func resolveExistingPrefix(abs string) string {
	dir := abs
	var suffix []string
	for {
		if _, err := os.Lstat(dir); err == nil {
			if resolved, err := filepath.EvalSymlinks(dir); err == nil {
				dir = resolved
			}
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		suffix = append([]string{filepath.Base(dir)}, suffix...)
		dir = parent
	}
	for _, part := range suffix {
		dir = filepath.Join(dir, part)
	}
	return dir
}

func runPolicy(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("policy", stderr)
	kind := fs.String("kind", "", "default|optin")
	out := fs.String("out", "", "output policy file (default stdout)")
	services := fs.String("services", "", "comma-separated exact service names")
	processes := fs.String("processes", "", "comma-separated exact process names")
	days := fs.String("window-days", "mon,tue,wed,thu,fri,sat,sun", "comma-separated UTC window days")
	start := fs.String("window-start", "00:00", "maintenance window start HH:MM")
	end := fs.String("window-end", "23:59", "maintenance window end HH:MM")
	maxConcurrent := fs.Int("max-concurrent", 1, "operations.max_concurrent 1..4")
	allowForce := fs.Bool("allow-force", false, "process.allow_force")
	allowReboot := fs.Bool("allow-update-reboot", false, "updates.allow_reboot")
	checksCSV := fs.String("allowed-check-types", "", "comma-separated checks.allowed_types subset (empty = all nine)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return 2
	}
	var rendered string
	switch *kind {
	case "default":
		rendered = labtool.DefaultPolicyYAML()
	case "optin":
		opts := labtool.OptInOptions{
			Services:      splitComma(*services),
			Processes:     splitComma(*processes),
			ChecksAllowed: splitComma(*checksCSV),
			WindowDays:    splitComma(*days),
			WindowStart:   *start,
			WindowEnd:     *end,
			AllowForce:    *allowForce,
			AllowReboot:   *allowReboot,
			MaxConcurrent: *maxConcurrent,
		}
		text, err := labtool.OptInPolicyYAML(opts)
		if err != nil {
			return fail(stderr, 1, "%v", err)
		}
		rendered = text
	default:
		return fail(stderr, 2, "policy --kind must be default or optin")
	}
	if *out == "" {
		fmt.Fprint(stdout, rendered)
		return 0
	}
	if err := labtool.WriteFile0644(*out, []byte(rendered)); err != nil {
		return fail(stderr, 1, "%v", err)
	}
	fmt.Fprintf(stdout, "ok: %s policy written to %s\n", *kind, *out)
	return 0
}

func runOperatorAuth(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("operator-auth", stderr)
	rootsDir := fs.String("roots", "", "lab roots directory (from labtool init)")
	machineID := fs.String("machine-id", "", "bound machine UUID")
	jobID := fs.String("job-id", "", "bound job UUID")
	command := fs.String("command", "", "bound command ID")
	params := fs.String("params", "", "job parameters JSON (default {})")
	catVersion := fs.Uint64("catalogue-version", 1, "bound catalogue version")
	validity := fs.Int("validity-seconds", 600, "validity window seconds (<=900)")
	issuedAt := fs.String("issued-at", "", "issue time RFC3339 (default now)")
	out := fs.String("out", "", "output envelope file (default stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *rootsDir == "" || *machineID == "" || *jobID == "" || *command == "" {
		return fail(stderr, 2, "operator-auth requires --roots, --machine-id, --job-id and --command")
	}
	roots, err := labtool.LoadRoots(*rootsDir)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	opts := labtool.OperatorAuthOptions{
		MachineID:        *machineID,
		JobID:            *jobID,
		CommandID:        *command,
		CatalogueVersion: *catVersion,
		ValiditySeconds:  *validity,
	}
	if *params != "" {
		if !json.Valid([]byte(*params)) {
			return fail(stderr, 2, "--params is not valid JSON")
		}
		opts.Parameters = json.RawMessage(*params)
	}
	if *issuedAt != "" {
		t, err := time.Parse(time.RFC3339, *issuedAt)
		if err != nil {
			return fail(stderr, 2, "--issued-at: %v", err)
		}
		opts.IssuedAt = t
	}
	envelope, err := labtool.SignOperatorAuthorisation(roots.Operator, opts)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	if *out == "" {
		fmt.Fprintln(stdout, string(envelope))
		return 0
	}
	if err := labtool.WriteFile0644(*out, append(envelope, '\n')); err != nil {
		return fail(stderr, 1, "%v", err)
	}
	fmt.Fprintf(stdout, "ok: operator authorisation for %s job %s written to %s\n", *command, *jobID, *out)
	return 0
}

func runAllowlist(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("helper-allowlist", stderr)
	machineID := fs.String("machine-id", "", "machine UUID the allowlist binds")
	out := fs.String("out", "", "output allowlist file")
	services := fs.String("services", "", "comma-separated exact service names")
	processes := fs.String("processes", "", "comma-separated exact process names")
	categories := fs.String("update-categories", "", "comma-separated update categories")
	allowForce := fs.Bool("allow-force", false, "allow_force_terminate")
	allowReboot := fs.Bool("allow-update-reboot", false, "allow_update_reboot")
	catVersion := fs.Uint64("catalogue-version", 0, "pin catalogue_version (0 = unpinned)")
	operations := fs.String("operations", "", "comma-separated allowed_operations subset (empty = all 8 compat default; P-12 runs must restrict)")
	updateMode := fs.String("update-mode", "", "update_mode manual|auto (empty = field omitted)")
	updatePinned := fs.Int64("update-pinned-build", -1, "update_pinned_build (negative = omitted)")
	updateHealth := fs.Int("update-health-window-seconds", 0, "update_health_window_seconds 180..3600 (0 = omitted)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *machineID == "" || *out == "" {
		return fail(stderr, 2, "helper-allowlist requires --machine-id and --out")
	}
	opts := labtool.HelperAllowlistOptions{
		MachineID:         *machineID,
		Operations:        splitComma(*operations),
		Services:          splitComma(*services),
		Processes:         splitComma(*processes),
		UpdateCategories:  splitComma(*categories),
		AllowForce:        *allowForce,
		AllowUpdateReboot: *allowReboot,
		CatalogueVersion:  *catVersion,
		UpdateMode:        *updateMode,
	}
	if *updatePinned >= 0 {
		v := uint64(*updatePinned)
		opts.UpdatePinnedBuild = &v
	}
	if *updateHealth != 0 {
		v := *updateHealth
		opts.UpdateHealthWindowSeconds = &v
	}
	raw, err := labtool.BuildHelperAllowlist(opts)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	if err := labtool.WriteFile0644(*out, raw); err != nil {
		return fail(stderr, 1, "%v", err)
	}
	fmt.Fprintf(stdout, "ok: helper allowlist written to %s\n", *out)
	return 0
}

func runRevocations(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("revocations", stderr)
	rootsDir := fs.String("roots", "", "lab roots directory")
	out := fs.String("out", "", "output revocations file")
	version := fs.Uint64("version", 0, "list version (REQUIRED, >= 1: regeneration is a version bump, never a silent reissue at one version)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *rootsDir == "" || *out == "" || *version < 1 {
		return fail(stderr, 2, "revocations requires --roots, --out and an explicit --version >= 1")
	}
	roots, err := labtool.LoadRoots(*rootsDir)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	lists, err := roots.RevocationLists(*version, now, now.Add(labtool.RevocationNextUpdateDelta))
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	objs := make([]json.RawMessage, len(lists))
	for i, e := range lists {
		objs[i] = e
	}
	raw, err := json.MarshalIndent(objs, "", "  ")
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	if err := labtool.WriteFile0644(*out, append(raw, '\n')); err != nil {
		return fail(stderr, 1, "%v", err)
	}
	fmt.Fprintf(stdout, "ok: %d revocation list envelopes (version %d) written to %s\n", len(lists), *version, *out)
	return 0
}

func runCatalogue(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("catalogue", stderr)
	rootsDir := fs.String("roots", "", "lab roots directory")
	out := fs.String("out", "", "output catalogue envelope file")
	version := fs.Uint64("version", 0, "catalogue version (required, >= 1)")
	withChecks := fs.Bool("with-checks", false, "emit the nine-type lab checks[] section")
	checksVolume := fs.String("checks-volume-id", "", "collector volume_id for disk_free_percent (required with --with-checks)")
	checksService := fs.String("checks-service", "", "fixture service name for service_state (required with --with-checks)")
	widen := fs.Bool("widen", false, "HOSTILE lab only: declare the first command one past its compiled timeout cap (agent must refuse)")
	issuedAt := fs.String("issued-at", "", "issue time RFC3339 (default now)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *rootsDir == "" || *out == "" || *version < 1 {
		return fail(stderr, 2, "catalogue requires --roots, --out and --version >= 1")
	}
	if *withChecks && (*checksVolume == "" || *checksService == "") {
		return fail(stderr, 2, "--with-checks requires --checks-volume-id and --checks-service")
	}
	roots, err := labtool.LoadRoots(*rootsDir)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	issued := time.Now()
	if *issuedAt != "" {
		t, err := time.Parse(time.RFC3339, *issuedAt)
		if err != nil {
			return fail(stderr, 2, "--issued-at: %v", err)
		}
		issued = t
	}
	opts := labtool.CatalogueOptions{WidenTimeout: *widen}
	if *withChecks {
		checks, err := labtool.DefaultLabChecks(*checksVolume, *checksService)
		if err != nil {
			return fail(stderr, 1, "%v", err)
		}
		opts.Checks = checks
	}
	envelope, payloadHash, err := labtool.BuildCatalogueWithOptions(roots.Catalogue, *version, issued, opts)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	if err := labtool.WriteFile0644(*out, append(envelope, '\n')); err != nil {
		return fail(stderr, 1, "%v", err)
	}
	fmt.Fprintf(stdout, "ok: catalogue version %d (payload sha256 %s) written to %s\n", *version, payloadHash, *out)
	return 0
}

func runJobEnvelope(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("job-envelope", stderr)
	rootsDir := fs.String("roots", "", "lab roots directory")
	machineID := fs.String("machine-id", "", "bound machine UUID")
	jobID := fs.String("job-id", "", "job UUID (default fresh)")
	command := fs.String("command", "", "command ID")
	params := fs.String("params", "", "job parameters JSON (default {})")
	catVersion := fs.Uint64("catalogue-version", 1, "catalogue version bound in the job")
	expiresIn := fs.Int("expires-in-seconds", 3600, "job lifetime seconds (<=3600)")
	issuedAt := fs.String("issued-at", "", "issue time RFC3339 (default now; backdate to make an expired job)")
	mintAuth := fs.Bool("mint-operator-auth", false, "mint a bound operator authorisation with the roots operator key")
	authFile := fs.String("operator-auth-file", "", "pre-signed operator authorisation envelope file to embed")
	authValidity := fs.Int("auth-validity-seconds", 600, "minted authorisation validity (<=900)")
	requestedTimeout := fs.Int64("requested-timeout-seconds", 0, "requested_timeout_seconds (0 = omitted)")
	out := fs.String("out", "", "output envelope file (default stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *rootsDir == "" || *machineID == "" || *command == "" {
		return fail(stderr, 2, "job-envelope requires --roots, --machine-id and --command")
	}
	if *mintAuth && *authFile != "" {
		return fail(stderr, 2, "--mint-operator-auth and --operator-auth-file are mutually exclusive")
	}
	roots, err := labtool.LoadRoots(*rootsDir)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	opts := labtool.JobOptions{
		MachineID:        *machineID,
		JobID:            *jobID,
		CommandID:        *command,
		CatalogueVersion: *catVersion,
		ExpiresInSeconds: *expiresIn,
	}
	if *params != "" {
		if !json.Valid([]byte(*params)) {
			return fail(stderr, 2, "--params is not valid JSON")
		}
		opts.Parameters = json.RawMessage(*params)
	}
	if *issuedAt != "" {
		t, err := time.Parse(time.RFC3339, *issuedAt)
		if err != nil {
			return fail(stderr, 2, "--issued-at: %v", err)
		}
		opts.IssuedAt = t
	}
	if *requestedTimeout != 0 {
		v := *requestedTimeout
		opts.RequestedTimeoutSeconds = &v
	}
	var envelope []byte
	var resolvedJobID string
	if *mintAuth {
		envelope, resolvedJobID, err = labtool.BuildJobWithMintedAuth(roots.JobSigning, roots.Operator, opts, *authValidity)
	} else {
		if *authFile != "" {
			raw, rerr := os.ReadFile(*authFile)
			if rerr != nil {
				return fail(stderr, 1, "reading operator auth file: %v", rerr)
			}
			opts.OperatorAuthorisation = json.RawMessage(raw)
		}
		envelope, err = labtool.BuildJobEnvelope(roots.JobSigning, opts)
		resolvedJobID = opts.JobID
		if resolvedJobID == "" && err == nil {
			resolvedJobID, _, _ = labtool.JobIDFromEnvelope(envelope)
		}
	}
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	if *out == "" {
		fmt.Fprintln(stdout, string(envelope))
		return 0
	}
	if err := labtool.WriteFile0644(*out, append(envelope, '\n')); err != nil {
		return fail(stderr, 1, "%v", err)
	}
	fmt.Fprintf(stdout, "ok: job envelope %s for %s written to %s\n", resolvedJobID, *command, *out)
	return 0
}

func runUpdateArtefacts(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("update-artefacts", stderr)
	agentPath := fs.String("agent", "", "agent binary (staged as sealrun[.exe])")
	helperPath := fs.String("helper", "", "helper binary (staged as sealrun-helper[.exe])")
	outDir := fs.String("out-dir", "", "bundle artefacts directory")
	goos := fs.String("os", "", "target OS linux|windows (default: detect .exe suffix on --agent)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *agentPath == "" || *helperPath == "" || *outDir == "" {
		return fail(stderr, 2, "update-artefacts requires --agent, --helper and --out-dir")
	}
	targetOS := *goos
	if targetOS == "" {
		if strings.HasSuffix(*agentPath, ".exe") {
			targetOS = "windows"
		} else {
			targetOS = "linux"
		}
	}
	if targetOS != "linux" && targetOS != "windows" {
		return fail(stderr, 2, "--os must be linux or windows")
	}
	copied, err := labtool.WriteUpdateArtefacts(*agentPath, *helperPath, *outDir, targetOS)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	summary, _ := json.MarshalIndent(copied, "", "  ")
	fmt.Fprintln(stdout, string(summary))
	return 0
}

func runUpdateManifest(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("update-manifest", stderr)
	rootsDir := fs.String("roots", "", "lab roots directory")
	artefactsDir := fs.String("artefacts-dir", "", "directory holding staged sealrun[.exe]/sealrun-helper[.exe]")
	out := fs.String("out", "", "output manifest envelope file")
	version := fs.String("version", "", "new version MAJOR.MINOR.PATCH (required)")
	build := fs.Uint64("build", 0, "build number (0 = encode from --version; must match when set)")
	oldVersion := fs.String("old-version", "", "previous version (validated below new build; not emitted)")
	goos := fs.String("os", "", "target OS linux|windows (default: detect staged names in --artefacts-dir)")
	arch := fs.String("arch", "amd64", "target arch amd64|arm64")
	minCat := fs.Uint64("min-catalogue-version", 0, "min_catalogue_version")
	signWith := fs.String("sign-with", "update", "signing root: update|job (job = hostile wrong-root negative)")
	issuedAt := fs.String("issued-at", "", "issue time RFC3339 (default now)")
	expiresAt := fs.String("expires-at", "", "expiry time RFC3339 (default issued+30d; window <= 90d)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *rootsDir == "" || *artefactsDir == "" || *out == "" || *version == "" {
		return fail(stderr, 2, "update-manifest requires --roots, --artefacts-dir, --out and --version")
	}
	if *signWith != "update" && *signWith != "job" {
		return fail(stderr, 2, "--sign-with must be update or job")
	}
	targetOS := *goos
	if targetOS == "" {
		_, exeErr := os.Stat(filepath.Join(*artefactsDir, labtool.StagedAgentName("windows")))
		_, plainErr := os.Stat(filepath.Join(*artefactsDir, labtool.StagedAgentName("linux")))
		switch {
		case exeErr == nil && plainErr == nil:
			return fail(stderr, 2, "--artefacts-dir holds both sealrun.exe and sealrun; pass --os explicitly")
		case exeErr == nil:
			targetOS = "windows"
		case plainErr == nil:
			targetOS = "linux"
		default:
			return fail(stderr, 1, "no staged agent binary found in --artefacts-dir (run update-artefacts first)")
		}
	}
	roots, err := labtool.LoadRoots(*rootsDir)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	opts := labtool.UpdateManifestOptions{
		Version:             *version,
		BuildNumber:         *build,
		OldVersion:          *oldVersion,
		ArtefactsDir:        *artefactsDir,
		OS:                  targetOS,
		Arch:                *arch,
		MinCatalogueVersion: *minCat,
		SignWithJobKey:      *signWith == "job",
		JobKey:              roots.JobSigning,
	}
	if *issuedAt != "" {
		t, err := time.Parse(time.RFC3339, *issuedAt)
		if err != nil {
			return fail(stderr, 2, "--issued-at: %v", err)
		}
		opts.IssuedAt = t
	}
	if *expiresAt != "" {
		t, err := time.Parse(time.RFC3339, *expiresAt)
		if err != nil {
			return fail(stderr, 2, "--expires-at: %v", err)
		}
		opts.ExpiresAt = t
	}
	envelope, payloadHash, err := labtool.BuildUpdateManifest(roots.Update, opts)
	if err != nil {
		return fail(stderr, 1, "%v", err)
	}
	if err := labtool.WriteFile0644(*out, append(envelope, '\n')); err != nil {
		return fail(stderr, 1, "%v", err)
	}
	fmt.Fprintf(stdout, "ok: update manifest version %s payload sha256 %s written to %s\n", *version, payloadHash, *out)
	return 0
}

func splitComma(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}
