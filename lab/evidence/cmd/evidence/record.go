package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sealrun/sealrun-agent/lab/evidence"
)

// stringList collects a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// runRecord builds one manifest record from flags, validates
// it strictly (evidence.Validate) and refuses to write an
// invalid record. Artefacts come from --artefacts-from DIR
// (every regular file under DIR, hashed, paths relative to
// DIR) and/or repeatable --artefact path=sha256hex entries.
// The policy hash comes from --policy-file (hashed, symlinks
// refused) or --policy-sha256. --redaction-note text is stored
// inside the observed field (the manual identity-redaction
// checklist note; secret scanning stays the scan's job).
func runRecord(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "output manifest JSON file (required)")
	scenarioID := fs.String("scenario-id", "", "scenario_id, e.g. P-06 (required)")
	matrixRow := fs.String("matrix-row", "", "matrix_row W1-W4/L1-L6 (required)")
	substrate := fs.String("substrate", "", "machine|vm|container|ci-runner (required)")
	started := fs.String("run-started-at", "", "run_started_at RFC3339 UTC second precision (required)")
	finished := fs.String("run-finished-at", "", "run_finished_at RFC3339 UTC second precision (required)")
	baseCommit := fs.String("base-commit", "", "base_commit full 40-hex (required)")
	artefactName := fs.String("artefact-name", "", "installed artefact file name (required)")
	artefactVersion := fs.String("artefact-version", "", "artefact_version (required)")
	artefactSHA := fs.String("artefact-sha256", "", "artefact_sha256 (required)")
	osName := fs.String("os-name", "", "os_name (required)")
	osVersion := fs.String("os-version", "", "os_version (required)")
	osBuild := fs.String("os-build", "", "os_build (may be empty)")
	arch := fs.String("arch", "", "arch lowercase enum (required)")
	agentVersion := fs.String("agent-version", "", "agent_version (required)")
	helperVersion := fs.String("helper-version", "", "helper_version (required)")
	catalogueVersion := fs.Uint64("catalogue-version", 0, "catalogue_version >= 1 (required)")
	policyVersion := fs.Int("policy-version", 0, "policy_version 1..3 (required)")
	policyFile := fs.String("policy-file", "", "policy file to hash (exactly one of --policy-file/--policy-sha256)")
	policySHA := fs.String("policy-sha256", "", "policy_sha256 lowercase hex")
	snapshotID := fs.String("snapshot-id", "", "snapshot_id or none:<reason> (required)")
	expected := fs.String("expected", "", "expected outcome text (required)")
	observed := fs.String("observed", "", "observed outcome text (required)")
	verdict := fs.String("verdict", "", "pass|fail|blocked (required)")
	attested := fs.Bool("redaction-attested", false, "redaction_attested (scan clean + manual checklist done)")
	redactionNote := fs.String("redaction-note", "", "manual identity-redaction checklist note, stored in observed")
	artefactsFrom := fs.String("artefacts-from", "", "directory whose files become artefacts (hashed)")
	deferredCSV := fs.String("deferred-criteria", "", "comma-separated correspondence row IDs C-<origin>-<n>")
	force := fs.Bool("force", false, "overwrite an existing --out file")
	var extraArtefacts stringList
	fs.Var(&extraArtefacts, "artefact", "extra artefact path=sha256hex (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	required := map[string]string{
		"--out": *out, "--scenario-id": *scenarioID, "--matrix-row": *matrixRow,
		"--substrate": *substrate, "--run-started-at": *started,
		"--run-finished-at": *finished, "--base-commit": *baseCommit,
		"--artefact-name": *artefactName, "--artefact-version": *artefactVersion,
		"--artefact-sha256": *artefactSHA, "--os-name": *osName,
		"--os-version": *osVersion, "--arch": *arch,
		"--agent-version": *agentVersion, "--helper-version": *helperVersion,
		"--snapshot-id": *snapshotID, "--expected": *expected,
		"--observed": *observed, "--verdict": *verdict,
	}
	for name, value := range required {
		if strings.TrimSpace(value) == "" {
			fmt.Fprintf(stderr, "evidence record: %s is required\n", name)
			return 2
		}
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "evidence record: unexpected arguments %q\n", fs.Args())
		return 2
	}
	if (*policyFile == "") == (*policySHA == "") {
		fmt.Fprintln(stderr, "evidence record: exactly one of --policy-file and --policy-sha256 is required")
		return 2
	}
	policyHash := *policySHA
	if *policyFile != "" {
		info, err := os.Lstat(*policyFile)
		if err != nil {
			fmt.Fprintf(stderr, "evidence record: policy file: %v\n", err)
			return 2
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			fmt.Fprintf(stderr, "evidence record: policy file %s is not a regular file (symlinks refused)\n", *policyFile)
			return 2
		}
		data, err := os.ReadFile(*policyFile)
		if err != nil {
			fmt.Fprintf(stderr, "evidence record: policy file: %v\n", err)
			return 2
		}
		sum := sha256.Sum256(data)
		policyHash = hex.EncodeToString(sum[:])
	}
	var refs []evidence.ArtefactRef
	var fromDirRefs []evidence.ArtefactRef
	if *artefactsFrom != "" {
		collected, err := collectArtefacts(*artefactsFrom)
		if err != nil {
			fmt.Fprintf(stderr, "evidence record: %v\n", err)
			return 1
		}
		fromDirRefs = collected
		refs = append(refs, collected...)
	}
	var extraRefs []evidence.ArtefactRef
	for _, item := range extraArtefacts {
		path, hash, found := strings.Cut(item, "=")
		if !found || path == "" || hash == "" {
			fmt.Fprintf(stderr, "evidence record: --artefact %q is not path=sha256hex\n", item)
			return 2
		}
		ref := evidence.ArtefactRef{Path: path, SHA256: hash}
		extraRefs = append(extraRefs, ref)
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	var deferred []string
	if strings.TrimSpace(*deferredCSV) != "" {
		for _, part := range strings.Split(*deferredCSV, ",") {
			if p := strings.TrimSpace(part); p != "" {
				deferred = append(deferred, p)
			}
		}
	}
	observedText := *observed
	if note := strings.TrimSpace(*redactionNote); note != "" {
		note = strings.Join(strings.Fields(note), " ")
		observedText += "\nredaction-checklist: " + note
	}
	rec := evidence.Record{
		ScenarioID: *scenarioID, MatrixRow: *matrixRow, Substrate: *substrate,
		RunStartedAt: *started, RunFinishedAt: *finished,
		BaseCommit: *baseCommit, ArtefactName: *artefactName,
		ArtefactVersion: *artefactVersion, ArtefactSHA256: *artefactSHA,
		OSName: *osName, OSVersion: *osVersion, OSBuild: *osBuild, Arch: *arch,
		AgentVersion: *agentVersion, HelperVersion: *helperVersion,
		CatalogueVersion: *catalogueVersion, PolicyVersion: *policyVersion,
		PolicySHA256: policyHash, SnapshotID: *snapshotID,
		Expected: *expected, Observed: observedText, Verdict: *verdict,
		Artefacts: refs, RedactionAttested: *attested,
		DeferredCriteria: deferred,
	}
	if err := evidence.Validate(&rec); err != nil {
		fmt.Fprintf(stderr, "evidence record: invalid record, refusing to write: %v\n", err)
		return 1
	}
	// Attestation scan covers every artefact the record lists
	// (nit): the --artefacts-from directory refs AND each
	// explicit --artefact entry (scanned at the path as given).
	// An attested record never skips an unscannable artefact.
	if *attested {
		var findings []evidence.Finding
		if *artefactsFrom != "" {
			hits, err := evidence.ScanArtefacts(*artefactsFrom, fromDirRefs)
			if err != nil {
				fmt.Fprintf(stderr, "evidence record: scanning artefacts: %v\n", err)
				return 1
			}
			findings = append(findings, hits...)
		}
		for _, ref := range extraRefs {
			hits, err := evidence.ScanFile(ref.Path)
			if err != nil {
				fmt.Fprintf(stderr, "evidence record: scanning --artefact %s: %v\n", ref.Path, err)
				return 1
			}
			findings = append(findings, hits...)
		}
		if len(findings) > 0 {
			for _, hit := range findings {
				fmt.Fprintln(stdout, hit.String())
			}
			fmt.Fprintf(stderr, "evidence record: %d redaction finding(s); refusing to write attested record\n", len(findings))
			return 1
		}
	}
	if _, err := os.Lstat(*out); err == nil && !*force {
		fmt.Fprintf(stderr, "evidence record: %s already exists (use --force to overwrite)\n", *out)
		return 1
	}
	raw, err := rec.Marshal()
	if err != nil {
		fmt.Fprintf(stderr, "evidence record: %v\n", err)
		return 1
	}
	if err := writeFileAtomic(*out, raw); err != nil {
		fmt.Fprintf(stderr, "evidence record: writing %s: %v\n", *out, err)
		return 1
	}
	fmt.Fprintf(stdout, "ok: %s %s verdict=%s artefacts=%d written to %s\n",
		rec.ScenarioID, rec.MatrixRow, rec.Verdict, len(rec.Artefacts), *out)
	return 0
}

// collectArtefacts hashes every regular file under dir
// (symlinks refused), returning refs with slash-separated
// paths relative to dir in lexical order.
func collectArtefacts(dir string) ([]evidence.ArtefactRef, error) {
	var refs []evidence.ArtefactRef
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("artefacts-from: %s is not a regular file (symlinks refused)", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		refs = append(refs, evidence.ArtefactRef{
			Path: filepath.ToSlash(rel), SHA256: hex.EncodeToString(sum[:]),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	return refs, nil
}

// writeFileAtomic writes data via a temp sibling then rename.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".evidence-record-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
