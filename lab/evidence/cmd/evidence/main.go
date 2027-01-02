// evidence is the lab evidence CLI: manifest validation and
// redaction scanning for phase 4C evidence bundles. It is
// test-only lab tooling: never shipped in any package and never
// invoked by the agent or the helper at runtime.
//
// Usage:
//
//	evidence validate <manifest.json> [--evidence-dir DIR]
//	evidence scan <file...>
//	evidence index <manifest.json...>
//	evidence record --out FILE [flags] (see record.go)
//
// Exit codes: 0 ok, 1 validation findings or scan findings,
// 2 usage errors (and unreadable inputs). Validate with
// --evidence-dir also runs the redaction scan over the
// listed artefacts (and the record file when it lives inside
// the evidence directory); any finding fails validation.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sealrun/sealrun-agent/lab/evidence"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: evidence validate <manifest.json> [--evidence-dir DIR] | evidence scan <file...> | evidence index <manifest.json...> | evidence record --out FILE [flags]")
		return 2
	}
	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "index":
		return runIndex(args[1:], stdout, stderr)
	case "record":
		return runRecord(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "evidence: unknown subcommand %q\n", args[0])
		return 2
	}
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	var manifestPath, evidenceDir string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--evidence-dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "evidence: --evidence-dir requires a value")
				return 2
			}
			evidenceDir = args[i+1]
			i++
		case strings.HasPrefix(arg, "--evidence-dir="):
			evidenceDir = strings.TrimPrefix(arg, "--evidence-dir=")
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintf(stderr, "evidence: unknown flag %q\n", arg)
			return 2
		case manifestPath == "":
			manifestPath = arg
		default:
			fmt.Fprintf(stderr, "evidence: unexpected argument %q\n", arg)
			return 2
		}
	}
	if manifestPath == "" {
		fmt.Fprintln(stderr, "usage: evidence validate <manifest.json> [--evidence-dir DIR]")
		return 2
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		fmt.Fprintf(stderr, "evidence: reading %s: %v\n", manifestPath, err)
		return 2
	}
	rec, err := evidence.Load(data)
	if err != nil {
		fmt.Fprintf(stderr, "evidence: invalid manifest: %v\n", err)
		return 1
	}
	if evidenceDir != "" {
		if err := rec.VerifyArtefacts(evidenceDir); err != nil {
			fmt.Fprintf(stderr, "evidence: artefact verification failed: %v\n", err)
			return 1
		}
		// B2: validation with an evidence dir also RUNS the
		// redaction scan over the listed artefacts (and the
		// record file itself when it lives inside the dir).
		// Findings fail validation; redaction_attested=true
		// asserts this scan ran clean plus the manual
		// identity-redaction checklist (protocol doc).
		var extras []string
		if absDir, err := filepath.Abs(evidenceDir); err == nil {
			if absManifest, err := filepath.Abs(manifestPath); err == nil {
				if rel, err := filepath.Rel(absDir, absManifest); err == nil &&
					rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					extras = append(extras, manifestPath)
				}
			}
		}
		findings, err := evidence.ScanArtefacts(evidenceDir, rec.Artefacts, extras...)
		if err != nil {
			fmt.Fprintf(stderr, "evidence: artefact scan failed: %v\n", err)
			return 1
		}
		if len(findings) > 0 {
			for _, hit := range findings {
				fmt.Fprintln(stdout, hit.String())
			}
			fmt.Fprintf(stderr, "evidence: %d redaction finding(s) in artefacts; validation fails\n", len(findings))
			return 1
		}
	}
	fmt.Fprintf(stdout, "ok: %s %s %s verdict=%s artefacts=%d\n",
		rec.ScenarioID, rec.MatrixRow, manifestPath, rec.Verdict, len(rec.Artefacts))
	return 0
}

func runScan(args []string, stdout, stderr io.Writer) int {
	var paths []string
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			fmt.Fprintf(stderr, "evidence: unknown flag %q\n", arg)
			return 2
		}
		paths = append(paths, arg)
	}
	if len(paths) == 0 {
		fmt.Fprintln(stderr, "usage: evidence scan <file...>")
		return 2
	}
	findings := 0
	for _, path := range paths {
		hits, err := evidence.ScanFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "evidence: scanning %s: %v\n", path, err)
			return 2
		}
		for _, hit := range hits {
			fmt.Fprintln(stdout, hit.String())
			findings++
		}
	}
	if findings > 0 {
		fmt.Fprintf(stderr, "evidence: %d finding(s); evidence must not leave the lab until every finding is reviewed\n", findings)
		return 1
	}
	fmt.Fprintf(stdout, "ok: clean (%d file(s) scanned)\n", len(paths))
	return 0
}
