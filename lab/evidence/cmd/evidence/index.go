package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/sealrun/sealrun-agent/lab/evidence"
)

// indexRows is the matrix-row order of the lab protocol.
var indexRows = []string{"W1", "W2", "W3", "W4", "L1", "L2", "L3", "L4", "L5", "L6"}

type indexEntry struct {
	path   string
	record *evidence.Record
}

func runIndex(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: evidence index <manifest.json...>")
		return 2
	}
	var entries []indexEntry
	for _, path := range args {
		if strings.HasPrefix(path, "-") {
			fmt.Fprintf(stderr, "evidence: unknown flag %q\n", path)
			return 2
		}
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "evidence: reading %s: %v\n", path, err)
			return 2
		}
		rec, err := evidence.Load(data)
		if err != nil {
			fmt.Fprintf(stderr, "evidence: invalid manifest %s: %v\n", path, err)
			return 1
		}
		entries = append(entries, indexEntry{path: path, record: rec})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].record.ScenarioID != entries[j].record.ScenarioID {
			return entries[i].record.ScenarioID < entries[j].record.ScenarioID
		}
		if entries[i].record.MatrixRow != entries[j].record.MatrixRow {
			return entries[i].record.MatrixRow < entries[j].record.MatrixRow
		}
		return entries[i].path < entries[j].path
	})
	fmt.Fprintln(stdout, "scenario,row,substrate,verdict,settling,manifest")
	present := map[string]bool{}
	settled := map[string]bool{}
	var nonSettling []string
	for _, e := range entries {
		r := e.record
		present[r.ScenarioID+"/"+r.MatrixRow] = true
		settles := r.CanSettle() && r.Verdict == evidence.VerdictPass
		if settles {
			for _, row := range r.DeferredCriteria {
				settled[row] = true
			}
		}
		if r.Verdict == evidence.VerdictPass && !r.CanSettle() {
			nonSettling = append(nonSettling, r.ScenarioID+"/"+r.MatrixRow+":"+r.Substrate)
		}
		fmt.Fprintf(stdout, "%s,%s,%s,%s,%t,%s\n",
			r.ScenarioID, r.MatrixRow, r.Substrate, r.Verdict, settles, e.path)
	}
	var missing []string
	for n := 1; n <= 25; n++ {
		scenario := fmt.Sprintf("P-%02d", n)
		for _, row := range indexRows {
			if !present[scenario+"/"+row] {
				missing = append(missing, scenario+"/"+row)
			}
		}
	}
	fmt.Fprintf(stdout, "coverage: %d/250 scenario-row pairs present\n", len(present))
	if len(missing) == 0 {
		fmt.Fprintln(stdout, "missing_pairs: none")
	} else {
		fmt.Fprintf(stdout, "missing_pairs: %s\n", strings.Join(missing, " "))
	}
	settledList := make([]string, 0, len(settled))
	for row := range settled {
		settledList = append(settledList, row)
	}
	sort.Strings(settledList)
	if len(settledList) == 0 {
		fmt.Fprintln(stdout, "settled_rows: none")
	} else {
		fmt.Fprintf(stdout, "settled_rows: %s\n", strings.Join(settledList, " "))
	}
	if len(nonSettling) == 0 {
		fmt.Fprintln(stdout, "non_settling_passes: none")
	} else {
		fmt.Fprintf(stdout, "non_settling_passes: %s\n", strings.Join(nonSettling, " "))
	}
	return 0
}
