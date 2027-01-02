// failprog is the lab health-failure update artefact
// (issue #75, test-only): a binary that exits 1 immediately
// with no output. Built as sealrun[.exe] inside an update
// bundle (labtool update-artefacts --agent <failprog>), the
// installed agent service starts it after a signed update,
// it never writes the health marker, and the helper's health
// watch must roll back to the retained previous pair. The
// helper verifies only the manifest-pinned size/SHA-256 of
// the pair (agent/internal/updateverify step 9) — there is
// no further binary-identity check to satisfy.
package main

import "os"

func main() {
	os.Exit(1)
}
