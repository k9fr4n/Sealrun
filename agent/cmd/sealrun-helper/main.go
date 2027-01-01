// Package main is the sealrun-helper privileged helper entry
// point (phase 3, issue #40). It shares the agent's
// authorisation verification, canonicalisation,
// strict-decoding and reason-code packages under
// agent/internal, and no network, job-retrieval, catalogue or
// result code. Command surface: run (default) and version.
package main

import (
	"os"

	"github.com/sealrun/sealrun-agent/agent/internal/helper"
)

func main() {
	os.Exit(helper.Run(os.Args[1:], os.Stdout, os.Stderr))
}
