// Package main is the sealrun agent entry point.
package main

import (
	"os"

	"github.com/sealrun/sealrun-agent/agent/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
