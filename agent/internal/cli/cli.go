// Package cli implements the sealrun command-line interface.
//
// It reads no configuration file, no environment variables and no stdin,
// and writes no files.
package cli

import (
	"fmt"
	"io"
	"runtime"

	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
)

const usageText = `Usage: sealrun [--help|--version]

Sealrun agent — standalone v0.1 development build

Options:
  --help     Show this help text
  --version  Show version information

No commands are available yet in this build.
`

// Run executes the CLI with args (excluding the program name), writing to
// stdout and stderr, and returns the process exit code: 0 on success and
// 2 on a usage error.
func Run(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr, runtime.GOOS, runtime.GOARCH)
}

func run(args []string, stdout, stderr io.Writer, goos, goarch string) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usageText)
		return 0
	}

	switch args[0] {
	case "--help", "-h", "help":
		if len(args) > 1 {
			return unexpectedArgument(stderr, args[1])
		}
		fmt.Fprint(stdout, usageText)
		return 0
	case "--version", "-version", "version":
		if len(args) > 1 {
			return unexpectedArgument(stderr, args[1])
		}
		fmt.Fprintln(stdout, buildinfo.VersionLine(goos, goarch))
		return 0
	default:
		fmt.Fprintf(stderr, "sealrun: unknown argument %q\n", args[0])
		fmt.Fprint(stderr, usageText)
		return 2
	}
}

func unexpectedArgument(stderr io.Writer, arg string) int {
	fmt.Fprintf(stderr, "sealrun: unexpected argument %q\n", arg)
	fmt.Fprint(stderr, usageText)
	return 2
}
