//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// runPlatform is the Linux foreground shape a systemd unit
// fixture drives: write start_pending/running receipts, then
// sleep until SIGTERM/SIGINT, write stop receipts, exit 0.
func runPlatform(name, statePath string) int {
	logReceipt(statePath, "start_pending", name)
	logReceipt(statePath, "running", name)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	logReceipt(statePath, "stop_pending", name)
	logReceipt(statePath, "stopped", name)
	return 0
}
