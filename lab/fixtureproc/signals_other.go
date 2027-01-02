//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// platformSignals forwards SIGTERM/SIGINT as graceful names.
func platformSignals() <-chan string {
	ch := make(chan string, 1)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		for sig := range sigCh {
			name := "SIGTERM"
			if sig == syscall.SIGINT {
				name = "SIGINT"
			}
			select {
			case ch <- name:
			default:
			}
		}
	}()
	return ch
}
