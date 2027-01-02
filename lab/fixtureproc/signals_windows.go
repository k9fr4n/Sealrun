//go:build windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

// Windows console control handling for the fixture process:
// SetConsoleCtrlHandler over stdlib syscall lazy kernel32
// bindings. The callback must not block; it forwards the
// event name onto a buffered channel and returns TRUE so the
// process exits through its own graceful path instead of
// being torn down by the default handler.

var kernel32Fixture = syscall.NewLazyDLL("kernel32.dll")
var procSetConsoleCtrlHandler = kernel32Fixture.NewProc("SetConsoleCtrlHandler")

const (
	ctrlCEvent     = 0
	ctrlBreakEvent = 1
	ctrlCloseEvent = 2
	ctrlLogoff     = 5
	ctrlShutdown   = 6
)

var signalCh = make(chan string, 1)

func consoleCtrlThunk(control uint32) uintptr {
	name := ""
	switch control {
	case ctrlCEvent:
		name = "CTRL_C_EVENT"
	case ctrlBreakEvent:
		name = "CTRL_BREAK_EVENT"
	case ctrlCloseEvent:
		name = "CTRL_CLOSE_EVENT"
	case ctrlLogoff:
		name = "CTRL_LOGOFF_EVENT"
	case ctrlShutdown:
		name = "CTRL_SHUTDOWN_EVENT"
	default:
		return 0 // FALSE: default handling
	}
	select {
	case signalCh <- name:
	default:
	}
	return 1 // TRUE: handled; main exits gracefully
}

var consoleCtrlCallback = syscall.NewCallback(consoleCtrlThunk)

// platformSignals registers the console handler and returns
// the channel of graceful-event names. A registration failure
// is logged to stderr (never swallowed): the channel still
// returns, but no console event will ever arrive on it.
func platformSignals() <-chan string {
	if err := procSetConsoleCtrlHandler.Find(); err != nil {
		fmt.Fprintf(os.Stderr, "fixtureproc: SetConsoleCtrlHandler unavailable: %v\n", err)
		return signalCh
	}
	r1, _, lerr := procSetConsoleCtrlHandler.Call(consoleCtrlCallback, 1)
	if r1 == 0 {
		fmt.Fprintf(os.Stderr, "fixtureproc: SetConsoleCtrlHandler failed: %v\n", lerr)
	}
	return signalCh
}
