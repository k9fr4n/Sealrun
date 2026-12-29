//go:build windows

package helperclient

import (
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// checkEndpointShape (Windows): the endpoint shape is the
// pinned pipe name itself; there is no filesystem shape to
// verify where the platform permits nothing further. The
// pipe's security descriptor is enforced helper-side.
func checkEndpointShape(endpoint string) error {
	return nil
}

var (
	kernel32        = syscall.NewLazyDLL("kernel32.dll")
	procCreateFileW = kernel32.NewProc("CreateFileW")
	procReadFile    = kernel32.NewProc("ReadFile")
	procWriteFile   = kernel32.NewProc("WriteFile")
)

const (
	genericReadWrite      = 0x80000000 | 0x40000000
	openExisting          = 3
	securitySQOSPresent   = 0x00100000
	securityImpersonation = 0x00020000
	invalidHandleValue    = ^uintptr(0)
)

// dialPinnedEndpoint opens the named pipe with raw CreateFileW.
//
// The SQOS flags are load-bearing: without
// SECURITY_SQOS_PRESENT|SECURITY_IMPERSONATION the Go
// os.OpenFile path grants only identification-level access and
// the helper's ImpersonateNamedPipeClient fails (it cannot
// impersonate). The handle is synchronous (no
// FILE_FLAG_OVERLAPPED) and wrapped in raw ReadFile/WriteFile
// IO, matching the server side.
//
// A one-instance named pipe has no listen backlog: while the
// helper handles the previous connection (or between
// instances) CreateFile fails with FILE_NOT_FOUND or
// PIPE_BUSY instead of queueing. Retry the *connect* (never
// the request) until the connect deadline; a missing helper
// still surfaces as helper_unavailable within the timeout.
func dialPinnedEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(timeout)
	for {
		handle, err := createPipeHandle(endpoint)
		if err == nil {
			return &pipeConn{handle: handle, name: endpoint}, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func createPipeHandle(endpoint string) (uintptr, error) {
	namePtr, err := syscall.UTF16PtrFromString(endpoint)
	if err != nil {
		return 0, err
	}
	r1, _, lerr := procCreateFileW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		genericReadWrite,
		0, // share mode: none
		0, // security attributes: none
		openExisting,
		securitySQOSPresent|securityImpersonation,
		0, // template file: none
	)
	if r1 == invalidHandleValue {
		return 0, fmt.Errorf("helperclient: cannot open pipe (%v)", lerr)
	}
	return r1, nil
}

// pipeConn is a net.Conn over a synchronously-created raw pipe
// handle using ReadFile/WriteFile directly (the Go os.File
// poller would issue overlapped IO on a synchronous handle).
// Deadlines are enforced by the caller's goroutine-plus-close
// timeouts, so SetDeadline returns os.ErrNoDeadline.
type pipeConn struct {
	handle uintptr
	name   string
}

func (c *pipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	var n uint32
	r1, _, lerr := procReadFile.Call(c.handle, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)),
		uintptr(unsafe.Pointer(&n)), 0)
	if r1 == 0 {
		if n > 0 {
			return int(n), nil
		}
		return 0, lerr
	}
	return int(n), nil
}

func (c *pipeConn) Write(b []byte) (int, error) {
	written := 0
	for written < len(b) {
		var n uint32
		r1, _, lerr := procWriteFile.Call(c.handle, uintptr(unsafe.Pointer(&b[written])),
			uintptr(len(b)-written), uintptr(unsafe.Pointer(&n)), 0)
		if n > 0 {
			written += int(n)
		}
		if r1 == 0 {
			if written > 0 {
				return written, nil
			}
			return 0, lerr
		}
		if n == 0 {
			return written, fmt.Errorf("helperclient: WriteFile made no progress")
		}
	}
	return written, nil
}

func (c *pipeConn) Close() error {
	return syscall.CloseHandle(syscall.Handle(c.handle))
}

func (c *pipeConn) LocalAddr() net.Addr                { return pipeAddr{name: c.name} }
func (c *pipeConn) RemoteAddr() net.Addr               { return pipeAddr{name: c.name} }
func (c *pipeConn) SetDeadline(_ time.Time) error      { return os.ErrNoDeadline }
func (c *pipeConn) SetReadDeadline(_ time.Time) error  { return os.ErrNoDeadline }
func (c *pipeConn) SetWriteDeadline(_ time.Time) error { return os.ErrNoDeadline }

type pipeAddr struct{ name string }

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return a.name }
