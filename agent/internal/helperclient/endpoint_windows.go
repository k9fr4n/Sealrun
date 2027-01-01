//go:build windows

package helperclient

import (
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// checkEndpointShape (Windows): the endpoint shape is the
// pinned pipe name itself; there is no filesystem shape to
// verify where the platform permits nothing further. The
// pipe's security descriptor is enforced helper-side.
func checkEndpointShape(endpoint string) error {
	return nil
}

var (
	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procCreateFileW             = kernel32.NewProc("CreateFileW")
	procReadFile                = kernel32.NewProc("ReadFile")
	procWriteFile               = kernel32.NewProc("WriteFile")
	procSetNamedPipeHandleState = kernel32.NewProc("SetNamedPipeHandleState")
)

const (
	errorNoData     = 232
	errorPipeBusy   = 231
	errorBrokenPipe = 109
	pipeNoWait      = 1
)

func setPipeNoWait(handle uintptr) error {
	mode := uint32(pipeNoWait)
	r1, _, lerr := procSetNamedPipeHandleState.Call(handle, uintptr(unsafe.Pointer(&mode)), 0, 0)
	if r1 == 0 {
		return fmt.Errorf("helperclient: cannot set pipe non-blocking mode (%v)", lerr)
	}
	return nil
}

// pipeRetryable reports transient poll errors worth retrying.
// ERROR_PIPE_NOT_CONNECTED (233) is deliberately NOT retryable:
// these conns exist only after ConnectNamedPipe/CreateFileW
// completed, so 233 afterwards means the peer went away —
// retrying it would wedge until the caller's timeout.
func pipeRetryable(errno int) bool {
	return errno == errorNoData || errno == errorPipeBusy
}

func errnoCode(err error) int {
	if err == nil {
		return 0
	}
	if en, ok := err.(syscall.Errno); ok {
		return int(en)
	}
	return -1
}

const (
	// Amendment D': the client requests exactly the pinned
	// agent mask (0x00100183), never GENERIC_READ/WRITE, so
	// the open can succeed only against the matching DACL ACE
	// and carries no create-instance bit.
	pipeDesiredAccess     = helperipc.WindowsPipeAgentAccessMask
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
		uintptr(pipeDesiredAccess),
		0, // share mode: none
		0, // security attributes: none
		openExisting,
		securitySQOSPresent|securityImpersonation,
		0, // template file: none
	)
	if r1 == invalidHandleValue {
		return 0, fmt.Errorf("helperclient: cannot open pipe (%v)", lerr)
	}
	if err := setPipeNoWait(r1); err != nil {
		_ = syscall.CloseHandle(syscall.Handle(r1))
		return 0, err
	}
	return r1, nil
}

// pipeConn is a net.Conn over a synchronously-created raw pipe
// handle in PIPE_NOWAIT poll mode using ReadFile/WriteFile
// directly (the Go os.File poller would issue overlapped IO
// on a synchronous handle, and CloseHandle on a handle with
// pending synchronous IO blocks — poll mode keeps Close
// prompt). Deadlines are enforced by the caller's
// goroutine-plus-close timeouts, so SetDeadline returns
// os.ErrNoDeadline.
type pipeConn struct {
	handle    uintptr
	name      string
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func (c *pipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		if c.closed.Load() {
			return 0, io.EOF
		}
		var n uint32
		r1, _, lerr := procReadFile.Call(c.handle, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)),
			uintptr(unsafe.Pointer(&n)), 0)
		if r1 != 0 {
			if n > 0 {
				return int(n), nil
			}
		} else {
			if n > 0 {
				return int(n), nil
			}
			errno := errnoCode(lerr)
			if errno == errorBrokenPipe {
				return 0, io.EOF
			}
			if !pipeRetryable(errno) {
				return 0, lerr
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (c *pipeConn) Write(b []byte) (int, error) {
	written := 0
	var stalledSince time.Time
	for written < len(b) {
		if c.closed.Load() {
			return written, io.EOF
		}
		var n uint32
		r1, _, lerr := procWriteFile.Call(c.handle, uintptr(unsafe.Pointer(&b[written])),
			uintptr(len(b)-written), uintptr(unsafe.Pointer(&n)), 0)
		if n > 0 {
			written += int(n)
			stalledSince = time.Time{}
		}
		if r1 != 0 {
			continue
		}
		errno := errnoCode(lerr)
		if errno == errorBrokenPipe {
			if written > 0 {
				return written, nil
			}
			return 0, lerr
		}
		if !pipeRetryable(errno) {
			if written > 0 {
				return written, nil
			}
			return 0, lerr
		}
		// Frames fit the pipe buffer outright; sustained
		// no-space means the peer is gone (see helper).
		if stalledSince.IsZero() {
			stalledSince = time.Now()
		} else if time.Since(stalledSince) > 200*time.Millisecond {
			if written > 0 {
				return written, nil
			}
			return 0, lerr
		}
		time.Sleep(2 * time.Millisecond)
	}
	return written, nil
}

func (c *pipeConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.closeErr = syscall.CloseHandle(syscall.Handle(c.handle))
	})
	return c.closeErr
}

func (c *pipeConn) LocalAddr() net.Addr                { return pipeAddr{name: c.name} }
func (c *pipeConn) RemoteAddr() net.Addr               { return pipeAddr{name: c.name} }
func (c *pipeConn) SetDeadline(_ time.Time) error      { return os.ErrNoDeadline }
func (c *pipeConn) SetReadDeadline(_ time.Time) error  { return os.ErrNoDeadline }
func (c *pipeConn) SetWriteDeadline(_ time.Time) error { return os.ErrNoDeadline }

type pipeAddr struct{ name string }

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return a.name }
