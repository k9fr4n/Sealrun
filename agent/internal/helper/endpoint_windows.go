// Windows endpoint: named pipe \\.\pipe\sealrun-helper with a
// security descriptor granting access only to SYSTEM,
// Administrators and the agent service SID, remote clients
// rejected, exactly one instance (issue #40).
//
// Peer verification: after a client connects the helper
// impersonates the pipe client only long enough to read its
// token, requires the token user SID to equal the agent
// service SID (NT SERVICE\Sealrun resolved at startup),
// obtains the client PID, verifies that process's image is
// the installed agent binary, then reverts impersonation
// before the request is read. The helper never acts while
// impersonating.
//
// Implementation note: the Go standard library has no named
// pipe API, so the few missing calls are made through
// syscall.NewLazyDLL (kernel32/advapi32) — standard library
// mechanisms only, no golang.org/x/sys dependency (Q11).
package helper

import (
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

const (
	tokenQuery          = 0x0008
	tokenUserClass      = 1 // TokenUser
	processQueryLimited = 0x1000
	errorPipeConnected  = 535
	errorInsuffBuffer   = 122
	currentThreadPseudo = ^uintptr(1) // -2 pseudo-handle
	invalidHandleValue  = ^uintptr(0)
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	procCreateNamedPipeW                 = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe                 = kernel32.NewProc("ConnectNamedPipe")
	procGetNamedPipeClientProcessID      = kernel32.NewProc("GetNamedPipeClientProcessId")
	procQueryFullProcessImageNameW       = kernel32.NewProc("QueryFullProcessImageNameW")
	procRevertToSelf                     = advapi32.NewProc("RevertToSelf")
	procImpersonateNamedPipeClient       = advapi32.NewProc("ImpersonateNamedPipeClient")
	procOpenThreadToken                  = advapi32.NewProc("OpenThreadToken")
	procConvertStringSecurityDescriptorW = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procReadFile                         = kernel32.NewProc("ReadFile")
	procWriteFile                        = kernel32.NewProc("WriteFile")
	procSetNamedPipeHandleState          = kernel32.NewProc("SetNamedPipeHandleState")
)

type securityAttributes struct {
	Length             uint32
	SecurityDescriptor *byte
	InheritHandle      int32
}

// checkIdentity (Windows): this process's token SID must
// differ from the agent service SID.
func (s *Server) checkIdentity() error {
	self := s.cfg.SelfSID
	if self == "" {
		resolved, err := currentProcessSIDString()
		if err != nil {
			return fmt.Errorf("startup check failed (identity): cannot determine process SID")
		}
		self = resolved
	}
	if s.cfg.AgentSID != "" && strings.EqualFold(self, s.cfg.AgentSID) {
		return fmt.Errorf("startup check failed (identity): helper process identity equals the agent service identity")
	}
	return nil
}

// checkTrustNotAgentWritable (Windows): DACL inspection is
// packaging's pinned duty (#43 installs the file ACLs); the
// helper startup does not claim a check it cannot establish
// on this platform. Anchor/allowlist strict loading still
// applies in full. Disclosed in docs/privileged-helper.md.
func (s *Server) checkTrustNotAgentWritable(path, what string) error {
	return nil
}

type windowsListener struct {
	name      string
	sdPtr     *byte
	cfg       Config
	nowFn     func() time.Time
	pending   uintptr // first instance created at listen time
	mu        sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
	current   uintptr // handle currently in ConnectNamedPipe
}

var errEndpointClosed = fmt.Errorf("helper: endpoint closed")

func (s *Server) listenEndpoint() (endpointListener, error) {
	// The Linux backlog bound does not apply to a one-instance
	// pipe; resolving it here keeps the knob validated on
	// both platforms.
	_ = s.backlog()
	pipeName := s.cfg.PipeName
	if pipeName == "" {
		pipeName = helperipc.WindowsPipePath
	}
	if s.cfg.AgentSID == "" {
		return nil, fmt.Errorf("agent service SID is unresolved")
	}
	// Amendment D': the agent ACE mask is exactly
	// 0x00100183 (never GA), matching the client open mask.
	sddl := helperipc.WindowsPipeSDDL(s.cfg.AgentSID)
	// The pinned descriptor names SYSTEM as owner/group.
	// Only a SYSTEM process may create an object with that
	// owner (production helper); a non-SYSTEM process
	// (unit tests with injected identities) gets the same
	// DACL with the creator-default owner instead of
	// failing pipe creation with ERROR_INVALID_OWNER.
	selfSID := s.cfg.SelfSID
	if selfSID == "" {
		if resolved, rerr := currentProcessSIDString(); rerr == nil {
			selfSID = resolved
		}
	}
	if !strings.EqualFold(selfSID, "S-1-5-18") {
		sddl = strings.TrimPrefix(sddl, "O:SYG:SY")
	}
	sdPtr, err := stringSecurityDescriptor(sddl)
	if err != nil {
		return nil, fmt.Errorf("cannot build pipe security descriptor")
	}
	l := &windowsListener{name: pipeName, sdPtr: sdPtr, cfg: s.cfg, nowFn: s.nowFn}
	handle, err := l.createInstance()
	if err != nil {
		_, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(sdPtr)))
		return nil, err
	}
	l.pending = handle
	return l, nil
}

func (l *windowsListener) createInstance() (uintptr, error) {
	namePtr, err := syscall.UTF16PtrFromString(l.name)
	if err != nil {
		return 0, fmt.Errorf("endpoint: invalid pipe name")
	}
	sa := securityAttributes{Length: uint32(unsafe.Sizeof(securityAttributes{})), SecurityDescriptor: l.sdPtr}
	const (
		pipeAccessDuplex        = 0x00000003
		fileFlagFirstPipeInst   = 0x00080000
		pipeRejectRemoteClients = 0x00000008
		pipeInBuffer            = 32768
		pipeOutBuffer           = 32768
	)
	r1, _, lerr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		pipeAccessDuplex|fileFlagFirstPipeInst,
		pipeRejectRemoteClients,
		1, // maximum instances: exactly one
		pipeOutBuffer,
		pipeInBuffer,
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	if r1 == invalidHandleValue {
		return 0, fmt.Errorf("endpoint: cannot create named pipe (%v)", lerr)
	}
	return r1, nil
}

func (l *windowsListener) Accept() (acceptedConn, error) {
	l.mu.Lock()
	handle := l.pending
	l.pending = 0
	l.mu.Unlock()
	if handle == 0 {
		h, err := l.createInstance()
		if err != nil {
			if l.closed.Load() {
				return acceptedConn{}, errEndpointClosed
			}
			return acceptedConn{}, err
		}
		handle = h
	}
	l.mu.Lock()
	l.current = handle
	l.mu.Unlock()
	// ConnectNamedPipe(handle, overlapped=NULL): synchronous.
	// Decide from the BOOL return first: on success the
	// returned error is GetLastError(), which is stale and
	// can hold any previous non-535 value. ERROR_PIPE_CONNECTED
	// (535) with a false return means the client connected
	// before this call and is also success.
	r1, _, cerr := procConnectNamedPipe.Call(handle, 0)
	l.mu.Lock()
	l.current = 0
	l.mu.Unlock()
	if l.closed.Load() {
		_ = syscall.CloseHandle(syscall.Handle(handle))
		return acceptedConn{}, errEndpointClosed
	}
	if r1 == 0 && errnoCode(cerr) != errorPipeConnected {
		if l.cfg.Stderr != nil {
			fmt.Fprintf(l.cfg.Stderr, "sealrun-helper: ConnectNamedPipe failed errno=%d\n", errnoCode(cerr))
		}
		_ = syscall.CloseHandle(syscall.Handle(handle))
		return acceptedConn{}, fmt.Errorf("endpoint: connect failed (%v)", cerr)
	}
	peer, ok := l.authenticate(handle)
	// Switch the handle to PIPE_NOWAIT poll mode before any
	// frame IO (see rawPipeConn): with synchronous blocking IO
	// a timeout-path CloseHandle blocks until pending reads/
	// writes complete, wedging the sequential accept loop.
	if err := setPipeNoWait(handle); err != nil {
		_ = syscall.CloseHandle(syscall.Handle(handle))
		return acceptedConn{}, err
	}
	return acceptedConn{conn: &rawPipeConn{handle: handle, name: l.name}, peer: peer, peerOK: ok, acceptedAt: l.nowFn()}, nil
}

const (
	errorNoData     = 232
	errorPipeBusy   = 231
	errorBrokenPipe = 109
	pipeNoWait      = 1 // PIPE_NOWAIT (byte read mode is 0)
)

func setPipeNoWait(handle uintptr) error {
	mode := uint32(pipeNoWait)
	r1, _, lerr := procSetNamedPipeHandleState.Call(handle, uintptr(unsafe.Pointer(&mode)), 0, 0)
	if r1 == 0 {
		return fmt.Errorf("endpoint: cannot set pipe non-blocking mode (%v)", lerr)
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

// rawPipeConn is a net.Conn over a synchronously-created raw
// pipe handle in PIPE_NOWAIT poll mode, using ReadFile/
// WriteFile directly. It deliberately avoids os.NewFile (the
// runtime poller would issue overlapped IO on a handle opened
// without FILE_FLAG_OVERLAPPED) and blocking synchronous IO
// (CloseHandle on a handle with pending synchronous operations
// blocks until they complete, which wedges timeout paths).
// Polling at 2ms for one sequential connection is bounded and
// cheap, and Close is always prompt. Deadlines are enforced
// by the pipeline's goroutine-plus-close timeouts, so
// SetDeadline returns os.ErrNoDeadline.
type rawPipeConn struct {
	handle    uintptr
	name      string
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func (c *rawPipeConn) Read(b []byte) (int, error) {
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

func (c *rawPipeConn) Write(b []byte) (int, error) {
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
		// Retryable (no buffer space right now). Frames are
		// at most 16384 bytes against a 32768-byte pipe
		// buffer, so sustained no-space means the peer is
		// gone, not slow: bound the stall instead of spinning
		// until the caller's timeout while holding the one
		// pipe instance busy.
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

func (c *rawPipeConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.closeErr = syscall.CloseHandle(syscall.Handle(c.handle))
	})
	return c.closeErr
}

func (c *rawPipeConn) LocalAddr() net.Addr                { return &pipeAddr{name: c.name} }
func (c *rawPipeConn) RemoteAddr() net.Addr               { return &pipeAddr{name: c.name} }
func (c *rawPipeConn) SetDeadline(_ time.Time) error      { return os.ErrNoDeadline }
func (c *rawPipeConn) SetReadDeadline(_ time.Time) error  { return os.ErrNoDeadline }
func (c *rawPipeConn) SetWriteDeadline(_ time.Time) error { return os.ErrNoDeadline }

// authenticate impersonates the pipe client only long enough
// to read its token SID, checks the client PID image, and
// always reverts impersonation before returning.
//
// The OS thread is locked for the whole impersonation window:
// impersonation is per-thread state, and Go may otherwise
// migrate the goroutine to another OS thread between
// ImpersonateNamedPipeClient and OpenThreadToken/RevertToSelf
// (async preemption), which would read the wrong token and
// leak impersonation on the abandoned thread.
func (l *windowsListener) authenticate(handle uintptr) (PeerIdentity, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var pid uint32
	r1, _, _ := procGetNamedPipeClientProcessID.Call(handle, uintptr(unsafe.Pointer(&pid)))
	pidKnown := r1 != 0
	r1, _, lerr := procImpersonateNamedPipeClient.Call(handle)
	if r1 == 0 {
		return PeerIdentity{
			Description: fmt.Sprintf("sid:unknown pid:%d", pid),
			PID:         pid,
			detail:      fmt.Sprintf("impersonate failed (pidKnown=%v errno=%d)", pidKnown, errnoCode(lerr)),
		}, false
	}
	sidStr, sidErr := impersonatedTokenSIDString()
	// Revert before any further work or return: the helper
	// never acts while impersonating the client. A failed
	// revert fails closed (refuse this connection).
	rev1, _, _ := procRevertToSelf.Call()
	revertFailed := rev1 == 0
	peer := PeerIdentity{
		Description: fmt.Sprintf("sid:%s pid:%d", sidStr, pid),
		SID:         sidStr,
		PID:         pid,
	}
	if revertFailed {
		peer.detail = "impersonation revert failed"
		return peer, false
	}
	if sidErr != nil || !pidKnown {
		peer.detail = fmt.Sprintf("token SID unavailable (pidKnown=%v err=%v)", pidKnown, sidErr)
		return peer, false
	}
	if !strings.EqualFold(sidStr, l.cfg.AgentSID) {
		peer.detail = "peer SID mismatch"
		return peer, false
	}
	if !checkProcessImage(pid, l.cfg.ExpectedImageName) {
		peer.detail = "process image mismatch"
		return peer, false
	}
	return peer, true
}

func (l *windowsListener) Close() error {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		// Wake a ConnectNamedPipe blocked in Accept with a
		// dummy client connection; Accept notices the closed
		// flag, closes the instance and returns closed
		// without authenticating or auditing the dummy. The
		// dial retries briefly: a single attempt races the
		// moment between a handled connection and the next
		// instance creation, when no instance exists yet and
		// CreateFile fails instantly, which would otherwise
		// leave ConnectNamedPipe blocked forever.
		deadline := time.Now().Add(3 * time.Second)
		idleChecks := 0
		for {
			if client, err := os.OpenFile(l.name, os.O_RDWR, 0); err == nil {
				_ = client.Close()
				break
			}
			if time.Now().After(deadline) {
				break
			}
			// If the accept loop already exited (no pending
			// or in-flight instance will ever appear), stop
			// waiting promptly instead of spinning to the
			// deadline.
			l.mu.Lock()
			idle := l.pending == 0 && l.current == 0
			l.mu.Unlock()
			if idle {
				idleChecks++
				if idleChecks >= 25 {
					break
				}
			} else {
				idleChecks = 0
			}
			time.Sleep(10 * time.Millisecond)
		}
		l.mu.Lock()
		pending := l.pending
		l.pending = 0
		current := l.current
		l.mu.Unlock()
		if pending != 0 {
			_ = syscall.CloseHandle(syscall.Handle(pending))
		}
		_ = current // in-flight handle is closed by Accept's closed path
		if l.sdPtr != nil {
			// Freed exactly once (closeOnce). The pointer
			// field itself is not cleared: createInstance on
			// a racing Accept would read a stale pointer
			// rather than race this write, and the closed
			// flag stops new instances first.
			_, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(l.sdPtr)))
		}
	})
	return nil
}

func (l *windowsListener) Addr() net.Addr {
	return &pipeAddr{name: l.name}
}

type pipeAddr struct{ name string }

func (a *pipeAddr) Network() string { return "pipe" }
func (a *pipeAddr) String() string  { return a.name }

// impersonatedTokenSIDString reads the current thread token's
// user SID. The caller must be impersonating the pipe client
// and must revert impersonation immediately afterwards.
func impersonatedTokenSIDString() (string, error) {
	var token syscall.Token
	// OpenThreadToken(thread, TOKEN_QUERY, bOpenAsSelf=false):
	// with impersonation active the effective token is the
	// client's.
	r1, _, lerr := procOpenThreadToken.Call(
		currentThreadPseudo, tokenQuery, 0,
		uintptr(unsafe.Pointer(&token)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("endpoint: cannot open client token (%v)", lerr)
	}
	defer func() { _ = syscall.CloseHandle(syscall.Handle(token)) }()
	return tokenUserSIDString(token)
}

// currentProcessSIDString resolves this process's token user
// SID (startup identity check, production wiring).
func currentProcessSIDString() (string, error) {
	procHandle, err := syscall.GetCurrentProcess()
	if err != nil {
		return "", fmt.Errorf("endpoint: cannot get current process")
	}
	var token syscall.Token
	if err := syscall.OpenProcessToken(procHandle, tokenQuery, &token); err != nil {
		return "", fmt.Errorf("endpoint: cannot open process token")
	}
	defer func() { _ = syscall.CloseHandle(syscall.Handle(token)) }()
	return tokenUserSIDString(token)
}

func tokenUserSIDString(token syscall.Token) (string, error) {
	var needed uint32
	_ = syscall.GetTokenInformation(token, tokenUserClass, nil, 0, &needed)
	if needed == 0 {
		return "", fmt.Errorf("endpoint: token user size unknown")
	}
	buf := make([]byte, needed)
	if err := syscall.GetTokenInformation(token, tokenUserClass, &buf[0], needed, &needed); err != nil {
		return "", fmt.Errorf("endpoint: cannot read token user")
	}
	tu := (*syscall.Tokenuser)(unsafe.Pointer(&buf[0]))
	var strPtr *uint16
	if err := syscall.ConvertSidToStringSid(tu.User.Sid, &strPtr); err != nil {
		return "", fmt.Errorf("endpoint: cannot render token SID")
	}
	s := utf16PtrToString(strPtr)
	_, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(strPtr)))
	return s, nil
}

// checkProcessImage verifies the process image base name
// equals the expected installed agent binary name.
func checkProcessImage(pid uint32, expectedBase string) bool {
	if pid == 0 || expectedBase == "" {
		return false
	}
	handle, err := syscall.OpenProcess(processQueryLimited, false, pid)
	if err != nil {
		return false
	}
	defer func() { _ = syscall.CloseHandle(handle) }()
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullProcessImageNameW.Call(
		uintptr(handle), 0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 || size == 0 {
		return false
	}
	full := syscall.UTF16ToString(buf[:size])
	base := full
	if i := strings.LastIndexAny(full, `\/`); i >= 0 {
		base = full[i+1:]
	}
	return strings.EqualFold(base, expectedBase)
}

// stringSecurityDescriptor converts an SDDL string to a
// self-relative security descriptor (caller frees it with
// LocalFree).
func stringSecurityDescriptor(sddl string) (*byte, error) {
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, err
	}
	var sdPtr *byte
	var sdSize uint32
	// Exactly four arguments: (StringSecurityDescriptor,
	// StringSDRevision=1, *SecurityDescriptor out,
	// *SecurityDescriptorSize out). There is no
	// SecurityInformation parameter on this API; passing one
	// shifts the out-pointer into the size slot (write to 0x4).
	r1, _, lerr := procConvertStringSecurityDescriptorW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		1,
		uintptr(unsafe.Pointer(&sdPtr)),
		uintptr(unsafe.Pointer(&sdSize)),
	)
	runtime.KeepAlive(sddlPtr)
	runtime.KeepAlive(sdPtr)
	if r1 == 0 {
		return nil, fmt.Errorf("endpoint: cannot convert security descriptor (%v)", lerr)
	}
	return sdPtr, nil
}

// errnoCode extracts the numeric Win32 error from a lazy-proc
// call error.
func errnoCode(err error) int {
	if err == nil {
		return 0
	}
	if en, ok := err.(syscall.Errno); ok {
		return int(en)
	}
	return -1
}

// utf16PtrToString converts a NUL-terminated UTF-16 pointer to
// a Go string (the standard library has no UTF16PtrToString).
func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + uintptr(n)*2)) != 0 {
		n++
	}
	raw := unsafe.Slice(p, n)
	return syscall.UTF16ToString(raw)
}

// lookupAccountSIDString resolves an account name (for
// example "NT SERVICE\Sealrun") to its SID string.
func lookupAccountSIDString(name string) (string, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	var sidLen uint32
	var use uint32
	// The referenced-domain buffer must be non-NULL on
	// both calls: LookupAccountNameW documents NULL domain
	// arguments as legal, but on current Windows builds
	// (Server 2025 in the packaging smoke) a NULL domain
	// pair crashes the call with an access violation
	// inside advapi32 instead of returning. A 256-wide
	// buffer covers every built-in domain name this
	// resolves ("NT SERVICE" and well-known groups); an
	// undersized domain fails the call cleanly rather
	// than crashing.
	domainBuf := make([]uint16, 256)
	var domainLen uint32 = 256
	_ = syscall.LookupAccountName(nil, namePtr, nil, &sidLen, &domainBuf[0], &domainLen, &use)
	runtime.KeepAlive(namePtr)
	if sidLen == 0 {
		return "", fmt.Errorf("endpoint: cannot size account SID")
	}
	buf := make([]byte, sidLen)
	sid := (*syscall.SID)(unsafe.Pointer(&buf[0]))
	domainLen = 256
	if err := syscall.LookupAccountName(nil, namePtr, sid, &sidLen, &domainBuf[0], &domainLen, &use); err != nil {
		return "", fmt.Errorf("endpoint: cannot resolve account SID")
	}
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(buf)
	runtime.KeepAlive(domainBuf)
	var strPtr *uint16
	if err := syscall.ConvertSidToStringSid(sid, &strPtr); err != nil {
		return "", fmt.Errorf("endpoint: cannot render account SID")
	}
	s := utf16PtrToString(strPtr)
	_, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(strPtr)))
	return s, nil
}
