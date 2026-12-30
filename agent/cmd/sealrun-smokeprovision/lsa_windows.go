//go:build windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// LSA account-rights modes for the smoke probe: grant or
// revoke SeBatchLogonRight ("Log on as a batch job") for
// the throwaway standard user so its scheduled-task probe
// can log on in session 0. Local Users do not hold the
// batch-logon right by default on Windows Server, which
// silently prevents password-logon tasks from starting.
// The smoke grants the right only for the probe's
// duration and revokes it right after (targeted LSA
// change on the CI runner, no policy-file surgery).

var (
	lsaAdvapi32 = syscall.NewLazyDLL("advapi32.dll")

	procLsaOpenPolicy          = lsaAdvapi32.NewProc("LsaOpenPolicy")
	procLsaAddAccountRights    = lsaAdvapi32.NewProc("LsaAddAccountRights")
	procLsaRemoveAccountRights = lsaAdvapi32.NewProc("LsaRemoveAccountRights")
	// No LsaClosePolicy: the policy handle is leaked for
	// the short life of this smoke tool process (the
	// export lookup proved unreliable on the smoke
	// runners; the OS reclaims it at exit).
)

type lsaUnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

type lsaObjectAttributes struct {
	Length                   uint32
	RootDirectory            uintptr
	ObjectName               *lsaUnicodeString
	Attributes               uint32
	SecurityDescriptor       uintptr
	SecurityQualityOfService uintptr
}

func runLSA(account string, add bool) int {
	sidPtr, sidBuf, err := lookupSID(account)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lsa: resolve account:", err)
		return 1
	}
	defer runtime.KeepAlive(sidBuf)
	_ = sidPtr

	var policy unsafe.Pointer
	attrs := lsaObjectAttributes{Length: uint32(unsafe.Sizeof(lsaObjectAttributes{}))}
	// LsaAddAccountRights needs POLICY_CREATE_ACCOUNT
	// (0x10) | POLICY_LOOKUP_NAMES (0x800); anything less
	// returns STATUS_ACCESS_DENIED.
	const desired = 0x10 | 0x800
	r1, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs)), uintptr(desired), uintptr(unsafe.Pointer(&policy)))
	if r1 != 0 {
		fmt.Fprintf(os.Stderr, "lsa: LsaOpenPolicy status=%d\n", r1)
		return 1
	}

	rightText := "SeBatchLogonRight"
	rightPtr, err := syscall.UTF16PtrFromString(rightText)
	if err != nil {
		return 1
	}
	right := lsaUnicodeString{
		Length:        uint16(len(rightText) * 2),
		MaximumLength: uint16((len(rightText) + 1) * 2),
		Buffer:        rightPtr,
	}
	runtime.KeepAlive(rightPtr)
	var status uintptr
	if add {
		status, _, _ = procLsaAddAccountRights.Call(uintptr(policy), uintptr(sidPtr), uintptr(unsafe.Pointer(&right)), 1)
	} else {
		status, _, _ = procLsaRemoveAccountRights.Call(uintptr(policy), uintptr(sidPtr), 0, uintptr(unsafe.Pointer(&right)), 1)
	}
	if status != 0 {
		// Revoking a right the account does not hold
		// returns STATUS_OBJECT_NAME_NOT_FOUND; the
		// desired end state already holds, so the
		// smoke's finally-block revoke stays idempotent.
		if !add && status == 0xC0000034 {
			return 0
		}
		fmt.Fprintf(os.Stderr, "lsa: account rights status=%d (add=%v)\n", status, add)
		return 1
	}
	return 0
}

// lookupSID resolves an account name to a SID buffer that
// the caller keeps alive. The referenced-domain buffers
// are non-NULL: LookupAccountNameW with a NULL domain pair
// crashes inside advapi32 on current Windows builds (the
// same defect the helper's resolver works around).
func lookupSID(name string) (unsafe.Pointer, []byte, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, nil, err
	}
	var sidLen uint32
	var use uint32
	domainBuf := make([]uint16, 256)
	var domainLen uint32 = 256
	_ = syscall.LookupAccountName(nil, namePtr, nil, &sidLen, &domainBuf[0], &domainLen, &use)
	runtime.KeepAlive(namePtr)
	if sidLen == 0 {
		return nil, nil, fmt.Errorf("cannot size SID for %s", name)
	}
	buf := make([]byte, sidLen)
	sid := (*syscall.SID)(unsafe.Pointer(&buf[0]))
	domainLen = 256
	if err := syscall.LookupAccountName(nil, namePtr, sid, &sidLen, &domainBuf[0], &domainLen, &use); err != nil {
		return nil, nil, err
	}
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(domainBuf)
	return unsafe.Pointer(sid), buf, nil
}
