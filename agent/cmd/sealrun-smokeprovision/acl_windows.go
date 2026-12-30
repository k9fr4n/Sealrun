//go:build windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// ACL readback modes (smoke assertions, issue #43): print
// the owner SID, group SID, protected-DACL flag and every
// ACE (type|flags|mask|SID) of an object as plain lines:
//
//	acl <path>...          filesystem objects (GetNamedSecurityInfo)
//	servicedacl <service>  a service object (SCM READ_CONTROL handle)
//	pipeacl                the live helper named pipe
//
// Masks are numeric, so the PowerShell smoke compares sets
// exactly without depending on SDDL rendering aliases.
func runACLMode(args []string) int {
	mode := args[0]
	switch mode {
	case "acl":
		for _, path := range args[1:] {
			if !printPathSD(path) {
				return 1
			}
		}
		return 0
	case "servicedacl":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: servicedacl <service>")
			return 2
		}
		return printServiceSD(args[1])
	case "pipeacl":
		return printPipeSD()
	default:
		fmt.Fprintln(os.Stderr, "usage: acl <path>... | servicedacl <service> | pipeacl")
		return 2
	}
}

var (
	aclAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	aclKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procGetNamedSecurityInfoW        = aclAdvapi32.NewProc("GetNamedSecurityInfoW")
	procGetSecurityInfoACL           = aclAdvapi32.NewProc("GetSecurityInfo")
	procGetSecurityDescriptorOwner   = aclAdvapi32.NewProc("GetSecurityDescriptorOwner")
	procGetSecurityDescriptorGroup   = aclAdvapi32.NewProc("GetSecurityDescriptorGroup")
	procGetSecurityDescriptorControl = aclAdvapi32.NewProc("GetSecurityDescriptorControl")
	procGetSecurityDescriptorDacl    = aclAdvapi32.NewProc("GetSecurityDescriptorDacl")
	procGetAce                       = aclAdvapi32.NewProc("GetAce")
	procOpenSCManagerW               = aclAdvapi32.NewProc("OpenSCManagerW")
	procOpenServiceW                 = aclAdvapi32.NewProc("OpenServiceW")
	procCreateFileWACL               = aclKernel32.NewProc("CreateFileW")
)

const (
	seFileObject    = 1
	seServiceObject = 2
	ownerGroupDacl  = 0x1 | 0x2 | 0x4 // OWNER | GROUP | DACL
	seDaclProtected = 0x1000          // SE_DACL_PROTECTED
)

// printPathSD prints the descriptor lines for one path.
func printPathSD(path string) bool {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "acl: bad path")
		return false
	}
	var sdPtr unsafe.Pointer
	r1, _, lerr := procGetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject, ownerGroupDacl,
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&sdPtr)),
	)
	runtime.KeepAlive(pathPtr)
	if r1 != 0 {
		fmt.Fprintf(os.Stderr, "acl: cannot read security info for %s (%v)\n", path, lerr)
		return false
	}
	defer freeSD(sdPtr)
	return printSD(sdPtr)
}

func printServiceSD(name string) int {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "acl: bad service name")
		return 1
	}
	r1, _, lerr := procOpenSCManagerW.Call(0, 0, 0x1) // SC_MANAGER_CONNECT
	if r1 == 0 {
		fmt.Fprintf(os.Stderr, "acl: open SCM failed (%v)\n", lerr)
		return 1
	}
	scm := syscall.Handle(r1)
	defer func() { _ = syscall.CloseHandle(scm) }()
	r1, _, lerr = procOpenServiceW.Call(uintptr(scm), uintptr(unsafe.Pointer(namePtr)), 0x00020000) // READ_CONTROL
	runtime.KeepAlive(namePtr)
	if r1 == 0 {
		fmt.Fprintf(os.Stderr, "acl: open service failed (%v)\n", lerr)
		return 1
	}
	svc := syscall.Handle(r1)
	defer func() { _ = syscall.CloseHandle(svc) }()
	var owner, group, dacl, sacl, sdPtr unsafe.Pointer
	r1, _, lerr = procGetSecurityInfoACL.Call(
		uintptr(svc), seServiceObject, ownerGroupDacl,
		uintptr(unsafe.Pointer(&owner)),
		uintptr(unsafe.Pointer(&group)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&sacl)),
		uintptr(unsafe.Pointer(&sdPtr)),
	)
	if r1 != 0 {
		fmt.Fprintf(os.Stderr, "acl: service security info failed (%v)\n", lerr)
		return 1
	}
	defer freeSD(sdPtr)
	if !printSD(sdPtr) {
		return 1
	}
	return 0
}

// printPipeSD opens the live helper pipe with READ_CONTROL
// and prints its descriptor lines. Opening consumes one
// sequential connection; the helper peer-refuses the smoke
// process and moves on (expected, see main.go).
func printPipeSD() int {
	namePtr, err := syscall.UTF16PtrFromString(`\\.\pipe\sealrun-helper`)
	if err != nil {
		fmt.Fprintln(os.Stderr, "acl: bad pipe name")
		return 1
	}
	const (
		readControl   = 0x00020000
		synchronize   = 0x00100000
		openExisting  = 3
		sqosPresent   = 0x00100000
		impersonation = 0x00020000
	)
	invalid := ^uintptr(0)
	var handle uintptr
	deadline := time.Now().Add(10 * time.Second)
	for {
		r1, _, _ := procCreateFileWACL.Call(
			uintptr(unsafe.Pointer(namePtr)),
			readControl|synchronize,
			0, 0, openExisting,
			sqosPresent|impersonation,
			0,
		)
		if r1 != invalid {
			handle = r1
			break
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "acl: cannot open pipe")
			return 1
		}
		time.Sleep(100 * time.Millisecond)
	}
	runtime.KeepAlive(namePtr)
	defer func() { _ = syscall.CloseHandle(syscall.Handle(handle)) }()
	var owner, group, dacl, sacl, sdPtr unsafe.Pointer
	r1, _, lerr := procGetSecurityInfoACL.Call(
		handle, seFileObject, ownerGroupDacl,
		uintptr(unsafe.Pointer(&owner)),
		uintptr(unsafe.Pointer(&group)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&sacl)),
		uintptr(unsafe.Pointer(&sdPtr)),
	)
	if r1 != 0 {
		fmt.Fprintf(os.Stderr, "acl: pipe security info failed (%v)\n", lerr)
		return 1
	}
	defer freeSD(sdPtr)
	if !printSD(sdPtr) {
		return 1
	}
	return 0
}

// aclHeader mirrors the fixed ACL prefix fields we read.
type aclHeader struct {
	Revision uint8
	Sbz1     uint8
	Size     uint16
	Count    uint16
	Sbz2     uint16
}

// printSD prints owner/group/protected/ACE lines for one
// self-relative security descriptor.
func printSD(sdPtr unsafe.Pointer) bool {
	var ownerPtr, groupPtr unsafe.Pointer
	var defaulted uint32
	procGetSecurityDescriptorOwner.Call(uintptr(sdPtr), uintptr(unsafe.Pointer(&ownerPtr)), uintptr(unsafe.Pointer(&defaulted)))
	procGetSecurityDescriptorGroup.Call(uintptr(sdPtr), uintptr(unsafe.Pointer(&groupPtr)), uintptr(unsafe.Pointer(&defaulted)))
	fmt.Printf("owner=%s\n", sidString(ownerPtr))
	fmt.Printf("group=%s\n", sidString(groupPtr))

	var control uint16
	var revision uint32
	procGetSecurityDescriptorControl.Call(uintptr(sdPtr), uintptr(unsafe.Pointer(&control)), uintptr(unsafe.Pointer(&revision)))
	protected := 0
	if control&seDaclProtected != 0 {
		protected = 1
	}
	fmt.Printf("protected=%d\n", protected)

	var present uint32
	var daclPtr unsafe.Pointer
	var daclDefaulted uint32
	r1, _, _ := procGetSecurityDescriptorDacl.Call(
		uintptr(sdPtr),
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&daclPtr)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if r1 == 0 || present == 0 || daclPtr == nil {
		return true
	}
	hdr := (*aclHeader)(daclPtr)
	for i := 0; i < int(hdr.Count); i++ {
		var acePtr unsafe.Pointer
		r1, _, _ := procGetAce.Call(uintptr(daclPtr), uintptr(i), uintptr(unsafe.Pointer(&acePtr)))
		if r1 == 0 || acePtr == nil {
			continue
		}
		aceType := *(*uint8)(acePtr)
		aceFlags := *(*uint8)(unsafe.Pointer(uintptr(acePtr) + 1))
		mask := *(*uint32)(unsafe.Pointer(uintptr(acePtr) + 4))
		sidPtr := unsafe.Pointer(uintptr(acePtr) + 8)
		fmt.Printf("ace=%d|%d|%d|%s\n", aceType, aceFlags, mask, sidString(sidPtr))
	}
	return true
}

func sidString(sidPtr unsafe.Pointer) string {
	if sidPtr == nil {
		return ""
	}
	var strPtr *uint16
	if err := syscall.ConvertSidToStringSid((*syscall.SID)(sidPtr), &strPtr); err != nil {
		return ""
	}
	defer func() { _, _ = syscall.LocalFree(syscall.Handle(unsafe.Pointer(strPtr))) }()
	return utf16PtrToString(strPtr)
}

func freeSD(sdPtr unsafe.Pointer) {
	if sdPtr != nil {
		_, _ = syscall.LocalFree(syscall.Handle(sdPtr))
	}
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	n := 0
	for *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + uintptr(n)*2)) != 0 {
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}
