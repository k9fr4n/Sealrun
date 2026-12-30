// Windows Event Log reporting through the standard
// library only: open the source, report one event with
// insertion strings, close. The sources are registered by
// the installer (packaging/windows/eventlog.wxs); reporting
// to an unregistered source in a foreground test simply
// fails silently here.
package winservice

import (
	"runtime"
	"syscall"
	"unsafe"
)

var (
	eventAdvapi32dll = syscall.NewLazyDLL("advapi32.dll")

	procRegisterEventSourceW  = eventAdvapi32dll.NewProc("RegisterEventSourceW")
	procReportEventW          = eventAdvapi32dll.NewProc("ReportEventW")
	procDeregisterEventSource = eventAdvapi32dll.NewProc("DeregisterEventSource")
)

func logEventPlatform(source string, id uint32, severity uint16, strings []string) {
	if source == "" {
		return
	}
	sourcePtr, err := syscall.UTF16PtrFromString(source)
	if err != nil {
		return
	}
	r1, _, _ := procRegisterEventSourceW.Call(0, uintptr(unsafe.Pointer(sourcePtr)))
	runtime.KeepAlive(sourcePtr)
	if r1 == 0 {
		return
	}
	handle := syscall.Handle(r1)
	defer func() { _, _, _ = procDeregisterEventSource.Call(uintptr(handle)) }()

	ptrs := make([]*uint16, len(strings))
	for i, s := range strings {
		p, err := syscall.UTF16PtrFromString(s)
		if err != nil {
			return
		}
		ptrs[i] = p
	}
	var tablePtr unsafe.Pointer
	if len(ptrs) > 0 {
		tablePtr = unsafe.Pointer(&ptrs[0])
	}
	// ReportEventW(handle, type, category, eventID,
	// userSID=nil, numStrings, dataLength=0, stringsTable,
	// rawData=nil). The data-length argument precedes the
	// strings table: this is the parameter order the .NET
	// Framework's own advapi32 declaration uses, verified
	// empirically against the documented order, which the
	// event log service rejects with ERROR_INVALID_PARAMETER
	// (87) on current Windows (see the smoke test, which
	// asserts the events actually land).
	procReportEventW.Call(
		uintptr(handle),
		uintptr(severity),
		0,
		uintptr(id),
		0,
		uintptr(len(ptrs)),
		0,
		uintptr(tablePtr),
		0,
	)
	runtime.KeepAlive(ptrs)
}
