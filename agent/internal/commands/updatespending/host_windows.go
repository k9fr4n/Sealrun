package updatespending

import (
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// The production Windows wiring: standard-library lazy-DLL
// calls to ole32.dll, oleaut32.dll and advapi32.dll only. The update
// session is created in-process, the searcher is put
// offline before any search, and every COM object and
// string is released deterministically by the backend
// logic on the locked OS thread. No object that mutates
// update state is ever created or called.

var ole32dll = syscall.NewLazyDLL("ole32.dll")
var oleaut32dll = syscall.NewLazyDLL("oleaut32.dll")
var advapi32dll = syscall.NewLazyDLL("advapi32.dll")

var (
	procCoCreateInstance = ole32dll.NewProc("CoCreateInstance")
	procCoInitializeEx   = ole32dll.NewProc("CoInitializeEx")
	procCoUninitialize   = ole32dll.NewProc("CoUninitialize")
	procSysAllocString   = oleaut32dll.NewProc("SysAllocString")
	procSysFreeString    = oleaut32dll.NewProc("SysFreeString")
	procSysStringLen     = oleaut32dll.NewProc("SysStringLen")
	procRegOpenKeyExW    = advapi32dll.NewProc("RegOpenKeyExW")
	procRegQueryValueExW = advapi32dll.NewProc("RegQueryValueExW")
	procRegCloseKey      = advapi32dll.NewProc("RegCloseKey")
)

const (
	clsctxInprocServer   = 1
	coinitMultithreaded  = 0
	hklm                 = 0x80000002 // HKEY_LOCAL_MACHINE (0x80000000 is HKEY_CLASSES_ROOT)
	maxBSTRUnits         = 8192       // UTF-16 code units retained per string; a surrogate split at the cap decodes cosmetically as U+FFFD
	maxCategories        = 64
	errFileNotFound      = 2
	regQueryValueSizeCap = 1 << 20
)

// vtable slots (IDispatch occupies slots 0..6).
const (
	slotRelease               = 2
	slotCreateUpdateSearcher  = 12 // IUpdateSession
	slotSearch                = 19 // IUpdateSearcher
	slotPutOnline             = 21 // IUpdateSearcher
	slotResultUpdates         = 9  // ISearchResult get_Updates
	slotCollectionItem        = 7  // IUpdateCollection get_Item
	slotCollectionCount       = 10 // IUpdateCollection get_Count
	slotCategoryCount         = 9  // ICategoryCollection get_Count
	slotUpdateTitle           = 7  // IUpdate get_Title
	slotUpdateCategories      = 11 // IUpdate get_Categories
	slotUpdateIdentity        = 19 // IUpdate get_Identity
	slotUpdateInstallBehavior = 21 // IUpdate get_InstallationBehavior
	slotUpdatePublished       = 30 // IUpdate get_LastDeploymentChangeTime
	slotUpdateMsrcSeverity    = 34 // IUpdate get_MsrcSeverity
	slotIdentityRevision      = 7  // IUpdateIdentity get_RevisionNumber
	slotIdentityUpdateID      = 8  // IUpdateIdentity get_UpdateID
	slotCategoryName          = 7  // ICategory get_Name
	slotCategoryID            = 8  // ICategory get_CategoryID
	slotBehaviorReboot        = 9  // IInstallationBehavior get_RebootBehavior
)

func hostBackend() Backend {
	return &windowsBackend{api: windowsNativeAPI{}}
}

type windowsNativeAPI struct{}

type comVtbl struct{ slots [64]uintptr }

type comObject struct{ vtbl *comVtbl }

func callSlot(ptr unsafe.Pointer, slot int, args ...uintptr) uint32 {
	if ptr == nil {
		return 1
	}
	obj := (*comObject)(ptr)
	fn := obj.vtbl.slots[slot]
	ret, _, _ := syscall.SyscallN(fn, args...)
	return uint32(ret)
}

func (windowsNativeAPI) release(ptr unsafe.Pointer) {
	if ptr != nil {
		callSlot(ptr, slotRelease, uintptr(ptr))
	}
}

func allocBSTR(s string) *uint16 {
	units, err := syscall.UTF16FromString(s)
	if err != nil || len(units) == 0 {
		return nil
	}
	ret, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(&units[0])))
	if ret == 0 {
		return nil
	}
	// unsafe.Add form: see certificatesinventory for why
	// the direct conversion and the former holder trick
	// are both unusable here (vet / nil read-back).
	return (*uint16)(unsafe.Add(nil, ret))
}

func freeBSTR(b *uint16) {
	if b != nil && procSysFreeString.Find() == nil {
		procSysFreeString.Call(uintptr(unsafe.Pointer(b)))
	}
}

func bstrToString(b *uint16) string {
	if b == nil || procSysStringLen.Find() != nil {
		return ""
	}
	n, _, _ := procSysStringLen.Call(uintptr(unsafe.Pointer(b)))
	count := int(n)
	if count > maxBSTRUnits {
		count = maxBSTRUnits
	}
	if count <= 0 {
		return ""
	}
	units := unsafe.Slice(b, count)
	return string(utf16.Decode(units))
}

func (windowsNativeAPI) activate() (unsafe.Pointer, bool, uint32) {
	if procCoInitializeEx.Find() != nil || procCoCreateInstance.Find() != nil {
		return nil, false, 1
	}
	ret, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	usable, owned := classifyActivateHR(uint32(ret))
	if !usable {
		return nil, false, uint32(ret)
	}
	var session unsafe.Pointer
	ret, _, _ = procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidUpdateSession)), 0, clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidUpdateSession)), uintptr(unsafe.Pointer(&session)))
	if uint32(ret) != 0 || session == nil {
		if owned {
			procCoUninitialize.Call()
		}
		return nil, false, uint32(ret)
	}
	return session, owned, 0
}

func (a windowsNativeAPI) closeSession(session unsafe.Pointer, owned bool) {
	a.release(session)
	if owned && procCoUninitialize.Find() == nil {
		procCoUninitialize.Call()
	}
}

func (windowsNativeAPI) createSearcher(session unsafe.Pointer) (unsafe.Pointer, uint32) {
	var searcher unsafe.Pointer
	hr := callSlot(session, slotCreateUpdateSearcher, uintptr(session), uintptr(unsafe.Pointer(&searcher)))
	if hr != 0 {
		return nil, hr
	}
	return searcher, 0
}

func (windowsNativeAPI) putOffline(searcher unsafe.Pointer) uint32 {
	// VARIANT_FALSE (0) keeps the search against local
	// agent state; no online search is performed.
	return callSlot(searcher, slotPutOnline, uintptr(searcher), 0)
}

func (windowsNativeAPI) search(searcher unsafe.Pointer, criteria string) (unsafe.Pointer, uint32) {
	bstr := allocBSTR(criteria)
	if bstr == nil {
		return nil, 1
	}
	defer freeBSTR(bstr)
	var result unsafe.Pointer
	hr := callSlot(searcher, slotSearch, uintptr(searcher),
		uintptr(unsafe.Pointer(bstr)), uintptr(unsafe.Pointer(&result)))
	if hr != 0 || result == nil {
		return nil, hr
	}
	return result, 0
}

func (a windowsNativeAPI) resultCollection(result unsafe.Pointer) (unsafe.Pointer, uint32) {
	var coll unsafe.Pointer
	hr := callSlot(result, slotResultUpdates, uintptr(result), uintptr(unsafe.Pointer(&coll)))
	if hr != 0 || coll == nil {
		return nil, hr
	}
	return coll, 0
}

func (a windowsNativeAPI) resultCount(result unsafe.Pointer) (int32, uint32) {
	coll, hr := a.resultCollection(result)
	if hr != 0 {
		return 0, hr
	}
	defer a.release(coll)
	var count int32
	hr = callSlot(coll, slotCollectionCount, uintptr(coll), uintptr(unsafe.Pointer(&count)))
	if hr != 0 {
		return 0, hr
	}
	return count, 0
}

func (a windowsNativeAPI) resultItem(result unsafe.Pointer, index int32) (unsafe.Pointer, uint32) {
	coll, hr := a.resultCollection(result)
	if hr != 0 {
		return nil, hr
	}
	defer a.release(coll)
	var update unsafe.Pointer
	hr = callSlot(coll, slotCollectionItem, uintptr(coll), uintptr(uint32(index)), uintptr(unsafe.Pointer(&update)))
	if hr != 0 || update == nil {
		return nil, hr
	}
	return update, 0
}

func (a windowsNativeAPI) getBSTR(ptr unsafe.Pointer, slot int) (string, uint32) {
	var bstr *uint16
	hr := callSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&bstr)))
	if hr != 0 {
		return "", hr
	}
	text := bstrToString(bstr)
	freeBSTR(bstr)
	return text, 0
}

func (a windowsNativeAPI) getPtr(ptr unsafe.Pointer, slot int) (unsafe.Pointer, uint32) {
	var out unsafe.Pointer
	hr := callSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&out)))
	if hr != 0 || out == nil {
		return nil, hr
	}
	return out, 0
}

func (a windowsNativeAPI) updateIdentity(update unsafe.Pointer) (string, int32, uint32) {
	identity, hr := a.getPtr(update, slotUpdateIdentity)
	if hr != 0 {
		return "", 0, hr
	}
	defer a.release(identity)
	guidText, hr := a.getBSTR(identity, slotIdentityUpdateID)
	if hr != 0 {
		return "", 0, hr
	}
	var revision int32
	hr = callSlot(identity, slotIdentityRevision, uintptr(identity), uintptr(unsafe.Pointer(&revision)))
	if hr != 0 {
		return "", 0, hr
	}
	return guidText, revision, 0
}

func (a windowsNativeAPI) updateTitle(update unsafe.Pointer) (string, uint32) {
	return a.getBSTR(update, slotUpdateTitle)
}

func (a windowsNativeAPI) updateMsrcSeverity(update unsafe.Pointer) (string, uint32) {
	return a.getBSTR(update, slotUpdateMsrcSeverity)
}

func (a windowsNativeAPI) updateCategories(update unsafe.Pointer) ([]string, []string, uint32) {
	coll, hr := a.getPtr(update, slotUpdateCategories)
	if hr != 0 {
		return nil, nil, hr
	}
	defer a.release(coll)
	var count int32
	if hr := callSlot(coll, slotCategoryCount, uintptr(coll), uintptr(unsafe.Pointer(&count))); hr != 0 {
		return nil, nil, hr
	}
	if count < 0 {
		count = 0
	}
	if count > maxCategories {
		count = maxCategories
	}
	ids := make([]string, 0, count)
	names := make([]string, 0, count)
	for i := int32(0); i < count; i++ {
		var cat unsafe.Pointer
		if hr := callSlot(coll, slotCollectionItem, uintptr(coll), uintptr(uint32(i)), uintptr(unsafe.Pointer(&cat))); hr != 0 || cat == nil {
			continue
		}
		id, _ := a.getBSTR(cat, slotCategoryID)
		name, _ := a.getBSTR(cat, slotCategoryName)
		a.release(cat)
		ids = append(ids, id)
		names = append(names, name)
	}
	return ids, names, 0
}

func (a windowsNativeAPI) updatePublished(update unsafe.Pointer) (float64, uint32) {
	var days float64
	hr := callSlot(update, slotUpdatePublished, uintptr(update), uintptr(unsafe.Pointer(&days)))
	if hr != 0 {
		return 0, hr
	}
	return days, 0
}

func (a windowsNativeAPI) updateRebootBehavior(update unsafe.Pointer) (int32, uint32) {
	behavior, hr := a.getPtr(update, slotUpdateInstallBehavior)
	if hr != 0 {
		return 0, hr
	}
	defer a.release(behavior)
	var value int32
	hr = callSlot(behavior, slotBehaviorReboot, uintptr(behavior), uintptr(unsafe.Pointer(&value)))
	if hr != 0 {
		return 0, hr
	}
	return value, 0
}

// --- pending-reboot registry checks (KEY_READ only) ---

func regOpenRead(path string) (unsafe.Pointer, uint32) {
	if procRegOpenKeyExW.Find() != nil {
		return nil, 1
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, 1
	}
	var handle unsafe.Pointer
	ret, _, _ := procRegOpenKeyExW.Call(
		hklm, uintptr(unsafe.Pointer(pathPtr)), 0,
		uintptr(keyRead), uintptr(unsafe.Pointer(&handle)))
	if uint32(ret) != 0 || handle == nil {
		return nil, uint32(ret)
	}
	return handle, 0
}

func regClose(handle unsafe.Pointer) {
	if handle != nil && procRegCloseKey.Find() == nil {
		procRegCloseKey.Call(uintptr(handle))
	}
}

// keyPresent reports (present, readable) for a subkey path.
func keyPresent(path string) (bool, bool) {
	handle, errno := regOpenRead(path)
	if errno == 0 && handle != nil {
		regClose(handle)
		return true, true
	}
	if errno == errFileNotFound {
		return false, true
	}
	return false, false
}

// valuePresentNonEmpty reports (present, readable) for a
// registry value with a non-zero size.
func valuePresentNonEmpty(path, name string) (bool, bool) {
	handle, errno := regOpenRead(path)
	if errno != 0 || handle == nil {
		if errno == errFileNotFound {
			return false, true
		}
		return false, false
	}
	defer regClose(handle)
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil || procRegQueryValueExW.Find() != nil {
		return false, false
	}
	var needed uint32
	ret, _, _ := procRegQueryValueExW.Call(
		uintptr(handle), uintptr(unsafe.Pointer(namePtr)), 0, 0, 0,
		uintptr(unsafe.Pointer(&needed)))
	if uint32(ret) == errFileNotFound {
		return false, true
	}
	if uint32(ret) != 0 {
		return false, false
	}
	return needed > 0, true
}

func (windowsNativeAPI) rebootChecks() (bool, bool) {
	anyPresent := false
	allReadable := true
	checks := []struct {
		present  bool
		readable bool
	}{}
	cbsPresent, cbsReadable := keyPresent(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`)
	checks = append(checks, struct {
		present  bool
		readable bool
	}{cbsPresent, cbsReadable})
	wuPresent, wuReadable := keyPresent(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`)
	checks = append(checks, struct {
		present  bool
		readable bool
	}{wuPresent, wuReadable})
	renamePresent, renameReadable := valuePresentNonEmpty(
		`SYSTEM\CurrentControlSet\Control\Session Manager`, "PendingFileRenameOperations")
	checks = append(checks, struct {
		present  bool
		readable bool
	}{renamePresent, renameReadable})
	for _, check := range checks {
		if check.present {
			anyPresent = true
		}
		if !check.readable {
			allReadable = false
		}
	}
	return anyPresent, allReadable
}
