package securityposture

import (
	"syscall"
	"unicode/utf16"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// The production Windows wiring: standard-library lazy-DLL
// calls to ole32.dll, oleaut32.dll, advapi32.dll,
// kernel32.dll, netapi32.dll and tbs.dll only. COM objects
// are created in-process, used read-only, and released
// deterministically on the locked OS thread. Nothing here
// changes any protection state.

var ole32dll = syscall.NewLazyDLL("ole32.dll")
var oleaut32dll = syscall.NewLazyDLL("oleaut32.dll")
var advapi32dll = syscall.NewLazyDLL("advapi32.dll")
var kernel32dll = syscall.NewLazyDLL("kernel32.dll")
var netapi32dll = syscall.NewLazyDLL("netapi32.dll")
var tbsdll = syscall.NewLazyDLL("tbs.dll")

var (
	procCoCreateInstance        = ole32dll.NewProc("CoCreateInstance")
	procCoInitializeEx          = ole32dll.NewProc("CoInitializeEx")
	procCoUninitialize          = ole32dll.NewProc("CoUninitialize")
	procSysFreeString           = oleaut32dll.NewProc("SysFreeString")
	procSysStringLen            = oleaut32dll.NewProc("SysStringLen")
	procRegOpenKeyExW           = advapi32dll.NewProc("RegOpenKeyExW")
	procRegQueryValueExW        = advapi32dll.NewProc("RegQueryValueExW")
	procRegCloseKey             = advapi32dll.NewProc("RegCloseKey")
	procLookupAccountSidW       = advapi32dll.NewProc("LookupAccountSidW")
	procGetFirmwareType         = kernel32dll.NewProc("GetFirmwareType")
	procNetLocalGroupGetMembers = netapi32dll.NewProc("NetLocalGroupGetMembers")
	procNetAPIBufferFree        = netapi32dll.NewProc("NetApiBufferFree")
	procTbsiGetDeviceInfo       = tbsdll.NewProc("Tbsi_GetDeviceInfo")
)

const (
	clsctxInprocServer  = 1
	coinitMultithreaded = 0
	hklm                = 0x80000002 // HKEY_LOCAL_MACHINE (0x80000000 is HKEY_CLASSES_ROOT)
	keyReadLocal        = 0x20019
	errFileNotFound     = 2
	maxBSTRUnits        = 8192 // UTF-16 code units retained per string
	maxProducts         = 64
	providerAntivirus   = 4 // WSC_SECURITY_PROVIDER_ANTIVIRUS
)

// vtable slots (IDispatch occupies slots 0..6).
const (
	slotRelease           = 2
	slotFwCurrentProfiles = 7  // INetFwPolicy2 get_CurrentProfileTypes
	slotFwEnabled         = 8  // INetFwPolicy2 get_FirewallEnabled
	slotWscInitialize     = 7  // IWSCProductList Initialize
	slotWscCount          = 8  // IWSCProductList get_Count
	slotWscItem           = 9  // IWSCProductList get_Item
	slotProductName       = 7  // IWscProduct get_ProductName
	slotProductState      = 8  // IWscProduct get_ProductState
	slotProductSigStatus  = 9  // IWscProduct get_SignatureStatus
	slotProductIsDefault  = 13 // IWscProduct get_ProductIsDefault
)

func hostBackend() Backend {
	return &windowsBackend{source: windowsNativeSource{}}
}

type windowsNativeSource struct{}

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

func (windowsNativeSource) release(ptr unsafe.Pointer) {
	if ptr != nil {
		callSlot(ptr, slotRelease, uintptr(ptr))
	}
}

func comCreate(clsid, iid *guid) (unsafe.Pointer, uint32) {
	if procCoCreateInstance.Find() != nil {
		return nil, 1
	}
	var obj unsafe.Pointer
	ret, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(clsid)), 0, clsctxInprocServer,
		uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&obj)))
	if uint32(ret) != 0 || obj == nil {
		return nil, uint32(ret)
	}
	return obj, 0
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
	return string(utf16.Decode(unsafe.Slice(b, count)))
}

func getBSTR(ptr unsafe.Pointer, slot int) (string, uint32) {
	var bstr *uint16
	hr := callSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&bstr)))
	if hr != 0 {
		return "", hr
	}
	text := bstrToString(bstr)
	freeBSTR(bstr)
	return text, 0
}

func getInt32(ptr unsafe.Pointer, slot int) (int32, uint32) {
	var value int32
	hr := callSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&value)))
	if hr != 0 {
		return 0, hr
	}
	return value, 0
}

func (windowsNativeSource) initCOM() (bool, uint32) {
	if procCoInitializeEx.Find() != nil {
		return false, 1
	}
	ret, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	usable, owned := classifyActivateHR(uint32(ret))
	if !usable {
		return false, uint32(ret)
	}
	return owned, 0
}

func (windowsNativeSource) uninitCOM(owned bool) {
	if owned && procCoUninitialize.Find() == nil {
		procCoUninitialize.Call()
	}
}

func (windowsNativeSource) firewallCreate() (unsafe.Pointer, uint32) {
	return comCreate(&clsidNetFwPolicy2, &iidNetFwPolicy2)
}

func (s windowsNativeSource) firewallRead(policy unsafe.Pointer) (uint32, map[uint32]bool, uint32) {
	maskValue, hr := getInt32(policy, slotFwCurrentProfiles)
	if hr != 0 || maskValue < 0 {
		return 0, nil, failHR(hr)
	}
	mask := uint32(maskValue)
	enabled := map[uint32]bool{}
	for _, profile := range []uint32{profileDomain, profilePrivate, profilePublic} {
		if mask&profile == 0 {
			continue
		}
		var on int16
		hr := callSlot(policy, slotFwEnabled, uintptr(policy),
			uintptr(uint32(profile)), uintptr(unsafe.Pointer(&on)))
		if hr != 0 {
			return 0, nil, hr
		}
		enabled[profile] = on != 0
	}
	return mask, enabled, 0
}

// failHR substitutes a generic failure when a getter
// reported success-shaped output we cannot use.
func failHR(hr uint32) uint32 {
	if hr == 0 {
		return 1
	}
	return hr
}

func (windowsNativeSource) wscCreate() (unsafe.Pointer, uint32) {
	return comCreate(&clsidWSCProductList, &iidIWSCProductList)
}

// wscRead enumerates antivirus products. Any failure —
// initialize, count over the cap, an item, or any
// per-product getter — fails the whole read: partial
// enumeration must never become a disabled verdict
// derived from the products that happened to read.
func (s windowsNativeSource) wscRead(list unsafe.Pointer, includeNames bool) ([]avProduct, uint32) {
	if hr := callSlot(list, slotWscInitialize, uintptr(list), uintptr(providerAntivirus)); hr != 0 {
		return nil, hr
	}
	count, hr := getInt32(list, slotWscCount)
	if hr != 0 || count < 0 {
		return nil, failHR(hr)
	}
	if count > maxProducts {
		return nil, 1
	}
	products := make([]avProduct, 0, count)
	for i := int32(0); i < count; i++ {
		var product unsafe.Pointer
		hr := callSlot(list, slotWscItem, uintptr(list), uintptr(uint32(i)), uintptr(unsafe.Pointer(&product)))
		if hr != 0 || product == nil {
			return nil, failHR(hr)
		}
		p := avProduct{}
		state, hr := getInt32(product, slotProductState)
		if hr != 0 {
			s.release(product)
			return nil, hr
		}
		p.state = state
		sig, hr := getInt32(product, slotProductSigStatus)
		if hr != 0 {
			s.release(product)
			return nil, hr
		}
		p.sigStatus = sig
		isDefault, hr := getInt32(product, slotProductIsDefault)
		if hr != 0 {
			s.release(product)
			return nil, hr
		}
		p.isDefault = isDefault != 0
		if includeNames {
			name, hr := getBSTR(product, slotProductName)
			if hr != 0 {
				s.release(product)
				return nil, hr
			}
			p.name = name
		}
		s.release(product)
		products = append(products, p)
	}
	return products, 0
}

func (windowsNativeSource) encryptionEvidence() (encryptionEvidence, bool) {
	// No non-WMI standard-library route to BitLocker
	// protection state exists; the production evidence is
	// always unknown rather than a registry-presence guess.
	return encryptionEvidence{}, false
}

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
		uintptr(keyReadLocal), uintptr(unsafe.Pointer(&handle)))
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

func (windowsNativeSource) rebootChecks() (bool, bool) {
	anyPresent := false
	allReadable := true
	cbsPresent, cbsReadable := keyPresent(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`)
	wuPresent, wuReadable := keyPresent(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`)
	renamePresent, renameReadable := valuePresentNonEmpty(
		`SYSTEM\CurrentControlSet\Control\Session Manager`, "PendingFileRenameOperations")
	for _, check := range []struct {
		present  bool
		readable bool
	}{{cbsPresent, cbsReadable}, {wuPresent, wuReadable}, {renamePresent, renameReadable}} {
		if check.present {
			anyPresent = true
		}
		if !check.readable {
			allReadable = false
		}
	}
	return anyPresent, allReadable
}

func (windowsNativeSource) secureBootEvidence() (uint32, *uint32, bool) {
	if procGetFirmwareType.Find() != nil {
		return 0, nil, false
	}
	var firmwareType uint32
	ret, _, _ := procGetFirmwareType.Call(uintptr(unsafe.Pointer(&firmwareType)))
	if ret == 0 {
		return 0, nil, false
	}
	if firmwareType != firmwareUefi {
		return firmwareType, nil, true
	}
	handle, errno := regOpenRead(`SYSTEM\CurrentControlSet\Control\SecureBoot\State`)
	if errno != 0 || handle == nil {
		return firmwareType, nil, false
	}
	defer regClose(handle)
	namePtr, err := syscall.UTF16PtrFromString("UEFISecureBootEnabled")
	if err != nil {
		return firmwareType, nil, false
	}
	var valueType, value uint32
	size := uint32(4)
	ret, _, _ = procRegQueryValueExW.Call(
		uintptr(handle), uintptr(unsafe.Pointer(namePtr)), 0,
		uintptr(unsafe.Pointer(&valueType)), uintptr(unsafe.Pointer(&value)),
		uintptr(unsafe.Pointer(&size)))
	if uint32(ret) != 0 || valueType != 4 {
		return firmwareType, nil, false
	}
	return firmwareType, &value, true
}

func (windowsNativeSource) tpmEvidence() (uint32, bool, bool) {
	if procTbsiGetDeviceInfo.Find() != nil {
		return 0, false, false
	}
	var info [4]uint32
	info[0] = tpmVersion20 // structVersion input
	ret, _, _ := procTbsiGetDeviceInfo.Call(
		uintptr(16), uintptr(unsafe.Pointer(&info)))
	result := uint32(ret)
	if result == 0 {
		return info[1], false, true
	}
	if result == tbsNotFound {
		return 0, true, false
	}
	return 0, false, false
}

func (windowsNativeSource) adminCount() (int, datacontract.Reason, bool) {
	name, ok := administratorsGroupName()
	if !ok {
		return 0, datacontract.ReasonSourceUnavailable, false
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil || procNetLocalGroupGetMembers.Find() != nil {
		return 0, datacontract.ReasonSourceUnavailable, false
	}
	var buffer unsafe.Pointer
	var entriesRead, totalEntries uint32
	ret, _, _ := procNetLocalGroupGetMembers.Call(
		0, uintptr(unsafe.Pointer(namePtr)), 0,
		uintptr(unsafe.Pointer(&buffer)), uintptr(0xFFFFFFFF),
		uintptr(unsafe.Pointer(&entriesRead)), uintptr(unsafe.Pointer(&totalEntries)), 0)
	status := int32(ret)
	if buffer != nil && procNetAPIBufferFree.Find() == nil {
		procNetAPIBufferFree.Call(uintptr(buffer))
	}
	if status != 0 {
		if status == 5 { // ERROR_ACCESS_DENIED
			return 0, datacontract.ReasonPermissionDenied, false
		}
		return 0, datacontract.ReasonSourceUnavailable, false
	}
	return int(totalEntries), "", true
}

// administratorsGroupName resolves the localized
// Administrators group name from its well-known SID
// (S-1-5-32-544) so the count does not depend on the OS
// display language. The name itself never leaves this
// function except as the group lookup key.
func administratorsGroupName() (string, bool) {
	if procLookupAccountSidW.Find() != nil {
		return "", false
	}
	sid := []byte{
		1, 2, 0, 0, 0, 0, 0, 5, // revision, subauth count 2, authority 5
		32, 0, 0, 0, // subauthority 32
		0x20, 0x02, 0, 0, // subauthority 544
	}
	var nameLen, domainLen, sidType uint32
	procLookupAccountSidW.Call(
		0, uintptr(unsafe.Pointer(&sid[0])), 0, uintptr(unsafe.Pointer(&nameLen)),
		0, uintptr(unsafe.Pointer(&domainLen)), uintptr(unsafe.Pointer(&sidType)))
	if nameLen == 0 || nameLen > 512 || domainLen > 512 {
		return "", false
	}
	nameBuffer := make([]uint16, nameLen)
	// The domain buffer must be allocated at the sized
	// length and passed non-null: a NULL domain buffer
	// with a nonzero length fails the call outright.
	var domainBuffer []uint16
	var domainArg uintptr
	if domainLen > 0 {
		domainBuffer = make([]uint16, domainLen)
		domainArg = uintptr(unsafe.Pointer(&domainBuffer[0]))
	}
	ret, _, _ := procLookupAccountSidW.Call(
		0, uintptr(unsafe.Pointer(&sid[0])),
		uintptr(unsafe.Pointer(&nameBuffer[0])), uintptr(unsafe.Pointer(&nameLen)),
		domainArg, uintptr(unsafe.Pointer(&domainLen)), uintptr(unsafe.Pointer(&sidType)))
	if ret == 0 {
		return "", false
	}
	end := len(nameBuffer)
	for i, unit := range nameBuffer {
		if unit == 0 {
			end = i
			break
		}
	}
	return string(utf16.Decode(nameBuffer[:end])), true
}
