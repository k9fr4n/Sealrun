package certificatesinventory

import (
	"errors"
	"syscall"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// The production Windows wiring: standard-library lazy-DLL
// calls to crypt32.dll only. Stores open
// read-only in the local machine hive; certificate
// contexts are freed deterministically, and key presence
// is a size-only property probe that never opens a key.

var crypt32dll = syscall.NewLazyDLL("crypt32.dll")

var (
	procCertOpenStore                     = crypt32dll.NewProc("CertOpenStore")
	procCertEnumCertificatesInStore       = crypt32dll.NewProc("CertEnumCertificatesInStore")
	procCertFreeCertificateContext        = crypt32dll.NewProc("CertFreeCertificateContext")
	procCertCloseStore                    = crypt32dll.NewProc("CertCloseStore")
	procCertGetCertificateContextProperty = crypt32dll.NewProc("CertGetCertificateContextProperty")
)

const (
	certStoreProvSystem         = 10      // CERT_STORE_PROV_SYSTEM_W
	certEncoding                = 0x10001 // X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
	certStoreReadonlyFlag       = 0x8000
	certSystemStoreLocalMachine = 0x20000
	certKeyProvInfoPropID       = 2
)

func hostBackend() Backend {
	return &windowsBackend{api: certNativeAPI{}}
}

type certNativeAPI struct{}

// Syscall handles returned as uintptr are turned into
// unsafe.Pointer with unsafe.Add(nil, ret): a direct
// unsafe.Pointer(ret) conversion is rejected by go vet
// (unsafeptr), and writing the value through a uintptr
// alias into a typed pointer variable (the former holder
// trick) reads back as nil under this toolchain, which
// made every store open fail with a nil handle.
func (certNativeAPI) openStore(name string) (unsafe.Pointer, uint32) {
	if procCertOpenStore.Find() != nil {
		return nil, 1
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, 1
	}
	ret, _, callErr := procCertOpenStore.Call(
		certStoreProvSystem, certEncoding, 0,
		certSystemStoreLocalMachine|certStoreReadonlyFlag,
		uintptr(unsafe.Pointer(namePtr)))
	if ret == 0 {
		return nil, openFailureCode(callErr)
	}
	return unsafe.Add(nil, ret), 0
}

// errnoOf extracts the Windows error code a lazy-DLL
// Call reported through its third return value. Reading
// it there (not via a separate last-error call, whose
// thread-local value is unreliable after any intervening
// call) is the only reliable source.
func errnoOf(err error) uint32 {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uint32(errno)
	}
	return 0
}

func openFailureCode(callErr error) uint32 {
	if code := errnoOf(callErr); code != 0 {
		return code
	}
	return 1
}

func (certNativeAPI) enumNext(store, prev unsafe.Pointer) unsafe.Pointer {
	if procCertEnumCertificatesInStore.Find() != nil {
		return nil
	}
	ret, _, _ := procCertEnumCertificatesInStore.Call(uintptr(store), uintptr(prev))
	if ret == 0 {
		return nil
	}
	return unsafe.Add(nil, ret)
}

type certContext struct {
	encoding uint32
	_        [4]byte
	encoded  *byte
	length   uint32
	_        [4]byte
	info     unsafe.Pointer
	store    unsafe.Pointer
}

func (certNativeAPI) certDER(ctx unsafe.Pointer) []byte {
	if ctx == nil {
		return nil
	}
	c := (*certContext)(ctx)
	if c.encoded == nil || c.length == 0 || c.length > maxCertDERBytes {
		return nil
	}
	raw := unsafe.Slice(c.encoded, int(c.length))
	return append([]byte(nil), raw...)
}

func (certNativeAPI) keyPresent(ctx unsafe.Pointer) (bool, bool, datacontract.Reason) {
	if ctx == nil || procCertGetCertificateContextProperty.Find() != nil {
		return keyProbeOutcome(0, 0)
	}
	var size uint32
	ret, _, callErr := procCertGetCertificateContextProperty.Call(
		uintptr(ctx), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&size)))
	return keyProbeOutcome(ret, errnoOf(callErr))
}

func (certNativeAPI) freeContext(ctx unsafe.Pointer) {
	if ctx != nil && procCertFreeCertificateContext.Find() == nil {
		procCertFreeCertificateContext.Call(uintptr(ctx))
	}
}

func (certNativeAPI) closeStore(store unsafe.Pointer) {
	if store != nil && procCertCloseStore.Find() == nil {
		procCertCloseStore.Call(uintptr(store))
	}
}
