package securityposture

import (
	"runtime"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// HRESULT classes for a broken COM binding: class not
// registered, or the created object does not implement
// the requested interface (wrong IID). E_NOINTERFACE is
// always an adapter defect; REGDB_E_CLASSNOTREG is a
// defect for the firewall coclass but only an
// availability skip for the client-only WSC class (see
// the smoke test header).
const (
	regdbEClassNotReg = 0x80040154
	eNoInterface      = 0x80004002
)

func isCreationDefect(hr uint32) bool {
	return hr == regdbEClassNotReg || hr == eNoInterface
}

// TestWindowsNativeEvidenceSmoke exercises the reachable
// native adapters on a Windows host (CI), per subsystem:
//
//   - COM initialization failure skips the whole test
//     (the update/security services are unavailable to
//     this account on this runner).
//   - Object CREATION failure with E_NOINTERFACE is
//     fatal (our IID binding is wrong) for every
//     subsystem. REGDB_E_CLASSNOTREG is likewise fatal
//     for the firewall policy coclass (HNetCfg is
//     registered on server runners too), but for the
//     Security Center product list it skips only that
//     subsystem: IWSCProductList is a client-only API
//     ("Minimum supported server: None supported"), so
//     its class is legitimately unregistered on Server
//     SKUs such as CI runners. The tradeoff: a wrong
//     WSC CLSID literal would now skip instead of fail
//     on Server runners — the literal is pinned by
//     guid_test against the authoritative header values
//     and exercised on client systems by installed
//     proof (#75), while E_NOINTERFACE still catches a
//     wrong IID whenever the class is registered. Other
//     creation HRESULTs (access denied, service
//     unavailable styles) skip only that subsystem.
//   - Any failure AFTER successful object creation —
//     profile/product getters, the group-members call —
//     is fatal: the adapter demonstrably reached a real
//     object, so a failure there is a slot/adapter
//     defect, mirroring updates.pending's smoke test.
//
// It asserts no machine-specific values, only that
// reachable objects answer sanely, and stays read-only
// with every handle closed on all paths.
func TestWindowsNativeEvidenceSmoke(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	src := windowsNativeSource{}

	owned, hr := src.initCOM()
	if hr != 0 {
		t.Skipf("COM init unavailable (hr %#x)", hr)
	}
	defer src.uninitCOM(owned)

	// Firewall subsystem.
	policy, createHR := src.firewallCreate()
	switch {
	case isCreationDefect(createHR):
		t.Fatalf("firewall policy creation defect (hr %#x): CLSID/IID defect", createHR)
	case createHR != 0 || policy == nil:
		t.Logf("firewall policy unavailable on this host (hr %#x); skipping subsystem", createHR)
	default:
		mask, enabled, readHR := src.firewallRead(policy)
		src.release(policy)
		if readHR != 0 {
			t.Fatalf("firewallRead after successful create failed (hr %#x)", readHR)
		}
		if mask&0x7 == 0 {
			t.Fatalf("firewallRead ok with no known profile bits (mask %#x)", mask)
		}
		_ = enabled
	}

	// Security Center product list subsystem.
	list, createHR := src.wscCreate()
	switch {
	case createHR == regdbEClassNotReg:
		// Client-only coclass unregistered on this SKU
		// (see header): environment state, not a defect.
		t.Logf("WSC product list class unregistered on this host (hr %#x); skipping subsystem", createHR)
	case createHR == eNoInterface:
		t.Fatalf("WSC product list creation defect (hr %#x): IID defect", createHR)
	case createHR != 0 || list == nil:
		t.Logf("WSC product list unavailable on this host (hr %#x); skipping subsystem", createHR)
	default:
		products, readHR := src.wscRead(list, false)
		src.release(list)
		if readHR != 0 {
			t.Fatalf("wscRead after successful create failed (hr %#x)", readHR)
		}
		// Second pass on a FRESH list object (Initialize
		// may only be called once per instance) with names
		// requested, so the ProductName getter slot is
		// exercised too; result discarded.
		list2, createHR2 := src.wscCreate()
		if createHR2 == regdbEClassNotReg {
			t.Logf("WSC product list class unregistered on second create (hr %#x); skipping name pass", createHR2)
		} else if isCreationDefect(createHR2) {
			t.Fatalf("WSC product list second creation defect (hr %#x)", createHR2)
		}
		if createHR2 == 0 && list2 != nil {
			_, readHR2 := src.wscRead(list2, true)
			src.release(list2)
			if readHR2 != 0 {
				t.Fatalf("wscRead(includeNames) after successful create failed (hr %#x)", readHR2)
			}
		} else if createHR2 != regdbEClassNotReg {
			t.Logf("WSC product list second create unavailable (hr %#x); skipping name pass", createHR2)
		}
		_ = products
	}

	// Secure Boot and TPM have no creation stage to
	// discriminate; availability failures skip, malformed
	// success shapes are defects.
	if fwType, value, ok := src.secureBootEvidence(); ok {
		switch fwType {
		case firmwareBios, firmwareUefi:
		default:
			t.Fatalf("secureBootEvidence firmware type = %d", fwType)
		}
		_ = value
	} else {
		t.Logf("secureBootEvidence unavailable on this host")
	}

	if version, _, ok := src.tpmEvidence(); ok {
		if version != tpmVersion12 && version != tpmVersion20 {
			t.Fatalf("tpmEvidence ok with unknown version %d", version)
		}
	} else {
		t.Logf("tpmEvidence unavailable/not-present on this host")
	}

	// Administrator count: access-denied is an
	// availability state; any other failure after the
	// group-name resolution path is an adapter defect
	// (the Administrators group always exists).
	if _, reason, ok := src.adminCount(); !ok {
		if reason == datacontract.ReasonPermissionDenied {
			t.Logf("adminCount denied on this host; skipping")
		} else {
			t.Fatalf("adminCount failed after successful group resolution (reason %q)", reason)
		}
	}

	_, _ = src.rebootChecks()
}

// TestWindowsHKLMRegistryRead is the regression test for
// the hklm constant. regOpenRead must reach
// HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion, present
// on every stock Windows image, and the
// valuePresentNonEmpty helper must find its ProgramFilesDir
// value there. With the former value 0x80000000
// (HKEY_CLASSES_ROOT, not HKEY_LOCAL_MACHINE) that path is
// absent under the hive, the open fails with
// file-not-found, and both assertions fail post-fix-pass /
// pre-fix-fail (pre-fix the collectors degraded to
// source_unavailable instead of failing loudly).
func TestWindowsHKLMRegistryRead(t *testing.T) {
	handle, errno := regOpenRead(`SOFTWARE\Microsoft\Windows\CurrentVersion`)
	if errno != 0 || handle == nil {
		t.Fatalf("regOpenRead(CurrentVersion) = (handle %p, errno %d), want success", handle, errno)
	}
	regClose(handle)
	present, readable := valuePresentNonEmpty(`SOFTWARE\Microsoft\Windows\CurrentVersion`, "ProgramFilesDir")
	if !present || !readable {
		t.Fatalf("valuePresentNonEmpty(ProgramFilesDir) = (%v, %v), want (true, true)", present, readable)
	}
}
