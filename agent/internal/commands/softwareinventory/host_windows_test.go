package softwareinventory

import (
	"runtime"
	"testing"
)

// TestWindowsNativeViewOpens exercises the native seam on
// a real Windows host (CI): both uninstall views open, and
// a subkey opens under each view flag. It asserts nothing
// machine-specific beyond open success and skips cleanly
// when the key or a view is unavailable on the host.
func TestWindowsNativeViewOpens(t *testing.T) {
	api := windowsNativeAPI{}
	opened := 0
	for _, view := range viewsForArch(runtime.GOARCH) {
		handle, errno := api.openUninstall(view.flag)
		if errno != winSuccess || handle == 0 {
			t.Logf("view %#x unavailable (errno %d), skipping", view.flag, errno)
			continue
		}
		opened++
		name, enumErrno := api.enumSubKey(handle, 0)
		if enumErrno == winErrorNoMoreItems {
			api.closeHandle(handle)
			continue
		}
		if enumErrno != winSuccess {
			api.closeHandle(handle)
			t.Logf("view %#x enumeration unavailable (errno %d), skipping", view.flag, enumErrno)
			continue
		}
		subHandle, openErrno := api.openSubKey(handle, name, view.flag)
		if openErrno != winSuccess || subHandle == 0 {
			api.closeHandle(handle)
			t.Fatalf("openSubKey under view %#x failed (errno %d)", view.flag, openErrno)
		}
		api.closeHandle(subHandle)
		api.closeHandle(handle)
	}
	if opened == 0 {
		t.Skip("uninstall key unavailable in every view on this host")
	}
}

// TestWindowsUninstallHiveOpens is the regression test for
// the hklm constant: openUninstall must reach
// HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall
// under KEY_WOW64_64KEY and enumerate a first subkey name.
// With the former value 0x80000000 (HKEY_CLASSES_ROOT, not
// HKEY_LOCAL_MACHINE) that path does not exist under the
// hive, the open fails, and this test fails instead of
// skipping (unlike the view smoke above, which tolerates
// an unavailable key).
func TestWindowsUninstallHiveOpens(t *testing.T) {
	api := windowsNativeAPI{}
	handle, errno := api.openUninstall(keyWow64_64Key)
	if errno != winSuccess || handle == 0 {
		t.Fatalf("openUninstall(KEY_WOW64_64KEY) = (handle %#x, errno %d), want success", handle, errno)
	}
	defer api.closeHandle(handle)
	name, enumErrno := api.enumSubKey(handle, 0)
	if enumErrno != winSuccess || name == "" {
		t.Fatalf("enumSubKey(0) = (%q, errno %d), want a subkey name", name, enumErrno)
	}
}
