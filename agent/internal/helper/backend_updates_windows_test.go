//go:build windows

package helper

import "testing"

// TestWindowsUpdateSlotConstants pins the IUpdateInstaller
// and IUpdateDownloader vtable slots derived from
// wuapi.h (issue #72 iteration 3): calling the wrong
// slot would invoke an unrelated method, so the exact
// numbers are asserted here where they can be reviewed
// against the header enumeration in
// backend_updates_windows.go.
func TestWindowsUpdateSlotConstants(t *testing.T) {
	cases := map[string]int{
		"session CreateUpdateSearcher":     updSlotCreateSearcher,
		"session CreateUpdateDownloader":   updSlotCreateDownloader,
		"session CreateUpdateInstaller":    updSlotCreateInstaller,
		"downloader get Updates":           updSlotDownloaderGetUpd,
		"downloader put Updates":           updSlotDownloaderPutUpd,
		"downloader Download":              updSlotDownloaderDownload,
		"installer get Updates":            updSlotInstallerGetUpd,
		"installer put Updates":            updSlotInstallerPutUpd,
		"installer Install":                updSlotInstallerInstall,
		"installer put AllowSourcePrompts": updSlotInstallerNoPrompts,
		"searcher Search":                  updSlotSearcherSearch,
		"searcher put Online":              updSlotSearcherPutOnline,
		"result get Updates":               updSlotResultUpdates,
		"collection get Item":              updSlotCollectionItem,
		"collection get Count":             updSlotCollectionCount,
		"update get Identity":              updSlotUpdateIdentity,
		"update get EulaAccepted":          updSlotUpdateEula,
	}
	want := map[string]int{
		"session CreateUpdateSearcher":     12,
		"session CreateUpdateDownloader":   13,
		"session CreateUpdateInstaller":    14,
		"downloader get Updates":           13,
		"downloader put Updates":           14,
		"downloader Download":              16,
		"installer get Updates":            15,
		"installer put Updates":            16,
		"installer Install":                21,
		"installer put AllowSourcePrompts": 26,
		"searcher Search":                  19,
		"searcher put Online":              21,
		"result get Updates":               9,
		"collection get Item":              7,
		"collection get Count":             10,
		"update get Identity":              19,
		"update get EulaAccepted":          16,
	}
	for name, got := range cases {
		if got != want[name] {
			t.Errorf("%s slot = %d, want %d", name, got, want[name])
		}
	}
}

// TestWindowsUpdAllocBSTRRoundTrip is the regression test
// for the updAllocBSTR holder trick (helper copy): the
// allocated BSTR must be non-nil and must round-trip
// through updBSTRToString. Pre-fix the SysAllocString
// result was written through a uintptr alias into a typed
// holder field and read back as nil under this toolchain,
// so updAllocBSTR returned nil and every Windows
// updates.install search failed before starting; this
// test fails pre-fix at the nil check.
func TestWindowsUpdAllocBSTRRoundTrip(t *testing.T) {
	bstr := updAllocBSTR("SealrunProbe")
	if bstr == nil {
		t.Fatal("updAllocBSTR(SealrunProbe) = nil, want non-nil BSTR")
	}
	defer updFreeBSTR(bstr)
	if got := updBSTRToString(bstr); got != "SealrunProbe" {
		t.Fatalf("updBSTRToString(updAllocBSTR) = %q, want %q", got, "SealrunProbe")
	}
}
