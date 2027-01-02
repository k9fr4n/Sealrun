//go:build windows

package helper

// The Windows install_updates driver: Windows Update
// Agent COM through native calls from the helper
// process (Microsoft.Update.Session), standard-library
// lazy-DLL bindings only. Search criteria are fixed in
// code; the searcher is always put offline first; updates
// are acted on only by exact guid:revision identity
// match against the registered identifiers; the machine
// update configuration (server selection, WSUS, proxy) is
// never touched; licence terms are never accepted — an
// update whose terms are not already accepted ends
// eula_required and is excluded before any download.
//
// Vtable slots (IDispatch occupies 0..6; member order
// from wuapi.idl, anchored to the merged read-only
// pending slots: searcher Search=19/Online put=21,
// search-result Updates=9, collection Item=7/Count=10,
// IUpdate Title=7/Categories=11/Identity=19/
// InstallationBehavior=21/LastDeploymentChangeTime=30/
// MsrcSeverity=34):
//   - IUpdateSession: CreateUpdateSearcher=12,
//     CreateUpdateDownloader=13, CreateUpdateInstaller=14.
//   - IUpdateDownloader: get ClientApplicationID=7, put=8,
//     get IsForced=9, put=10, get Priority=11, put=12,
//     get Updates=13, put Updates=14, Download=16
//     (the asynchronous Begin/End pair at 15/17 is never
//     used).
//   - IUpdateInstaller (wuapi.h IUpdateInstallerVtbl
//     enumeration after IDispatch 0..6): get
//     ClientApplicationID=7, put=8, get IsForced=9, put=10,
//     get ParentHwnd=11, put ParentHwnd=12, put
//     ParentWindow=13, get ParentWindow=14, get
//     Updates=15, put Updates=16, BeginInstall=17,
//     BeginUninstall=18, EndInstall=19, EndUninstall=20,
//     Install=21, RunWizard=22, get IsBusy=23,
//     Uninstall=24, get AllowSourcePrompts=25, put
//     AllowSourcePrompts=26. Only Install (21) and put
//     AllowSourcePrompts (26) are called; the Begin/End,
//     RunWizard and Uninstall slots are never invoked.
//     No RebootBehaviorOverride slot is called (its
//     presence/order is not relied on).
//   - IDownloadResult: HResult=7, ResultCode=8,
//     GetUpdateResult=9. IUpdateDownloadResult:
//     HResult=7, ResultCode=8.
//   - IInstallationResult: HResult=7, RebootRequired=8,
//     ResultCode=9, GetUpdateResult=10.
//     IUpdateInstallationResult: HResult=7,
//     RebootRequired=8, ResultCode=9.
//   - IUpdate get_EulaAccepted=16 (between Description=15
//     and the Identity anchor at 19: AutoSelect=8,
//     Bundled=9, CanRequireSource=10, Categories=11,
//     Deadline=12, DeltaAvailable=13, DeltaPreferred=14,
//     Description=15, EulaAccepted=16, EulaText=17,
//     HandlerID=18, Identity=19).
// Only the synchronous Download/Install calls are used.
//
// Limitation (pinned): COM calls here are synchronous
// and cannot be cancelled by the operation context —
// no context deadline interrupts an in-flight search,
// download or install. The orchestration checks its
// window/deadline bounds between phases (before the
// batch starts and at verification), never during a
// native call; an in-flight call is allowed to reach
// its own conclusion, exactly as the deadline rules pin.

import (
	"context"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const updatesNativeSource = "windows_update"

var (
	updOle32                = syscall.NewLazyDLL("ole32.dll")
	updOleaut32             = syscall.NewLazyDLL("oleaut32.dll")
	updProcCoCreateInstance = updOle32.NewProc("CoCreateInstance")
	updProcCoInitializeEx   = updOle32.NewProc("CoInitializeEx")
	updProcCoUninitialize   = updOle32.NewProc("CoUninitialize")
	updProcSysAllocString   = updOleaut32.NewProc("SysAllocString")
	updProcSysFreeString    = updOleaut32.NewProc("SysFreeString")
	updProcSysStringLen     = updOleaut32.NewProc("SysStringLen")
)

// Vtable slots.
const (
	updSlotRelease             = 2
	updSlotCreateSearcher      = 12
	updSlotCreateDownloader    = 13
	updSlotCreateInstaller     = 14
	updSlotSearcherSearch      = 19
	updSlotSearcherPutOnline   = 21
	updSlotResultUpdates       = 9
	updSlotCollectionItem      = 7
	updSlotCollectionCount     = 10
	updSlotCollectionAdd       = 12
	updSlotUpdateIdentity      = 19
	updSlotUpdateCategories    = 11
	updSlotUpdateEula          = 16
	updSlotIdentityRevision    = 7
	updSlotIdentityID          = 8
	updSlotCategoryName        = 7
	updSlotCategoryID          = 8
	updSlotDownloaderGetUpd    = 13
	updSlotDownloaderPutUpd    = 14
	updSlotDownloaderDownload  = 16
	updSlotInstallerGetUpd     = 15
	updSlotInstallerPutUpd     = 16
	updSlotInstallerInstall    = 21
	updSlotInstallerNoPrompts  = 26
	updSlotDownloadResultCode  = 8
	updSlotDownloadResultItem  = 9
	updSlotInstallResultReboot = 8
	updSlotInstallResultCode   = 9
	updSlotInstallResultItem   = 10
	updSlotItemResultReboot    = 8
	updSlotItemResultCode      = 9
)

const (
	updPendingCriteria    = "(IsInstalled=0 and IsHidden=0)"
	updInstalledCriteria  = "(IsInstalled=1 and IsHidden=0)"
	updMaxSearchItems     = 20000
	updMaxCategories      = 64
	updResultSucceeded    = 2
	updResultSucceededErr = 3
)

type guid16 [16]byte

func parseGUID16(s string) (guid16, bool) {
	var g guid16
	text := strings.TrimSpace(strings.Trim(s, "{}"))
	parts := strings.Split(text, "-")
	if len(parts) != 5 {
		return g, false
	}
	u32, err := strconv.ParseUint(parts[0], 16, 32)
	if err != nil {
		return g, false
	}
	u16a, err1 := strconv.ParseUint(parts[1], 16, 16)
	u16b, err2 := strconv.ParseUint(parts[2], 16, 16)
	if err1 != nil || err2 != nil || len(parts[3]) != 4 || len(parts[4]) != 12 {
		return g, false
	}
	b3, err3 := strconv.ParseUint(parts[3], 16, 64)
	b4, err4 := strconv.ParseUint(parts[4], 16, 64)
	if err3 != nil || err4 != nil {
		return g, false
	}
	g[0] = byte(u32)
	g[1] = byte(u32 >> 8)
	g[2] = byte(u32 >> 16)
	g[3] = byte(u32 >> 24)
	g[4] = byte(u16a)
	g[5] = byte(u16a >> 8)
	g[6] = byte(u16b)
	g[7] = byte(u16b >> 8)
	hexText := parts[3] + parts[4]
	for i := 0; i < 8; i++ {
		v, err := strconv.ParseUint(hexText[i*2:i*2+2], 16, 8)
		if err != nil {
			return g, false
		}
		g[8+i] = byte(v)
	}
	_ = b3
	_ = b4
	return g, true
}

var (
	clsidUpdSession, _ = parseGUID16("4cb43d7f-7eee-4906-8698-60da1c38f2fe")
	iidUpdSession, _   = parseGUID16("816858a4-260d-4260-933a-2585f1abc76b")
)

type updVtbl struct{ slots [64]uintptr }
type updObject struct{ vtbl *updVtbl }

func updCallSlot(ptr unsafe.Pointer, slot int, args ...uintptr) uint32 {
	if ptr == nil {
		return 1
	}
	obj := (*updObject)(ptr)
	ret, _, _ := syscall.SyscallN(obj.vtbl.slots[slot], args...)
	return uint32(ret)
}

func updRelease(ptr unsafe.Pointer) {
	if ptr != nil {
		updCallSlot(ptr, updSlotRelease, uintptr(ptr))
	}
}

func updAllocBSTR(s string) *uint16 {
	units, err := syscall.UTF16FromString(s)
	if err != nil || len(units) == 0 {
		return nil
	}
	ret, _, _ := updProcSysAllocString.Call(uintptr(unsafe.Pointer(&units[0])))
	if ret == 0 {
		return nil
	}
	// unsafe.Add form: a direct unsafe.Pointer(ret)
	// conversion is rejected by go vet (unsafeptr), and
	// writing the value through a uintptr alias into a
	// typed holder (the former trick) reads back as nil
	// under this toolchain, yielding a nil BSTR.
	return (*uint16)(unsafe.Add(nil, ret))
}

func updFreeBSTR(b *uint16) {
	if b != nil && updProcSysFreeString.Find() == nil {
		updProcSysFreeString.Call(uintptr(unsafe.Pointer(b)))
	}
}

func updBSTRToString(b *uint16) string {
	if b == nil || updProcSysStringLen.Find() != nil {
		return ""
	}
	n, _, _ := updProcSysStringLen.Call(uintptr(unsafe.Pointer(b)))
	count := int(n)
	if count > 8192 {
		count = 8192
	}
	if count <= 0 {
		return ""
	}
	units := unsafe.Slice(b, count)
	return string(utf16.Decode(units))
}

func updGetPtr(ptr unsafe.Pointer, slot int) (unsafe.Pointer, uint32) {
	var out unsafe.Pointer
	hr := updCallSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&out)))
	if hr != 0 {
		return nil, hr
	}
	return out, 0
}

func updGetBSTR(ptr unsafe.Pointer, slot int) (string, uint32) {
	var b *uint16
	hr := updCallSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&b)))
	if hr != 0 {
		return "", hr
	}
	text := updBSTRToString(b)
	updFreeBSTR(b)
	return text, 0
}

func updGetBool(ptr unsafe.Pointer, slot int) (bool, uint32) {
	var v int16
	hr := updCallSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&v)))
	if hr != 0 {
		return false, hr
	}
	return v != 0, 0
}

func updGetInt32(ptr unsafe.Pointer, slot int) (int32, uint32) {
	var v int32
	hr := updCallSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&v)))
	if hr != 0 {
		return 0, hr
	}
	return v, 0
}

// updPresentUpdate is one extracted update plus its owned
// COM pointer (released by the caller).
type updPresentUpdate struct {
	id       string
	category string
	eulaOK   bool
	ptr      unsafe.Pointer
}

type windowsUpdatesDriver struct{}

func newNativeUpdatesDriver() updatesDriver { return &windowsUpdatesDriver{} }

func (d *windowsUpdatesDriver) Source() string { return updatesNativeSource }

func (d *windowsUpdatesDriver) activate() (unsafe.Pointer, bool, uint32) {
	if updProcCoInitializeEx.Find() != nil || updProcCoCreateInstance.Find() != nil {
		return nil, false, 1
	}
	ret, _, _ := updProcCoInitializeEx.Call(0, 0) // COINIT_MULTITHREADED
	var owned bool
	switch uint32(ret) {
	case 0:
		owned = true
	case 1, 0x80010106:
		owned = false
	default:
		return nil, false, uint32(ret)
	}
	var session unsafe.Pointer
	ret, _, _ = updProcCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidUpdSession)), 0, 1,
		uintptr(unsafe.Pointer(&iidUpdSession)), uintptr(unsafe.Pointer(&session)))
	if uint32(ret) != 0 || session == nil {
		if owned {
			updProcCoUninitialize.Call()
		}
		return nil, false, uint32(ret)
	}
	return session, owned, 0
}

func updCloseSession(session unsafe.Pointer, owned bool) {
	updRelease(session)
	if owned && updProcCoUninitialize.Find() == nil {
		updProcCoUninitialize.Call()
	}
}

// updWithSearcher runs fn on an offline searcher of one
// locked OS thread, releasing everything fn leaves owned
// through the returned updates (fn releases its own
// temporaries; the searcher/result/updates it returns in
// the closure are released here via the collect helper).
func (d *windowsUpdatesDriver) searchCollect(criteria string, extract func(ptr unsafe.Pointer) (updPresentUpdate, bool)) ([]updPresentUpdate, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	session, owned, hr := d.activate()
	if hr != 0 || session == nil {
		return nil, false
	}
	defer updCloseSession(session, owned)
	searcher, hr := updCall0(session, updSlotCreateSearcher)
	if hr != 0 || searcher == nil {
		return nil, false
	}
	defer updRelease(searcher)
	if hr := updCallSlot(searcher, updSlotSearcherPutOnline, uintptr(searcher), 0); hr != 0 {
		return nil, false
	}
	bstr := updAllocBSTR(criteria)
	if bstr == nil {
		return nil, false
	}
	defer updFreeBSTR(bstr)
	var result unsafe.Pointer
	hr = updCallSlot(searcher, updSlotSearcherSearch, uintptr(searcher),
		uintptr(unsafe.Pointer(bstr)), uintptr(unsafe.Pointer(&result)))
	if hr != 0 || result == nil {
		return nil, false
	}
	defer updRelease(result)
	coll, hr := updGetPtr(result, updSlotResultUpdates)
	if hr != 0 || coll == nil {
		return nil, false
	}
	defer updRelease(coll)
	count, hr := updGetInt32(coll, updSlotCollectionCount)
	if hr != 0 || count < 0 {
		return nil, false
	}
	limit := count
	if limit > updMaxSearchItems {
		limit = updMaxSearchItems
	}
	var out []updPresentUpdate
	for i := int32(0); i < limit; i++ {
		var update unsafe.Pointer
		hr := updCallSlot(coll, updSlotCollectionItem, uintptr(coll), uintptr(uint32(i)), uintptr(unsafe.Pointer(&update)))
		if hr != 0 || update == nil {
			continue
		}
		info, keep := extract(update)
		if !keep {
			updRelease(update)
			continue
		}
		info.ptr = update
		out = append(out, info)
	}
	return out, true
}

func updCall0(ptr unsafe.Pointer, slot int) (unsafe.Pointer, uint32) {
	var out unsafe.Pointer
	hr := updCallSlot(ptr, slot, uintptr(ptr), uintptr(unsafe.Pointer(&out)))
	if hr != 0 {
		return nil, hr
	}
	return out, 0
}

func updIdentity(update unsafe.Pointer) (string, bool) {
	identity, hr := updGetPtr(update, updSlotUpdateIdentity)
	if hr != 0 || identity == nil {
		return "", false
	}
	defer updRelease(identity)
	guidText, hr := updGetBSTR(identity, updSlotIdentityID)
	if hr != 0 {
		return "", false
	}
	revision, hr := updGetInt32(identity, updSlotIdentityRevision)
	if hr != 0 {
		return "", false
	}
	guid := strings.ToLower(strings.Trim(strings.TrimSpace(guidText), "{}"))
	if guid == "" {
		return "", false
	}
	return guid + ":" + strconv.FormatInt(int64(revision), 10), true
}

const (
	updCategorySecurityGUID = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	updCategoryCriticalGUID = "e6cf1350-c01b-414d-a61f-263d14d133b4"
)

func updCategoryOf(update unsafe.Pointer) string {
	coll, hr := updGetPtr(update, updSlotUpdateCategories)
	if hr != 0 || coll == nil {
		return "other"
	}
	defer updRelease(coll)
	count, hr := updGetInt32(coll, updSlotCollectionCount)
	if hr != 0 || count < 0 {
		return "other"
	}
	if count > updMaxCategories {
		count = updMaxCategories
	}
	category := "other"
	for i := int32(0); i < count; i++ {
		var cat unsafe.Pointer
		if hr := updCallSlot(coll, updSlotCollectionItem, uintptr(coll), uintptr(uint32(i)), uintptr(unsafe.Pointer(&cat))); hr != 0 || cat == nil {
			continue
		}
		id, _ := updGetBSTR(cat, updSlotCategoryID)
		name, _ := updGetBSTR(cat, updSlotCategoryName)
		updRelease(cat)
		id = strings.ToLower(strings.TrimSpace(id))
		lname := strings.ToLower(strings.TrimSpace(name))
		if id == updCategorySecurityGUID || lname == "security updates" {
			return "security"
		}
		if id == updCategoryCriticalGUID || lname == "critical updates" {
			category = "critical"
		}
	}
	return category
}

func (d *windowsUpdatesDriver) CollectPending(_ context.Context) ([]updatesNativeItem, bool) {
	updates, ok := d.searchCollect(updPendingCriteria, func(ptr unsafe.Pointer) (updPresentUpdate, bool) {
		id, idOK := updIdentity(ptr)
		if !idOK {
			return updPresentUpdate{}, false
		}
		eula, _ := updGetBool(ptr, updSlotUpdateEula)
		return updPresentUpdate{id: id, category: updCategoryOf(ptr), eulaOK: eula}, true
	})
	if !ok {
		return nil, false
	}
	defer func() {
		for _, u := range updates {
			updRelease(u.ptr)
		}
	}()
	items := make([]updatesNativeItem, 0, len(updates))
	for _, u := range updates {
		items = append(items, updatesNativeItem{
			ID: u.id, Category: u.category, EulaAccepted: u.eulaOK,
		})
	}
	return items, true
}

func (d *windowsUpdatesDriver) InstalledEvidence(_ context.Context, items []updatesNativeItem) (map[string]updatesInstalledEvidence, bool) {
	updates, ok := d.searchCollect(updInstalledCriteria, func(ptr unsafe.Pointer) (updPresentUpdate, bool) {
		id, idOK := updIdentity(ptr)
		if !idOK {
			return updPresentUpdate{}, false
		}
		return updPresentUpdate{id: id, eulaOK: true}, true
	})
	if !ok {
		return nil, false
	}
	defer func() {
		for _, u := range updates {
			updRelease(u.ptr)
		}
	}()
	present := map[string]struct{}{}
	for _, u := range updates {
		present[u.id] = struct{}{}
	}
	out := map[string]updatesInstalledEvidence{}
	for _, item := range items {
		if _, found := present[item.ID]; found {
			out[item.ID] = updatesInstalledEvidence{Present: true}
		}
	}
	return out, true
}

// updFillCollection adds the given update pointers (in
// order) to a fresh collection owned by creator (session
// creator slot getUpdates on the created object). It
// returns the collection and the created object; both are
// owned by the caller. The collection is the object's own
// initially-empty Updates collection, filled by Add and
// then put back through the put slot.
func updFillCollection(obj unsafe.Pointer, getSlot, putSlot int, ptrs []unsafe.Pointer) (unsafe.Pointer, bool) {
	coll, hr := updGetPtr(obj, getSlot)
	if hr != 0 || coll == nil {
		return nil, false
	}
	for _, ptr := range ptrs {
		var idx int32
		hr := updCallSlot(coll, updSlotCollectionAdd, uintptr(coll), uintptr(ptr), uintptr(unsafe.Pointer(&idx)))
		if hr != 0 {
			updRelease(coll)
			return nil, false
		}
	}
	if hr := updCallSlot(obj, putSlot, uintptr(obj), uintptr(coll)); hr != 0 {
		updRelease(coll)
		return nil, false
	}
	return coll, true
}

func (d *windowsUpdatesDriver) InstallBatch(_ context.Context, items []updatesNativeItem, progress func(phase string)) (map[string]string, bool, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	session, owned, hr := d.activate()
	if hr != 0 || session == nil {
		return nil, false, false
	}
	defer updCloseSession(session, owned)

	// Resolve the registered items against one pending
	// search; only exact identities proceed.
	searcher, hr := updCall0(session, updSlotCreateSearcher)
	if hr != 0 || searcher == nil {
		return nil, false, false
	}
	defer updRelease(searcher)
	if hr := updCallSlot(searcher, updSlotSearcherPutOnline, uintptr(searcher), 0); hr != 0 {
		return nil, false, false
	}
	bstr := updAllocBSTR(updPendingCriteria)
	if bstr == nil {
		return nil, false, false
	}
	defer updFreeBSTR(bstr)
	var searchResult unsafe.Pointer
	hr = updCallSlot(searcher, updSlotSearcherSearch, uintptr(searcher),
		uintptr(unsafe.Pointer(bstr)), uintptr(unsafe.Pointer(&searchResult)))
	if hr != 0 || searchResult == nil {
		return nil, false, false
	}
	defer updRelease(searchResult)
	coll, hr := updGetPtr(searchResult, updSlotResultUpdates)
	if hr != 0 || coll == nil {
		return nil, false, false
	}
	defer updRelease(coll)
	count, hr := updGetInt32(coll, updSlotCollectionCount)
	if hr != 0 || count < 0 {
		return nil, false, false
	}
	if count > updMaxSearchItems {
		count = updMaxSearchItems
	}
	byID := map[string]unsafe.Pointer{}
	for i := int32(0); i < count; i++ {
		var update unsafe.Pointer
		if hr := updCallSlot(coll, updSlotCollectionItem, uintptr(coll), uintptr(uint32(i)), uintptr(unsafe.Pointer(&update))); hr != 0 || update == nil {
			continue
		}
		id, idOK := updIdentity(update)
		if !idOK {
			updRelease(update)
			continue
		}
		if _, dup := byID[id]; dup {
			updRelease(update)
			continue
		}
		byID[id] = update
	}
	defer func() {
		for _, ptr := range byID {
			updRelease(ptr)
		}
	}()

	outcomes := map[string]string{}
	var matched []updatesNativeItem
	var matchedPtrs []unsafe.Pointer
	for _, item := range items {
		if ptr, found := byID[item.ID]; found {
			matched = append(matched, item)
			matchedPtrs = append(matchedPtrs, ptr)
		} else {
			outcomes[item.ID] = "failed"
		}
	}
	if len(matched) == 0 {
		return outcomes, false, true
	}

	if progress != nil {
		progress("downloading")
	}
	downloader, hr := updCall0(session, updSlotCreateDownloader)
	if hr != 0 || downloader == nil {
		return nil, false, false
	}
	defer updRelease(downloader)
	downloadColl, fillOK := updFillCollection(downloader, updSlotDownloaderGetUpd, updSlotDownloaderPutUpd, matchedPtrs)
	if !fillOK {
		return nil, false, false
	}
	defer updRelease(downloadColl)
	downloadResult, hr := updCall0(downloader, updSlotDownloaderDownload)
	if hr != 0 || downloadResult == nil {
		return nil, false, false
	}
	defer updRelease(downloadResult)
	downloadOK := map[string]bool{}
	for i, item := range matched {
		var itemResult unsafe.Pointer
		hr := updCallSlot(downloadResult, updSlotDownloadResultItem, uintptr(downloadResult), uintptr(uint32(i)), uintptr(unsafe.Pointer(&itemResult)))
		if hr != 0 || itemResult == nil {
			outcomes[item.ID] = "failed"
			continue
		}
		code, _ := updGetInt32(itemResult, updSlotDownloadResultCode)
		updRelease(itemResult)
		if code == updResultSucceeded || code == updResultSucceededErr {
			downloadOK[item.ID] = true
		} else {
			outcomes[item.ID] = "failed"
		}
	}

	if progress != nil {
		progress("installing")
	}
	var installItems []updatesNativeItem
	var installPtrs []unsafe.Pointer
	for i, item := range matched {
		if downloadOK[item.ID] {
			installItems = append(installItems, item)
			installPtrs = append(installPtrs, matchedPtrs[i])
		}
	}
	rebootRequired := false
	if len(installItems) > 0 {
		installer, hr := updCall0(session, updSlotCreateInstaller)
		if hr != 0 || installer == nil {
			return nil, false, false
		}
		defer updRelease(installer)
		installColl, fillOK := updFillCollection(installer, updSlotInstallerGetUpd, updSlotInstallerPutUpd, installPtrs)
		if !fillOK {
			return nil, false, false
		}
		defer updRelease(installColl)
		// No interactive prompts are ever offered.
		_ = updCallSlot(installer, updSlotInstallerNoPrompts, uintptr(installer), 0)
		installResult, hr := updCall0(installer, updSlotInstallerInstall)
		if hr != 0 || installResult == nil {
			return nil, false, false
		}
		defer updRelease(installResult)
		if rb, rbHR := updGetBool(installResult, updSlotInstallResultReboot); rbHR == 0 {
			rebootRequired = rb
		}
		var itemRebootFlags []bool
		for i, item := range installItems {
			var itemResult unsafe.Pointer
			hr := updCallSlot(installResult, updSlotInstallResultItem, uintptr(installResult), uintptr(uint32(i)), uintptr(unsafe.Pointer(&itemResult)))
			if hr != 0 || itemResult == nil {
				outcomes[item.ID] = "failed"
				continue
			}
			code, _ := updGetInt32(itemResult, updSlotItemResultCode)
			rb, _ := updGetBool(itemResult, updSlotItemResultReboot)
			updRelease(itemResult)
			itemRebootFlags = append(itemRebootFlags, rb)
			switch {
			case code == updResultSucceeded || code == updResultSucceededErr:
				outcomes[item.ID] = updatesSucceededItemOutcome(rb)
			default:
				outcomes[item.ID] = "failed"
			}
		}
		return outcomes, updatesAggregateReboot(rebootRequired, itemRebootFlags), true
	}
	return outcomes, rebootRequired, true
}
