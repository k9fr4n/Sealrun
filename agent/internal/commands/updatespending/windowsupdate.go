package updatespending

// The Windows backend logic: a read-only, offline pending
// search through the Windows Update Agent COM API behind a
// narrow seam, so sequencing and mapping are tested
// against a fake on both operating systems. The search
// criteria are fixed in code; the searcher is always put
// offline before searching, and this path contains no
// download, install, elevation or refresh operation of
// any kind. The native adapter lives in host_windows.go.

import (
	"context"
	"math"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// The fixed search criteria: pending, not-installed,
// not-hidden updates (the documented WUA default search).
// No job, catalogue or policy value ever reaches it.
const pendingCriteria = "(IsInstalled=0 and IsHidden=0)"

// The fixed installed-evidence criteria (issue #72
// snapshot only): identity presence in the native
// installed history. Never requested by the
// updates.pending rendering path.
const installedCriteria = "(IsInstalled=1 and IsHidden=0)"

// Well-known update category GUIDs (Microsoft WSUS
// classification identifiers, locale independent).
const (
	keyRead              = 0x20019 // KEY_READ, for the reboot checks only
	categorySecurityGUID = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	categoryCriticalGUID = "e6cf1350-c01b-414d-a61f-263d14d133b4"
	categorySecurityName = "security updates"
	categoryCriticalName = "critical updates"
	maxSearchItems       = 20000
	hrAccessDenied       = 0x80070005
)

// comUpdate is one update exactly as extracted by the
// native adapter, before mapping.
type comUpdate struct {
	guid           string
	revision       int32
	title          string
	titleKnown     bool
	titleFailed    bool
	msrcSeverity   string
	categoryIDs    []string
	categoryNames  []string
	publishedDays  float64 // OLE DATE via the adapter
	publishedKnown bool
	rebootBehavior int32 // InstallationRebootBehavior
	rebootKnown    bool
}

// comAPI is the native Windows Update Agent seam. Every
// method returns an HRESULT; the backend logic owns the
// sequencing, the offline setting, and all releases.
// Getters are per-field so suppressed reads (titles when
// not requested) never happen at all.
type comAPI interface {
	// activate returns the session and whether this call
	// owns the apartment initialization (and must
	// therefore uninitialize it on close).
	activate() (unsafe.Pointer, bool, uint32)
	createSearcher(session unsafe.Pointer) (unsafe.Pointer, uint32)
	putOffline(searcher unsafe.Pointer) uint32
	search(searcher unsafe.Pointer, criteria string) (unsafe.Pointer, uint32)
	resultCount(result unsafe.Pointer) (int32, uint32)
	resultItem(result unsafe.Pointer, index int32) (unsafe.Pointer, uint32)
	updateIdentity(update unsafe.Pointer) (guid string, revision int32, hr uint32)
	updateTitle(update unsafe.Pointer) (string, uint32)
	updateMsrcSeverity(update unsafe.Pointer) (string, uint32)
	updateCategories(update unsafe.Pointer) (ids []string, names []string, hr uint32)
	updatePublished(update unsafe.Pointer) (days float64, hr uint32)
	updateRebootBehavior(update unsafe.Pointer) (behavior int32, hr uint32)
	release(ptr unsafe.Pointer)
	closeSession(session unsafe.Pointer, owned bool)
	// rebootChecks reports the enumerated pending-reboot
	// registry checks: anyPresent when at least one check
	// positively matched, allReadable when every check
	// completed (present or absent) without error.
	rebootChecks() (anyPresent bool, allReadable bool)
}

type windowsBackend struct {
	api comAPI
}

func (b *windowsBackend) List(ctx context.Context, parent context.Context, opts requestOptions) (backendResult, error) {
	if b.api == nil {
		return backendResult{}, errSourceFailed
	}
	res := backendResult{source: sourceWindowsUpdate, itemsKnown: false}

	rebootPresent, rebootReadable := b.api.rebootChecks()
	res.setRebootFromChecks(rebootPresent, rebootReadable)

	// ctx is the internal collection deadline. The source
	// is determined by the platform, so an already-expired
	// internal deadline is a timeout partial from here on,
	// never a wholesale failure.
	if ctx.Err() != nil {
		res.timedOut = true
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
		return res, nil
	}
	failStep := func(hr uint32) (backendResult, error) {
		if ctx.Err() != nil {
			res.timedOut = true
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
			return res, nil
		}
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: hrReason(hr)})
		return res, nil
	}
	// COM apartment calls must stay on one OS thread for
	// the whole activation/search/release sequence.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	session, owned, hr := b.api.activate()
	if hr != 0 || session == nil {
		return failStep(hr)
	}
	defer b.api.closeSession(session, owned)

	searcher, hr := b.api.createSearcher(session)
	if hr != 0 || searcher == nil {
		return failStep(hr)
	}
	defer b.api.release(searcher)

	// The offline guarantee is enforced here, before any
	// search: if the searcher cannot be put offline, no
	// search runs at all.
	if hr := b.api.putOffline(searcher); hr != 0 {
		return failStep(hr)
	}

	// The search itself is synchronous and cannot be
	// cancelled by either context; both are checked around
	// it, never during it.
	result, hr := b.api.search(searcher, pendingCriteria)
	if hr != 0 || result == nil {
		return failStep(hr)
	}
	defer b.api.release(result)

	count, hr := b.api.resultCount(result)
	if hr != 0 || count < 0 {
		return failStep(hr)
	}

	res.itemsKnown = true
	invalidEntry := false
	truncated := false
	limit := count
	if limit > maxSearchItems {
		limit = maxSearchItems
		truncated = true
	}
	for i := int32(0); i < limit; i++ {
		// The search result is already in hand: conversion
		// is bounded by the parent deadline, not the
		// internal one, so a search that returned after
		// the internal deadline is still converted while
		// the parent context is live.
		if err := parent.Err(); err != nil {
			res.timedOut = true
			break
		}
		update, hr := b.api.resultItem(result, i)
		if hr != 0 || update == nil {
			invalidEntry = true
			continue
		}
		info, ok := b.extractUpdate(update, opts)
		b.api.release(update)
		if !ok {
			invalidEntry = true
			continue
		}
		rec, keep := mapComUpdate(info, opts)
		if keep {
			res.records = append(res.records, rec)
		} else {
			invalidEntry = true
		}
	}
	if invalidEntry {
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
	}
	if truncated {
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	if opts.wantInstalled && parent.Err() == nil {
		// Snapshot evidence (issue #72): a second fixed
		// search for installed identities. Any failure
		// degrades only the evidence (Known=false at the
		// snapshot layer), never the pending result.
		if installedResult, hr := b.api.search(searcher, installedCriteria); hr == 0 && installedResult != nil {
			defer b.api.release(installedResult)
			if count, hr := b.api.resultCount(installedResult); hr == 0 && count >= 0 {
				limit := count
				if limit > maxSearchItems {
					limit = maxSearchItems
				}
				versions := map[string]string{}
				for i := int32(0); i < limit; i++ {
					update, hr := b.api.resultItem(installedResult, i)
					if hr != 0 || update == nil {
						continue
					}
					guid, revision, hr := b.api.updateIdentity(update)
					b.api.release(update)
					if hr != 0 {
						continue
					}
					if id, ok := formatUpdateID(guid, revision); ok {
						versions[id] = ""
					}
				}
				res.installedVersions = versions
				res.candidateVersions = map[string]string{}
				res.installedEvidenceKnown = true
			}
		}
	}
	return res, nil
}

// extractUpdate reads one update through the seam. A
// failed identity read makes the entry unusable; other
// field failures degrade only their own fields.
func (b *windowsBackend) extractUpdate(update unsafe.Pointer, opts requestOptions) (comUpdate, bool) {
	var info comUpdate
	guid, revision, hr := b.api.updateIdentity(update)
	if hr != 0 {
		return info, false
	}
	info.guid, info.revision = guid, revision
	if opts.includeTitles {
		if title, hr := b.api.updateTitle(update); hr == 0 {
			info.title, info.titleKnown = title, true
		} else {
			info.titleFailed = true
		}
	}
	if severity, hr := b.api.updateMsrcSeverity(update); hr == 0 {
		info.msrcSeverity = severity
	}
	if ids, names, hr := b.api.updateCategories(update); hr == 0 {
		info.categoryIDs, info.categoryNames = ids, names
	}
	if days, hr := b.api.updatePublished(update); hr == 0 {
		info.publishedDays, info.publishedKnown = days, true
	}
	if behavior, hr := b.api.updateRebootBehavior(update); hr == 0 {
		info.rebootBehavior, info.rebootKnown = behavior, true
	}
	return info, true
}

// classifyActivateHR maps a CoInitializeEx HRESULT to
// (usable, owned). S_OK owns the initialization and must
// uninitialize it; S_FALSE (already initialized with the
// same model on this thread) and RPC_E_CHANGED_MODE
// (already initialized with a different model) are usable
// without ownership — the thread's existing apartment is
// used and this call must not uninitialize it.
func classifyActivateHR(hr uint32) (usable bool, owned bool) {
	switch hr {
	case 0: // S_OK
		return true, true
	case 1, 0x80010106: // S_FALSE, RPC_E_CHANGED_MODE
		return true, false
	}
	return false, false
}

func hrReason(hr uint32) datacontract.Reason {
	if hr == hrAccessDenied {
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}

// mapComUpdate maps one extracted update to a neutral
// record. keep=false means the identity is unusable and
// the entry is dropped as invalid source data.
func mapComUpdate(info comUpdate, opts requestOptions) (record, bool) {
	id, ok := formatUpdateID(info.guid, info.revision)
	if !ok {
		return record{}, false
	}
	rec := record{
		updateID: id,
		source:   sourceWindowsUpdate,
	}
	if opts.includeTitles {
		rec.title, rec.titleKnown = info.title, info.titleKnown
		rec.titleFailed = info.titleFailed
	}
	if info.publishedKnown {
		if at, ok := oaDateToTime(info.publishedDays); ok {
			rec.publishedAt, rec.publishedKnown = at, true
		}
	}
	rec.rebootRequired = mapRebootBehavior(info.rebootBehavior, info.rebootKnown)
	rec.category = mapCategory(info)
	rec.severity = mapSeverity(info.msrcSeverity)
	return rec, true
}

// formatUpdateID renders guid:revision in lowercase,
// stripping braces. The GUID must have the canonical
// 8-4-4-4-12 hex shape; anything else is unusable.
func formatUpdateID(guid string, revision int32) (string, bool) {
	guid = strings.TrimSpace(guid)
	guid = strings.TrimPrefix(guid, "{")
	guid = strings.TrimSuffix(guid, "}")
	guid = strings.ToLower(guid)
	if len(guid) != 36 {
		return "", false
	}
	for i := 0; i < len(guid); i++ {
		c := guid[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return "", false
			}
		}
	}
	if revision < 0 {
		return "", false
	}
	return guid + ":" + itoa(int64(revision)), true
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	pos := len(buf)
	for v > 0 {
		pos--
		buf[pos] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

// oaDateToTime converts an OLE DATE (days since
// 1899-12-30) to UTC time at second precision.
// Out-of-range or non-finite values are rejected rather
// than wrapped.
func oaDateToTime(days float64) (time.Time, bool) {
	const epochOffsetSeconds = 2209161600 // 1899-12-30 -> 1970-01-01
	if math.IsNaN(days) || math.IsInf(days, 0) {
		return time.Time{}, false
	}
	seconds := days*86400 - epochOffsetSeconds
	if seconds < -62135596800 || seconds > 253402300799 { // 0001-01-01 .. 9999-12-31
		return time.Time{}, false
	}
	return time.Unix(int64(math.Floor(seconds)), 0).UTC(), true
}

// mapCategory applies the pinned mapping: security when a
// security category or any MSRC severity is carried, else
// critical when a critical category is carried, else other.
func mapCategory(info comUpdate) string {
	for _, id := range info.categoryIDs {
		if normalizeGUID(id) == categorySecurityGUID {
			return "security"
		}
	}
	if strings.TrimSpace(info.msrcSeverity) != "" {
		return "security"
	}
	for _, id := range info.categoryIDs {
		if normalizeGUID(id) == categoryCriticalGUID {
			return "critical"
		}
	}
	for _, name := range info.categoryNames {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case categorySecurityName:
			return "security"
		case categoryCriticalName:
			return "critical"
		}
	}
	return "other"
}

func normalizeGUID(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	return strings.ToLower(s)
}

// mapSeverity maps the MSRC severity string
// case-insensitively. Absent or unrecognized is unknown,
// never none; an explicit "None" states no severity.
func mapSeverity(msrc string) string {
	switch strings.ToLower(strings.TrimSpace(msrc)) {
	case "critical":
		return "critical"
	case "important":
		return "high"
	case "moderate":
		return "medium"
	case "low":
		return "low"
	case "none":
		return "none"
	}
	return "unknown"
}

// mapRebootBehavior maps InstallationRebootBehavior:
// never=0 -> false, always=1 and can-request=2 -> true,
// anything else or unknown -> nil.
func mapRebootBehavior(behavior int32, known bool) *bool {
	if !known {
		return nil
	}
	switch behavior {
	case 0:
		v := false
		return &v
	case 1, 2:
		v := true
		return &v
	}
	return nil
}
