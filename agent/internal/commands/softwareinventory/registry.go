package softwareinventory

// The Windows backend logic: machine-wide uninstall keys
// in both registry views behind an API seam, so sequencing
// is tested against a fake on both operating systems and
// the value decoders here are pure and fuzzed. Only the
// pinned uninstall key is opened, with KEY_READ plus the
// view flag and nothing more; only the allowlisted value
// names are ever queried. Subkey names order the walk and
// are never emitted.

import (
	"context"
	"encoding/binary"
	"errors"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Registry access and value constants (pinned).
const (
	keyRead            = 0x20019 // KEY_READ
	keyWow64_64Key     = 0x0100  // KEY_WOW64_64KEY
	keyWow64_32Key     = 0x0200  // KEY_WOW64_32KEY
	regSZ              = 1       // REG_SZ
	regExpandSZ        = 2       // REG_EXPAND_SZ
	regDWord           = 4       // REG_DWORD
	maxSubkeysPerView  = 10000
	maxSubkeyNameRunes = 255
	maxValueBytes      = 8192

	winSuccess           = 0
	winErrorAccessDenied = 5
	winErrorFileNotFound = 2
	winErrorNotSupported = 50
	winErrorNoMoreItems  = 259
)

// The only value names ever queried (plus the install
// location value, only when paths were requested and
// opted in).
const (
	valueDisplayName     = "DisplayName"
	valuePublisher       = "Publisher"
	valueDisplayVersion  = "DisplayVersion"
	valueInstallDate     = "InstallDate"
	valueSystemComponent = "SystemComponent"
	valueInstallLocation = "InstallLocation"
)

var errRegistryFailed = errors.New("software source failed")

func winReason(errno uint32) datacontract.Reason {
	switch errno {
	case winErrorAccessDenied:
		return datacontract.ReasonPermissionDenied
	case winErrorNotSupported:
		return datacontract.ReasonNotSupported
	}
	return datacontract.ReasonSourceUnavailable
}

// registryAPI is the native-call seam. queryValue returns
// the value type and at most maxValueBytes retained bytes.
type registryAPI interface {
	openUninstall(viewFlag uint32) (uintptr, uint32)
	enumSubKey(handle uintptr, index uint32) (string, uint32)
	// openSubKey must repeat the view flag: a registry
	// handle does not remember which view it was opened
	// from, so a child open without the flag silently
	// reads the process-default view instead.
	openSubKey(handle uintptr, name string, viewFlag uint32) (uintptr, uint32)
	queryValue(handle uintptr, name string) (uint32, []byte, uint32)
	closeHandle(handle uintptr)
}

type registryView struct {
	flag uint32
	arch string
}

// viewsForArch is the architecture probe seam: the agent
// binary architecture (runtime.GOARCH in production)
// decides which views exist and how the 64-bit view is
// labelled. A 386 build runs only on a 32-bit host (or
// under WOW64, where the native view with no view flag is
// still the 32-bit view), so it reads once.
func viewsForArch(goarch string) []registryView {
	if goarch == "386" {
		return []registryView{{flag: 0, arch: "x86"}}
	}
	label64 := "x86_64"
	if goarch == "arm64" {
		label64 = "arm64"
	}
	return []registryView{
		{flag: keyWow64_64Key, arch: label64},
		{flag: keyWow64_32Key, arch: "x86"},
	}
}

type windowsBackend struct {
	api    registryAPI
	goarch string
}

func (b *windowsBackend) List(ctx context.Context, source string, opts requestOptions) ([]record, []datacontract.Unavailable, error) {
	if b.api == nil {
		return nil, nil, errRegistryFailed
	}
	if source == sourceDebian || source == sourceRPM {
		return nil, []datacontract.Unavailable{{Field: "items", Reason: datacontract.ReasonNotSupported}}, nil
	}
	var records []record
	var aggregated []datacontract.Unavailable
	for _, view := range viewsForArch(b.goarch) {
		viewRecords, viewAggregated, err := b.readView(ctx, view, opts)
		if err != nil {
			return nil, nil, err
		}
		records = append(records, viewRecords...)
		aggregated = append(aggregated, viewAggregated...)
	}
	return records, aggregated, nil
}

func (b *windowsBackend) readView(ctx context.Context, view registryView, opts requestOptions) ([]record, []datacontract.Unavailable, error) {
	handle, errno := b.api.openUninstall(view.flag)
	if errno != winSuccess || handle == 0 {
		reason := winReason(errno)
		if errno == winSuccess {
			reason = datacontract.ReasonSourceUnavailable
		}
		return nil, []datacontract.Unavailable{{Field: "items", Reason: reason}}, nil
	}
	defer b.api.closeHandle(handle)

	var names []string
	var aggregated []datacontract.Unavailable
	truncated := false
	for index := uint32(0); ; index++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		name, enumErrno := b.api.enumSubKey(handle, index)
		if enumErrno == winErrorNoMoreItems {
			break
		}
		if enumErrno != winSuccess {
			aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: winReason(enumErrno)})
			break
		}
		if len(names) >= maxSubkeysPerView {
			truncated = true
			break
		}
		names = append(names, name)
	}
	sort.Strings(names)

	records := make([]record, 0, len(names))
	invalidEntry := false
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if len([]rune(name)) > maxSubkeyNameRunes {
			invalidEntry = true
			continue
		}
		rec, keep, skipInvalid := b.readSubKey(handle, name, view, opts)
		if skipInvalid {
			invalidEntry = true
		}
		if keep {
			records = append(records, rec)
		}
	}
	if invalidEntry {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
	}
	if truncated {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	return records, aggregated, nil
}

// readSubKey reads one uninstall subkey. keep=false means
// the entry is skipped: silently for an operating-system
// component, with invalidEntry=true for a subkey that
// cannot be opened or has no usable display name.
func (b *windowsBackend) readSubKey(viewHandle uintptr, name string, view registryView, opts requestOptions) (record, bool, bool) {
	handle, errno := b.api.openSubKey(viewHandle, name, view.flag)
	if errno != winSuccess || handle == 0 {
		return record{}, false, true
	}
	defer b.api.closeHandle(handle)

	// Operating-system components are skipped silently,
	// never counted as malformed. A non-DWORD or unreadable
	// marker is simply unusable and never skips the entry.
	if kind, data, qErrno := b.api.queryValue(handle, valueSystemComponent); qErrno == winSuccess {
		if value, ok := decodeDwordValue(kind, data); ok && value == 1 {
			return record{}, false, false
		}
	}

	rec := record{source: sourceWindowsRegistry, arch: view.arch}

	kind, data, qErrno := b.api.queryValue(handle, valueDisplayName)
	if qErrno != winSuccess {
		return record{}, false, true
	}
	text, usable := decodeStringValue(kind, data)
	if !usable {
		return record{}, false, true
	}
	rec.name, rec.nameKnown = text, true

	if kind, data, qErrno := b.api.queryValue(handle, valuePublisher); qErrno == winSuccess {
		if text, ok := decodeStringValue(kind, data); ok {
			rec.publisher, rec.publisherKnown = text, true
		}
	}
	if kind, data, qErrno := b.api.queryValue(handle, valueDisplayVersion); qErrno == winSuccess {
		if text, ok := decodeStringValue(kind, data); ok {
			rec.version, rec.versionKnown = text, true
		}
	}

	kind, data, qErrno = b.api.queryValue(handle, valueInstallDate)
	switch {
	case qErrno != winSuccess:
		rec.installedReason = datacontract.ReasonSourceUnavailable
	default:
		text, usable := decodeStringValue(kind, data)
		if !usable {
			rec.installedReason = datacontract.ReasonSourceUnavailable
		} else if at, ok := parseInstallDate(text); ok {
			rec.installedAt, rec.installedKnown = at, true
		} else {
			rec.installedReason = datacontract.ReasonInvalidSourceData
		}
	}

	if opts.includeInstallPaths {
		if kind, data, qErrno := b.api.queryValue(handle, valueInstallLocation); qErrno == winSuccess {
			if text, ok := decodeStringValue(kind, data); ok {
				rec.installPath, rec.installPathKnown = text, true
			}
		}
	}
	return rec, true, false
}

// decodeStringValue decodes a REG_SZ or REG_EXPAND_SZ body
// (little-endian UTF-16, terminated at the first NUL unit).
// Any other type is unusable, never reinterpreted. An odd
// trailing byte (a cut overlong value) is dropped.
func decodeStringValue(kind uint32, data []byte) (string, bool) {
	if kind != regSZ && kind != regExpandSZ {
		return "", false
	}
	units := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		unit := binary.LittleEndian.Uint16(data[i:])
		if unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units)), true
}

// decodeDwordValue decodes a REG_DWORD body.
func decodeDwordValue(kind uint32, data []byte) (uint32, bool) {
	if kind != regDWord || len(data) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(data), true
}

// parseInstallDate parses a Windows InstallDate value
// strictly as YYYYMMDD (after trimming surrounding
// whitespace) and reports midnight UTC. Any other shape
// or an impossible calendar date is rejected; no other
// date format is ever guessed.
func parseInstallDate(text string) (time.Time, bool) {
	text = strings.TrimSpace(text)
	if len(text) != 8 {
		return time.Time{}, false
	}
	for i := 0; i < 8; i++ {
		if text[i] < '0' || text[i] > '9' {
			return time.Time{}, false
		}
	}
	year := atoi4(text[0:4])
	month := atoi2(text[4:6])
	day := atoi2(text[6:8])
	if year < 1 || month < 1 || month > 12 || day < 1 || day > 31 {
		return time.Time{}, false
	}
	at := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	if at.Year() != year || int(at.Month()) != month || at.Day() != day {
		return time.Time{}, false
	}
	return at, true
}

func atoi2(s string) int { return int(s[0]-'0')*10 + int(s[1]-'0') }

func atoi4(s string) int { return atoi2(s[0:2])*100 + atoi2(s[2:4]) }
