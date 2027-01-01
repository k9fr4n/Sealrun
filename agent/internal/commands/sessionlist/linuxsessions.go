package sessionlist

// The Linux session backend: logind session state files
// primarily, the utmp file only when the logind directory
// does not exist. Only the pinned keys are consumed;
// identity is resolved through /etc/passwd by UID only
// when requested, and the utmp user field is never
// decoded into any retained value.

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

const (
	logindSessionsDir = "/run/systemd/sessions"
	utmpVarRunPath    = "/var/run/utmp"
	utmpRunPath       = "/run/utmp"
	passwdPath        = "/etc/passwd"

	maxLogindFiles     = 10000
	maxLogindFileBytes = 64 << 10
	// Latest REALTIME value rendering as RFC3339:
	// 9999-12-31T23:59:59Z in epoch microseconds. Larger
	// values render started_at null + invalid_source_data.
	maxLogindRealtimeUsec = 253402300799000000
	maxSessionLineBytes   = 8192
	maxUtmpBytes          = 4 << 20
	maxPasswdBytes        = 1 << 20
	utmpRecordBytes       = 384
	utmpUserProcess       = 7
)

// linuxSessionSource is the Linux evidence seam.
type linuxSessionSource interface {
	statPath(path string) (exists bool, readable bool)
	isRegular(path string) bool
	listDir(path string) ([]string, error)
	readCapped(path string, capBytes int64) ([]byte, error)
	readPasswd() ([]byte, error)
}

type linuxBackend struct {
	source linuxSessionSource
}

func (b *linuxBackend) List(ctx context.Context, _ context.Context, opts requestOptions) (backendResult, error) {
	if b.source == nil {
		return backendResult{}, errSourceFailed
	}
	if err := ctx.Err(); err != nil {
		return backendResult{}, err
	}
	if exists, readable := b.source.statPath(logindSessionsDir); exists {
		if !readable {
			return b.allNull(datacontract.ReasonSourceUnavailable), nil
		}
		return b.fromLogind(ctx, opts)
	}
	return b.fromUtmp(ctx, opts)
}

func (b *linuxBackend) allNull(reason datacontract.Reason) backendResult {
	return backendResult{
		summaryKnown: false,
		itemsKnown:   false,
		failReason:   reason,
		aggregated: []datacontract.Unavailable{
			{Field: "items", Reason: reason},
			{Field: "summary", Reason: reason},
		},
	}
}

func (b *linuxBackend) fromLogind(ctx context.Context, opts requestOptions) (backendResult, error) {
	names, err := b.source.listDir(logindSessionsDir)
	if err != nil {
		return b.allNull(sourceReasonFor(err)), nil
	}
	sort.Strings(names)
	// Every directory entry is read: a name that cannot be
	// a session id still parses into a record that counts
	// toward the summary (idValid=false drops it from
	// items only, mirroring utmp), never silently excluded
	// before counting.
	files := names
	truncated := false
	if len(files) > maxLogindFiles {
		files = files[:maxLogindFiles]
		truncated = true
	}

	var byUID map[uint64]string
	passwdLoaded := false
	loadPasswd := func() {
		if passwdLoaded {
			return
		}
		passwdLoaded = true
		data, readErr := b.source.readPasswd()
		if readErr != nil {
			return
		}
		byUID = parsePasswdByUID(data)
	}

	var records []record
	invalid := 0
	timedOut := false
	for _, name := range files {
		if ctx.Err() != nil {
			timedOut = true
			break
		}
		path := logindSessionsDir + "/" + name
		if !b.source.isRegular(path) {
			continue
		}
		data, readErr := b.source.readCapped(path, maxLogindFileBytes)
		if readErr != nil {
			invalid++
			continue
		}
		rec, ok := parseLogindSession(name, data, opts.includeIdentity)
		if !ok {
			invalid++
			continue
		}
		if opts.includeIdentity && rec.identityFailed && rec.uidPresent {
			loadPasswd()
			if resolved, found := byUID[rec.uidValue]; found {
				rec.identity, rec.identityKnown = resolved, true
				rec.identityFailed = false
			}
		}
		records = append(records, rec)
	}

	res := backendResult{itemsKnown: true, summaryKnown: true, timedOut: timedOut}
	if invalid > 0 {
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
	}
	if truncated {
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	if timedOut && len(records) == 0 {
		return b.allNull(datacontract.ReasonTimeout), nil
	}
	res.records = records
	res.summary = summarise(records)
	return res, nil
}

func validSessionFileName(name string) bool {
	if len(name) == 0 || len(name) > maxSessionIDBytes {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '@') {
			return false
		}
	}
	return true
}

// parseLogindSession parses one logind state file. Only
// the pinned keys are consumed; remote host/user, service,
// scope, display and leader values are never retained.
// The UID value is carried on the record only as a
// numeric field for the caller's passwd resolution, and
// cleared by the caller path that resolves it.
func parseLogindSession(id string, data []byte, includeIdentity bool) (record, bool) {
	fields := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if len(line) > maxSessionLineBytes {
			return record{}, false
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found || key == "" {
			return record{}, false
		}
		if _, dup := fields[key]; dup {
			return record{}, false
		}
		switch key {
		case "UID", "STATE", "TYPE", "CLASS", "SEAT", "REMOTE", "ACTIVE", "REALTIME":
			fields[key] = value
		}
	}
	stateRaw, hasState := fields["STATE"]
	if !hasState {
		return record{}, false
	}
	rec := record{
		id:      id,
		idValid: validSessionFileName(id),
		kind:    logindKind(fields),
		state:   logindState(fields, stateRaw),
	}
	if realtime, present := fields["REALTIME"]; present {
		if usec, err := strconv.ParseInt(strings.TrimSpace(realtime), 10, 64); err == nil && usec > 0 && usec <= maxLogindRealtimeUsec {
			rec.startedAt = time.UnixMicro(usec).UTC()
			rec.startedKnown = true
		} else {
			rec.startedReason = datacontract.ReasonInvalidSourceData
		}
	} else {
		rec.startedReason = datacontract.ReasonNotSupported
	}
	if includeIdentity {
		uidText, present := fields["UID"]
		uid, uidErr := strconv.ParseUint(strings.TrimSpace(uidText), 10, 64)
		if !present || uidErr != nil {
			// The session itself is valid evidence and is
			// retained (counted, listed, identity null with
			// not_found); only identity resolution failed.
			rec.identityFailed = true
		} else {
			rec.uidPresent = true
			rec.uidValue = uid
			rec.identityFailed = true
		}
	}
	return rec, true
}

func logindKind(fields map[string]string) string {
	if fields["REMOTE"] == "1" {
		return "remote"
	}
	seat := fields["SEAT"]
	if seat != "" {
		if fields["STATE"] == "active" && fields["ACTIVE"] == "1" {
			return "console"
		}
		return "local"
	}
	return "unknown"
}

func logindState(fields map[string]string, stateRaw string) string {
	if fields["CLASS"] == "lock-screen" {
		return "locked"
	}
	switch stateRaw {
	case "active":
		return "active"
	case "locked":
		return "locked"
	case "closing":
		return "disconnected"
	}
	return "unknown"
}

// parsePasswdByUID maps UID to account name from passwd
// content. Malformed lines are skipped; dir-style strict
// whole-file invalidation is not applied to identity
// resolution (unresolvable simply reads as not_found).
func parsePasswdByUID(data []byte) map[uint64]string {
	out := map[uint64]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || len(line) > maxSessionLineBytes {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 || fields[0] == "" {
			continue
		}
		uid, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil {
			continue
		}
		if _, exists := out[uid]; !exists {
			out[uid] = fields[0]
		}
	}
	return out
}

// --- utmp fallback ---

func (b *linuxBackend) fromUtmp(ctx context.Context, opts requestOptions) (backendResult, error) {
	path := ""
	for _, candidate := range []string{utmpVarRunPath, utmpRunPath} {
		if exists, readable := b.source.statPath(candidate); exists && readable {
			path = candidate
			break
		}
	}
	if path == "" {
		return b.allNull(datacontract.ReasonNotSupported), nil
	}
	data, err := b.source.readCapped(path, maxUtmpBytes)
	if err != nil {
		return b.allNull(sourceReasonFor(err)), nil
	}
	records, invalid := parseUtmp(data, opts.includeIdentity)
	res := backendResult{
		records: records, itemsKnown: true, summaryKnown: true,
	}
	if invalid {
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
	}
	res.summary = summarise(records)
	if ctx.Err() != nil && len(records) == 0 {
		return b.allNull(datacontract.ReasonTimeout), nil
	}
	return res, nil
}

// parseUtmp parses fixed 384-byte glibc utmp records
// (TIME64_COMPAT32 layout shared by amd64/arm64). Only
// USER_PROCESS entries become sessions. The user-name
// field bytes are never decoded into a retained string:
// identity under the utmp fallback is always unresolved.
func parseUtmp(data []byte, includeIdentity bool) ([]record, bool) {
	var records []record
	invalid := false
	if len(data)%utmpRecordBytes != 0 {
		invalid = true
	}
	for offset := 0; offset+utmpRecordBytes <= len(data); offset += utmpRecordBytes {
		rec := data[offset : offset+utmpRecordBytes]
		entryType := int16(uint16(rec[0]) | uint16(rec[1])<<8)
		if entryType != utmpUserProcess {
			continue
		}
		line := trimUTField(rec[8:40])
		id := trimUTField(rec[40:44])
		if id == "" {
			id = line
		}
		hostPresent := false
		for _, c := range rec[76:332] {
			if c != 0 {
				hostPresent = true
				break
			}
		}
		recOut := record{
			id: id, idValid: id != "" && len(id) <= maxSessionIDBytes,
			state: "active",
		}
		switch {
		case strings.HasPrefix(line, "tty"):
			recOut.kind = "local"
		case strings.HasPrefix(line, "pts/") && hostPresent:
			recOut.kind = "remote"
		default:
			recOut.kind = "unknown"
		}
		sec := uint32(rec[340]) | uint32(rec[341])<<8 | uint32(rec[342])<<16 | uint32(rec[343])<<24
		if sec > 0 {
			recOut.startedAt = time.Unix(int64(sec), 0).UTC()
			recOut.startedKnown = true
		} else {
			recOut.startedReason = datacontract.ReasonNotSupported
		}
		if includeIdentity {
			recOut.identityFailed = true
		}
		records = append(records, recOut)
	}
	return records, invalid
}

func trimUTField(field []byte) string {
	end := len(field)
	for i, c := range field {
		if c == 0 {
			end = i
			break
		}
	}
	return strings.TrimSpace(string(field[:end]))
}

func sourceReasonFor(err error) datacontract.Reason {
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return datacontract.ReasonPermissionDenied
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, os.ErrNotExist) {
		return datacontract.ReasonSourceUnavailable
	}
	return datacontract.ReasonSourceUnavailable
}

var errSourceFailed = errors.New("sessions source failed")

// errOverCap marks evidence over its size cap; it lives
// here (not in the Linux host file) so cross-platform
// tests can reference it.
var errOverCap = errors.New("evidence file over cap")
