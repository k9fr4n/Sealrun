package processterminate

// The platform-neutral Windows backend logic behind a native
// seam, so sequencing is tested against a fake on both
// operating systems. Processes are opened query-only.

const (
	processQueryLimitedInformation = 0x1000
	winErrorSuccess                = 0
)

// snapshotEntry is one Toolhelp32 snapshot row.
type snapshotEntry struct {
	pid       uint32
	parentPID uint32
	name      string
}

// windowsAPI is the native-call seam: kernel32 only.
type windowsAPI interface {
	snapshot() ([]snapshotEntry, bool)
	openProcess(pid uint32, access uint32) (uintptr, bool)
	processTimes(handle uintptr) (creation uint64, ok bool)
	processIDToSessionID(pid uint32) (uint32, bool)
	closeHandle(handle uintptr)
}

type windowsSource struct {
	api windowsAPI
}

func (s *windowsSource) findEntry(pid int64) (snapshotEntry, bool, bool) {
	if s.api == nil || pid < 0 || pid > 4294967295 {
		return snapshotEntry{}, false, false
	}
	entries, ok := s.api.snapshot()
	if !ok {
		return snapshotEntry{}, false, false
	}
	for _, entry := range entries {
		if int64(entry.pid) == pid {
			return entry, true, true
		}
	}
	return snapshotEntry{}, true, false
}

func (s *windowsSource) ReadIdentity(pid int64) Identity {
	entry, snapshotOK, found := s.findEntry(pid)
	if !snapshotOK {
		return Identity{Err: true}
	}
	if !found {
		return Identity{Present: false}
	}
	out := Identity{
		Present:   true,
		Name:      entry.name,
		ParentPID: int64(entry.parentPID),
	}
	if s.api == nil || pid < 0 || pid > 4294967295 {
		out.Err = true
		return out
	}
	handle, ok := s.api.openProcess(uint32(pid), processQueryLimitedInformation)
	if !ok || handle == 0 {
		out.Err = true
		return out
	}
	defer s.api.closeHandle(handle)
	creation, ok := s.api.processTimes(handle)
	if !ok {
		out.Err = true
		return out
	}
	at, convertible := filetimeToTime(creation)
	if !convertible {
		out.Err = true
		return out
	}
	out.StartedAt = at
	out.StartedKnown = true
	if session, ok := s.api.processIDToSessionID(uint32(pid)); ok {
		out.SessionID = uint64(session)
		out.SessionKnown = true
	}
	return out
}

func (s *windowsSource) ParentOf(pid int64) (int64, bool) {
	entry, snapshotOK, found := s.findEntry(pid)
	if !snapshotOK || !found {
		return 0, false
	}
	return int64(entry.parentPID), true
}
