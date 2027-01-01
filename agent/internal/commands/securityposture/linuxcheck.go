package securityposture

// The Linux backend logic: bounded parsers over the
// enumerated local evidence files behind a fakeable seam.
// Nothing here shells out, reads rule contents, or
// consults NSS/LDAP/SSSD: administrator counting covers
// the local account files only, and names are discarded
// inside the parsers after counting.

import (
	"context"
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Pinned evidence paths.
const (
	ufwConfPath       = "/etc/ufw/ufw.conf"
	procMountsPath    = "/proc/mounts"
	crypttabPath      = "/etc/crypttab"
	efivarsDir        = "/sys/firmware/efi"
	efivarsSecureBoot = "/sys/firmware/efi/efivars/SecureBoot-8BE4DF61-93CA-11D2-AA0D-00E098032B8C"
	tpmClassDir       = "/sys/class/tpm"
	passwdPath        = "/etc/passwd"
	groupPath         = "/etc/group"
	rebootMarkerVar   = "/var/run/reboot-required"
	rebootMarkerRun   = "/run/reboot-required"
)

// Byte caps for the bounded reads.
const (
	maxSmallFileBytes   = 256 << 10
	maxMountsBytes      = 256 << 10
	maxAccountsBytes    = 1 << 20
	maxAccountLineBytes = 8192
)

// linuxSource is the Linux evidence seam. Reads are
// bounded by the caller-supplied cap; stat-only probes
// never open content.
type linuxSource interface {
	// readCapped reads one whole file up to cap bytes.
	// More than cap bytes is an error the caller maps to
	// invalid evidence, never a grown allocation.
	readCapped(path string, capBytes int64) ([]byte, error)
	// statPath reports existence and readability class:
	// exists=false with readable=true means clean ENOENT.
	statPath(path string) (exists bool, readable bool)
	// listDir returns entry names of a directory.
	listDir(path string) ([]string, error)
}

type linuxBackend struct {
	source linuxSource
}

func (b *linuxBackend) List(ctx context.Context, _ context.Context, _ requestOptions) (backendResult, error) {
	if b.source == nil {
		return backendResult{}, errSourceFailed
	}
	var res backendResult
	for i := range res.checks {
		res.checks[i] = unknownCheck(datacontract.ReasonSourceUnavailable)
	}

	steps := []struct {
		firstCheck int
		run        func()
	}{
		{0, func() { res.checks[0] = b.firewallCheck() }},
		{1, func() {
			// No enumerated registration evidence source
			// exists for Linux antivirus products in this
			// issue: realtime is not applicable by the
			// pinned concept rule, antivirus is unknown.
			res.checks[1] = checkResult{state: stateNotApplicable, detail: "no_platform_concept"}
			res.checks[2] = checkResult{state: stateUnknown, reason: datacontract.ReasonNotSupported}
		}},
		{3, func() { res.checks[3] = b.encryptionCheck() }},
		{4, func() { res.checks[4] = b.secureBootCheck() }},
		{5, func() { res.checks[5] = b.tpmCheck() }},
		{6, func() { res.checks[6] = b.rebootCheck() }},
	}
	for _, step := range steps {
		if ctx.Err() != nil {
			res.timedOut = true
			res.adminReason = datacontract.ReasonTimeout
			for j := step.firstCheck; j < 7; j++ {
				res.checks[j] = unknownCheck(datacontract.ReasonTimeout)
			}
			return res, nil
		}
		step.run()
	}
	if ctx.Err() != nil {
		res.timedOut = true
		res.adminReason = datacontract.ReasonTimeout
		return res, nil
	}

	count, reason, ok := b.adminCount()
	if ok {
		res.adminCount = &count
	} else {
		res.adminReason = reason
	}
	return res, nil
}

var errOverCap = errors.New("evidence file over cap")

func sourceReasonFor(err error) datacontract.Reason {
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return datacontract.ReasonPermissionDenied
	}
	if errors.Is(err, os.ErrNotExist) {
		return datacontract.ReasonSourceUnavailable
	}
	return datacontract.ReasonSourceUnavailable
}

// --- firewall ---

// firewallCheck applies the precedence: ufw state file
// first (firewalld's runtime state has no enumerated file
// evidence — it is D-Bus only); with no remaining file
// evidence the check is simply unknown.
func (b *linuxBackend) firewallCheck() checkResult {
	data, err := b.source.readCapped(ufwConfPath, 64<<10)
	if err == nil {
		switch parseUfwEnabled(data) {
		case triYes:
			return checkResult{state: stateEnabled}
		case triNo:
			return checkResult{state: stateDisabled, detail: "framework_inactive"}
		}
		// Unparseable ufw state: fall through rather than
		// guess.
	} else if !errors.Is(err, os.ErrNotExist) {
		return unknownCheck(sourceReasonFor(err))
	}
	// No other enumerated framework state is readable
	// unprivileged: firewalld runtime state is D-Bus only,
	// and kernel module presence is not consulted (it
	// would prove a framework exists, not that it is
	// active), so no remaining file evidence can decide
	// the check.
	return unknownCheck(datacontract.ReasonSourceUnavailable)
}

type triState int

const (
	triUnknown triState = iota
	triYes
	triNo
)

// parseUfwEnabled reads ENABLED=yes/no from ufw.conf
// (bounded, last assignment wins as in shell-style files
// ufw itself writes exactly one).
func parseUfwEnabled(data []byte) triState {
	if len(data) == 0 {
		return triUnknown
	}
	result := triUnknown
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found || strings.TrimSpace(key) != "ENABLED" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "yes", "true", "1":
			result = triYes
		case "no", "false", "0":
			result = triNo
		default:
			result = triUnknown
		}
	}
	return result
}

// --- disk encryption ---

// encryptionCheck decides only the fully-stated chains:
// a plain partition root is disabled; a dm-crypt mapper
// root backed by a crypttab entry is enabled; every other
// chain (LVM, RAID, overlay, containers, unknown) is
// unknown rather than guessed.
func (b *linuxBackend) encryptionCheck() checkResult {
	mounts, err := b.source.readCapped(procMountsPath, maxMountsBytes)
	if err != nil {
		return unknownCheck(sourceReasonFor(err))
	}
	rootSource, ok := rootMountSource(mounts)
	if !ok {
		return unknownCheck(datacontract.ReasonInvalidSourceData)
	}
	if isPlainPartition(rootSource) {
		return checkResult{state: stateDisabled, detail: "protection_off"}
	}
	if strings.HasPrefix(rootSource, "/dev/mapper/") {
		mapper := strings.TrimPrefix(rootSource, "/dev/mapper/")
		crypttab, err := b.source.readCapped(crypttabPath, maxSmallFileBytes)
		if err != nil {
			return unknownCheck(sourceReasonFor(err))
		}
		if crypttabHasMapper(crypttab, mapper) {
			return checkResult{state: stateEnabled}
		}
		return unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	return unknownCheck(datacontract.ReasonSourceUnavailable)
}

// rootMountSource extracts the source device of the "/"
// mount from /proc/mounts content.
func rootMountSource(mounts []byte) (string, bool) {
	for _, line := range strings.Split(string(mounts), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "/" {
			return unescapeMountField(fields[0]), true
		}
	}
	return "", false
}

// unescapeMountField decodes /proc/mounts octal escapes.
func unescapeMountField(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, ok := parseOctal3(s[i+1 : i+4]); ok {
				b.WriteByte(v)
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseOctal3(s string) (byte, bool) {
	if len(s) != 3 {
		return 0, false
	}
	var v byte
	for i := 0; i < 3; i++ {
		if s[i] < '0' || s[i] > '7' {
			return 0, false
		}
		v = v*8 + (s[i] - '0')
	}
	return v, true
}

// isPlainPartition reports the common whole-partition
// device shapes for a directly mounted root filesystem.
func isPlainPartition(source string) bool {
	for _, prefix := range []string{"/dev/sd", "/dev/vd", "/dev/nvme", "/dev/mmcblk", "/dev/hd"} {
		if strings.HasPrefix(source, prefix) {
			return true
		}
	}
	return false
}

// crypttabHasMapper reports whether /etc/crypttab names
// the given mapper (first field of a non-comment entry).
func crypttabHasMapper(data []byte, mapper string) bool {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == mapper {
			return true
		}
	}
	return false
}

// --- Secure Boot ---

// decodeSecureBootVar validates an efivars SecureBoot
// variable body (4 attribute bytes + data) and returns
// the stated value byte.
func decodeSecureBootVar(data []byte) (byte, bool) {
	if len(data) < 5 {
		return 0, false
	}
	return data[4], true
}

func (b *linuxBackend) secureBootCheck() checkResult {
	data, err := b.source.readCapped(efivarsSecureBoot, 64)
	if err == nil {
		value, ok := decodeSecureBootVar(data)
		if !ok {
			return unknownCheck(datacontract.ReasonInvalidSourceData)
		}
		switch value {
		case 1:
			return checkResult{state: stateEnabled}
		case 0:
			return checkResult{state: stateDisabled}
		}
		return unknownCheck(datacontract.ReasonInvalidSourceData)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return unknownCheck(sourceReasonFor(err))
	}
	// No SecureBoot variable file. The enumerated legacy
	// evidence is the absence of the EFI firmware
	// interface itself; a present EFI directory without
	// the variable is undecidable from this evidence.
	if exists, readable := b.source.statPath(efivarsDir); !exists && readable {
		return checkResult{state: stateNotApplicable, detail: "legacy_bios"}
	} else if !readable {
		return unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	return unknownCheck(datacontract.ReasonSourceUnavailable)
}

// --- TPM ---

func (b *linuxBackend) tpmCheck() checkResult {
	names, err := b.source.listDir(tpmClassDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return checkResult{state: stateDisabled, detail: "not_present"}
		}
		return unknownCheck(sourceReasonFor(err))
	}
	var devices []string
	for _, name := range names {
		if strings.HasPrefix(name, "tpm") {
			devices = append(devices, name)
		}
	}
	if len(devices) == 0 {
		return checkResult{state: stateDisabled, detail: "not_present"}
	}
	var unreadableReason datacontract.Reason
	for _, device := range devices {
		versionPath := tpmClassDir + "/" + device + "/device/tpm_version"
		data, readErr := b.source.readCapped(versionPath, 64)
		if readErr == nil {
			switch strings.TrimSpace(string(data)) {
			case "1.2", "2.0":
				return checkResult{state: stateEnabled}
			}
			continue
		}
		if !errors.Is(readErr, os.ErrNotExist) && unreadableReason == "" {
			unreadableReason = sourceReasonFor(readErr)
		}
	}
	if unreadableReason != "" {
		return unknownCheck(unreadableReason)
	}
	return checkResult{state: stateDisabled, detail: "present_not_ready"}
}

// --- reboot ---

func (b *linuxBackend) rebootCheck() checkResult {
	readable := true
	for _, path := range []string{rebootMarkerVar, rebootMarkerRun} {
		exists, isReadable := b.source.statPath(path)
		if exists && isReadable {
			return checkResult{state: stateEnabled, detail: "reboot_required"}
		}
		if !isReadable {
			readable = false
		}
	}
	if !readable {
		return unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	return checkResult{state: stateDisabled}
}

// --- local administrator count ---

// adminCount counts distinct UID-0 accounts plus members
// of sudo/wheel from the two local files. Names are held
// only in local dedup sets and discarded on return; the
// count is the only value that leaves this function.
func (b *linuxBackend) adminCount() (int, datacontract.Reason, bool) {
	passwd, err := b.source.readCapped(passwdPath, maxAccountsBytes)
	if err != nil {
		if errors.Is(err, errOverCap) {
			return 0, datacontract.ReasonInvalidSourceData, false
		}
		return 0, sourceReasonFor(err), false
	}
	uid0, ok := countUID0(passwd)
	if !ok {
		return 0, datacontract.ReasonInvalidSourceData, false
	}
	group, err := b.source.readCapped(groupPath, maxAccountsBytes)
	if err != nil {
		if errors.Is(err, errOverCap) {
			return 0, datacontract.ReasonInvalidSourceData, false
		}
		return 0, sourceReasonFor(err), false
	}
	members, ok := adminGroupMembers(group)
	if !ok {
		return 0, datacontract.ReasonInvalidSourceData, false
	}
	names := map[string]struct{}{}
	for name := range uid0 {
		names[name] = struct{}{}
	}
	for name := range members {
		names[name] = struct{}{}
	}
	return len(names), "", true
}

// countUID0 parses /etc/passwd strictly (bounded lines);
// any malformed line invalidates the whole file.
func countUID0(data []byte) (map[string]struct{}, bool) {
	out := map[string]struct{}{}
	if len(data) > maxAccountsBytes {
		return nil, false
	}
	for _, line := range splitBoundedLines(data) {
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 || fields[0] == "" {
			return nil, false
		}
		uid, ok := parseDecimal(fields[2])
		if !ok {
			return nil, false
		}
		if uid == 0 {
			out[fields[0]] = struct{}{}
		}
	}
	return out, true
}

// adminGroupMembers returns the distinct member names of
// the sudo and wheel groups in /etc/group.
func adminGroupMembers(data []byte) (map[string]struct{}, bool) {
	out := map[string]struct{}{}
	if len(data) > maxAccountsBytes {
		return nil, false
	}
	for _, line := range splitBoundedLines(data) {
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 || fields[0] == "" {
			return nil, false
		}
		if _, ok := parseDecimal(fields[2]); !ok {
			return nil, false
		}
		if fields[0] != "sudo" && fields[0] != "wheel" {
			continue
		}
		for _, member := range strings.Split(fields[3], ",") {
			member = strings.TrimSpace(member)
			if member != "" {
				out[member] = struct{}{}
			}
		}
	}
	return out, true
}

func splitBoundedLines(data []byte) []string {
	// Lines longer than the account line cap invalidate
	// the file for the caller via a sentinel empty-ish
	// handling: we return the lines and let strict field
	// checks fail on oversized content; the file caps
	// already bound total size.
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		if len(line) > maxAccountLineBytes {
			return []string{"\x00oversized"}
		}
	}
	return lines
}

func parseDecimal(s string) (int64, bool) {
	if s == "" || len(s) > 18 {
		return 0, false
	}
	var value int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		value = value*10 + int64(s[i]-'0')
	}
	return value, true
}
