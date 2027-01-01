// Linux enumeration from mountinfo and sysfs. Both are untrusted input.
package storagevolumes

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

const (
	mountinfoPath     = "/proc/self/mountinfo"
	sysDevBlockPath   = "/sys/dev/block/"
	maxMountinfoBytes = 1 << 20
	maxMountinfoLines = 4096
)

var errNoMounts = errors.New("mount table unavailable")

var pseudoFilesystems = map[string]bool{
	"proc": true, "sysfs": true, "devpts": true, "cgroup": true, "cgroup2": true,
	"securityfs": true, "debugfs": true, "tracefs": true, "mqueue": true,
	"hugetlbfs": true, "configfs": true, "fusectl": true, "pstore": true, "bpf": true,
	"autofs": true, "binfmt_misc": true, "ramfs": true, "devtmpfs": true,
	"efivarfs": true, "nsfs": true,
}

var networkFilesystems = map[string]bool{
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "afs": true,
	"ceph": true, "glusterfs": true, "fuse.sshfs": true,
}

// localFilesystems are local unless sysfs says removable. Any other
// type is of unknown kind.
var localFilesystems = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true,
	"vfat": true, "msdos": true, "exfat": true, "ntfs": true, "ntfs3": true,
	"fuseblk": true, "f2fs": true, "jfs": true, "reiserfs": true, "zfs": true,
	"bcachefs": true, "squashfs": true, "iso9660": true, "udf": true,
}

type mount struct {
	device, mountPoint, filesystem string
	readOnly                       bool
}

// unescapeOctal decodes the \ooo escapes of mountinfo.
func unescapeOctal(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out.WriteByte(s[i])
			continue
		}
		if i+4 > len(s) {
			return "", false
		}
		v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
		if err != nil {
			return "", false
		}
		out.WriteByte(byte(v))
		i += 3
	}
	return out.String(), true
}

func validDevice(s string) bool {
	major, minor, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	_, errMajor := strconv.ParseUint(major, 10, 32)
	_, errMinor := strconv.ParseUint(minor, 10, 32)
	return errMajor == nil && errMinor == nil
}

func hasOption(options, name string) bool {
	return slices.Contains(strings.Split(options, ","), name)
}

func parseMountLine(line string) (mount, bool) {
	head, tail, ok := strings.Cut(line, " - ")
	if !ok {
		return mount{}, false
	}
	fields, rest := strings.Fields(head), strings.Fields(tail)
	if len(fields) < 6 || len(rest) < 1 || !validDevice(fields[2]) {
		return mount{}, false
	}
	mountPoint, ok := unescapeOctal(fields[4])
	if !ok || !strings.HasPrefix(mountPoint, "/") || strings.IndexByte(mountPoint, 0) >= 0 {
		return mount{}, false
	}
	readOnly := hasOption(fields[5], "ro")
	if len(rest) >= 3 {
		readOnly = readOnly || hasOption(rest[2], "ro")
	}
	return mount{device: fields[2], mountPoint: mountPoint, filesystem: rest[0], readOnly: readOnly}, true
}

// parseMountinfo returns the visible mount of each mount point: a later
// line shadows an earlier one.
func parseMountinfo(data []byte) ([]mount, []datacontract.Reason) {
	var partial []datacontract.Reason
	if len(data) > maxMountinfoBytes {
		data = data[:bytes.LastIndexByte(data[:maxMountinfoBytes], '\n')+1]
		partial = append(partial, datacontract.ReasonTruncated)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) > maxMountinfoLines {
		lines = lines[:maxMountinfoLines]
		partial = append(partial, datacontract.ReasonTruncated)
	}
	visible := map[string]mount{}
	invalid := false
	for _, line := range lines {
		m, ok := parseMountLine(line)
		if !ok {
			invalid = true
			continue
		}
		visible[m.mountPoint] = m
	}
	if invalid {
		partial = append(partial, datacontract.ReasonInvalidSourceData)
	}
	mounts := make([]mount, 0, len(visible))
	for _, m := range visible {
		mounts = append(mounts, m)
	}
	slices.SortFunc(mounts, func(a, b mount) int { return cmp.Compare(a.mountPoint, b.mountPoint) })
	return mounts, partial
}

// linuxAPI is the native seam.
type linuxAPI struct {
	readMountinfo func() ([]byte, error)
	readSys       func(path string) ([]byte, error)
	statfs        func(mountPoint string) capacity
}

// kind classifies a mount without touching it. Network types are
// decided by name, before any call that could hang.
func (api linuxAPI) kind(m mount) string {
	switch {
	case networkFilesystems[m.filesystem]:
		return kindNetwork
	case m.filesystem == "tmpfs" || m.filesystem == "overlay":
		return kindLocal
	}
	// A partition has no removable flag: its parent disk does. The
	// path is concatenated so the kernel resolves "..".
	value, err := api.readSys(sysDevBlockPath + m.device + "/removable")
	if err != nil {
		value, err = api.readSys(sysDevBlockPath + m.device + "/../removable")
	}
	if err != nil {
		return kindUnknown
	}
	switch strings.TrimSpace(string(value)) {
	case "1":
		return kindRemovable
	case "0":
		if localFilesystems[m.filesystem] {
			return kindLocal
		}
	}
	return kindUnknown
}

func linuxEnumerator(api linuxAPI) enumerator {
	return func(ctx context.Context, opts options, calls *bounded) ([]found, []datacontract.Reason, error) {
		data, err := api.readMountinfo()
		if err != nil || len(data) == 0 {
			return nil, nil, errNoMounts
		}
		mounts, partial := parseMountinfo(data)
		seen := map[string]bool{}
		var out []found
		for _, m := range mounts {
			if pseudoFilesystems[m.filesystem] {
				continue
			}
			kind := api.kind(m)
			if !opts.includes(kind) {
				continue
			}
			c := calls.capacity(ctx, m.mountPoint, func() capacity { return api.statfs(m.mountPoint) })
			// Bind mounts: the mounts are sorted, so the smallest
			// mount point is kept.
			key := m.device + "\x00" + m.filesystem + "\x00" + string(c.reason) + strconv.FormatUint(c.total, 10)
			if seen[key] {
				continue
			}
			seen[key] = true
			v := found{
				identity:   m.device + "\x00" + m.filesystem + "\x00" + m.mountPoint,
				mountPoint: m.mountPoint,
				filesystem: m.filesystem,
				readOnly:   m.readOnly,
				kind:       kind,
				capacity:   c,
			}
			if !utf8.ValidString(m.filesystem) {
				v.filesystemReason = datacontract.ReasonInvalidSourceData
			}
			out = append(out, v)
		}
		return out, partial, nil
	}
}
