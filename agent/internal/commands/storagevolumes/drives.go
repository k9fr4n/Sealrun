// Windows enumeration of drive roots, apart from the native calls.
package storagevolumes

import (
	"context"
	"errors"
	"unicode/utf16"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// GetDriveTypeW results.
const (
	driveUnknown = iota
	driveNoRootDir
	driveRemovable
	driveFixed
	driveRemote
	driveCDROM
	driveRAMDisk
)

var errNoDrives = errors.New("drive list unavailable")

type volumeInfo struct {
	filesystem string
	readOnly   bool
	reason     datacontract.Reason
}

// windowsAPI is the native seam.
type windowsAPI struct {
	driveStrings func() ([]uint16, bool)
	driveType    func(root string) uint32
	information  func(root string) volumeInfo
	volumeName   func(root string) (string, bool)
	diskSpace    func(root string) capacity
}

func isDriveRoot(s string) bool {
	return len(s) == 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1:] == `:\`
}

// driveRoots splits the NUL-separated list, rejecting anything that is
// not a drive root.
func driveRoots(buffer []uint16) (roots []string, invalid bool) {
	start := 0
	for i, unit := range buffer {
		if unit != 0 {
			continue
		}
		if i > start {
			if root := string(utf16.Decode(buffer[start:i])); isDriveRoot(root) {
				roots = append(roots, root)
			} else {
				invalid = true
			}
		}
		start = i + 1
	}
	return roots, invalid || start < len(buffer)
}

func driveKind(driveType uint32) string {
	switch driveType {
	case driveFixed, driveRAMDisk:
		return kindLocal
	case driveRemote:
		return kindNetwork
	case driveRemovable, driveCDROM:
		return kindRemovable
	}
	return kindUnknown
}

func windowsEnumerator(api windowsAPI) enumerator {
	return func(ctx context.Context, opts options, calls *bounded) ([]found, []datacontract.Reason, error) {
		buffer, ok := api.driveStrings()
		if !ok {
			return nil, nil, errNoDrives
		}
		roots, invalid := driveRoots(buffer)
		var partial []datacontract.Reason
		if invalid {
			partial = append(partial, datacontract.ReasonInvalidSourceData)
		}
		var out []found
		for _, root := range roots {
			driveType := api.driveType(root)
			kind := driveKind(driveType)
			if driveType == driveNoRootDir || !opts.includes(kind) {
				continue
			}
			// Every call on the volume may block, so they share one
			// bounded run; its values are read only when it finished.
			done := make(chan found, 1)
			c := calls.capacity(ctx, root, func() capacity {
				info := api.information(root)
				v := found{filesystem: info.filesystem, filesystemReason: info.reason,
					readOnly: info.readOnly, readOnlyReason: info.reason}
				if name, ok := api.volumeName(root); ok {
					v.identity = name
				}
				space := api.diskSpace(root)
				done <- v
				return space
			})
			v := found{filesystemReason: c.reason, readOnlyReason: c.reason}
			select {
			case v = <-done:
			default:
				if v.filesystemReason == "" {
					v.filesystemReason, v.readOnlyReason = datacontract.ReasonSourceUnavailable, datacontract.ReasonSourceUnavailable
				}
			}
			if v.identity == "" {
				v.identity = root + "\x00" + v.filesystem
			}
			v.mountPoint, v.kind, v.capacity = root, kind, c
			out = append(out, v)
		}
		return out, partial, nil
	}
}
