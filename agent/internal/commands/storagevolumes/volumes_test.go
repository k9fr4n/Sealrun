package storagevolumes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type linuxFixture struct {
	Mountinfo string               `json:"mountinfo"`
	Removable map[string]string    `json:"removable"`
	Statfs    map[string][4]uint64 `json:"statfs"`
}

func (f linuxFixture) api(statted *[]string) linuxAPI {
	return linuxAPI{
		readMountinfo: func() ([]byte, error) { return []byte(f.Mountinfo), nil },
		readSys: func(path string) ([]byte, error) {
			device := strings.TrimSuffix(strings.TrimPrefix(path, sysDevBlockPath), "/removable")
			if value, ok := f.Removable[device]; ok {
				return []byte(value + "\n"), nil
			}
			return nil, errors.New("unreadable")
		},
		statfs: func(mountPoint string) capacity {
			if statted != nil {
				*statted = append(*statted, mountPoint)
			}
			s, ok := f.Statfs[mountPoint]
			if !ok {
				return capacity{reason: datacontract.ReasonSourceUnavailable}
			}
			return capacityOf(s[0], s[1], s[2], s[3])
		},
	}
}

func fixedCommand(platform string, enumerate enumerator) *Command {
	c := newCommand(platform, enumerate)
	c.now = func() time.Time { return time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC) }
	return c
}

func execute(t *testing.T, c *Command, params string) Data {
	t.Helper()
	data, err := c.Execute(context.Background(), json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	return data.(Data)
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../spec/contracts/volumes-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name   string          `json:"name"`
			Params json.RawMessage `json:"params"`
			Linux  linuxFixture    `json:"linux"`
			Data   map[string]any  `json:"data"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			c := fixedCommand("linux", linuxEnumerator(v.Linux.api(nil)))
			encoded, err := json.Marshal(execute(t, c, string(v.Params)))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(encoded, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, v.Data) {
				t.Errorf("data = %s\nwant %v", encoded, v.Data)
			}
		})
	}
}

func TestExcludedKindsAreNeverStatted(t *testing.T) {
	var statted []string
	f := linuxFixture{
		Mountinfo: "1 0 8:1 / / rw - ext4 d rw\n2 1 0:9 / /n rw - cifs s rw\n3 1 8:2 / /u rw - vfat d rw\n4 1 0:8 / /s rw - fuse.sshfs s rw\n",
		Removable: map[string]string{"8:1": "0", "8:2": "1"},
	}
	execute(t, fixedCommand("linux", linuxEnumerator(f.api(&statted))), `{}`)
	if !reflect.DeepEqual(statted, []string{"/"}) {
		t.Errorf("statted = %v", statted)
	}
}

func TestKinds(t *testing.T) {
	api := linuxFixture{Removable: map[string]string{"8:0/..": "1", "8:1": "0"}}.api(nil)
	for _, tc := range []struct{ device, filesystem, want string }{
		{"8:0", "ext4", kindRemovable}, // parent disk
		{"8:1", "ext4", kindLocal},
		{"8:1", "strangefs", kindUnknown},
		{"9:9", "ext4", kindUnknown},
		{"0:1", "tmpfs", kindLocal},
		{"0:2", "overlay", kindLocal},
		{"0:3", "ceph", kindNetwork},
	} {
		if got := api.kind(mount{device: tc.device, filesystem: tc.filesystem}); got != tc.want {
			t.Errorf("%s %s = %s, want %s", tc.device, tc.filesystem, got, tc.want)
		}
	}
}

func TestMountinfoHostile(t *testing.T) {
	content := "garbage\n1 0 8:1 / /a\\0 rw - ext4 d rw\n2 0 8:2 / /ok\\134dir rw - ext4 d rw,ro\n" +
		"3 0 8:3 / /bad\\377 rw - ext4 d rw\n4 0 8:4 / /c\\012d rw - ext4 d rw\n"
	f := linuxFixture{Mountinfo: content}
	got := execute(t, fixedCommand("linux", linuxEnumerator(f.api(nil))), `{"include_mount_paths":true}`)
	paths, nulls := []string{}, 0
	for _, v := range got.Volumes {
		if v.MountPoint == nil {
			nulls++
		} else {
			paths = append(paths, *v.MountPoint)
		}
	}
	if !reflect.DeepEqual(paths, []string{`/ok\dir`}) || nulls != 2 || !got.Partial {
		t.Errorf("paths = %q nulls = %d partial = %v", paths, nulls, got.Partial)
	}
}

func TestCapsAndSize(t *testing.T) {
	var lines strings.Builder
	f := linuxFixture{Statfs: map[string][4]uint64{}}
	for i := range 300 {
		path := fmt.Sprintf("/m%d", i)
		fmt.Fprintf(&lines, "%d 1 8:%d / %s rw - ext4 d rw\n", i+2, i, path)
		f.Statfs[path] = [4]uint64{4096, 100, 50, 50}
	}
	f.Mountinfo = lines.String()
	got := execute(t, fixedCommand("linux", linuxEnumerator(f.api(nil))), `{}`)
	if len(got.Volumes) != maxVolumes || !got.Partial {
		t.Fatalf("volumes = %d partial = %v", len(got.Volumes), got.Partial)
	}
	for i := 1; i < len(got.Volumes); i++ {
		if got.Volumes[i-1].ID >= got.Volumes[i].ID {
			t.Fatal("not sorted by volume_id")
		}
	}
	if !hasEntry(got, "volumes", datacontract.ReasonTruncated) {
		t.Errorf("unavailable = %v", got.Unavailable)
	}
	raw, err := json.Marshal(got)
	if err != nil || len(raw) > 65536 {
		t.Errorf("size = %d err = %v", len(raw), err)
	}
}

func hasEntry(d Data, field string, reason datacontract.Reason) bool {
	for _, u := range d.Unavailable {
		if u.Field == field && u.Reason == reason {
			return true
		}
	}
	return false
}

func TestOversizedMountinfo(t *testing.T) {
	line := "1 0 8:1 / / rw - ext4 d rw\n"
	_, partial := parseMountinfo([]byte(strings.Repeat(line, maxMountinfoLines+1)))
	if !reflect.DeepEqual(partial, []datacontract.Reason{datacontract.ReasonTruncated}) {
		t.Errorf("partial = %v", partial)
	}
}

func TestPrimarySourceFailure(t *testing.T) {
	linux := linuxEnumerator(linuxAPI{readMountinfo: func() ([]byte, error) { return nil, errors.New("no") }})
	windows := windowsEnumerator(windowsAPI{driveStrings: func() ([]uint16, bool) { return nil, false }})
	for _, enumerate := range []enumerator{linux, windows} {
		data, err := fixedCommand("x", enumerate).Execute(context.Background(), json.RawMessage(`{}`))
		if data != nil || rejection.CodeOf(err) != rejection.CodeExecutionFailed {
			t.Errorf("data = %v err = %v", data, err)
		}
	}
}

func TestParameters(t *testing.T) {
	c := fixedCommand("linux", nil)
	for _, raw := range []string{`{"path":"/"}`, `{"include_mount_paths":"yes"}`, `{} {}`, `[]`} {
		_, err := c.Execute(context.Background(), json.RawMessage(raw))
		if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
			t.Errorf("%s: err = %v", raw, err)
		}
	}
}

func TestStaleVolumeIsBounded(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	api := linuxFixture{Mountinfo: "1 0 0:9 / /n rw - nfs s rw\n"}.api(nil)
	var calls atomic.Int64
	api.statfs = func(string) capacity { calls.Add(1); <-release; return capacity{} }
	c := fixedCommand("linux", linuxEnumerator(api))
	c.calls = newBounded(20 * time.Millisecond)
	for range 2 {
		got := execute(t, c, `{"include_network_volumes":true}`)
		if len(got.Volumes) != 1 || got.Volumes[0].TotalBytes != nil ||
			!hasEntry(got, "volumes."+got.Volumes[0].ID+".total_bytes", datacontract.ReasonTimeout) {
			t.Fatalf("data = %+v", got)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("calls = %d, want the pending one only", got)
	}
}

func TestCapacityInvariants(t *testing.T) {
	for _, c := range []capacity{
		capacityOf(1, 10, 11, 5), capacityOf(1, 10, 5, 11), capacityOf(4096, math.MaxUint64/2, 0, 0),
	} {
		if c.reason != datacontract.ReasonInvalidSourceData {
			t.Errorf("capacity = %+v", c)
		}
	}
}

func windowsFixture(types map[string]uint32) windowsAPI {
	var list []uint16
	for _, root := range []string{`C:\`, `D:\`, `E:\`, `Z:\`, `\\evil`} {
		list = append(append(list, utf16.Encode([]rune(root))...), 0)
	}
	return windowsAPI{
		driveStrings: func() ([]uint16, bool) { return list, true },
		driveType:    func(root string) uint32 { return types[root] },
		information: func(root string) volumeInfo {
			if root == `D:\` {
				return volumeInfo{reason: datacontract.ReasonSourceUnavailable}
			}
			return volumeInfo{filesystem: "NTFS"}
		},
		volumeName: func(root string) (string, bool) { return `\\?\Volume{` + root + `}\`, root == `C:\` },
		diskSpace: func(root string) capacity {
			if root == `D:\` {
				return capacity{reason: datacontract.ReasonSourceUnavailable}
			}
			return capacityOf(1, 100, 60, 50)
		},
	}
}

func TestWindowsEnumeration(t *testing.T) {
	api := windowsFixture(map[string]uint32{`C:\`: driveFixed, `D:\`: driveCDROM, `E:\`: driveNoRootDir, `Z:\`: driveRemote})
	c := fixedCommand("windows", windowsEnumerator(api))

	local := execute(t, c, `{"include_mount_paths":true}`)
	if len(local.Volumes) != 1 || *local.Volumes[0].MountPoint != `C:\` || *local.Volumes[0].Filesystem != "ntfs" ||
		*local.Volumes[0].UsedBytes != 40 || *local.Volumes[0].FreeBytes != 50 ||
		local.Volumes[0].ID != volumeID("windows", `\\?\Volume{C:\}\`) ||
		!hasEntry(local, "volumes", datacontract.ReasonInvalidSourceData) {
		t.Fatalf("local = %+v", local)
	}

	all := execute(t, c, `{"include_network_volumes":true,"include_removable_volumes":true}`)
	kinds := map[string]int{}
	for _, v := range all.Volumes {
		kinds[v.Kind]++
		if v.Kind == kindRemovable && (v.TotalBytes != nil || v.Filesystem != nil || v.ReadOnly != nil ||
			!hasEntry(all, "volumes."+v.ID+".read_only", datacontract.ReasonSourceUnavailable)) {
			t.Errorf("empty drive = %+v", v)
		}
	}
	if !reflect.DeepEqual(kinds, map[string]int{kindLocal: 1, kindNetwork: 1, kindRemovable: 1}) {
		t.Errorf("kinds = %v", kinds)
	}
}

func TestHostEnumeration(t *testing.T) {
	got := execute(t, New(), `{}`)
	if len(got.Volumes) == 0 {
		t.Errorf("no local volume: %+v", got)
	}
}

func FuzzParseMountinfo(f *testing.F) {
	f.Add([]byte("20 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		mounts, _ := parseMountinfo(data)
		for _, m := range mounts {
			if !strings.HasPrefix(m.mountPoint, "/") {
				t.Errorf("mount point %q", m.mountPoint)
			}
		}
	})
}

func TestMountPathWithheldNeverLeaksCanary(t *testing.T) {
	f := linuxFixture{Mountinfo: "1 0 8:1 / /canary-mount-9f27 rw - ext4 d rw\n"}
	got := execute(t, fixedCommand("linux", linuxEnumerator(f.api(nil))), `{}`)
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "canary-mount-9f27") {
		t.Error("withheld mount path canary leaked into the serialised result")
	}
	for _, v := range got.Volumes {
		if v.MountPoint != nil {
			t.Errorf("mount_point populated while not requested: %+v", v)
		}
	}
}
