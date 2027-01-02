package storagevolumes

import (
	"encoding/json"
	"strings"
	"testing"
)

// Seeds are the in-code f.Add calls below, replayed by go test;
// a testdata/fuzz corpus is committed only where one exists
// (e.g. a minimised crash seed).

func FuzzVolumesParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"include_mount_paths":true,"include_network_volumes":false,"include_removable_volumes":true}`))
	f.Add([]byte(`{"include_mount_paths":"yes"}`))
	f.Add([]byte{0xff, 0xfe, '{', '}'})
	f.Add([]byte("{\"include_network_volumes\":true,\"x\":\"\x01\"}"))
	f.Add([]byte(`{"include_mount_paths":true`))
	f.Add([]byte(`{"pad":"` + strings.Repeat("x", 70000) + `"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		opts, err := parseParams(json.RawMessage(data))
		if err != nil {
			return
		}
		again, err := parseParams(json.RawMessage(data))
		if err != nil || again != opts {
			t.Fatalf("parse not deterministic: %+v vs %+v err=%v", opts, again, err)
		}
	})
}
