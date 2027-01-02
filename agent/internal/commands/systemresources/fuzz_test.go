package systemresources

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Seeds are the in-code f.Add calls below, replayed by go test;
// a testdata/fuzz corpus is committed only where one exists
// (e.g. a minimised crash seed).

func FuzzResourcesParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"sample_window_ms":250}`))
	f.Add([]byte(`{"sample_window_ms":-1}`))
	f.Add([]byte(`{"sample_window_ms":1001}`))
	f.Add([]byte{0xff, 0xfe, '{', '}'})
	f.Add([]byte("{\"sample_window_ms\":1,\"x\":\"\x01\"}"))
	f.Add([]byte(`{"sample_window_ms":` + strings.Repeat("9", 40) + `}`))
	f.Add([]byte(`{"sample_window_ms":true`))
	f.Fuzz(func(t *testing.T, data []byte) {
		window, err := parseParams(json.RawMessage(data))
		if err != nil {
			return
		}
		if window < 0 || window > time.Duration(maxWindowMS)*time.Millisecond {
			t.Fatalf("window out of bounds: %v", window)
		}
	})
}
