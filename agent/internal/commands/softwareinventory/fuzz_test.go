package softwareinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Fuzz seeds are also committed under testdata/fuzz.

func FuzzParseDpkgStatus(f *testing.F) {
	f.Add([]byte("Package: alpha\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n"))
	f.Add([]byte(""))
	f.Add([]byte("garbage\n\nPackage: x\nStatus: install ok installed\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		records, _, _, err := parseDpkgStatus(context.Background(), bytes.NewReader(data))
		if err != nil {
			t.Fatalf("parse err = %v", err)
		}
		if len(records) > maxLinuxItems {
			t.Fatalf("records above cap: %d", len(records))
		}
		for _, rec := range records {
			if rec.source != sourceDebian {
				t.Fatalf("record source = %q", rec.source)
			}
			switch rec.arch {
			case "", "x86", "x86_64", "arm64":
			default:
				t.Fatalf("arch emitted outside vocabulary: %q", rec.arch)
			}
		}
	})
}

func FuzzRegistryValueDecode(f *testing.F) {
	f.Add([]byte{0x61, 0x00, 0x62, 0x00, 0x00, 0x00})
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x00, 0x00, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, kind := range []uint32{regSZ, regExpandSZ, regDWord, 7, 0} {
			_, _ = decodeStringValue(kind, data)
			_, _ = decodeDwordValue(kind, data)
		}
	})
}

func FuzzParseInstallDate(f *testing.F) {
	f.Add("20261102")
	f.Add("")
	f.Add("2026-11-02")
	f.Fuzz(func(t *testing.T, text string) {
		at, ok := parseInstallDate(text)
		if !ok {
			return
		}
		if at.Hour() != 0 || at.Minute() != 0 || at.Second() != 0 || at.Location() != time.UTC {
			t.Fatalf("install date not midnight UTC: %v", at)
		}
		if len(at.Format(time.RFC3339)) != 20 {
			t.Fatalf("formatted install date = %q", at.Format(time.RFC3339))
		}
	})
}

func FuzzSoftwareParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"source":"debian","limit":5,"include_install_paths":true}`))
	f.Add([]byte(`{"cursor":null}`))
	f.Add([]byte(`{"source":"store"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if params, err := parseListParams(json.RawMessage(data)); err == nil {
			if params.limit < 1 || params.limit > 500 {
				t.Fatalf("limit out of bounds: %d", params.limit)
			}
			switch params.source {
			case sourceAll, sourceWindowsRegistry, sourceDebian, sourceRPM:
			default:
				t.Fatalf("source emitted outside vocabulary: %q", params.source)
			}
			if len([]rune(params.cursor)) > maxCursorChars {
				t.Fatalf("cursor above cap")
			}
		}
	})
}

func FuzzSoftwareCursor(f *testing.F) {
	binding := datacontract.CursorBinding{Command: catalogue.SoftwareInventoryCommandID, SchemaVersion: 1, FilterSHA256: "abc"}
	cand := candidate{item: Item{Name: "A", Source: sourceDebian}, tuple: [5]string{"a", "", "1", sourceDebian, ""}}
	encoded, err := encodeCursor(binding, []candidate{cand}, 0)
	if err != nil {
		f.Skip("cannot mint seed cursor")
	}
	f.Add(encoded)
	f.Add("")
	f.Add("hello")
	f.Fuzz(func(t *testing.T, data string) {
		cursor, err := decodeCursor(data, binding)
		if err != nil {
			return
		}
		if cursor.key != nil && cursor.hash != "" {
			t.Fatalf("cursor forms mixed: %+v", cursor)
		}
		if cursor.key != nil {
			switch cursor.key[3] {
			case sourceWindowsRegistry, sourceDebian, sourceRPM:
			default:
				t.Fatalf("cursor source outside vocabulary: %q", cursor.key[3])
			}
		}
	})
}
