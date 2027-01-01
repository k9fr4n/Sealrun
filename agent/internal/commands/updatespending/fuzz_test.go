package updatespending

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Fuzz seeds are also committed under testdata/fuzz.

func FuzzParseDebianStream(f *testing.F) {
	f.Add([]byte("Package: alpha\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n"))
	f.Add([]byte(""))
	f.Add([]byte("garbage\n\nPackage: x\nVersion: 1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		count := 0
		_, _, err := parseDebianStream(context.Background(), bytes.NewReader(data), retainInstalledField, debLimits{maxTotalBytes: maxStatusBytes}, nil,
			func(para debParagraph) bool {
				count++
				return count <= 100000
			})
		if err != nil {
			t.Fatalf("parse err = %v", err)
		}
	})
}

func FuzzDebianCompare(f *testing.F) {
	f.Add("1:1.0~rc1-2", "1.0-1")
	f.Add("", "1.0")
	f.Add("1.0", "1.0-0")
	f.Fuzz(func(t *testing.T, a, b string) {
		cmp, ok := compareDebianVersion(a, b)
		if !ok {
			return
		}
		if cmp < -1 || cmp > 1 {
			t.Fatalf("compare out of range: %d", cmp)
		}
		rev, ok2 := compareDebianVersion(b, a)
		if !ok2 || rev != -cmp {
			t.Fatalf("antisymmetry broken: compare(%q,%q)=%d ok=%v reverse=%d ok=%v", a, b, cmp, ok, rev, ok2)
		}
		self, ok3 := compareDebianVersion(a, a)
		if !ok3 || self != 0 {
			t.Fatalf("self compare = %d ok=%v", self, ok3)
		}
	})
}

func FuzzOADate(f *testing.F) {
	f.Add(45000.5)
	f.Add(0.0)
	f.Fuzz(func(t *testing.T, days float64) {
		at, ok := oaDateToTime(days)
		if !ok {
			return
		}
		if math.IsNaN(days) || math.IsInf(days, 0) {
			t.Fatalf("date accepted from non-finite input")
		}
		if at.Year() < 1 || at.Year() > 9999 {
			t.Fatalf("date out of range: %v", at)
		}
	})
}

func FuzzFormatUpdateID(f *testing.F) {
	f.Add("{AAAAAAAA-1111-2222-3333-444444444444}", int32(3))
	f.Add("", int32(0))
	f.Fuzz(func(t *testing.T, guid string, revision int32) {
		id, ok := formatUpdateID(guid, revision)
		if !ok {
			return
		}
		if len(id) > 256 {
			t.Fatalf("id over cap: %q", id)
		}
		if id2, ok2 := formatUpdateID(id[:36], revision); !ok2 || id2 != id {
			t.Fatalf("format not idempotent: %q -> %q %v", id, id2, ok2)
		}
	})
}

func FuzzUpdatesParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"category":"security","limit":5,"include_titles":false}`))
	f.Add([]byte(`{"cursor":null}`))
	f.Add([]byte(`{"category":"store"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if params, err := parseListParams(json.RawMessage(data)); err == nil {
			if params.limit < 1 || params.limit > 500 {
				t.Fatalf("limit out of bounds: %d", params.limit)
			}
			switch params.category {
			case categoryAll, categorySecurity, categoryCritical, categoryOther:
			default:
				t.Fatalf("category outside vocabulary: %q", params.category)
			}
			if len([]rune(params.cursor)) > maxCursorChars {
				t.Fatalf("cursor above cap")
			}
		}
	})
}

func FuzzUpdatesCursor(f *testing.F) {
	binding := datacontract.CursorBinding{Command: catalogue.UpdatesPendingCommandID, SchemaVersion: 1, FilterSHA256: "abc"}
	cand := candidate{item: Item{UpdateID: "a:1", Source: sourceAPT}, tuple: [3]string{"security", "high", "a:1"}}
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
			t.Fatalf("cursor forms mixed")
		}
		if cursor.key != nil {
			switch cursor.key[0] {
			case categorySecurity, categoryCritical, categoryOther:
			default:
				t.Fatalf("cursor category outside vocabulary: %q", cursor.key[0])
			}
		}
	})
}
