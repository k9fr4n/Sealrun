package datacontract

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func TestContractDataVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/data-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name     string        `json:"name"`
			Missing  []Unavailable `json:"missing"`
			Generate int           `json:"generate"`
			Data     Envelope      `json:"data"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		for i := range v.Generate {
			v.Missing = append(v.Missing, Unavailable{fmt.Sprintf("f%03d", i), ReasonTimeout})
		}
		got := NewEnvelope(1, time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC), v.Missing)
		if !reflect.DeepEqual(got, v.Data) {
			t.Errorf("%s: %+v", v.Name, got)
		}
	}
}

func TestContractPaginationVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/pagination-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Command       string   `json:"command"`
		SchemaVersion int      `json:"schema_version"`
		FilterSHA256  string   `json:"filter_sha256"`
		Limit         int      `json:"limit"`
		Items         []string `json:"items"`
		Vectors       []struct {
			Name       string   `json:"name"`
			Cursor     string   `json:"cursor"`
			Valid      bool     `json:"valid"`
			Returned   []string `json:"returned"`
			NextCursor *string  `json:"next_cursor"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	binding := CursorBinding{file.Command, file.SchemaVersion, file.FilterSHA256}
	identity := func(s string) string { return s }
	for _, v := range file.Vectors {
		got, page, err := Paginate(file.Items, file.Limit, v.Cursor, binding, identity, func(string) bool { return true })
		if !v.Valid {
			if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
				t.Errorf("%s: err = %v", v.Name, err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, v.Returned) || !reflect.DeepEqual(page.NextCursor, v.NextCursor) ||
			page.Returned != len(v.Returned) || page.Truncated != (v.NextCursor != nil) {
			t.Errorf("%s: %v %+v %v", v.Name, got, page, err)
		}
	}
	for _, limit := range []int{0, MaxLimit + 1} {
		if _, _, err := Paginate(file.Items, limit, "", binding, identity, nil); err == nil {
			t.Errorf("limit %d accepted", limit)
		}
	}
}
