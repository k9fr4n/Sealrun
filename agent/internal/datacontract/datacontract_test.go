package datacontract

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func TestEnvelope(t *testing.T) {
	at := time.Date(2026, 12, 30, 9, 0, 0, 999, time.UTC)
	raw, _ := json.Marshal(NewEnvelope(1, at, nil))
	want := `{"schema_version":1,"collected_at":"2026-12-30T09:00:00Z","partial":false,"unavailable":[]}`
	if string(raw) != want {
		t.Errorf("complete = %s", raw)
	}
	e := NewEnvelope(1, at, []Unavailable{{"b", ReasonTimeout}, {"a", ReasonNotFound}, {"b", ReasonTimeout}})
	if !e.Partial || len(e.Unavailable) != 2 || e.Unavailable[0].Field != "a" {
		t.Errorf("partial = %+v", e)
	}
	many := make([]Unavailable, 257)
	for i := range many {
		many[i] = Unavailable{fmt.Sprintf("f%03d", i), ReasonTimeout}
	}
	e = NewEnvelope(1, at, many)
	if !e.Partial || len(e.Unavailable) != 1 || e.Unavailable[0] != (Unavailable{"unavailable", ReasonTruncated}) {
		t.Errorf("truncated = %+v", e)
	}
}

var binding = CursorBinding{Command: "test.list", SchemaVersion: 1, FilterSHA256: strings.Repeat("a", 64)}

func anyKey(string) bool { return true }

func TestCursor(t *testing.T) {
	encoded, err := EncodeCursor(binding, "item-7")
	if err != nil {
		t.Fatal(err)
	}
	if key, err := DecodeCursor(encoded, binding, anyKey); err != nil || key != "item-7" {
		t.Fatalf("decode = %q, %v", key, err)
	}
	other := func(mutate func(*CursorBinding)) string {
		b := binding
		mutate(&b)
		s, err := EncodeCursor(b, "item-7")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for name, value := range map[string]string{
		"command":       other(func(b *CursorBinding) { b.Command = "test.other" }),
		"schema":        other(func(b *CursorBinding) { b.SchemaVersion = 2 }),
		"filters":       other(func(b *CursorBinding) { b.FilterSHA256 = strings.Repeat("b", 64) }),
		"bad base64":    "!!!",
		"padding":       encoded + "=",
		"newline":       encoded + "\n",
		"oversized":     strings.Repeat("A", 513),
		"unknown field": base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"x":1}`)),
		"empty":         "",
	} {
		if _, err := DecodeCursor(value, binding, anyKey); rejection.CodeOf(err) != rejection.CodeParametersInvalid {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := DecodeCursor(encoded, binding, func(string) bool { return false }); err == nil {
		t.Error("malformed last_key accepted")
	}
}

func TestFilterDigestIgnoresPaging(t *testing.T) {
	a, _ := FilterSHA256(json.RawMessage(`{"state":"x","limit":5}`))
	b, _ := FilterSHA256(json.RawMessage(`{"limit":50,"cursor":"abc","state":"x"}`))
	c, _ := FilterSHA256(json.RawMessage(`{"state":"y"}`))
	if a == "" || a != b || a == c {
		t.Errorf("digests = %q %q %q", a, b, c)
	}
}

func FuzzDecodeCursor(f *testing.F) {
	seed, _ := EncodeCursor(binding, "item-7")
	f.Add(seed)
	f.Add("")
	f.Add("e30")
	f.Fuzz(func(t *testing.T, value string) {
		key, err := DecodeCursor(value, binding, anyKey)
		if err == nil {
			if again, err := EncodeCursor(binding, key); err != nil || again != value {
				t.Fatalf("accepted non canonical cursor %q", value)
			}
		}
	})
}
