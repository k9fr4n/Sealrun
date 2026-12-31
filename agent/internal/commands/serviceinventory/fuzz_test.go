package serviceinventory

import (
	"encoding/json"
	"strings"
	"testing"
)

// Fuzz seeds are also committed under testdata/fuzz.

func FuzzParseDBusMessage(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add(listUnitsBody([]synthUnit{{name: "a.service", active: "active", sub: "running"}}))
	f.Add(encodeDBusMessage(dbusTypeMethodReturn, 1,
		[]dbusHeaderField{{Code: dbusFieldSignature, Sig: "g", Str: "a(ssssssouso)"}},
		listUnitsBody([]synthUnit{{name: "a.service", active: "active", sub: "running"}})))
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := parseDBusMessage(data)
		if err != nil {
			return
		}
		if len(msg.Body) > maxDBusMessageBytes {
			t.Fatalf("body above cap: %d", len(msg.Body))
		}
		_, _, _ = parseListUnitsBody(msg.Body, msg.Signature, 100)
		_, _, _ = parseListUnitFilesBody(msg.Body, msg.Signature, 100)
		_, _ = parseVariantString(msg.Body)
	})
}

func FuzzParseListUnitsBody(f *testing.F) {
	f.Add([]byte{})
	f.Add(listUnitsBody([]synthUnit{{name: "sshd.service", description: "d", load: "loaded", active: "active", sub: "running"}}))
	f.Add(listUnitsBody(nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		units, _, err := parseListUnitsBody(data, "a(ssssssouso)", 100)
		if err != nil {
			return
		}
		for _, unit := range units {
			if !strings.HasSuffix(unit.name, ".service") {
				t.Fatalf("non-service unit emitted: %q", unit.name)
			}
		}
	})
}

func FuzzParseSCMEnumBuffer(f *testing.F) {
	buffer, base, count := buildEnumBuffer([]synthEnumService{
		{name: "Spooler", display: "Print Spooler", status: winStatus{currentState: winServiceRunning}},
	})
	f.Add(buffer, uint64(base), count)
	f.Add([]byte{}, uint64(0), uint32(0))
	f.Fuzz(func(t *testing.T, data []byte, base uint64, count uint32) {
		entries, err := parseEnumBuffer(data, uintptr(base), count)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if strings.Contains(entry.name, "\x00") {
				t.Fatalf("name carries NUL: %q", entry.name)
			}
		}
	})
}

func FuzzServiceParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"state":"running","limit":5}`))
	f.Add([]byte(`{"service_name":"sshd"}`))
	f.Add([]byte(`{"service_name":"bad/name"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if params, err := parseListParams(json.RawMessage(data)); err == nil {
			if params.limit < 1 || params.limit > 500 {
				t.Fatalf("limit out of bounds: %d", params.limit)
			}
			switch params.state {
			case "all", "running", "stopped", "failed", "unknown":
			default:
				t.Fatalf("state emitted outside vocabulary: %q", params.state)
			}
			if len([]rune(params.cursor)) > maxCursorChars {
				t.Fatalf("cursor above cap")
			}
		}
		_, _ = parseStatusParams(json.RawMessage(data))
	})
}
