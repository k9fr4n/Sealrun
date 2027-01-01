package sessionlist

import (
	"encoding/json"
	"testing"
)

// Fuzz seeds are also committed under testdata/fuzz.

func FuzzParseLogindSession(f *testing.F) {
	f.Add([]byte("UID=1000\nSTATE=active\nTYPE=tty\nCLASS=user\nSEAT=seat0\nREMOTE=0\nACTIVE=1\nREALTIME=1798614000000000\n"))
	f.Add([]byte(""))
	f.Add([]byte("STATE=active\nSTATE=active\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, ok := parseLogindSession("c1", data, true)
		if !ok {
			return
		}
		switch rec.kind {
		case "console", "remote", "local", "unknown":
		default:
			t.Fatalf("kind outside vocabulary: %q", rec.kind)
		}
		switch rec.state {
		case "active", "locked", "disconnected", "unknown":
		default:
			t.Fatalf("state outside vocabulary: %q", rec.state)
		}
		if rec.identityKnown {
			t.Fatalf("identity resolved inside parser (must stay for passwd): %+v", rec)
		}
	})
}

func FuzzParseUtmp(f *testing.F) {
	rec := make([]byte, utmpRecordBytes)
	rec[0] = 7
	copy(rec[8:40], "tty1")
	copy(rec[40:44], "1")
	f.Add(rec)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		records, _ := parseUtmp(data, true)
		for _, rec := range records {
			if rec.identityKnown {
				t.Fatalf("utmp identity resolved: %+v", rec)
			}
			if rec.idValid && (rec.id == "" || len(rec.id) > maxSessionIDBytes) {
				t.Fatalf("utmp id out of bounds: %q", rec.id)
			}
		}
	})
}

func FuzzSessionParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"include_identity":true}`))
	f.Add([]byte(`{"include_identity":"yes"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseListParams(json.RawMessage(data))
	})
}
