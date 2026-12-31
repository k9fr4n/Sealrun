package updatespending

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// expectedGUIDBytes decodes a canonical GUID literal
// independently of makeGUID: strip dashes, hex-decode, and
// byte-swap the first three fields to little-endian wire
// order.
func expectedGUIDBytes(text string) [16]byte {
	clean := strings.ReplaceAll(text, "-", "")
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 16 {
		panic(err)
	}
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], binary.BigEndian.Uint32(raw[0:4]))
	binary.LittleEndian.PutUint16(out[4:6], binary.BigEndian.Uint16(raw[4:6]))
	binary.LittleEndian.PutUint16(out[6:8], binary.BigEndian.Uint16(raw[6:8]))
	copy(out[8:], raw[8:])
	return out
}

func guidWireBytes(g guid) [16]byte {
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], g.Data1)
	binary.LittleEndian.PutUint16(out[4:6], g.Data2)
	binary.LittleEndian.PutUint16(out[6:8], g.Data3)
	copy(out[8:], g.Data4[:])
	return out
}

func TestMakeGUIDExactBytes(t *testing.T) {
	cases := []struct {
		name string
		got  guid
		text string
	}{
		{"CLSID_UpdateSession", clsidUpdateSession, "4cb43d7f-7eee-4906-8698-60da1c38f2fe"},
		{"IID_IUpdateSession", iidUpdateSession, "816858a4-260d-4260-933a-2585f1abc76b"},
		{"synthetic", makeGUID("00112233-4455-6677-8899-aabbccddeeff"), "00112233-4455-6677-8899-aabbccddeeff"},
	}
	for _, tc := range cases {
		want := expectedGUIDBytes(tc.text)
		got := guidWireBytes(tc.got)
		if got != want {
			t.Errorf("%s wire bytes = %x, want %x", tc.name, got, want)
		}
	}
	// Spot-check the previously panicking Data4 tail:
	// Data4 is 86 98 60 da 1c 38 f2 fe.
	if clsidUpdateSession.Data4[6] != 0xf2 || clsidUpdateSession.Data4[7] != 0xfe {
		t.Errorf("CLSID Data4 tail = %x, want ..f2fe", clsidUpdateSession.Data4)
	}
}
