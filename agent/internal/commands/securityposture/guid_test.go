package securityposture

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
		{"CLSID_NetFwPolicy2", clsidNetFwPolicy2, "e2b3c97f-6ae1-41ac-817a-f6f92166d7dd"},
		{"IID_INetFwPolicy2", iidNetFwPolicy2, "98325047-c671-4174-8d81-defcd3f03186"},
		{"CLSID_WSCProductList", clsidWSCProductList, "17072f7b-9abe-4a74-a261-1eb76b55107a"},
		{"IID_IWSCProductList", iidIWSCProductList, "722a338c-6e8e-4e72-ac27-1417fb0c81c2"},
		{"synthetic", makeGUID("00112233-4455-6677-8899-aabbccddeeff"), "00112233-4455-6677-8899-aabbccddeeff"},
	}
	for _, tc := range cases {
		want := expectedGUIDBytes(tc.text)
		got := guidWireBytes(tc.got)
		if got != want {
			t.Errorf("%s wire bytes = %x, want %x", tc.name, got, want)
		}
	}
	// Spot-check the previously risky Data4 tail of the
	// firewall policy CLSID (…f92166d7dd).
	if clsidNetFwPolicy2.Data4[6] != 0xd7 || clsidNetFwPolicy2.Data4[7] != 0xdd {
		t.Errorf("CLSID_Data4 tail = %x, want ..d7dd", clsidNetFwPolicy2.Data4)
	}

}
