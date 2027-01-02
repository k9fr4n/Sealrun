package updatesinstall

import (
	"encoding/binary"
	"testing"
)

// Seeds are the in-code f.Add calls below, replayed by go test;
// a testdata/fuzz corpus is committed only where one exists
// (e.g. a minimised crash seed).

func FuzzDecodeProbeStringArray(f *testing.F) {
	var empty [4]byte
	f.Add(empty[:])
	one := make([]byte, 4+4+3+1)
	binary.LittleEndian.PutUint32(one[0:4], uint32(len(one)-4))
	binary.LittleEndian.PutUint32(one[4:8], 2)
	copy(one[8:], "ab")
	f.Add(one)
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{1, 0, 0, 0, 5, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := decodeProbeStringArray(data)
		if err != nil {
			return
		}
		if len(out) > probeMaxNames {
			t.Fatalf("names above cap: %d", len(out))
		}
	})
}
