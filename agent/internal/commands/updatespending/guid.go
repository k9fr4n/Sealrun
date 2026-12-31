package updatespending

// GUID values for the Windows Update Agent COM objects.
// This file is platform-neutral so the literals are
// exercised by unit tests on every CI system; a malformed
// literal here must never become a package-init panic on
// Windows.

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// makeGUID parses a canonical 8-4-4-4-12 hex GUID literal.
// Callers pass only the pinned literals below.
func makeGUID(text string) guid {
	var g guid
	hexVal := func(c byte) byte {
		switch {
		case c >= '0' && c <= '9':
			return c - '0'
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10
		}
		return 0
	}
	pairs := func(s string) byte { return hexVal(s[0])<<4 | hexVal(s[1]) }
	g.Data1 = uint32(pairs(text[0:2]))<<24 | uint32(pairs(text[2:4]))<<16 |
		uint32(pairs(text[4:6]))<<8 | uint32(pairs(text[6:8]))
	g.Data2 = uint16(pairs(text[9:11]))<<8 | uint16(pairs(text[11:13]))
	g.Data3 = uint16(pairs(text[14:16]))<<8 | uint16(pairs(text[16:18]))
	rest := text[19:]          // xxxx-xxxxxxxxxxxx (17 chars)
	rest = rest[:4] + rest[5:] // drop the dash at index 4
	for i := 0; i < 8; i++ {   // 16 hex chars = Data4
		g.Data4[i] = pairs(rest[2*i : 2*i+2])
	}
	return g
}

var (
	clsidUpdateSession = makeGUID("4cb43d7f-7eee-4906-8698-60da1c38f2fe")
	iidUpdateSession   = makeGUID("816858a4-260d-4260-933a-2585f1abc76b")
)
