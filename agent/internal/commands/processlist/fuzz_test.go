package processlist

import (
	"encoding/json"
	"strings"
	"testing"
)

// Fuzz seeds are also committed under testdata/fuzz.

func FuzzParseProcStat(f *testing.F) {
	f.Add([]byte("1234 (sshd) S 1 0 0 0 0 0 0 0 0 0 150 50 0 0 20 0 1 0 10000 0 0\n"))
	f.Add([]byte(""))
	f.Add([]byte("garbage"))
	f.Add([]byte("1 (a (b) c) R 0 0 0 0 0 0 0 0 0 0 1 2 0 0 0 0 0 0 3"))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := parseProcStat(data)
		if err != nil {
			return
		}
		if parsed.pid <= 0 {
			t.Fatalf("pid emitted out of range: %+v", parsed)
		}
		if linuxState(parsed.state) == "" {
			t.Fatal("empty state emitted")
		}
		_ = sanitiseText(parsed.name)
	})
}

func FuzzParseProcStatus(f *testing.F) {
	f.Add([]byte("VmSize:\t163840 kB\nVmRSS:\t12288 kB\nUid:\t0\t1000\t0\t0\n"))
	f.Add([]byte(""))
	f.Add([]byte("VmRSS:\tnonsense\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		status := parseProcStatus(data)
		if status.residentKnown {
			// Overflow is represented by the invalid path
			// in the backend, never a wrapped size; the
			// conversion itself must simply not panic.
			_, _ = kibToBytes(status.residentKiB)
		}
		if status.uidKnown && status.effectiveUID > uint64(maxInt64Value) {
			t.Fatalf("uid emitted out of range")
		}
	})
}

func FuzzParseCmdline(f *testing.F) {
	f.Add([]byte("/usr/sbin/sshd\x00-D\x00"))
	f.Add([]byte(""))
	f.Add([]byte("\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		line := parseCmdlineBody(data)
		if strings.Contains(line, "\x00") {
			t.Fatalf("NUL survived in command line %q", line)
		}
		_ = sanitiseText(line)
	})
}

func FuzzParsePasswd(f *testing.F) {
	f.Add([]byte("root:x:0:0:r:/r:/bin/sh\nalice:x:1000:1000::/h:/bin/bash\n"))
	f.Add([]byte(""))
	f.Add([]byte("::::\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		owners := parsePasswd(data)
		for uid, name := range owners {
			if name == "" || uid > uint64(maxInt64Value) {
				t.Fatalf("passwd emitted bad entry %d:%q", uid, name)
			}
		}
	})
}

func FuzzParseBtime(f *testing.F) {
	f.Add([]byte("cpu 1 2\nbtime 1798614900\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		value, ok := parseBtime(data)
		if ok && value > 253402300799 {
			t.Fatalf("btime emitted out of range: %d", value)
		}
	})
}

func FuzzWindowsBuffers(f *testing.F) {
	f.Add([]byte{1, 1, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0})
	f.Add([]byte{})
	vm := make([]byte, 64)
	vm[8] = 0x10
	f.Add(vm)
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = validSID(data)
		if value, ok := parseVirtualSize(data, uint32(len(data))); ok {
			_ = value
		}
		if length, _, _, ok := parseUnicodeStringHeader(data, uint32(len(data))); ok {
			if length%2 != 0 {
				t.Fatalf("odd length emitted")
			}
		}
		even := data
		if len(even)%2 == 1 {
			even = even[:len(even)-1]
		}
		_, _ = utf16BytesToString(even)
	})
}

func FuzzProcessParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"limit":5,"sort":"memory_desc","include_owner":true}`))
	f.Add([]byte(`{"cursor":null}`))
	f.Add([]byte(`{"limit":0}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if params, err := parseListParams(json.RawMessage(data)); err == nil {
			if params.limit < 1 || params.limit > 500 {
				t.Fatalf("limit out of bounds: %d", params.limit)
			}
			switch params.sort {
			case sortPID, sortMemoryDesc, sortCPUDesc:
			default:
				t.Fatalf("sort emitted outside vocabulary: %q", params.sort)
			}
			if len([]rune(params.cursor)) > maxCursorChars {
				t.Fatalf("cursor above cap")
			}
		}
	})
}
