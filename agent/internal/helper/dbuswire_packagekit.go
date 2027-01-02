//go:build linux

package helper

// The PackageKit-specific D-Bus wire helpers (issue
// #72): uint64/string-array/empty-dict encoders and the
// bounded Packages/Finished/ErrorCode/StatusChanged/
// RequireRestart signal decoders for the Linux updates
// driver. Moved out of dbuswire.go behind the linux
// build tag (CI correction attempt 2) because only the
// Linux driver consumes them; the shared codec stays in
// dbuswire.go.

import (
	"encoding/binary"
	"fmt"
)

// encodeDBusUint64 encodes one unsigned 64-bit argument
// ("t", issue #72 PackageKit bitfields): 8 bytes
// little-endian. Callers place it at an 8-aligned offset
// (the body start is 8-aligned in the message, and the
// bitfield is the first argument).
func encodeDBusUint64(value uint64) []byte {
	var body []byte
	body = dbusPad(body, len(body), 8)
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], value)
	body = append(body, buf[:]...)
	return body
}

// encodeDBusStringArray encodes one string-array argument
// ("as", issue #72): the array byte length, then each
// string 4-aligned. The array starts at a 4-aligned
// offset (after an 8-byte bitfield it is 8-aligned).
func encodeDBusStringArray(values []string) []byte {
	var elems []byte
	for _, value := range values {
		elems = dbusPad(elems, len(elems), 4)
		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(value)))
		elems = append(elems, lenBuf[:]...)
		elems = append(elems, value...)
		elems = append(elems, 0)
	}
	var body []byte
	body = dbusPad(body, len(body), 4)
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(elems)))
	body = append(body, lenBuf[:]...)
	body = append(body, elems...)
	return body
}

// encodeDBusEmptyDict encodes an empty string-keyed
// variant dictionary argument ("a{sv}", issue #72
// transaction hints): a zero array length at the
// 8-aligned body start.
func encodeDBusEmptyDict() []byte {
	return []byte{0, 0, 0, 0}
}

// dbusPackage is one decoded PackageKit Packages-signal
// entry (issue #72): the package identifier and the
// info/severity enumerations when stated.
type dbusPackage struct {
	ID          string
	Info        uint32
	Severity    uint32
	HasSeverity bool
}

const (
	maxDBusPackages     = 5000
	maxDBusDictEntries  = 64
	maxDBusStringBytes  = 65536
	maxDBusVariantDepth = 8
)

// parseDBusPackages decodes one Packages signal body
// ("a(sa{sv})", issue #72) with hard bounds: counts and
// every length are checked against the body before any
// allocation proportional to them. Offsets are relative
// to the body start, which is 8-aligned in the message.
func parseDBusPackages(body []byte) ([]dbusPackage, error) {
	offset := 0
	offset = dbusAlign(offset, 8)
	if offset+4 > len(body) {
		return nil, fmt.Errorf("dbus: truncated packages array")
	}
	arrayLen := int(binary.LittleEndian.Uint32(body[offset:]))
	offset += 4
	if arrayLen < 0 || offset+arrayLen > len(body) {
		return nil, fmt.Errorf("dbus: packages array exceeds body")
	}
	end := offset + arrayLen
	var out []dbusPackage
	for offset < end {
		offset = dbusAlign(offset, 8)
		if offset >= end {
			break
		}
		pkgID, next, err := parseDBusStringAt(body, offset, end)
		if err != nil {
			return nil, err
		}
		offset = next
		pkg := dbusPackage{ID: pkgID}
		offset = dbusAlign(offset, 8)
		if offset+4 > end {
			return nil, fmt.Errorf("dbus: truncated package dict")
		}
		dictLen := int(binary.LittleEndian.Uint32(body[offset:]))
		offset += 4
		if dictLen < 0 || offset+dictLen > end {
			return nil, fmt.Errorf("dbus: package dict exceeds bounds")
		}
		dictEnd := offset + dictLen
		entries := 0
		for offset < dictEnd {
			offset = dbusAlign(offset, 8)
			if offset >= dictEnd {
				break
			}
			key, next, err := parseDBusStringAt(body, offset, dictEnd)
			if err != nil {
				return nil, err
			}
			offset = next
			value, next, err := parseDBusVariantAt(body, offset, dictEnd, 0)
			if err != nil {
				return nil, err
			}
			offset = next
			entries++
			if entries > maxDBusDictEntries {
				return nil, fmt.Errorf("dbus: package dict too large")
			}
			if u, isU := value.(uint32); isU {
				switch key {
				case "info":
					pkg.Info = u
				case "severity":
					pkg.Severity = u
					pkg.HasSeverity = true
				}
			}
		}
		offset = dictEnd
		out = append(out, pkg)
		if len(out) > maxDBusPackages {
			return nil, fmt.Errorf("dbus: too many packages")
		}
	}
	if offset > end {
		return nil, fmt.Errorf("dbus: packages overran array")
	}
	return out, nil
}

func parseDBusStringAt(body []byte, offset, end int) (string, int, error) {
	offset = dbusAlign(offset, 4)
	if offset+4 > end {
		return "", 0, fmt.Errorf("dbus: truncated string")
	}
	n := int(binary.LittleEndian.Uint32(body[offset:]))
	offset += 4
	if n < 0 || n > maxDBusStringBytes || offset+n+1 > end {
		return "", 0, fmt.Errorf("dbus: string exceeds bounds")
	}
	return string(body[offset : offset+n]), offset + n + 1, nil
}

// parseDBusVariantAt decodes one variant at offset,
// returning the uint32 value for "u" variants, the string
// for "s"/"o"/"g" variants, the bool for "b", and nil for
// other supported scalars (skipped by size). Unknown
// signatures and nesting beyond the bound reject.
func parseDBusVariantAt(body []byte, offset, end, depth int) (any, int, error) {
	if depth > maxDBusVariantDepth {
		return nil, 0, fmt.Errorf("dbus: variant nesting too deep")
	}
	if offset+1 > end {
		return nil, 0, fmt.Errorf("dbus: truncated variant signature")
	}
	sigLen := int(body[offset])
	offset++
	if sigLen == 0 || offset+sigLen >= end {
		return nil, 0, fmt.Errorf("dbus: truncated variant signature text")
	}
	sig := string(body[offset : offset+sigLen])
	offset += sigLen + 1
	switch sig {
	case "u", "i":
		offset = dbusAlign(offset, 4)
		if offset+4 > end {
			return nil, 0, fmt.Errorf("dbus: truncated variant uint32")
		}
		v := binary.LittleEndian.Uint32(body[offset:])
		if sig == "u" {
			return v, offset + 4, nil
		}
		return nil, offset + 4, nil
	case "b":
		offset = dbusAlign(offset, 4)
		if offset+4 > end {
			return nil, 0, fmt.Errorf("dbus: truncated variant bool")
		}
		return binary.LittleEndian.Uint32(body[offset:]) != 0, offset + 4, nil
	case "t", "d":
		offset = dbusAlign(offset, 8)
		if offset+8 > end {
			return nil, 0, fmt.Errorf("dbus: truncated variant uint64")
		}
		return nil, offset + 8, nil
	case "y":
		if offset+1 > end {
			return nil, 0, fmt.Errorf("dbus: truncated variant byte")
		}
		return nil, offset + 1, nil
	case "s", "o":
		text, next, err := parseDBusStringAt(body, offset, end)
		if err != nil {
			return nil, 0, err
		}
		return text, next, nil
	case "g":
		if offset+1 > end {
			return nil, 0, fmt.Errorf("dbus: truncated variant signature value")
		}
		n := int(body[offset])
		offset++
		if n < 0 || offset+n >= end {
			return nil, 0, fmt.Errorf("dbus: truncated variant signature text")
		}
		text := string(body[offset : offset+n])
		return text, offset + n + 1, nil
	default:
		return nil, 0, fmt.Errorf("dbus: unsupported variant signature %q", sig)
	}
}

// parseDBusFinished decodes a Finished signal body
// ("uu": exit code, runtime), issue #72.
func parseDBusFinished(body []byte) (exitCode, runtimeSeconds uint32, ok bool) {
	if len(body) < 8 {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(body[0:4]), binary.LittleEndian.Uint32(body[4:8]), true
}

// parseDBusErrorCode decodes an ErrorCode signal body
// ("us": code, details), issue #72.
func parseDBusErrorCode(body []byte) (code uint32, details string, ok bool) {
	if len(body) < 4 {
		return 0, "", false
	}
	code = binary.LittleEndian.Uint32(body[0:4])
	text, _, err := parseDBusStringAt(body, 4, len(body))
	if err != nil {
		return code, "", false
	}
	return code, text, true
}

// parseDBusStatusChanged decodes a StatusChanged signal
// body ("u": status), issue #72.
func parseDBusStatusChanged(body []byte) (uint32, bool) {
	if len(body) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(body[0:4]), true
}

// parseDBusRequireRestart decodes a RequireRestart
// signal body ("is": restart enum, package_id), issue
// #72 iteration 3. Restart enum: UNKNOWN=0, NONE=1,
// APPLICATION=2, SESSION=3, SYSTEM=4.
func parseDBusRequireRestart(body []byte) (restart uint32, packageID string, ok bool) {
	if len(body) < 4 {
		return 0, "", false
	}
	restart = binary.LittleEndian.Uint32(body[0:4])
	text, _, err := parseDBusStringAt(body, 4, len(body))
	if err != nil {
		return 0, "", false
	}
	return restart, text, true
}
