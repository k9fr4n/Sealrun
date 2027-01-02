// Minimal D-Bus wire codec (issue #41): just enough of the
// D-Bus message format for the helper's one systemd call
// sequence, standard library only, no D-Bus library. It
// encodes little-endian method calls with string/object-path
// arguments and decodes replies, errors and signals carrying
// string/object-path bodies and string variants (the pinned
// Properties.Get reply shape). The Linux transport
// (dbus_linux.go) owns the socket, authentication and message
// demultiplexing; the systemd backend logic
// (backend_systemd.go) owns the call sequence. This file has
// no build tag so the codec and backend sequence are tested
// against fakes on both CI operating systems.
package helper

import (
	"encoding/binary"
	"fmt"
)

// D-Bus message types.
const (
	dbusTypeMethodCall   = 1
	dbusTypeMethodReturn = 2
	dbusTypeError        = 3
	dbusTypeSignal       = 4
)

// Header field codes used by this client.
const (
	dbusFieldPath        = 1
	dbusFieldInterface   = 2
	dbusFieldMember      = 3
	dbusFieldErrorName   = 4
	dbusFieldReplySerial = 5
	dbusFieldDestination = 6
	dbusFieldSender      = 7
	dbusFieldSignature   = 8
)

// dbusHeaderField is one header field: a code plus a variant
// value of signature "o"/"s" (Str), "u" (U32) or "g"
// (signature text in Str).
type dbusHeaderField struct {
	Code byte
	Sig  string
	Str  string
	U32  uint32
}

// dbusMessage is one decoded D-Bus message.
type dbusMessage struct {
	Type        byte
	Serial      uint32
	ReplySerial uint32
	ErrorName   string
	Signature   string
	Path        string
	Interface   string
	Member      string
	Sender      string
	Destination string
	Body        []byte
}

func dbusAlign(offset, alignment int) int {
	if alignment == 1 {
		return offset
	}
	if rem := offset % alignment; rem != 0 {
		return offset + alignment - rem
	}
	return offset
}

func dbusPad(buf []byte, offset, alignment int) []byte {
	for len(buf) < dbusAlign(offset, alignment) {
		buf = append(buf, 0)
	}
	return buf
}

// encodeDBusStrings encodes string (or object-path) arguments
// in order, each 4-aligned: uint32 length, bytes, NUL.
func encodeDBusStrings(values ...string) []byte {
	var body []byte
	for _, value := range values {
		body = dbusPad(body, len(body), 4)
		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(value)))
		body = append(body, lenBuf[:]...)
		body = append(body, value...)
		body = append(body, 0)
	}
	return body
}

// encodeDBusBool encodes one D-Bus boolean argument
// (issue #70 logind Reboot): 4-aligned int32 0/1. The
// signature is the caller's "b".
func encodeDBusBool(value bool) []byte {
	var body []byte
	body = dbusPad(body, len(body), 4)
	var buf [4]byte
	if value {
		binary.LittleEndian.PutUint32(buf[:], 1)
	}
	body = append(body, buf[:]...)
	return body
}

// encodeDBusMessage builds one little-endian message.
func encodeDBusMessage(typ byte, serial uint32, fields []dbusHeaderField, body []byte) []byte {
	out := make([]byte, 0, 64+len(body))
	out = append(out, 'l', typ, 0, 1)
	out = append(out, 0, 0, 0, 0) // body length placeholder
	var serialBuf [4]byte
	binary.LittleEndian.PutUint32(serialBuf[:], serial)
	out = append(out, serialBuf[:]...)
	// Header-field array: uint32 length placeholder, then
	// 8-aligned {code, variant} structs.
	out = append(out, 0, 0, 0, 0)
	fieldsStart := len(out)
	for _, field := range fields {
		out = dbusPad(out, len(out), 8)
		out = append(out, field.Code)
		// Variant signature.
		out = append(out, byte(len(field.Sig)))
		out = append(out, field.Sig...)
		out = append(out, 0)
		switch field.Sig {
		case "o", "s":
			out = dbusPad(out, len(out), 4)
			var lenBuf [4]byte
			binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(field.Str)))
			out = append(out, lenBuf[:]...)
			out = append(out, field.Str...)
			out = append(out, 0)
		case "u":
			out = dbusPad(out, len(out), 4)
			var uBuf [4]byte
			binary.LittleEndian.PutUint32(uBuf[:], field.U32)
			out = append(out, uBuf[:]...)
		case "g":
			out = append(out, byte(len(field.Str)))
			out = append(out, field.Str...)
			out = append(out, 0)
		default:
			// Unsupported variant value type: encode nothing
			// beyond the signature (never happens for the
			// fields this client sends).
		}
	}
	fieldsLen := len(out) - fieldsStart
	binary.LittleEndian.PutUint32(out[12:16], uint32(fieldsLen))
	out = dbusPad(out, len(out), 8)
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(body)))
	out = append(out, body...)
	return out
}

// parseDBusMessage decodes exactly one complete message.
func parseDBusMessage(data []byte) (*dbusMessage, error) {
	if len(data) < 16 {
		return nil, fmt.Errorf("dbus: message too short")
	}
	if data[0] != 'l' {
		return nil, fmt.Errorf("dbus: unsupported byte order %q", data[0])
	}
	msg := &dbusMessage{Type: data[1], Serial: binary.LittleEndian.Uint32(data[8:12])}
	bodyLen := int(binary.LittleEndian.Uint32(data[4:8]))
	fieldsLen := int(binary.LittleEndian.Uint32(data[12:16]))
	fieldsEnd := 16 + fieldsLen
	if fieldsEnd > len(data) {
		return nil, fmt.Errorf("dbus: header fields exceed message")
	}
	offset := 16
	for offset < fieldsEnd {
		offset = dbusAlign(offset, 8)
		if offset >= fieldsEnd {
			break
		}
		code := data[offset]
		offset++
		// Variant signature.
		if offset >= fieldsEnd {
			return nil, fmt.Errorf("dbus: truncated variant signature")
		}
		sigLen := int(data[offset])
		offset++
		if offset+sigLen >= fieldsEnd {
			return nil, fmt.Errorf("dbus: truncated variant signature text")
		}
		sig := string(data[offset : offset+sigLen])
		offset += sigLen + 1
		var str string
		var u32 uint32
		switch sig {
		case "o", "s":
			offset = dbusAlign(offset, 4)
			if offset+4 > fieldsEnd {
				return nil, fmt.Errorf("dbus: truncated header string")
			}
			n := int(binary.LittleEndian.Uint32(data[offset:]))
			offset += 4
			if offset+n >= fieldsEnd {
				return nil, fmt.Errorf("dbus: truncated header string text")
			}
			str = string(data[offset : offset+n])
			offset += n + 1
		case "u":
			offset = dbusAlign(offset, 4)
			if offset+4 > fieldsEnd {
				return nil, fmt.Errorf("dbus: truncated header uint32")
			}
			u32 = binary.LittleEndian.Uint32(data[offset:])
			offset += 4
		case "g":
			if offset >= fieldsEnd {
				return nil, fmt.Errorf("dbus: truncated header signature")
			}
			n := int(data[offset])
			offset++
			if offset+n >= fieldsEnd {
				return nil, fmt.Errorf("dbus: truncated header signature text")
			}
			str = string(data[offset : offset+n])
			offset += n + 1
		default:
			return nil, fmt.Errorf("dbus: unsupported header variant %q", sig)
		}
		switch code {
		case dbusFieldPath:
			msg.Path = str
		case dbusFieldInterface:
			msg.Interface = str
		case dbusFieldMember:
			msg.Member = str
		case dbusFieldErrorName:
			msg.ErrorName = str
		case dbusFieldReplySerial:
			msg.ReplySerial = u32
		case dbusFieldDestination:
			msg.Destination = str
		case dbusFieldSender:
			msg.Sender = str
		case dbusFieldSignature:
			msg.Signature = str
		}
	}
	bodyStart := dbusAlign(fieldsEnd, 8)
	if bodyStart+bodyLen > len(data) {
		return nil, fmt.Errorf("dbus: body exceeds message")
	}
	msg.Body = append([]byte(nil), data[bodyStart:bodyStart+bodyLen]...)
	return msg, nil
}

// parseDBusStrings decodes count sequential string/object-path
// values from a message body. The body starts 8-aligned, so
// 4-alignment within the body matches wire alignment.
func parseDBusStrings(body []byte, count int) ([]string, error) {
	values := make([]string, 0, count)
	offset := 0
	for i := 0; i < count; i++ {
		offset = dbusAlign(offset, 4)
		if offset+4 > len(body) {
			return nil, fmt.Errorf("dbus: truncated body string")
		}
		n := int(binary.LittleEndian.Uint32(body[offset:]))
		offset += 4
		if offset+n >= len(body) {
			return nil, fmt.Errorf("dbus: truncated body string text")
		}
		values = append(values, string(body[offset:offset+n]))
		offset += n + 1
	}
	return values, nil
}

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

// parseDBusVariantString decodes a body holding one variant
// whose value is a string (the Properties.Get reply shape):
// signature, then the 4-aligned string.
func parseDBusVariantString(body []byte) (string, error) {
	if len(body) < 1 {
		return "", fmt.Errorf("dbus: truncated variant")
	}
	sigLen := int(body[0])
	offset := 1
	if offset+sigLen >= len(body) {
		return "", fmt.Errorf("dbus: truncated variant signature")
	}
	sig := string(body[offset : offset+sigLen])
	offset += sigLen + 1
	if sig != "s" && sig != "o" {
		return "", fmt.Errorf("dbus: variant is not a string: %q", sig)
	}
	// The variant value is aligned to its type's alignment
	// from the start of the body (the body itself starts
	// 8-aligned in the message).
	offset = dbusAlign(offset, 4)
	values, err := parseDBusStrings(body[offset:], 1)
	if err != nil {
		return "", err
	}
	return values[0], nil
}
