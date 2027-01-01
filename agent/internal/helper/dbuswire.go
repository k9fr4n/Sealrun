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
