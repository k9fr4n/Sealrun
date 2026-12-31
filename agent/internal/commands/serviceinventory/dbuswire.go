package serviceinventory

// A bounded standard-library D-Bus wire codec for the
// read-only systemd queries: little-endian method calls with
// string/object-path arguments, and strict decoding of the
// reply shapes those calls return (unit arrays, unit-file
// arrays, object paths and scalar variants). Every length is
// checked against an explicit cap before any allocation sized
// by it; untrusted bytes can produce an error, never a panic
// or an unbounded allocation. Free-text fields in replies
// (unit descriptions) are parsed past and discarded by the
// body readers.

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

// maxDBusMessageBytes is the backend ceiling on one wire
// message (16 MiB), enforced before allocation.
const maxDBusMessageBytes = 16 << 20

type dbusHeaderField struct {
	Code byte
	Sig  string
	Str  string
	U32  uint32
}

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

func encodeDBusMessage(typ byte, serial uint32, fields []dbusHeaderField, body []byte) []byte {
	out := make([]byte, 0, 64+len(body))
	out = append(out, 'l', typ, 0, 1)
	out = append(out, 0, 0, 0, 0)
	var serialBuf [4]byte
	binary.LittleEndian.PutUint32(serialBuf[:], serial)
	out = append(out, serialBuf[:]...)
	out = append(out, 0, 0, 0, 0)
	fieldsStart := len(out)
	for _, field := range fields {
		out = dbusPad(out, len(out), 8)
		out = append(out, field.Code)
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
		}
	}
	fieldsLen := len(out) - fieldsStart
	binary.LittleEndian.PutUint32(out[12:16], uint32(fieldsLen))
	out = dbusPad(out, len(out), 8)
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(body)))
	out = append(out, body...)
	return out
}

var errDBusTooLarge = fmt.Errorf("dbus: message exceeds size cap")
var errDBusMalformed = fmt.Errorf("dbus: malformed reply")

// messageSizeOK reports whether the declared body and header
// lengths fit the cap, checked before any sized allocation.
func messageSizeOK(bodyLen, fieldsLen uint32) bool {
	total := uint64(bodyLen) + uint64(fieldsLen) + 16 + 8
	return total <= maxDBusMessageBytes
}

func parseDBusMessage(data []byte) (*dbusMessage, error) {
	if len(data) < 16 {
		return nil, errDBusMalformed
	}
	if uint64(len(data)) > maxDBusMessageBytes {
		return nil, errDBusTooLarge
	}
	if data[0] != 'l' {
		return nil, errDBusMalformed
	}
	msg := &dbusMessage{Type: data[1], Serial: binary.LittleEndian.Uint32(data[8:12])}
	bodyLen := binary.LittleEndian.Uint32(data[4:8])
	fieldsLen := binary.LittleEndian.Uint32(data[12:16])
	if !messageSizeOK(bodyLen, fieldsLen) {
		return nil, errDBusTooLarge
	}
	fieldsEnd := 16 + int(fieldsLen)
	if fieldsEnd > len(data) {
		return nil, errDBusMalformed
	}
	offset := 16
	for offset < fieldsEnd {
		offset = dbusAlign(offset, 8)
		if offset >= fieldsEnd {
			break
		}
		code := data[offset]
		offset++
		if offset >= fieldsEnd {
			return nil, errDBusMalformed
		}
		sigLen := int(data[offset])
		offset++
		if offset+sigLen >= fieldsEnd {
			return nil, errDBusMalformed
		}
		sig := string(data[offset : offset+sigLen])
		offset += sigLen + 1
		var str string
		var u32 uint32
		switch sig {
		case "o", "s":
			offset = dbusAlign(offset, 4)
			if offset+4 > fieldsEnd {
				return nil, errDBusMalformed
			}
			n := int64(binary.LittleEndian.Uint32(data[offset:]))
			offset += 4
			if int64(offset)+n >= int64(fieldsEnd) {
				return nil, errDBusMalformed
			}
			str = string(data[offset : offset+int(n)])
			offset += int(n) + 1
		case "u":
			offset = dbusAlign(offset, 4)
			if offset+4 > fieldsEnd {
				return nil, errDBusMalformed
			}
			u32 = binary.LittleEndian.Uint32(data[offset:])
			offset += 4
		case "g":
			if offset >= fieldsEnd {
				return nil, errDBusMalformed
			}
			n := int(data[offset])
			offset++
			if offset+n >= fieldsEnd {
				return nil, errDBusMalformed
			}
			str = string(data[offset : offset+n])
			offset += n + 1
		default:
			return nil, errDBusMalformed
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
	if bodyStart > len(data) || int64(bodyStart)+int64(bodyLen) > int64(len(data)) {
		return nil, errDBusMalformed
	}
	msg.Body = append([]byte(nil), data[bodyStart:bodyStart+int(bodyLen)]...)
	return msg, nil
}

// dbusReader walks one message body. Offsets are relative to
// the body start; the body itself is 8-aligned in the message,
// so relative alignment matches wire alignment.
type dbusReader struct {
	body   []byte
	offset int
}

func (r *dbusReader) align(alignment int) {
	r.offset = dbusAlign(r.offset, alignment)
}

func (r *dbusReader) remaining() int { return len(r.body) - r.offset }

func (r *dbusReader) readString() (string, error) {
	r.align(4)
	if r.offset+4 > len(r.body) {
		return "", errDBusMalformed
	}
	n := int64(binary.LittleEndian.Uint32(r.body[r.offset:]))
	r.offset += 4
	if n < 0 || int64(r.offset)+n >= int64(len(r.body)) {
		return "", errDBusMalformed
	}
	text := string(r.body[r.offset : r.offset+int(n)])
	r.offset += int(n)
	if r.body[r.offset] != 0 {
		return "", errDBusMalformed
	}
	r.offset++
	return text, nil
}

func (r *dbusReader) readUint32() (uint32, error) {
	r.align(4)
	if r.offset+4 > len(r.body) {
		return 0, errDBusMalformed
	}
	value := binary.LittleEndian.Uint32(r.body[r.offset:])
	r.offset += 4
	return value, nil
}

func (r *dbusReader) readUint64() (uint64, error) {
	r.align(8)
	if r.offset+8 > len(r.body) {
		return 0, errDBusMalformed
	}
	value := binary.LittleEndian.Uint64(r.body[r.offset:])
	r.offset += 8
	return value, nil
}

// parseVariantHeader reads a variant signature at the reader
// offset and returns it, leaving the offset at the value.
func (r *dbusReader) variantSignature() (string, error) {
	if r.offset >= len(r.body) {
		return "", errDBusMalformed
	}
	sigLen := int(r.body[r.offset])
	r.offset++
	if sigLen == 0 || r.offset+sigLen >= len(r.body) {
		return "", errDBusMalformed
	}
	sig := string(r.body[r.offset : r.offset+sigLen])
	r.offset += sigLen
	if r.body[r.offset] != 0 {
		return "", errDBusMalformed
	}
	r.offset++
	return sig, nil
}

// parseVariantString decodes a body holding one string or
// object-path variant (the Properties.Get reply shape for
// string properties).
func parseVariantString(body []byte) (string, error) {
	reader := &dbusReader{body: body}
	sig, err := reader.variantSignature()
	if err != nil || (sig != "s" && sig != "o") {
		return "", errDBusMalformed
	}
	return reader.readString()
}

// parseVariantUnsigned decodes a one-value variant body,
// accepting the given signatures. 'i' values are sign-extended
// then reported unsigned only when non-negative; 'u' is plain,
// 't' is 64-bit.
func parseVariantUnsigned(body []byte, accept ...string) (uint64, bool) {
	reader := &dbusReader{body: body}
	sig, err := reader.variantSignature()
	if err != nil {
		return 0, false
	}
	accepted := false
	for _, candidate := range accept {
		if sig == candidate {
			accepted = true
		}
	}
	if !accepted {
		return 0, false
	}
	switch sig {
	case "u":
		value, err := reader.readUint32()
		if err != nil {
			return 0, false
		}
		return uint64(value), true
	case "i":
		reader.align(4)
		if reader.offset+4 > len(reader.body) {
			return 0, false
		}
		value := int32(binary.LittleEndian.Uint32(reader.body[reader.offset:]))
		if value < 0 {
			return 0, false
		}
		return uint64(value), true
	case "t":
		value, err := reader.readUint64()
		if err != nil {
			return 0, false
		}
		return value, true
	}
	return 0, false
}

// parseVariantSigned decodes an 'i' or 'u' variant body as a
// signed value.
func parseVariantSigned(body []byte) (int64, bool) {
	reader := &dbusReader{body: body}
	sig, err := reader.variantSignature()
	if err != nil {
		return 0, false
	}
	switch sig {
	case "i":
		reader.align(4)
		if reader.offset+4 > len(reader.body) {
			return 0, false
		}
		return int64(int32(binary.LittleEndian.Uint32(reader.body[reader.offset:]))), true
	case "u":
		value, err := reader.readUint32()
		if err != nil {
			return 0, false
		}
		return int64(value), true
	}
	return 0, false
}

// --- systemd reply parsers (pure, fuzzed) ---

type rawUnit struct {
	name        string
	activeState string
	subState    string
}

// parseListUnitsBody parses an a(ssssssouso) reply: name,
// description, load state, active state, substate, followed-by,
// unit path, job id, job type, job path. Only the name and the
// active/substate pair are retained; every other slot is parsed
// past and discarded. At most limit .service entries are
// returned; truncated reports that more .service entries
// remained.
func parseListUnitsBody(body []byte, signature string, limit int) ([]rawUnit, bool, error) {
	if signature != "a(ssssssouso)" {
		return nil, false, errDBusMalformed
	}
	reader := &dbusReader{body: body}
	reader.align(4)
	length, err := reader.readUint32()
	if err != nil {
		return nil, false, err
	}
	end := reader.offset + int(length)
	if end > len(body) || length > maxDBusMessageBytes {
		return nil, false, errDBusMalformed
	}
	var units []rawUnit
	truncated := false
	for reader.offset < end {
		reader.align(8)
		if reader.offset >= end {
			break
		}
		name, err := reader.readString()
		if err != nil {
			return nil, false, err
		}
		if _, err := reader.readString(); err != nil { // description: discarded
			return nil, false, err
		}
		if _, err := reader.readString(); err != nil { // load state: discarded
			return nil, false, err
		}
		activeState, err := reader.readString()
		if err != nil {
			return nil, false, err
		}
		subState, err := reader.readString()
		if err != nil {
			return nil, false, err
		}
		if _, err := reader.readString(); err != nil { // followed-by: discarded
			return nil, false, err
		}
		if _, err := reader.readString(); err != nil { // unit path: discarded
			return nil, false, err
		}
		if _, err := reader.readUint32(); err != nil { // job id: discarded
			return nil, false, err
		}
		if _, err := reader.readString(); err != nil { // job type: discarded
			return nil, false, err
		}
		if _, err := reader.readString(); err != nil { // job path: discarded
			return nil, false, err
		}
		if len(name) < len(".service") || name[len(name)-len(".service"):] != ".service" {
			continue
		}
		if len(units) >= limit {
			truncated = true
			continue
		}
		units = append(units, rawUnit{name: name, activeState: activeState, subState: subState})
	}
	if reader.offset > end {
		return nil, false, errDBusMalformed
	}
	return units, truncated, nil
}

type rawUnitFile struct {
	name  string
	state string
}

// parseListUnitFilesBody parses an a(ss) or a(sss) reply,
// selected by the message signature. At most limit entries are
// returned; truncated reports more remained.
func parseListUnitFilesBody(body []byte, signature string, limit int) ([]rawUnitFile, bool, error) {
	extra := false
	switch signature {
	case "a(sss)":
		extra = true
	case "", "a(ss)":
	default:
		return nil, false, errDBusMalformed
	}
	reader := &dbusReader{body: body}
	reader.align(4)
	length, err := reader.readUint32()
	if err != nil {
		return nil, false, err
	}
	end := reader.offset + int(length)
	if end > len(body) || length > maxDBusMessageBytes {
		return nil, false, errDBusMalformed
	}
	var files []rawUnitFile
	truncated := false
	for reader.offset < end {
		reader.align(8)
		if reader.offset >= end {
			break
		}
		name, err := reader.readString()
		if err != nil {
			return nil, false, err
		}
		state, err := reader.readString()
		if err != nil {
			return nil, false, err
		}
		if extra {
			if _, err := reader.readString(); err != nil {
				return nil, false, err
			}
		}
		if len(files) >= limit {
			truncated = true
			continue
		}
		files = append(files, rawUnitFile{name: name, state: state})
	}
	if reader.offset > end {
		return nil, false, errDBusMalformed
	}
	return files, truncated, nil
}

// parseObjectPathBody decodes a one object-path reply body.
func parseObjectPathBody(body []byte) (string, error) {
	reader := &dbusReader{body: body}
	value, err := reader.readString()
	if err != nil || value == "" {
		return "", errDBusMalformed
	}
	return value, nil
}
