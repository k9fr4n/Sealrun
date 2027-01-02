//go:build linux

package updatesinstall

// The Linux PackageKit presence probe: a minimal
// in-package client for the system bus (AUTH EXTERNAL,
// Hello, ListActivatableNames) over the pinned socket,
// standard library only. It answers one question — is
// the PackageKit service activatable on this machine —
// and nothing else; the bounded reply is discarded after
// the membership test. The updatespending collector
// remains the pending-set evidence source.

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	probeBusSocketPath  = "/run/dbus/system_bus_socket"
	probeBusTimeout     = 5 * time.Second
	probeMaxNames       = 100000
	probeMaxMessageSize = 1 << 20
)

// packageKitPresent reports whether org.freedesktop.PackageKit
// is activatable on the system bus. Every failure mode is
// absence (false): admission then refuses fail-closed.
func packageKitPresent(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, probeBusTimeout)
		defer cancel()
	}
	dialer := net.Dialer{Timeout: probeBusTimeout}
	conn, err := dialer.DialContext(ctx, "unix", probeBusSocketPath)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	reader := bufio.NewReader(conn)
	uidText := strconv.Itoa(os.Getuid())
	if _, err := fmt.Fprintf(conn, "\x00AUTH EXTERNAL %x\r\n", []byte(uidText)); err != nil {
		return false
	}
	line, err := readProbeAuthLine(reader)
	if err != nil || !strings.HasPrefix(line, "OK ") {
		return false
	}
	if _, err := io.WriteString(conn, "NEGOTIATE_UNIX_FD\r\n"); err != nil {
		return false
	}
	_, _ = readProbeAuthLine(reader)
	// Hello handshake.
	if _, err := conn.Write(encodeProbeCall(1, "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "org.freedesktop.DBus")); err != nil {
		return false
	}
	if _, err := readProbeMessage(reader); err != nil {
		return false
	}
	// ListActivatableNames.
	if _, err := conn.Write(encodeProbeCall(2, "/org/freedesktop/DBus", "org.freedesktop.DBus", "ListActivatableNames", "org.freedesktop.DBus")); err != nil {
		return false
	}
	msg, err := readProbeMessage(reader)
	if err != nil || msg.typ != 2 || msg.signature != "as" {
		return false
	}
	names, err := decodeProbeStringArray(msg.body)
	if err != nil {
		return false
	}
	for _, name := range names {
		if name == "org.freedesktop.PackageKit" {
			return true
		}
	}
	return false
}

func readProbeAuthLine(reader *bufio.Reader) (string, error) {
	// Bounded auth-line read (issue #72 iteration 3):
	// at most 512 bytes are consumed; an over-long line
	// fails closed instead of buffering unbounded input.
	var buf []byte
	for len(buf) <= 512 {
		b, err := reader.ReadByte()
		if err != nil {
			return "", err
		}
		buf = append(buf, b)
		if b == '\n' {
			return strings.TrimRight(string(buf), "\r\n"), nil
		}
	}
	return "", fmt.Errorf("probe: auth line exceeds 512 bytes")
}

type probeField struct {
	code byte
	sig  string
	str  string
}

func encodeProbeCall(serial uint32, path, iface, member, destination string) []byte {
	fields := []probeField{
		{code: 1, sig: "o", str: path},
		{code: 2, sig: "s", str: iface},
		{code: 3, sig: "s", str: member},
		{code: 6, sig: "s", str: destination},
	}
	out := make([]byte, 0, 64)
	out = append(out, 'l', 1, 0, 1)
	out = append(out, 0, 0, 0, 0)
	var serialBuf [4]byte
	binary.LittleEndian.PutUint32(serialBuf[:], serial)
	out = append(out, serialBuf[:]...)
	out = append(out, 0, 0, 0, 0)
	fieldsStart := len(out)
	for _, field := range fields {
		out = probePad(out, 8)
		out = append(out, field.code)
		out = append(out, byte(len(field.sig)))
		out = append(out, field.sig...)
		out = append(out, 0)
		out = probePad(out, 4)
		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(field.str)))
		out = append(out, lenBuf[:]...)
		out = append(out, field.str...)
		out = append(out, 0)
	}
	binary.LittleEndian.PutUint32(out[12:16], uint32(len(out)-fieldsStart))
	out = probePad(out, 8)
	binary.LittleEndian.PutUint32(out[4:8], 0)
	return out
}

func probePad(buf []byte, alignment int) []byte {
	for len(buf)%alignment != 0 {
		buf = append(buf, 0)
	}
	return buf
}

type probeMessage struct {
	typ       byte
	signature string
	body      []byte
}

func readProbeMessage(reader *bufio.Reader) (*probeMessage, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(reader, head); err != nil {
		return nil, err
	}
	if head[0] != 'l' {
		return nil, fmt.Errorf("probe: unsupported byte order")
	}
	bodyLen := int(binary.LittleEndian.Uint32(head[4:8]))
	fieldsLen := int(binary.LittleEndian.Uint32(head[12:16]))
	if bodyLen < 0 || fieldsLen < 0 || bodyLen > probeMaxMessageSize || fieldsLen > probeMaxMessageSize {
		return nil, fmt.Errorf("probe: message too large")
	}
	headerTotal := probeAlign(16+fieldsLen, 8)
	rest := make([]byte, headerTotal-16+bodyLen)
	if _, err := io.ReadFull(reader, rest); err != nil {
		return nil, err
	}
	full := append(head, rest...)
	msg := &probeMessage{typ: full[1]}
	fieldsEnd := 16 + fieldsLen
	offset := 16
	for offset < fieldsEnd {
		offset = probeAlign(offset, 8)
		if offset >= fieldsEnd {
			break
		}
		code := full[offset]
		offset++
		if offset >= fieldsEnd {
			return nil, fmt.Errorf("probe: truncated field")
		}
		sigLen := int(full[offset])
		offset++
		if offset+sigLen >= fieldsEnd {
			return nil, fmt.Errorf("probe: truncated signature")
		}
		sig := string(full[offset : offset+sigLen])
		offset += sigLen + 1
		switch sig {
		case "o", "s":
			offset = probeAlign(offset, 4)
			if offset+4 > fieldsEnd {
				return nil, fmt.Errorf("probe: truncated string")
			}
			n := int(binary.LittleEndian.Uint32(full[offset:]))
			offset += 4
			if n < 0 || offset+n >= fieldsEnd {
				return nil, fmt.Errorf("probe: truncated string text")
			}
			offset += n + 1
		case "u":
			offset = probeAlign(offset, 4)
			if offset+4 > fieldsEnd {
				return nil, fmt.Errorf("probe: truncated uint32")
			}
			offset += 4
		case "g":
			if offset >= fieldsEnd {
				return nil, fmt.Errorf("probe: truncated signature value")
			}
			n := int(full[offset])
			offset++
			if offset+n >= fieldsEnd {
				return nil, fmt.Errorf("probe: truncated signature text")
			}
			if code == 8 {
				msg.signature = string(full[offset : offset+n])
			}
			offset += n + 1
		default:
			return nil, fmt.Errorf("probe: unsupported field type")
		}
	}
	bodyStart := probeAlign(fieldsEnd, 8)
	if bodyStart+bodyLen > len(full) {
		return nil, fmt.Errorf("probe: body exceeds message")
	}
	msg.body = append([]byte(nil), full[bodyStart:bodyStart+bodyLen]...)
	return msg, nil
}

func probeAlign(offset, alignment int) int {
	if rem := offset % alignment; rem != 0 {
		return offset + alignment - rem
	}
	return offset
}

// decodeProbeStringArray decodes one D-Bus "as" value from
// a message body, bounded by the body itself.
func decodeProbeStringArray(body []byte) ([]string, error) {
	if len(body) < 4 {
		return nil, fmt.Errorf("probe: truncated array")
	}
	total := int(binary.LittleEndian.Uint32(body[0:4]))
	if total < 0 || total > len(body)-4 {
		return nil, fmt.Errorf("probe: array exceeds body")
	}
	end := 4 + total
	offset := 4
	var out []string
	for offset < end {
		offset = probeAlign(offset, 4)
		if offset+4 > end {
			return nil, fmt.Errorf("probe: truncated string header")
		}
		n := int(binary.LittleEndian.Uint32(body[offset:]))
		offset += 4
		if n < 0 || offset+n >= end {
			return nil, fmt.Errorf("probe: truncated string text")
		}
		out = append(out, string(body[offset:offset+n]))
		if len(out) > probeMaxNames {
			return nil, fmt.Errorf("probe: too many names")
		}
		offset += n + 1
	}
	return out, nil
}
