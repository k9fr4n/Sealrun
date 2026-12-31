package serviceinventory

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The production Linux wiring: one short-lived connection to
// the system bus per inventory execution, authenticated as
// this process's uid, with the Hello handshake. Every call is
// bounded by its context; a vanished bus is a transport error,
// never a hang. Incoming message sizes are checked against
// the 16 MiB cap from the fixed header before any sized
// allocation.

const (
	systemBusSocketPath  = "/run/dbus/system_bus_socket"
	systemBusDialTimeout = 5 * time.Second
)

func hostBackend() (string, Backend) {
	return "linux", &linuxBackend{factory: dialSystemBus}
}

type linuxTransport struct {
	conn    net.Conn
	reader  *bufio.Reader
	writeMu sync.Mutex

	mu        sync.Mutex
	pending   map[uint32]chan *dbusMessage
	closed    chan struct{}
	closeOnce sync.Once
	serial    atomic.Uint32
}

func dialSystemBus() (dbusCaller, error) {
	conn, err := net.DialTimeout("unix", systemBusSocketPath, systemBusDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("dbus: cannot connect to system bus")
	}
	transport := &linuxTransport{
		conn:    conn,
		reader:  bufio.NewReader(conn),
		pending: map[uint32]chan *dbusMessage{},
		closed:  make(chan struct{}),
	}
	// Bound the authentication exchange, then clear the
	// deadline for the connection's working life.
	if err := conn.SetDeadline(time.Now().Add(systemBusDialTimeout)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dbus: cannot bound authentication")
	}
	if err := transport.authenticate(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dbus: cannot clear authentication deadline")
	}
	go transport.readLoop()
	ctx, cancel := context.WithTimeout(context.Background(), systemBusDialTimeout)
	reply, errName, callErr := transport.Call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", nil)
	cancel()
	if callErr != nil || errName != "" || reply == nil || reply.Type != dbusTypeMethodReturn {
		_ = transport.Close()
		return nil, fmt.Errorf("dbus: bus handshake failed")
	}
	return transport, nil
}

func (t *linuxTransport) authenticate() error {
	uidText := strconv.Itoa(os.Getuid())
	if _, err := fmt.Fprintf(t.conn, "\x00AUTH EXTERNAL %x\r\n", []byte(uidText)); err != nil {
		return fmt.Errorf("dbus: authentication write failed")
	}
	line, err := t.readAuthLine()
	if err != nil {
		return fmt.Errorf("dbus: authentication failed")
	}
	if !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("dbus: authentication refused by system bus")
	}
	if _, err := io.WriteString(t.conn, "NEGOTIATE_UNIX_FD\r\n"); err != nil {
		return fmt.Errorf("dbus: fd negotiation write failed")
	}
	_, _ = t.readAuthLine()
	// BEGIN leaves the SASL auth state; without it the daemon
	// never dispatches the Hello call that follows.
	if _, err := io.WriteString(t.conn, "BEGIN\r\n"); err != nil {
		return fmt.Errorf("dbus: begin write failed")
	}
	return nil
}

// maxAuthLineBytes caps one SASL line; a bus sending more
// than this fails the dial instead of growing a buffer.
const maxAuthLineBytes = 1024

func (t *linuxTransport) readAuthLine() (string, error) {
	var buf []byte
	for {
		fragment, err := t.reader.ReadSlice('\n')
		buf = append(buf, fragment...)
		if len(buf) > maxAuthLineBytes {
			return "", fmt.Errorf("dbus: authentication line too long")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(buf), "\r\n"), nil
	}
}

func (t *linuxTransport) readLoop() {
	for {
		msg, err := t.readMessage()
		if err != nil {
			t.Close()
			return
		}
		if msg.Type != dbusTypeMethodReturn && msg.Type != dbusTypeError {
			continue
		}
		t.mu.Lock()
		ch, ok := t.pending[msg.ReplySerial]
		if ok {
			delete(t.pending, msg.ReplySerial)
		}
		t.mu.Unlock()
		if ok {
			ch <- msg
		}
	}
}

// readMessage reads exactly one wire message, rejecting a
// declared size over the cap before allocating for it.
func (t *linuxTransport) readMessage() (*dbusMessage, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(t.reader, head); err != nil {
		return nil, err
	}
	bodyLen := uint32(head[4]) | uint32(head[5])<<8 | uint32(head[6])<<16 | uint32(head[7])<<24
	fieldsLen := uint32(head[12]) | uint32(head[13])<<8 | uint32(head[14])<<16 | uint32(head[15])<<24
	if !messageSizeOK(bodyLen, fieldsLen) {
		return nil, errDBusTooLarge
	}
	headerTotal := dbusAlign(16+int(fieldsLen), 8)
	rest := make([]byte, headerTotal-16+int(bodyLen))
	if _, err := io.ReadFull(t.reader, rest); err != nil {
		return nil, err
	}
	return parseDBusMessage(append(head, rest...))
}

func (t *linuxTransport) Call(ctx context.Context, destination, path, iface, member, signature string, body []byte) (*dbusMessage, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	serial := t.serial.Add(1)
	fields := []dbusHeaderField{
		{Code: dbusFieldPath, Sig: "o", Str: path},
		{Code: dbusFieldInterface, Sig: "s", Str: iface},
		{Code: dbusFieldMember, Sig: "s", Str: member},
		{Code: dbusFieldDestination, Sig: "s", Str: destination},
	}
	if signature != "" {
		fields = append(fields, dbusHeaderField{Code: dbusFieldSignature, Sig: "g", Str: signature})
	}
	raw := encodeDBusMessage(dbusTypeMethodCall, serial, fields, body)
	replyCh := make(chan *dbusMessage, 1)
	t.mu.Lock()
	if t.pending == nil {
		t.mu.Unlock()
		return nil, "", fmt.Errorf("dbus: transport is closed")
	}
	t.pending[serial] = replyCh
	t.mu.Unlock()
	cleanup := func() {
		t.mu.Lock()
		delete(t.pending, serial)
		t.mu.Unlock()
	}
	t.writeMu.Lock()
	_, werr := t.conn.Write(raw)
	t.writeMu.Unlock()
	if werr != nil {
		cleanup()
		return nil, "", fmt.Errorf("dbus: write failed")
	}
	select {
	case reply := <-replyCh:
		if reply.Type == dbusTypeError {
			return nil, reply.ErrorName, nil
		}
		return reply, "", nil
	case <-ctx.Done():
		cleanup()
		return nil, "", ctx.Err()
	case <-t.closed:
		cleanup()
		return nil, "", fmt.Errorf("dbus: transport is closed")
	}
}

func (t *linuxTransport) Close() error {
	var err error
	t.closeOnce.Do(func() {
		close(t.closed)
		t.mu.Lock()
		t.pending = nil
		t.mu.Unlock()
		err = t.conn.Close()
	})
	return err
}
