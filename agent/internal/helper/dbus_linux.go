//go:build linux

package helper

// The production D-Bus transport: one connection to the
// system bus at the pinned socket, AUTH EXTERNAL as this
// process's uid, the Hello handshake, a JobRemoved match rule,
// and a read loop demultiplexing replies (by serial) and
// signals. Standard library only (net.UnixConn). Every call
// is bounded by its context; a vanished bus surfaces as a
// transport error, never a hang.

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
	"sync"
	"sync/atomic"
	"time"
)

const (
	systemBusSocketPath  = "/run/dbus/system_bus_socket"
	systemBusDialTimeout = 5 * time.Second
)

// newSystemdController returns the production controller
// speaking to the pinned system bus socket.
func newSystemdController() *systemdController {
	return &systemdController{newTransport: dialSystemBus, pollInterval: systemdPollInterval}
}

type linuxDBusTransport struct {
	conn    net.Conn
	reader  *bufio.Reader
	writeMu sync.Mutex

	mu        sync.Mutex
	pending   map[uint32]chan *dbusMessage
	signalCh  chan *dbusMessage
	closed    chan struct{}
	closeOnce sync.Once
	serial    atomic.Uint32
}

func dialSystemBus() (dbusTransport, error) {
	conn, err := net.DialTimeout("unix", systemBusSocketPath, systemBusDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("dbus: cannot connect to system bus: %w", err)
	}
	t := &linuxDBusTransport{
		conn:     conn,
		reader:   bufio.NewReader(conn),
		pending:  map[uint32]chan *dbusMessage{},
		signalCh: make(chan *dbusMessage, 16),
		closed:   make(chan struct{}),
	}
	if err := t.authenticate(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	go t.readLoop()
	// Bus handshake, then subscribe to JobRemoved so the
	// backend's signal wait is fed by the daemon. Both are
	// connection setup on the bus object, not systemd unit
	// actions; the polling fallback covers a failed match.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_, _, _ = t.Call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", nil)
	rule := "type='signal',sender='org.freedesktop.systemd1',interface='org.freedesktop.systemd1.Manager',member='JobRemoved'"
	_, _, _ = t.Call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", encodeDBusStrings(rule))
	cancel()
	return t, nil
}

// authenticate runs SASL EXTERNAL with this process's uid and
// (best effort) UNIX_FD negotiation, exactly as the D-Bus
// authentication protocol sequences it.
func (t *linuxDBusTransport) authenticate() error {
	uidText := strconv.Itoa(os.Getuid())
	if _, err := fmt.Fprintf(t.conn, "\x00AUTH EXTERNAL %x\r\n", []byte(uidText)); err != nil {
		return fmt.Errorf("dbus: authentication write failed: %w", err)
	}
	line, err := t.readAuthLine()
	if err != nil {
		return fmt.Errorf("dbus: authentication failed: %w", err)
	}
	if !strings.HasPrefix(line, "OK ") {
		return fmt.Errorf("dbus: authentication refused by system bus")
	}
	if _, err := io.WriteString(t.conn, "NEGOTIATE_UNIX_FD\r\n"); err != nil {
		return fmt.Errorf("dbus: fd negotiation write failed: %w", err)
	}
	// AGREE_UNIX_FD is expected; an ERROR here only means no
	// fd passing, which this client does not use.
	_, _ = t.readAuthLine()
	return nil
}

func (t *linuxDBusTransport) readAuthLine() (string, error) {
	line, err := t.reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (t *linuxDBusTransport) readLoop() {
	for {
		msg, err := t.readMessage()
		if err != nil {
			t.Close()
			return
		}
		switch msg.Type {
		case dbusTypeMethodReturn, dbusTypeError:
			t.mu.Lock()
			ch, ok := t.pending[msg.ReplySerial]
			if ok {
				delete(t.pending, msg.ReplySerial)
			}
			t.mu.Unlock()
			if ok {
				ch <- msg
			}
		case dbusTypeSignal:
			select {
			case t.signalCh <- msg:
			default:
				// Drop: the polling fallback still observes
				// completion. The channel is sized well past
				// one JobRemoved.
			}
		}
	}
}

// readMessage reads exactly one wire message: the 16-byte
// fixed header size prefix, the header fields, padding, and
// the body.
func (t *linuxDBusTransport) readMessage() (*dbusMessage, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(t.reader, head); err != nil {
		return nil, err
	}
	fieldsLen := int(binary.LittleEndian.Uint32(head[12:16]))
	headerTotal := dbusAlign(16+fieldsLen, 8)
	bodyLen := int(binary.LittleEndian.Uint32(head[4:8]))
	rest := make([]byte, headerTotal-16+bodyLen)
	if _, err := io.ReadFull(t.reader, rest); err != nil {
		return nil, err
	}
	return parseDBusMessage(append(head, rest...))
}

func (t *linuxDBusTransport) Call(ctx context.Context, destination, path, iface, member, signature string, body []byte) (*dbusMessage, string, error) {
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
		return nil, "", fmt.Errorf("dbus: write failed: %w", werr)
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

func (t *linuxDBusTransport) WaitSignal(ctx context.Context) (*dbusMessage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case msg := <-t.signalCh:
		return msg, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.closed:
		return nil, fmt.Errorf("dbus: transport is closed")
	}
}

func (t *linuxDBusTransport) Close() error {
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
