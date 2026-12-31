package serviceinventory

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// pipeTransport builds a client transport over one end of a
// synchronous pipe, with deadlines so a broken script cannot
// hang the test.
func pipeTransport(t *testing.T) (*linuxTransport, net.Conn) {
	t.Helper()
	client, peer := net.Pipe()
	deadline := time.Now().Add(10 * time.Second)
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	return &linuxTransport{conn: client, reader: bufio.NewReader(client)}, peer
}

func runAuthenticate(t *testing.T, transport *linuxTransport) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- transport.authenticate() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("authenticate did not return")
		return nil
	}
}

// TestAuthenticateSendsBegin scripts the SASL peer exchange
// and asserts the client line after AGREE_UNIX_FD is BEGIN,
// without which the daemon never leaves the auth state.
func TestAuthenticateSendsBegin(t *testing.T) {
	transport, peer := pipeTransport(t)
	defer peer.Close()
	peerReader := bufio.NewReader(peer)
	peerDone := make(chan error, 1)
	go func() {
		readLine := func() (string, error) {
			return peerReader.ReadString('\n')
		}
		authLine, err := readLine()
		if err != nil {
			peerDone <- err
			return
		}
		if !strings.HasPrefix(authLine, "\x00AUTH EXTERNAL ") {
			peerDone <- &authScriptError{line: authLine}
			return
		}
		if _, err := peer.Write([]byte("OK 0123456789abcdef0123456789abcdef\r\n")); err != nil {
			peerDone <- err
			return
		}
		negotiateLine, err := readLine()
		if err != nil {
			peerDone <- err
			return
		}
		if negotiateLine != "NEGOTIATE_UNIX_FD\r\n" {
			peerDone <- &authScriptError{line: negotiateLine}
			return
		}
		if _, err := peer.Write([]byte("AGREE_UNIX_FD\r\n")); err != nil {
			peerDone <- err
			return
		}
		beginLine, err := readLine()
		if err != nil {
			peerDone <- err
			return
		}
		if beginLine != "BEGIN\r\n" {
			peerDone <- &authScriptError{line: beginLine}
			return
		}
		peerDone <- nil
	}()
	if err := runAuthenticate(t, transport); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	select {
	case err := <-peerDone:
		if err != nil {
			t.Fatalf("peer script: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("peer script did not finish")
	}
	_ = transport.conn.Close()
}

type authScriptError struct{ line string }

func (e *authScriptError) Error() string { return "unexpected client line: " + e.line }

// TestAuthenticateRejectsOversizedReplyLine proves an auth
// reply past the 1024-byte cap fails authentication instead
// of growing the read buffer without bound.
func TestAuthenticateRejectsOversizedReplyLine(t *testing.T) {
	transport, peer := pipeTransport(t)
	defer peer.Close()
	peerReader := bufio.NewReader(peer)
	peerDone := make(chan error, 1)
	go func() {
		if _, err := peerReader.ReadString('\n'); err != nil {
			peerDone <- err
			return
		}
		// 2048 bytes plus CRLF: past the cap, never an OK line.
		_, err := peer.Write([]byte(strings.Repeat("X", 2048) + "\r\n"))
		peerDone <- err
	}()
	err := runAuthenticate(t, transport)
	if err == nil {
		t.Fatal("authenticate accepted an oversized reply line")
	}
	if !strings.Contains(err.Error(), "authentication failed") {
		t.Errorf("error = %v, want authentication failure (no line content echoed)", err)
	}
	select {
	case <-peerDone:
	case <-time.After(10 * time.Second):
		t.Fatal("peer script did not finish")
	}
	_ = transport.conn.Close()
}
