//go:build windows

package helperclient

import (
	"net"
	"os"
	"time"
)

// checkEndpointShape (Windows): the endpoint shape is the
// pinned pipe name itself; there is no filesystem shape to
// verify where the platform permits nothing further. The
// pipe's security descriptor is enforced helper-side.
func checkEndpointShape(endpoint string) error {
	return nil
}

func dialPinnedEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	// A one-instance named pipe has no listen backlog: while
	// the helper handles the previous connection (or between
	// instances) CreateFile fails with FILE_NOT_FOUND or
	// PIPE_BUSY instead of queueing. Retry the *connect*
	// (never the request) until the connect deadline; a
	// missing helper still surfaces as helper_unavailable
	// within the timeout.
	deadline := time.Now().Add(timeout)
	for {
		file, err := os.OpenFile(endpoint, os.O_RDWR, 0)
		if err == nil {
			return &pipeConn{file: file, name: endpoint}, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// pipeConn adapts an os.File backed by a named pipe handle to
// net.Conn (os.File lacks the address methods).
type pipeConn struct {
	file *os.File
	name string
}

func (c *pipeConn) Read(b []byte) (int, error)         { return c.file.Read(b) }
func (c *pipeConn) Write(b []byte) (int, error)        { return c.file.Write(b) }
func (c *pipeConn) Close() error                       { return c.file.Close() }
func (c *pipeConn) LocalAddr() net.Addr                { return pipeAddr{name: c.name} }
func (c *pipeConn) RemoteAddr() net.Addr               { return pipeAddr{name: c.name} }
func (c *pipeConn) SetDeadline(t time.Time) error      { return c.file.SetDeadline(t) }
func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.file.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.file.SetWriteDeadline(t) }

type pipeAddr struct{ name string }

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return a.name }
