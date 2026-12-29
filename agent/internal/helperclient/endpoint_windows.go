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
	// Opening a named pipe blocks until a server instance is
	// available; run it raced against the connect timeout so
	// a missing helper surfaces as helper_unavailable instead
	// of an unbounded wait. A timed-out open may still
	// complete in the background and is closed immediately.
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		file, err := os.OpenFile(endpoint, os.O_RDWR, 0)
		if err != nil {
			ch <- result{err: err}
			return
		}
		ch <- result{conn: &pipeConn{file: file, name: endpoint}}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		return res.conn, nil
	case <-timer.C:
		go func() {
			if res := <-ch; res.conn != nil {
				_ = res.conn.Close()
			}
		}()
		return nil, unavailable("connect timeout")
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
