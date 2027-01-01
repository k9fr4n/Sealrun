// Deadline-bounded frame IO for the helper pipeline.
//
// Reads and writes run in a goroutine raced against a timer;
// on expiry the connection is closed, which unblocks the
// pending IO on every platform (Unix sockets and Windows pipe
// files alike, where os.File deadlines are not portable). The
// goroutine always terminates because closing the connection
// fails its IO, and its result channel is buffered so it never
// blocks on send.
package helper

import (
	"fmt"
	"net"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

type frameResult struct {
	body []byte
	err  error
}

func readFrameWithTimeout(conn net.Conn, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = defaultReadTimeout
	}
	ch := make(chan frameResult, 1)
	go func() {
		body, err := helperipc.ReadFrame(conn)
		ch <- frameResult{body: body, err: err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res.body, res.err
	case <-timer.C:
		// Do not close here: the caller still writes the
		// refusal response. The blocked reader terminates
		// when the handler closes the connection after
		// responding, and its buffered result never blocks.
		return nil, fmt.Errorf("helper: frame read deadline exceeded")
	}
}

func writeFrameWithTimeout(conn net.Conn, payload []byte, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultResponseTimeout
	}
	ch := make(chan error, 1)
	go func() {
		ch <- helperipc.WriteFrame(conn, payload)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-ch:
		return err
	case <-timer.C:
		_ = conn.Close()
		return fmt.Errorf("helper: frame write deadline exceeded")
	}
}

// respond marshals and writes the single response frame. Write
// failures are not audited a second time: the audit entry for
// this request already exists, and the client maps a lost
// response to helper_unavailable (the ambiguous-outcome rule).
func (s *Server) respond(conn net.Conn, resp *helperipc.Response, _ time.Time) {
	payload, err := resp.Marshal()
	if err != nil {
		return
	}
	_ = writeFrameWithTimeout(conn, payload, s.responseTimeout())
}
