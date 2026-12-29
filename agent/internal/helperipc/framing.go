// Length-prefixed framing (pinned in issue #40): a 4-byte
// big-endian unsigned length prefix followed by exactly that
// many bytes. The length must be 1..16384; a zero or oversized
// length is refused from the prefix alone, without reading or
// allocating the claimed body.
package helperipc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrFrameLength reports a zero or oversized length prefix.
var ErrFrameLength = errors.New("helperipc: frame length out of bounds")

// ErrFrameTooLarge is retained for callers that distinguish
// refusal-at-prefix from a shorter read; it wraps the same
// refusal class as ErrFrameLength via errors.Is on the
// returned error chain.
var ErrFrameTooLarge = ErrFrameLength

// WriteFrame writes payload as one length-prefixed frame. A
// payload outside 1..16384 bytes is refused before anything is
// written beyond the prefix decision: nothing is written.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) < 1 || len(payload) > MaxFrame {
		return fmt.Errorf("%w: %d", ErrFrameLength, len(payload))
	}
	var prefix [FramePrefix]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(payload)))
	if _, err := w.Write(prefix[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads exactly one frame from r. The length prefix
// is validated before the body is read: a zero or oversized
// length returns ErrFrameLength without touching the claimed
// body bytes. A truncated frame returns the underlying read
// error (io.EOF / io.ErrUnexpectedEOF).
func ReadFrame(r io.Reader) ([]byte, error) {
	var prefix [FramePrefix]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n < 1 || n > MaxFrame {
		return nil, fmt.Errorf("%w: %d", ErrFrameLength, n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}
