package enrol

import (
	"io"
	"os"
)

// Token handling is pinned: at most 4 KiB is read, at most one
// trailing LF or CRLF is stripped, and the remainder must be
// 16..512 printable ASCII characters (0x21..0x7e, which excludes
// all whitespace) with nothing else around it. The token lives
// only in memory and is sent only in the Authorization header of
// the single enrolment request. It is never written to disk,
// config, state, audit, output or an error message.
const (
	maxTokenFileBytes = 4 << 10 // 4 KiB read cap, enforced before parsing
	minTokenLen       = 16
	maxTokenLen       = 512
)

// readToken reads the raw token source selected in opts and
// validates its shape. It returns the token string, the raw
// backing bytes (for best-effort zeroing by the caller) and
// whether the shape was valid. Read errors, oversize content and
// every shape defect collapse to the same not-ok result so no
// detail leaks.
func readToken(opts Options) (string, []byte, bool) {
	var raw []byte
	var err error
	if opts.TokenFilePath != "" && opts.TokenReader != nil {
		return "", nil, false
	}
	if opts.TokenFilePath != "" {
		var f *os.File
		f, err = os.Open(opts.TokenFilePath)
		if err != nil {
			return "", nil, false
		}
		defer func() { _ = f.Close() }()
		raw, err = io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
	} else if opts.TokenReader != nil {
		raw, err = io.ReadAll(io.LimitReader(opts.TokenReader, maxTokenFileBytes+1))
	} else {
		return "", nil, false
	}
	if err != nil || len(raw) > maxTokenFileBytes {
		return "", raw, false
	}
	token, ok := validateToken(raw)
	if !ok {
		return "", raw, false
	}
	return token, raw, true
}

// validateToken strips at most one trailing CRLF or LF from raw
// and reports whether the remainder is a valid token shape. The
// returned string is a copy; raw is left for the caller to zero.
func validateToken(raw []byte) (string, bool) {
	content := raw
	if len(content) >= 2 && content[len(content)-2] == '\r' && content[len(content)-1] == '\n' {
		content = content[:len(content)-2]
	} else if len(content) >= 1 && content[len(content)-1] == '\n' {
		content = content[:len(content)-1]
	}
	if len(content) < minTokenLen || len(content) > maxTokenLen {
		return "", false
	}
	for _, b := range content {
		if b < 0x21 || b > 0x7e {
			return "", false
		}
	}
	return string(content), true
}
