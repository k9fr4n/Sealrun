// Endpoint and peer-authentication abstraction (issue #40).
//
// The helper accepts connections sequentially, one operation at
// a time. Peer authentication happens inside Accept, before any
// frame byte is read: on Linux via SO_PEERCRED uid equality
// with the pinned sealrun agent account, on Windows via pipe
// impersonation token SID + client PID image verification,
// reverting impersonation before the connection is handed to
// the pipeline. A refused peer is returned with peerOK=false
// and its identity recorded; the pipeline audits and closes it
// without responding and without parsing a frame.
//
// Peer authentication proves the caller is the agent identity;
// it authorises nothing by itself.
package helper

import (
	"net"
	"time"
)

// PeerIdentity is the authenticated (or refused) peer identity
// recorded in audit entries.
type PeerIdentity struct {
	// Description is the audit peer string: "uid:<n>" on
	// Linux, "sid:<s> pid:<n>" on Windows.
	Description string
	UID         uint32 // Linux; unused on Windows
	SID         string // Windows; unused on Linux
	PID         uint32
	// detail, when set, names why peer authentication failed
	// (stderr diagnostics only; never audited, never sent).
	detail string
}

// acceptedConn is one accepted connection plus its peer verdict.
type acceptedConn struct {
	conn       net.Conn
	peer       PeerIdentity
	peerOK     bool
	acceptedAt time.Time
}

// endpointListener is the pinned local endpoint: a Unix socket
// on Linux, a named pipe on Windows. It is the only listener
// the helper ever opens.
type endpointListener interface {
	Accept() (acceptedConn, error)
	Close() error
	Addr() net.Addr
}

const (
	defaultReadTimeout     = 5 * time.Second
	defaultResponseTimeout = 5 * time.Second
	maxOperationWindow     = 30 * time.Second
	defaultBacklog         = 4
)
