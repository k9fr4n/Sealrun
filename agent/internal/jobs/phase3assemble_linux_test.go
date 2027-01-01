//go:build linux

package jobs

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helper"
	"github.com/sealrun/sealrun-agent/agent/internal/helperclient"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/servicerestart"
)

// Linux peer seam: the test process stands in for both the
// agent identity (peer uid/gid) and a distinct helper identity
// (injected self uid), on a real Unix socket in a temp dir
// with the pinned 0660 mode and group expectations enforced
// by the real helper listener.

func applyPhase3Identities(t *testing.T, cfg *helper.Config, dir string) {
	t.Helper()
	euid := uint32(os.Geteuid())
	egid := uint32(os.Getegid())
	cfg.SocketPath = filepath.Join(dir, "run", "helper.sock")
	if err := os.MkdirAll(filepath.Dir(cfg.SocketPath), 0o750); err != nil {
		t.Fatal(err)
	}
	cfg.AgentUID = euid
	cfg.AgentGID = egid
	cfg.SelfUID = euid + 999
	cfg.SelfUIDKnown = true
	cfg.SocketUID = int64(euid)
	cfg.SocketGID = int64(egid)
}

// phase3HelperClient returns the dispatch client for the
// assembled test. On Linux the production client dials only
// the pinned endpoint, which a CI test cannot create, so
// this adapter speaks the same production framing
// (helperipc frames, request marshalling and response
// decoding) over a dial to the temp socket. The production
// client transport itself is proven against a real helper
// server in the helperclient package tests; the executor in
// this test is the real production executor either way.
func phase3HelperClient(t *testing.T, cfg helper.Config) servicerestart.HelperClient {
	t.Helper()
	return phase3UnixClient{socketPath: cfg.SocketPath}
}

type phase3UnixClient struct {
	socketPath string
}

func (c phase3UnixClient) RestartService(ctx context.Context, req helperipc.Request) (helperclient.Result, error) {
	unavailable := func(format string, args ...any) (helperclient.Result, error) {
		return helperclient.Result{}, rejection.New(rejection.CodeHelperUnavailable, format, args...)
	}
	payload, err := req.Marshal()
	if err != nil {
		return unavailable("cannot encode request")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return unavailable("cannot connect to helper endpoint")
	}
	defer func() { _ = conn.Close() }()
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return unavailable("cannot set deadline")
	}
	if err := helperipc.WriteFrame(conn, payload); err != nil {
		return unavailable("cannot send request frame")
	}
	frame, err := helperipc.ReadFrame(conn)
	if err != nil {
		return unavailable("no usable response frame")
	}
	resp, err := helperipc.DecodeResponse(frame)
	if err != nil {
		return unavailable("malformed response frame")
	}
	if resp.RequestID != req.RequestID {
		return unavailable("response request_id mismatch")
	}
	return helperclient.Result{
		Status:      resp.Status,
		ReasonCode:  resp.ReasonCode,
		AuditID:     resp.AuditID,
		CompletedAt: resp.CompletedAt,
	}, nil
}
