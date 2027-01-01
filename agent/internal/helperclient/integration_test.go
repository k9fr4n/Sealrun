package helperclient

// Real-transport integration (issue #40): the production
// client code path (dial seam injected with a real socket /
// pipe connection to a real helper server) against
// helper.NewServer with injected paths/identities/controller.
// The endpoint injection is the documented internal seam;
// production NewClient dials only the pinned endpoint.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helper"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type recordingController struct {
	mu    sync.Mutex
	calls []string
}

func (c *recordingController) RestartService(_ context.Context, name string) helper.RestartOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, name)
	return helper.OutcomeRestarted
}

func writeAnchorFile(t *testing.T, path string) {
	t.Helper()
	content := fmt.Sprintf(
		`{"anchors":[{"role":"operator","key_id":%q,"public_key":%q,"provisioned_at":"2026-12-01T00:00:00Z","revoked":false}]}`,
		operatorauth.KeyID(pubOf(testKey())), base64.StdEncoding.EncodeToString(pubOf(testKey())))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(path, 0o600)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
}

func writeTrust(t *testing.T, path, content string) {
	t.Helper()
	_ = os.Chmod(path, 0o600)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
}

func TestClientAgainstRealHelperServer(t *testing.T) {
	dir := t.TempDir()
	etcDir := filepath.Join(dir, "etc")
	stateDir := filepath.Join(dir, "var")
	for _, d := range []string{etcDir, stateDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	anchorsPath := filepath.Join(etcDir, "operator-trust.json")
	allowlistPath := filepath.Join(etcDir, "allowlist.json")
	writeAnchorFile(t, anchorsPath)
	writeTrust(t, allowlistPath,
		`{"version":1,"machine_id":"`+testMachineID+`","allowed_operations":["restart_service"],"allowed_services":["svc1"]}`)

	controller := &recordingController{}
	cfg := helper.Config{
		AnchorsPath:        anchorsPath,
		AllowlistPath:      allowlistPath,
		StatePath:          filepath.Join(stateDir, "state.json"),
		AuditPath:          filepath.Join(stateDir, "audit.log"),
		CreateStateMissing: true,
		Controller:         controller,
		Now:                time.Now,
	}
	applyIntegrationIdentities(t, &cfg, dir)

	server, err := helper.NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx) }()
	defer func() {
		cancel()
		<-serveErr
		server.Close()
	}()

	vs := testVerifiedSensitive(t, "svc1")
	req, err := NewRequestFromVerified(vs, testReqID, time.Now().Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		ioTimeout: 3 * time.Second,
		dialFunc:  func() (net.Conn, error) { return dialIntegrationEndpoint(cfg) },
	}

	result, err := client.RestartService(context.Background(), req)
	if err != nil {
		t.Fatalf("RestartService against real helper: %v", err)
	}
	if result.Status != "ok" || result.ReasonCode != "" {
		t.Fatalf("result = %+v, want ok", result)
	}
	controller.mu.Lock()
	calls := append([]string(nil), controller.calls...)
	controller.mu.Unlock()
	if len(calls) != 1 || calls[0] != "svc1" {
		t.Fatalf("controller calls = %v, want [svc1]", calls)
	}

	// Second presentation of the same authorisation under a
	// new request_id: explicit refusal preserved by the client.
	req2, err := NewRequestFromVerified(vs, "00000000-0000-4000-8000-0000000000b2", time.Now().Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	result2, err := client.RestartService(context.Background(), req2)
	if err != nil {
		t.Fatalf("replay call err = %v, want preserved refusal result", err)
	}
	if result2.Status != "rejected" || result2.ReasonCode != rejection.CodeOperatorAuthorisationReplayed {
		t.Fatalf("replay result = %+v, want rejected/operator_authorisation_replayed", result2)
	}
}
