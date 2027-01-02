// Package helperclient is the agent-side IPC client library
// for the privileged helper (phase 3, issue #40): dial the
// pinned endpoint, send one framed restart_service request,
// read one framed response, and map outcomes to reason codes
// exactly as pinned:
//
//   - connect failure, missing endpoint, timeout, EOF,
//     malformed or oversized response frame, response
//     request_id mismatch, and helper crash mid-request are
//     helper_unavailable;
//   - an explicit rejected or failed response preserves its
//     reason_code (returned in Result with a nil error);
//   - ok is success.
//
// The client constructs requests only from typed values and a
// verified authorisation envelope (NewRequestFromVerified); it
// has no API accepting a raw operation string, raw parameters
// or a caller-supplied endpoint in production wiring
// (NewClient dials only the pinned endpoint). It is not wired
// to job execution in this issue, advertises no new heartbeat
// capability, and never retries a request automatically with
// the same authorisation after an ambiguous outcome: the
// helper may have acted.
package helperclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	defaultConnectTimeout = 5 * time.Second
	defaultIOTimeout      = 5 * time.Second
	maxCallWindow         = 35 * time.Second // 30s operation cap + 5s response grace
)

// Client is the agent-side helper client. Production wiring
// uses NewClient; the unexported fields are test seams
// injected through internal constructors only.
type Client struct {
	endpoint       string
	dialFunc       func() (net.Conn, error)
	connectTimeout time.Duration
	ioTimeout      time.Duration
}

// NewClient returns the production client: it dials only the
// pinned platform endpoint (Unix socket on Linux, named pipe
// on Windows) and accepts no caller-supplied endpoint.
func NewClient() *Client {
	return &Client{endpoint: helperipc.ProductionEndpointPath()}
}

// NewRequestFromVerified builds a typed restart_service
// request from a verified sensitive job (issue #40 envelope
// transport): the service name is parsed strictly from the
// verified parameters, the digest is recomputed from the
// typed parameters and must equal the verified digest, and
// the exact envelope bytes are embedded for the helper to
// re-verify from scratch. The deadline is the caller's
// bounded dispatch deadline; the helper enforces its own caps
// regardless.
func NewRequestFromVerified(vs operatorauth.VerifiedSensitive, requestID string, deadline time.Time) (helperipc.Request, error) {
	invalid := func(format string, args ...any) (helperipc.Request, error) {
		return helperipc.Request{}, fmt.Errorf("helperclient: %s", fmt.Sprintf(format, args...))
	}
	if vs.CommandID != helperipc.CommandServiceRestart {
		return invalid("verified job command is not service.restart")
	}
	if !helperipc.IsUUIDv4(requestID) {
		return invalid("request_id is not UUIDv4")
	}
	if !helperipc.IsUUIDv4(vs.JobID) || !helperipc.IsUUIDv4(vs.MachineID) {
		return invalid("verified job identifiers are malformed")
	}
	if len(vs.OperatorAuthorisation) == 0 || len(vs.OperatorAuthorisation) > operatorauth.MaxEnvelopeBytes {
		return invalid("verified envelope is missing or over the 8192-byte cap")
	}
	if vs.CatalogueVersion < 1 {
		return invalid("verified catalogue version is zero")
	}
	if deadline.IsZero() {
		return invalid("deadline is zero")
	}
	serviceName, err := serviceNameFromParameters(vs.Parameters)
	if err != nil {
		return invalid("%v", err)
	}
	if !helperipc.ServiceNameValid(serviceName) {
		return invalid("service_name violates the pinned grammar")
	}
	digest, err := helperipc.ParametersDigest(serviceName)
	if err != nil {
		return invalid("parameters do not canonicalise")
	}
	if digest != vs.ParametersSHA256 {
		return invalid("recomputed digest does not match the verified digest")
	}
	return helperipc.Request{
		Version:               helperipc.Version,
		RequestID:             requestID,
		Operation:             helperipc.OperationRestartService,
		Parameters:            helperipc.RestartServiceParameters{ServiceName: serviceName},
		JobID:                 vs.JobID,
		MachineID:             vs.MachineID,
		CommandID:             helperipc.CommandServiceRestart,
		CatalogueVersion:      vs.CatalogueVersion,
		ParametersSHA256:      digest,
		OperatorAuthorisation: append(json.RawMessage(nil), vs.OperatorAuthorisation...),
		DeadlineAt:            deadline.UTC(),
	}, nil
}

// serviceNameFromParameters strictly extracts service_name
// from a verified parameter object: exactly one field, a
// string. Duplicate keys cannot survive: the caller recomputes
// the digest through the strict canonicaliser immediately
// after, and the pipeline that produced vs already rejected
// duplicates.
func serviceNameFromParameters(raw json.RawMessage) (string, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return "", fmt.Errorf("parameters are not an object")
	}
	if len(obj) != 1 {
		return "", fmt.Errorf("parameters must contain exactly service_name")
	}
	field, present := obj["service_name"]
	if !present {
		return "", fmt.Errorf("parameters must contain exactly service_name")
	}
	var name string
	if err := json.Unmarshal(field, &name); err != nil {
		return "", fmt.Errorf("service_name is not a string")
	}
	return name, nil
}

// Result is one well-formed helper response outcome. An
// explicit rejected/failed response is returned here with a
// nil error and its reason_code preserved; transport-class
// failures are returned as errors carrying helper_unavailable.
type Result struct {
	Status      string
	ReasonCode  string
	AuditID     string
	CompletedAt time.Time
}

// unavailable builds the pinned transport-class outcome.
func unavailable(format string, args ...any) error {
	return rejection.New(rejection.CodeHelperUnavailable, format, args...)
}

// RestartService sends exactly one framed request and reads
// exactly one framed response. It never retries.
func (c *Client) RestartService(ctx context.Context, req helperipc.Request) (Result, error) {
	if c == nil {
		return Result{}, unavailable("client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !req.ValidateSchema() {
		return Result{}, unavailable("request is not well-formed: refusing to send")
	}
	if err := c.checkEndpointShape(); err != nil {
		return Result{}, err
	}
	conn, err := c.dial()
	if err != nil {
		return Result{}, unavailable("cannot connect to helper endpoint")
	}
	defer func() { _ = conn.Close() }()

	payload, err := req.Marshal()
	if err != nil {
		return Result{}, unavailable("cannot encode request")
	}
	if err := writeFrameCtx(ctx, conn, payload, c.ioTimeoutOrDefault()); err != nil {
		return Result{}, unavailable("cannot send request frame")
	}
	frame, err := readFrameCtx(ctx, conn, c.responseWait(req))
	if err != nil {
		return Result{}, unavailable("no usable response frame")
	}
	resp, err := helperipc.DecodeResponse(frame)
	if err != nil {
		return Result{}, unavailable("malformed response frame")
	}
	if resp.RequestID != req.RequestID {
		return Result{}, unavailable("response request_id mismatch")
	}
	return Result{
		Status:      resp.Status,
		ReasonCode:  resp.ReasonCode,
		AuditID:     resp.AuditID,
		CompletedAt: resp.CompletedAt,
	}, nil
}

// ApplyUpdate sends exactly one framed apply_update request
// and reads exactly one framed response. An ok result means
// the helper accepted the update (re-verified, intent
// persisted); the swap and restart proceed asynchronously on
// the helper. It never retries.
func (c *Client) ApplyUpdate(ctx context.Context, req helperipc.ApplyUpdateRequest) (Result, error) {
	if c == nil {
		return Result{}, unavailable("client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !req.ValidateSchema() {
		return Result{}, unavailable("apply_update request is not well-formed: refusing to send")
	}
	if err := c.checkEndpointShape(); err != nil {
		return Result{}, err
	}
	conn, err := c.dial()
	if err != nil {
		return Result{}, unavailable("cannot connect to helper endpoint")
	}
	defer func() { _ = conn.Close() }()

	payload, err := req.Marshal()
	if err != nil {
		return Result{}, unavailable("cannot encode request")
	}
	if err := writeFrameCtx(ctx, conn, payload, c.ioTimeoutOrDefault()); err != nil {
		return Result{}, unavailable("cannot send request frame")
	}
	frame, err := readFrameCtx(ctx, conn, c.responseWaitApply(req))
	if err != nil {
		return Result{}, unavailable("no usable response frame")
	}
	resp, err := helperipc.DecodeResponse(frame)
	if err != nil {
		return Result{}, unavailable("malformed response frame")
	}
	if resp.RequestID != req.RequestID {
		return Result{}, unavailable("response request_id mismatch")
	}
	return Result{
		Status:      resp.Status,
		ReasonCode:  resp.ReasonCode,
		AuditID:     resp.AuditID,
		CompletedAt: resp.CompletedAt,
	}, nil
}

// RegisterOperation sends exactly one framed long-operation
// request (first registration or idempotent status
// re-presentation) and reads exactly one framed operation
// response. It never retries: after an ambiguous outcome the
// caller records outcome_unknown and never re-emits.
func (c *Client) RegisterOperation(ctx context.Context, req helperipc.OperationRequest) (helperipc.OperationResult, error) {
	if c == nil {
		return helperipc.OperationResult{}, unavailable("client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !req.ValidateOperationSchema() {
		return helperipc.OperationResult{}, unavailable("operation request is not well-formed: refusing to send")
	}
	if err := c.checkEndpointShape(); err != nil {
		return helperipc.OperationResult{}, err
	}
	conn, err := c.dial()
	if err != nil {
		return helperipc.OperationResult{}, unavailable("cannot connect to helper endpoint")
	}
	defer func() { _ = conn.Close() }()

	payload, err := req.Marshal()
	if err != nil {
		return helperipc.OperationResult{}, unavailable("cannot encode request")
	}
	if err := writeFrameCtx(ctx, conn, payload, c.ioTimeoutOrDefault()); err != nil {
		return helperipc.OperationResult{}, unavailable("cannot send request frame")
	}
	frame, err := readFrameCtx(ctx, conn, c.responseWaitOperation(req))
	if err != nil {
		return helperipc.OperationResult{}, unavailable("no usable response frame")
	}
	resp, err := helperipc.DecodeOperationResponse(frame)
	if err != nil {
		return helperipc.OperationResult{}, unavailable("malformed response frame")
	}
	if resp.RequestID != req.RequestID {
		return helperipc.OperationResult{}, unavailable("response request_id mismatch")
	}
	return helperipc.OperationResult{
		Status:         resp.Status,
		ReasonCode:     resp.ReasonCode,
		AuditID:        resp.AuditID,
		CompletedAt:    resp.CompletedAt,
		OperationState: resp.OperationState,
		Phase:          resp.Phase,
		Percent:        resp.Percent,
		Detail:         resp.Detail,
		Result:         resp.Result,
	}, nil
}

func (c *Client) responseWaitOperation(req helperipc.OperationRequest) time.Duration {
	if c.ioTimeout > 0 {
		return c.ioTimeout
	}
	wait := time.Until(req.DeadlineAt) + defaultIOTimeout
	if wait < time.Second {
		wait = time.Second
	}
	if wait > maxCallWindow {
		wait = maxCallWindow
	}
	return wait
}

func (c *Client) responseWaitApply(req helperipc.ApplyUpdateRequest) time.Duration {
	if c.ioTimeout > 0 {
		return c.ioTimeout
	}
	wait := time.Until(req.DeadlineAt) + defaultIOTimeout
	if wait < time.Second {
		wait = time.Second
	}
	if wait > maxCallWindow {
		wait = maxCallWindow
	}
	return wait
}

func (c *Client) ioTimeoutOrDefault() time.Duration {
	if c.ioTimeout > 0 {
		return c.ioTimeout
	}
	return defaultIOTimeout
}

func (c *Client) connectTimeoutOrDefault() time.Duration {
	if c.connectTimeout > 0 {
		return c.connectTimeout
	}
	return defaultConnectTimeout
}

// responseWait bounds the response read: until the request
// deadline (helper caps operations there) plus the pinned 5s
// response grace, clamped to the overall call window and a
// 1s floor so a just-expired deadline still gets its grace.
func (c *Client) responseWait(req helperipc.Request) time.Duration {
	if c.ioTimeout > 0 {
		return c.ioTimeout
	}
	wait := time.Until(req.DeadlineAt) + defaultIOTimeout
	if wait < time.Second {
		wait = time.Second
	}
	if wait > maxCallWindow {
		wait = maxCallWindow
	}
	return wait
}

func (c *Client) checkEndpointShape() error {
	if c.dialFunc != nil {
		return nil // test seam: in-memory or fake transport
	}
	return checkEndpointShape(c.endpoint)
}

func (c *Client) dial() (net.Conn, error) {
	if c.dialFunc != nil {
		return c.dialFunc()
	}
	return dialPinnedEndpoint(c.endpoint, c.connectTimeoutOrDefault())
}

type frameResult struct {
	body []byte
	err  error
}

func writeFrameCtx(ctx context.Context, conn net.Conn, payload []byte, timeout time.Duration) error {
	ch := make(chan error, 1)
	go func() { ch <- helperipc.WriteFrame(conn, payload) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		_ = conn.Close()
		return ctx.Err()
	case <-timer.C:
		_ = conn.Close()
		return fmt.Errorf("write deadline exceeded")
	}
}

func readFrameCtx(ctx context.Context, conn net.Conn, timeout time.Duration) ([]byte, error) {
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
	case <-ctx.Done():
		_ = conn.Close()
		return nil, ctx.Err()
	case <-timer.C:
		_ = conn.Close()
		return nil, fmt.Errorf("read deadline exceeded")
	}
}
