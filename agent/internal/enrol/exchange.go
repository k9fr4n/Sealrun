package enrol

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/identity"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

// exchangeInput carries the prepared attempt into the network
// exchange and persistence steps.
type exchangeInput struct {
	stateDir       string
	id             identity.Identity
	token          string
	csrPEM         []byte
	platform       string
	arch           string
	existingExists bool
	sess           *auditSession
	finishFailure  func(failure) Result
}

// enrolRequestBody is the pinned POST /v1/enrol request schema:
// exactly these fields, no hostname, no inventory, no policy.
type enrolRequestBody struct {
	ProtocolVersion string `json:"protocol_version"`
	MachineID       string `json:"machine_id"`
	CSRPem          string `json:"csr_pem"`
	AgentVersion    string `json:"agent_version"`
	Platform        string `json:"platform"`
	Arch            string `json:"arch"`
}

// runExchangeAndPersist performs the single pinned-TLS enrolment
// request, maps every status/failure exactly as pinned, validates
// a 201 response exhaustively, then persists and audits success.
func runExchangeAndPersist(ctx context.Context, opts Options, in exchangeInput) Result {
	cfg := opts.Config
	if !validServerURL(cfg.Server.URL) || !isLowerHex64(cfg.Server.CAFingerprint) {
		return in.finishFailure(rejectedFailure(rejection.CodeConfigInvalid, msgConfigInvalidFall))
	}
	serverURL, err := url.Parse(cfg.Server.URL)
	if err != nil {
		return in.finishFailure(rejectedFailure(rejection.CodeConfigInvalid, msgConfigInvalidFall))
	}

	var proxyURL *url.URL
	if cfg.ProxyURL != "" {
		proxyURL, err = url.Parse(cfg.ProxyURL)
		if err != nil || proxyURL.Hostname() == "" || proxyURL.User != nil ||
			(proxyURL.Scheme != "http" && proxyURL.Scheme != "https") {
			return in.finishFailure(rejectedFailure(rejection.CodeConfigInvalid, msgConfigInvalidFall))
		}
	}

	body, err := json.Marshal(enrolRequestBody{
		ProtocolVersion: "1",
		MachineID:       in.id.MachineID,
		CSRPem:          string(in.csrPEM),
		AgentVersion:    opts.agentVersion(),
		Platform:        in.platform,
		Arch:            in.arch,
	})
	if err != nil || len(body) > maxEnrolRequestBytes {
		return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgLocalPrepare))
	}

	timeout := time.Duration(cfg.Polling.RequestTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	verifier := &peerVerifier{
		originHostname: serverURL.Hostname(),
		fingerprint:    cfg.Server.CAFingerprint,
		nowFn:          opts.now,
	}
	if proxyURL != nil && proxyURL.Scheme == "https" {
		verifier.proxyHostname = proxyURL.Hostname()
	}
	transport := buildTransport(proxyURL, verifier)
	client := &http.Client{
		Transport: transport,
		// Redirects are never followed: a 3xx is a transport
		// failure surfaced by the status mapping below.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()

	enrolURL := strings.TrimSuffix(cfg.Server.URL, "/") + "/v1/enrol"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, enrolURL, bytes.NewReader(body))
	if err != nil {
		return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgLocalPrepare))
	}
	// Exactly one attempt: with GetBody nil the transport cannot
	// replay this POST on a retryable failure.
	req.GetBody = nil
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+in.token)

	resp, err := client.Do(req)
	if err != nil {
		if verifier.originFailed {
			return in.finishFailure(rejectedFailure(rejection.CodeServerUntrusted, msgServerUntrusted))
		}
		return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgTransport))
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxEnrolResponseBytes+1))
	if readErr != nil {
		return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgTransport))
	}
	oversized := len(respBody) > maxEnrolResponseBytes

	switch resp.StatusCode {
	case http.StatusCreated: // 201
		if oversized {
			return in.finishFailure(rejectedFailure(rejection.CodeEnrolmentRejected, msgResponseInvalid))
		}
		if !validResponseContentType(resp.Header.Get("Content-Type")) {
			return in.finishFailure(rejectedFailure(rejection.CodeEnrolmentRejected, msgResponseInvalid))
		}
		if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			return in.finishFailure(rejectedFailure(rejection.CodeEnrolmentRejected, msgResponseInvalid))
		}
		validated, fail := validateResponse(respBody, cfg, in.id, opts.now())
		if fail != nil {
			return in.finishFailure(*fail)
		}
		return persistAndFinish(opts, in, validated)
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusConflict: // 400/401/409
		// Indistinguishable on purpose: the server must not
		// oracle invalid vs expired vs replayed tokens, and the
		// agent message stays generic.
		return in.finishFailure(rejectedFailure(rejection.CodeEnrolmentRejected, msgServerRejected))
	case http.StatusTooManyRequests: // 429
		msg := msgTransport
		if secs := retryAfterSeconds(resp.Header.Get("Retry-After")); secs != "" {
			msg += "; retry after " + secs + " seconds"
		}
		return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msg))
	default: // 5xx, 3xx and every other status: transport failure
		return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgTransport))
	}
}

// retryAfterSeconds surfaces a plain-integer Retry-After value
// (digits only, bounded length). Anything else is ignored.
func retryAfterSeconds(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 9 {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return ""
		}
	}
	return v
}
