package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/config"
)

// Streaming download (signed-update amendment G): bodies are
// written directly to the staging file while hashing, never
// buffered in memory. The mTLS mode reuses the pinned client
// exactly (same peer verifier, redirects never followed); the
// base-URL mode uses its own explicit TLS profile below.
// Courier-only rule: TLS authenticates the channel, never the
// update; trust is the signature, the hash and the build.

// StreamResult is one completed streaming fetch.
type StreamResult struct {
	StatusCode   int
	Header       http.Header
	BytesWritten int64
	SHA256       string
}

func streamBody(resp *http.Response, maxBytes int64, dest *os.File) (int64, string, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dest, h), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return n, "", err
	}
	if n > maxBytes {
		return n, "", fmt.Errorf("stream exceeds its bound")
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// StreamGet fetches path (beginning with "/") over the pinned
// mTLS client, streaming to dest. Redirects are never
// followed, exactly as for every other route.
func (c *Client) StreamGet(ctx context.Context, path, accept string, maxBytes int64, timeout time.Duration, dest *os.File) (StreamResult, error) {
	if c == nil {
		return StreamResult{}, transportError("stream", 0, 0, errors.New("transport: client is nil"))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !strings.HasPrefix(path, "/") || maxBytes <= 0 || dest == nil {
		return StreamResult{}, transportError("stream-invalid", 0, 0, errors.New("transport: invalid stream arguments"))
	}
	if timeout <= 0 {
		timeout = c.timeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return StreamResult{}, transportError("stream-build", 0, 0, err)
	}
	req.GetBody = nil
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("User-Agent", userAgent())
	requestID, err := newUUIDv4()
	if err != nil {
		return StreamResult{}, transportError("stream-id", 0, 0, err)
	}
	req.Header.Set("X-Request-Id", requestID)

	gen := c.verifier.begin()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		failed, detail := c.verifier.snapshot(gen)
		return StreamResult{}, classifyCallError(err, failed, detail)
	}
	defer func() { _ = resp.Body.Close() }()
	n, sum, serr := streamBody(resp, maxBytes, dest)
	if serr != nil {
		if n > maxBytes {
			return StreamResult{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), BytesWritten: n}, transportError("stream-too-large", resp.StatusCode, 0, serr)
		}
		return StreamResult{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), BytesWritten: n}, transportError("stream-read", resp.StatusCode, 0, serr)
	}
	return StreamResult{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), BytesWritten: n, SHA256: sum}, nil
}

// BaseDownloadClient is the amendment G base-URL streaming
// client with its own explicit TLS profile: TLS 1.2 minimum,
// the same ECDHE+AEAD suites and curves as the mTLS client,
// system roots, ServerName from the base host, no client
// certificate, ALPN http/1.1 only, no session resumption, and
// the pinned CONNECT dialer for the configured proxy only.
type BaseDownloadClient struct {
	httpClient *http.Client
	transport  *http.Transport
	baseHost   string
	basePath   string
	timeout    time.Duration
}

// NewBaseDownloadClient builds the base-URL client from local
// configuration. The base URL itself must already satisfy the
// configuration validator; this constructor re-checks host
// and scheme fail-closed.
func NewBaseDownloadClient(cfg config.Config) (*BaseDownloadClient, error) {
	base := strings.TrimSuffix(cfg.Update.BaseURL, "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, configInvalid("update.base_url is invalid")
	}
	var proxyURL *url.URL
	if cfg.ProxyURL != "" {
		proxyURL, err = url.Parse(cfg.ProxyURL)
		if err != nil || proxyURL.Hostname() == "" || proxyURL.User != nil ||
			(proxyURL.Scheme != "http" && proxyURL.Scheme != "https") {
			return nil, configInvalid("proxy_url is invalid")
		}
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		return nil, configInvalid("system root pool is unavailable")
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
		Renegotiation:          tls.RenegotiateNever,
		InsecureSkipVerify:     false,
		RootCAs:                roots,
		ServerName:             u.Hostname(),
		NextProtos:             []string{"http/1.1"},
		ClientSessionCache:     nil,
		SessionTicketsDisabled: true,
	}
	dialer := newPinnedDialer(proxyURL)
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.dial,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: expectContinueTimeout,
		IdleConnTimeout:       idleConnTimeout,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
		MaxConnsPerHost:       2,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		DisableCompression:    true,
	}
	baseHost, basePath := u.Host, u.Path
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.Host != baseHost || req.URL.User != nil {
				return fmt.Errorf("redirect leaves the configured base")
			}
			if basePath != "" && req.URL.Path != basePath && !strings.HasPrefix(req.URL.Path, basePath+"/") {
				return fmt.Errorf("redirect leaves the configured base path")
			}
			return nil
		},
	}
	timeout := defaultRequestTimeout
	if cfg.Polling.RequestTimeoutSeconds > 0 {
		timeout = time.Duration(cfg.Polling.RequestTimeoutSeconds) * time.Second
	}
	return &BaseDownloadClient{httpClient: client, transport: tr, baseHost: baseHost, basePath: basePath, timeout: timeout}, nil
}

// CloseIdleConnections releases idle connections.
func (b *BaseDownloadClient) CloseIdleConnections() {
	if b != nil && b.transport != nil {
		b.transport.CloseIdleConnections()
	}
}

// StreamGetURL fetches one absolute URL under the configured
// base (scheme, host and path prefix re-checked here), under
// the pinned redirect policy, streaming to dest.
func (b *BaseDownloadClient) StreamGetURL(ctx context.Context, rawURL, accept string, maxBytes int64, timeout time.Duration, dest *os.File) (StreamResult, error) {
	if b == nil {
		return StreamResult{}, transportError("stream", 0, 0, errors.New("transport: base client is nil"))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if maxBytes <= 0 || dest == nil {
		return StreamResult{}, transportError("stream-invalid", 0, 0, errors.New("transport: invalid stream arguments"))
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host != b.baseHost || u.User != nil {
		return StreamResult{}, transportError("stream-url", 0, 0, errors.New("transport: stream URL leaves the configured base"))
	}
	if b.basePath != "" && u.Path != b.basePath && !strings.HasPrefix(u.Path, b.basePath+"/") {
		return StreamResult{}, transportError("stream-url", 0, 0, errors.New("transport: stream URL leaves the configured base path"))
	}
	if timeout <= 0 {
		timeout = b.timeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return StreamResult{}, transportError("stream-build", 0, 0, err)
	}
	req.GetBody = nil
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	req.Header.Set("User-Agent", userAgent())
	requestID, err := newUUIDv4()
	if err != nil {
		return StreamResult{}, transportError("stream-id", 0, 0, err)
	}
	req.Header.Set("X-Request-Id", requestID)
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return StreamResult{}, transportError("stream-round-trip", 0, 0, err)
	}
	defer func() { _ = resp.Body.Close() }()
	n, sum, serr := streamBody(resp, maxBytes, dest)
	if serr != nil {
		if n > maxBytes {
			return StreamResult{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), BytesWritten: n}, transportError("stream-too-large", resp.StatusCode, 0, serr)
		}
		return StreamResult{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), BytesWritten: n}, transportError("stream-read", resp.StatusCode, 0, serr)
	}
	return StreamResult{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), BytesWritten: n, SHA256: sum}, nil
}
