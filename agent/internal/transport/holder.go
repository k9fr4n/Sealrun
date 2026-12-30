// Atomic holder for transport client, result signer and
// validated material (issue #44 amendment I): managed
// wiring holds all three in one atomic snapshot and every
// loop takes the current snapshot per operation, never a
// client or signer captured at startup. In-flight
// operations complete on the snapshot they started with;
// the next operation uses the new pair, so no operation
// ever observes a mixed client/signer pair.
package transport

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync/atomic"
	"time"
)

// ClientOps is the operation surface loops consume. Both
// *Client and *Holder implement it, so production wiring
// can pass the holder wherever a client was captured.
type ClientOps interface {
	Do(ctx context.Context, call Call) (Result, error)
	Heartbeat(ctx context.Context, provider StatusProvider, startedAt time.Time, configuredInterval time.Duration) (HeartbeatResult, error)
	ClientCertificateValidAt(t time.Time) bool
	ServerName() string
	CloseIdleConnections()
}

// Snapshot is one atomic generation of the managed pair:
// transport client plus result signer plus validated
// enrolment material.
type Snapshot struct {
	Client      *Client
	Material    Material
	SigningKey  ed25519.PrivateKey
	SignerKeyID string
}

// Holder is the atomic snapshot cell swapped on identity
// renewal commit and on accepted CA-bundle pool changes.
type Holder struct {
	snap atomic.Pointer[Snapshot]
}

// NewHolder builds a holder holding snap.
func NewHolder(snap Snapshot) *Holder {
	h := &Holder{}
	s := snap
	h.snap.Store(&s)
	return h
}

// Get returns the current snapshot (a copy of the cell's
// value; the client pointer inside is shared by design).
func (h *Holder) Get() Snapshot {
	if h == nil {
		return Snapshot{}
	}
	s := h.snap.Load()
	if s == nil {
		return Snapshot{}
	}
	return *s
}

// Swap atomically replaces the held snapshot.
func (h *Holder) Swap(snap Snapshot) {
	if h == nil {
		return
	}
	s := snap
	h.snap.Store(&s)
}

// Client returns the current snapshot's client, or nil.
func (h *Holder) Client() *Client {
	return h.Get().Client
}

func (h *Holder) current() (*Client, error) {
	c := h.Client()
	if c == nil {
		return nil, transportError("holder-unset", 0, 0, errors.New("transport: holder has no client"))
	}
	return c, nil
}

// Do delegates to the current snapshot's client.
func (h *Holder) Do(ctx context.Context, call Call) (Result, error) {
	c, err := h.current()
	if err != nil {
		return Result{}, err
	}
	return c.Do(ctx, call)
}

// Heartbeat delegates to the current snapshot's client.
func (h *Holder) Heartbeat(ctx context.Context, provider StatusProvider, startedAt time.Time, configuredInterval time.Duration) (HeartbeatResult, error) {
	c, err := h.current()
	if err != nil {
		return HeartbeatResult{}, err
	}
	return c.Heartbeat(ctx, provider, startedAt, configuredInterval)
}

// ClientCertificateValidAt delegates to the current
// snapshot's client (false when unset).
func (h *Holder) ClientCertificateValidAt(t time.Time) bool {
	c := h.Client()
	return c != nil && c.ClientCertificateValidAt(t)
}

// ServerName delegates to the current snapshot's client.
func (h *Holder) ServerName() string {
	c := h.Client()
	if c == nil {
		return ""
	}
	return c.ServerName()
}

// CloseIdleConnections closes the current snapshot
// client's idle connections.
func (h *Holder) CloseIdleConnections() {
	if c := h.Client(); c != nil {
		c.CloseIdleConnections()
	}
}
