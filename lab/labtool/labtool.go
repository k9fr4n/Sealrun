// Package labtool is test-only lab signing tooling for the
// phase 4C installed-system proofs (issue #75): generation of
// fresh lab trust roots and the signed artefacts the merged
// agent verifies (format 2 catalogue, policy v3 files, operator
// authorisations, helper allowlists, revocation lists, mTLS
// material). It is never shipped in any package and never
// invoked by the agent or the helper at runtime. Keys it
// generates are lab test keys only and are written exclusively
// under a caller-chosen output directory.
//
// Signing formats mirror the e2e reference-server fixtures
// exactly (DSSE envelopes, payload types, key IDs). The pinned
// compiled-contract values are transcribed in contracts.go
// (Go's internal rule bars top-level lab/ code from importing
// agent/internal/*; the e2e fixtures use the same pattern). The
// agent binary is the correctness proof for the transcription:
// it refuses any catalogue that diverges from its compiled
// contracts, and the labtool smoke run exercises exactly that.
package labtool

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// RoleKey is one generated Ed25519 lab keypair and its key ID
// (lowercase hex SHA-256 of the raw public key, the merged
// DSSE keyid rule).
type RoleKey struct {
	Role  string
	Priv  ed25519.PrivateKey
	Pub   ed25519.PublicKey
	KeyID string
}

// NewRoleKey generates one fresh keypair for role.
func NewRoleKey(role string) (RoleKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return RoleKey{}, fmt.Errorf("labtool: generating %s key: %w", role, err)
	}
	return RoleKey{Role: role, Priv: priv, Pub: pub, KeyID: KeyID(pub)}, nil
}

// KeyID returns the DSSE key ID of a raw Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// PAE builds the DSSE Pre-Auth-Encoding of payloadType+payload.
func PAE(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1 ")
	buf.WriteString(strconv.Itoa(len(payloadType)))
	buf.WriteString(" ")
	buf.WriteString(payloadType)
	buf.WriteString(" ")
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteString(" ")
	buf.Write(payload)
	return buf.Bytes()
}

type dsseSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type dsseEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

// SignDSSE seals payload in a one-signature DSSE envelope under
// rk, with the pinned payload type.
func SignDSSE(rk RoleKey, payloadType string, payload []byte) ([]byte, error) {
	if len(rk.Priv) != ed25519.PrivateKeySize || len(rk.Pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("labtool: %s key is invalid", rk.Role)
	}
	sig := ed25519.Sign(rk.Priv, PAE(payloadType, payload))
	env := dsseEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSignature{{KeyID: rk.KeyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("labtool: marshalling envelope: %w", err)
	}
	return raw, nil
}

// SignDSSEKeyID is SignDSSE with an explicit envelope key ID
// (the ca revocation role signs with the certificate-DER key
// ID, the one pinned exception to the raw-key derivation).
func SignDSSEKeyID(priv ed25519.PrivateKey, keyID, payloadType string, payload []byte) ([]byte, error) {
	sig := ed25519.Sign(priv, PAE(payloadType, payload))
	env := dsseEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSignature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("labtool: marshalling envelope: %w", err)
	}
	return raw, nil
}

// NewUUIDv4 returns a fresh canonical UUIDv4 string.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("labtool: generating UUID: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

func randomSerial() (*big.Int, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b[:])
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}

// MarshalPrivateKeyPEM encodes priv as a PKCS#8 PEM block.
func MarshalPrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("labtool: marshalling private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM decodes a PKCS#8 PEM Ed25519 private key.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("labtool: no PRIVATE KEY PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("labtool: parsing private key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("labtool: not an Ed25519 private key")
	}
	return priv, nil
}

// WriteFile0600 writes data at path with owner-only
// permissions. The file is created via OpenFile and the mode
// is forced with Chmod on every write, so overwriting a
// pre-existing 0644 file (e.g. a loosened key file) tightens
// it back to 0600 instead of keeping the old mode.
func WriteFile0600(path string, data []byte) error {
	return writeFileMode(path, data, 0o600)
}

// WriteFile0644 writes data at path with world-readable permissions.
func WriteFile0644(path string, data []byte) error {
	return writeFileMode(path, data, 0o644)
}

func writeFileMode(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// RFC3339UTC renders t at second precision in UTC.
func RFC3339UTC(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}
