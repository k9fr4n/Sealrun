// Package certificatesinventory implements the native
// read-only certificates.inventory command: public
// metadata of certificates in the enumerated machine
// stores only. It never returns a private key or a
// certificate body, never opens a user-profile or
// application store, and never contacts the helper.
// Sealrun's own machine identity certificate is excluded
// by fingerprint before counting, ordering or pagination
// whenever the identity provider can state it; when it
// cannot, the command fails closed to a partial null
// result rather than risk emitting it.
package certificatesinventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	schemaVersion   = 1
	maxItems        = 5000
	maxReadCerts    = 20000
	maxSubjectBytes = 512
	maxSerialChars  = 128
	maxCursorChars  = 512
	outputCapBytes  = 131072
)

// Store selectors and item stores.
const (
	storeMachine = "machine"
	storeTrust   = "trust"
	storeSystem  = "system"
	storeAll     = "all"
)

// Item is one certificates.inventory entry. Field order is
// the pinned JSON order; exactly these nine fields are
// emitted.
type Item struct {
	FingerprintSHA256 string   `json:"fingerprint_sha256"`
	Subject           string   `json:"subject"`
	Issuer            string   `json:"issuer"`
	SerialNumber      string   `json:"serial_number"`
	NotBefore         string   `json:"not_before"`
	NotAfter          string   `json:"not_after"`
	KeyUsage          []string `json:"key_usage"`
	PrivateKeyPresent *bool    `json:"private_key_present"`
	Store             string   `json:"store"`
}

// Data is the certificates.inventory result. Items is nil
// exactly when the selected store set could not be read
// at all.
type Data struct {
	datacontract.Envelope
	Items []Item            `json:"items"`
	Page  datacontract.Page `json:"page"`
}

// certRecord is one certificate in platform-neutral form:
// the bounded DER copy and its store. Key presence is
// stated only by the Windows backend (known=true); Linux
// records always carry known=false.
type certRecord struct {
	der        []byte
	store      string
	keyPresent bool
	keyKnown   bool
	keyUnknown bool // property probe failed inconclusively
	// keyReason names the inconclusive probe's aggregated
	// entry (permission_denied or source_unavailable).
	keyReason datacontract.Reason
}

// requestOptions carries the collection start instant for
// the expiry filter.
type requestOptions struct {
	collectedAt time.Time
}

// backendResult is one backend collection outcome. An
// error return is a wholesale failure (deadline before
// any store was fully read, or machinery failure); a
// result with timedOut set is rendered as a partial.
type backendResult struct {
	records    []certRecord
	itemsKnown bool
	timedOut   bool
	aggregated []datacontract.Unavailable
}

// Backend is the platform source.
type Backend interface {
	List(ctx context.Context, parent context.Context, stores []string, opts requestOptions) (backendResult, error)
}

// IdentityFingerprintProvider returns the SHA-256 hex
// fingerprint of the agent's own machine identity
// certificate. An error fails the command closed.
type IdentityFingerprintProvider func() (string, error)

// Command is the certificates.inventory implementation.
type Command struct {
	backend  Backend
	identity IdentityFingerprintProvider
	mu       sync.Mutex
	now      func() time.Time
}

// New returns the command wired for the host platform
// with the given identity-fingerprint provider. A nil
// provider fails closed (partial null result).
func New(identity IdentityFingerprintProvider) *Command {
	return &Command{backend: hostBackend(), identity: identity, now: time.Now}
}

func newCommand(backend Backend, identity IdentityFingerprintProvider, now func() time.Time) *Command {
	if now == nil {
		now = time.Now
	}
	return &Command{backend: backend, identity: identity, now: now}
}

// ID returns the command identifier.
func (c *Command) ID() string { return catalogue.CertificatesInventoryCommandID }

func parametersInvalid() error {
	return rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
}

func executionFailed() error {
	return rejection.New(rejection.CodeExecutionFailed, "command execution failed")
}

// strictObject decodes exactly one JSON object, rejecting
// duplicate keys and trailing data.
func strictObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, parametersInvalid()
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, parametersInvalid()
		}
		if _, dup := fields[key]; dup {
			return nil, parametersInvalid()
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, parametersInvalid()
	}
	return fields, nil
}

func stringField(fields map[string]json.RawMessage, name string) (string, bool, error) {
	raw, present := fields[name]
	if !present {
		return "", false, nil
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return "", true, parametersInvalid()
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, parametersInvalid()
	}
	return value, true, nil
}

// integerField reads a strict plain-integer JSON value.
func integerField(raw json.RawMessage) (int64, error) {
	text := strings.TrimSpace(string(raw))
	if !plainIntegerSyntax(text) {
		return 0, parametersInvalid()
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, parametersInvalid()
	}
	return value, nil
}

func plainIntegerSyntax(text string) bool {
	if text == "" {
		return false
	}
	start := 0
	if text[0] == '-' {
		start = 1
	}
	if start == len(text) {
		return false
	}
	if len(text)-start > 1 && text[start] == '0' {
		return false
	}
	for i := start; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

type listParams struct {
	store              string
	expiringWithinDays *int64
	limit              int
	cursor             string
}

func parseListParams(raw json.RawMessage) (listParams, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return listParams{}, parametersInvalid()
	}
	params := listParams{store: storeMachine, limit: datacontract.DefaultLimit}
	for name := range fields {
		switch name {
		case "store", "expiring_within_days", "limit", "cursor":
		default:
			return listParams{}, parametersInvalid()
		}
	}
	if value, present, err := stringField(fields, "store"); err != nil {
		return listParams{}, err
	} else if present {
		switch value {
		case storeMachine, storeTrust, storeSystem, storeAll:
			params.store = value
		default:
			return listParams{}, parametersInvalid()
		}
	}
	if rawDays, present := fields["expiring_within_days"]; present {
		value, err := integerField(rawDays)
		if err != nil || value < 0 || value > 3650 {
			return listParams{}, parametersInvalid()
		}
		days := value
		params.expiringWithinDays = &days
	}
	if rawLimit, present := fields["limit"]; present {
		value, err := integerField(rawLimit)
		if err != nil || value < 1 || value > datacontract.MaxLimit {
			return listParams{}, parametersInvalid()
		}
		params.limit = int(value)
	}
	if value, present, err := stringField(fields, "cursor"); err != nil {
		return listParams{}, err
	} else if present {
		if utf8.RuneCountInString(value) > maxCursorChars {
			return listParams{}, parametersInvalid()
		}
		params.cursor = value
	}
	return params, nil
}

// cursorBinding computes the pagination binding for the
// effective store and expiry filter (presence-aware).
func cursorBinding(params listParams) (datacontract.CursorBinding, error) {
	effective, err := json.Marshal(struct {
		Store              string `json:"store"`
		ExpiringWithinDays *int64 `json:"expiring_within_days"`
	}{params.store, params.expiringWithinDays})
	if err != nil {
		return datacontract.CursorBinding{}, executionFailed()
	}
	digest, err := datacontract.FilterSHA256(effective)
	if err != nil {
		return datacontract.CursorBinding{}, err
	}
	return datacontract.CursorBinding{
		Command:       catalogue.CertificatesInventoryCommandID,
		SchemaVersion: schemaVersion,
		FilterSHA256:  digest,
	}, nil
}

// internalDeadline derives the backend collection
// deadline from the parent deadline (reserve 10% clamped
// to [5ms, 5s], at most half the remainder), mirroring
// updates.pending.
func internalDeadline(parent context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := parent.Deadline()
	if !ok {
		return parent, func() {}
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return parent, func() {}
	}
	reserve := remaining / 10
	if reserve > 5*time.Second {
		reserve = 5 * time.Second
	}
	if reserve < 5*time.Millisecond {
		reserve = 5 * time.Millisecond
	}
	if reserve > remaining/2 {
		reserve = remaining / 2
	}
	return context.WithDeadline(parent, deadline.Add(-reserve))
}

func requestedStores(selector string) []string {
	switch selector {
	case storeMachine:
		return []string{storeMachine}
	case storeTrust:
		return []string{storeTrust}
	case storeSystem:
		return []string{storeSystem}
	}
	return []string{storeMachine, storeTrust, storeSystem}
}

// Execute runs the command. Parameter validation —
// including cursor decoding against its binding — happens
// before any backend call. collected_at is captured after
// the single-flight lock, immediately before collection.
// The identity fingerprint is resolved after those gates
// and before the backend walk; its failure fails closed.
func (c *Command) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	params, err := parseListParams(raw)
	if err != nil {
		return nil, err
	}
	if c == nil || c.backend == nil {
		return nil, executionFailed()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if params.cursor != "" {
		binding, err := cursorBinding(params)
		if err != nil {
			return nil, err
		}
		if _, err := datacontract.DecodeCursor(params.cursor, binding,
			func(key string) bool { return validSortKey(key) }); err != nil {
			return nil, err
		}
	}
	backendCtx, cancel := internalDeadline(ctx)
	defer cancel()
	c.mu.Lock()
	collectedAt := c.now()
	identityFP, fpErr := c.identityFingerprint()
	var result backendResult
	var backendErr error
	if fpErr != nil {
		result = backendResult{
			itemsKnown: false,
			aggregated: []datacontract.Unavailable{
				{Field: "items", Reason: datacontract.ReasonSourceUnavailable},
			},
		}
	} else {
		result, backendErr = c.backend.List(backendCtx, ctx, requestedStores(params.store), requestOptions{collectedAt: collectedAt})
	}
	c.mu.Unlock()
	if backendErr != nil {
		if result.timedOut && result.itemsKnown && ctx.Err() == nil {
			return c.render(params, result, identityFP, collectedAt)
		}
		return nil, backendErr
	}
	if result.timedOut && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return c.render(params, result, identityFP, collectedAt)
}

func (c *Command) identityFingerprint() (string, error) {
	if c.identity == nil {
		return "", executionFailed()
	}
	fp, err := c.identity()
	if err != nil {
		return "", err
	}
	if !validFingerprintSHA256(fp) {
		return "", executionFailed()
	}
	return fp, nil
}

// validFingerprintSHA256 reports whether fp is exactly
// 64 lowercase hex characters — the only shape the
// identity provider may return. Anything else (uppercase,
// short, non-hex) fails closed exactly like a provider
// error: no unexcluded inventory is ever emitted.
func validFingerprintSHA256(fp string) bool {
	if len(fp) != 64 {
		return false
	}
	for i := 0; i < len(fp); i++ {
		c := fp[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

type candidate struct {
	item    Item
	tuple   [3]string // notAfterKey, fingerprint, storeRank
	raw     certRecord
	entries []datacontract.Unavailable
}

func (c *Command) render(params listParams, result backendResult, identityFP string, collectedAt time.Time) (any, error) {
	unavailable := append([]datacontract.Unavailable{}, result.aggregated...)
	data := Data{Page: datacontract.Page{Limit: params.limit}}
	if !result.itemsKnown {
		data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
		serialised, err := json.Marshal(data)
		if err != nil {
			return nil, executionFailed()
		}
		if len(serialised) > outputCapBytes {
			return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
		}
		return data, nil
	}

	var cutoff *time.Time
	if params.expiringWithinDays != nil {
		t := collectedAt.Add(time.Duration(*params.expiringWithinDays) * 24 * time.Hour)
		cutoff = &t
	}

	// Exclusion (silent) and expiry filter run before
	// dedup, counting, ordering and pagination.
	seen := map[string]struct{}{}
	var candidates []candidate
	for _, rec := range result.records {
		fp := fingerprintOfDER(rec.der)
		if fp == identityFP {
			continue
		}
		cert, err := x509.ParseCertificate(rec.der)
		if err != nil {
			unavailable = append(unavailable,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
			continue
		}
		if cutoff != nil && cert.NotAfter.After(*cutoff) {
			continue
		}
		key := rec.store + "\x00" + fp
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		item, tuple, entries, ok := renderCert(cert, fp, rec)
		if !ok {
			unavailable = append(unavailable,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
			continue
		}
		candidates = append(candidates, candidate{item: item, tuple: tuple, raw: rec, entries: entries})
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return compareTuple(candidates[i].tuple, candidates[j].tuple) < 0
	})
	if len(candidates) > maxItems {
		candidates = candidates[:maxItems]
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	for _, cand := range candidates {
		unavailable = append(unavailable, cand.entries...)
	}
	binding, err := cursorBinding(params)
	if err != nil {
		return nil, err
	}
	pageItems, page, err := datacontract.Paginate(candidates, params.limit, params.cursor, binding,
		func(cand candidate) string { return sortKeyOf(cand.tuple) },
		func(key string) bool { return validSortKey(key) })
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, len(pageItems))
	for _, cand := range pageItems {
		items = append(items, cand.item)
	}
	data.Items = items
	data.Page = page
	data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
	serialised, err := json.Marshal(data)
	if err != nil {
		return nil, executionFailed()
	}
	if len(serialised) > outputCapBytes {
		return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
	}
	return data, nil
}

func fingerprintOfDER(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func storeRank(store string) string {
	switch store {
	case storeMachine:
		return "0"
	case storeTrust:
		return "1"
	case storeSystem:
		return "2"
	}
	return "3"
}

func sortKeyOf(tuple [3]string) string {
	return tuple[0] + "|" + tuple[1] + "|" + tuple[2]
}

func validSortKey(key string) bool {
	parts := strings.Split(key, "|")
	if len(parts) != 3 || len(parts[0]) != 20 || len(parts[1]) != 64 {
		return false
	}
	for i := 0; i < len(parts[0]); i++ {
		if parts[0][i] < '0' || parts[0][i] > '9' {
			return false
		}
	}
	for i := 0; i < len(parts[1]); i++ {
		c := parts[1][i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	switch parts[2] {
	case "0", "1", "2":
		return true
	}
	return false
}

func compareTuple(a, b [3]string) int {
	if c := strings.Compare(a[0], b[0]); c != 0 {
		return c
	}
	if c := strings.Compare(a[1], b[1]); c != 0 {
		return c
	}
	return strings.Compare(a[2], b[2])
}

// renderCert maps one parsed certificate to its item
// shape. ok=false means the item is dropped as invalid
// source data (serial unrepresentable or validity outside
// the representable range).
func renderCert(cert *x509.Certificate, fp string, rec certRecord) (Item, [3]string, []datacontract.Unavailable, bool) {
	serial, ok := serialHex(cert)
	if !ok {
		return Item{}, [3]string{}, nil, false
	}
	if cert.NotBefore.Year() < 1 || cert.NotAfter.Year() > 9999 {
		return Item{}, [3]string{}, nil, false
	}
	var entries []datacontract.Unavailable
	add := func(field string, reason datacontract.Reason) {
		entries = append(entries, datacontract.Unavailable{Field: field, Reason: reason})
	}
	clean := func(value string, field string) string {
		value = sanitiseText(value)
		if len(value) > maxSubjectBytes {
			add(field, datacontract.ReasonTruncated)
			value = truncateUTF8Bytes(value, maxSubjectBytes)
		}
		return value
	}
	item := Item{
		FingerprintSHA256: fp,
		Subject:           clean(cert.Subject.String(), "items[].subject"),
		Issuer:            clean(cert.Issuer.String(), "items[].issuer"),
		SerialNumber:      serial,
		NotBefore:         cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:          cert.NotAfter.UTC().Format(time.RFC3339),
		KeyUsage:          mapKeyUsage(cert),
		Store:             rec.store,
	}
	if rec.keyKnown {
		v := rec.keyPresent
		item.PrivateKeyPresent = &v
	} else if rec.keyUnknown {
		reason := rec.keyReason
		if reason == "" {
			reason = datacontract.ReasonSourceUnavailable
		}
		add("items[].private_key_present", reason)
	} else {
		add("items[].private_key_present", datacontract.ReasonNotSupported)
	}
	// Tuple: seconds since year 1 zero-padded (byte order
	// matches chronological order), fingerprint, store rank.
	return item, [3]string{fmt.Sprintf("%020d", cert.NotAfter.Unix()+62135596800), fp, storeRank(rec.store)}, entries, true
}

func serialHex(cert *x509.Certificate) (string, bool) {
	raw := cert.SerialNumber.Bytes()
	if len(raw) == 0 {
		return "00", true
	}
	encoded := hex.EncodeToString(raw)
	if len(encoded)%2 == 1 {
		encoded = "0" + encoded
	}
	if len(encoded) > maxSerialChars {
		return "", false
	}
	return encoded, true
}

// mapKeyUsage derives the pinned EKU vocabulary in enum
// order. Any unrecognised usage contributes one "other".
func mapKeyUsage(cert *x509.Certificate) []string {
	present := map[string]bool{}
	other := false
	known := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageServerAuth:      "server_auth",
		x509.ExtKeyUsageClientAuth:      "client_auth",
		x509.ExtKeyUsageCodeSigning:     "code_signing",
		x509.ExtKeyUsageEmailProtection: "email_protection",
		x509.ExtKeyUsageTimeStamping:    "time_stamping",
		x509.ExtKeyUsageOCSPSigning:     "ocsp_signing",
	}
	for _, usage := range cert.ExtKeyUsage {
		if name, ok := known[usage]; ok {
			present[name] = true
		} else {
			other = true
		}
	}
	if len(cert.UnknownExtKeyUsage) > 0 {
		other = true
	}
	order := []string{"server_auth", "client_auth", "code_signing", "email_protection", "time_stamping", "ocsp_signing"}
	out := []string{}
	for _, name := range order {
		if present[name] {
			out = append(out, name)
		}
	}
	if other {
		out = append(out, "other")
	}
	return out
}

// sanitiseText replaces control characters (and invalid
// UTF-8, which decodes as U+FFFD) with '?'.
func sanitiseText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r == utf8.RuneError || unicode.IsControl(r) {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// truncateUTF8Bytes truncates to at most maxBytes bytes on
// a UTF-8 boundary.
func truncateUTF8Bytes(text string, maxBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	cut := text[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}
