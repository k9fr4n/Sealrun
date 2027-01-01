// Package protocol_test is the standard-library-only conformance harness
// for the Sealrun protocol v1 specification in this directory. It
// validates the published schemas, OpenAPI document, reason-code registry
// and conformance vectors, including DSSE verification with the
// deterministic TEST-ONLY vector keys. It is test-only code: it ships in
// no binary, imports no agent package, uses no network and never reads
// the wall clock (time-dependent vectors carry an explicit "now").
package protocol_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// pinnedSchemaFiles is the exact schema tree of protocol v1 (twenty-two files).
var pinnedSchemaFiles = []string{
	"catalogue-response.json",
	"dsse-envelope.json",
	"enrol-request.json",
	"enrol-response.json",
	"error.json",
	"heartbeat-request.json",
	"heartbeat-response.json",
	"identity-rotation-proof.json",
	"job-payload.json",
	"jobs-response.json",
	"operation-ack.json",
	"operation-update-payload.json",
	"operator-authorisation-envelope.json",
	"operator-authorisation-payload.json",
	"renewal-request.json",
	"renewal-response.json",
	"revocation-list-payload.json",
	"revocations-response.json",
	"result-ack.json",
	"result-payload.json",
	"trust-anchors-response.json",
	"trust-bundle-payload.json",
}

// schemasWithoutProtocolVersion keep the v0.1 catalogue envelope shape or
// carry no version field at all; every other schema pins const "1".
var schemasWithoutProtocolVersion = map[string]bool{
	"catalogue-response.json":              true,
	"dsse-envelope.json":                   true,
	"operator-authorisation-envelope.json": true,
	"revocation-list-payload.json":         true,
}

// allowedSchemaKeywords is the pinned JSON Schema keyword subset.
var allowedSchemaKeywords = map[string]bool{
	"type":                 true,
	"required":             true,
	"properties":           true,
	"additionalProperties": true,
	"enum":                 true,
	"const":                true,
	"pattern":              true,
	"format":               true,
	"minimum":              true,
	"maximum":              true,
	"minLength":            true,
	"maxLength":            true,
	"items":                true,
	"maxItems":             true,
	"minItems":             true,
	"$ref":                 true,
}

const (
	jobPayloadType       = "application/vnd.sealrun.job.v1+json"
	resultPayloadType    = "application/vnd.sealrun.result.v1+json"
	cataloguePayloadType = "application/vnd.sealrun.catalogue.v1+json"
	operatorPayloadType  = "application/vnd.sealrun.operator-authorisation.v1+json"
)

// registry57 is the closed reason-code list (19 v0.1 + 14 phase 2 + 13 phase 3 + 5 phase 4A + 6 phase 4B).
var registry57 = map[string]bool{
	"catalogue_missing": true, "catalogue_invalid": true, "trust_store_invalid": true,
	"catalogue_state_invalid": true, "catalogue_signature_invalid": true,
	"catalogue_unknown_key": true, "catalogue_rollback": true,
	"command_not_in_catalogue": true, "command_not_implemented": true,
	"platform_not_supported": true, "policy_missing": true, "policy_invalid": true,
	"policy_command_not_allowed": true, "policy_sensitive_not_authorised": true,
	"parameters_invalid": true, "audit_unavailable": true, "execution_failed": true,
	"execution_timeout": true, "output_too_large": true,
	"config_missing": true, "config_invalid": true, "identity_missing": true,
	"identity_invalid": true, "enrolment_rejected": true, "server_untrusted": true,
	"job_invalid": true, "job_signature_invalid": true, "job_unknown_key": true,
	"job_wrong_target": true, "job_expired": true, "job_replay": true,
	"job_state_invalid": true, "result_queue_full": true,
	"operator_authorisation_missing": true, "operator_authorisation_invalid": true,
	"operator_authorisation_unknown_key": true, "operator_authorisation_expired": true,
	"operator_authorisation_mismatch": true, "operator_authorisation_replayed": true,
	"helper_unavailable": true, "helper_rejected": true, "trust_anchor_revoked": true,
	"certificate_revoked": true, "update_invalid": true, "update_rollback": true,
	"audit_chain_invalid": true, "policy_data_not_allowed": true,
	"policy_operate_not_authorised": true, "command_rate_limited": true,
	"event_invalid": true, "event_queue_full": true,
	"operation_conflict": true, "operation_channel_unavailable": true,
	"maintenance_window_closed": true, "operation_not_found": true,
	"operation_not_cancellable": true, "process_identity_mismatch": true,
}

// wireCodes are the codes a server may send in an HTTP error body, with
// their registry retryable flag (all false).
var wireCodes = map[string]bool{
	"enrolment_rejected":    true,
	"job_invalid":           true,
	"job_signature_invalid": true,
	"job_unknown_key":       true,
	"job_wrong_target":      true,
	"job_expired":           true,
	"job_replay":            true,
}

var (
	uuidv4Re   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	hex64Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dateTimeRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$`)
	plainIntRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
)

// --- strict JSON decoding -------------------------------------------------

func strictDecode(raw []byte) (any, error) {
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, fmt.Errorf("byte-order mark present")
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("input is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing data after top-level value")
		}
		return nil, err
	}
	return v, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, fmt.Errorf("nesting deeper than 32")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := make(map[string]any)
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := ktok.(string)
				if !ok {
					return nil, fmt.Errorf("object key is not a string")
				}
				if _, dup := m[key]; dup {
					return nil, fmt.Errorf("duplicate object key %q", key)
				}
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[key] = val
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return m, nil
		case '[':
			arr := []any{}
			for dec.More() {
				val, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		return nil, fmt.Errorf("unexpected delimiter %q", string(t))
	case string, bool, nil, json.Number:
		return tok, nil
	}
	return nil, fmt.Errorf("unexpected token %T", tok)
}

// --- schema subset audit ---------------------------------------------------

func auditSchema(name string, schema any, schemas map[string]any) error {
	m, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("schema %s: not an object", name)
	}
	for key, val := range m {
		if !allowedSchemaKeywords[key] {
			return fmt.Errorf("schema %s: keyword %q is outside the pinned subset", name, key)
		}
		switch key {
		case "properties":
			if _, has := m["additionalProperties"]; !has {
				return fmt.Errorf("schema %s: object with properties lacks additionalProperties", name)
			}
			if ap, _ := m["additionalProperties"].(bool); !ap {
				// additionalProperties: false is the pinned form.
			} else {
				return fmt.Errorf("schema %s: additionalProperties must be false on defined objects", name)
			}
			props, _ := val.(map[string]any)
			for _, sub := range props {
				if err := auditSchema(name, sub, schemas); err != nil {
					return err
				}
			}
		case "items":
			if err := auditSchema(name, val, schemas); err != nil {
				return err
			}
		case "$ref":
			ref, _ := val.(string)
			base := strings.TrimPrefix(ref, "./schemas/")
			if _, ok := schemas[base]; !ok || strings.Contains(ref, "/") && !strings.HasPrefix(ref, "./schemas/") {
				return fmt.Errorf("schema %s: $ref %q is not a pinned sibling schema file", name, ref)
			}
			if !strings.HasPrefix(ref, "./schemas/") && ref != base {
				return fmt.Errorf("schema %s: $ref %q is not a pinned sibling schema file", name, ref)
			}
		}
	}
	return nil
}

// --- schema validation -----------------------------------------------------

func toRat(n json.Number) (*big.Rat, bool) {
	r, ok := new(big.Rat).SetString(n.String())
	return r, ok
}

func valuesEqual(a, b any) bool {
	an, aok := a.(json.Number)
	bn, bok := b.(json.Number)
	if aok && bok {
		ar, aok2 := toRat(an)
		br, bok2 := toRat(bn)
		return aok2 && bok2 && ar.Cmp(br) == 0
	}
	if aok != bok {
		return false
	}
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(ab, bb)
}

func schemaInt(sch map[string]any, key string) (int64, bool) {
	n, ok := sch[key].(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil
}

func validateValue(schemas map[string]any, schema any, value any, path string) error {
	sch, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: schema is not an object", path)
	}
	for key := range sch {
		if !allowedSchemaKeywords[key] {
			return fmt.Errorf("%s: keyword %q outside the pinned subset", path, key)
		}
	}
	if refv, has := sch["$ref"]; has {
		ref, _ := refv.(string)
		base := strings.TrimPrefix(ref, "./schemas/")
		target, ok := schemas[base]
		if !ok {
			return fmt.Errorf("%s: unresolved $ref %q", path, ref)
		}
		return validateValue(schemas, target, value, path)
	}
	if c, has := sch["const"]; has {
		if !valuesEqual(value, c) {
			return fmt.Errorf("%s: value does not equal const %v", path, c)
		}
	}
	if e, has := sch["enum"]; has {
		list, _ := e.([]any)
		found := false
		for _, item := range list {
			if valuesEqual(value, item) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: value is not in enum", path)
		}
	}
	typ, _ := sch["type"].(string)
	switch typ {
	case "object":
		if _, ok := value.(map[string]any); !ok {
			return fmt.Errorf("%s: expected object", path)
		}
	case "array":
		if _, ok := value.([]any); !ok {
			return fmt.Errorf("%s: expected array", path)
		}
	case "string":
		if _, ok := value.(string); !ok {
			return fmt.Errorf("%s: expected string", path)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("%s: expected boolean", path)
		}
	case "integer":
		n, ok := value.(json.Number)
		if !ok || !plainIntRe.MatchString(n.String()) {
			return fmt.Errorf("%s: expected plain integer", path)
		}
		if _, err := strconv.ParseInt(n.String(), 10, 64); err != nil {
			if _, ok := new(big.Int).SetString(n.String(), 10); !ok {
				return fmt.Errorf("%s: integer out of range", path)
			}
		}
	case "number":
		n, ok := value.(json.Number)
		if !ok {
			return fmt.Errorf("%s: expected number", path)
		}
		f, err := n.Float64()
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return fmt.Errorf("%s: number is not finite", path)
		}
	case "":
		// No type: any JSON value (union fields are checked semantically).
	default:
		return fmt.Errorf("%s: unknown schema type %q", path, typ)
	}

	if s, ok := value.(string); ok {
		if p, has := sch["pattern"].(string); has {
			re, err := regexp.Compile(p)
			if err != nil {
				return fmt.Errorf("%s: bad pattern: %w", path, err)
			}
			if !re.MatchString(s) {
				return fmt.Errorf("%s: string does not match pattern", path)
			}
		}
		if f, has := sch["format"].(string); has {
			switch f {
			case "uuid":
				if !uuidv4Re.MatchString(s) {
					return fmt.Errorf("%s: not a canonical lowercase UUIDv4", path)
				}
			case "date-time":
				if !dateTimeRe.MatchString(s) {
					return fmt.Errorf("%s: not RFC 3339 UTC with Z suffix", path)
				}
				if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
					return fmt.Errorf("%s: invalid date-time: %w", path, err)
				}
			default:
				return fmt.Errorf("%s: format %q outside the pinned subset", path, f)
			}
		}
		if minL, ok := schemaInt(sch, "minLength"); ok && int64(utf8.RuneCountInString(s)) < minL {
			return fmt.Errorf("%s: string shorter than minLength", path)
		}
		if maxL, ok := schemaInt(sch, "maxLength"); ok && int64(utf8.RuneCountInString(s)) > maxL {
			return fmt.Errorf("%s: string longer than maxLength", path)
		}
	}

	if n, ok := value.(json.Number); ok {
		vr, vok := toRat(n)
		if !vok {
			return fmt.Errorf("%s: number cannot be compared", path)
		}
		if bound, has := sch["minimum"].(json.Number); has {
			br, _ := toRat(bound)
			if vr.Cmp(br) < 0 {
				return fmt.Errorf("%s: number below minimum", path)
			}
		}
		if bound, has := sch["maximum"].(json.Number); has {
			br, _ := toRat(bound)
			if vr.Cmp(br) > 0 {
				return fmt.Errorf("%s: number above maximum", path)
			}
		}
	}

	if arr, ok := value.([]any); ok {
		if minI, ok := schemaInt(sch, "minItems"); ok && int64(len(arr)) < minI {
			return fmt.Errorf("%s: fewer items than minItems", path)
		}
		if maxI, ok := schemaInt(sch, "maxItems"); ok && int64(len(arr)) > maxI {
			return fmt.Errorf("%s: more items than maxItems", path)
		}
		if items, has := sch["items"]; has {
			for i, item := range arr {
				if err := validateValue(schemas, items, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}

	props, hasProps := sch["properties"].(map[string]any)
	if hasProps {
		obj, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected object for properties", path)
		}
		if req, has := sch["required"].([]any); has {
			for _, r := range req {
				key, _ := r.(string)
				v, present := obj[key]
				if !present {
					return fmt.Errorf("%s: required field %q missing", path, key)
				}
				if v == nil {
					// Null is rejected for required fields, except
					// unconstrained union fields (empty schema, e.g.
					// result error/data) whose null case the semantic
					// layer owns explicitly.
					if sub, ok := props[key].(map[string]any); !ok || len(sub) != 0 {
						return fmt.Errorf("%s: required field %q is null", path, key)
					}
				}
			}
		}
		if ap, present := sch["additionalProperties"]; present {
			if apb, ok := ap.(bool); ok && !apb {
				for key := range obj {
					if _, allowed := props[key]; !allowed {
						return fmt.Errorf("%s: unknown field %q", path, key)
					}
				}
			}
		}
		if _, present := sch["additionalProperties"]; !present {
			return fmt.Errorf("%s: defined object lacks additionalProperties", path)
		}
		for key, sub := range props {
			if v, present := obj[key]; present {
				if err := validateValue(schemas, sub, v, path+"."+key); err != nil {
					return err
				}
			}
		}
	} else if req, has := sch["required"]; has {
		_ = req
		// required without properties only occurs on objects in our schemas
		// via type object; enforce presence when value is an object.
		if obj, ok := value.(map[string]any); ok {
			if reqList, ok := req.([]any); ok {
				for _, r := range reqList {
					key, _ := r.(string)
					if _, present := obj[key]; !present {
						return fmt.Errorf("%s: required field %q missing", path, key)
					}
				}
			}
		}
	}
	return nil
}

// --- loading helpers -------------------------------------------------------

func readFile(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return b
}

func loadSchemas(t *testing.T) map[string]any {
	t.Helper()
	out := make(map[string]any)
	for _, name := range pinnedSchemaFiles {
		v, err := strictDecode(readFile(t, "schemas/"+name))
		if err != nil {
			t.Fatalf("schema %s: %v", name, err)
		}
		out[name] = v
	}
	return out
}

func canonicalB64Decode(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

func pae(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	b.Write(payload)
	return b.Bytes()
}

func parseStrictTime(s string) (time.Time, error) {
	if !dateTimeRe.MatchString(s) {
		return time.Time{}, fmt.Errorf("not RFC 3339 UTC")
	}
	return time.Parse(time.RFC3339Nano, s)
}

// --- vector file shapes ----------------------------------------------------

type expectedJob struct {
	Index   int    `json:"index"`
	Outcome string `json:"outcome"`
	Code    string `json:"code,omitempty"`
}

type expected struct {
	Outcome string        `json:"outcome"`
	Code    string        `json:"code,omitempty"`
	Jobs    []expectedJob `json:"jobs,omitempty"`
}

type vector struct {
	Name                  string           `json:"name"`
	Description           string           `json:"description"`
	Kind                  string           `json:"kind"`
	Schema                string           `json:"schema,omitempty"`
	Message               json.RawMessage  `json:"message,omitempty"`
	Reference             string           `json:"reference,omitempty"`
	Expected              expected         `json:"expected"`
	Now                   string           `json:"now,omitempty"`
	MachineID             string           `json:"machine_id,omitempty"`
	Authorization         string           `json:"authorization,omitempty"`
	PinnedPublicKeyBase64 string           `json:"pinned_public_key_base64,omitempty"`
	PinnedKeyID           string           `json:"pinned_key_id,omitempty"`
	ConfiguredCAKeyID     string           `json:"configured_ca_fingerprint,omitempty"`
	PriorResultSHA256     string           `json:"prior_result_sha256,omitempty"`
	ExpectedResultSHA256  string           `json:"expected_result_sha256,omitempty"`
	OperatorRevoked       bool             `json:"operator_revoked,omitempty"`
	Binding               *opVectorBinding `json:"binding,omitempty"`
}

type opVectorBinding struct {
	JobID               string `json:"job_id"`
	CommandID           string `json:"command_id"`
	ParametersSHA256    string `json:"parameters_sha256"`
	CatalogueVersion    int64  `json:"catalogue_version"`
	JobCatalogueVersion int64  `json:"job_catalogue_version"`
	JobIssuedAt         string `json:"job_issued_at"`
	JobExpiresAt        string `json:"job_expires_at"`
}

type vectorFile struct {
	Description string   `json:"description"`
	Vectors     []vector `json:"vectors"`
}

func loadVectorFile(t *testing.T, name string) []vector {
	t.Helper()
	rawBytes := readFile(t, "vectors/"+name)
	if _, err := strictDecode(rawBytes); err != nil {
		t.Fatalf("%s: strict decode: %v", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(rawBytes))
	dec.DisallowUnknownFields()
	var f vectorFile
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	seen := make(map[string]bool)
	for _, v := range f.Vectors {
		if v.Name == "" || seen[v.Name] {
			t.Fatalf("%s: duplicate or empty vector name %q", name, v.Name)
		}
		seen[v.Name] = true
		if v.Kind != "valid" && v.Kind != "invalid" {
			t.Fatalf("%s/%s: kind %q", name, v.Name, v.Kind)
		}
		if v.Expected.Outcome != "accept" && v.Expected.Outcome != "reject" {
			t.Fatalf("%s/%s: expected outcome %q", name, v.Name, v.Expected.Outcome)
		}
		if v.Kind == "valid" && v.Expected.Outcome != "accept" {
			t.Fatalf("%s/%s: valid kind must expect accept", name, v.Name)
		}
		if v.Kind == "invalid" && v.Expected.Outcome != "reject" {
			t.Fatalf("%s/%s: invalid kind must expect reject", name, v.Name)
		}
		if v.Expected.Code != "" && !registry57[v.Expected.Code] {
			t.Fatalf("%s/%s: expected code %q outside the closed registry", name, v.Name, v.Expected.Code)
		}
	}
	return f.Vectors
}

func requireVectorNames(t *testing.T, file string, vecs []vector, names ...string) {
	t.Helper()
	have := make(map[string]bool)
	for _, v := range vecs {
		have[v.Name] = true
	}
	for _, n := range names {
		if !have[n] {
			t.Errorf("%s: pinned vector %q missing", file, n)
		}
	}
}

// verdict is a processing outcome: Code "" means accept.
type verdict struct {
	Code string
	Jobs []expectedJob // per-job outcomes for batches, when applicable
}

func checkVerdict(t *testing.T, file string, v vector, got verdict, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s/%s: harness error: %v", file, v.Name, err)
	}
	switch v.Expected.Outcome {
	case "accept":
		if got.Code != "" {
			t.Errorf("%s/%s: expected accept, got reject %q", file, v.Name, got.Code)
		}
	case "reject":
		if got.Code != v.Expected.Code {
			t.Errorf("%s/%s: expected reject %q, got %q", file, v.Name, v.Expected.Code, got.Code)
		}
	}
	if v.Expected.Jobs != nil {
		if len(got.Jobs) != len(v.Expected.Jobs) {
			t.Errorf("%s/%s: per-job outcomes %v, want %v", file, v.Name, got.Jobs, v.Expected.Jobs)
			return
		}
		for i := range v.Expected.Jobs {
			want, have := v.Expected.Jobs[i], got.Jobs[i]
			if want.Index != have.Index || want.Outcome != have.Outcome || want.Code != have.Code {
				t.Errorf("%s/%s: job %d outcome %+v, want %+v", file, v.Name, i, have, want)
			}
		}
	}
}

func decodeMessage(v vector) (any, error) {
	if len(v.Message) == 0 {
		return nil, fmt.Errorf("vector %s has no message", v.Name)
	}
	return strictDecode(v.Message)
}

func validateAgainst(schemas map[string]any, schemaName string, value any) error {
	sch, ok := schemas[schemaName]
	if !ok {
		return fmt.Errorf("unknown schema %q", schemaName)
	}
	return validateValue(schemas, sch, value, "$")
}

// --- generic envelope processing ------------------------------------------

type envelopeParts struct {
	payloadType string
	payload     []byte
	keyid       string
	sig         []byte
}

func envelopePartsOf(envAny any) (envelopeParts, bool) {
	env, ok := envAny.(map[string]any)
	if !ok || len(env) != 3 {
		return envelopeParts{}, false
	}
	pt, _ := env["payloadType"].(string)
	pl, _ := env["payload"].(string)
	sigs, _ := env["signatures"].([]any)
	if pt == "" || pl == "" || len(sigs) != 1 {
		return envelopeParts{}, false
	}
	s0, ok := sigs[0].(map[string]any)
	if !ok || len(s0) != 2 {
		return envelopeParts{}, false
	}
	kid, _ := s0["keyid"].(string)
	sigStr, _ := s0["sig"].(string)
	payload, ok1 := canonicalB64Decode(pl)
	sig, ok2 := canonicalB64Decode(sigStr)
	if !ok1 || !ok2 || kid == "" {
		return envelopeParts{}, false
	}
	return envelopeParts{payloadType: pt, payload: payload, keyid: kid, sig: sig}, true
}

func pinnedPublicKey(v vector) (ed25519.PublicKey, error) {
	b, ok := canonicalB64Decode(v.PinnedPublicKeyBase64)
	if !ok || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("vector %s: pinned_public_key_base64 is not a canonical 32-byte key", v.Name)
	}
	return ed25519.PublicKey(b), nil
}

// --- enrol -----------------------------------------------------------------

func tokenShapeOK(auth string) bool {
	token, found := strings.CutPrefix(auth, "Bearer ")
	if !found {
		return false
	}
	if len(token) < 16 || len(token) > 512 {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 33 || token[i] > 126 {
			return false
		}
	}
	return true
}

func parsePEMCerts(s string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(s)
	for len(bytes.TrimSpace(rest)) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("undecodable PEM block")
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM block type %q is not CERTIFICATE", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

func processEnrol(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	if err := validateAgainst(schemas, v.Schema, msg); err != nil {
		return verdict{Code: "enrolment_rejected"}, nil
	}
	obj := msg.(map[string]any)
	switch v.Schema {
	case "enrol-request.json":
		if v.Authorization != "" && !tokenShapeOK(v.Authorization) {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		csrStr, _ := obj["csr_pem"].(string)
		block, rest := pem.Decode([]byte(csrStr))
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		mid, _ := obj["machine_id"].(string)
		wantURI := "urn:sealrun:machine:" + mid
		if err := csr.CheckSignature(); err != nil || csr.Subject.CommonName != mid ||
			csr.PublicKeyAlgorithm != x509.Ed25519 || len(csr.URIs) != 1 ||
			csr.URIs[0].String() != wantURI || len(csr.DNSNames) != 0 ||
			len(csr.EmailAddresses) != 0 || len(csr.IPAddresses) != 0 {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		return verdict{}, nil
	case "enrol-response.json":
		mid, _ := obj["machine_id"].(string)
		if v.MachineID != "" && mid != v.MachineID {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		keyB64, _ := obj["job_signing_public_key"].(string)
		keyBytes, ok := canonicalB64Decode(keyB64)
		if !ok || len(keyBytes) != ed25519.PublicKeySize {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		kidSum := sha256.Sum256(keyBytes)
		if hexEncode(kidSum[:]) != obj["job_signing_key_id"] {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		bundleStr, _ := obj["ca_bundle_pem"].(string)
		bundle, err := parsePEMCerts(bundleStr)
		if err != nil || len(bundle) < 1 || len(bundle) > 8 {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		foundCA := false
		for _, c := range bundle {
			if !c.IsCA || c.KeyUsage&x509.KeyUsageCertSign == 0 {
				return verdict{Code: "enrolment_rejected"}, nil
			}
			sum := sha256.Sum256(c.Raw)
			if hexEncode(sum[:]) == v.ConfiguredCAKeyID {
				foundCA = true
			}
		}
		if v.ConfiguredCAKeyID != "" && !foundCA {
			return verdict{Code: "server_untrusted"}, nil
		}
		clientStr, _ := obj["client_certificate_pem"].(string)
		clients, err := parsePEMCerts(clientStr)
		if err != nil || len(clients) != 1 {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		cert := clients[0]
		now, err := parseStrictTime(v.Now)
		if err != nil {
			return verdict{}, fmt.Errorf("vector %s: bad now: %w", v.Name, err)
		}
		roots := x509.NewCertPool()
		inter := x509.NewCertPool()
		for _, c := range bundle {
			roots.AddCert(c)
			inter.AddCert(c)
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: now}); err != nil {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		if v.PinnedPublicKeyBase64 != "" {
			pinned, err := pinnedPublicKey(v)
			if err != nil {
				return verdict{}, err
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok || !bytes.Equal(pub, pinned) {
				return verdict{Code: "enrolment_rejected"}, nil
			}
		}
		if cert.Subject.CommonName != mid || len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:sealrun:machine:"+mid {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		notAfterStr, _ := obj["certificate_not_after"].(string)
		notAfter, err := parseStrictTime(notAfterStr)
		if err != nil || !notAfter.Equal(cert.NotAfter) {
			return verdict{Code: "enrolment_rejected"}, nil
		}
		return verdict{}, nil
	}
	return verdict{}, fmt.Errorf("vector %s: unexpected enrol schema %q", v.Name, v.Schema)
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range b {
		sb.WriteByte(digits[c>>4])
		sb.WriteByte(digits[c&0x0f])
	}
	return sb.String()
}

// --- heartbeat --------------------------------------------------------------

func processHeartbeat(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	if err := validateAgainst(schemas, v.Schema, msg); err != nil {
		return verdict{Code: "job_invalid"}, nil
	}
	return verdict{}, nil
}

// --- catalogue (by reference to v0.1 vectors) -------------------------------

type v01Key struct {
	Name            string `json:"name"`
	SeedHex         string `json:"seed_hex"`
	PublicKeyBase64 string `json:"public_key_base64"`
	KeyID           string `json:"keyid"`
}

type v01PriorState struct {
	LastAcceptedVersion int64  `json:"last_accepted_version"`
	CatalogueSHA256     string `json:"catalogue_sha256"`
	SignerKeyID         string `json:"signer_key_id"`
	AcceptedAt          string `json:"accepted_at"`
}

type v01Expected struct {
	Outcome string  `json:"outcome"`
	Code    *string `json:"code"`
	Version *int64  `json:"version"`
}

type v01Vector struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Envelope    map[string]any `json:"envelope"`
	EnvelopeRaw *string        `json:"envelope_raw"`
	TrustKeyIDs []string       `json:"trust_keyids"`
	PriorState  *v01PriorState `json:"prior_state"`
	Expected    v01Expected    `json:"expected"`
}

type v01File struct {
	FormatVersion int         `json:"format_version"`
	Description   string      `json:"description"`
	TestKeys      []v01Key    `json:"test_keys"`
	Vectors       []v01Vector `json:"vectors"`
}

// processCatalogue mirrors the v0.1 verification order (envelope, trust,
// signature, payload light validation, anti-rollback). Full catalogue
// payload-schema verification remains spec/catalogue's domain.
func processCatalogue(v01 v01File, ref v01Vector) (verdict, error) {
	var envRaw []byte
	if ref.EnvelopeRaw != nil {
		envRaw = []byte(*ref.EnvelopeRaw)
	} else {
		var err error
		envRaw, err = json.Marshal(ref.Envelope)
		if err != nil {
			return verdict{}, err
		}
	}
	envAny, err := strictDecode(envRaw)
	if err != nil {
		return verdict{Code: "catalogue_invalid"}, nil
	}
	parts, ok := envelopePartsOf(envAny)
	if !ok || parts.payloadType != cataloguePayloadType || len(parts.payload) == 0 || len(parts.payload) > 512*1024 || len(parts.sig) != ed25519.SignatureSize || !hex64Re.MatchString(parts.keyid) {
		return verdict{Code: "catalogue_invalid"}, nil
	}
	trusted := false
	var pub ed25519.PublicKey
	trustedSet := make(map[string]bool)
	for _, k := range ref.TrustKeyIDs {
		trustedSet[k] = true
	}
	for _, k := range v01.TestKeys {
		if k.KeyID == parts.keyid && trustedSet[parts.keyid] {
			b, ok := canonicalB64Decode(k.PublicKeyBase64)
			if !ok || len(b) != ed25519.PublicKeySize {
				return verdict{}, fmt.Errorf("v0.1 test key %s malformed", k.Name)
			}
			pub = ed25519.PublicKey(b)
			trusted = true
		}
	}
	if !trusted {
		return verdict{Code: "catalogue_unknown_key"}, nil
	}
	if !ed25519.Verify(pub, pae(parts.payloadType, parts.payload), parts.sig) {
		return verdict{Code: "catalogue_signature_invalid"}, nil
	}
	payloadAny, err := strictDecode(parts.payload)
	if err != nil {
		return verdict{Code: "catalogue_invalid"}, nil
	}
	payload, ok := payloadAny.(map[string]any)
	if !ok || len(payload) != 4 {
		return verdict{Code: "catalogue_invalid"}, nil
	}
	fv, ok1 := payload["format_version"].(json.Number)
	ver, ok2 := payload["version"].(json.Number)
	issued, ok3 := payload["issued_at"].(string)
	commands, ok4 := payload["commands"].([]any)
	if !ok1 || !ok2 || !ok3 || !ok4 || fv.String() != "1" || len(commands) > 256 {
		return verdict{Code: "catalogue_invalid"}, nil
	}
	version, err := ver.Int64()
	if err != nil || version < 1 {
		return verdict{Code: "catalogue_invalid"}, nil
	}
	if _, err := parseStrictTime(issued); err != nil {
		return verdict{Code: "catalogue_invalid"}, nil
	}
	if ref.PriorState != nil {
		if version < ref.PriorState.LastAcceptedVersion {
			return verdict{Code: "catalogue_rollback"}, nil
		}
		if version == ref.PriorState.LastAcceptedVersion {
			sum := sha256.Sum256(parts.payload)
			if hexEncode(sum[:]) != ref.PriorState.CatalogueSHA256 {
				return verdict{Code: "catalogue_rollback"}, nil
			}
		}
	}
	return verdict{}, nil
}

// --- jobs --------------------------------------------------------------------

func processJobEnvelope(schemas map[string]any, v vector, envAny any) (string, error) {
	if err := validateAgainst(schemas, "dsse-envelope.json", envAny); err != nil {
		return "job_invalid", nil
	}
	parts, ok := envelopePartsOf(envAny)
	if !ok {
		return "job_invalid", nil
	}
	if parts.payloadType != jobPayloadType {
		return "job_invalid", nil
	}
	if len(parts.payload) == 0 || len(parts.payload) > 32*1024 || len(parts.sig) != ed25519.SignatureSize {
		return "job_invalid", nil
	}
	if parts.keyid != v.PinnedKeyID {
		return "job_unknown_key", nil
	}
	pub, err := pinnedPublicKey(v)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(pub, pae(parts.payloadType, parts.payload), parts.sig) {
		return "job_signature_invalid", nil
	}
	payloadAny, err := strictDecode(parts.payload)
	if err != nil {
		return "job_invalid", nil
	}
	if err := validateAgainst(schemas, "job-payload.json", payloadAny); err != nil {
		return "job_invalid", nil
	}
	payload := payloadAny.(map[string]any)
	mid, _ := payload["machine_id"].(string)
	if v.MachineID != "" && mid != v.MachineID {
		return "job_wrong_target", nil
	}
	issuedStr, _ := payload["issued_at"].(string)
	expiresStr, _ := payload["expires_at"].(string)
	issued, err1 := parseStrictTime(issuedStr)
	expires, err2 := parseStrictTime(expiresStr)
	if err1 != nil || err2 != nil {
		return "job_invalid", nil
	}
	if !expires.After(issued) || expires.Sub(issued) > time.Hour {
		return "job_invalid", nil
	}
	now, err := parseStrictTime(v.Now)
	if err != nil {
		return "", fmt.Errorf("vector %s: bad now: %w", v.Name, err)
	}
	if now.After(expires.Add(120 * time.Second)) {
		return "job_expired", nil
	}
	return "", nil
}

func processJob(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	if v.Schema == "jobs-response.json" {
		if err := validateAgainst(schemas, "jobs-response.json", msg); err != nil {
			return verdict{Code: "job_invalid"}, nil
		}
		obj := msg.(map[string]any)
		jobs, _ := obj["jobs"].([]any)
		out := verdict{}
		for i, job := range jobs {
			code, err := processJobEnvelope(schemas, v, job)
			if err != nil {
				return verdict{}, err
			}
			ej := expectedJob{Index: i, Outcome: "accept"}
			if code != "" {
				ej.Outcome = "reject"
				ej.Code = code
			}
			out.Jobs = append(out.Jobs, ej)
		}
		return out, nil
	}
	code, err := processJobEnvelope(schemas, v, msg)
	if err != nil {
		return verdict{}, err
	}
	return verdict{Code: code}, nil
}

// --- results -----------------------------------------------------------------

func resultSemantics(payload map[string]any) bool {
	status, _ := payload["status"].(string)
	exitNum, _ := payload["exit_code"].(json.Number)
	exitCode, err := exitNum.Int64()
	if err != nil {
		return false
	}
	errVal, present := payload["error"]
	if !present {
		return false
	}
	switch status {
	case "success":
		return exitCode == 0 && errVal == nil
	case "failed", "timeout":
		if exitCode != 1 {
			return false
		}
	case "rejected":
		if exitCode != 3 {
			return false
		}
	default:
		return false
	}
	errObj, ok := errVal.(map[string]any)
	if !ok || len(errObj) != 2 {
		return false
	}
	code, ok1 := errObj["code"].(string)
	_, ok2 := errObj["message"].(string)
	return ok1 && ok2 && registry57[code]
}

func processResult(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	if err := validateAgainst(schemas, "dsse-envelope.json", msg); err != nil {
		return verdict{Code: "job_invalid"}, nil
	}
	parts, ok := envelopePartsOf(msg)
	if !ok {
		return verdict{Code: "job_invalid"}, nil
	}
	if parts.payloadType != resultPayloadType {
		return verdict{Code: "job_invalid"}, nil
	}
	if len(parts.payload) == 0 || len(parts.payload) > 768*1024 || len(parts.sig) != ed25519.SignatureSize {
		return verdict{Code: "job_invalid"}, nil
	}
	if parts.keyid != v.PinnedKeyID {
		return verdict{Code: "job_unknown_key"}, nil
	}
	pub, err := pinnedPublicKey(v)
	if err != nil {
		return verdict{}, err
	}
	if !ed25519.Verify(pub, pae(parts.payloadType, parts.payload), parts.sig) {
		return verdict{Code: "job_signature_invalid"}, nil
	}
	payloadAny, err := strictDecode(parts.payload)
	if err != nil {
		return verdict{Code: "job_invalid"}, nil
	}
	if err := validateAgainst(schemas, "result-payload.json", payloadAny); err != nil {
		return verdict{Code: "job_invalid"}, nil
	}
	payload := payloadAny.(map[string]any)
	mid, _ := payload["machine_id"].(string)
	if v.MachineID != "" && mid != v.MachineID {
		return verdict{Code: "job_wrong_target"}, nil
	}
	if !resultSemantics(payload) {
		return verdict{Code: "job_invalid"}, nil
	}
	sum := sha256.Sum256(parts.payload)
	computed := hexEncode(sum[:])
	if v.PriorResultSHA256 != "" && computed != v.PriorResultSHA256 {
		return verdict{Code: "job_replay"}, nil
	}
	if v.ExpectedResultSHA256 != "" && computed != v.ExpectedResultSHA256 {
		return verdict{}, fmt.Errorf("vector %s: expected_result_sha256 %q != computed payload hash %q", v.Name, v.ExpectedResultSHA256, computed)
	}
	return verdict{}, nil
}

// --- errors ------------------------------------------------------------------

func errorBodyVerdict(schemas map[string]any, msg any) string {
	if err := validateAgainst(schemas, "error.json", msg); err != nil {
		return "job_invalid"
	}
	obj := msg.(map[string]any)
	errObj, ok := obj["error"].(map[string]any)
	if !ok {
		return "job_invalid"
	}
	code, _ := errObj["code"].(string)
	retryable, _ := errObj["retryable"].(bool)
	if !wireCodes[code] || retryable {
		return "job_invalid"
	}
	return ""
}

func processError(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	return verdict{Code: errorBodyVerdict(schemas, msg)}, nil
}

// --- operator authorisation (phase 3) ---------------------------------------

// processOperatorAuthorisation mirrors the pinned verification
// order (steps 14-19): envelope schema and caps, exact
// payloadType, canonical base64, known non-revoked operator
// anchor, Ed25519 over the PAE, payload schema and lifetime,
// operator_key_id consistency, exact binding, then temporal
// validity against the vector now (local clock only).
func processOperatorAuthorisation(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	if err := validateAgainst(schemas, "operator-authorisation-envelope.json", msg); err != nil {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	if len(v.Message) > 8192 {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	parts, ok := envelopePartsOf(msg)
	if !ok || parts.payloadType != operatorPayloadType {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	if len(parts.payload) == 0 || len(parts.payload) > 4096 || len(parts.sig) != ed25519.SignatureSize {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	if parts.keyid != v.PinnedKeyID {
		return verdict{Code: "operator_authorisation_unknown_key"}, nil
	}
	if v.OperatorRevoked {
		return verdict{Code: "trust_anchor_revoked"}, nil
	}
	pub, err := pinnedPublicKey(v)
	if err != nil {
		return verdict{}, err
	}
	if !ed25519.Verify(pub, pae(parts.payloadType, parts.payload), parts.sig) {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	payloadAny, err := strictDecode(parts.payload)
	if err != nil {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	if err := validateAgainst(schemas, "operator-authorisation-payload.json", payloadAny); err != nil {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	payload := payloadAny.(map[string]any)
	issuedStr, _ := payload["issued_at"].(string)
	expiresStr, _ := payload["expires_at"].(string)
	issued, err1 := parseStrictTime(issuedStr)
	expires, err2 := parseStrictTime(expiresStr)
	if err1 != nil || err2 != nil || !expires.After(issued) || expires.Sub(issued) > 900*time.Second {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	nonceStr, _ := payload["nonce"].(string)
	nonceBytes, ok := canonicalB64Decode(nonceStr)
	if !ok || len(nonceBytes) != 32 {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	opKeyID, _ := payload["operator_key_id"].(string)
	if opKeyID != parts.keyid {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	if v.Binding == nil {
		return verdict{}, fmt.Errorf("vector %s: missing binding context", v.Name)
	}
	catVersion, _ := payload["catalogue_version"].(json.Number)
	catVersionInt, err := catVersion.Int64()
	if err != nil {
		return verdict{Code: "operator_authorisation_invalid"}, nil
	}
	jobIssued, err1 := parseStrictTime(v.Binding.JobIssuedAt)
	jobExpires, err2 := parseStrictTime(v.Binding.JobExpiresAt)
	if err1 != nil || err2 != nil {
		return verdict{}, fmt.Errorf("vector %s: bad binding job window", v.Name)
	}
	machineID, _ := payload["machine_id"].(string)
	jobID, _ := payload["job_id"].(string)
	commandID, _ := payload["command_id"].(string)
	digest, _ := payload["parameters_sha256"].(string)
	if (v.MachineID != "" && machineID != v.MachineID) ||
		jobID != v.Binding.JobID ||
		commandID != v.Binding.CommandID ||
		digest != v.Binding.ParametersSHA256 ||
		catVersionInt != v.Binding.CatalogueVersion ||
		catVersionInt != v.Binding.JobCatalogueVersion ||
		issued.Before(jobIssued.Add(-120*time.Second)) ||
		expires.After(jobExpires) {
		return verdict{Code: "operator_authorisation_mismatch"}, nil
	}
	now, err := parseStrictTime(v.Now)
	if err != nil {
		return verdict{}, fmt.Errorf("vector %s: bad now: %w", v.Name, err)
	}
	if now.After(expires.Add(120*time.Second)) || issued.After(now.Add(120*time.Second)) {
		return verdict{Code: "operator_authorisation_expired"}, nil
	}
	return verdict{}, nil
}

func TestOperatorAuthorisationVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "operator-authorisation-vectors.json")
	requireVectorNames(t, "operator-authorisation-vectors.json", vecs,
		"valid-authorisation", "valid-lifetime-900", "boundary-expires-plus-120",
		"tampered-signature", "wrong-payload-type-catalogue", "wrong-payload-type-job",
		"two-signatures", "zero-signatures", "non-canonical-base64", "oversized-payload",
		"unknown-payload-field", "malformed-uuid", "malformed-nonce", "lifetime-901",
		"unknown-key", "revoked-anchor", "operator-key-id-mismatch",
		"wrong-machine", "wrong-job", "wrong-command", "digest-mismatch",
		"catalogue-version-differs-from-job", "catalogue-version-differs-from-snapshot",
		"window-not-contained", "expired", "not-yet-valid")
	if len(vecs) != 26 {
		t.Fatalf("operator-authorisation vectors = %d, want 26", len(vecs))
	}
	for _, v := range vecs {
		got, err := processOperatorAuthorisation(schemas, v)
		checkVerdict(t, "operator-authorisation-vectors.json", v, got, err)
	}
}

// --- OpenAPI check -------------------------------------------------------------

var pinnedPaths = map[string]string{
	"/v1/enrol":                  "post",
	"/v1/heartbeat":              "post",
	"/v1/catalogue":              "get",
	"/v1/jobs":                   "get",
	"/v1/jobs/{job_id}/result":   "post",
	"/v1/operations":             "post",
	"/v1/renew":                  "post",
	"/v1/trust-anchors":          "get",
	"/v1/revocations":            "get",
	"/v1/update/manifest.json":   "get",
	"/v1/update/{artefact_path}": "get",
}

func collectRefs(v any, refs map[string]bool) {
	switch t := v.(type) {
	case map[string]any:
		for key, val := range t {
			if key == "$ref" {
				if s, ok := val.(string); ok {
					refs[s] = true
				}
			}
			collectRefs(val, refs)
		}
	case []any:
		for _, item := range t {
			collectRefs(item, refs)
		}
	}
}

func checkOpenAPI(root any) error {
	obj, ok := root.(map[string]any)
	if !ok {
		return fmt.Errorf("openapi document is not an object")
	}
	if v, _ := obj["openapi"].(string); v != "3.1.0" {
		return fmt.Errorf("openapi version %q, want 3.1.0", v)
	}
	paths, ok := obj["paths"].(map[string]any)
	if !ok {
		return fmt.Errorf("openapi paths missing")
	}
	if len(paths) != len(pinnedPaths) {
		return fmt.Errorf("openapi has %d paths, want exactly %d", len(paths), len(pinnedPaths))
	}
	for path, method := range pinnedPaths {
		entry, ok := paths[path].(map[string]any)
		if !ok {
			return fmt.Errorf("openapi path %s missing", path)
		}
		if _, has := entry[method]; !has {
			return fmt.Errorf("openapi path %s lacks method %s", path, method)
		}
		if len(entry) != 1 {
			return fmt.Errorf("openapi path %s has %d methods, want exactly %s", path, len(entry), method)
		}
	}
	allowedRefs := make(map[string]bool)
	for _, name := range pinnedSchemaFiles {
		allowedRefs["./schemas/"+name] = true
	}
	refs := make(map[string]bool)
	collectRefs(root, refs)
	for ref := range refs {
		if !allowedRefs[ref] {
			return fmt.Errorf("openapi references unpinned schema %q", ref)
		}
	}
	for _, name := range pinnedSchemaFiles {
		if !refs["./schemas/"+name] {
			return fmt.Errorf("schema file %s is not referenced by openapi.json", name)
		}
	}
	return nil
}

// --- tests ---------------------------------------------------------------------

func TestSchemasSubsetAndClosure(t *testing.T) {
	schemas := loadSchemas(t)
	if len(schemas) != len(pinnedSchemaFiles) {
		t.Fatalf("loaded %d schemas, want %d", len(schemas), len(pinnedSchemaFiles))
	}
	for name, sch := range schemas {
		if err := auditSchema(name, sch, schemas); err != nil {
			t.Errorf("%v", err)
		}
		root := sch.(map[string]any)
		props, _ := root["properties"].(map[string]any)
		pv, hasPV := props["protocol_version"]
		if schemasWithoutProtocolVersion[name] {
			if hasPV {
				t.Errorf("schema %s must not carry protocol_version", name)
			}
			continue
		}
		pvMap, ok := pv.(map[string]any)
		if !ok || pvMap["const"] != "1" {
			t.Errorf("schema %s: protocol_version is not pinned to const \"1\"", name)
		}
	}
	// $ref targets inside schemas must be sibling files (jobs-response).
	jobsProps := schemas["jobs-response.json"].(map[string]any)["properties"].(map[string]any)
	jobsItems := jobsProps["jobs"].(map[string]any)["items"].(map[string]any)
	if jobsItems["$ref"] != "dsse-envelope.json" && jobsItems["$ref"] != "./schemas/dsse-envelope.json" {
		t.Errorf("jobs-response items $ref = %v, want dsse-envelope.json", jobsItems["$ref"])
	}
}

func TestOpenAPI(t *testing.T) {
	root, err := strictDecode(readFile(t, "openapi.json"))
	if err != nil {
		t.Fatalf("openapi.json: %v", err)
	}
	if err := checkOpenAPI(root); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryTableExact57(t *testing.T) {
	text := string(readFile(t, "README.md"))
	start := strings.Index(text, "## 10.")
	if start < 0 {
		t.Fatal("registry section not found")
	}
	rest := text[start:]
	end := strings.Index(rest, "Pinned wire mappings")
	if end < 0 {
		t.Fatal("wire mappings marker not found")
	}
	section := rest[:end]
	codes := map[string]bool{}
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		parts := strings.Split(line, "|")
		// leading empty, code, meaning, producer, HTTP, retryable, audit, trailing empty
		if len(parts) != 8 {
			continue
		}
		code := strings.Trim(strings.TrimSpace(parts[1]), "`")
		codes[code] = true
	}
	if len(codes) != 57 {
		t.Fatalf("registry table lists %d codes, want 57: %v", len(codes), codes)
	}
	for code := range registry57 {
		if !codes[code] {
			t.Errorf("registry table missing code %s", code)
		}
	}
	for code := range codes {
		if !registry57[code] {
			t.Errorf("registry table has unexpected code %s", code)
		}
	}
}

func TestEnrolVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "enrol-vectors.json")
	requireVectorNames(t, "enrol-vectors.json", vecs,
		"valid-request", "valid-response", "unknown-field-request", "bad-uuid-request",
		"non-utc-timestamp-response", "csr-wrong-san-request", "fingerprint-mismatch-response",
		"catalogue-key-field-response", "oversized-token-request")
	if len(vecs) != 9 {
		t.Fatalf("enrol vectors = %d, want 9", len(vecs))
	}
	for _, v := range vecs {
		got, err := processEnrol(schemas, v)
		checkVerdict(t, "enrol-vectors.json", v, got, err)
	}
}

func TestHeartbeatVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "heartbeat-vectors.json")
	requireVectorNames(t, "heartbeat-vectors.json", vecs,
		"valid-request", "valid-response", "valid-response-revocation-hint",
		"unknown-field-pushed-config-response",
		"implemented-commands-unknown-field-request", "oversized-capabilities-request",
		"negative-catalogue-version-request", "negative-next-heartbeat-hint-response",
		"valid-response-with-trust-hint", "malformed-trust-hint-response",
		"negative-trust-hint-response", "malformed-revocation-hint-response",
		"valid-request-capabilities-linux-amd64", "valid-request-capabilities-windows-arm64",
		"valid-request-capabilities-platform-restricted",
		"valid-response-update-hint", "invalid-update-hint-url-field",
		"invalid-update-hint-build-zero", "invalid-request-missing-agent-build-number",
		"invalid-request-bad-update-outcome", "valid-response-operations-optin",
		"invalid-operations-v1-nonboolean-response")
	if len(vecs) != 22 {
		t.Fatalf("heartbeat vectors = %d, want 22", len(vecs))
	}
	for _, v := range vecs {
		got, err := processHeartbeat(schemas, v)
		checkVerdict(t, "heartbeat-vectors.json", v, got, err)
	}
}

// processRenewal validates renewal request/response and
// proof payload vectors against their schemas; schema
// failures verdict identity_invalid.
func processRenewal(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	if err := validateAgainst(schemas, v.Schema, msg); err != nil {
		return verdict{Code: "identity_invalid"}, nil
	}
	return verdict{}, nil
}

func TestRenewalVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "renewal-vectors.json")
	requireVectorNames(t, "renewal-vectors.json", vecs,
		"valid-request", "unknown-field-request", "valid-response",
		"bad-uuid-response", "valid-proof-payload", "proof-unknown-field")
	if len(vecs) != 6 {
		t.Fatalf("renewal vectors = %d, want 6", len(vecs))
	}
	for _, v := range vecs {
		got, err := processRenewal(schemas, v)
		checkVerdict(t, "renewal-vectors.json", v, got, err)
	}
}

// processTrustAnchors validates trust-anchor fetch
// responses and bundle payloads; schema failures verdict
// server_untrusted (the ca-role surface code).
func processTrustAnchors(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	if err := validateAgainst(schemas, v.Schema, msg); err != nil {
		return verdict{Code: "server_untrusted"}, nil
	}
	return verdict{}, nil
}

func TestTrustBundleVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "trust-bundle-vectors.json")
	requireVectorNames(t, "trust-bundle-vectors.json", vecs,
		"valid-trust-anchors-response", "unknown-role-bundles",
		"valid-bundle-payload", "bundle-payload-three-keys",
		"bundle-payload-bad-role")
	if len(vecs) != 5 {
		t.Fatalf("trust-bundle vectors = %d, want 5", len(vecs))
	}
	for _, v := range vecs {
		got, err := processTrustAnchors(schemas, v)
		checkVerdict(t, "trust-bundle-vectors.json", v, got, err)
	}
}

func processRevocations(schemas map[string]any, v vector) (verdict, error) {
	msg, err := decodeMessage(v)
	if err != nil {
		return verdict{}, err
	}
	if err := validateAgainst(schemas, v.Schema, msg); err != nil {
		return verdict{Code: "trust_store_invalid"}, nil
	}
	return verdict{}, nil
}

func TestRevocationVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "revocations-vectors.json")
	requireVectorNames(t, "revocations-vectors.json", vecs,
		"valid-revocations-response", "valid-list-payload",
		"list-payload-bad-role", "six-envelopes-response")
	if len(vecs) != 4 {
		t.Fatalf("revocation vectors = %d, want 4", len(vecs))
	}
	for _, v := range vecs {
		got, err := processRevocations(schemas, v)
		checkVerdict(t, "revocations-vectors.json", v, got, err)
	}
}

func TestCatalogueVectors(t *testing.T) {
	vecs := loadVectorFile(t, "catalogue-vectors.json")
	requireVectorNames(t, "catalogue-vectors.json", vecs,
		"valid-envelope", "tampered-payload", "unknown-key", "rollback-pair", "wrong-payload-type")
	if len(vecs) != 5 {
		t.Fatalf("catalogue vectors = %d, want 5", len(vecs))
	}
	rawBytes := readFile(t, "../catalogue/test-vectors.json")
	dec := json.NewDecoder(bytes.NewReader(rawBytes))
	dec.DisallowUnknownFields()
	var v01 v01File
	if err := dec.Decode(&v01); err != nil {
		t.Fatalf("v0.1 catalogue vectors: %v", err)
	}
	byName := make(map[string]v01Vector)
	for _, rv := range v01.Vectors {
		byName[rv.Name] = rv
	}
	for _, v := range vecs {
		ref, ok := byName[v.Reference]
		if !ok || v.Reference == "" {
			t.Fatalf("catalogue-vectors.json/%s: reference %q not in v0.1 vectors", v.Name, v.Reference)
		}
		// The v0.1 expected outcome must agree with this vector's expected.
		v01Code := ""
		if ref.Expected.Code != nil {
			v01Code = *ref.Expected.Code
		}
		v01Outcome := "accept"
		if ref.Expected.Outcome == "rejected" {
			v01Outcome = "reject"
		}
		if v01Outcome != v.Expected.Outcome || v01Code != v.Expected.Code {
			t.Errorf("catalogue-vectors.json/%s: disagrees with v0.1 vector %s (outcome/code)", v.Name, v.Reference)
		}
		got, err := processCatalogue(v01, ref)
		checkVerdict(t, "catalogue-vectors.json", v, got, err)
	}
}

func TestJobVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "job-vectors.json")
	requireVectorNames(t, "job-vectors.json", vecs,
		"valid-signed-job", "tampered-payload", "unknown-key-id", "wrong-machine-id",
		"expired-job", "lifetime-over-3600s", "script-field-present", "unknown-field-present",
		"two-signatures", "malformed-base64-payload", "batch-of-11", "batch-one-invalid-sibling")
	if len(vecs) != 12 {
		t.Fatalf("job vectors = %d, want 12", len(vecs))
	}
	for _, v := range vecs {
		got, err := processJob(schemas, v)
		checkVerdict(t, "job-vectors.json", v, got, err)
	}
}

func TestResultVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "result-vectors.json")
	requireVectorNames(t, "result-vectors.json", vecs,
		"valid-signed-result", "tampered-payload", "wrong-key", "idempotency-hash-conflict",
		"error-non-null-on-success", "exit-code-2-present")
	if len(vecs) != 6 {
		t.Fatalf("result vectors = %d, want 6", len(vecs))
	}
	for _, v := range vecs {
		got, err := processResult(schemas, v)
		checkVerdict(t, "result-vectors.json", v, got, err)
	}
}

func TestErrorVectors(t *testing.T) {
	schemas := loadSchemas(t)
	vecs := loadVectorFile(t, "error-vectors.json")
	if len(vecs) != 8 {
		t.Fatalf("error vectors = %d, want 8 (7 wire codes + unknown)", len(vecs))
	}
	for code := range wireCodes {
		requireVectorNames(t, "error-vectors.json", vecs, "valid-"+code)
	}
	requireVectorNames(t, "error-vectors.json", vecs, "unknown-code")
	for _, v := range vecs {
		got, err := processError(schemas, v)
		checkVerdict(t, "error-vectors.json", v, got, err)
	}
}

// --- harness self-tests (drift detection proof) -------------------------------

func TestSelfTestNonSubsetKeywordFails(t *testing.T) {
	schemas := loadSchemas(t)
	bad := map[string]any{
		"type": "object",
		"anyOf": []any{
			map[string]any{"type": "object"},
		},
	}
	if err := auditSchema("synthetic.json", bad, schemas); err == nil {
		t.Fatal("schema with non-subset keyword anyOf was accepted by audit")
	}
	if err := validateValue(schemas, bad, map[string]any{}, "$"); err == nil {
		t.Fatal("schema with non-subset keyword anyOf was accepted by validator")
	}
}

func TestSelfTestExtraOpenAPIPathFails(t *testing.T) {
	root, err := strictDecode(readFile(t, "openapi.json"))
	if err != nil {
		t.Fatalf("openapi.json: %v", err)
	}
	obj := root.(map[string]any)
	paths := obj["paths"].(map[string]any)
	paths["/v1/extra"] = map[string]any{"get": map[string]any{"operationId": "extra"}}
	if err := checkOpenAPI(root); err == nil {
		t.Fatal("openapi with an extra path was accepted")
	}
}

func TestSelfTestUnknownReasonCodeFails(t *testing.T) {
	schemas := loadSchemas(t)
	msg := map[string]any{
		"protocol_version": "1",
		"request_id":       "a1b2c3d4-5e6f-4a7b-9c8d-7e6f5a4b3c2d",
		"error": map[string]any{
			"code":      "bad_request",
			"message":   "synthetic",
			"retryable": false,
		},
	}
	if got := errorBodyVerdict(schemas, msg); got != "job_invalid" {
		t.Fatalf("error body with unknown code verdict = %q, want job_invalid", got)
	}
	// And the honest wire code passes the same function.
	msg["error"].(map[string]any)["code"] = "job_invalid"
	if got := errorBodyVerdict(schemas, msg); got != "" {
		t.Fatalf("error body with wire code verdict = %q, want accept", got)
	}
}

func TestSelfTestDuplicateKeyFails(t *testing.T) {
	if _, err := strictDecode([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("duplicate object key was accepted")
	}
	if _, err := strictDecode([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatal("trailing data was accepted")
	}
}
