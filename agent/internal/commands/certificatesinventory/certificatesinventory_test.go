package certificatesinventory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

var fixedTime = time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)

type fakeBackend struct {
	mu     sync.Mutex
	result backendResult
	err    error
	calls  int
}

func (f *fakeBackend) List(_ context.Context, _ context.Context, _ []string, _ requestOptions) (backendResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.result, f.err
}

func (f *fakeBackend) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func fixedFP(fp string) IdentityFingerprintProvider {
	return func() (string, error) { return fp, nil }
}

func fixedCommand(backend Backend, fp string) *Command {
	return newCommand(backend, fixedFP(fp), func() time.Time { return fixedTime })
}

var testKey *ecdsa.PrivateKey

func init() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	testKey = key
}

func makeCert(t *testing.T, serial int64, notAfter time.Time, eku []x509.ExtKeyUsage, extraEKU []string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("Cert %d", serial), Organization: []string{"Example CA"}},
		NotBefore:    notAfter.Add(-48 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	_ = extraEKU // unknown-OID coverage uses ExtKeyUsageAny in tests
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &testKey.PublicKey, testKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func recOf(der []byte, store string) certRecord {
	return certRecord{der: der, store: store}
}

func execData(t *testing.T, cmd *Command, params string) Data {
	t.Helper()
	data, err := cmd.Execute(context.Background(), json.RawMessage(params))
	if err != nil {
		t.Fatalf("Execute(%s): %v", params, err)
	}
	rendered, ok := data.(Data)
	if !ok {
		t.Fatalf("Execute(%s) type %T", params, data)
	}
	return rendered
}

func execErr(t *testing.T, cmd *Command, params string) error {
	t.Helper()
	data, err := cmd.Execute(context.Background(), json.RawMessage(params))
	if err == nil {
		t.Fatalf("Execute(%s) unexpectedly succeeded: %+v", params, data)
	}
	if data != nil {
		t.Errorf("Execute(%s) returned data alongside error", params)
	}
	return err
}

func hasEntry(data Data, field string, reason datacontract.Reason) bool {
	for _, entry := range data.Unavailable {
		if entry.Field == field && entry.Reason == reason {
			return true
		}
	}
	return false
}

func TestCertificatesHappyPathExactFields(t *testing.T) {
	der := makeCert(t, 257, fixedTime.Add(24*time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, nil)
	rec := recOf(der, storeMachine)
	rec.keyPresent, rec.keyKnown = true, true
	backend := &fakeBackend{result: backendResult{
		records: []certRecord{rec}, itemsKnown: true,
	}}
	data := execData(t, fixedCommand(backend, strings.Repeat("0", 64)), `{}`)
	if !data.Partial && len(data.Unavailable) != 0 {
		t.Fatalf("envelope = %+v, want clean", data.Envelope)
	}
	if len(data.Items) != 1 {
		t.Fatalf("items = %+v", data.Items)
	}
	item := data.Items[0]
	wantFP := fingerprintOfDER(der)
	if item.FingerprintSHA256 != wantFP || len(item.FingerprintSHA256) != 64 {
		t.Errorf("fingerprint = %q, want %q", item.FingerprintSHA256, wantFP)
	}
	if item.SerialNumber != "0101" {
		t.Errorf("serial = %q, want 0101 (even-length hex)", item.SerialNumber)
	}
	if item.KeyUsage == nil || strings.Join(item.KeyUsage, ",") != "server_auth,client_auth" {
		t.Errorf("key_usage = %v", item.KeyUsage)
	}
	if item.PrivateKeyPresent == nil || !*item.PrivateKeyPresent {
		t.Errorf("private_key_present = %v, want true (windows probe)", item.PrivateKeyPresent)
	}
	if item.Store != "machine" || item.NotAfter != "2026-12-31T18:00:00Z" {
		t.Errorf("item = %+v", item)
	}
	raw, _ := json.Marshal(item)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 9 {
		t.Fatalf("item fields = %v, want exactly 9", fields)
	}
	if strings.Contains(string(raw), "PRIVATE") || strings.Contains(string(raw), "BEGIN") {
		t.Errorf("key material leaked into item: %s", raw)
	}
}

func TestCertificatesParamsValidation(t *testing.T) {
	backend := &fakeBackend{result: backendResult{itemsKnown: true}}
	cmd := fixedCommand(backend, strings.Repeat("0", 64))
	invalid := []string{
		`{"store":"user"}`, `{"store":""}`, `{"store":null}`, `{"store":3}`,
		`{"expiring_within_days":-1}`, `{"expiring_within_days":3651}`,
		`{"expiring_within_days":1.5}`, `{"expiring_within_days":"30"}`,
		`{"limit":0}`, `{"limit":501}`, `{"limit":null}`,
		`{"cursor":null}`, `{"cursor":"` + strings.Repeat("x", 513) + `"}`,
		`{"path":"/etc/ssl"}`, `{"thumbprint":"ab"}`, `{"include_private_key":true}`,
		`{"store":"all","store":"trust"}`, `[1]`, `{`, ``,
	}
	for _, params := range invalid {
		before := backend.callCount()
		err := execErr(t, cmd, params)
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", params, got)
		}
		if backend.callCount() != before {
			t.Errorf("Execute(%s) reached backend with invalid parameters", params)
		}
	}
	for _, params := range []string{
		`{}`, `{"store":"all"}`, `{"store":"trust"}`, `{"expiring_within_days":0}`,
		`{"expiring_within_days":3650}`, `{"limit":1}`, `{"cursor":""}`,
	} {
		execData(t, cmd, params)
	}
}

func TestCertificatesCursorPrevalidated(t *testing.T) {
	var records []certRecord
	for i := 1; i <= 5; i++ {
		records = append(records, recOf(makeCert(t, int64(i), fixedTime.Add(time.Duration(i)*24*time.Hour), nil, nil), storeMachine))
	}
	backend := &fakeBackend{result: backendResult{records: records, itemsKnown: true}}
	cmd := fixedCommand(backend, strings.Repeat("0", 64))
	first := execData(t, cmd, `{"limit":2}`)
	if first.Page.NextCursor == nil {
		t.Fatal("missing next_cursor")
	}
	cursor := *first.Page.NextCursor
	calls := backend.callCount()
	for _, params := range []string{
		fmt.Sprintf(`{"limit":2,"store":"trust","cursor":%q}`, cursor),
		fmt.Sprintf(`{"limit":2,"expiring_within_days":30,"cursor":%q}`, cursor),
		`{"limit":2,"cursor":"` + cursor[:len(cursor)-3] + `AAA"}`,
		`{"limit":2,"cursor":"hello"}`,
	} {
		err := execErr(t, cmd, params)
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", params, got)
		}
		if backend.callCount() != calls {
			t.Errorf("backend called for rejected cursor (%s)", params)
		}
	}
	execData(t, cmd, fmt.Sprintf(`{"limit":2,"cursor":%q}`, cursor))
	if backend.callCount() != calls+1 {
		t.Errorf("calls = %d, want %d", backend.callCount(), calls+1)
	}
}

func TestCertificatesIdentityExclusionSilent(t *testing.T) {
	identityDER := makeCert(t, 9001, fixedTime.Add(365*24*time.Hour), nil, nil)
	identityFP := fingerprintOfDER(identityDER)
	otherDER := makeCert(t, 42, fixedTime.Add(24*time.Hour), nil, nil)

	withIdentity := &fakeBackend{result: backendResult{
		records: []certRecord{
			recOf(identityDER, storeMachine),
			recOf(otherDER, storeMachine),
			recOf(identityDER, storeTrust),
			recOf(identityDER, storeSystem),
		},
		itemsKnown: true,
	}}
	without := &fakeBackend{result: backendResult{
		records:    []certRecord{recOf(otherDER, storeMachine)},
		itemsKnown: true,
	}}
	dataWith := execData(t, fixedCommand(withIdentity, identityFP), `{"store":"all"}`)
	dataWithout := execData(t, fixedCommand(without, identityFP), `{"store":"all"}`)
	rawWith, _ := json.Marshal(dataWith)
	rawWithout, _ := json.Marshal(dataWithout)
	if string(rawWith) != string(rawWithout) {
		t.Errorf("exclusion not silent:\n with=%s\nwithout=%s", rawWith, rawWithout)
	}
	if strings.Contains(string(rawWith), identityFP) {
		t.Errorf("identity fingerprint leaked")
	}
	if len(dataWith.Items) != 1 {
		t.Fatalf("items = %+v, want only the non-identity cert", dataWith.Items)
	}
}

func TestCertificatesIdentityProviderFailureFailsClosed(t *testing.T) {
	backend := &fakeBackend{result: backendResult{records: []certRecord{
		recOf(makeCert(t, 1, fixedTime.Add(24*time.Hour), nil, nil), storeMachine),
	}, itemsKnown: true}}
	cmd := newCommand(backend, func() (string, error) { return "", errors.New("no identity") }, func() time.Time { return fixedTime })
	data := execData(t, cmd, `{}`)
	if data.Items != nil {
		t.Fatalf("items = %+v, want null on provider failure", data.Items)
	}
	if !hasEntry(data, "items", datacontract.ReasonSourceUnavailable) {
		t.Errorf("envelope = %+v, want items source_unavailable", data.Envelope)
	}
	if backend.callCount() != 0 {
		t.Errorf("backend called despite provider failure")
	}
	// Nil provider also fails closed.
	cmd = New(nil)
	data = execData(t, cmd, `{}`)
	if data.Items != nil {
		t.Errorf("nil provider items = %+v, want null", data.Items)
	}
}

func TestCertificatesExpiryFilterBoundary(t *testing.T) {
	expired := makeCert(t, 1, fixedTime.Add(-time.Hour), nil, nil)
	atCutoff := makeCert(t, 2, fixedTime.Add(30*24*time.Hour), nil, nil)
	afterCutoff := makeCert(t, 3, fixedTime.Add(30*24*time.Hour+time.Second), nil, nil)
	backend := &fakeBackend{result: backendResult{
		records: []certRecord{
			recOf(expired, storeMachine),
			recOf(atCutoff, storeMachine),
			recOf(afterCutoff, storeMachine),
		},
		itemsKnown: true,
	}}
	cmd := fixedCommand(backend, strings.Repeat("0", 64))
	data := execData(t, cmd, `{"expiring_within_days":30}`)
	if len(data.Items) != 2 {
		t.Fatalf("items = %+v, want expired + boundary-inclusive only", data.Items)
	}
	data = execData(t, cmd, `{"expiring_within_days":0}`)
	if len(data.Items) != 1 || data.Items[0].SerialNumber != "01" {
		t.Fatalf("days=0 items = %+v, want expired only", data.Items)
	}
}

func TestCertificatesKeyUsageVariants(t *testing.T) {
	noEKU := recOf(makeCert(t, 1, fixedTime.Add(24*time.Hour), nil, nil), storeMachine)
	withEKU := recOf(makeCert(t, 2, fixedTime.Add(24*time.Hour),
		[]x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageAny}, nil), storeMachine)
	backend := &fakeBackend{result: backendResult{
		records: []certRecord{noEKU, withEKU}, itemsKnown: true,
	}}
	data := execData(t, fixedCommand(backend, strings.Repeat("0", 64)), `{}`)
	bySerial := map[string]Item{}
	for _, item := range data.Items {
		bySerial[item.SerialNumber] = item
	}
	if usage := bySerial["01"].KeyUsage; len(usage) != 0 {
		t.Errorf("no-EKU key_usage = %v, want []", usage)
	}
	if got := strings.Join(bySerial["02"].KeyUsage, ","); got != "server_auth,code_signing,other" {
		t.Errorf("EKU mapping+order = %q, want server_auth,code_signing,other", got)
	}
}

func TestCertificatesOrderingDedupAndPagination(t *testing.T) {
	soon := makeCert(t, 3, fixedTime.Add(24*time.Hour), nil, nil)
	mid := makeCert(t, 1, fixedTime.Add(72*time.Hour), nil, nil)
	late := makeCert(t, 2, fixedTime.Add(240*time.Hour), nil, nil)
	backend := &fakeBackend{result: backendResult{
		records: []certRecord{
			recOf(late, storeMachine),
			recOf(mid, storeMachine),
			recOf(soon, storeMachine),
			recOf(soon, storeMachine), // dup within store
			recOf(soon, storeTrust),   // same cert other store survives
		},
		itemsKnown: true,
	}}
	cmd := fixedCommand(backend, strings.Repeat("0", 64))
	data := execData(t, cmd, `{"store":"all","limit":2}`)
	if len(data.Items) != 2 || data.Items[0].SerialNumber != "03" {
		t.Fatalf("first page = %+v, want soonest first", data.Items)
	}
	seen := map[string]int{}
	cursor := ""
	for i := 0; i < 3; i++ {
		page := execData(t, cmd, fmt.Sprintf(`{"store":"all","limit":2,"cursor":%q}`, cursor))
		for _, item := range page.Items {
			seen[item.SerialNumber+"|"+item.Store]++
		}
		if page.Page.NextCursor == nil {
			break
		}
		cursor = *page.Page.NextCursor
	}
	if len(seen) != 4 {
		t.Fatalf("walk saw %v, want 4 unique (dup collapsed, cross-store kept)", seen)
	}
}

func TestCertificatesInvalidFingerprintFormatFailsClosed(t *testing.T) {
	for _, fp := range []string{
		strings.Repeat("A", 64), // uppercase
		strings.Repeat("a", 63), // short
		strings.Repeat("g", 64), // non-hex
		"",                      // empty
	} {
		backend := &fakeBackend{result: backendResult{records: []certRecord{
			recOf(makeCert(t, 1, fixedTime.Add(24*time.Hour), nil, nil), storeMachine),
		}, itemsKnown: true}}
		data := execData(t, fixedCommand(backend, fp), `{}`)
		if data.Items != nil {
			t.Errorf("fp %q: items = %+v, want null (fail-closed)", fp, data.Items)
		}
		if !hasEntry(data, "items", datacontract.ReasonSourceUnavailable) {
			t.Errorf("fp %q: envelope = %+v, want items source_unavailable", fp, data.Envelope)
		}
		if backend.callCount() != 0 {
			t.Errorf("fp %q: backend calls = %d, want 0 (provider validated pre-backend)", fp, backend.callCount())
		}
	}
	// A well-formed lowercase fingerprint still collects.
	backend := &fakeBackend{result: backendResult{itemsKnown: true}}
	execData(t, fixedCommand(backend, strings.Repeat("ab", 32)), `{}`)
	if backend.callCount() != 1 {
		t.Errorf("valid fp: backend calls = %d, want 1", backend.callCount())
	}
}
