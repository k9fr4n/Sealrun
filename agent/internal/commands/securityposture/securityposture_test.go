package securityposture

import (
	"context"
	"encoding/json"
	"errors"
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

func (f *fakeBackend) List(_ context.Context, _ context.Context, _ requestOptions) (backendResult, error) {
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

func fixedCommand(backend Backend) *Command {
	return newCommand(backend, func() time.Time { return fixedTime })
}

func allEnabledResult() backendResult {
	var res backendResult
	for i := range res.checks {
		res.checks[i] = checkResult{state: stateEnabled}
	}
	res.checks[6].detail = "reboot_required"
	count := 3
	res.adminCount = &count
	return res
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

func TestSecurityPostureHappyPathExactSchema(t *testing.T) {
	res := allEnabledResult()
	res.checks[2].productName = "Defender"
	res.checks[2].productKnown = true
	res.checks[2].sigTime = fixedTime.Add(-2 * time.Hour)
	res.checks[2].sigKnown = true
	res.checks[1].productName = "Defender"
	res.checks[1].productKnown = true
	backend := &fakeBackend{result: res}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.SchemaVersion != 1 || data.CollectedAt != "2026-12-30T18:00:00Z" || data.Partial {
		t.Fatalf("envelope = %+v", data.Envelope)
	}
	if data.LocalAdminCount == nil || *data.LocalAdminCount != 3 {
		t.Errorf("admin count = %v", data.LocalAdminCount)
	}
	if data.Checks.Antivirus.State != "enabled" || data.Checks.Antivirus.ProductName == nil ||
		*data.Checks.Antivirus.ProductName != "Defender" || data.Checks.Antivirus.SignaturesAgeSeconds == nil ||
		*data.Checks.Antivirus.SignaturesAgeSeconds != 7200 {
		t.Errorf("antivirus = %+v", data.Checks.Antivirus)
	}
	if data.Checks.RealtimeProtection.ProductName == nil {
		t.Errorf("realtime product missing")
	}
	for _, ch := range []Check{data.Checks.Firewall, data.Checks.DiskEncryptionSystemVolume, data.Checks.SecureBoot, data.Checks.TPM} {
		if ch.ProductName != nil || ch.ProductVersion != nil || ch.SignaturesAgeSeconds != nil {
			t.Errorf("non-antivirus check carries product fields: %+v", ch)
		}
	}
	if data.Checks.RebootPending.DetailCode == nil || *data.Checks.RebootPending.DetailCode != "reboot_required" {
		t.Errorf("reboot detail = %+v", data.Checks.RebootPending.DetailCode)
	}
	raw, _ := json.Marshal(data)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schema_version", "collected_at", "partial", "unavailable", "checks", "local_admin_count"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("data missing %q", key)
		}
	}
	if len(fields) != 6 {
		t.Errorf("data fields = %v, want exactly 6", fields)
	}
	checksRaw := fields["checks"].(map[string]any)
	if len(checksRaw) != 7 {
		t.Errorf("checks keys = %v, want exactly 7", checksRaw)
	}
	for _, key := range []string{"firewall", "realtime_protection", "antivirus", "disk_encryption_system_volume", "secure_boot", "tpm", "reboot_pending"} {
		obj, ok := checksRaw[key].(map[string]any)
		if !ok || len(obj) != 5 {
			t.Errorf("check %q shape = %v", key, checksRaw[key])
		}
	}
}

func TestSecurityPostureParamsValidation(t *testing.T) {
	backend := &fakeBackend{result: allEnabledResult()}
	cmd := fixedCommand(backend)
	invalid := []string{
		`{"include_product_names":"yes"}`, `{"include_product_names":1}`, `{"include_product_names":null}`,
		`{"check":"firewall"}`, `{"checks":["firewall"]}`, `{"product":"Defender"}`, `{"volume":"C:"}`,
		`{"include_product_names":true,"include_product_names":false}`,
		`{"limit":5}`, `{"cursor":"x"}`, `{"category":"security"}`,
		`[true]`, `{`, ``,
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
	execData(t, cmd, `{}`)
	execData(t, cmd, `{"include_product_names":false}`)
	execData(t, cmd, `{"include_product_names":true}`)
}

func TestSecurityPostureSuppressionKeepsAge(t *testing.T) {
	res := allEnabledResult()
	res.checks[2].productName = "Defender"
	res.checks[2].productKnown = true
	res.checks[2].productVersion = "4.18"
	res.checks[2].versionKnown = true
	res.checks[2].sigTime = fixedTime.Add(-time.Hour)
	res.checks[2].sigKnown = true
	res.checks[1].productName = "Defender"
	res.checks[1].productKnown = true
	backend := &fakeBackend{result: res}
	data := execData(t, fixedCommand(backend), `{"include_product_names":false}`)
	if data.Checks.Antivirus.ProductName != nil || data.Checks.Antivirus.ProductVersion != nil {
		t.Errorf("suppressed product fields present: %+v", data.Checks.Antivirus)
	}
	if data.Checks.RealtimeProtection.ProductName != nil {
		t.Errorf("suppressed realtime product present")
	}
	// Age is still computed and emitted under suppression.
	if data.Checks.Antivirus.SignaturesAgeSeconds == nil || *data.Checks.Antivirus.SignaturesAgeSeconds != 3600 {
		t.Errorf("age under suppression = %v, want 3600", data.Checks.Antivirus.SignaturesAgeSeconds)
	}
	if hasEntry(data, "checks.antivirus.product_name", datacontract.ReasonTruncated) {
		t.Errorf("suppression produced a truncation entry")
	}
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "Defender") || strings.Contains(string(raw), "4.18") {
		t.Errorf("suppressed product strings leaked into result: %s", raw)
	}
}

func TestSecurityPostureProductTruncation(t *testing.T) {
	res := allEnabledResult()
	res.checks[2].productName = strings.Repeat("é", 200) // 400 bytes -> 256B cap
	res.checks[2].productKnown = true
	res.checks[2].productVersion = strings.Repeat("v", 200)
	res.checks[2].versionKnown = true
	backend := &fakeBackend{result: res}
	data := execData(t, fixedCommand(backend), `{}`)
	av := data.Checks.Antivirus
	if av.ProductName == nil || len(*av.ProductName) > 256 {
		t.Errorf("product_name bytes = %d, want ≤256", len(*av.ProductName))
	}
	if av.ProductVersion == nil || len(*av.ProductVersion) > 128 {
		t.Errorf("product_version bytes = %d, want ≤128", len(*av.ProductVersion))
	}
	if !hasEntry(data, "checks.antivirus.product_name", datacontract.ReasonTruncated) ||
		!hasEntry(data, "checks.antivirus.product_version", datacontract.ReasonTruncated) {
		t.Errorf("missing truncation entries: %+v", data.Unavailable)
	}
	if !data.Partial {
		t.Errorf("partial = false, want true")
	}
}

func TestSecurityPostureUnknownEntriesAndDetailVocab(t *testing.T) {
	res := allEnabledResult()
	res.checks[0] = checkResult{state: stateUnknown, reason: datacontract.ReasonPermissionDenied}
	res.checks[3] = checkResult{state: stateUnknown, reason: datacontract.ReasonSourceUnavailable, detail: "not_a_real_code"}
	res.checks[4] = checkResult{state: stateNotApplicable, detail: "legacy_bios"}
	res.adminCount = nil
	res.adminReason = datacontract.ReasonPermissionDenied
	backend := &fakeBackend{result: res}
	data := execData(t, fixedCommand(backend), `{}`)
	if !data.Partial {
		t.Fatalf("partial = false, want true")
	}
	if !hasEntry(data, "checks.firewall", datacontract.ReasonPermissionDenied) {
		t.Errorf("missing firewall entry")
	}
	if !hasEntry(data, "checks.disk_encryption_system_volume", datacontract.ReasonSourceUnavailable) {
		t.Errorf("missing encryption entry")
	}
	if hasEntry(data, "checks.secure_boot", datacontract.ReasonSourceUnavailable) {
		t.Errorf("not_applicable check gained an unavailable entry")
	}
	if data.Checks.DiskEncryptionSystemVolume.DetailCode != nil {
		t.Errorf("out-of-vocabulary detail leaked: %v", *data.Checks.DiskEncryptionSystemVolume.DetailCode)
	}
	if data.Checks.SecureBoot.DetailCode == nil || *data.Checks.SecureBoot.DetailCode != "legacy_bios" {
		t.Errorf("legacy detail = %+v", data.Checks.SecureBoot.DetailCode)
	}
	if data.LocalAdminCount != nil || !hasEntry(data, "local_admin_count", datacontract.ReasonPermissionDenied) {
		t.Errorf("admin = %v entries=%+v", data.LocalAdminCount, data.Unavailable)
	}
}

func TestSecurityPostureAllUnknownIsSuccess(t *testing.T) {
	var res backendResult
	for i := range res.checks {
		res.checks[i] = unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	backend := &fakeBackend{result: res}
	data := execData(t, fixedCommand(backend), `{}`)
	if !data.Partial {
		t.Fatalf("partial = false for all-unknown, want true success")
	}
	for _, entry := range data.Unavailable {
		if entry.Reason == "" {
			t.Errorf("empty reason entry")
		}
	}
	count := 0
	for _, entry := range data.Unavailable {
		if strings.HasPrefix(entry.Field, "checks.") {
			count++
		}
	}
	if count != 7 {
		t.Errorf("check entries = %d, want 7", count)
	}
}

func TestSecurityPostureSignatureAgeRules(t *testing.T) {
	res := allEnabledResult()
	// Future timestamp clamps to 0.
	res.checks[2].sigKnown = true
	res.checks[2].sigTime = fixedTime.Add(time.Hour)
	data := execData(t, fixedCommand(&fakeBackend{result: res}), `{}`)
	if data.Checks.Antivirus.SignaturesAgeSeconds == nil || *data.Checks.Antivirus.SignaturesAgeSeconds != 0 {
		t.Errorf("future sig age = %v, want clamped 0", data.Checks.Antivirus.SignaturesAgeSeconds)
	}
	// Unreadable-but-existing timestamp: null plus entry.
	res.checks[2].sigKnown = false
	res.checks[2].sigUnreadable = true
	data = execData(t, fixedCommand(&fakeBackend{result: res}), `{}`)
	if data.Checks.Antivirus.SignaturesAgeSeconds != nil {
		t.Errorf("unreadable sig age = %v, want null", data.Checks.Antivirus.SignaturesAgeSeconds)
	}
	if !hasEntry(data, "checks.antivirus.signatures_age_seconds", datacontract.ReasonSourceUnavailable) {
		t.Errorf("missing sig age entry: %+v", data.Unavailable)
	}
	// No stated timestamp: null silently.
	res.checks[2].sigUnreadable = false
	data = execData(t, fixedCommand(&fakeBackend{result: res}), `{}`)
	if hasEntry(data, "checks.antivirus.signatures_age_seconds", datacontract.ReasonSourceUnavailable) {
		t.Errorf("unstated sig timestamp gained an entry")
	}
}

func TestSecurityPostureTimeoutPartialInternalDeadline(t *testing.T) {
	// Backend that blocks on its (internal) ctx then
	// returns a source-known timeout partial: Execute
	// with the internal-deadline pattern returns the
	// partial while the parent is still live.
	res := allEnabledResult()
	for i := 3; i < 7; i++ {
		res.checks[i] = unknownCheck(datacontract.ReasonTimeout)
	}
	res.timedOut = true
	backend := &blockingBackend{result: res}
	cmd := fixedCommand(backend)
	parent, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	data, err := cmd.Execute(parent, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if parent.Err() != nil {
		t.Fatalf("parent expired at return (%v)", parent.Err())
	}
	if time.Since(start) >= 300*time.Millisecond {
		t.Fatal("returned after parent deadline")
	}
	rendered := data.(Data)
	if !rendered.Partial || !hasEntry(rendered, "checks.tpm", datacontract.ReasonTimeout) {
		t.Fatalf("envelope = %+v, want timeout partial entries", rendered.Envelope)
	}
	if rendered.Checks.Firewall.State != stateEnabled {
		t.Errorf("collected check lost: %+v", rendered.Checks.Firewall)
	}
}

type blockingBackend struct{ result backendResult }

func (b *blockingBackend) List(ctx context.Context, _ context.Context, _ requestOptions) (backendResult, error) {
	<-ctx.Done()
	return b.result, nil
}

func TestSecurityPostureWholesaleTimeout(t *testing.T) {
	backend := &fakeBackend{err: context.DeadlineExceeded}
	err := execErr(t, fixedCommand(backend), `{}`)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline propagation (wholesale)", err)
	}
}
