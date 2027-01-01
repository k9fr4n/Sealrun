package jobs

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const operateCommand = "test.operate"

type pipelineVector struct {
	Name                  string         `json:"name"`
	Risk                  string         `json:"risk"`
	DataSensitivity       string         `json:"data_sensitivity"`
	Policy                string         `json:"policy"`
	Parameters            map[string]any `json:"parameters"`
	OperatorAuthorisation bool           `json:"operator_authorisation"`
	Jobs                  int            `json:"jobs"`
	Code                  string         `json:"code"`
}

const gatedSchema = `{"type":"object","properties":{"with_paths":{"type":"boolean"}},"required":[],"additional_properties":false}`

// operateEnv wires a command that exists only in test code, compiled
// into an injected contract set.
func operateEnv(t *testing.T, risk, sensitivity, policyText string) *env {
	t.Helper()
	e := newEnv(t)
	burst := 5
	if risk == catalogue.RiskSensitive {
		burst = 1
	}
	contracts, err := catalogue.NewContracts(catalogue.Contract{
		ID: operateCommand, SchemaVersion: 1, Risk: risk,
		DataSensitivity: sensitivity, Platforms: []string{"linux", "windows"},
		TimeoutCapSeconds: 30, OutputCapBytes: 16384, RateIntervalSeconds: 60, RateBurst: burst,
		Parameters: catalogue.Schema{Type: "object", Required: []string{},
			Properties: map[string]catalogue.Property{"with_paths": {Type: "boolean"}}},
		GatedFields: []catalogue.GatedField{{Parameter: "with_paths", OptIn: "allow_mount_paths"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.contracts = contracts
	if err := e.registry.Register(fakeCommand{id: operateCommand}); err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":%q,"schema_version":1,"risk":%q,"data_sensitivity":%q,"platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":%s}]}`,
		operateCommand, risk, sensitivity, gatedSchema)
	e.publishPayload(t, []byte(payload))
	if err := os.WriteFile(e.policyPath, []byte(policyText), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

func operatePolicy(mode, extra string) string {
	return "version: 2\nmode: " + mode + "\nallowed_commands:\n  - " + operateCommand + "\n" + extra
}

func operateJob(t *testing.T, e *env, n int, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = operateCommand
		m["job_id"] = jobID(n)
		m["nonce"] = nonceFor(n)
		if mutate != nil {
			mutate(m)
		}
	})
}

func TestContractPipelineVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/pipeline-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []pipelineVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			e := operateEnv(t, v.Risk, v.DataSensitivity, v.Policy)
			var envelopes [][]byte
			for n := 1; n <= v.Jobs; n++ {
				envelopes = append(envelopes, operateJob(t, e, n, func(m map[string]any) {
					m["parameters"] = v.Parameters
					if v.OperatorAuthorisation {
						m["operator_authorisation"] = json.RawMessage(signEnvelopeRaw(operatorTestKey(), "x", []byte("{}")))
					}
				}))
			}
			e.serveEnvelopes(t, envelopes...)
			pollOnceExpect(t, e)
			admitted, events := len(e.store.admittedJobs()), e.faudit.snapshot()
			if v.Code == "" {
				if admitted != v.Jobs || len(events) != 0 {
					t.Fatalf("admitted = %d, events = %+v", admitted, events)
				}
				return
			}
			if admitted != v.Jobs-1 || len(events) != 1 || events[0].ReasonCode != v.Code {
				t.Fatalf("admitted = %d, events = %+v, want one %s", admitted, events, v.Code)
			}
		})
	}
}

func TestOperateRateLimit(t *testing.T) {
	e := operateEnv(t, catalogue.RiskOperate, "operational", operatePolicy("operate", ""))
	var envelopes [][]byte
	for n := 1; n <= 7; n++ {
		envelopes = append(envelopes, operateJob(t, e, n, nil))
	}
	e.serveEnvelopes(t, envelopes...)
	pollOnceExpect(t, e)
	if got := len(e.store.admittedJobs()); got != 5 {
		t.Fatalf("admitted = %d, want the burst of 5", got)
	}
	events := e.faudit.snapshot()
	if len(events) != 2 {
		t.Fatalf("events = %d, want one per refused job", len(events))
	}
	for _, event := range events {
		if event.ReasonCode != rejection.CodeCommandRateLimited {
			t.Errorf("reason_code = %q", event.ReasonCode)
		}
	}
}

func TestReadOnlyHourlyCapFromPolicy(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.writePolicy(t, "read-only", []string{"test.info"}, "")
	data, err := os.ReadFile(e.policyPath)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(data), "version: 1", "version: 2", 1) + "  max_read_only_jobs_per_hour: 1\n"
	if err := os.WriteFile(e.policyPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	second := e.validEnvelope(t, func(m map[string]any) { m["job_id"], m["nonce"] = jobID(2), nonceFor(2) })
	e.serveEnvelopes(t, e.validEnvelope(t, nil), second)
	pollOnceExpect(t, e)
	events := e.faudit.snapshot()
	if len(e.store.admittedJobs()) != 1 || len(events) != 1 || events[0].ReasonCode != rejection.CodeCommandRateLimited {
		t.Fatalf("admitted = %d, events = %+v", len(e.store.admittedJobs()), events)
	}
}

// The rate limit runs before the reservation: a refused sensitive job
// keeps its single-use authorisation.
func TestRateLimitedSensitiveJobKeepsAuthorisation(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	p := e.buildPoller(t)
	for range 5 {
		if !p.limiter.Allow(e.nowFn(), "test.write", time.Hour, false, 0) {
			t.Fatal("could not drain the bucket")
		}
	}
	contracts, err := catalogue.NewContracts(catalogue.Contract{
		ID: "test.write", SchemaVersion: 1, Risk: catalogue.RiskSensitive,
		DataSensitivity: catalogue.SensitivityOperational, Platforms: []string{"linux", "windows"},
		TimeoutCapSeconds: 30, OutputCapBytes: 16384, RateIntervalSeconds: 3600, RateBurst: 1,
		Parameters: sensitiveWriteContractSchema(),
	})
	if err != nil {
		t.Fatal(err)
	}
	p.commandContracts = contracts
	version2 := func(m map[string]any) { m["catalogue_version"] = 2 }
	e.publishPayload(t, []byte(`{"format_version":2,"version":2,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"test.write","schema_version":1,"risk":"sensitive","data_sensitivity":"operational","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":`+sensitiveWriteSchema+`}]}`))
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, signAuthBound(t, e, operatorTestKey(), version2), version2))
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q", outcome)
	}
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeCommandRateLimited ||
		events[0].ParametersSHA256 != canonicalWriteDigest() {
		t.Fatalf("events = %+v, want one command_rate_limited", events)
	}
	if got := e.operatorReplay.Count(); got != 0 {
		t.Errorf("replay records = %d, want 0", got)
	}
	assertNothingDispatched(t, e, fake)
}

// sensitiveWriteContractSchema is the compiled form of
// sensitiveWriteSchema.
func sensitiveWriteContractSchema() catalogue.Schema {
	var declared struct {
		Required []string `json:"required"`
	}
	_ = json.Unmarshal([]byte(sensitiveWriteSchema), &declared)
	return catalogue.Schema{Type: "object", Required: declared.Required, Properties: map[string]catalogue.Property{
		"name": {Type: "string"}, "count": {Type: "integer"}, "flag": {Type: "boolean"},
	}}
}

// A snapshot accepted under wider limits is refused at job time.
func TestJobTimeRecheckAgainstContracts(t *testing.T) {
	e := operateEnv(t, catalogue.RiskOperate, "operational", operatePolicy("operate", ""))
	entry, _ := e.contracts.Lookup(operateCommand)
	entry.TimeoutCapSeconds = 10
	tighter, err := catalogue.NewContracts(entry)
	if err != nil {
		t.Fatal(err)
	}
	e.contracts = tighter
	e.serveEnvelopes(t, operateJob(t, e, 1, nil))
	pollOnceExpect(t, e)
	events := e.faudit.snapshot()
	if len(e.store.admittedJobs()) != 0 || len(events) != 1 || events[0].ReasonCode != rejection.CodeCommandNotInCatalogue {
		t.Fatalf("admitted = %d, events = %+v", len(e.store.admittedJobs()), events)
	}
}

func TestDefaultedParametersShareOneHash(t *testing.T) {
	e := operateEnv(t, catalogue.RiskOperate, "operational", operatePolicy("operate", "data:\n  max_sensitivity: operational\n"))
	entry, _ := e.contracts.Lookup(operateCommand)
	entry.Defaults = map[string]json.RawMessage{"with_paths": json.RawMessage(`false`)}
	contracts, err := catalogue.NewContracts(entry)
	if err != nil {
		t.Fatal(err)
	}
	e.contracts = contracts
	e.serveEnvelopes(t,
		operateJob(t, e, 1, func(m map[string]any) { m["parameters"] = map[string]any{} }),
		operateJob(t, e, 2, func(m map[string]any) { m["parameters"] = map[string]any{"with_paths": false} }))
	pollOnceExpect(t, e)
	jobs := e.store.admittedJobs()
	if len(jobs) != 2 {
		t.Fatalf("admitted = %d, events = %+v", len(jobs), e.faudit.snapshot())
	}
	p := e.buildPoller(t)
	first := p.contracts().WithDefaults(operateCommand, json.RawMessage(`{}`))
	second := p.contracts().WithDefaults(operateCommand, json.RawMessage(`{"with_paths":false}`))
	if parametersSHA256(first) != parametersSHA256(second) {
		t.Errorf("hashes differ: %s %s", first, second)
	}
}

func TestCatalogueFormat1AfterFormat2(t *testing.T) {
	e := newEnv(t)
	declaration := `"id":"system.info","platforms":["linux","windows"],"risk":"read-only","max_timeout_seconds":30,"parameters":` + schemaEmpty
	e.publishPayload(t, []byte(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"schema_version":1,"data_sensitivity":"public-machine","max_output_bytes":16384,`+declaration+`}]}`))
	got := e.publishPayload(t, []byte(`{"format_version":1,"version":2,"issued_at":"2026-01-01T00:00:00Z","commands":[{`+declaration+`}]}`))
	if got.Version != 2 {
		t.Fatalf("version = %d", got.Version)
	}
}

// Run under -race: jobs read the limiter, the registry and the
// snapshot while the snapshot is swapped underneath them.
func TestJobsDuringSnapshotSwap(t *testing.T) {
	e := operateEnv(t, catalogue.RiskOperate, "operational", operatePolicy("operate", ""))
	first := e.source.Current()
	var envelopes [][]byte
	for n := 1; n <= 7; n++ {
		envelopes = append(envelopes, operateJob(t, e, n, nil))
	}
	e.serveEnvelopes(t, envelopes...)
	p := e.buildPoller(t)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				swapped := *first
				e.source.publish(&swapped)
				e.contracts.Lookup(operateCommand)
			}
		}
	}()
	outcome := mustPoll(t, p)
	close(stop)
	<-done
	if outcome != outcomeSuccess || len(e.store.admittedJobs()) != 5 {
		t.Fatalf("outcome = %q, admitted = %d", outcome, len(e.store.admittedJobs()))
	}
}
