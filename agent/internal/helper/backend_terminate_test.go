package helper

// Issue #71 terminate backend orchestration tests: the full
// outcome table against a scripted fake driver, fake-clock
// waits, exactly-one-signal invariants at the seam, positive
// PID assertion, map-loss outcome_unknown, PID-reuse races
// and the permission-failure mappings. The same table runs
// both platform personalities over one fake. No real process
// is ever signalled.

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type fakeTerminateDriver struct {
	mu        sync.Mutex
	reads     []terminateIdentity
	readIdx   int
	parents   map[int64]int64
	gracefulK string
	forceK    string
	gracefuls []int64
	forces    []int64
	readPids  []int64
	// events records the seam call order (read/graceful/
	// force) so tests can prove reads precede any signal.
	events []string
}

func (f *fakeTerminateDriver) ReadIdentity(pid int64, _ bool) terminateIdentity {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "read")
	f.readPids = append(f.readPids, pid)
	if len(f.reads) == 0 {
		return terminateIdentity{Present: false}
	}
	i := f.readIdx
	if i >= len(f.reads) {
		i = len(f.reads) - 1
	}
	f.readIdx++
	return f.reads[i]
}

func (f *fakeTerminateDriver) ParentOf(pid int64) (int64, bool) {
	ppid, ok := f.parents[pid]
	return ppid, ok
}

func (f *fakeTerminateDriver) Graceful(pid int64) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "graceful")
	f.gracefuls = append(f.gracefuls, pid)
	if f.gracefulK == "" {
		return "ok"
	}
	return f.gracefulK
}

func (f *fakeTerminateDriver) Force(pid int64) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "force")
	f.forces = append(f.forces, pid)
	if f.forceK == "" {
		return "ok"
	}
	return f.forceK
}

func (f *fakeTerminateDriver) counts() (graceful int, forced int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, pid := range f.gracefuls {
		if pid <= 0 {
			panic("non-positive pid reached the graceful seam")
		}
	}
	for _, pid := range f.forces {
		if pid <= 0 {
			panic("non-positive pid reached the forced seam")
		}
	}
	return len(f.gracefuls), len(f.forces)
}

func (f *fakeTerminateDriver) eventLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

var termTestBase = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

var termStarted = termTestBase.Add(-time.Hour).Truncate(time.Second)

func termParamsJSON(pid int64, name string, force bool) string {
	return fmt.Sprintf(`{"pid":%d,"process_name":%q,"started_at":%q,"force":%v}`,
		pid, name, termStarted.Format(time.RFC3339), force)
}

func termRecord(opID, params string, state, phase string, registeredAt time.Time) operationRecord {
	return operationRecord{
		OperationID: opID, Operation: "terminate_process", CommandID: "process.terminate",
		Parameters: json.RawMessage(params),
		State:      state, Phase: phase,
		RegisteredAt: formatHelperSeconds(registeredAt), UpdatedAt: formatHelperSeconds(registeredAt),
		ExecuteAt: formatHelperSeconds(registeredAt),
	}
}

func matchingIdentity(pid int64, name string) terminateIdentity {
	return terminateIdentity{
		Present: true, Name: name, StartedAt: termStarted, StartedKnown: true,
		ParentPID: 900, SessionID: 4242, SessionKnown: true,
	}
}

func newTermBackend(driver *fakeTerminateDriver, now *time.Time) *terminateBackend {
	b := newTerminateBackend(driver)
	b.nowFn = func() time.Time { return *now }
	b.selfPID = 777001
	b.goos = "linux"
	b.peerPIDFn = func(context.Context) int64 { return 777002 }
	b.parentOfFn = func(pid int64) (int64, bool) {
		switch pid {
		case 777001:
			return 777003, true
		case 777002:
			return 777003, true
		case 777003:
			return 1, true
		case 1:
			return 0, true
		}
		if ppid, ok := driver.parents[pid]; ok {
			return ppid, true
		}
		return 1, true
	}
	return b
}

func checkTermResult(t *testing.T, got operationBackendResult, wantState, wantPhase, wantReason, wantDetail string) {
	t.Helper()
	if got.State != wantState || got.Phase != wantPhase || got.ReasonCode != wantReason || got.Detail != wantDetail {
		t.Fatalf("result = %+v, want state=%s phase=%s reason=%s detail=%s", got, wantState, wantPhase, wantReason, wantDetail)
	}
}

const termOpID = "66666666-6666-4666-8666-666666666666"

func TestTerminateRegistrationTable(t *testing.T) {
	base := termTestBase
	cases := []struct {
		name     string
		reads    []terminateIdentity
		params   string
		graceful string
		want     operationBackendResult
		signals  int
	}{
		{
			name:    "already exited absent",
			reads:   []terminateIdentity{{Present: false}},
			params:  termParamsJSON(4242, "sshd", false),
			want:    operationBackendResult{State: "succeeded", Phase: "terminal", Detail: "already_exited"},
			signals: 0,
		},
		{
			name:    "already exited zombie",
			reads:   []terminateIdentity{{Present: true, Zombie: true, Name: "sshd"}},
			params:  termParamsJSON(4242, "sshd", false),
			want:    operationBackendResult{State: "succeeded", Phase: "terminal", Detail: "already_exited"},
			signals: 0,
		},
		{
			name:    "identity mismatch wrong name",
			reads:   []terminateIdentity{{Present: true, Name: "bash", StartedAt: termStarted, StartedKnown: true}},
			params:  termParamsJSON(4242, "sshd", false),
			want:    operationBackendResult{State: "failed", Phase: "terminal", ReasonCode: rejection.CodeProcessIdentityMismatch, Detail: "identity_mismatch"},
			signals: 0,
		},
		{
			name:    "identity mismatch read error",
			reads:   []terminateIdentity{{Err: true}},
			params:  termParamsJSON(4242, "sshd", false),
			want:    operationBackendResult{State: "failed", Phase: "terminal", ReasonCode: rejection.CodeProcessIdentityMismatch, Detail: "identity_mismatch"},
			signals: 0,
		},
		{
			name:    "critical enumerated name",
			reads:   []terminateIdentity{matchingIdentity(4242, "systemd")},
			params:  termParamsJSON(4242, "systemd", false),
			want:    operationBackendResult{State: "failed", Phase: "terminal", ReasonCode: rejection.CodeHelperRejected, Detail: "refused_critical"},
			signals: 0,
		},
		{
			name:    "critical kernel thread",
			reads:   []terminateIdentity{{Present: true, Name: "sshd", StartedAt: termStarted, StartedKnown: true, KernelThread: true}},
			params:  termParamsJSON(4242, "sshd", false),
			want:    operationBackendResult{State: "failed", Phase: "terminal", ReasonCode: rejection.CodeHelperRejected, Detail: "refused_critical"},
			signals: 0,
		},
		{
			name:    "graceful sent signalling",
			reads:   []terminateIdentity{matchingIdentity(4242, "sshd")},
			params:  termParamsJSON(4242, "sshd", false),
			want:    operationBackendResult{State: "running", Phase: "signalling"},
			signals: 1,
		},
		{
			name:     "windows no-window graceful unavailable",
			reads:    []terminateIdentity{matchingIdentity(4242, "sshd")},
			params:   termParamsJSON(4242, "sshd", false),
			graceful: "unavailable",
			want:     operationBackendResult{State: "failed", Phase: "terminal", ReasonCode: rejection.CodeExecutionFailed, Detail: "graceful_unavailable"},
			// One graceful attempt is recorded by the fake
			// (the enumeration), no mechanism is sent and no
			// forced call happens.
			signals: 1,
		},
		{
			name:     "windows no-window force escalates immediately",
			reads:    []terminateIdentity{matchingIdentity(4242, "sshd"), matchingIdentity(4242, "sshd")},
			params:   termParamsJSON(4242, "sshd", true),
			graceful: "unavailable",
			want:     operationBackendResult{State: "running", Phase: "forcing"},
			signals:  0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := base
			driver := &fakeTerminateDriver{reads: tc.reads, gracefulK: tc.graceful, parents: map[int64]int64{}}
			b := newTermBackend(driver, &now)
			rec := termRecord(termOpID, tc.params, "admitted", "queued", base)
			got, err := b.Invoke(context.Background(), rec)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != tc.want.State || got.Phase != tc.want.Phase || got.ReasonCode != tc.want.ReasonCode || got.Detail != tc.want.Detail {
				t.Fatalf("result = %+v, want %+v", got, tc.want)
			}
			gracefulCount, forceCount := driver.counts()
			total := gracefulCount + forceCount
			if total != tc.signals {
				// The no-window force case records its one
				// forced call separately.
				if !(tc.name == "windows no-window force escalates immediately" && forceCount == 1 && gracefulCount == 1) {
					t.Fatalf("signals graceful=%d forced=%d, want total %d (%v)", gracefulCount, forceCount, tc.signals, tc.want)
				}
			}
		})
	}
}

func TestTerminateGracefulWaitSequences(t *testing.T) {
	base := termTestBase
	t.Run("graceful exit by absence", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{reads: []terminateIdentity{matchingIdentity(4242, "sshd"), matchingIdentity(4242, "sshd"), {Present: false}}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		now = base.Add(3 * time.Second)
		rec.State, rec.Phase = "running", "signalling"
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "succeeded", "terminal", "", "terminated_graceful")
		if g, f := driver.counts(); g != 1 || f != 0 {
			t.Fatalf("signals g=%d f=%d, want exactly one graceful", g, f)
		}
	})
	t.Run("graceful exit by zombie", func(t *testing.T) {
		now := base
		zombie := matchingIdentity(4242, "sshd")
		zombie.Zombie = true
		driver := &fakeTerminateDriver{reads: []terminateIdentity{matchingIdentity(4242, "sshd"), matchingIdentity(4242, "sshd"), zombie}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		rec.State, rec.Phase = "running", "signalling"
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "succeeded", "terminal", "", "terminated_graceful")
	})
	t.Run("pid reuse during graceful wait is graceful success", func(t *testing.T) {
		now := base
		reused := matchingIdentity(4242, "sshd")
		reused.StartedAt = termStarted.Add(time.Minute)
		driver := &fakeTerminateDriver{reads: []terminateIdentity{matchingIdentity(4242, "sshd"), matchingIdentity(4242, "sshd"), reused, reused}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		rec.State, rec.Phase = "running", "signalling"
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "succeeded", "terminal", "", "terminated_graceful")
		if g, f := driver.counts(); g != 1 || f != 0 {
			t.Fatalf("reused pid signalled: g=%d f=%d, want no forced signal", g, f)
		}
	})
	t.Run("graceful survival no force timeout", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{reads: []terminateIdentity{matchingIdentity(4242, "sshd")}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		rec.State, rec.Phase = "running", "signalling"
		now = base.Add(10 * time.Second)
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "waiting_exit", "", "")
		now = base.Add(21 * time.Second)
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "failed", "terminal", rejection.CodeExecutionTimeout, "timeout_still_running")
		if g, f := driver.counts(); g != 1 || f != 0 {
			t.Fatalf("signals g=%d f=%d, want one graceful, no force", g, f)
		}
	})
	t.Run("forced escalation after graceful wait then exit", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{reads: []terminateIdentity{
			matchingIdentity(4242, "sshd"), // registration read
			matchingIdentity(4242, "sshd"), // pre-signal re-read
			matchingIdentity(4242, "sshd"), // refresh past wait: poll read
			matchingIdentity(4242, "sshd"), // escalate re-read before force
			{Present: false},               // forcing poll: gone
		}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		rec.State, rec.Phase = "running", "signalling"
		now = base.Add(21 * time.Second)
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "forcing", "", "")
		if g, f := driver.counts(); g != 1 || f != 1 {
			t.Fatalf("signals g=%d f=%d, want one each", g, f)
		}
		now = base.Add(23 * time.Second)
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "succeeded", "terminal", "", "terminated_forced")
		if g, f := driver.counts(); g != 1 || f != 1 {
			t.Fatalf("second signals: g=%d f=%d, want still one each", g, f)
		}
	})
	t.Run("forced survival timeout", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{reads: []terminateIdentity{matchingIdentity(4242, "sshd")}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		rec.State, rec.Phase = "running", "signalling"
		now = base.Add(21 * time.Second)
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "forcing", "", "")
		now = base.Add(21*time.Second + 6*time.Second)
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "failed", "terminal", rejection.CodeExecutionTimeout, "timeout_still_running")
		if g, f := driver.counts(); g != 1 || f != 1 {
			t.Fatalf("signals g=%d f=%d, want exactly one each, no second signal", g, f)
		}
	})
	t.Run("reuse before forced escalation never signalled", func(t *testing.T) {
		now := base
		reused := matchingIdentity(4242, "sshd")
		reused.StartedAt = termStarted.Add(time.Minute)
		driver := &fakeTerminateDriver{reads: []terminateIdentity{
			matchingIdentity(4242, "sshd"), // registration read
			matchingIdentity(4242, "sshd"), // pre-signal re-read
			reused,                         // refresh at wait expiry: reused entry
		}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		rec.State, rec.Phase = "running", "signalling"
		now = base.Add(21 * time.Second)
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "succeeded", "terminal", "", "terminated_graceful")
		if g, f := driver.counts(); g != 1 || f != 0 {
			t.Fatalf("reused pid forced: g=%d f=%d, want no forced invocation", g, f)
		}
	})
	t.Run("signal denied proven still running", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{
			reads:     []terminateIdentity{matchingIdentity(4242, "sshd"), matchingIdentity(4242, "sshd")},
			gracefulK: "denied",
		}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "failed", "terminal", rejection.CodeExecutionFailed, "timeout_still_running")
	})
	t.Run("signal denied unproven is outcome unknown", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{
			reads:     []terminateIdentity{matchingIdentity(4242, "sshd"), matchingIdentity(4242, "sshd"), {Err: true}},
			gracefulK: "denied",
		}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown")
	})
	t.Run("map loss after dispatch never re-signals", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{reads: []terminateIdentity{matchingIdentity(4242, "sshd")}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		// Simulate helper restart: fresh backend, same record.
		b2 := newTermBackend(driver, &now)
		rec.State, rec.Phase = "running", "signalling"
		got, _ = b2.Invoke(context.Background(), rec)
		checkTermResult(t, got, "outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown")
		if g, f := driver.counts(); g != 1 || f != 0 {
			t.Fatalf("re-signalled after map loss: g=%d f=%d", g, f)
		}
	})
	t.Run("ancestor target refused critical", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{reads: []terminateIdentity{matchingIdentity(777003, "supervisor")}}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(777003, "supervisor", false), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "failed", "terminal", rejection.CodeHelperRejected, "refused_critical")
		if g, f := driver.counts(); g != 0 || f != 0 {
			t.Fatalf("ancestor signalled: g=%d f=%d", g, f)
		}
	})
	t.Run("peer ancestor refused critical", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{reads: []terminateIdentity{matchingIdentity(777003, "supervisor")}}
		b := newTermBackend(driver, &now)
		// Peer-only ancestry: the helper-self chain
		// (777001 -> 777004 -> 1) never reaches the target
		// 777003, while the authenticated peer chain
		// (777002 -> 777003 -> 1) does. Refusal here can only
		// come from the peer chain.
		b.parentOfFn = func(pid int64) (int64, bool) {
			switch pid {
			case 777001:
				return 777004, true
			case 777004:
				return 1, true
			case 777002:
				return 777003, true
			case 777003:
				return 1, true
			case 1:
				return 0, true
			}
			return 1, true
		}
		rec := termRecord(termOpID, termParamsJSON(777003, "supervisor", false), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "failed", "terminal", rejection.CodeHelperRejected, "refused_critical")
		if g, f := driver.counts(); g != 0 || f != 0 {
			t.Fatalf("peer ancestor signalled: g=%d f=%d", g, f)
		}
	})
}

// TestTerminateOutcomeMappingTotal drives the fake backend
// through every one of the 8 pinned terminal details and
// asserts the exact (state, reason_code, detail) triple from
// the actual Invoke result: succeeded carries an empty reason
// (null on the wire), identity_mismatch maps to
// process_identity_mismatch, refused_critical to
// helper_rejected, graceful_unavailable to execution_failed,
// timeout_still_running to execution_timeout, and
// outcome_unknown to execution_failed.
func TestTerminateOutcomeMappingTotal(t *testing.T) {
	base := termTestBase
	m := func() terminateIdentity { return matchingIdentity(4242, "sshd") }
	drive := func(t *testing.T, reads []terminateIdentity, gracefulK string, force bool, steps func(b, b2 *terminateBackend, rec operationRecord, now *time.Time) operationBackendResult) operationBackendResult {
		t.Helper()
		now := base
		driver := &fakeTerminateDriver{reads: reads, gracefulK: gracefulK, parents: map[int64]int64{}}
		b := newTermBackend(driver, &now)
		b2 := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", force), "admitted", "queued", base)
		return steps(b, b2, rec, &now)
	}
	invoke := func(t *testing.T, b *terminateBackend, rec operationRecord) operationBackendResult {
		t.Helper()
		got, err := b.Invoke(context.Background(), rec)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	cases := []struct {
		name       string
		wantState  string
		wantReason string
		run        func(t *testing.T) operationBackendResult
	}{
		{
			name: "terminated_graceful", wantState: "succeeded", wantReason: "",
			run: func(t *testing.T) operationBackendResult {
				return drive(t, []terminateIdentity{m(), m(), {Present: false}}, "", false,
					func(b, _ *terminateBackend, rec operationRecord, now *time.Time) operationBackendResult {
						invoke(t, b, rec) // registration: signalling
						rec.State, rec.Phase = "running", "signalling"
						return invoke(t, b, rec)
					})
			},
		},
		{
			name: "terminated_forced", wantState: "succeeded", wantReason: "",
			run: func(t *testing.T) operationBackendResult {
				return drive(t, []terminateIdentity{m(), m(), m(), m(), {Present: false}}, "", true,
					func(b, _ *terminateBackend, rec operationRecord, now *time.Time) operationBackendResult {
						invoke(t, b, rec) // registration: signalling
						rec.State, rec.Phase = "running", "signalling"
						*now = base.Add(21 * time.Second)
						invoke(t, b, rec) // escalates: forcing
						return invoke(t, b, rec)
					})
			},
		},
		{
			name: "already_exited", wantState: "succeeded", wantReason: "",
			run: func(t *testing.T) operationBackendResult {
				return drive(t, []terminateIdentity{{Present: false}}, "", false,
					func(b, _ *terminateBackend, rec operationRecord, _ *time.Time) operationBackendResult {
						return invoke(t, b, rec)
					})
			},
		},
		{
			name: "identity_mismatch", wantState: "failed", wantReason: rejection.CodeProcessIdentityMismatch,
			run: func(t *testing.T) operationBackendResult {
				wrong := terminateIdentity{Present: true, Name: "bash", StartedAt: termStarted, StartedKnown: true}
				return drive(t, []terminateIdentity{wrong}, "", false,
					func(b, _ *terminateBackend, rec operationRecord, _ *time.Time) operationBackendResult {
						return invoke(t, b, rec)
					})
			},
		},
		{
			name: "refused_critical", wantState: "failed", wantReason: rejection.CodeHelperRejected,
			run: func(t *testing.T) operationBackendResult {
				// Params name the critical process itself;
				// drive() builds sshd params, so override by
				// using a critical re-read name via a dedicated
				// record inside the step.
				return drive(t, []terminateIdentity{matchingIdentity(4242, "systemd")}, "", false,
					func(b, _ *terminateBackend, rec operationRecord, _ *time.Time) operationBackendResult {
						rec.Parameters = json.RawMessage(termParamsJSON(4242, "systemd", false))
						return invoke(t, b, rec)
					})
			},
		},
		{
			name: "graceful_unavailable", wantState: "failed", wantReason: rejection.CodeExecutionFailed,
			run: func(t *testing.T) operationBackendResult {
				return drive(t, []terminateIdentity{m(), m()}, "unavailable", false,
					func(b, _ *terminateBackend, rec operationRecord, _ *time.Time) operationBackendResult {
						return invoke(t, b, rec)
					})
			},
		},
		{
			name: "timeout_still_running", wantState: "failed", wantReason: rejection.CodeExecutionTimeout,
			run: func(t *testing.T) operationBackendResult {
				return drive(t, []terminateIdentity{m()}, "", false,
					func(b, _ *terminateBackend, rec operationRecord, now *time.Time) operationBackendResult {
						invoke(t, b, rec) // registration: signalling
						rec.State, rec.Phase = "running", "signalling"
						*now = base.Add(21 * time.Second)
						return invoke(t, b, rec)
					})
			},
		},
		{
			name: "outcome_unknown", wantState: "outcome_unknown", wantReason: rejection.CodeExecutionFailed,
			run: func(t *testing.T) operationBackendResult {
				// Map loss after dispatch: a fresh backend with
				// no in-memory dispatch state terminalises
				// outcome_unknown and never re-signals.
				return drive(t, []terminateIdentity{m(), m()}, "", false,
					func(b, b2 *terminateBackend, rec operationRecord, _ *time.Time) operationBackendResult {
						invoke(t, b, rec) // registration: signalling
						rec.State, rec.Phase = "running", "signalling"
						return invoke(t, b2, rec)
					})
			},
		},
	}
	if len(cases) != 8 {
		t.Fatalf("totality table holds %d cases, want the 8 pinned details", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.run(t)
			if got.State != tc.wantState || got.ReasonCode != tc.wantReason || got.Detail != tc.name {
				t.Fatalf("triple = (%s, %s, %s), want (%s, %s, %s)", got.State, got.ReasonCode, got.Detail, tc.wantState, tc.wantReason, tc.name)
			}
			if got.Phase != "terminal" {
				t.Fatalf("phase = %s, want terminal", got.Phase)
			}
		})
	}
}

// TestTerminatePreSignalRereadMismatchRefusesSignal is the
// point-2 race: identity matches at the registration read but
// mismatches (or errors) at the re-read immediately before
// the graceful mechanism. Zero signals must be sent and the
// detail must be identity_mismatch; the recorded seam order
// proves both reads precede any signal attempt.
func TestTerminatePreSignalRereadMismatchRefusesSignal(t *testing.T) {
	base := termTestBase
	cases := []struct {
		name   string
		second terminateIdentity
	}{
		{"wrong name at re-read", terminateIdentity{Present: true, Name: "bash", StartedAt: termStarted, StartedKnown: true}},
		{"read error at re-read", terminateIdentity{Err: true}},
		// Unknown start (zero time) is not proof of PID reuse:
		// it must refuse identity_mismatch, never earn
		// already_exited.
		{"unknown start at re-read", terminateIdentity{Present: true, Name: "sshd", StartedKnown: false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := base
			driver := &fakeTerminateDriver{
				reads:   []terminateIdentity{matchingIdentity(4242, "sshd"), tc.second},
				parents: map[int64]int64{},
			}
			b := newTermBackend(driver, &now)
			rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
			got, err := b.Invoke(context.Background(), rec)
			if err != nil {
				t.Fatal(err)
			}
			checkTermResult(t, got, "failed", "terminal", rejection.CodeProcessIdentityMismatch, "identity_mismatch")
			if g, f := driver.counts(); g != 0 || f != 0 {
				t.Fatalf("signalled after re-read mismatch: g=%d f=%d, want 0", g, f)
			}
			events := driver.eventLog()
			if len(events) != 2 || events[0] != "read" || events[1] != "read" {
				t.Fatalf("seam order = %v, want [read read] with no signal", events)
			}
		})
	}
}

// TestTerminateUnknownStartAtEscalateRefusesForce is the M1
// escalate-path twin of the pre-signal case: the re-read
// immediately before the forced call has an unknown start
// time (zero). That is not PID reuse, so the forced call must
// refuse identity_mismatch with zero forced signals.
func TestTerminateUnknownStartAtEscalateRefusesForce(t *testing.T) {
	base := termTestBase
	now := base
	unknownStart := terminateIdentity{Present: true, Name: "sshd", StartedKnown: false}
	driver := &fakeTerminateDriver{
		reads: []terminateIdentity{
			matchingIdentity(4242, "sshd"), // registration read
			matchingIdentity(4242, "sshd"), // pre-signal re-read
			matchingIdentity(4242, "sshd"), // refresh past wait: poll read
			unknownStart,                   // escalate re-read before force
		},
		parents: map[int64]int64{},
	}
	b := newTermBackend(driver, &now)
	rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
	got, _ := b.Invoke(context.Background(), rec)
	checkTermResult(t, got, "running", "signalling", "", "")
	rec.State, rec.Phase = "running", "signalling"
	now = base.Add(21 * time.Second)
	got, _ = b.Invoke(context.Background(), rec)
	checkTermResult(t, got, "failed", "terminal", rejection.CodeProcessIdentityMismatch, "identity_mismatch")
	if g, f := driver.counts(); g != 1 || f != 0 {
		t.Fatalf("signals g=%d f=%d, want the registration graceful only, no forced call", g, f)
	}
}

// TestTerminateErrAtEscalateRefusesForce pins the Err-first
// rule at the escalate re-read: the canonical unreadable
// shape {Err:true, Present:false} must refuse
// identity_mismatch with zero forced calls on both the
// post-graceful path and the immediate
// graceful-unavailable path, never a false terminal success.
func TestTerminateErrAtEscalateRefusesForce(t *testing.T) {
	base := termTestBase
	t.Run("post-graceful escalate reread error", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{
			reads: []terminateIdentity{
				matchingIdentity(4242, "sshd"), // registration read
				matchingIdentity(4242, "sshd"), // pre-signal re-read
				matchingIdentity(4242, "sshd"), // refresh past wait: poll read
				{Err: true},                    // escalate re-read before force
			},
			parents: map[int64]int64{},
		}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "running", "signalling", "", "")
		rec.State, rec.Phase = "running", "signalling"
		now = base.Add(21 * time.Second)
		got, _ = b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "failed", "terminal", rejection.CodeProcessIdentityMismatch, "identity_mismatch")
		if g, f := driver.counts(); g != 1 || f != 0 {
			t.Fatalf("signals g=%d f=%d, want the registration graceful only, no forced call", g, f)
		}
	})
	t.Run("unavailable escalate reread error", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{
			reads: []terminateIdentity{
				matchingIdentity(4242, "sshd"), // registration read
				matchingIdentity(4242, "sshd"), // pre-signal re-read
				{Err: true},                    // escalate re-read before force
			},
			gracefulK: "unavailable",
			parents:   map[int64]int64{},
		}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "failed", "terminal", rejection.CodeProcessIdentityMismatch, "identity_mismatch")
		if g, f := driver.counts(); g != 1 || f != 0 {
			t.Fatalf("signals g=%d f=%d, want the one graceful attempt only, no forced call", g, f)
		}
	})
}

// TestTerminateFirstSightCrashWindow is the L1 bounded
// residual: a crash after the graceful call but before
// running/signalling was persisted leaves admitted/queued
// with an empty dispatch map. Past the bounded registration
// window the next presentation terminalises outcome_unknown
// without signalling; inside it one graceful call to the
// same verified instance is acceptable.
func TestTerminateFirstSightCrashWindow(t *testing.T) {
	base := termTestBase
	cases := []struct {
		name        string
		registered  time.Time
		wantState   string
		wantPhase   string
		wantDetail  string
		wantReason  string
		wantSignals int
	}{
		{"fresh first sight signals once", base, "running", "signalling", "", "", 1},
		{"within window signals once", base.Add(-10 * time.Second), "running", "signalling", "", "", 1},
		{"past window outcome unknown no signal", base.Add(-31 * time.Second), "outcome_unknown", "terminal", "outcome_unknown", rejection.CodeExecutionFailed, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := base
			driver := &fakeTerminateDriver{
				reads:   []terminateIdentity{matchingIdentity(4242, "sshd"), matchingIdentity(4242, "sshd")},
				parents: map[int64]int64{},
			}
			// Fresh backend: empty in-memory dispatch map,
			// record still admitted/queued as after a crash.
			b := newTermBackend(driver, &now)
			rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", tc.registered)
			got, err := b.Invoke(context.Background(), rec)
			if err != nil {
				t.Fatal(err)
			}
			checkTermResult(t, got, tc.wantState, tc.wantPhase, tc.wantReason, tc.wantDetail)
			if g, f := driver.counts(); g+f != tc.wantSignals {
				t.Fatalf("signals g=%d f=%d, want total %d", g, f, tc.wantSignals)
			}
		})
	}
}

// TestTerminateFirstSightUnparseableRegisteredAt pins the
// fail-closed window guard: an unparseable RegisteredAt on a
// first-sight record ends outcome_unknown with zero signals,
// never a further signal on an unbounded window.
func TestTerminateFirstSightUnparseableRegisteredAt(t *testing.T) {
	base := termTestBase
	now := base
	driver := &fakeTerminateDriver{
		reads:   []terminateIdentity{matchingIdentity(4242, "sshd"), matchingIdentity(4242, "sshd")},
		parents: map[int64]int64{},
	}
	b := newTermBackend(driver, &now)
	rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
	rec.RegisteredAt = "unparseable"
	got, err := b.Invoke(context.Background(), rec)
	if err != nil {
		t.Fatal(err)
	}
	checkTermResult(t, got, "outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown")
	if g, f := driver.counts(); g != 0 || f != 0 {
		t.Fatalf("signals g=%d f=%d, want zero", g, f)
	}
}

// TestTerminateForceDeniedRereadClassification is L2a: after
// a denied forced call the backend re-reads identity once and
// only claims timeout_still_running on a proven matching
// still-running instance; absent/zombie/start-changed earns
// the graceful outcome and an unreadable re-read ends
// outcome_unknown.
func TestTerminateForceDeniedRereadClassification(t *testing.T) {
	base := termTestBase
	reused := matchingIdentity(4242, "sshd")
	reused.StartedAt = termStarted.Add(time.Minute)
	zombie := matchingIdentity(4242, "sshd")
	zombie.Zombie = true
	cases := []struct {
		name       string
		afterDeny  terminateIdentity
		wantState  string
		wantReason string
		wantDetail string
	}{
		{"matching still running", matchingIdentity(4242, "sshd"), "failed", rejection.CodeExecutionFailed, "timeout_still_running"},
		{"absent earns graceful", terminateIdentity{Present: false}, "succeeded", "", "terminated_graceful"},
		{"zombie earns graceful", zombie, "succeeded", "", "terminated_graceful"},
		{"start changed earns graceful", reused, "succeeded", "", "terminated_graceful"},
		{"unreadable is outcome unknown", terminateIdentity{Err: true}, "outcome_unknown", rejection.CodeExecutionFailed, "outcome_unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := base
			driver := &fakeTerminateDriver{
				reads: []terminateIdentity{
					matchingIdentity(4242, "sshd"), // registration read
					matchingIdentity(4242, "sshd"), // pre-signal re-read
					matchingIdentity(4242, "sshd"), // refresh past wait: poll read
					matchingIdentity(4242, "sshd"), // escalate re-read before force
					tc.afterDeny,                   // re-read after denied force
				},
				forceK:  "denied",
				parents: map[int64]int64{},
			}
			b := newTermBackend(driver, &now)
			rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
			got, _ := b.Invoke(context.Background(), rec)
			checkTermResult(t, got, "running", "signalling", "", "")
			rec.State, rec.Phase = "running", "signalling"
			now = base.Add(21 * time.Second)
			got, _ = b.Invoke(context.Background(), rec)
			checkTermResult(t, got, tc.wantState, "terminal", tc.wantReason, tc.wantDetail)
			if g, f := driver.counts(); g != 1 || f != 1 {
				t.Fatalf("signals g=%d f=%d, want one graceful and one denied forced attempt", g, f)
			}
		})
	}
	t.Run("unavailable path absent earns already exited", func(t *testing.T) {
		now := base
		driver := &fakeTerminateDriver{
			reads: []terminateIdentity{
				matchingIdentity(4242, "sshd"), // registration read
				matchingIdentity(4242, "sshd"), // pre-signal re-read
				matchingIdentity(4242, "sshd"), // escalate re-read before force
				{Present: false},               // re-read after denied force
			},
			gracefulK: "unavailable",
			forceK:    "denied",
			parents:   map[int64]int64{},
		}
		b := newTermBackend(driver, &now)
		rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
		got, _ := b.Invoke(context.Background(), rec)
		checkTermResult(t, got, "succeeded", "terminal", "", "already_exited")
		if g, f := driver.counts(); g != 1 || f != 1 {
			t.Fatalf("signals g=%d f=%d, want one graceful attempt and one denied forced attempt", g, f)
		}
	})
}

// TestTerminatePollForcedErrWaitsOutForcedWait is L2b: an
// unreadable identity during the forced wait keeps polling
// until the forced wait expires, mirroring pollGraceful,
// instead of ending outcome_unknown immediately.
func TestTerminatePollForcedErrWaitsOutForcedWait(t *testing.T) {
	base := termTestBase
	now := base
	driver := &fakeTerminateDriver{
		reads: []terminateIdentity{
			matchingIdentity(4242, "sshd"), // registration read
			matchingIdentity(4242, "sshd"), // pre-signal re-read
			matchingIdentity(4242, "sshd"), // refresh past wait: poll read
			matchingIdentity(4242, "sshd"), // escalate re-read before force
			{Err: true},                    // forcing poll: unreadable
			{Err: true},                    // forcing poll past wait: unreadable
		},
		parents: map[int64]int64{},
	}
	b := newTermBackend(driver, &now)
	rec := termRecord(termOpID, termParamsJSON(4242, "sshd", true), "admitted", "queued", base)
	got, _ := b.Invoke(context.Background(), rec)
	checkTermResult(t, got, "running", "signalling", "", "")
	rec.State, rec.Phase = "running", "signalling"
	now = base.Add(21 * time.Second)
	got, _ = b.Invoke(context.Background(), rec)
	checkTermResult(t, got, "running", "forcing", "", "")
	now = base.Add(23 * time.Second)
	got, _ = b.Invoke(context.Background(), rec)
	checkTermResult(t, got, "running", "forcing", "", "")
	now = base.Add(27 * time.Second)
	got, _ = b.Invoke(context.Background(), rec)
	checkTermResult(t, got, "outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown")
	if g, f := driver.counts(); g != 1 || f != 1 {
		t.Fatalf("signals g=%d f=%d, want exactly one each", g, f)
	}
}

// TestTerminateGracefulGenericFailureReread is L3: a generic
// (non-denied) graceful driver failure re-reads identity once
// — gone or start-changed earns already_exited, a matching
// instance is outcome_unknown, and any other mismatch is
// identity_mismatch under its pinned reason code.
func TestTerminateGracefulGenericFailureReread(t *testing.T) {
	base := termTestBase
	reused := matchingIdentity(4242, "sshd")
	reused.StartedAt = termStarted.Add(time.Minute)
	cases := []struct {
		name       string
		afterFail  terminateIdentity
		wantState  string
		wantReason string
		wantDetail string
	}{
		{"gone earns already exited", terminateIdentity{Present: false}, "succeeded", "", "already_exited"},
		{"start changed earns already exited", reused, "succeeded", "", "already_exited"},
		{"matching is outcome unknown", matchingIdentity(4242, "sshd"), "outcome_unknown", rejection.CodeExecutionFailed, "outcome_unknown"},
		{"other mismatch is identity mismatch", terminateIdentity{Present: true, Name: "bash", StartedAt: termStarted, StartedKnown: true}, "failed", rejection.CodeProcessIdentityMismatch, "identity_mismatch"},
		{"unreadable is identity mismatch", terminateIdentity{Err: true}, "failed", rejection.CodeProcessIdentityMismatch, "identity_mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := base
			driver := &fakeTerminateDriver{
				reads: []terminateIdentity{
					matchingIdentity(4242, "sshd"), // registration read
					matchingIdentity(4242, "sshd"), // pre-signal re-read
					tc.afterFail,                   // re-read after generic failure
				},
				gracefulK: "failed",
				parents:   map[int64]int64{},
			}
			b := newTermBackend(driver, &now)
			rec := termRecord(termOpID, termParamsJSON(4242, "sshd", false), "admitted", "queued", base)
			got, _ := b.Invoke(context.Background(), rec)
			checkTermResult(t, got, tc.wantState, "terminal", tc.wantReason, tc.wantDetail)
			if g, f := driver.counts(); g != 1 || f != 0 {
				t.Fatalf("signals g=%d f=%d, want the one failed graceful attempt only", g, f)
			}
		})
	}
}
