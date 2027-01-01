package checks

import (
	"context"
	"encoding/json"
	"math"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Outcome is one evaluation's decision. InBand and Unavailable
// change no state-machine counter (issue #68).
type Outcome int

const (
	OutcomeFailing Outcome = iota
	OutcomePassing
	OutcomeInBand
	OutcomeUnavailable
)

// CPUSampleState is the stored cumulative-counter baseline for
// the successive-evaluation CPU delta (amended pin C).
type CPUSampleState struct {
	Busy  uint64    `json:"busy"`
	Total uint64    `json:"total"`
	At    time.Time `json:"at"`
}

// EvalInput carries the stateful observations an evaluation may
// consume. All instants are wall-clock UTC; scheduling is the
// engine's monotonic concern.
type EvalInput struct {
	Now                 time.Time
	CPUBaseline         *CPUSampleState
	RebootFirstObserved *time.Time
	LastContact         *time.Time
}

// EvalOutput is one evaluation decision with its metrics and the
// authoritative replacement observations (nil clears).
type EvalOutput struct {
	Outcome             Outcome
	SummaryCode         string
	Metrics             map[string]int64
	TargetRaw           string
	HasTarget           bool
	CPUSample           *CPUSampleState
	RebootFirstObserved *time.Time
	FirstSeenOverride   *time.Time
	Panicked            bool
}

func unavailable(metrics map[string]int64) EvalOutput {
	if metrics == nil {
		metrics = map[string]int64{}
	}
	return EvalOutput{Outcome: OutcomeUnavailable, Metrics: metrics}
}

func failing(code string, metrics map[string]int64) EvalOutput {
	return EvalOutput{Outcome: OutcomeFailing, SummaryCode: code, Metrics: metrics}
}

func passing(metrics map[string]int64) EvalOutput {
	return EvalOutput{Outcome: OutcomePassing, Metrics: metrics}
}

func inBand(metrics map[string]int64) EvalOutput {
	return EvalOutput{Outcome: OutcomeInBand, Metrics: metrics}
}

type diskParams struct {
	VolumeID    string `json:"volume_id"`
	ThresholdBP int64  `json:"threshold_basis_points"`
	ClearBP     int64  `json:"clear_basis_points"`
}

type serviceParams struct {
	ServiceName   string `json:"service_name"`
	ExpectedState string `json:"expected_state"`
}

type certificateParams struct {
	Store       string  `json:"store"`
	Fingerprint *string `json:"fingerprint_sha256"`
	WarnDays    int64   `json:"warn_days"`
}

type updatesParams struct {
	MinAgeDays int64  `json:"min_age_days"`
	Category   string `json:"category"`
}

type rebootParams struct {
	MinAgeHours int64 `json:"min_age_hours"`
}

type percentParams struct {
	ThresholdBP int64 `json:"threshold_basis_points"`
	ClearBP     int64 `json:"clear_basis_points"`
}

type antivirusParams struct {
	RequireRealtime bool `json:"require_realtime"`
}

type contactParams struct {
	MaxAgeMinutes int64 `json:"max_age_minutes"`
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

func basisPointsOf(part, whole uint64) (int64, bool) {
	if whole == 0 || part > whole || part > math.MaxUint64/20000 {
		return 0, false
	}
	return int64((part*10000 + whole/2) / whole), true
}

// Evaluate decides one check through its collector. Collector
// errors and insufficient partial data are unavailable; a
// panicking collector is recovered here as unavailable (the
// engine adds its own recovery and audit accounting).
func Evaluate(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) (out EvalOutput) {
	out = unavailable(nil)
	defer func() {
		if recover() != nil {
			out = unavailable(nil)
			out.Panicked = true
		}
	}()
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	switch def.Type {
	case "disk_free_percent":
		return evalDisk(ctx, collector, def, in)
	case "service_state":
		return evalService(ctx, collector, def, in)
	case "certificate_expiry":
		return evalCertificate(ctx, collector, def, in)
	case "security_updates_pending_age":
		return evalUpdates(ctx, collector, def, in)
	case "reboot_pending_age":
		return evalReboot(ctx, collector, def, in)
	case "memory_used_percent":
		return evalMemory(ctx, collector, def, in)
	case "cpu_used_percent":
		return evalCPU(ctx, collector, def, in)
	case "antivirus_state":
		return evalAntivirus(ctx, collector, def, in)
	case "server_contact_age":
		return evalContact(def, in)
	}
	return unavailable(nil)
}

func parseParams(def catalogue.Check, target any) bool {
	return json.Unmarshal(def.Params, target) == nil
}

func evalDisk(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) EvalOutput {
	var p diskParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	volumes, truncated, err := collector.Volumes(ctx)
	if err != nil {
		return unavailable(nil)
	}
	for _, v := range volumes {
		if v.ID != p.VolumeID {
			continue
		}
		if v.TotalBytes == nil || v.FreeBytes == nil || *v.TotalBytes == 0 {
			return unavailable(nil)
		}
		freeBP, ok := basisPointsOf(*v.FreeBytes, *v.TotalBytes)
		if !ok {
			return unavailable(nil)
		}
		metrics := map[string]int64{
			"free_basis_points":      freeBP,
			"threshold_basis_points": p.ThresholdBP,
		}
		out := EvalOutput{Metrics: metrics, TargetRaw: p.VolumeID, HasTarget: true}
		switch {
		case freeBP < p.ThresholdBP:
			out.Outcome, out.SummaryCode = OutcomeFailing, SummaryThresholdCrossed
		case freeBP >= p.ClearBP:
			out.Outcome = OutcomePassing
		default:
			out.Outcome = OutcomeInBand
		}
		return out
	}
	_ = truncated
	// The named volume is not in the collector's local set:
	// absence of evidence is unavailable, never a guessed
	// failure (contrast service_state, where the pin decides).
	return unavailable(nil)
}

// serviceStateCode is the compiled integer mapping of the
// normalised service state for event metrics.
func serviceStateCode(state string) int64 {
	switch state {
	case "running":
		return 1
	case "stopped":
		return 2
	case "starting":
		return 3
	case "stopping":
		return 4
	case "failed":
		return 5
	default:
		return 6
	}
}

func evalService(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) EvalOutput {
	var p serviceParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	data, err := collector.ServiceStatus(ctx, p.ServiceName)
	if err != nil {
		return unavailable(nil)
	}
	expectedCode := serviceStateCode(p.ExpectedState)
	if data.Service == nil {
		for _, u := range data.Envelope.Unavailable {
			if u.Field == "service" && u.Reason == datacontract.ReasonNotFound {
				return EvalOutput{
					Outcome: OutcomeFailing, SummaryCode: SummaryServiceNotFound,
					Metrics:   map[string]int64{"state_code": 0, "expected_state_code": expectedCode},
					TargetRaw: p.ServiceName, HasTarget: true,
				}
			}
		}
		return unavailable(nil)
	}
	state := data.Service.State
	metrics := map[string]int64{"state_code": serviceStateCode(state), "expected_state_code": expectedCode}
	out := EvalOutput{Metrics: metrics, TargetRaw: p.ServiceName, HasTarget: true}
	if state == "unknown" {
		out.Outcome = OutcomeUnavailable
		return out
	}
	if state == p.ExpectedState {
		out.Outcome = OutcomePassing
		return out
	}
	out.Outcome = OutcomeFailing
	if p.ExpectedState == "stopped" {
		out.SummaryCode = SummaryServiceNotStopped
	} else {
		out.SummaryCode = SummaryServiceNotRunning
	}
	return out
}

func evalCertificate(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) EvalOutput {
	var p certificateParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	targetRaw := p.Store
	if p.Fingerprint != nil {
		targetRaw = *p.Fingerprint
	}
	if p.Fingerprint != nil {
		items, truncated, err := collector.Certificates(ctx, p.Store, nil)
		if err != nil {
			return unavailable(nil)
		}
		for _, item := range items {
			if item.FingerprintSHA256 != *p.Fingerprint {
				continue
			}
			notAfter, perr := time.Parse(time.RFC3339, item.NotAfter)
			if perr != nil {
				return unavailable(nil)
			}
			days := floorDiv(int64(notAfter.Sub(in.Now).Seconds()), 86400)
			capped := max(days, -3650)
			metrics := map[string]int64{"days_remaining": capped, "certificates_in_window": 0}
			out := EvalOutput{Metrics: metrics, TargetRaw: targetRaw, HasTarget: true}
			cutoff := in.Now.Add(time.Duration(p.WarnDays) * 24 * time.Hour)
			if !notAfter.After(cutoff) {
				metrics["certificates_in_window"] = 1
				out.Outcome = OutcomeFailing
				if notAfter.Before(in.Now) {
					out.SummaryCode = SummaryCertificateExpired
				} else {
					out.SummaryCode = SummaryCertificateExpiring
				}
				return out
			}
			out.Outcome = OutcomePassing
			return out
		}
		if truncated {
			return unavailable(nil)
		}
		// Named certificate absent from a fully read store.
		return EvalOutput{Outcome: OutcomePassing,
			Metrics:   map[string]int64{"certificates_in_window": 0},
			TargetRaw: targetRaw, HasTarget: true}
	}
	items, _, err := collector.Certificates(ctx, p.Store, &p.WarnDays)
	if err != nil {
		return unavailable(nil)
	}
	count := int64(0)
	var minDays int64
	expired := false
	for _, item := range items {
		notAfter, perr := time.Parse(time.RFC3339, item.NotAfter)
		if perr != nil {
			continue
		}
		days := floorDiv(int64(notAfter.Sub(in.Now).Seconds()), 86400)
		if count == 0 || days < minDays {
			minDays = days
		}
		if notAfter.Before(in.Now) {
			expired = true
		}
		count++
	}
	if count == 0 {
		return EvalOutput{Outcome: OutcomePassing,
			Metrics:   map[string]int64{"certificates_in_window": 0},
			TargetRaw: targetRaw, HasTarget: true}
	}
	metrics := map[string]int64{
		"days_remaining":         max(minDays, -3650),
		"certificates_in_window": count,
	}
	out := EvalOutput{Outcome: OutcomeFailing, Metrics: metrics, TargetRaw: targetRaw, HasTarget: true}
	if expired {
		out.SummaryCode = SummaryCertificateExpired
	} else {
		out.SummaryCode = SummaryCertificateExpiring
	}
	return out
}

func evalUpdates(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) EvalOutput {
	var p updatesParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	items, truncated, err := collector.Updates(ctx, p.Category)
	if err != nil {
		return unavailable(nil)
	}
	var pending int64
	var oldest int64
	knownAny := false
	unknownAge := false
	for _, item := range items {
		pending++
		if item.PublishedAt == nil {
			unknownAge = true
			continue
		}
		published, perr := time.Parse(time.RFC3339, *item.PublishedAt)
		if perr != nil {
			unknownAge = true
			continue
		}
		age := floorDiv(int64(in.Now.Sub(published).Seconds()), 86400)
		if age < 0 {
			age = 0
		}
		if !knownAny || age > oldest {
			oldest = age
		}
		knownAny = true
	}
	if pending == 0 {
		return passing(map[string]int64{"oldest_pending_age_days": 0, "pending_count": 0})
	}
	if knownAny && oldest >= p.MinAgeDays {
		return failing(SummaryUpdatesPendingTooLong, map[string]int64{
			"oldest_pending_age_days": oldest, "pending_count": pending})
	}
	if unknownAge || truncated || !knownAny {
		// Unknown age is unavailable, never a guessed failure;
		// partial/truncated sets cannot prove the negative.
		return unavailable(map[string]int64{"pending_count": pending})
	}
	return passing(map[string]int64{"oldest_pending_age_days": oldest, "pending_count": pending})
}

func evalReboot(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) EvalOutput {
	var p rebootParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	data, err := collector.Posture(ctx)
	if err != nil {
		return unavailable(nil)
	}
	out := EvalOutput{RebootFirstObserved: in.RebootFirstObserved}
	switch data.Checks.RebootPending.State {
	case "disabled":
		out.Outcome = OutcomePassing
		out.Metrics = map[string]int64{"reboot_pending_age_hours": 0, "reboot_pending": 0}
		out.RebootFirstObserved = nil
		return out
	case "enabled":
		first := in.RebootFirstObserved
		if first == nil {
			nowCopy := in.Now
			first = &nowCopy
			out.RebootFirstObserved = first
		}
		ageHours := int64(in.Now.Sub(*first).Hours())
		if ageHours < 0 {
			ageHours = 0
		}
		if ageHours > 87600 {
			ageHours = 87600
		}
		out.Metrics = map[string]int64{"reboot_pending_age_hours": ageHours, "reboot_pending": 1}
		if ageHours >= p.MinAgeHours {
			out.Outcome, out.SummaryCode = OutcomeFailing, SummaryRebootPendingTooLong
		} else {
			out.Outcome = OutcomePassing
		}
		return out
	}
	out.Outcome = OutcomeUnavailable
	out.Metrics = map[string]int64{}
	return out
}

func evalMemory(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) EvalOutput {
	var p percentParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	data, err := collector.Resources(ctx)
	if err != nil {
		return unavailable(nil)
	}
	if data.MemoryTotalBytes == nil || data.MemoryUsedBytes == nil || *data.MemoryTotalBytes == 0 {
		return unavailable(nil)
	}
	usedBP, ok := basisPointsOf(*data.MemoryUsedBytes, *data.MemoryTotalBytes)
	if !ok {
		return unavailable(nil)
	}
	metrics := map[string]int64{"used_basis_points": usedBP, "threshold_basis_points": p.ThresholdBP}
	switch {
	case usedBP >= p.ThresholdBP:
		return failing(SummaryThresholdCrossed, metrics)
	case usedBP < p.ClearBP:
		return passing(metrics)
	default:
		return inBand(metrics)
	}
}

func evalCPU(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) EvalOutput {
	var p percentParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	busy, total, ok := collector.CPUSample(ctx)
	if !ok {
		out := unavailable(nil)
		out.CPUSample = in.CPUBaseline
		return out
	}
	current := &CPUSampleState{Busy: busy, Total: total, At: in.Now}
	if in.CPUBaseline == nil {
		// First evaluation after start or definition change only
		// establishes the baseline (amended pin C).
		out := unavailable(nil)
		out.CPUSample = current
		return out
	}
	prev := in.CPUBaseline
	windowSeconds := int64(in.Now.Sub(prev.At).Seconds())
	if windowSeconds <= 0 || total < prev.Total || busy < prev.Busy {
		out := unavailable(nil)
		out.CPUSample = current
		return out
	}
	totalDelta := total - prev.Total
	busyDelta := busy - prev.Busy
	if totalDelta == 0 || busyDelta > totalDelta || totalDelta > math.MaxUint64/20000 {
		out := unavailable(nil)
		out.CPUSample = current
		return out
	}
	usedBP := int64((busyDelta*10000 + totalDelta/2) / totalDelta)
	windowCapped := windowSeconds
	if windowCapped > 86400 {
		windowCapped = 86400
	}
	metrics := map[string]int64{
		"used_basis_points":      usedBP,
		"threshold_basis_points": p.ThresholdBP,
		"sample_window_seconds":  windowCapped,
	}
	out := EvalOutput{Metrics: metrics, CPUSample: current}
	switch {
	case usedBP >= p.ThresholdBP:
		out.Outcome, out.SummaryCode = OutcomeFailing, SummaryThresholdCrossed
	case usedBP < p.ClearBP:
		out.Outcome = OutcomePassing
	default:
		out.Outcome = OutcomeInBand
	}
	return out
}

func protectionStateCode(state string) int64 {
	switch state {
	case "enabled":
		return 1
	case "disabled":
		return 2
	default:
		return 3
	}
}

func realtimeStateCode(state string) int64 {
	switch state {
	case "enabled":
		return 1
	case "disabled":
		return 2
	case "not_applicable":
		return 4
	default:
		return 3
	}
}

func evalAntivirus(ctx context.Context, collector Collector, def catalogue.Check, in EvalInput) EvalOutput {
	var p antivirusParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	data, err := collector.Posture(ctx)
	if err != nil {
		return unavailable(nil)
	}
	av := data.Checks.Antivirus
	rt := data.Checks.RealtimeProtection
	metrics := map[string]int64{
		"protection_state_code": protectionStateCode(av.State),
		"realtime_state_code":   realtimeStateCode(rt.State),
	}
	// Amended pin E: there is no "absent" protection state; the
	// collector's unknown (including no registered product) is
	// unavailable, never a failure and never a pass.
	switch av.State {
	case "disabled":
		return failing(SummaryAntivirusDisabled, metrics)
	case "enabled":
		if !p.RequireRealtime {
			return passing(metrics)
		}
		switch rt.State {
		case "enabled":
			return passing(metrics)
		case "disabled":
			return failing(SummaryAntivirusDisabled, metrics)
		}
		return unavailable(metrics)
	}
	return unavailable(metrics)
}

func evalContact(def catalogue.Check, in EvalInput) EvalOutput {
	var p contactParams
	if !parseParams(def, &p) {
		return unavailable(nil)
	}
	if in.LastContact == nil {
		// Fresh enrolment: no successful exchange recorded yet,
		// so the check cannot open (issue #68 reconnection).
		return unavailable(nil)
	}
	ageSeconds := int64(in.Now.Sub(*in.LastContact).Seconds())
	if ageSeconds < 0 {
		ageSeconds = 0
	}
	ageMinutes := ageSeconds / 60
	metrics := map[string]int64{
		"contact_age_minutes": min(ageMinutes, int64(525600)),
		"max_age_minutes":     p.MaxAgeMinutes,
	}
	if ageMinutes >= p.MaxAgeMinutes {
		crossing := in.LastContact.Add(time.Duration(p.MaxAgeMinutes) * time.Minute)
		out := failing(SummaryServerContactLost, metrics)
		out.FirstSeenOverride = &crossing
		return out
	}
	return passing(metrics)
}
