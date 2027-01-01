// Package systemresources implements the native system.resources
// command: bounded CPU, memory, swap and load numbers. No shell, no
// subprocess, no free-form string. The parsers and the arithmetic of
// both platforms carry no build tag so both CI systems test them; the
// per-OS files only wire the native sources.
package systemresources

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"math/bits"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	schemaVersion   = 1
	defaultWindowMS = 250
	maxWindowMS     = 1000
	// collectionMargin is kept free after the sampling window so the
	// rest of the result is returned before the job deadline.
	collectionMargin = 200 * time.Millisecond
)

// Data is the system.resources result. Field order is the pinned JSON
// order; a nil number is reported in unavailable.
type Data struct {
	datacontract.Envelope
	LogicalCPUCount      int     `json:"logical_cpu_count"`
	CPUUtilizationBP     *uint64 `json:"cpu_utilization_basis_points"`
	Load1mMilli          *uint64 `json:"load_1m_milli"`
	Load5mMilli          *uint64 `json:"load_5m_milli"`
	Load15mMilli         *uint64 `json:"load_15m_milli"`
	MemoryTotalBytes     *uint64 `json:"memory_total_bytes"`
	MemoryUsedBytes      *uint64 `json:"memory_used_bytes"`
	MemoryAvailableBytes *uint64 `json:"memory_available_bytes"`
	SwapTotalBytes       *uint64 `json:"swap_total_bytes"`
	SwapUsedBytes        *uint64 `json:"swap_used_bytes"`
}

// metric is one collected number: a value, or the reason it is missing.
type metric struct {
	value  uint64
	reason datacontract.Reason
}

func known(v uint64) metric                { return metric{value: v} }
func missing(r datacontract.Reason) metric { return metric{reason: r} }
func (m metric) ok() bool                  { return m.reason == "" }

type cpuTimes struct{ busy, total uint64 }

type memory struct {
	total, used, available, swapTotal, swapUsed metric
}

// source is the native seam: production wiring reads the host, tests
// pass fixtures.
type source struct {
	cpuCount func() int
	cpuTimes func() (cpuTimes, datacontract.Reason)
	load     func() [3]metric
	memory   func() memory
}

// Command is the system.resources implementation.
type Command struct {
	source source
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
}

// New returns the command wired for the host platform.
func New() *Command { return newCommand(hostSource()) }

func newCommand(src source) *Command {
	return &Command{source: src, now: time.Now, sleep: sleepContext}
}

// ID returns the command identifier.
func (c *Command) ID() string { return catalogue.SystemResourcesCommandID }

// CPUSample returns one cumulative busy/total CPU counter reading
// for successive-evaluation sampling (issue #68 amended pin C: the
// cpu_used_percent check derives its window from the delta between
// successive evaluations, which the windowed command result cannot
// express). ok is false when the source cannot state a reading.
// It reads no files beyond the command's own native source and
// never blocks.
func (c *Command) CPUSample() (busy, total uint64, ok bool) {
	if c == nil || c.source.cpuTimes == nil {
		return 0, 0, false
	}
	sample, reason := c.source.cpuTimes()
	if reason != "" {
		return 0, 0, false
	}
	return sample.busy, sample.total, true
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseParams(raw json.RawMessage) (time.Duration, error) {
	params := struct {
		SampleWindowMS *int `json:"sample_window_ms"`
	}{}
	invalid := rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&params); err != nil {
		return 0, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return 0, invalid
	}
	window := defaultWindowMS
	if params.SampleWindowMS != nil {
		window = *params.SampleWindowMS
	}
	if window < 0 || window > maxWindowMS {
		return 0, invalid
	}
	return time.Duration(window) * time.Millisecond, nil
}

// Execute collects the resource numbers. A source that fails degrades
// only its own fields.
func (c *Command) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	window, err := parseParams(raw)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	failed := rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	if c.source.cpuCount == nil || c.source.cpuTimes == nil || c.source.load == nil || c.source.memory == nil {
		return nil, failed
	}
	count := c.source.cpuCount()
	if count < 1 {
		return nil, failed
	}
	utilisation, err := c.utilisation(ctx, window)
	if err != nil {
		return nil, err
	}
	load := c.source.load()
	mem := c.source.memory()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	data := Data{LogicalCPUCount: count}
	var unavailable []datacontract.Unavailable
	set := func(field string, m metric) *uint64 {
		if !m.ok() {
			unavailable = append(unavailable, datacontract.Unavailable{Field: field, Reason: m.reason})
			return nil
		}
		v := m.value
		return &v
	}
	data.CPUUtilizationBP = set("cpu_utilization_basis_points", utilisation)
	data.Load1mMilli = set("load_1m_milli", load[0])
	data.Load5mMilli = set("load_5m_milli", load[1])
	data.Load15mMilli = set("load_15m_milli", load[2])
	data.MemoryTotalBytes = set("memory_total_bytes", mem.total)
	data.MemoryUsedBytes = set("memory_used_bytes", mem.used)
	data.MemoryAvailableBytes = set("memory_available_bytes", mem.available)
	data.SwapTotalBytes = set("swap_total_bytes", mem.swapTotal)
	data.SwapUsedBytes = set("swap_used_bytes", mem.swapUsed)
	data.Envelope = datacontract.NewEnvelope(schemaVersion, c.now(), unavailable)
	return data, nil
}

// utilisation measures the busy share of the sampling window. The error
// is set only when the job context ends.
func (c *Command) utilisation(ctx context.Context, window time.Duration) (metric, error) {
	if window == 0 {
		return missing(datacontract.ReasonSourceUnavailable), nil
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < window+collectionMargin {
		return missing(datacontract.ReasonTimeout), nil
	}
	first, reason := c.source.cpuTimes()
	if reason != "" {
		return missing(reason), nil
	}
	if err := c.sleep(ctx, window); err != nil {
		return metric{}, err
	}
	second, reason := c.source.cpuTimes()
	if reason != "" {
		return missing(reason), nil
	}
	return basisPoints(first, second), nil
}

func basisPoints(first, second cpuTimes) metric {
	if second.total < first.total || second.busy < first.busy {
		return missing(datacontract.ReasonInvalidSourceData)
	}
	total, busy := second.total-first.total, second.busy-first.busy
	if total == 0 {
		return missing(datacontract.ReasonSourceUnavailable)
	}
	if busy > total || total > math.MaxUint64/20000 {
		return missing(datacontract.ReasonInvalidSourceData)
	}
	return known((busy*10000 + total/2) / total)
}

func cpuCount() int { return runtime.NumCPU() }

// product multiplies two counts, rejecting an overflow.
func product(a, b uint64) (uint64, bool) {
	high, low := bits.Mul64(a, b)
	return low, high == 0
}
