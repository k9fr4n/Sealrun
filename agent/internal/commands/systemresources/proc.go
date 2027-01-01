// Parsers of the Linux sources. They treat the content as untrusted.
package systemresources

import (
	"bytes"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

const (
	procStatPath    = "/proc/stat"
	procLoadavgPath = "/proc/loadavg"
	procMeminfoPath = "/proc/meminfo"
	maxSourceBytes  = 256 << 10
	maxSourceLines  = 4096
	maxLoadMilli    = 1_000_000
)

func sourceReason(err error) datacontract.Reason {
	if os.IsPermission(err) {
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}

func validSource(data []byte) bool {
	if len(data) == 0 || len(data) > maxSourceBytes || !utf8.Valid(data) {
		return false
	}
	return bytes.IndexFunc(data, func(r rune) bool {
		return (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f
	}) < 0
}

// parseStat reads the aggregate cpu line: user nice system idle iowait
// irq softirq steal. The guest fields are already part of user and
// nice.
func parseStat(data []byte) (cpuTimes, bool) {
	if !validSource(data) {
		return cpuTimes{}, false
	}
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return cpuTimes{}, false
	}
	var values [8]uint64
	var total uint64
	for i := range values {
		v, err := strconv.ParseUint(fields[i+1], 10, 64)
		if err != nil || v > math.MaxUint64-total {
			return cpuTimes{}, false
		}
		values[i] = v
		total += v
	}
	return cpuTimes{busy: total - values[3] - values[4], total: total}, true
}

// parseMilli converts a plain decimal such as "1.25" to thousandths
// without floating point.
func parseMilli(s string) (uint64, bool) {
	whole, fraction, dotted := strings.Cut(s, ".")
	if whole == "" || len(whole) > 7 || (dotted && (fraction == "" || len(fraction) > 9)) {
		return 0, false
	}
	for _, r := range whole + fraction {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	units, err := strconv.ParseUint(whole, 10, 64)
	if err != nil {
		return 0, false
	}
	padded := fraction + "0000"
	rest, err := strconv.ParseUint(padded[:3], 10, 64)
	if err != nil {
		return 0, false
	}
	milli := units*1000 + rest
	if padded[3] >= '5' {
		milli++
	}
	return milli, milli <= maxLoadMilli
}

func parseLoadavg(data []byte) [3]metric {
	invalid := missing(datacontract.ReasonInvalidSourceData)
	out := [3]metric{invalid, invalid, invalid}
	if !validSource(data) {
		return out
	}
	fields := strings.Fields(string(data))
	for i := 0; i < len(out) && i < len(fields); i++ {
		if milli, ok := parseMilli(fields[i]); ok {
			out[i] = known(milli)
		}
	}
	return out
}

// parseMeminfo derives memory and swap from /proc/meminfo, in KiB.
func parseMeminfo(data []byte) memory {
	invalid := missing(datacontract.ReasonInvalidSourceData)
	bad := memory{invalid, invalid, invalid, invalid, invalid}
	if !validSource(data) {
		return bad
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > maxSourceLines {
		return bad
	}
	values := map[string]metric{}
	for _, line := range lines {
		key, rest, ok := strings.Cut(line, ":")
		if _, dup := values[key]; !ok || dup {
			continue
		}
		values[key] = invalid
		fields := strings.Fields(rest)
		if len(fields) != 2 || fields[1] != "kB" {
			continue
		}
		kib, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if v, ok := product(kib, 1024); ok {
			values[key] = known(v)
		}
	}
	get := func(key string) metric {
		if m, ok := values[key]; ok {
			return m
		}
		return missing(datacontract.ReasonSourceUnavailable)
	}

	var out memory
	out.total = get("MemTotal")
	if _, ok := values["MemAvailable"]; ok {
		out.available = get("MemAvailable")
	} else {
		// Kernels older than 3.14: the documented estimate.
		out.available = known(0)
		for _, key := range []string{"MemFree", "Buffers", "Cached"} {
			part := get(key)
			if !part.ok() {
				// No estimate at all: no memory number is published.
				out.available, out.total = part, part
				break
			}
			if part.value > math.MaxUint64-out.available.value {
				out.available = invalid
				break
			}
			out.available.value += part.value
		}
	}
	out.used = usedMemory(&out.total, &out.available)

	total, free := get("SwapTotal"), get("SwapFree")
	switch {
	case !total.ok():
		out.swapTotal, out.swapUsed = total, total
	case !free.ok():
		out.swapTotal, out.swapUsed = free, free
	case free.value > total.value:
		out.swapTotal, out.swapUsed = invalid, invalid
	default:
		out.swapTotal, out.swapUsed = total, known(total.value-free.value)
	}
	return out
}

// usedMemory derives used as total minus available. An available amount
// above the total discards all three rather than emit a false triple.
func usedMemory(total, available *metric) metric {
	switch {
	case !total.ok():
		return *total
	case !available.ok():
		return *available
	case available.value > total.value:
		invalid := missing(datacontract.ReasonInvalidSourceData)
		*total, *available = invalid, invalid
		return invalid
	}
	return known(total.value - available.value)
}

func linuxSource(read func(string) ([]byte, error)) source {
	return source{
		cpuCount: cpuCount,
		cpuTimes: func() (cpuTimes, datacontract.Reason) {
			data, err := read(procStatPath)
			if err != nil {
				return cpuTimes{}, sourceReason(err)
			}
			times, ok := parseStat(data)
			if !ok {
				return cpuTimes{}, datacontract.ReasonInvalidSourceData
			}
			return times, ""
		},
		load: func() [3]metric {
			data, err := read(procLoadavgPath)
			if err != nil {
				m := missing(sourceReason(err))
				return [3]metric{m, m, m}
			}
			return parseLoadavg(data)
		},
		memory: func() memory {
			data, err := read(procMeminfoPath)
			if err != nil {
				m := missing(sourceReason(err))
				return memory{m, m, m, m, m}
			}
			return parseMeminfo(data)
		},
	}
}
