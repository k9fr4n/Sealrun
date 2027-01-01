// Arithmetic of the Windows sources, kept apart from the native calls.
package systemresources

import (
	"math"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type memoryStatus struct {
	totalPhys, availPhys, totalPageFile, availPageFile uint64
}

// windowsAPI is the seam over the native calls; false is a failed call.
type windowsAPI struct {
	processorCount func() (uint32, bool)
	systemTimes    func() (idle, kernel, user uint64, ok bool)
	memoryStatus   func() (memoryStatus, bool)
}

func windowsSource(api windowsAPI) source {
	return source{
		cpuCount: func() int {
			if n, ok := api.processorCount(); ok && n > 0 {
				return int(n)
			}
			return cpuCount()
		},
		cpuTimes: func() (cpuTimes, datacontract.Reason) {
			idle, kernel, user, ok := api.systemTimes()
			if !ok {
				return cpuTimes{}, datacontract.ReasonSourceUnavailable
			}
			// Kernel time includes idle time.
			if user > math.MaxUint64-kernel || idle > kernel+user {
				return cpuTimes{}, datacontract.ReasonInvalidSourceData
			}
			return cpuTimes{busy: kernel + user - idle, total: kernel + user}, ""
		},
		load: func() [3]metric {
			m := missing(datacontract.ReasonNotSupported)
			return [3]metric{m, m, m}
		},
		memory: func() memory {
			status, ok := api.memoryStatus()
			if !ok {
				m := missing(datacontract.ReasonSourceUnavailable)
				return memory{m, m, m, m, m}
			}
			return windowsMemory(status)
		},
	}
}

// windowsMemory approximates the pagefile from the commit limit, which
// is all an unprivileged caller sees.
func windowsMemory(s memoryStatus) memory {
	invalid := missing(datacontract.ReasonInvalidSourceData)
	out := memory{total: known(s.totalPhys), available: known(s.availPhys), swapTotal: invalid, swapUsed: invalid}
	out.used = usedMemory(&out.total, &out.available)
	if !out.used.ok() || s.totalPageFile < s.totalPhys || s.availPageFile > s.totalPageFile {
		return out
	}
	swapTotal := s.totalPageFile - s.totalPhys
	committed := s.totalPageFile - s.availPageFile
	var swapUsed uint64
	if committed > out.used.value {
		swapUsed = min(committed-out.used.value, swapTotal)
	}
	out.swapTotal, out.swapUsed = known(swapTotal), known(swapUsed)
	return out
}
