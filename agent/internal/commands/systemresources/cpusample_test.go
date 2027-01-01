package systemresources

import (
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// The amended pin C seam: one cumulative reading per call from the
// native source, with any source reason reported as ok=false.
func TestCPUSampleAccessor(t *testing.T) {
	calls := 0
	src := source{
		cpuTimes: func() (cpuTimes, datacontract.Reason) {
			calls++
			if calls == 1 {
				return cpuTimes{busy: 10, total: 100}, ""
			}
			return cpuTimes{}, datacontract.ReasonSourceUnavailable
		},
	}
	cmd := newCommand(src)
	busy, total, ok := cmd.CPUSample()
	if !ok || busy != 10 || total != 100 {
		t.Fatalf("first sample = (%d,%d,%v)", busy, total, ok)
	}
	if _, _, ok := cmd.CPUSample(); ok {
		t.Fatalf("unavailable sample reported ok")
	}
	var nilCmd *Command
	if _, _, ok := nilCmd.CPUSample(); ok {
		t.Fatalf("nil command reported ok")
	}
}
