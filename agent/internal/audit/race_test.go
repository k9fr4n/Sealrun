package audit

import (
	"path/filepath"
	"sync"
	"testing"
)

// Concurrent SetLimits and Write on one shared Log must be
// race-free: the runner applies policy audit limits on
// every execution and executions may run concurrently
// against the same log (regression for the data race the
// race detector reported in Log.SetLimits).
func TestLogConcurrentSetLimitsAndWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	log := openLog(t, path, DefaultConfig())
	defer func() { _ = log.Close() }()

	const workers = 8
	const iterations = 25
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				if err := log.SetLimits(DefaultConfig()); err != nil {
					t.Errorf("SetLimits: %v", err)
					return
				}
				if err := log.Write(baseEvent()); err != nil {
					t.Errorf("Write: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	lines, _ := readLines(t, path)
	if len(lines) == 0 {
		t.Fatal("no audit lines written")
	}
}
