package systemresources

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type linuxFixture struct {
	Stat    []string `json:"stat"`
	Loadavg *string  `json:"loadavg"`
	Meminfo *string  `json:"meminfo"`
}

func (f linuxFixture) source() source {
	reads := 0
	src := linuxSource(func(path string) ([]byte, error) {
		var content *string
		switch path {
		case procStatPath:
			content = &f.Stat[min(reads, len(f.Stat)-1)]
			reads++
		case procLoadavgPath:
			content = f.Loadavg
		case procMeminfoPath:
			content = f.Meminfo
		}
		if content == nil {
			return nil, errors.New("unreadable")
		}
		return []byte(*content), nil
	})
	src.cpuCount = func() int { return 8 }
	return src
}

type windowsFixture struct {
	Processors  uint32      `json:"processors"`
	SystemTimes [][3]uint64 `json:"system_times"`
	Memory      struct {
		TotalPhys     uint64 `json:"total_phys"`
		AvailPhys     uint64 `json:"avail_phys"`
		TotalPageFile uint64 `json:"total_page_file"`
		AvailPageFile uint64 `json:"avail_page_file"`
	} `json:"memory"`
}

func (f windowsFixture) source() source {
	reads := 0
	return windowsSource(windowsAPI{
		processorCount: func() (uint32, bool) { return f.Processors, true },
		systemTimes: func() (uint64, uint64, uint64, bool) {
			t := f.SystemTimes[min(reads, len(f.SystemTimes)-1)]
			reads++
			return t[0], t[1], t[2], true
		},
		memoryStatus: func() (memoryStatus, bool) {
			m := f.Memory
			return memoryStatus{m.TotalPhys, m.AvailPhys, m.TotalPageFile, m.AvailPageFile}, true
		},
	})
}

func fixedCommand(src source) *Command {
	c := newCommand(src)
	c.now = func() time.Time { return time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC) }
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return c
}

func decoded(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../spec/contracts/resources-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name    string          `json:"name"`
			Params  json.RawMessage `json:"params"`
			Linux   *linuxFixture   `json:"linux"`
			Windows *windowsFixture `json:"windows"`
			Data    map[string]any  `json:"data"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var src source
			if v.Linux != nil {
				src = v.Linux.source()
			} else {
				src = v.Windows.source()
			}
			data, err := fixedCommand(src).Execute(context.Background(), v.Params)
			if err != nil {
				t.Fatal(err)
			}
			if got := decoded(t, data); !reflect.DeepEqual(got, v.Data) {
				t.Errorf("data = %v\nwant %v", got, v.Data)
			}
		})
	}
}

func TestParameters(t *testing.T) {
	c := fixedCommand(source{})
	for _, raw := range []string{
		`{"sample_window_ms":1001}`, `{"sample_window_ms":-1}`, `{"sample_window_ms":"1"}`,
		`{"sample_window_ms":1.5}`, `{"other":1}`, `{} {}`, `[]`,
	} {
		_, err := c.Execute(context.Background(), json.RawMessage(raw))
		if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
			t.Errorf("%s: err = %v", raw, err)
		}
	}
}

func TestSampleThatCannotFit(t *testing.T) {
	content := "MemTotal: 2 kB\nMemAvailable: 1 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"
	c := fixedCommand(linuxFixture{Stat: []string{""}, Meminfo: &content}.source())
	c.sleep = func(context.Context, time.Duration) error { t.Fatal("slept"); return nil }
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	data, err := c.Execute(ctx, json.RawMessage(`{"sample_window_ms":1000}`))
	if err != nil {
		t.Fatal(err)
	}
	got := data.(Data)
	if got.CPUUtilizationBP != nil || *got.MemoryUsedBytes != 1024 {
		t.Fatalf("data = %+v", got)
	}
	if got.Unavailable[0] != (datacontract.Unavailable{Field: "cpu_utilization_basis_points", Reason: datacontract.ReasonTimeout}) {
		t.Errorf("unavailable = %v", got.Unavailable)
	}
}

func TestCancelledDuringSample(t *testing.T) {
	c := newCommand(linuxFixture{Stat: []string{"cpu 1 1 1 1 1 1 1 1\n"}}.source())
	ctx, cancel := context.WithCancel(context.Background())
	c.sleep = func(ctx context.Context, d time.Duration) error { cancel(); return sleepContext(ctx, d) }
	if _, err := c.Execute(ctx, json.RawMessage(`{}`)); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseStat(t *testing.T) {
	got, ok := parseStat([]byte("cpu  1 2 3 4 5 6 7 8 100 200\n"))
	if !ok || got != (cpuTimes{busy: 27, total: 36}) {
		t.Errorf("guest fields: %+v %v", got, ok)
	}
	for _, bad := range []string{
		"", "cpu0 1 2 3 4 5 6 7 8\n", "cpu 1 2 3\n", "cpu 1 2 3 4 5 6 7 -8\n",
		"cpu 18446744073709551615 1 0 0 0 0 0 0\n", "cpu 1 2 3 4 5 6 7 8\x00", "cpu \xff",
		"cpu 1 2 3 4 5 6 7 8\n" + strings.Repeat("x", maxSourceBytes),
	} {
		if _, ok := parseStat([]byte(bad)); ok {
			t.Errorf("accepted %.40q", bad)
		}
	}
}

func TestBasisPoints(t *testing.T) {
	invalid, idle := datacontract.ReasonInvalidSourceData, datacontract.ReasonSourceUnavailable
	for _, tc := range []struct {
		name          string
		first, second cpuTimes
		want          metric
	}{
		{"rounded", cpuTimes{0, 0}, cpuTimes{2, 3}, known(6667)},
		{"full", cpuTimes{0, 0}, cpuTimes{5, 5}, known(10000)},
		{"zero delta", cpuTimes{1, 1}, cpuTimes{1, 1}, missing(idle)},
		{"wrap", cpuTimes{5, 9}, cpuTimes{1, 2}, missing(invalid)},
		{"over 100 percent", cpuTimes{0, 0}, cpuTimes{6, 5}, missing(invalid)},
		{"huge", cpuTimes{0, 0}, cpuTimes{1, math.MaxUint64}, missing(invalid)},
	} {
		if got := basisPoints(tc.first, tc.second); got != tc.want {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

func TestParseLoadavg(t *testing.T) {
	got := parseLoadavg([]byte("0.0005 1000.00 1000.01 1/1 1\n"))
	bad := missing(datacontract.ReasonInvalidSourceData)
	if got != [3]metric{known(1), known(1_000_000), bad} {
		t.Errorf("got %+v", got)
	}
	for _, content := range []string{"", "a b c", "-1 +1 1e3", ".5 5. 99999999999999999999"} {
		if parseLoadavg([]byte(content)) != [3]metric{bad, bad, bad} {
			t.Errorf("accepted %q", content)
		}
	}
}

func TestParseMeminfo(t *testing.T) {
	fallback := parseMeminfo([]byte("MemTotal: 10 kB\nMemFree: 1 kB\nBuffers: 2 kB\nCached: 3 kB\n"))
	if fallback.available != known(6144) || fallback.used != known(4096) {
		t.Errorf("fallback = %+v", fallback)
	}
	if m := parseMeminfo([]byte("MemTotal: 10 kB\n")); m.total.ok() || m.used.ok() || m.available.ok() || m.swapTotal.ok() {
		t.Errorf("no estimate, no swap = %+v", m)
	}
	for _, content := range []string{
		"MemTotal: 18446744073709551615 kB\nMemAvailable: 1 kB\n",
		"MemTotal: 1 kB\nMemAvailable: 2 kB\n",
		"MemTotal: 1\nMemAvailable: 1 kB\n",
	} {
		if m := parseMeminfo([]byte(content)); m.used.ok() {
			t.Errorf("%q = %+v", content, m)
		}
	}
	if m := parseMeminfo([]byte("SwapTotal: 1 kB\nSwapFree: 2 kB\n")); m.swapTotal.ok() || m.swapUsed.ok() {
		t.Errorf("free above total = %+v", m)
	}
}

func TestWindowsMemory(t *testing.T) {
	if m := windowsMemory(memoryStatus{100, 50, 90, 10}); m.swapTotal.ok() || m.swapUsed.ok() || !m.used.ok() {
		t.Errorf("commit limit below physical = %+v", m)
	}
	if m := windowsMemory(memoryStatus{100, 50, 100, 40}); m.swapTotal != known(0) || m.swapUsed != known(0) {
		t.Errorf("no pagefile = %+v", m)
	}
	if m := windowsMemory(memoryStatus{100, 50, 200, 190}); m.swapUsed != known(0) {
		t.Errorf("commit below physical use = %+v", m)
	}
	if m := windowsMemory(memoryStatus{100, 101, 200, 100}); m.total.ok() || m.used.ok() || m.available.ok() {
		t.Errorf("available above total = %+v", m)
	}
}

func TestHostSource(t *testing.T) {
	data, err := New().Execute(context.Background(), json.RawMessage(`{"sample_window_ms":50}`))
	if err != nil {
		t.Fatal(err)
	}
	got := data.(Data)
	if got.LogicalCPUCount < 1 || got.MemoryTotalBytes == nil || got.SwapTotalBytes == nil {
		t.Errorf("data = %+v", got)
	}
}

func FuzzParseStat(f *testing.F) {
	f.Add([]byte("cpu 1 2 3 4 5 6 7 8 9 10\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if times, ok := parseStat(data); ok && times.busy > times.total {
			t.Errorf("busy above total: %+v", times)
		}
	})
}

func FuzzParseLoadavg(f *testing.F) {
	f.Add([]byte("1.25 0.90 0.75 1/200 42\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, m := range parseLoadavg(data) {
			if m.ok() && m.value > maxLoadMilli {
				t.Errorf("load %d", m.value)
			}
		}
	})
}

func FuzzParseMeminfo(f *testing.F) {
	f.Add([]byte("MemTotal: 2 kB\nMemAvailable: 1 kB\nSwapTotal: 1 kB\nSwapFree: 1 kB\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m := parseMeminfo(data)
		if m.used.ok() && m.used.value+m.available.value != m.total.value {
			t.Errorf("memory triple %+v", m)
		}
		if m.swapUsed.ok() && m.swapUsed.value > m.swapTotal.value {
			t.Errorf("swap %+v", m)
		}
	})
}
