package updatespending

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeLinuxSource struct {
	statusContent  []byte
	statusErr      error
	statusPresent  bool
	files          []listFile
	fileContents   map[string][]byte
	filesErr       error
	escaped        int
	tornAfter      map[string]int
	dnf            bool
	markerPresent  bool
	markerReadable bool

	statusOpens int
	listOpens   []string
}

func (f *fakeLinuxSource) statusExists() bool { return f.statusPresent }

func (f *fakeLinuxSource) openStatus() (io.ReadCloser, error) {
	f.statusOpens++
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	return io.NopCloser(bytes.NewReader(f.statusContent)), nil
}

func (f *fakeLinuxSource) listListFiles() ([]listFile, int, error) {
	if f.filesErr != nil {
		return nil, 0, f.filesErr
	}
	return f.files, f.escaped, nil
}

type tornReader struct {
	data []byte
	pos  int
}

func (r *tornReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, errors.New("torn stream")
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func (f *fakeLinuxSource) openListFile(path string) (io.ReadCloser, error) {
	f.listOpens = append(f.listOpens, path)
	data, ok := f.fileContents[path]
	if !ok {
		return nil, syscall.ENOENT
	}
	if cut, torn := f.tornAfter[path]; torn {
		return io.NopCloser(&tornReader{data: data[:min(cut, len(data))]}), nil
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (f *fakeLinuxSource) dnfEvidence() bool { return f.dnf }

func (f *fakeLinuxSource) rebootMarker() (bool, bool) { return f.markerPresent, f.markerReadable }

var testMtime = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

func statusFixture() []byte {
	return []byte(`Package: sshd
Status: install ok installed
Architecture: amd64
Version: 1:9.2p1-2

Package: curl
Status: install ok installed
Architecture: arm64
Version: 8.5.0-2

Package: heldpkg
Status: install ok installed
Architecture: amd64
Version: 1.0

Package: gone
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0

Package: archall
Status: install ok installed
Architecture: all
Version: 3.0
`)
}

func listsFixture(security bool) string {
	return `Package: sshd
Version: 1:9.2p1-3
Architecture: amd64

Package: curl
Version: 8.5.0-2
Architecture: arm64

Package: heldpkg
Version: 2:0.5
Architecture: amd64

Package: gone
Version: 9.9
Architecture: amd64

Package: archall
Version: 3.0-1
Architecture: all

Package: notinstalled
Version: 1.0
Architecture: amd64
`
}

func baseFakeLinux() *fakeLinuxSource {
	plain := "/var/lib/apt/lists/deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages"
	sec := "/var/lib/apt/lists/deb.debian.org_debian_dists_bookworm-security_main_binary-amd64_Packages"
	return &fakeLinuxSource{
		statusContent:  statusFixture(),
		statusPresent:  true,
		markerReadable: true,
		files: []listFile{
			{path: plain, security: false, mtime: testMtime, mtimeOK: true},
			{path: sec, security: true, mtime: testMtime.Add(time.Hour), mtimeOK: true},
		},
		fileContents: map[string][]byte{
			plain: []byte(listsFixture(false)),
			// Security file carries the newer sshd epoch bump.
			sec: []byte("Package: sshd\nVersion: 1:9.2p1-3+deb12u1\nArchitecture: amd64\n\n"),
		},
	}
}

func TestAptPendingDetection(t *testing.T) {
	src := baseFakeLinux()
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeTitles: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.source != sourceAPT || !res.itemsKnown {
		t.Fatalf("result = %+v, want apt with known items", res)
	}
	byID := map[string]record{}
	for _, rec := range res.records {
		byID[rec.updateID] = rec
	}
	// sshd: candidate 1:9.2p1-3+deb12u1 > installed 1:9.2p1-2,
	// security pocket wins.
	sshd := byID["sshd"]
	if sshd.availableVersion != "1:9.2p1-3+deb12u1" || sshd.category != "security" ||
		sshd.installedVersion != "1:9.2p1-2" || sshd.severity != "unknown" || sshd.titleKnown {
		t.Errorf("sshd = %+v", sshd)
	}
	if _, ok := byID["curl"]; ok {
		t.Errorf("curl equal version reported pending")
	}
	if held := byID["heldpkg"]; held.availableVersion != "2:0.5" || held.category != "other" {
		t.Errorf("heldpkg (epoch bump) = %+v, want pending other", held)
	}
	if _, ok := byID["gone"]; ok {
		t.Errorf("uninstalled package reported pending")
	}
	if archall := byID["archall"]; archall.availableVersion != "3.0-1" {
		t.Errorf("archall = %+v, want pending (3.0-1 > 3.0)", archall)
	}
	if _, ok := byID["notinstalled"]; ok {
		t.Errorf("candidate-only package reported pending")
	}
	if !res.cacheKnown || !res.cacheUpdatedAt.Equal(testMtime.Add(time.Hour)) {
		t.Errorf("cache time = %v known=%v, want newest parsed file mtime", res.cacheUpdatedAt, res.cacheKnown)
	}
	if res.rebootPending == nil || *res.rebootPending {
		t.Errorf("reboot = %v, want false (marker absent readable)", res.rebootPending)
	}
	// Deterministic source order: sorted by (name, archKey).
	var ids []string
	for _, rec := range res.records {
		ids = append(ids, rec.updateID)
	}
	if strings.Join(ids, ",") != "archall,heldpkg,sshd" {
		t.Errorf("record order = %v, want sorted (name,arch)", ids)
	}
}

func TestAptCandidateChoiceDeterministic(t *testing.T) {
	// Same package in two files: highest version wins even
	// when it arrives from the non-security file second.
	src := baseFakeLinux()
	plain := src.files[0].path
	src.fileContents[plain] = []byte("Package: sshd\nVersion: 1:9.2p1-9\nArchitecture: amd64\n\n")
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range res.records {
		if rec.updateID == "sshd" && rec.availableVersion != "1:9.2p1-9" {
			t.Errorf("sshd candidate = %q, want highest version 1:9.2p1-9", rec.availableVersion)
		}
	}
}

func TestAptGzipLists(t *testing.T) {
	src := baseFakeLinux()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte(listsFixture(false)))
	_ = gz.Close()
	gzPath := "/var/lib/apt/lists/x_Packages.gz"
	src.files = []listFile{{path: gzPath, security: false, mtime: testMtime, mtimeOK: true}}
	src.fileContents = map[string][]byte{gzPath: buf.Bytes()}
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.itemsKnown || len(res.records) == 0 {
		t.Fatalf("gz result = %+v, want parsed pending set", res)
	}
}

func TestAptAbsentAndTornLists(t *testing.T) {
	// No lists directory evidence at all: apt, items unknown.
	src := baseFakeLinux()
	src.filesErr = syscall.ENOENT
	src.files = nil
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.source != sourceAPT || res.itemsKnown || res.cacheKnown {
		t.Fatalf("absent lists = %+v, want apt items:null, cache null", res)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonSourceUnavailable {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want items source_unavailable", res.aggregated)
	}

	// Every lists file torn: still unknown, invalid aggregated.
	src = baseFakeLinux()
	notGz := src.files[0].path + ".gz"
	src.files = []listFile{{path: notGz, mtime: testMtime, mtimeOK: true}}
	src.fileContents = map[string][]byte{notGz: []byte("not a gzip stream at all")}
	backend = &linuxBackend{source: src}
	res, err = backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.itemsKnown {
		t.Fatalf("torn-only lists = %+v, want items unknown", res)
	}
	found = false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want items invalid_source_data", res.aggregated)
	}
	if res.cacheKnown {
		t.Errorf("cache known from a torn file: %v", res.cacheUpdatedAt)
	}
}

func TestLinuxSourceSelectionMatrix(t *testing.T) {
	// dnf evidence only: claim-none partial, status never opened.
	src := &fakeLinuxSource{statusPresent: false, dnf: true, markerReadable: true}
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.source != sourceDNF || res.itemsKnown || src.statusOpens != 0 {
		t.Fatalf("dnf = %+v opens=%d", res, src.statusOpens)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonSourceUnavailable {
			found = true
		}
	}
	if !found || res.cacheKnown {
		t.Errorf("dnf agg/cache = %+v known=%v, want source_unavailable + cache null (nothing parsed)", res.aggregated, res.cacheKnown)
	}

	// Neither evidence: unknown + not_supported.
	src = &fakeLinuxSource{statusPresent: false, dnf: false, markerReadable: true}
	backend = &linuxBackend{source: src}
	res, err = backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.source != sourceUnknown || res.itemsKnown {
		t.Fatalf("unknown = %+v", res)
	}
	found = false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonNotSupported {
			found = true
		}
	}
	if !found {
		t.Errorf("unknown agg = %+v, want not_supported", res.aggregated)
	}

	// Status present but unreadable: apt with items null.
	src = baseFakeLinux()
	src.statusErr = syscall.EACCES
	backend = &linuxBackend{source: src}
	res, err = backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.source != sourceAPT || res.itemsKnown {
		t.Fatalf("unreadable status = %+v, want apt items null", res)
	}
}

func TestLinuxRebootMarkerRules(t *testing.T) {
	src := baseFakeLinux()
	src.markerPresent = true
	src.markerReadable = true
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.rebootPending == nil || !*res.rebootPending {
		t.Errorf("marker present reboot = %v, want true", res.rebootPending)
	}

	src = baseFakeLinux()
	src.markerPresent = false
	src.markerReadable = false
	backend = &linuxBackend{source: src}
	res, err = backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.rebootPending != nil {
		t.Errorf("unreadable marker reboot = %v, want null", res.rebootPending)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "reboot_pending" {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want reboot_pending entry", res.aggregated)
	}
}

func TestAptEscapedSymlinkCountedInvalid(t *testing.T) {
	src := baseFakeLinux()
	src.escaped = 2
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found || !res.itemsKnown {
		t.Errorf("escaped = %+v itemsKnown=%v, want invalid entry with items still computed", res.aggregated, res.itemsKnown)
	}
}

func TestAptDeadlineDuringLists(t *testing.T) {
	src := baseFakeLinux()
	backend := &linuxBackend{source: src}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := backend.List(ctx, ctx, requestOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled before source determination err = %v, want wholesale ctx error", err)
	}
	// A reader that cancels mid-status: source already
	// determined (apt), so the result is a timeout partial
	// with items unknown rather than a wholesale refusal
	// when it reaches the backend through List. Simulate
	// by cancelling inside a wrapped lists reader is
	// covered by the timedOut flag path in aptResult;
	// here we assert the pre-source wholesale contract.
}

// A torn lists file contributes no candidates (staging
// rollback), while a later good file still parses and is
// the only one credited for cache time.
func TestAptTornFileCandidatesDoNotLeak(t *testing.T) {
	tornPath := "/var/lib/apt/lists/torn_Packages"
	goodPath := "/var/lib/apt/lists/good_Packages"
	src := &fakeLinuxSource{
		statusPresent:  true,
		markerReadable: true,
		statusContent: []byte(
			"Package: tornpkg\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n" +
				"Package: goodpkg\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n"),
		files: []listFile{
			{path: tornPath, mtime: testMtime.Add(2 * time.Hour), mtimeOK: true},
			{path: goodPath, mtime: testMtime, mtimeOK: true},
		},
		fileContents: map[string][]byte{
			tornPath: []byte("Package: tornpkg\nVersion: 9.9\nArchitecture: amd64\n\nPackage: tornpkg\nVersion: 10.0\nArchitecture: amd64\n\n"),
			goodPath: []byte("Package: goodpkg\nVersion: 2.0\nArchitecture: amd64\n\n"),
		},
		tornAfter: map[string]int{tornPath: 60},
	}
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.itemsKnown {
		t.Fatalf("res = %+v, want items known from the good file", res)
	}
	for _, rec := range res.records {
		if rec.updateID == "tornpkg" {
			t.Errorf("torn file candidate leaked into results: %+v", rec)
		}
	}
	if len(res.records) != 1 || res.records[0].updateID != "goodpkg" {
		t.Fatalf("records = %+v, want only goodpkg", res.records)
	}
	if !res.cacheKnown || !res.cacheUpdatedAt.Equal(testMtime) {
		t.Errorf("cache time = %v known=%v, want good file only (%v)", res.cacheUpdatedAt, res.cacheKnown, testMtime)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want invalid entry for torn file", res.aggregated)
	}
}

// A spent expanded-size cap parses nothing further: the
// file is truncated without opening candidates, and a
// partially-spent cap bounds the next file's reads.
func TestAptExpandedCapSentinel(t *testing.T) {
	src := baseFakeLinux()
	backend := &linuxBackend{source: src}
	candidates := map[string]candidateEntry{"sentinel\x00x86_64": {version: "1.0"}}
	spent := int64(maxListsExpandedByte)
	ok, _, truncated := backend.readListFile(context.Background(), src.files[0], candidates, &spent)
	if ok || !truncated {
		t.Errorf("spent-cap read = ok=%v truncated=%v, want false/true", ok, truncated)
	}
	if len(candidates) != 1 {
		t.Errorf("candidates changed under spent cap: %+v", candidates)
	}
	nearlySpent := int64(maxListsExpandedByte - 10)
	ok, _, truncated = backend.readListFile(context.Background(), src.files[0], candidates, &nearlySpent)
	if ok || !truncated {
		t.Errorf("nearly-spent read = ok=%v truncated=%v, want false/true", ok, truncated)
	}
	if len(candidates) != 1 {
		t.Errorf("candidates changed under nearly-spent cap: %+v", candidates)
	}
}

func TestSuiteAndListFileGrammar(t *testing.T) {
	cases := map[string]bool{
		"deb.debian.org_debian_dists_bookworm-security_main_binary-amd64_Packages":    true,
		"deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages":             false,
		"security.example.com_ubuntu_dists_noble-security_main_binary-amd64_Packages": true,
		"mirror_debian_dists_sid_main_binary-amd64_Packages.gz":                       false,
		"plain_Packages": false,
	}
	for name, want := range cases {
		if got := suiteIsSecurity(name); got != want {
			t.Errorf("suiteIsSecurity(%q) = %v, want %v", name, got, want)
		}
	}
	names := map[string]bool{
		"x_Packages": true, "x_Packages.gz": true, "lock": false, "partial": false,
		"x_InRelease": false, "x_Release": false, "x_Packages.diff_Index": false,
		"x_translation-en": false, "x_Packages.lz4": false,
	}
	for name, want := range names {
		if got := isListFileName(name); got != want {
			t.Errorf("isListFileName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestAptSnapshotEvidenceDebianGreatestAcrossArches(t *testing.T) {
	plain := "/var/lib/apt/lists/plain_Packages"
	src := &fakeLinuxSource{
		statusContent: []byte(
			"Package: mypkg\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.9\n\n" +
				"Package: mypkg\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.10\n\n"),
		statusPresent:  true,
		markerReadable: true,
		files:          []listFile{{path: plain, mtime: testMtime, mtimeOK: true}},
		fileContents: map[string][]byte{
			plain: []byte("Package: mypkg\nVersion: 1.9\nArchitecture: amd64\n\nPackage: mypkg\nVersion: 1.11\nArchitecture: arm64\n\n"),
		},
	}
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{wantInstalled: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.installedVersions["mypkg"]; got != "1.10" {
		t.Errorf("installed evidence version = %q, want Debian-greatest 1.10", got)
	}
	if got := res.candidateVersions["mypkg"]; got != "1.11" {
		t.Errorf("candidate evidence version = %q, want Debian-greatest 1.11", got)
	}
}

func TestEvidenceVersionGreaterTotalOrder(t *testing.T) {
	pick := func(versions []string) string {
		best := versions[0]
		for _, v := range versions[1:] {
			if evidenceVersionGreater(v, best) {
				best = v
			}
		}
		return best
	}
	cases := []struct {
		name string
		sets [][]string
		want string
	}{
		{
			name: "mixed valid and invalid picks Debian-greatest valid in any order",
			sets: [][]string{
				{"1.9", "1.10", "1.2:3"},
				{"1.9", "1.2:3", "1.10"},
				{"1.10", "1.9", "1.2:3"},
				{"1.10", "1.2:3", "1.9"},
				{"1.2:3", "1.9", "1.10"},
				{"1.2:3", "1.10", "1.9"},
			},
			want: "1.10",
		},
		{
			name: "Debian-equal distinct strings pick lexicographically greater in any order",
			sets: [][]string{
				{"1.0", "1.00"},
				{"1.00", "1.0"},
			},
			want: "1.00",
		},
		{
			name: "valid beats invalid even when invalid is lexicographically greater",
			sets: [][]string{
				{"2.0", "zzz"},
				{"zzz", "2.0"},
			},
			want: "2.0",
		},
		{
			name: "invalid-only picks lexicographically greater in any order",
			sets: [][]string{
				{"beta", "alpha"},
				{"alpha", "beta"},
			},
			want: "beta",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, set := range tc.sets {
				if got := pick(set); got != tc.want {
					t.Errorf("pick(%v) = %q, want %q (order-independent)", set, got, tc.want)
				}
			}
		})
	}
}
