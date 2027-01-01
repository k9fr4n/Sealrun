package softwareinventory

import (
	"context"
	"errors"
	"io"
	"strings"
	"syscall"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeDpkgSource struct {
	content    []byte
	openErr    error
	rpmPresent bool
	opens      int
	readerErr  error
}

type errAfterReader struct {
	data []byte
	err  error
	sent bool
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(p, r.data), nil
	}
	return 0, r.err
}

func (f *fakeDpkgSource) openStatus() (io.ReadCloser, error) {
	f.opens++
	if f.openErr != nil {
		return nil, f.openErr
	}
	if f.readerErr != nil {
		return io.NopCloser(&errAfterReader{data: f.content, err: f.readerErr}), nil
	}
	return io.NopCloser(strings.NewReader(string(f.content))), nil
}

func (f *fakeDpkgSource) rpmDBPresent() bool { return f.rpmPresent }

const dpkgFixture = `Package: alpha
Status: install ok installed
Priority: optional
Section: utils
Installed-Size: 1234
Maintainer: Alice Example <alice-secret@example.invalid>
Architecture: amd64
Version: 1.2.3-4
Description: Alpha package
 Long description line one.
 .
 Another paragraph inside the description.

Package: beta
Status: install ok installed
Architecture: all
Version: 2.0

Package: gamma
Status: deinstall ok config-files
Architecture: amd64
Version: 3.0

Package: delta
Status: install ok half-installed
Architecture: arm64
Version: 4.0

Package: epsilon
Status: install ok installed
Architecture: weirdarch
Version: 5.0
`

func TestDpkgHappyPathAndFieldAllowlist(t *testing.T) {
	src := &fakeDpkgSource{content: []byte(dpkgFixture)}
	backend := &linuxBackend{source: src}
	records, aggregated, err := backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(aggregated) != 0 {
		t.Fatalf("aggregated = %+v, want none (description continuations are fine)", aggregated)
	}
	if len(records) != 3 {
		t.Fatalf("records = %+v, want alpha+beta+epsilon installed only", records)
	}
	alpha := records[0]
	if alpha.name != "alpha" || !alpha.nameKnown || alpha.version != "1.2.3-4" ||
		alpha.arch != "x86_64" || alpha.archInvalid || alpha.publisherKnown || alpha.installedKnown ||
		alpha.source != sourceDebian {
		t.Errorf("alpha = %+v", alpha)
	}
	if records[1].name != "beta" || records[1].arch != "" || records[1].archInvalid {
		t.Errorf("beta (arch all) = %+v, want known-null arch", records[1])
	}
	if records[2].name != "epsilon" || records[2].arch != "" || !records[2].archInvalid {
		t.Errorf("epsilon (odd arch) = %+v, want invalid arch", records[2])
	}
	// Maintainer and every skipped field were never retained.
	joined := ""
	for _, rec := range records {
		joined += rec.name + "|" + rec.publisher + "|" + rec.version + "|"
	}
	for _, forbidden := range []string{"alice-secret", "Example <alice", "Long description", "utils"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("skipped field content retained: %q in %q", forbidden, joined)
		}
	}
	if src.opens != 1 {
		t.Errorf("status opens = %d, want exactly 1", src.opens)
	}
}

func TestDpkgFieldCaseAndResync(t *testing.T) {
	content := `package: lower
status: install ok installed
architecture: i386
version: 1.0

Package: dup
Status: install ok installed
Version: 1.0
Version: 2.0
Architecture: amd64

Package: after-dup
Status: install ok installed
Version: 3.0
Architecture: arm64

MalformedLineWithoutColon
Status: install ok installed
Package: resynced
Version: 4.0
Architecture: amd64

Package: tail
Status: install ok installed
Version: 5.0
Architecture: amd64`
	src := &fakeDpkgSource{content: []byte(content)}
	backend := &linuxBackend{source: src}
	records, aggregated, err := backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, rec := range records {
		names = append(names, rec.name)
	}
	// Lowercase field names are recognized (ASCII
	// case-insensitive); the duplicate-Version and
	// colon-less paragraphs are malformed and skipped,
	// and parsing resynchronises at the next paragraph.
	want := []string{"lower", "after-dup", "tail"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("names = %v, want %v", names, want)
	}
	found := false
	for _, rec := range records {
		if rec.name == "lower" && rec.arch != "x86" {
			t.Errorf("i386 mapping = %+v, want x86", rec)
		}
	}
	for _, entry := range aggregated {
		if entry.Field == "items" && entry.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want items invalid_source_data for malformed paragraphs", aggregated)
	}
}

func TestDpkgContinuationRules(t *testing.T) {
	content := `Package: cont-retained
 cont
Status: install ok installed
Version: 1.0
Architecture: amd64

Package: cont-desc
Status: install ok installed
Description: fine
 more description
Version: 1.0
Architecture: amd64

 orphan continuation first
Package: orphan
Status: install ok installed
Version: 1.0
Architecture: amd64

Package: good
Status: install ok installed
Version: 2.0
Architecture: amd64

`
	src := &fakeDpkgSource{content: []byte(content)}
	backend := &linuxBackend{source: src}
	records, _, err := backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, rec := range records {
		names = append(names, rec.name)
	}
	if strings.Join(names, ",") != "cont-desc,good" {
		t.Errorf("names = %v, want cont-desc (skipped-field continuation ok) and good only", names)
	}
}

func TestDpkgOverlongLineAndParagraph(t *testing.T) {
	longLine := "Description: " + strings.Repeat("x", 9000) + "\n"
	var b strings.Builder
	b.WriteString("Package: toolong\nStatus: install ok installed\n")
	b.WriteString(longLine)
	b.WriteString("Version: 1.0\nArchitecture: amd64\n\n")
	// Paragraph over 64 KiB via many short continuation lines:
	b.WriteString("Package: bigpara\nStatus: install ok installed\nDescription: start\n")
	for i := 0; i < 1000; i++ {
		b.WriteString(" continuation line to grow the paragraph well beyond the cap padding padding\n")
	}
	b.WriteString("Version: 1.0\nArchitecture: amd64\n\n")
	b.WriteString("Package: survivor\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n")
	src := &fakeDpkgSource{content: []byte(b.String())}
	backend := &linuxBackend{source: src}
	records, aggregated, err := backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].name != "survivor" {
		t.Fatalf("records = %+v, want only the paragraph after both malformed ones", records)
	}
	found := false
	for _, entry := range aggregated {
		if entry.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want invalid_source_data", aggregated)
	}
}

// Once a paragraph is malformed (here: a duplicate field
// early on), its remaining lines are consumed without
// effect and parsing resynchronises at the blank line.
func TestDpkgMalformedParagraphConsumedAndResyncs(t *testing.T) {
	var b strings.Builder
	b.WriteString("Package: broken\nStatus: install ok installed\nVersion: 1.0\nVersion: 2.0\n")
	for i := 0; i < 500; i++ {
		b.WriteString("X-Extra-Field-")
		b.WriteString(strings.Repeat("y", i%50))
		b.WriteString(": some value that must not be retained\n")
	}
	b.WriteString("Architecture: amd64\n\n")
	b.WriteString("Package: survivor\nStatus: install ok installed\nVersion: 9.0\nArchitecture: arm64\n")
	src := &fakeDpkgSource{content: []byte(b.String())}
	backend := &linuxBackend{source: src}
	records, aggregated, err := backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].name != "survivor" {
		t.Fatalf("records = %+v, want only the paragraph after the malformed one", records)
	}
	found := false
	for _, entry := range aggregated {
		if entry.Field == "items" && entry.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want one invalid_source_data entry", aggregated)
	}
}

func TestDpkgArchMappingTable(t *testing.T) {
	cases := []struct {
		value   string
		present bool
		arch    string
		invalid bool
	}{
		{"amd64", true, "x86_64", false},
		{"arm64", true, "arm64", false},
		{"i386", true, "x86", false},
		{"all", true, "", false},
		{"ppc64el", true, "", true},
		{"", true, "", true},
		{"", false, "", true},
	}
	for _, tc := range cases {
		arch, invalid := mapDebianArch(tc.value, tc.present)
		if arch != tc.arch || invalid != tc.invalid {
			t.Errorf("mapDebianArch(%q,%v) = %q,%v want %q,%v", tc.value, tc.present, arch, invalid, tc.arch, tc.invalid)
		}
	}
}

func TestLinuxBackendSourceMatrixAndRPMRule(t *testing.T) {
	onePkg := []byte("Package: solo\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n")

	// windows_registry on Linux: not_supported, file never opened.
	src := &fakeDpkgSource{content: onePkg}
	backend := &linuxBackend{source: src}
	records, agg, err := backend.List(context.Background(), sourceWindowsRegistry, requestOptions{})
	if err != nil || len(records) != 0 || len(agg) != 1 || agg[0].Reason != datacontract.ReasonNotSupported || src.opens != 0 {
		t.Errorf("windows_registry-on-linux = %+v %+v err=%v opens=%d", records, agg, err, src.opens)
	}

	// Explicit rpm: source_unavailable whether or not a DB
	// directory exists, and the status file is never opened.
	for _, present := range []bool{true, false} {
		src := &fakeDpkgSource{content: onePkg, rpmPresent: present}
		backend := &linuxBackend{source: src}
		records, agg, err = backend.List(context.Background(), sourceRPM, requestOptions{})
		if err != nil || len(records) != 0 || len(agg) != 1 || agg[0].Reason != datacontract.ReasonSourceUnavailable || src.opens != 0 {
			t.Errorf("rpm present=%v = %+v %+v err=%v opens=%d", present, records, agg, err, src.opens)
		}
	}

	// all with an RPM DB directory: Debian items plus the
	// RPM source_unavailable entry.
	src = &fakeDpkgSource{content: onePkg, rpmPresent: true}
	backend = &linuxBackend{source: src}
	records, agg, err = backend.List(context.Background(), sourceAll, requestOptions{})
	if err != nil || len(records) != 1 || len(agg) != 1 || agg[0].Reason != datacontract.ReasonSourceUnavailable {
		t.Errorf("all+rpm-present = %+v %+v err=%v", records, agg, err)
	}

	// all without an RPM DB directory: RPM is not mentioned.
	src = &fakeDpkgSource{content: onePkg, rpmPresent: false}
	backend = &linuxBackend{source: src}
	records, agg, err = backend.List(context.Background(), sourceAll, requestOptions{})
	if err != nil || len(records) != 1 || len(agg) != 0 {
		t.Errorf("all+rpm-absent = %+v %+v err=%v, want silent re RPM", records, agg, err)
	}
}

func TestDpkgUnreadableAndTornReads(t *testing.T) {
	src := &fakeDpkgSource{openErr: syscall.ENOENT}
	backend := &linuxBackend{source: src}
	records, agg, err := backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil || len(records) != 0 || len(agg) != 1 || agg[0].Reason != datacontract.ReasonSourceUnavailable {
		t.Errorf("missing status = %+v %+v err=%v, want partial source_unavailable success", records, agg, err)
	}
	src = &fakeDpkgSource{openErr: syscall.EACCES}
	backend = &linuxBackend{source: src}
	_, agg, err = backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil || len(agg) != 1 || agg[0].Reason != datacontract.ReasonPermissionDenied {
		t.Errorf("denied status = %+v err=%v, want partial permission_denied", agg, err)
	}

	// Torn read: one good paragraph, then a stream error.
	src = &fakeDpkgSource{
		content:   []byte("Package: first\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n"),
		readerErr: errors.New("torn"),
	}
	backend = &linuxBackend{source: src}
	records, agg, err = backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil {
		t.Fatalf("torn read err = %v, want partial success", err)
	}
	if len(records) != 1 || records[0].name != "first" {
		t.Errorf("torn records = %+v, want the collected paragraph kept", records)
	}
	found := false
	for _, entry := range agg {
		if entry.Reason == datacontract.ReasonSourceUnavailable {
			found = true
		}
	}
	if !found {
		t.Errorf("torn aggregated = %+v, want source_unavailable", agg)
	}
}

func TestDpkgDeadlineAndItemCap(t *testing.T) {
	src := &fakeDpkgSource{content: []byte(dpkgFixture)}
	backend := &linuxBackend{source: src}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := backend.List(ctx, sourceDebian, requestOptions{}); err == nil {
		t.Errorf("cancelled List succeeded")
	}

	var b strings.Builder
	for i := 0; i < maxLinuxItems+5; i++ {
		b.WriteString("Package: pkg\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n")
	}
	// Names repeat on purpose: the backend cap counts
	// collected records before core deduplication.
	src = &fakeDpkgSource{content: []byte(b.String())}
	backend = &linuxBackend{source: src}
	records, agg, err := backend.List(context.Background(), sourceDebian, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != maxLinuxItems {
		t.Errorf("records = %d, want the %d cap", len(records), maxLinuxItems)
	}
	found := false
	for _, entry := range agg {
		if entry.Reason == datacontract.ReasonTruncated {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want truncated", agg)
	}
}
