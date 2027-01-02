//go:build linux

package helper

// Issue #72 Linux driver tests against a scripted fake
// D-Bus transport: category mapping, exact resolution,
// ambiguity refusal, and trusted-only transaction flags.

import (
	"context"
	"encoding/binary"
	"sync"
	"testing"
)

type fakePKTransport struct {
	mu           sync.Mutex
	signalCh     chan *dbusMessage
	calls        []string
	callBodies   map[string][]byte
	packages     []dbusPackage // GetUpdates reply
	resolved     []dbusPackage // Resolve reply
	exitCode     uint32        // UpdatePackages Finished exit
	restartByPkg map[string]uint32
}

const fakePKTxPath = "/org/freedesktop/PackageKit/Transaction/1"

func newFakePKTransport() *fakePKTransport {
	return &fakePKTransport{signalCh: make(chan *dbusMessage, 64), callBodies: map[string][]byte{}, exitCode: 1}
}

func (f *fakePKTransport) Call(_ context.Context, _, _, _, member, _ string, body []byte) (*dbusMessage, string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, member)
	f.callBodies[member] = append([]byte(nil), body...)
	f.mu.Unlock()
	switch member {
	case "CreateTransaction":
		return &dbusMessage{Type: dbusTypeMethodReturn, Body: encodeDBusStrings(fakePKTxPath)}, "", nil
	case "AddMatch", "Hello":
		return &dbusMessage{Type: dbusTypeMethodReturn}, "", nil
	case "GetUpdates":
		f.enqueuePackages(f.packages)
		f.enqueueFinished(1)
	case "Resolve":
		f.enqueuePackages(f.resolved)
		f.enqueueFinished(1)
	case "UpdatePackages":
		f.enqueueSignal("StatusChanged", encodeDBusUint32s(17))
		for pkgID, restart := range f.restartByPkg {
			body := encodeDBusUint32s(restart)
			body = encodePkString(body, pkgID)
			f.enqueueSignal("RequireRestart", body)
		}
		f.enqueueFinished(f.exitCode)
	}
	return &dbusMessage{Type: dbusTypeMethodReturn}, "", nil
}

func (f *fakePKTransport) WaitSignal(ctx context.Context) (*dbusMessage, error) {
	select {
	case msg := <-f.signalCh:
		return msg, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *fakePKTransport) Close() error { return nil }

func (f *fakePKTransport) enqueueSignal(member string, body []byte) {
	f.signalCh <- &dbusMessage{
		Type: dbusTypeSignal, Path: fakePKTxPath,
		Interface: pkTxIface, Member: member, Body: body, Signature: "x",
	}
}

func (f *fakePKTransport) enqueuePackages(pkgs []dbusPackage) {
	f.enqueueSignal("Packages", encodePkPackagesBody(pkgs))
}

func (f *fakePKTransport) enqueueFinished(exit uint32) {
	f.enqueueSignal("Finished", encodeDBusUint32s(exit, 3))
}

func encodeDBusUint32s(values ...uint32) []byte {
	var body []byte
	for _, v := range values {
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], v)
		body = append(body, buf[:]...)
	}
	return body
}

func encodePkString(body []byte, s string) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(s)))
	body = append(body, lenBuf[:]...)
	body = append(body, s...)
	body = append(body, 0)
	return body
}

func encodePkPackagesBody(pkgs []dbusPackage) []byte {
	// One body buffer: every alignment is relative to the
	// body start, exactly as the decoder reads it. The
	// first four bytes are the array length placeholder.
	body := []byte{0, 0, 0, 0}
	padTo := func(n int) {
		for len(body)%n != 0 {
			body = append(body, 0)
		}
	}
	putString := func(s string) {
		padTo(4)
		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(s)))
		body = append(body, lenBuf[:]...)
		body = append(body, s...)
		body = append(body, 0)
	}
	putVariantU32 := func(v uint32) {
		body = append(body, byte(1), 'u', 0)
		padTo(4)
		body = append(body, encodeDBusUint32s(v)...)
	}
	for _, pkg := range pkgs {
		padTo(8)
		putString(pkg.ID)
		padTo(8)
		dictLenPos := len(body)
		body = append(body, 0, 0, 0, 0)
		dictStart := len(body)
		padTo(8)
		putString("info")
		putVariantU32(pkg.Info)
		if pkg.HasSeverity {
			padTo(8)
			putString("severity")
			putVariantU32(pkg.Severity)
		}
		binary.LittleEndian.PutUint32(body[dictLenPos:dictLenPos+4], uint32(len(body)-dictStart))
	}
	binary.LittleEndian.PutUint32(body[0:4], uint32(len(body)-4))
	return body
}

func pkDriver(fake *fakePKTransport) *linuxUpdatesDriver {
	return &linuxUpdatesDriver{newTransport: func() (dbusTransport, error) { return fake, nil }}
}

func TestLinuxDriverCollectCategories(t *testing.T) {
	fake := newFakePKTransport()
	fake.packages = []dbusPackage{
		{ID: "openssl;3.0.0;amd64;repo", Info: 13},
		{ID: "kernel;6.1;amd64;repo", Info: 12, Severity: 4, HasSeverity: true},
		{ID: "curl;1.0;amd64;repo", Info: 14},
	}
	items, ok := pkDriver(fake).CollectPending(context.Background())
	if !ok || len(items) != 3 {
		t.Fatalf("collect = %v ok=%v", items, ok)
	}
	want := map[string]string{"openssl": "security", "kernel": "critical", "curl": "other"}
	for _, item := range items {
		if want[item.ID] != item.Category {
			t.Errorf("%s category = %s, want %s", item.ID, item.Category, want[item.ID])
		}
		if !item.EulaAccepted {
			t.Errorf("%s must be eula-accepted on Linux", item.ID)
		}
	}
	if items[0].CandidateVersion != "3.0.0" {
		t.Errorf("candidate = %q", items[0].CandidateVersion)
	}
}

func TestLinuxDriverLegacyCategories(t *testing.T) {
	fake := newFakePKTransport()
	fake.packages = []dbusPackage{
		{ID: "legacysec;1.0;amd64;repo", Info: 8},
		{ID: "legacyimp;1.0;amd64;repo", Info: 7},
	}
	items, ok := pkDriver(fake).CollectPending(context.Background())
	if !ok || len(items) != 2 {
		t.Fatalf("collect = %v ok=%v", items, ok)
	}
	if items[0].Category != "security" {
		t.Errorf("legacy info 8 category = %s, want security", items[0].Category)
	}
	if items[1].Category != "critical" {
		t.Errorf("legacy info 7 category = %s, want critical", items[1].Category)
	}
}

func TestLinuxDriverRequireRestartSystem(t *testing.T) {
	fake := newFakePKTransport()
	fake.resolved = []dbusPackage{{ID: "openssl;3.0.0;amd64;repo"}}
	fake.restartByPkg = map[string]uint32{"openssl;3.0.0;amd64;repo": 4}
	driver := pkDriver(fake)
	outcomes, reboot, ok := driver.InstallBatch(context.Background(), []updatesNativeItem{
		{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true},
	}, nil)
	if !ok {
		t.Fatal("batch driver failed")
	}
	if outcomes["openssl"] != "reboot_required" || !reboot {
		t.Fatalf("SYSTEM restart outcome = %v reboot=%v, want reboot_required/true", outcomes, reboot)
	}
	// SESSION (3) does not count as reboot_required.
	fake2 := newFakePKTransport()
	fake2.resolved = []dbusPackage{{ID: "openssl;3.0.0;amd64;repo"}}
	fake2.restartByPkg = map[string]uint32{"openssl;3.0.0;amd64;repo": 3}
	outcomes2, reboot2, ok2 := pkDriver(fake2).InstallBatch(context.Background(), []updatesNativeItem{
		{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true},
	}, nil)
	if !ok2 || outcomes2["openssl"] != "installed" || reboot2 {
		t.Fatalf("SESSION restart outcome = %v reboot=%v, want installed/false", outcomes2, reboot2)
	}
}

func TestLinuxDriverAmbiguousResolveFailsItem(t *testing.T) {
	fake := newFakePKTransport()
	fake.resolved = []dbusPackage{
		{ID: "openssl;3.0.0;amd64;repo"},
		{ID: "openssl;3.0.1;amd64;repo"},
	}
	driver := pkDriver(fake)
	outcomes, _, ok := driver.InstallBatch(context.Background(), []updatesNativeItem{
		{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true},
	}, nil)
	if !ok {
		t.Fatal("batch driver failed")
	}
	if outcomes["openssl"] != "failed" {
		t.Fatalf("ambiguous outcome = %s, want failed", outcomes["openssl"])
	}
	for _, call := range fake.calls {
		if call == "UpdatePackages" {
			t.Fatal("ambiguous resolution must never reach UpdatePackages")
		}
	}
}

func TestLinuxDriverTrustedOnlyFlags(t *testing.T) {
	fake := newFakePKTransport()
	fake.resolved = []dbusPackage{{ID: "openssl;3.0.0;amd64;repo"}}
	driver := pkDriver(fake)
	outcomes, _, ok := driver.InstallBatch(context.Background(), []updatesNativeItem{
		{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true},
	}, nil)
	if !ok || outcomes["openssl"] != "installed" {
		t.Fatalf("outcomes = %v ok=%v calls=%v", outcomes, ok, fake.calls)
	}
	body := fake.callBodies["UpdatePackages"]
	if len(body) < 8 {
		t.Fatalf("UpdatePackages body too short: %v", body)
	}
	flags := binary.LittleEndian.Uint64(body[0:8])
	if flags != 0 {
		t.Fatalf("transaction flags = %d, want 0 (trusted-only, never allow-untrusted)", flags)
	}
	// The package identifier travels in the string array.
	found := false
	if len(body) > 8 && string(body[8:]) != "" {
		found = true
	}
	if !found {
		t.Fatal("UpdatePackages body carries no package ids")
	}
}

func TestLinuxInstalledEvidencePresentRule(t *testing.T) {
	cases := []struct {
		name        string
		resolvedID  string
		candidate   string
		wantPresent bool
	}{
		{"empty resolved version and empty candidate", "openssl;;amd64;repo", "", false},
		{"empty resolved version with candidate", "openssl;;amd64;repo", "1.0", false},
		{"unparseable candidate", "openssl;1.0;amd64;repo", "beta", false},
		{"unparseable resolved version", "openssl;beta;amd64;repo", "1.0", false},
		{"best equals candidate", "openssl;1.0;amd64;repo", "1.0", true},
		{"best above candidate", "openssl;2.0;amd64;repo", "1.0", true},
		{"best below candidate", "openssl;0.9;amd64;repo", "1.0", false},
		{"candidate empty best known", "openssl;1.0;amd64;repo", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakePKTransport()
			fake.resolved = []dbusPackage{{ID: tc.resolvedID}}
			ev, ok := pkDriver(fake).InstalledEvidence(context.Background(), []updatesNativeItem{
				{ID: "openssl", CandidateVersion: tc.candidate},
			})
			if !ok {
				t.Fatal("evidence not ok")
			}
			got, found := ev["openssl"]
			if !found {
				t.Fatalf("no evidence for openssl: %v", ev)
			}
			if got.Present != tc.wantPresent {
				t.Errorf("Present = %v, want %v (evidence %+v)", got.Present, tc.wantPresent, got)
			}
		})
	}
}
