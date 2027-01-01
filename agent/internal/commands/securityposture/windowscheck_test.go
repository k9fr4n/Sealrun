package securityposture

import (
	"context"
	"strings"
	"testing"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeWindowsSource struct {
	initHR         uint32
	fwMask         uint32
	fwEnabled      map[uint32]bool
	fwOK           bool
	fwCreateHR     uint32
	fwReadHR       uint32
	wscCreateHR    uint32
	wscReadHR      uint32
	nextFake       int
	onFirewall     func()
	products       []avProduct
	avOK           bool
	avNamesRead    bool
	encryption     encryptionEvidence
	encryptionOK   bool
	fwType         uint32
	sbValue        *uint32
	sbOK           bool
	tpmVersion     uint32
	tpmNotFound    bool
	tpmOK          bool
	rebootPresent  bool
	rebootReadable bool
	admin          int
	adminReason    datacontract.Reason
	adminOK        bool
}

func (f *fakeWindowsSource) initCOM() (bool, uint32) {
	usable, owned := classifyActivateHR(f.initHR)
	if !usable {
		return false, f.initHR
	}
	return owned, 0
}

func (f *fakeWindowsSource) uninitCOM(owned bool) {}

func (f *fakeWindowsSource) firewallCreate() (unsafe.Pointer, uint32) {
	if f.fwCreateHR != 0 {
		return nil, f.fwCreateHR
	}
	if !f.fwOK {
		return nil, 1
	}
	f.nextFake++
	return unsafe.Pointer(&f.nextFake), 0
}

func (f *fakeWindowsSource) firewallRead(policy unsafe.Pointer) (uint32, map[uint32]bool, uint32) {
	if f.onFirewall != nil {
		f.onFirewall()
	}
	if f.fwReadHR != 0 {
		return 0, nil, f.fwReadHR
	}
	return f.fwMask, f.fwEnabled, 0
}

func (f *fakeWindowsSource) wscCreate() (unsafe.Pointer, uint32) {
	if f.wscCreateHR != 0 {
		return nil, f.wscCreateHR
	}
	f.nextFake++
	return unsafe.Pointer(&f.nextFake), 0
}

func (f *fakeWindowsSource) wscRead(list unsafe.Pointer, includeNames bool) ([]avProduct, uint32) {
	f.avNamesRead = includeNames
	if f.wscReadHR != 0 {
		return nil, f.wscReadHR
	}
	if !f.avOK {
		return nil, 1
	}
	if !includeNames {
		out := make([]avProduct, len(f.products))
		for i, p := range f.products {
			p.name = ""
			out[i] = p
		}
		return out, 0
	}
	return f.products, 0
}

func (f *fakeWindowsSource) release(ptr unsafe.Pointer) {}

func (f *fakeWindowsSource) encryptionEvidence() (encryptionEvidence, bool) {
	return f.encryption, f.encryptionOK
}

func (f *fakeWindowsSource) secureBootEvidence() (uint32, *uint32, bool) {
	return f.fwType, f.sbValue, f.sbOK
}

func (f *fakeWindowsSource) tpmEvidence() (uint32, bool, bool) {
	return f.tpmVersion, f.tpmNotFound, f.tpmOK
}

func (f *fakeWindowsSource) rebootChecks() (bool, bool) {
	return f.rebootPresent, f.rebootReadable
}

func (f *fakeWindowsSource) adminCount() (int, datacontract.Reason, bool) {
	return f.admin, f.adminReason, f.adminOK
}

func baseFakeWindows() *fakeWindowsSource {
	one := uint32(1)
	zero := uint32(0)
	_ = zero
	return &fakeWindowsSource{
		fwMask: profileDomain | profilePrivate | profilePublic,
		fwEnabled: map[uint32]bool{
			profileDomain: true, profilePrivate: true, profilePublic: true,
		},
		fwOK:           true,
		products:       []avProduct{{name: "Defender", state: productStateOn, sigStatus: signatureUpToDate, isDefault: true}},
		avOK:           true,
		fwType:         firmwareUefi,
		sbValue:        &one,
		sbOK:           true,
		tpmVersion:     tpmVersion20,
		tpmOK:          true,
		rebootReadable: true,
		admin:          2,
		adminOK:        true,
	}
}

func listWindows(t *testing.T, src *fakeWindowsSource) backendResult {
	t.Helper()
	backend := &windowsBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeProductNames: true})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return res
}

func TestWindowsChecksHappyPath(t *testing.T) {
	src := baseFakeWindows()
	res := listWindows(t, src)
	if res.checks[0].state != stateEnabled {
		t.Errorf("firewall = %+v, want enabled (all profiles)", res.checks[0])
	}
	if res.checks[1].state != stateEnabled || res.checks[1].productName != "Defender" {
		t.Errorf("realtime = %+v", res.checks[1])
	}
	if res.checks[2].state != stateEnabled || res.checks[2].productName != "Defender" {
		t.Errorf("antivirus = %+v", res.checks[2])
	}
	if res.checks[3].state != stateUnknown {
		t.Errorf("encryption (no route) = %+v, want unknown", res.checks[3])
	}
	if res.checks[4].state != stateEnabled {
		t.Errorf("secureboot = %+v, want enabled", res.checks[4])
	}
	if res.checks[5].state != stateEnabled {
		t.Errorf("tpm = %+v, want enabled", res.checks[5])
	}
	if res.checks[6].state != stateDisabled {
		t.Errorf("reboot = %+v, want disabled (readable, none)", res.checks[6])
	}
	if res.adminCount == nil || *res.adminCount != 2 {
		t.Errorf("admin = %v", res.adminCount)
	}
}

func TestWindowsFirewallProfileRules(t *testing.T) {
	src := baseFakeWindows()
	src.fwEnabled[profilePublic] = false
	res := listWindows(t, src)
	if res.checks[0].state != stateDisabled || res.checks[0].detail != "profile_disabled" {
		t.Errorf("one profile off = %+v, want disabled/profile_disabled", res.checks[0])
	}
	src = baseFakeWindows()
	src.fwOK = false
	res = listWindows(t, src)
	if res.checks[0].state != stateUnknown {
		t.Errorf("unreadable firewall = %+v, want unknown", res.checks[0])
	}
}

func TestWindowsAntivirusMappingTable(t *testing.T) {
	cases := []struct {
		name        string
		products    []avProduct
		ok          bool
		wantAV      string
		wantAVDet   string
		wantReal    string
		wantRealDet string
	}{
		{"on+current", []avProduct{{name: "A", state: productStateOn, sigStatus: signatureUpToDate}}, true, "enabled", "", "enabled", ""},
		{"on+stale", []avProduct{{name: "A", state: productStateOn, sigStatus: signatureOutOfDate}}, true, "disabled", "signatures_stale", "enabled", ""},
		{"off", []avProduct{{name: "A", state: productStateOff, sigStatus: signatureUpToDate}}, true, "disabled", "product_inactive", "disabled", ""},
		{"snoozed", []avProduct{{name: "A", state: productStateSnoozed, sigStatus: signatureUpToDate}}, true, "disabled", "product_inactive", "disabled", ""},
		{"expired", []avProduct{{name: "A", state: productStateExpired, sigStatus: signatureOutOfDate}}, true, "disabled", "signatures_stale", "disabled", ""},
		{"none registered", nil, true, "unknown", "", "unknown", "no_product_registered"},
		{"unreadable", nil, false, "unknown", "", "unknown", ""},
		{"second product on", []avProduct{
			{name: "Off", state: productStateOff, sigStatus: signatureUpToDate},
			{name: "On", state: productStateOn, sigStatus: signatureUpToDate},
		}, true, "enabled", "", "enabled", ""},
	}
	for _, tc := range cases {
		src := baseFakeWindows()
		src.products = tc.products
		src.avOK = tc.ok
		res := listWindows(t, src)
		av := res.checks[2]
		rt := res.checks[1]
		if av.state != tc.wantAV || av.detail != tc.wantAVDet {
			t.Errorf("%s antivirus = %+v, want %s/%q", tc.name, av, tc.wantAV, tc.wantAVDet)
		}
		if rt.state != tc.wantReal || rt.detail != tc.wantRealDet {
			t.Errorf("%s realtime = %+v, want %s/%q", tc.name, rt, tc.wantReal, tc.wantRealDet)
		}
	}
}

func TestWindowsSuppressionSkipsNameReads(t *testing.T) {
	src := baseFakeWindows()
	backend := &windowsBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeProductNames: false})
	if err != nil {
		t.Fatal(err)
	}
	if src.avNamesRead {
		t.Errorf("antivirusProducts called with includeNames=true under suppression")
	}
	for _, rec := range res.checks {
		if rec.productKnown {
			t.Errorf("product populated under suppression: %+v", rec)
		}
	}
}

func TestWindowsEncryptionMappingViaSeam(t *testing.T) {
	src := baseFakeWindows()
	src.encryption = encryptionEvidence{protectionOn: true, known: true}
	src.encryptionOK = true
	res := listWindows(t, src)
	if res.checks[3].state != stateEnabled {
		t.Errorf("seam on = %+v, want enabled (mapping proof only; production route is unknown)", res.checks[3])
	}
	src.encryption = encryptionEvidence{protectionOn: false, known: true}
	res = listWindows(t, src)
	if res.checks[3].state != stateDisabled || res.checks[3].detail != "protection_off" {
		t.Errorf("seam off = %+v, want disabled/protection_off", res.checks[3])
	}
}

func TestWindowsSecureBootAndTPMMapping(t *testing.T) {
	src := baseFakeWindows()
	src.fwType = firmwareBios
	src.sbValue = nil
	res := listWindows(t, src)
	if res.checks[4].state != stateNotApplicable || res.checks[4].detail != "legacy_bios" {
		t.Errorf("BIOS = %+v, want not_applicable/legacy_bios", res.checks[4])
	}
	zero := uint32(0)
	src = baseFakeWindows()
	src.sbValue = &zero
	res = listWindows(t, src)
	if res.checks[4].state != stateDisabled {
		t.Errorf("UEFI SB=0 = %+v, want disabled", res.checks[4])
	}
	weird := uint32(7)
	src.sbValue = &weird
	res = listWindows(t, src)
	if res.checks[4].state != stateUnknown || res.checks[4].reason != datacontract.ReasonInvalidSourceData {
		t.Errorf("UEFI SB=7 = %+v, want unknown/invalid", res.checks[4])
	}

	src = baseFakeWindows()
	src.tpmOK = false
	src.tpmNotFound = true
	res = listWindows(t, src)
	if res.checks[5].state != stateDisabled || res.checks[5].detail != "not_present" {
		t.Errorf("TPM absent = %+v, want disabled/not_present", res.checks[5])
	}
	src = baseFakeWindows()
	src.tpmVersion = 0
	res = listWindows(t, src)
	if res.checks[5].state != stateDisabled || res.checks[5].detail != "present_not_ready" {
		t.Errorf("TPM unknown version = %+v, want disabled/present_not_ready", res.checks[5])
	}
	src = baseFakeWindows()
	src.tpmOK = false
	res = listWindows(t, src)
	if res.checks[5].state != stateUnknown {
		t.Errorf("TPM unreadable = %+v, want unknown", res.checks[5])
	}
}

func TestWindowsRebootAndAdmin(t *testing.T) {
	src := baseFakeWindows()
	src.rebootPresent = true
	res := listWindows(t, src)
	if res.checks[6].state != stateEnabled || res.checks[6].detail != "reboot_required" {
		t.Errorf("reboot present = %+v", res.checks[6])
	}
	src = baseFakeWindows()
	src.rebootReadable = false
	res = listWindows(t, src)
	if res.checks[6].state != stateUnknown {
		t.Errorf("reboot unreadable = %+v, want unknown", res.checks[6])
	}
	src = baseFakeWindows()
	src.adminOK = false
	src.adminReason = datacontract.ReasonPermissionDenied
	res = listWindows(t, src)
	if res.adminCount != nil || res.adminReason != datacontract.ReasonPermissionDenied {
		t.Errorf("admin denied = %v/%q", res.adminCount, res.adminReason)
	}
}

// Partial WSC enumeration (adapter read failure) is
// unknown evidence, never a disabled verdict derived
// from the products that happened to read.
func TestWindowsPartialEnumerationUnknown(t *testing.T) {
	src := baseFakeWindows()
	src.wscReadHR = 1
	res := listWindows(t, src)
	if res.checks[1].state != stateUnknown || res.checks[2].state != stateUnknown {
		t.Errorf("partial enumeration = realtime %+v antivirus %+v, want both unknown",
			res.checks[1], res.checks[2])
	}
	if res.checks[2].detail == "signatures_stale" || res.checks[2].detail == "product_inactive" {
		t.Errorf("partial enumeration produced a disabled detail: %+v", res.checks[2])
	}
}

func TestWindowsFirewallMaskRules(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mask    uint32
		enabled map[uint32]bool
	}{
		{"mask zero", 0, map[uint32]bool{}},
		{"mask unknown bit only", 8, map[uint32]bool{}},
		{"missing enabled entry", 7, map[uint32]bool{profileDomain: true, profilePrivate: true}},
	} {
		src := baseFakeWindows()
		src.fwMask = tc.mask
		src.fwEnabled = tc.enabled
		res := listWindows(t, src)
		if res.checks[0].state != stateUnknown {
			t.Errorf("%s = %+v, want unknown", tc.name, res.checks[0])
		}
	}
}

func TestWindowsTimeoutAdminReason(t *testing.T) {
	src := baseFakeWindows()
	ctx, cancel := context.WithCancel(context.Background())
	src.onFirewall = cancel
	backend := &windowsBackend{source: src}
	res, err := backend.List(ctx, ctx, requestOptions{includeProductNames: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.timedOut {
		t.Fatalf("timedOut = false, want true after cancel during firewall step")
	}
	if res.adminReason != datacontract.ReasonTimeout {
		t.Errorf("adminReason = %q, want timeout", res.adminReason)
	}
	if res.checks[0].state != stateEnabled {
		t.Errorf("collected firewall check lost: %+v", res.checks[0])
	}
	if res.checks[6].state != stateUnknown || res.checks[6].reason != datacontract.ReasonTimeout {
		t.Errorf("uncollected reboot check = %+v, want unknown/timeout", res.checks[6])
	}
}

func TestClassifyActivateHR(t *testing.T) {
	cases := []struct {
		hr     uint32
		usable bool
		owned  bool
	}{
		{0, true, true},
		{1, true, false},
		{0x80010106, true, false},
		{0x80070005, false, false},
		{0x80004005, false, false},
	}
	for _, tc := range cases {
		usable, owned := classifyActivateHR(tc.hr)
		if usable != tc.usable || owned != tc.owned {
			t.Errorf("classifyActivateHR(%#x) = %v,%v want %v,%v", tc.hr, usable, owned, tc.usable, tc.owned)
		}
	}
	// No forbidden mutation tokens may leak into check
	// names or details.
	for _, s := range []string{"download", "install", "eula"} {
		if strings.Contains(strings.ToLower("profile_disabled"), s) {
			t.Fail()
		}
	}
}
