package securityposture

// The Windows backend logic: per-check COM/registry
// evidence behind narrow seams, mapped by the pinned
// rules. Disk encryption has no non-WMI standard-library
// route, so its production evidence is always unknown;
// the mapping from stated evidence is still implemented
// and tested through the seam.

import (
	"context"
	"errors"
	"runtime"
	"time"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Firewall profile type bits (NET_FW_PROFILE2_*).
const (
	profileDomain  = 1
	profilePrivate = 2
	profilePublic  = 4
)

// Antivirus product states (WSC_SECURITY_PRODUCT_STATE).
const (
	productStateOn      = 0
	productStateOff     = 1
	productStateSnoozed = 2
	productStateExpired = 3
	signatureOutOfDate  = 0
	signatureUpToDate   = 1
)

// Firmware types (GetFirmwareType).
const (
	firmwareUnknown = 0
	firmwareBios    = 1
	firmwareUefi    = 2
)

// TPM versions (TPM_DEVICE_INFO.tpmVersion).
const (
	tpmVersionUnknown = 0
	tpmVersion12      = 1
	tpmVersion20      = 2
	tbsNotFound       = 0x8028400F
)

// avProduct is one registered antivirus product exactly as
// the Security Center lists it.
type avProduct struct {
	name      string
	state     int32
	sigStatus int32
	isDefault bool
}

// EncryptionEvidence is the stated protection state of
// the system volume when a source states it.
type encryptionEvidence struct {
	protectionOn bool
	known        bool
}

// windowsSource is the native-evidence seam. Methods
// return ok=false when the evidence could not be read
// (any HRESULT/Win32 failure), letting the logic degrade
// that one check without affecting the others.
type windowsSource interface {
	// initCOM initializes COM on the locked thread and
	// reports ownership of that initialization.
	initCOM() (owned bool, hr uint32)
	uninitCOM(owned bool)
	// firewallCreate creates the firewall policy object;
	// firewallRead reads the current profile mask and the
	// enabled flag per profile bit present. Creation and
	// reading are separate stages so callers (and the
	// native smoke test) can tell an unavailable object
	// from a failed read on a live object.
	firewallCreate() (unsafe.Pointer, uint32)
	firewallRead(policy unsafe.Pointer) (mask uint32, enabled map[uint32]bool, hr uint32)
	// wscCreate creates the Security Center product list;
	// wscRead initializes it for antivirus products and
	// enumerates them. includeNames=false suppresses name
	// reads at the adapter level.
	wscCreate() (unsafe.Pointer, uint32)
	wscRead(list unsafe.Pointer, includeNames bool) ([]avProduct, uint32)
	release(ptr unsafe.Pointer)
	// encryptionEvidence reports the stated BitLocker
	// protection state. The production adapter has no
	// non-WMI route and always reports unknown.
	encryptionEvidence() (encryptionEvidence, bool)
	// secureBootEvidence returns the firmware type and,
	// on UEFI, the SecureBoot registry DWORD when read.
	secureBootEvidence() (firmwareType uint32, registryValue *uint32, ok bool)
	// tpmEvidence returns the TPM version from TBS.
	// notFound is affirmative absence; ok=false is an
	// unreadable/error result.
	tpmEvidence() (version uint32, notFound bool, ok bool)
	// rebootChecks: anyPresent, allReadable (see
	// updates.pending semantics).
	rebootChecks() (anyPresent bool, allReadable bool)
	// adminCount counts local Administrators entries
	// without materialising names or SIDs as strings.
	adminCount() (count int, reason datacontract.Reason, ok bool)
}

type windowsBackend struct {
	source windowsSource
}

func (b *windowsBackend) List(ctx context.Context, parent context.Context, opts requestOptions) (backendResult, error) {
	if b.source == nil {
		return backendResult{}, errSourceFailed
	}
	var res backendResult
	for i := range res.checks {
		res.checks[i] = unknownCheck(datacontract.ReasonSourceUnavailable)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	owned, hr := b.source.initCOM()
	if hr == 0 {
		defer b.source.uninitCOM(owned)
	}

	// Each check is independent: a deadline stop leaves
	// the remaining checks unknown/timeout, collected
	// checks keep their values.
	steps := []func(){
		func() { res.checks[0] = b.firewallCheck() },
		func() { res.checks[1], res.checks[2] = b.antivirusChecks(opts) },
		func() { res.checks[3] = b.encryptionCheck() },
		func() { res.checks[4] = b.secureBootCheck() },
		func() { res.checks[5] = b.tpmCheck() },
		func() { res.checks[6] = b.rebootCheck() },
	}
	stepFirstCheck := []int{0, 1, 3, 4, 5, 6}
	for i, step := range steps {
		if ctx.Err() != nil {
			res.timedOut = true
			res.adminReason = datacontract.ReasonTimeout
			for j := stepFirstCheck[i]; j < 7; j++ {
				res.checks[j] = unknownCheck(datacontract.ReasonTimeout)
			}
			return res, nil
		}
		step()
	}
	if ctx.Err() != nil {
		res.timedOut = true
		res.adminReason = datacontract.ReasonTimeout
		return res, nil
	}

	if res.adminCount == nil && ctx.Err() == nil {
		count, reason, ok := b.source.adminCount()
		if ok {
			c := count
			res.adminCount = &c
		} else {
			res.adminReason = reason
		}
	} else if ctx.Err() != nil {
		res.timedOut = true
		res.adminReason = datacontract.ReasonTimeout
	}
	return res, nil
}

func (b *windowsBackend) firewallCheck() checkResult {
	policy, hr := b.source.firewallCreate()
	if hr != 0 || policy == nil {
		return unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	defer b.source.release(policy)
	mask, enabled, hr := b.source.firewallRead(policy)
	if hr != 0 || mask&0x7 == 0 {
		// A mask with none of the known profile bits is
		// not evidence that every profile is enabled.
		return unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	for _, profile := range []uint32{profileDomain, profilePrivate, profilePublic} {
		if mask&profile == 0 {
			continue
		}
		on, present := enabled[profile]
		if !present {
			return unknownCheck(datacontract.ReasonSourceUnavailable)
		}
		if !on {
			return checkResult{state: stateDisabled, detail: "profile_disabled"}
		}
	}
	return checkResult{state: stateEnabled}
}

func (b *windowsBackend) antivirusChecks(opts requestOptions) (realtime checkResult, antivirus checkResult) {
	list, hr := b.source.wscCreate()
	if hr != 0 || list == nil {
		return unknownCheck(datacontract.ReasonSourceUnavailable),
			unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	defer b.source.release(list)
	products, hr := b.source.wscRead(list, opts.includeProductNames)
	if hr != 0 {
		// Partial enumeration (any getter failure or an
		// over-cap list) is unknown evidence, never a
		// disabled verdict derived from what could be read.
		return unknownCheck(datacontract.ReasonSourceUnavailable),
			unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	if len(products) == 0 {
		return checkResult{state: stateUnknown, detail: "no_product_registered", reason: datacontract.ReasonSourceUnavailable},
			unknownCheck(datacontract.ReasonSourceUnavailable)
	}

	// Realtime: enabled when any product reports ON.
	realtimeOn := false
	for _, p := range products {
		if p.state == productStateOn {
			realtimeOn = true
			break
		}
	}
	if realtimeOn {
		realtime = checkResult{state: stateEnabled}
	} else {
		realtime = checkResult{state: stateDisabled}
	}
	{
		// Product-name preference is shared with the
		// antivirus check: ON+current first, then the
		// default product, then the first product. The
		// issue body pins no selection rule, so realtime
		// and antivirus name the same preferred product.
		applyProduct(&realtime, *preferredProduct(products), opts)
	}

	// Antivirus: enabled only when a product is ON and
	// its signatures are up to date. Prefer an ON+current
	// product (default first among equals), else describe
	// the first product's stated problem.
	chosen := chooseEnabledProduct(products)
	if chosen != nil {
		antivirus = checkResult{state: stateEnabled}
		applyProduct(&antivirus, *chosen, opts)
		// The enumerated evidence carries only a localized
		// display string for the product state timestamp,
		// not a computable signature time: age stays null
		// silently.
		return realtime, antivirus
	}
	first := *preferredProduct(products)
	if first.sigStatus == signatureOutOfDate {
		antivirus = checkResult{state: stateDisabled, detail: "signatures_stale"}
	} else {
		antivirus = checkResult{state: stateDisabled, detail: "product_inactive"}
	}
	applyProduct(&antivirus, first, opts)
	return realtime, antivirus
}

func chooseEnabledProduct(products []avProduct) *avProduct {
	var fallback *avProduct
	for i := range products {
		p := &products[i]
		if p.state == productStateOn && p.sigStatus == signatureUpToDate {
			if p.isDefault || fallback == nil {
				if p.isDefault {
					return p
				}
				candidate := p
				fallback = candidate
			}
		}
	}
	return fallback
}

// preferredProduct is the shared product preference for
// naming: an ON+current product (default first), else the
// default product, else the first product.
func preferredProduct(products []avProduct) *avProduct {
	if p := chooseEnabledProduct(products); p != nil {
		return p
	}
	if p := firstDefault(products); p != nil {
		return p
	}
	return &products[0]
}

func firstDefault(products []avProduct) *avProduct {
	for i := range products {
		if products[i].isDefault {
			return &products[i]
		}
	}
	return nil
}

func applyProduct(check *checkResult, product avProduct, opts requestOptions) {
	if !opts.includeProductNames {
		return
	}
	if product.name != "" {
		check.productName = product.name
		check.productKnown = true
	}
	// The enumerated evidence states no product version.
}

func (b *windowsBackend) encryptionCheck() checkResult {
	evidence, ok := b.source.encryptionEvidence()
	if !ok || !evidence.known {
		return unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	if evidence.protectionOn {
		return checkResult{state: stateEnabled}
	}
	return checkResult{state: stateDisabled, detail: "protection_off"}
}

func (b *windowsBackend) secureBootCheck() checkResult {
	firmwareType, value, ok := b.source.secureBootEvidence()
	if !ok {
		return unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	switch firmwareType {
	case firmwareBios:
		return checkResult{state: stateNotApplicable, detail: "legacy_bios"}
	case firmwareUefi:
		if value == nil {
			return unknownCheck(datacontract.ReasonSourceUnavailable)
		}
		switch *value {
		case 1:
			return checkResult{state: stateEnabled}
		case 0:
			return checkResult{state: stateDisabled}
		}
		return unknownCheck(datacontract.ReasonInvalidSourceData)
	}
	return unknownCheck(datacontract.ReasonSourceUnavailable)
}

func (b *windowsBackend) tpmCheck() checkResult {
	version, notFound, ok := b.source.tpmEvidence()
	if !ok {
		if notFound {
			return checkResult{state: stateDisabled, detail: "not_present"}
		}
		return unknownCheck(datacontract.ReasonSourceUnavailable)
	}
	switch version {
	case tpmVersion12, tpmVersion20:
		return checkResult{state: stateEnabled}
	}
	return checkResult{state: stateDisabled, detail: "present_not_ready"}
}

func (b *windowsBackend) rebootCheck() checkResult {
	anyPresent, allReadable := b.source.rebootChecks()
	switch {
	case anyPresent:
		return checkResult{state: stateEnabled, detail: "reboot_required"}
	case allReadable:
		return checkResult{state: stateDisabled}
	}
	return unknownCheck(datacontract.ReasonSourceUnavailable)
}

// classifyActivateHR maps a CoInitializeEx HRESULT to
// (usable, owned), mirroring updates.pending.
func classifyActivateHR(hr uint32) (usable bool, owned bool) {
	switch hr {
	case 0:
		return true, true
	case 1, 0x80010106:
		return true, false
	}
	return false, false
}

var errSourceFailed = errors.New("posture source failed")

// SignatureAgeSeconds computes the clamped age of a
// stated signature timestamp against collection start.
func signatureAgeSeconds(collectedAt, sigTime time.Time) (int64, bool) {
	age := int64(collectedAt.UTC().Sub(sigTime.UTC()) / time.Second)
	if age < 0 {
		age = 0
	}
	return age, true
}
