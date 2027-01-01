package certificatesinventory

// The Windows certificate backend logic: the three
// enumerated LocalMachine stores through a narrow
// CryptoAPI seam. Stores open read-only; private-key
// presence is a property size query only — no key is
// opened, used, exported or searched for, and no
// provider/container name is ever read.

import (
	"context"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Windows error codes the key-probe mapping reads. The
// seam surfaces the captured errno category (via
// keyProbeOutcome), never a raw host value, into the
// backend result.
const (
	errorNotFound     = 1168 // ERROR_NOT_FOUND
	errorAccessDenied = 5    // ERROR_ACCESS_DENIED
	hrAccessDenied    = 0x80070005
)

// keyProbeOutcome maps one BOOL-returning
// CertGetCertificateContextProperty call — its return
// value plus the errno captured from that same call — to
// the probe outcome: success means the property is
// present; the documented not-found errno means known-
// absent; access denied is inconclusive with a
// permission reason; any other failure is inconclusive
// with source_unavailable.
func keyProbeOutcome(ret uintptr, errno uint32) (known bool, present bool, reason datacontract.Reason) {
	if ret != 0 {
		return true, true, ""
	}
	switch errno {
	case errorNotFound:
		return true, false, ""
	case errorAccessDenied:
		return false, false, datacontract.ReasonPermissionDenied
	}
	return false, false, datacontract.ReasonSourceUnavailable
}

// certAPI is the native CryptoAPI seam. enumNext follows
// CertEnumCertificatesInStore ownership: the previous
// context passed in is freed by the API call itself, and
// a nil return ends enumeration (the last context has
// already been freed by that call).
type certAPI interface {
	openStore(name string) (unsafe.Pointer, uint32)
	enumNext(store, prev unsafe.Pointer) unsafe.Pointer
	certDER(ctx unsafe.Pointer) []byte
	// keyPresent probes CERT_KEY_PROV_INFO_PROP_ID with a
	// NULL buffer. known=false means the probe answered
	// inconclusively; reason then names the aggregated
	// entry (permission_denied or source_unavailable).
	keyPresent(ctx unsafe.Pointer) (known bool, present bool, reason datacontract.Reason)
	freeContext(ctx unsafe.Pointer)
	closeStore(store unsafe.Pointer)
}

type windowsBackend struct {
	api certAPI
}

// windowsStoreNames maps the pinned store selectors to
// the LocalMachine store names.
var windowsStoreNames = map[string]string{
	storeMachine: "MY",
	storeTrust:   "ROOT",
	storeSystem:  "CA",
}

func (b *windowsBackend) List(ctx context.Context, _ context.Context, stores []string, _ requestOptions) (backendResult, error) {
	if b.api == nil {
		return backendResult{}, errSourceFailed
	}
	var res backendResult
	anyFullyRead := false
	totalRead := 0
	for _, store := range stores {
		if err := ctx.Err(); err != nil {
			if anyFullyRead {
				res.timedOut = true
				res.itemsKnown = true
				res.aggregated = append(res.aggregated,
					datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
				return res, nil
			}
			return res, ctx.Err()
		}
		records, fullyRead, truncated, timedOut, invalid, failReason := b.readStore(ctx, store, maxReadCerts-totalRead)
		if timedOut {
			if anyFullyRead {
				res.timedOut = true
				res.itemsKnown = true
				res.aggregated = append(res.aggregated,
					datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
				return res, nil
			}
			return res, ctx.Err()
		}
		totalRead += len(records)
		if invalid > 0 {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
		}
		if truncated {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
		}
		if fullyRead {
			anyFullyRead = true
			res.records = append(res.records, records...)
		} else if failReason != "" {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: failReason})
		}
		if totalRead >= maxReadCerts {
			break
		}
	}
	res.itemsKnown = anyFullyRead
	return res, nil
}

func (b *windowsBackend) readStore(ctx context.Context, store string, remaining int) ([]certRecord, bool, bool, bool, int, datacontract.Reason) {
	name, ok := windowsStoreNames[store]
	if !ok {
		return nil, false, false, false, 0, datacontract.ReasonSourceUnavailable
	}
	handle, hr := b.api.openStore(name)
	if hr != 0 || handle == nil {
		return nil, false, false, false, 0, hrReason(hr)
	}
	defer b.api.closeStore(handle)

	records := []certRecord{}
	invalid := 0
	truncated := false
	var prev unsafe.Pointer
	for {
		if ctx.Err() != nil {
			if prev != nil {
				b.api.freeContext(prev)
			}
			return records, false, truncated, true, invalid, ""
		}
		current := b.api.enumNext(handle, prev)
		prev = nil
		if current == nil {
			break
		}
		prev = current
		der := b.api.certDER(current)
		if der == nil {
			invalid++
			continue
		}
		known, present, reason := b.api.keyPresent(current)
		records = append(records, certRecord{
			der: der, store: store,
			keyPresent: present, keyKnown: known, keyUnknown: !known, keyReason: reason,
		})
		if len(records) >= remaining {
			truncated = true
			b.api.freeContext(prev)
			prev = nil
			break
		}
	}
	return records, true, truncated, false, invalid, ""
}

func hrReason(code uint32) datacontract.Reason {
	if code == errorAccessDenied || code == hrAccessDenied {
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}
