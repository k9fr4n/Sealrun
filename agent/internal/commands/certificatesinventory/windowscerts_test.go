package certificatesinventory

import (
	"context"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeCertAPI struct {
	stores  map[string][][]byte // store name -> DERs in enumeration order
	openErr map[string]uint32
	// keyErrno maps a certificate DER to the errno its
	// probe call reports (absent = success, present).
	keyErrno map[string]uint32
	opened   []string
	handles  map[unsafe.Pointer]fakeCertHandle
	nextID   int
	freed    int
	closed   int
}

type fakeCertHandle struct {
	store string
	index int // next index to return for this store iteration
}

func newFakeCertAPI() *fakeCertAPI {
	return &fakeCertAPI{
		stores:   map[string][][]byte{},
		openErr:  map[string]uint32{},
		keyErrno: map[string]uint32{},
		handles:  map[unsafe.Pointer]fakeCertHandle{},
	}
}

func (f *fakeCertAPI) newPtr(h fakeCertHandle) unsafe.Pointer {
	f.nextID++
	obj := &struct{ id int }{id: f.nextID}
	ptr := unsafe.Pointer(obj)
	f.handles[ptr] = h
	return ptr
}

func (f *fakeCertAPI) openStore(name string) (unsafe.Pointer, uint32) {
	f.opened = append(f.opened, name)
	if hr, ok := f.openErr[name]; ok && hr != 0 {
		return nil, hr
	}
	if _, ok := f.stores[name]; !ok {
		return nil, 0x80070002
	}
	return f.newPtr(fakeCertHandle{store: name}), 0
}

func (f *fakeCertAPI) enumNext(store, prev unsafe.Pointer) unsafe.Pointer {
	sh, ok := f.handles[store]
	if !ok {
		return nil
	}
	index := sh.index
	if prev != nil {
		if ph, ok := f.handles[prev]; ok {
			index = ph.index
		}
		delete(f.handles, prev)
	}
	ders := f.stores[sh.store]
	if index >= len(ders) {
		return nil
	}
	return f.newPtr(fakeCertHandle{store: sh.store, index: index + 1})
}

func (f *fakeCertAPI) certDER(ctx unsafe.Pointer) []byte {
	h := f.handles[ctx]
	ders := f.stores[h.store]
	if h.index-1 < 0 || h.index-1 >= len(ders) {
		return nil
	}
	return append([]byte(nil), ders[h.index-1]...)
}

func (f *fakeCertAPI) keyPresent(ctx unsafe.Pointer) (bool, bool, datacontract.Reason) {
	der := f.certDER(ctx)
	if errno, ok := f.keyErrno[string(der)]; ok {
		return keyProbeOutcome(0, errno)
	}
	return keyProbeOutcome(1, 0)
}

func (f *fakeCertAPI) freeContext(ctx unsafe.Pointer) {
	if ctx != nil {
		delete(f.handles, ctx)
		f.freed++
	}
}

func (f *fakeCertAPI) closeStore(store unsafe.Pointer) {
	if store != nil {
		delete(f.handles, store)
		f.closed++
	}
}

func listWindowsCerts(t *testing.T, api *fakeCertAPI, stores []string) backendResult {
	t.Helper()
	backend := &windowsBackend{api: api}
	res, err := backend.List(context.Background(), context.Background(), stores, requestOptions{collectedAt: fixedTime})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return res
}

func TestWindowsCertStoresAndKeyPresence(t *testing.T) {
	derMine := makeCert(t, 21, fixedTime.Add(24*time.Hour), nil, nil)
	derRoot := makeCert(t, 22, fixedTime.Add(48*time.Hour), nil, nil)
	derCA := makeCert(t, 23, fixedTime.Add(72*time.Hour), nil, nil)
	api := newFakeCertAPI()
	api.stores["MY"] = [][]byte{derMine}
	api.stores["ROOT"] = [][]byte{derRoot}
	api.stores["CA"] = [][]byte{derCA}
	api.keyErrno[string(derMine)] = 87   // inconclusive probe (other-error path)
	api.keyErrno[string(derRoot)] = 1168 // known-absent (ERROR_NOT_FOUND)
	api.keyErrno[string(derCA)] = 5      // inconclusive, access denied

	res := listWindowsCerts(t, api, []string{storeMachine, storeTrust, storeSystem})
	if !res.itemsKnown || len(res.records) != 3 {
		t.Fatalf("res = %+v opened=%v", res, api.opened)
	}
	if strings.Join(api.opened, ",") != "MY,ROOT,CA" {
		t.Errorf("opened stores = %v, want MY,ROOT,CA", api.opened)
	}
	byStore := map[string]certRecord{}
	for _, rec := range res.records {
		byStore[rec.store] = rec
	}
	if rec := byStore[storeMachine]; !rec.keyUnknown || rec.keyKnown || rec.keyReason != datacontract.ReasonSourceUnavailable {
		t.Errorf("other-error key probe = %+v, want keyUnknown + source_unavailable", rec)
	}
	if rec := byStore[storeTrust]; !rec.keyKnown || rec.keyPresent {
		t.Errorf("absent key probe = %+v, want known=false-present", rec)
	}
	if rec := byStore[storeSystem]; !rec.keyUnknown || rec.keyReason != datacontract.ReasonPermissionDenied {
		t.Errorf("access-denied key probe = %+v, want keyUnknown + permission_denied", rec)
	}
	if api.closed != 3 {
		t.Errorf("closed stores = %d, want 3", api.closed)
	}
}

func TestWindowsCertStoreDeniedPartial(t *testing.T) {
	der := makeCert(t, 31, fixedTime.Add(24*time.Hour), nil, nil)
	api := newFakeCertAPI()
	api.stores["MY"] = [][]byte{der}
	api.openErr["ROOT"] = 0x80070005
	api.stores["ROOT"] = [][]byte{}
	res := listWindowsCerts(t, api, []string{storeMachine, storeTrust})
	if !res.itemsKnown || len(res.records) != 1 {
		t.Fatalf("res = %+v, want MY subset known", res)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == "permission_denied" {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want permission_denied for ROOT", res.aggregated)
	}

	// Single denied store (raw errno form): items unknown
	// with a permission_denied entry.
	api2 := newFakeCertAPI()
	api2.openErr["MY"] = 5
	res = listWindowsCerts(t, api2, []string{storeMachine})
	if res.itemsKnown {
		t.Fatalf("single denied = %+v, want items unknown", res)
	}
	found = false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == "permission_denied" {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want permission_denied for errno 5", res.aggregated)
	}
}

func TestKeyProbeOutcomeMapping(t *testing.T) {
	cases := []struct {
		ret     uintptr
		errno   uint32
		known   bool
		present bool
		reason  datacontract.Reason
	}{
		{1, 0, true, true, ""},
		{1, errorNotFound, true, true, ""},
		{0, errorNotFound, true, false, ""},
		{0, errorAccessDenied, false, false, datacontract.ReasonPermissionDenied},
		{0, 87, false, false, datacontract.ReasonSourceUnavailable},
		{0, 0, false, false, datacontract.ReasonSourceUnavailable},
	}
	for _, tc := range cases {
		known, present, reason := keyProbeOutcome(tc.ret, tc.errno)
		if known != tc.known || present != tc.present || reason != tc.reason {
			t.Errorf("keyProbeOutcome(%d, %d) = (%v, %v, %q), want (%v, %v, %q)",
				tc.ret, tc.errno, known, present, reason, tc.known, tc.present, tc.reason)
		}
	}
}
