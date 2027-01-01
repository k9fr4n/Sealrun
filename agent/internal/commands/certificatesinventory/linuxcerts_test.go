package certificatesinventory

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeCertSource struct {
	files     map[string][]byte
	dirs      map[string][]string
	contained map[string]bool // path -> contained (default true)
	readErr   map[string]error
	stats     map[string][2]bool
	// onRead, when set, runs at the start of readCapped;
	// timeout tests use it to expire the context mid-read.
	onRead func(path string)
}

func (f *fakeCertSource) statPath(path string) (bool, bool) {
	if v, ok := f.stats[path]; ok {
		return v[0], v[1]
	}
	if _, ok := f.files[path]; ok {
		return true, true
	}
	if _, ok := f.dirs[path]; ok {
		return true, true
	}
	return false, true
}

func (f *fakeCertSource) readCapped(path string, capBytes int64) ([]byte, error) {
	if f.onRead != nil {
		f.onRead(path)
	}
	if err, ok := f.readErr[path]; ok {
		return nil, err
	}
	data, ok := f.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if int64(len(data)) > capBytes {
		return nil, errOverCap
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeCertSource) listDir(path string) ([]string, error) {
	names, ok := f.dirs[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return names, nil
}

func (f *fakeCertSource) resolveContained(dir, path string) (string, bool) {
	if contained, ok := f.contained[path]; ok {
		return path, contained
	}
	return path, true
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func baseFakeLinuxCerts(t *testing.T) *fakeCertSource {
	der1 := makeCert(t, 11, fixedTime.Add(24*time.Hour), nil, nil)
	der2 := makeCert(t, 12, fixedTime.Add(48*time.Hour), nil, nil)
	bundle := append(pemBlock("CERTIFICATE", der1), pemBlock("PRIVATE KEY", []byte("planted-secret-key-material"))...)
	bundle = append(bundle, pemBlock("CERTIFICATE", []byte("not-a-cert"))...)
	bundle = append(bundle, pemBlock("CERTIFICATE", der2)...)
	return &fakeCertSource{
		files: map[string][]byte{
			"/etc/ssl/certs/ca-certificates.crt": bundle,
			"/etc/ssl/certs/extra.pem":           pemBlock("CERTIFICATE", der1),
			"/etc/ssl/certs/escape.pem":          pemBlock("CERTIFICATE", der2),
			"/etc/ssl/certs/deronly.crt":         der2,
			"/etc/ssl/certs/keyfile.pem":         pemBlock("PRIVATE KEY", []byte("planted-secret-key-material")),
			"/etc/ssl/certs/junk.txt":            []byte("ignore me"),
		},
		dirs: map[string][]string{
			"/etc/ssl/certs": {"ca-certificates.crt", "extra.pem", "escape.pem", "deronly.crt", "keyfile.pem", "junk.txt", "subdir.pem"},
		},
		contained: map[string]bool{"/etc/ssl/certs/escape.pem": false},
		readErr:   map[string]error{},
		stats:     map[string][2]bool{},
	}
}

func listCerts(t *testing.T, src *fakeCertSource, stores []string) backendResult {
	t.Helper()
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), stores, requestOptions{collectedAt: fixedTime})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return res
}

func TestLinuxTrustBundleParsing(t *testing.T) {
	src := baseFakeLinuxCerts(t)
	res := listCerts(t, src, []string{storeTrust})
	if !res.itemsKnown || len(res.records) != 2 {
		t.Fatalf("trust records = %+v agg=%+v, want 2 certs (key block ignored, malformed counted)", res.records, res.aggregated)
	}
	for _, rec := range res.records {
		if strings.Contains(string(rec.der), "planted-secret") {
			t.Errorf("planted key material retained in record")
		}
	}
	foundInvalid := false
	for _, e := range res.aggregated {
		if e.Reason == "invalid_source_data" {
			foundInvalid = true
		}
	}
	if !foundInvalid {
		t.Errorf("aggregated = %+v, want invalid entry for malformed block", res.aggregated)
	}
}

func TestLinuxSystemDirContainmentAndDER(t *testing.T) {
	src := baseFakeLinuxCerts(t)
	res := listCerts(t, src, []string{storeSystem})
	// ca-certificates.crt (bundle, 2 certs) + extra.pem +
	// deronly.crt; escape.pem excluded by containment;
	// keyfile.pem has no cert block -> invalid; subdir.pem
	// is a directory entry name with no file -> the fake
	// read fails -> invalid.
	if !res.itemsKnown {
		t.Fatalf("system res = %+v, want known", res)
	}
	fps := map[string]bool{}
	for _, rec := range res.records {
		fps[string(rec.der[:8])] = true
		if strings.Contains(string(rec.der), "planted") {
			t.Errorf("key material retained")
		}
	}
	if len(res.records) != 4 {
		t.Errorf("system records = %d, want 4 (bundle×2 + extra.pem + deronly.crt)", len(res.records))
	}
	foundInvalid := false
	for _, e := range res.aggregated {
		if e.Reason == "invalid_source_data" {
			foundInvalid = true
		}
	}
	if !foundInvalid {
		t.Errorf("aggregated = %+v, want invalid for escape/keyfile", res.aggregated)
	}
}

func TestLinuxMachineNotSupportedAndAllPartial(t *testing.T) {
	src := baseFakeLinuxCerts(t)
	res := listCerts(t, src, []string{storeMachine})
	if res.itemsKnown || len(res.records) != 0 {
		t.Fatalf("machine-only = %+v, want items unknown", res)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == "not_supported" {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want machine not_supported", res.aggregated)
	}

	res = listCerts(t, src, []string{storeMachine, storeTrust, storeSystem})
	if !res.itemsKnown || len(res.records) == 0 {
		t.Fatalf("all = %+v, want subset known", res)
	}
	found = false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == "not_supported" {
			found = true
		}
	}
	if !found {
		t.Errorf("all aggregated = %+v, want machine not_supported alongside items", res.aggregated)
	}
}

func TestLinuxAbsentBundleAndZeroCertBundle(t *testing.T) {
	src := &fakeCertSource{
		files: map[string][]byte{}, dirs: map[string][]string{},
		contained: map[string]bool{}, readErr: map[string]error{}, stats: map[string][2]bool{},
	}
	res := listCerts(t, src, []string{storeTrust})
	if res.itemsKnown {
		t.Fatalf("absent bundle = %+v, want unknown", res)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Reason == "source_unavailable" {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want source_unavailable", res.aggregated)
	}

	src.files["/etc/ssl/certs/ca-certificates.crt"] = pemBlock("PRIVATE KEY", []byte("only-key"))
	res = listCerts(t, src, []string{storeTrust})
	if !res.itemsKnown {
		t.Fatalf("zero-cert bundle = %+v, want known empty read", res)
	}
	found = false
	for _, e := range res.aggregated {
		if e.Reason == "invalid_source_data" {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want invalid for zero-cert bundle", res.aggregated)
	}
}

func TestParsePEMCertificatesBounds(t *testing.T) {
	der := makeCert(t, 7, fixedTime.Add(time.Hour), nil, nil)
	records, invalid, truncated, timedOut := parsePEMCertificates(context.Background(), pemBlock("CERTIFICATE", der), storeTrust, 10)
	if len(records) != 1 || invalid != 0 || truncated || timedOut {
		t.Errorf("parse = %d recs invalid=%d trunc=%v timeout=%v", len(records), invalid, truncated, timedOut)
	}
	records, _, truncated, _ = parsePEMCertificates(context.Background(), pemBlock("CERTIFICATE", der), storeTrust, 0)
	if len(records) != 0 || !truncated {
		t.Errorf("remaining=0 parse = %d trunc=%v, want 0/true", len(records), truncated)
	}
	// Oversized DER block counts invalid, never retained.
	big := pemBlock("CERTIFICATE", append(der, make([]byte, maxCertDERBytes)...))
	records, invalid, _, _ = parsePEMCertificates(context.Background(), big, storeTrust, 10)
	if len(records) != 0 || invalid == 0 {
		t.Errorf("oversized block = %d recs invalid=%d, want skip+invalid", len(records), invalid)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil || parsed.SerialNumber.Int64() != 7 {
		t.Errorf("fixture cert parse err=%v", err)
	}
	_ = errors.New
}

func TestParsePEMCertificatesBlockCap(t *testing.T) {
	der := makeCert(t, 9, fixedTime.Add(24*time.Hour), nil, nil)
	block := pemBlock("CERTIFICATE", der)
	data := bytes.Repeat(block, maxCertBlocks+5)
	records, invalid, truncated, timedOut := parsePEMCertificates(context.Background(), data, storeTrust, 20000)
	if timedOut {
		t.Fatalf("timedOut = true, want false")
	}
	if !truncated {
		t.Errorf("truncated = false, want true over maxCertBlocks")
	}
	if len(records) != maxCertBlocks {
		t.Errorf("records = %d, want the %d-block prefix kept", len(records), maxCertBlocks)
	}
	if invalid != 0 {
		t.Errorf("invalid = %d, want 0 (repeated valid cert)", invalid)
	}
}

func TestParseCertFileTimeoutPropagates(t *testing.T) {
	der := makeCert(t, 5, fixedTime.Add(24*time.Hour), nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	records, _, truncated, timedOut := parseCertFile(ctx, pemBlock("CERTIFICATE", der), storeSystem, 10)
	if !timedOut || truncated {
		t.Errorf("parseCertFile on cancelled ctx = truncated=%v timedOut=%v, want (/true)", truncated, timedOut)
	}
	if len(records) != 0 {
		t.Errorf("records = %d, want none from a timed-out parse", len(records))
	}
}

func TestLinuxSystemTimeoutDiscardsStore(t *testing.T) {
	derTrust := makeCert(t, 31, fixedTime.Add(24*time.Hour), nil, nil)
	derA := makeCert(t, 32, fixedTime.Add(48*time.Hour), nil, nil)
	derB := makeCert(t, 33, fixedTime.Add(72*time.Hour), nil, nil)
	makeSrc := func(expireOnB func()) *fakeCertSource {
		return &fakeCertSource{
			files: map[string][]byte{
				"/etc/ssl/certs/ca-certificates.crt": pemBlock("CERTIFICATE", derTrust),
				"/etc/ssl/certs/a.pem":               pemBlock("CERTIFICATE", derA),
				"/etc/ssl/certs/b.pem":               pemBlock("CERTIFICATE", derB),
			},
			dirs: map[string][]string{
				"/etc/ssl/certs": {"a.pem", "b.pem", "ca-certificates.crt"},
			},
			contained: map[string]bool{},
			readErr:   map[string]error{},
			stats:     map[string][2]bool{},
			onRead: func(path string) {
				if strings.HasSuffix(path, "/b.pem") {
					expireOnB()
				}
			},
		}
	}

	// The internal deadline expires while the LAST system
	// file (b.pem in sorted order) is being read: the whole
	// system store is discarded (a.pem's staged record too),
	// the fully-read trust store renders, and a timeout
	// entry marks the partial.
	ctx, cancel := context.WithCancel(context.Background())
	backend := &linuxBackend{source: makeSrc(cancel)}
	res, err := backend.List(ctx, ctx, []string{storeTrust, storeSystem}, requestOptions{collectedAt: fixedTime})
	if err != nil {
		t.Fatalf("List(trust,system): %v, want subset result", err)
	}
	if !res.timedOut || !res.itemsKnown {
		t.Fatalf("res = %+v, want timedOut subset with items known", res)
	}
	if len(res.records) != 1 || res.records[0].store != storeTrust || !bytes.Equal(res.records[0].der, derTrust) {
		t.Fatalf("records = %+v, want only the fully-read trust certificate (system discarded)", res.records)
	}
	foundTimeout := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonTimeout {
			foundTimeout = true
		}
	}
	if !foundTimeout {
		t.Errorf("aggregated = %+v, want items timeout entry", res.aggregated)
	}

	// System alone: no fully-read store exists, so List
	// returns the context error wholesale and no records —
	// the pinned cert timeout shape (Execute surfaces it
	// as execution_timeout, never a partial store).
	ctx2, cancel2 := context.WithCancel(context.Background())
	backend2 := &linuxBackend{source: makeSrc(cancel2)}
	res2, err2 := backend2.List(ctx2, ctx2, []string{storeSystem}, requestOptions{collectedAt: fixedTime})
	if !errors.Is(err2, context.Canceled) {
		t.Fatalf("List(system) err = %v, want context.Canceled wholesale", err2)
	}
	if len(res2.records) != 0 || res2.itemsKnown {
		t.Fatalf("List(system) res = %+v, want no records and items unknown on wholesale timeout", res2)
	}
}
