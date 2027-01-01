package certificatesinventory

// The Linux certificate backend: the enumerated trust
// bundle and its paired system directory only. No other
// directory, profile store or key location is consulted;
// non-certificate PEM blocks (including any planted key
// material) are skipped without being parsed or retained.

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"sort"
	"strings"
	"syscall"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Enumerated Linux evidence paths, in selection order.
var trustBundles = []struct {
	bundle string
	dir    string
}{
	{"/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs"},
	{"/etc/pki/tls/certs/ca-bundle.crt", "/etc/pki/tls/certs"},
}

// Bounded-selection caps (pinned in code and tests).
const (
	maxBundleBytes      = 8 << 20
	maxCertBlocks       = 10000
	maxSystemFiles      = 2000
	maxSystemFileBytes  = 1 << 20
	maxSystemTotalBytes = 32 << 20
	maxCertDERBytes     = 256 << 10
)

// certSource is the Linux evidence seam.
type certSource interface {
	statPath(path string) (exists bool, readable bool)
	readCapped(path string, capBytes int64) ([]byte, error)
	listDir(path string) ([]string, error)
	// resolveContained resolves path (following symlinks)
	// and reports whether the result stays inside dir.
	resolveContained(dir, path string) (string, bool)
}

type linuxBackend struct {
	source certSource
}

func (b *linuxBackend) List(ctx context.Context, _ context.Context, stores []string, _ requestOptions) (backendResult, error) {
	if b.source == nil {
		return backendResult{}, errSourceFailed
	}
	var res backendResult
	anyFullyRead := false
	totalRead := 0

	for _, store := range stores {
		if store == storeMachine {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonNotSupported})
			continue
		}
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
		if invalid > 0 {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
		}
		totalRead += len(records)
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

// readStore reads one Linux store. fullyRead is false
// when the store could not be read to completion for a
// non-cap reason; failReason then names the aggregated
// entry. truncated reports a selection cap stopping the
// walk with the collected prefix kept. timedOut reports
// the internal deadline mid-store (partial records are
// discarded by the caller).
func (b *linuxBackend) readStore(ctx context.Context, store string, remaining int) ([]certRecord, bool, bool, bool, int, datacontract.Reason) {
	switch store {
	case storeTrust:
		return b.readTrust(ctx, remaining)
	case storeSystem:
		return b.readSystem(ctx, remaining)
	}
	return nil, false, false, false, 0, datacontract.ReasonSourceUnavailable
}

func (b *linuxBackend) readTrust(ctx context.Context, remaining int) ([]certRecord, bool, bool, bool, int, datacontract.Reason) {
	bundlePath, _, found := b.selectBundle()
	if !found {
		return nil, false, false, false, 0, datacontract.ReasonSourceUnavailable
	}
	data, err := b.source.readCapped(bundlePath, maxBundleBytes)
	if err != nil {
		if errors.Is(err, errOverCap) {
			return nil, false, true, false, 1, datacontract.ReasonInvalidSourceData
		}
		return nil, false, false, false, 0, sourceReasonFor(err)
	}
	records, invalid, truncated, timedOut := parsePEMCertificates(ctx, data, storeTrust, remaining)
	if timedOut {
		return records, false, truncated, true, invalid, ""
	}
	if len(records) == 0 && invalid == 0 {
		invalid = 1 // a bundle with no certificate blocks is invalid evidence
	}
	return records, true, truncated, false, invalid, ""
}

func (b *linuxBackend) selectBundle() (string, string, bool) {
	for _, cand := range trustBundles {
		if exists, _ := b.source.statPath(cand.bundle); exists {
			return cand.bundle, cand.dir, true
		}
	}
	return "", "", false
}

func (b *linuxBackend) systemDir() (string, bool) {
	_, paired, found := b.selectBundle()
	if found {
		return paired, true
	}
	for _, cand := range trustBundles {
		if exists, readable := b.source.statPath(cand.dir); exists && readable {
			return cand.dir, true
		}
	}
	return "", false
}

func (b *linuxBackend) readSystem(ctx context.Context, remaining int) ([]certRecord, bool, bool, bool, int, datacontract.Reason) {
	dir, found := b.systemDir()
	if !found {
		return nil, false, false, false, 0, datacontract.ReasonSourceUnavailable
	}
	names, err := b.source.listDir(dir)
	if err != nil {
		return nil, false, false, false, 0, sourceReasonFor(err)
	}
	sort.Strings(names)
	var matching []string
	for _, name := range names {
		if strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".crt") {
			matching = append(matching, name)
		}
	}
	truncated := false
	if len(matching) > maxSystemFiles {
		matching = matching[:maxSystemFiles]
		truncated = true
	}
	records := []certRecord{}
	var totalBytes int64
	invalid := 0
	for _, name := range matching {
		if ctx.Err() != nil {
			return records, false, truncated, true, invalid, ""
		}
		full := dir + "/" + name
		if _, contained := b.source.resolveContained(dir, full); !contained {
			invalid++
			continue
		}
		data, err := b.source.readCapped(full, maxSystemFileBytes)
		if err != nil {
			invalid++
			continue
		}
		totalBytes += int64(len(data))
		if totalBytes > maxSystemTotalBytes {
			truncated = true
			break
		}
		fileRecords, fileInvalid, fileTruncated, fileTimedOut := parseCertFile(ctx, data, storeSystem, remaining-len(records))
		invalid += fileInvalid
		if fileTimedOut {
			// The internal deadline passed mid-file: this
			// file's prefix is discarded and the whole
			// store is not fully read, exactly like a
			// trust-bundle timeout. Records from earlier
			// files are staged only; List renders fully-
			// read stores only and adds the timeout entry.
			return records, false, truncated, true, invalid, ""
		}
		records = append(records, fileRecords...)
		if fileTruncated {
			// Selection or block cap inside this file:
			// keep the parsed prefix (bundle-cap
			// semantics) and stop the walk.
			truncated = true
			break
		}
		if len(records) >= remaining {
			truncated = true
			break
		}
	}
	return records, true, truncated, false, invalid, ""
}

// parsePEMCertificates parses concatenated PEM blocks,
// keeping only CERTIFICATE blocks. Non-certificate blocks
// are ignored without parsing. Malformed certificate
// blocks count as invalid and are skipped. Truncated is
// reported when the remaining selection budget or the
// certificate-block cap ran out.
func parsePEMCertificates(ctx context.Context, data []byte, store string, remaining int) ([]certRecord, int, bool, bool) {
	records := []certRecord{}
	invalid := 0
	certBlocks := 0
	rest := data
	for {
		if ctx.Err() != nil {
			return records, invalid, false, true
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certBlocks++
		if certBlocks > maxCertBlocks {
			// Block-count ceiling: stop parsing further
			// and keep the collected prefix.
			return records, invalid, true, false
		}
		if len(records) >= remaining {
			return records, invalid, true, false
		}
		if len(block.Bytes) > maxCertDERBytes {
			invalid++
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			invalid++
			continue
		}
		records = append(records, certRecord{der: append([]byte(nil), block.Bytes...), store: store})
	}
	return records, invalid, false, false
}

// parseCertFile parses one system-directory file as PEM
// (any CERTIFICATE blocks) or, when it holds no PEM block,
// as a single DER certificate. Truncated and timedOut
// propagate from the PEM parser unchanged: a timeout
// means the caller must discard this file's prefix (and
// the store), a truncation keeps the parsed prefix. The
// DER fallback runs only when the PEM parse produced
// nothing at all — never after a timeout or truncation.
func parseCertFile(ctx context.Context, data []byte, store string, remaining int) ([]certRecord, int, bool, bool) {
	records, invalid, truncated, timedOut := parsePEMCertificates(ctx, data, store, remaining)
	if timedOut || truncated || len(records) > 0 || invalid > 0 {
		return records, invalid, truncated, timedOut
	}
	if len(data) == 0 || len(data) > maxCertDERBytes {
		return nil, 1, false, false
	}
	if _, err := x509.ParseCertificate(data); err != nil {
		return nil, 1, false, false
	}
	return []certRecord{{der: append([]byte(nil), data...), store: store}}, 0, false, false
}

var errSourceFailed = errors.New("certificates source failed")

func sourceReasonFor(err error) datacontract.Reason {
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}

var errOverCap = errors.New("evidence file over cap")
