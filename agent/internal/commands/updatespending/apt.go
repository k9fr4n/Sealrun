package updatespending

// The Linux backend. Source selection is deterministic
// and never merged: dpkg status evidence selects apt;
// otherwise dnf evidence (stat-only) selects the pinned
// dnf claim-none result; otherwise the source is unknown.
// The apt path compares dpkg-installed versions against
// candidates from the enumerated apt lists cache using
// in-process Debian version comparison. No package
// manager is ever executed, no cache is ever refreshed,
// and this backend creates no files.

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Bounds (pinned in code and tests).
const (
	maxListFiles         = 64
	maxListFileBytes     = 16 << 20 // compressed, per lists file
	maxListsExpandedByte = 64 << 20 // expanded, across all lists files
	maxStatusBytes       = 64 << 20
	maxRawRecords        = 20000
)

// listFile is one enumerated apt lists file.
type listFile struct {
	path     string
	security bool
	mtime    time.Time
	mtimeOK  bool
}

// linuxSource is the Linux file seam. Everything is read
// or stat only; no method writes.
type linuxSource interface {
	// statusExists reports stat-only presence of the
	// dpkg status file (apt evidence).
	statusExists() bool
	openStatus() (io.ReadCloser, error)
	// listListFiles enumerates package index files under
	// the apt lists directory with symlink containment
	// enforced, sorted by path. The count reports entries
	// skipped for escaping the directory. An absent
	// directory is an error the backend maps to items:null.
	listListFiles() ([]listFile, int, error)
	openListFile(path string) (io.ReadCloser, error)
	// dnfEvidence reports stat-only presence of a dnf
	// cache directory or an rpm database directory.
	dnfEvidence() bool
	// rebootMarker reports the pending-reboot marker:
	// present for /var/run/reboot-required or
	// /run/reboot-required; readable=false on any other
	// stat failure.
	rebootMarker() (present bool, readable bool)
}

type linuxBackend struct {
	source linuxSource
}

func retainInstalledField(folded string) bool {
	switch folded {
	case "package", "status", "version", "architecture":
		return true
	}
	return false
}

func retainCandidateField(folded string) bool {
	switch folded {
	case "package", "version", "architecture":
		return true
	}
	return false
}

// mapArch maps a Debian Architecture value to the match
// key shared with the installed side: mapped vocabulary
// for the known values, the raw value otherwise.
func mapArch(value string) string {
	switch value {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "arm64"
	case "i386":
		return "x86"
	case "all":
		return ""
	}
	return value
}

type installedEntry struct {
	version string
}

type candidateEntry struct {
	version  string
	security bool
}

func (b *linuxBackend) List(ctx context.Context, _ context.Context, opts requestOptions) (backendResult, error) {
	if b.source == nil {
		return backendResult{}, errSourceFailed
	}
	if err := ctx.Err(); err != nil {
		return backendResult{}, err
	}

	// Machine-level reboot state is readable on every
	// Linux source path.
	rebootPresent, rebootReadable := b.source.rebootMarker()
	res := backendResult{source: sourceUnknown}
	res.setReboot(rebootPresent, rebootReadable)

	switch {
	case b.source.statusExists():
		res.source = sourceAPT
		return b.aptResult(ctx, opts, res)
	case b.source.dnfEvidence():
		// Claim-none: no standard-library reader exists
		// for the rpmdb (SQLite/Berkeley DB) or the dnf
		// metadata pair, so the pending set is unknown.
		// cache_updated_at stays null: no metadata was
		// parsed, so no parsed-file time exists to report.
		res.source = sourceDNF
		res.itemsKnown = false
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonSourceUnavailable})
		return res, nil
	default:
		res.itemsKnown = false
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonNotSupported})
		return res, nil
	}
}

func (b *linuxBackend) aptResult(ctx context.Context, opts requestOptions, res backendResult) (backendResult, error) {
	installed, malformed, timedOut, streamErr := b.readInstalled(ctx)
	if timedOut {
		res.timedOut = true
		res.itemsKnown = false
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
		return res, nil
	}
	if streamErr != nil {
		// Torn, over-cap, or unreadable status read: the
		// installed set is incomplete evidence, so the
		// pending set is unknown rather than computed
		// from a prefix.
		res.itemsKnown = false
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: dpkgSourceReason(streamErr)})
		if malformed > 0 {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
		}
		return res, nil
	}

	files, escaped, listErr := b.source.listListFiles()
	if escaped > 0 {
		malformed += escaped
	}
	if listErr != nil {
		res.itemsKnown = false
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: dpkgSourceReason(listErr)})
		if malformed > 0 {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
		}
		return res, nil
	}
	if len(files) > maxListFiles {
		files = files[:maxListFiles]
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}

	candidates := map[string]candidateEntry{}
	var expandedTotal int64
	parsedFiles := 0
	anyFileFailed := false
	var newest time.Time
	newestOK := false
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			res.timedOut = true
			break
		}
		ok, fileMalformed, fileTruncated := b.readListFile(ctx, file, candidates, &expandedTotal)
		malformed += fileMalformed
		if fileTruncated {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
		}
		if !ok {
			anyFileFailed = true
			continue
		}
		parsedFiles++
		if file.mtimeOK && (!newestOK || file.mtime.After(newest)) {
			newest, newestOK = file.mtime, true
		}
	}
	if malformed > 0 {
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
	}

	if parsedFiles == 0 && !res.timedOut {
		// No lists evidence could be parsed at all: the
		// pending set is unknown, not empty.
		res.itemsKnown = false
		if !anyFileFailed {
			res.aggregated = append(res.aggregated,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonSourceUnavailable})
		}
		return res, nil
	}
	if res.timedOut {
		res.itemsKnown = false
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
		return res, nil
	}

	res.itemsKnown = true
	if newestOK {
		res.cacheUpdatedAt, res.cacheKnown = newest, true
	}
	if opts.wantInstalled {
		// Snapshot evidence (issue #72): installed and
		// candidate versions keyed by bare package name
		// (the pending identifier form), from the same
		// walk that produced the pending records.
		res.installedVersions = make(map[string]string, len(installed))
		for key, entry := range installed {
			name := key
			if parts := strings.SplitN(key, "\x00", 2); len(parts) == 2 {
				name = parts[0]
			}
			if current, exists := res.installedVersions[name]; !exists || evidenceVersionGreater(entry.version, current) {
				res.installedVersions[name] = entry.version
			}
		}
		res.candidateVersions = make(map[string]string, len(candidates))
		for key, entry := range candidates {
			name := key
			if parts := strings.SplitN(key, "\x00", 2); len(parts) == 2 {
				name = parts[0]
			}
			if current, exists := res.candidateVersions[name]; !exists || evidenceVersionGreater(entry.version, current) {
				res.candidateVersions[name] = entry.version
			}
		}
		res.installedEvidenceKnown = true
	}
	var rawTruncated bool
	res.records, rawTruncated = pendingRecords(installed, candidates, opts)
	if rawTruncated {
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	return res, nil
}

// evidenceVersionGreater reports whether candidate wins
// over current under a total order, so a fold over a map
// yields the same pick in any iteration order: a valid
// Debian version beats an invalid one; among valid
// versions the Debian-greatest wins, with Debian-equal
// distinct strings broken lexicographically; among
// invalid versions the lexicographically greater wins.
func evidenceVersionGreater(candidate, current string) bool {
	_, candidateOK := compareDebianVersion(candidate, candidate)
	_, currentOK := compareDebianVersion(current, current)
	if candidateOK && currentOK {
		if cmp, _ := compareDebianVersion(candidate, current); cmp != 0 {
			return cmp > 0
		}
		return candidate > current
	}
	if candidateOK != currentOK {
		return candidateOK
	}
	return candidate > current
}

// readInstalled parses the dpkg status file for installed
// packages. timedOut reports a deadline stop before the
// file was fully read.
func (b *linuxBackend) readInstalled(ctx context.Context) (map[string]installedEntry, int, bool, error) {
	reader, err := b.source.openStatus()
	if err != nil {
		return nil, 0, false, err
	}
	defer func() { _ = reader.Close() }()

	limited := &io.LimitedReader{R: reader, N: maxStatusBytes + 1}
	installed := map[string]installedEntry{}
	malformed := 0
	_, truncated, parseErr := parseDebianStream(ctx, limited, retainInstalledField, debLimits{maxTotalBytes: maxStatusBytes}, nil,
		func(para debParagraph) bool {
			if para.malformed {
				malformed++
				return true
			}
			if para.fields["status"] != "install ok installed" {
				return true
			}
			name := para.fields["package"]
			version, hasVersion := para.fields["version"]
			if name == "" || !hasVersion {
				malformed++
				return true
			}
			key := name + "\x00" + mapArch(para.fields["architecture"])
			if _, exists := installed[key]; !exists {
				installed[key] = installedEntry{version: version}
			}
			return true
		})
	if parseErr != nil {
		if errors.Is(parseErr, context.Canceled) || errors.Is(parseErr, context.DeadlineExceeded) {
			return nil, malformed, true, parseErr
		}
		return installed, malformed, false, parseErr
	}
	if truncated || limited.N <= 0 {
		// The status file exceeded its cap: the installed
		// set is incomplete, which the caller surfaces as
		// a stream failure through the malformed path by
		// treating the read as torn.
		return installed, malformed, false, errSourceFailed
	}
	return installed, malformed, false, nil
}

// offerCandidate applies the deterministic candidate
// choice (highest version, security origin winning ties)
// into dst. It reports false when the candidate version
// is not a well-formed Debian version.
func offerCandidate(dst map[string]candidateEntry, key string, cand candidateEntry) bool {
	if _, valid := compareDebianVersion(cand.version, cand.version); !valid {
		return false
	}
	if current, exists := dst[key]; exists {
		cmp, valid := compareDebianVersion(cand.version, current.version)
		if !valid {
			return false
		}
		if cmp < 0 || (cmp == 0 && current.security) {
			return true
		}
	}
	dst[key] = cand
	return true
}

// readListFile parses one lists file into a staging map
// and merges it into the shared candidates only when the
// file was consumed cleanly (ok=true, which is also what
// cache_updated_at counts): a torn file's candidates never
// leak into the shared map.
func (b *linuxBackend) readListFile(ctx context.Context, file listFile, candidates map[string]candidateEntry, expandedTotal *int64) (bool, int, bool) {
	remaining := maxListsExpandedByte - *expandedTotal
	if remaining <= 0 {
		// The expanded-size cap is already spent: this
		// file is not parsed at all (and 0 must never be
		// passed onward as an unbounded limit).
		return false, 0, true
	}
	reader, err := b.source.openListFile(file.path)
	if err != nil {
		return false, 1, false
	}
	defer func() { _ = reader.Close() }()

	var stream io.Reader = reader
	compressed := &countingReader{r: reader}
	if strings.HasSuffix(file.path, ".gz") {
		limited := &io.LimitedReader{R: compressed, N: maxListFileBytes + 1}
		gz, gzErr := gzip.NewReader(limited)
		if gzErr != nil {
			return false, 1, false
		}
		defer func() { _ = gz.Close() }()
		stream = gz
	}
	// Cap underlying reads at remaining+1: the sentinel
	// byte lets the bounded reader detect overflow while
	// total expanded reads never exceed the remaining cap
	// by more than that byte.
	stream = &io.LimitedReader{R: stream, N: remaining + 1}

	staged := map[string]candidateEntry{}
	malformed := 0
	truncated := false
	_, capped, parseErr := parseDebianStream(ctx, stream, retainCandidateField, debLimits{maxTotalBytes: remaining}, expandedTotal,
		func(para debParagraph) bool {
			if para.malformed {
				malformed++
				return true
			}
			name := para.fields["package"]
			version, hasVersion := para.fields["version"]
			if name == "" || !hasVersion {
				malformed++
				return true
			}
			key := name + "\x00" + mapArch(para.fields["architecture"])
			cand := candidateEntry{version: version, security: file.security}
			if !offerCandidate(staged, key, cand) {
				malformed++
			}
			return true
		})
	if capped {
		truncated = true
	}
	if compressed.count > maxListFileBytes {
		return false, malformed, true
	}
	if parseErr != nil {
		if errors.Is(parseErr, context.Canceled) || errors.Is(parseErr, context.DeadlineExceeded) {
			return false, malformed, truncated
		}
		// A torn stream is invalid evidence for this file.
		return false, malformed + 1, truncated
	}
	if capped {
		return false, malformed, true
	}
	for key, cand := range staged {
		_ = offerCandidate(candidates, key, cand)
	}
	return true, malformed, false
}

// pendingRecords emits one record per installed package
// whose best candidate compares strictly greater, in
// deterministic (name, arch) source order.
func pendingRecords(installed map[string]installedEntry, candidates map[string]candidateEntry, _ requestOptions) ([]record, bool) {
	keys := make([]string, 0, len(installed))
	for key := range installed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	records := make([]record, 0, len(keys))
	for _, key := range keys {
		cand, ok := candidates[key]
		if !ok {
			continue
		}
		cmp, valid := compareDebianVersion(cand.version, installed[key].version)
		if !valid || cmp <= 0 {
			continue
		}
		parts := strings.SplitN(key, "\x00", 2)
		name := parts[0]
		category := "other"
		if cand.security {
			category = "security"
		}
		records = append(records, record{
			updateID:         name,
			category:         category,
			severity:         "unknown",
			packageName:      name,
			packageKnown:     true,
			installedVersion: installed[key].version,
			installedKnown:   true,
			availableVersion: cand.version,
			availableKnown:   true,
			source:           sourceAPT,
		})
		if len(records) >= maxRawRecords {
			return records, true
		}
	}
	return records, false
}

func dpkgSourceReason(err error) datacontract.Reason {
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}

type countingReader struct {
	r     io.Reader
	count int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.count += int64(n)
	return n, err
}

// suiteIsSecurity reports whether an apt lists filename
// evidences a security pocket: the suite segment (the
// token after "_dists_") contains "-security".
func suiteIsSecurity(filename string) bool {
	idx := strings.Index(filename, "_dists_")
	if idx < 0 {
		return false
	}
	rest := filename[idx+len("_dists_"):]
	if end := strings.Index(rest, "_"); end >= 0 {
		rest = rest[:end]
	}
	return strings.Contains(rest, "-security")
}

// isListFileName reports whether a directory entry name is
// an apt package index file (plain or gzipped). Partial
// directories, lock files, release metadata and
// translation indexes are excluded.
func isListFileName(name string) bool {
	name = strings.TrimSuffix(name, ".gz")
	return strings.HasSuffix(name, "_Packages")
}

var errSourceFailed = errors.New("updates source failed")
