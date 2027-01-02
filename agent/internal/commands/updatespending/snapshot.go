// The exported snapshot API (issue #72): one bounded
// re-collection of the pending set plus installed-version
// evidence, for the updates.install admission checker and
// its post-install verification. It reuses the same
// backend walk (and the same single-flight lock) as
// updates.pending and forces no metadata refresh.
package updatespending

import (
	"context"
	"time"
)

// Pending-source values carried by a Snapshot.
const (
	SourceWindowsUpdate = sourceWindowsUpdate
	SourceAPT           = sourceAPT
	SourceDNF           = sourceDNF
	SourceUnknown       = sourceUnknown
)

// SnapshotItem is one pending update in snapshot form.
type SnapshotItem struct {
	UpdateID         string
	Category         string
	PackageName      string
	InstalledVersion *string
	AvailableVersion *string
}

// Evidence is the installed-state proof for one
// identifier: Known is false when the source cannot state
// installed presence at all (for example the dnf
// claim-none path); absence of evidence is never upgraded
// to presence by callers.
type Evidence struct {
	InstalledVersion string
	CandidateVersion string
	Known            bool
}

// Snapshot is one re-collected pending set. ItemsKnown is
// false exactly when the pending source itself is
// unreadable; Items is then empty and must never be read
// as an empty pending set.
type Snapshot struct {
	Source          string
	ItemsKnown      bool
	Items           []SnapshotItem
	Installed       map[string]Evidence
	CacheAgeSeconds *int64
}

// CompareDebianVersion compares two Debian version
// strings, returning -1/0/+1 and whether both were valid.
func CompareDebianVersion(a, b string) (int, bool) {
	return compareDebianVersion(a, b)
}

// Snapshot re-collects the pending set through the same
// internal collector that backs updates.pending, on the
// same source, plus installed/candidate evidence for the
// requested identifiers' population. The collection is
// bounded by the caller's context (through the internal
// deadline discipline) and serialised with Execute.
func (c *Command) Snapshot(ctx context.Context) (Snapshot, error) {
	if c == nil || c.backend == nil {
		return Snapshot{Source: sourceUnknown}, executionFailed()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{Source: sourceUnknown}, err
	}
	backendCtx, cancel := internalDeadline(ctx)
	defer cancel()
	c.mu.Lock()
	collectedAt := c.now()
	result, backendErr := c.backend.List(backendCtx, ctx, requestOptions{includeTitles: false, wantInstalled: true})
	c.mu.Unlock()
	if backendErr != nil {
		if result.sourceKnown() && result.timedOut && ctx.Err() == nil {
			// A well-formed partial after the internal
			// deadline: report the source as unknown-set
			// rather than guessing.
			return snapshotFromResult(result, collectedAt, false), nil
		}
		return Snapshot{Source: result.source}, backendErr
	}
	known := result.itemsKnown && !result.timedOut
	return snapshotFromResult(result, collectedAt, known), nil
}

func snapshotFromResult(result backendResult, collectedAt time.Time, itemsKnown bool) Snapshot {
	snap := Snapshot{
		Source:     result.source,
		ItemsKnown: itemsKnown,
		Installed:  map[string]Evidence{},
	}
	if itemsKnown {
		for _, rec := range result.records {
			item := SnapshotItem{
				UpdateID:    rec.updateID,
				Category:    rec.category,
				PackageName: rec.packageName,
			}
			if rec.installedKnown {
				v := rec.installedVersion
				item.InstalledVersion = &v
			}
			if rec.availableKnown {
				v := rec.availableVersion
				item.AvailableVersion = &v
			}
			snap.Items = append(snap.Items, item)
		}
		if result.cacheKnown {
			age := int64(collectedAt.Sub(result.cacheUpdatedAt) / time.Second)
			if age < 0 {
				age = 0
			}
			snap.CacheAgeSeconds = &age
		}
	}
	if result.installedEvidenceKnown {
		for key, version := range result.installedVersions {
			snap.Installed[key] = Evidence{
				InstalledVersion: version,
				CandidateVersion: result.candidateVersions[key],
				Known:            true,
			}
		}
		for key, candidate := range result.candidateVersions {
			if _, present := snap.Installed[key]; present {
				continue
			}
			// A candidate with no installed entry: the
			// package is not installed, which is itself
			// evidence (Known with empty installed
			// version) only when the walk completed;
			// callers key already-present proofs on a
			// non-empty installed version, so this entry
			// never upgrades absence to presence.
			snap.Installed[key] = Evidence{CandidateVersion: candidate, Known: true}
		}
	}
	return snap
}
