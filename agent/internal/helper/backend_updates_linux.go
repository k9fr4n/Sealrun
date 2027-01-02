//go:build linux

package helper

// The Linux install_updates driver: PackageKit over the
// system bus only, through the in-tree D-Bus transport.
// Transactions are typed and trusted-only (flags 0: no
// force, downgrade, remove, simulate or allow-untrusted
// bit is ever set). No package-manager process is ever
// spawned and no configuration is read or modified.
//
// Method shapes (org.freedesktop.PackageKit):
//   - CreateTransaction(a{sv}) on the main object returns
//     the transaction object path ("o").
//   - GetUpdates(t filter, 0 = no filters) and
//     Resolve(t filter, as names) run on the transaction
//     object; Packages signals carry a(sa{sv}) entries
//     whose dict states info (u) and severity (u).
//   - UpdatePackages(t flags, as package_ids) runs the
//     one install transaction; ErrorCode (u,s) and
//     Finished (u,u) signals conclude it. Exit 1 is
//     success, 5 is the licence-required exit.
// Category mapping: info 13 (security update) ->
// security; severity 4 (critical) -> critical; else
// other.

import (
	"context"
	"fmt"
	"strings"
)

// PackageKit D-Bus constants.
const (
	pkBusName             = "org.freedesktop.PackageKit"
	pkMainPath            = "/org/freedesktop/PackageKit"
	pkMainIface           = "org.freedesktop.PackageKit"
	pkTxIface             = "org.freedesktop.PackageKit.Transaction"
	pkInfoSecurity        = 13
	pkInfoSecurityLegacy  = 8
	pkInfoImportantLegacy = 7
	pkSeverityCrit        = 4
	// RequireRestart restart enums (PK_RESTART_ENUM):
	// UNKNOWN=0 NONE=1 APPLICATION=2 SESSION=3 SYSTEM=4.
	// Only SYSTEM counts as reboot_required (see
	// InstallBatch); SESSION restarts do not.
	pkRestartSystem  = 4
	pkExitSuccess    = 1
	pkExitFailed     = 2
	pkExitEula       = 5
	pkStatusDownload = 16
	pkStatusInstall  = 17
)

// pkErrorFailedToConfigure is PK_ERROR_ENUM_PACKAGE_FAILED_TO_CONFIGURE
// counted from the sequential PkErrorEnum in pk-enum.h
// (UNKNOWN=0, OOM=1, NOT_SUPPORTED=2, INTERNAL_ERROR=3,
// ...). It, together with a FAILED exit, marks the
// interaction_required outcome.
const pkErrorFailedToConfigure = 34

// updatesNativeSource is the install_updates source the
// Linux driver records.
const updatesNativeSource = "packagekit"

type linuxUpdatesDriver struct {
	newTransport func() (dbusTransport, error)
}

func newNativeUpdatesDriver() updatesDriver {
	return &linuxUpdatesDriver{newTransport: dialSystemBus}
}

func (d *linuxUpdatesDriver) Source() string { return updatesNativeSource }

// pkCollected is the signal harvest of one transaction.
type pkCollected struct {
	packages []dbusPackage
	statuses []uint32
	errCode  uint32
	hasError bool
	exit     uint32
	finished bool
	// restarts maps package_id to its RequireRestart
	// restart enum (bounded harvest, issue #72
	// iteration 3).
	restarts map[string]uint32
}

// CollectPending reads the pending set through one
// GetUpdates transaction.
func (d *linuxUpdatesDriver) CollectPending(ctx context.Context) ([]updatesNativeItem, bool) {
	tr, err := d.dial(ctx)
	if err != nil {
		return nil, false
	}
	defer func() { _ = tr.Close() }()
	collected, ok := d.runTransaction(ctx, tr, "GetUpdates", "t", encodeDBusUint64(0), nil)
	if !ok || !collected.finished || collected.exit != pkExitSuccess {
		return nil, false
	}
	items := make([]updatesNativeItem, 0, len(collected.packages))
	for _, pkg := range collected.packages {
		name, version, parseOK := parsePkPackageID(pkg.ID)
		if !parseOK {
			continue
		}
		items = append(items, updatesNativeItem{
			ID: name, Category: pkCategory(pkg),
			CandidateVersion: version, EulaAccepted: true,
		})
	}
	return items, true
}

// InstalledEvidence resolves each requested name and
// judges presence: exactly the resolved package for the
// name at or beyond the stated candidate (when known).
func (d *linuxUpdatesDriver) InstalledEvidence(ctx context.Context, items []updatesNativeItem) (map[string]updatesInstalledEvidence, bool) {
	tr, err := d.dial(ctx)
	if err != nil {
		return nil, false
	}
	defer func() { _ = tr.Close() }()
	names := make([]string, 0, len(items))
	candidates := map[string]string{}
	for _, item := range items {
		names = append(names, item.ID)
		candidates[item.ID] = item.CandidateVersion
	}
	resolved, ok := d.resolve(ctx, tr, names)
	if !ok {
		return nil, false
	}
	out := map[string]updatesInstalledEvidence{}
	for name, versions := range resolved {
		best := ""
		for _, version := range versions {
			if best == "" {
				best = version
				continue
			}
			if cmp, cmpOK := updCompareDebianVersion(version, best); cmpOK && cmp > 0 {
				best = version
			}
		}
		candidate := candidates[name]
		present := false
		if best != "" {
			if candidate == "" {
				present = true
			} else if cmp, cmpOK := updCompareDebianVersion(best, candidate); cmpOK && cmp >= 0 {
				present = true
			}
		}
		out[name] = updatesInstalledEvidence{Present: present, Version: best}
	}
	return out, true
}

// InstallBatch resolves exact names to package
// identifiers (ambiguous or candidate-mismatched names
// fail without installation) and runs one trusted-only
// UpdatePackages transaction over the survivors.
func (d *linuxUpdatesDriver) InstallBatch(ctx context.Context, items []updatesNativeItem, progress func(phase string)) (map[string]string, bool, bool) {
	tr, err := d.dial(ctx)
	if err != nil {
		return nil, false, false
	}
	defer func() { _ = tr.Close() }()
	outcomes := map[string]string{}
	names := make([]string, 0, len(items))
	for _, item := range items {
		names = append(names, item.ID)
	}
	resolvedIDs, resolvedVersions, ok := d.resolveIDs(ctx, tr, names)
	if !ok {
		return nil, false, false
	}
	var txIDs []string
	pkgIDByItem := map[string]string{}
	for _, item := range items {
		ids := resolvedIDs[item.ID]
		if len(ids) != 1 {
			// Zero or ambiguous candidates: never pick.
			outcomes[item.ID] = "failed"
			continue
		}
		if item.CandidateVersion != "" {
			if version := resolvedVersions[ids[0]]; version != "" && version != item.CandidateVersion {
				outcomes[item.ID] = "failed"
				continue
			}
		}
		txIDs = append(txIDs, ids[0])
		pkgIDByItem[item.ID] = ids[0]
	}
	if len(txIDs) == 0 {
		return outcomes, false, true
	}
	if progress != nil {
		progress("downloading")
	}
	body := append(encodeDBusUint64(0), encodeDBusStringArray(txIDs)...)
	collected, txOK := d.runTransaction(ctx, tr, "UpdatePackages", "tas", body, progress)
	if !txOK {
		return nil, false, false
	}
	// Per-package reboot evidence comes only from the
	// transaction's RequireRestart signals: SYSTEM (4)
	// means the installation completes only after a
	// reboot; SESSION (3) and below do not count. The
	// returned overall flag mirrors the per-item set.
	rebootRequired := false
	for _, item := range items {
		if _, already := outcomes[item.ID]; already {
			continue
		}
		switch {
		case collected.finished && collected.exit == pkExitSuccess:
			if collected.restarts[pkgIDByItem[item.ID]] == pkRestartSystem {
				outcomes[item.ID] = "reboot_required"
				rebootRequired = true
			} else {
				outcomes[item.ID] = "installed"
			}
		case collected.finished && collected.exit == pkExitEula:
			outcomes[item.ID] = "eula_required"
		case collected.hasError && collected.errCode == pkErrorFailedToConfigure:
			outcomes[item.ID] = "interaction_required"
		default:
			outcomes[item.ID] = "failed"
		}
	}
	return outcomes, rebootRequired, true
}

func (d *linuxUpdatesDriver) dial(ctx context.Context) (dbusTransport, error) {
	if d.newTransport != nil {
		return d.newTransport()
	}
	return dialSystemBus()
}

// createTransaction creates one PackageKit transaction
// and subscribes to its signals.
func (d *linuxUpdatesDriver) createTransaction(ctx context.Context, tr dbusTransport) (string, bool) {
	reply, errName, err := tr.Call(ctx, pkBusName, pkMainPath, pkMainIface, "CreateTransaction", "a{sv}", encodeDBusEmptyDict())
	if err != nil || errName != "" || reply == nil {
		return "", false
	}
	paths, perr := parseDBusStrings(reply.Body, 1)
	if perr != nil || len(paths) != 1 || paths[0] == "" {
		return "", false
	}
	path := paths[0]
	rule := fmt.Sprintf("type='signal',sender='org.freedesktop.PackageKit',interface='org.freedesktop.PackageKit.Transaction',path='%s'", path)
	if _, errName, err := tr.Call(ctx, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", encodeDBusStrings(rule)); err != nil || errName != "" {
		return "", false
	}
	return path, true
}

// runTransaction creates a transaction, issues one call
// on it, and harvests signals until Finished (or ctx).
func (d *linuxUpdatesDriver) runTransaction(ctx context.Context, tr dbusTransport, member, signature string, body []byte, progress func(phase string)) (pkCollected, bool) {
	path, ok := d.createTransaction(ctx, tr)
	if !ok {
		return pkCollected{}, false
	}
	return d.collectOnPath(ctx, tr, path, member, signature, body, progress)
}

func (d *linuxUpdatesDriver) collectOnPath(ctx context.Context, tr dbusTransport, path, member, signature string, body []byte, progress func(phase string)) (pkCollected, bool) {
	signalCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan pkCollected, 1)
	go func() {
		var collected pkCollected
		for {
			msg, err := tr.WaitSignal(signalCtx)
			if err != nil {
				done <- collected
				return
			}
			if msg.Path != path || msg.Interface != pkTxIface {
				continue
			}
			switch msg.Member {
			case "Packages":
				if pkgs, perr := parseDBusPackages(msg.Body); perr == nil {
					collected.packages = append(collected.packages, pkgs...)
				}
			case "StatusChanged":
				if status, sok := parseDBusStatusChanged(msg.Body); sok {
					collected.statuses = append(collected.statuses, status)
					if progress != nil {
						// Modern (16/17) and legacy
						// (10/12) status hints both
						// map onto the pinned phases.
						if status == pkStatusDownload || status == 10 {
							progress("downloading")
						} else if status == pkStatusInstall || status == 12 {
							progress("installing")
						}
					}
				}
			case "RequireRestart":
				if restart, pkgID, rok := parseDBusRequireRestart(msg.Body); rok && pkgID != "" {
					if collected.restarts == nil {
						collected.restarts = map[string]uint32{}
					}
					if len(collected.restarts) < 1000 {
						collected.restarts[pkgID] = restart
					}
				}
			case "ErrorCode":
				if code, _, eok := parseDBusErrorCode(msg.Body); eok {
					collected.errCode = code
					collected.hasError = true
				}
			case "Finished":
				if exit, _, fok := parseDBusFinished(msg.Body); fok {
					collected.exit = exit
					collected.finished = true
				}
				done <- collected
				return
			}
		}
	}()
	if _, errName, err := tr.Call(ctx, pkBusName, path, pkTxIface, member, signature, body); err != nil || errName != "" {
		cancel()
		<-done
		return pkCollected{}, false
	}
	select {
	case collected := <-done:
		return collected, collected.finished
	case <-ctx.Done():
		cancel()
		<-done
		return pkCollected{}, false
	}
}

// resolve maps package names to resolved versions (one
// transaction Resolve over all names) for evidence.
func (d *linuxUpdatesDriver) resolve(ctx context.Context, tr dbusTransport, names []string) (map[string][]string, bool) {
	body := append(encodeDBusUint64(0), encodeDBusStringArray(names)...)
	collected, ok := d.runTransaction(ctx, tr, "Resolve", "tas", body, nil)
	if !ok || !collected.finished || collected.exit != pkExitSuccess {
		return nil, false
	}
	out := map[string][]string{}
	for _, pkg := range collected.packages {
		name, version, parseOK := parsePkPackageID(pkg.ID)
		if parseOK {
			out[name] = append(out[name], version)
		}
	}
	return out, true
}

// resolveIDs maps names to distinct package identifiers
// and their versions.
func (d *linuxUpdatesDriver) resolveIDs(ctx context.Context, tr dbusTransport, names []string) (map[string][]string, map[string]string, bool) {
	body := append(encodeDBusUint64(0), encodeDBusStringArray(names)...)
	collected, ok := d.runTransaction(ctx, tr, "Resolve", "tas", body, nil)
	if !ok || !collected.finished || collected.exit != pkExitSuccess {
		return nil, nil, false
	}
	ids := map[string][]string{}
	versions := map[string]string{}
	for _, pkg := range collected.packages {
		name, version, parseOK := parsePkPackageID(pkg.ID)
		if !parseOK {
			continue
		}
		seen := false
		for _, existing := range ids[name] {
			if existing == pkg.ID {
				seen = true
			}
		}
		if !seen {
			ids[name] = append(ids[name], pkg.ID)
		}
		versions[pkg.ID] = version
	}
	return ids, versions, true
}

// parsePkPackageID splits "name;version;arch;data".
func parsePkPackageID(id string) (name, version string, ok bool) {
	parts := strings.Split(id, ";")
	if len(parts) < 2 || parts[0] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func pkCategory(pkg dbusPackage) string {
	// Modern info 13 (UPDATE_SECURITY) and legacy
	// SECURITY info 8 both mean security; legacy
	// IMPORTANT info 7 and critical severity mean
	// critical (issue #72 iteration 3).
	if pkg.Info == pkInfoSecurity || pkg.Info == pkInfoSecurityLegacy {
		return "security"
	}
	if pkg.Info == pkInfoImportantLegacy {
		return "critical"
	}
	if pkg.HasSeverity && pkg.Severity == pkSeverityCrit {
		return "critical"
	}
	return "other"
}
