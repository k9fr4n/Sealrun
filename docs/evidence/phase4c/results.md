# Phase 4C.2 execution results — installed-system proofs (issue #75)

Run date: 2027-01-02. Base commit:
`6ad584eb24f6efc74b87cf75d2a876c96666eb44` (CI run 53281395988,
22/22 green). Artefacts installed from that run's packaging
artefacts: `sealrun-0.1.0-windows-amd64-unsigned.msi`
(SHA-256 `829919f2…e33e68`), `sealrun-0.1.0-windows-arm64-unsigned.msi`
(`1633` refusal on amd64), `sealrun-0.0.9-windows-amd64-unsigned.msi`
(downgrade fixture), Linux `.deb`/`.rpm` arm64 (Debian 13 / Fedora 41
containers, preliminary only). Evidence bundle: `manifests.json`
(250 records, all validated by `evidence validate --evidence-dir`;
`evidence index` reports 250/250 pairs present, none missing) +
redacted `artefacts/` (hash-verified, scan-clean). Host identity,
addresses, machine IDs and user names are redacted throughout.

## Substrates actually used

- **W2 (machine, settling)**: one real Windows Server 2025 amd64
  test server (external hypervisor; no snapshot/power control
  available to the lab — `snapshot_id=none` with that reason).
- **Linux containers (non-settling)**: privileged systemd Docker
  containers (Debian 13 arm64, Fedora 41 arm64) on an arm64 host.
  No amd64 machine/VM exists (no `/dev/kvm`, no qemu); container
  evidence is preliminary and settles nothing by protocol rule.
- W1/W3/W4/L1/L2/L4/L6 and all remaining scenario/row pairs:
  `blocked` with per-row reasons (no arm64 Windows anywhere;
  no amd64 Linux substrate).

## Scenario verdicts (W2)

| Scenario | Verdict | Basis (short) |
|---|---|---|
| P-01 install | pass | Silent MSI exit 0; services stopped/automatic; examples only |
| P-02 identity | pass | Accounts/ACLs/SCM/failure actions read back pinned-equal |
| P-03 enrolment | pass | mTLS enrol; heartbeat caps exact (operations.v1 iff opted in) |
| P-04 no inbound | pass | No agent/helper listeners (install, serve, post-reboot); 0 firewall rules |
| P-05 wrong artefact | pass | arm64 MSI exit 1633; downgrade MSI LaunchCondition refusal; anti-rollback at helper |
| P-06 default refusal | pass* | Sensitive-data six refused `policy_data_not_allowed`; *service.list execution defect recorded under P-07 |
| P-07 opt-in inventory | **fail** | Base: service.list always `execution_failed`, logs.query 0 entries/crash paths, software partial, certs unavailable, updates permission_denied. Patched builds fix service.list/logs/certs/software (see diagnoses) |
| P-08 source honesty | pass | Coverage recorded verbatim without rounding |
| P-09 abuse/rate | pass | `parameters_invalid` set; serve rate-limit loops audited; no auth consumed by rate refusals |
| P-10 checks online | pass | disk/service/cert checks opened with hysteresis counts; others honestly unavailable/not-crossed |
| P-11 offline/reconnect | pass* | Queue survived reboot+offline, ordered delivery on reconnect; *60m contact-age threshold not crossed (blocked sub-item) |
| P-12 service control | pass | Real start/restart/stop transitions; allowlist/policy/conflict negatives |
| P-13 reboot schedule/cancel | pass | Scheduled+persisted, protocol cancel ×2, wrong-id/terminal negatives, window refusal, concurrent conflict |
| P-14 real reboot | pass | Boot time changed 01-01T05:02:33Z→01-02T19:49:35Z; op succeeded/rebooted; queued terminal report delivered; services resumed |
| P-15 crash | blocked | No hypervisor power control over the guest |
| P-16 terminate | **fail** | Windows: classification Critical on every attempt (ancestry snapshot excludes smss.exe; identity Err on SYSTEM-owned target) — helper never engaged. Linux tick-rate refusal by amended pin (not live-executed) |
| P-17 patch install | blocked | Admission re-collection never completes under service account (WUA permission_denied; hang >6min); helper never engaged; no lab WSUS |
| P-18 partial failure | blocked | No install reached helper; no lab test update |
| P-19 channel discipline | pass | No-opt-in → `operation_channel_unavailable`, nothing admitted; ack/queue discipline with opt-in |
| P-20 auth expiry | pass | `job_expired` (backdated) + `operator_authorisation_expired` observed; scheduled-intention path per T6 |
| P-21 signed update | blocked | Staging/verification + anti-rollback + emergency reset proven; successful swap not reached (discovery/helper-mirror interplay; see record) |
| P-22 hostile subset | blocked | Subset proven installed (catalogue-widen, forged auth, expired job, channel/window/conflict); full 4C.1 replay not done on installed binaries |
| P-23 audit | pass | Chains verify (904 entries, 40/40 signed checkpoints serve-mode); tamper fails; export verifies; scan clean |
| P-24 uninstall/purge | pass | Retain/reinstall-resume/purge all read back pinned; users/virtual accounts as pinned; no orphans |
| P-25 completeness | pass | Index rebuilds 250/250; hashes verify; gaps named |

## Defects found on installed systems (fixed in this PR under the bugfix protocol)

1. `service.list` always failed on Windows — `EnumServicesStatusExW`
   called without the `SC_ENUM_PROCESS_INFO` argument (errno 124).
2. `logs.query` crashed the agent — `EvtNext` missing the `Returned`
   pointer argument (AV in wevtapi).
3. `logs.query` rendered nothing — `EvtRender`/`EvtFormatMessage`
   argument shifts, then UTF-16LE output fed raw to the UTF-8 XML
   parser (every event silently dropped).
4. `HKEY_LOCAL_MACHINE` constant was `0x80000000` (HKCR) in
   softwareinventory/securityposture/updatespending — registry
   collectors read the wrong hive.
5. Pointer-conversion holder trick returned nil — certificates
   `retPtr` and `allocBSTR` in updatespending + helper WUA backend
   silently nil (store opens / criteria strings).
6. Lab-only: fixtureproc `GetProcessTimes` NULL-pointer crash and
   console-callback deadlock; both fixed in lab tooling.

Each fix carries a Windows-only regression test that fails on the
pre-fix code (CI windows runners execute them; Linux compiles/vets).

## Defects found, NOT fixed here (need separate decisions)

- **process.terminate unusable on Windows**: agent-side classification
  is Critical for every target — ancestry proof walks through
  `smss.exe`, which is absent from the unprivileged Toolhelp
  snapshot, and fails closed; identity reads also error on
  SYSTEM-owned targets. Fix is a design decision (ancestry source
  or walk semantics), not a narrow patch.
- **updates.pending/install under the packaged service account**:
  WUA returns permission denied to `NT SERVICE\Sealrun`; install
  admission re-collection does not complete. Needs a product
  decision on the collector's access path.
- **security.posture COM collectors** (antivirus/realtime/
  BitLocker) return `source_unavailable` under the service account.
- **Force-reenrol staleness**: `--force-reenrol` does not refresh
  the active identity generation certificate; serve keeps
  presenting the stale cert (403 against any fresh server
  registry). Lab workaround used fresh enrolments.
- **Signed-update discovery**: staging/verification proven; the
  swap was not reached (heartbeat-hint absence in labserver +
  helper mirror provisioning + fetch-phase rejections). The
  mechanism's other gates (anti-rollback, downgrade refusal,
  emergency reset) are proven.

## Correspondence outcome

25 rows: **2 proven** (C-4A2-1, C-4A3-1 — Windows-live collection
criteria settled by W2 machine records), **1 failed** (C-4B3-1 —
Windows termination), **22 blocked** (every row needing Linux
machine, WSUS/PackageKit-machine, arm64-Windows, multi-day or
fleet-scale proof; Windows-proven sub-items are named per row).
`evidence index` mechanical settling differs from these verdicts
where sub-items remain unsettled; the correspondence table's
per-row evidence column governs. Closing the deferred issues
remains 4C.3's balance; this PR stays in `Refs`.

## Lab safety / cleanup

Test roots generated on the Windows host (keys never left it except
public fingerprints in this record); Linux roots generated locally
for containers. After the run: services uninstalled/purged,
fixture service/proc and scheduled tasks removed, 20 GB disk
fixture deleted, lab directories removed on the Windows host;
containers and derived images removed locally. No production
keys, servers or data were used.
