# Signed update operator guide

Sealrun updates itself only from a manifest signed by the
offline **update root**. The server (or a configured HTTPS
base URL) is a courier: it can withhold or corrupt an
update, never invent, downgrade or force one. The agent
discovers, downloads to staging and verifies; the privileged
helper independently re-verifies against its own anchor copy
and alone performs the installation. No shell is ever run,
and the agent never approves its own update.

The manifest format is specified in
[`docs/update-manifest.md`](update-manifest.md).

## Build numbers and versions

- A release version is exactly `MAJOR.MINOR.PATCH` (each
  `0..999`, no leading zeros). Its build number is
  `MAJOR*1000000 + MINOR*1000 + PATCH`.
- CI and packaging inject both into the binaries
  (`buildinfo.Version`, `buildinfo.BuildNumber`).
  `sealrun --version` and `sealrun-helper --version` show
  `build <n>`.
- Release procedure: bump the version, never reuse or lower
  it. The manifest's `build_number` must equal the encoding
  of its `version`.
- Development builds (`build 0` or an invalid stamp) cannot
  check, stage or apply updates. They serve normally.

## Local policy

In the administrator-owned agent configuration
 (`/etc/sealrun/config.yaml` or
`%ProgramData%\Sealrun\config.yaml`):

```yaml
update:
  mode: manual            # manual (default) or auto
  base_url: ""            # empty = mTLS courier routes; or https base
  pinned_build: 0         # 0 = no pin; higher builds are held
  health_window_seconds: 600
  check_interval_seconds: 3600
```

The helper allowlist (`/etc/sealrun-helper/allowlist.json`)
mirrors the policy it enforces independently:

```json
{
  "allowed_operations": ["restart_service", "apply_update"],
  "update_mode": "manual",
  "update_pinned_build": 0,
  "update_health_window_seconds": 600
}
```

`apply_update` is opt-in: without it in `allowed_operations`
the helper refuses every update and `service.restart` is
unaffected. Agent config and helper allowlist must both
permit an install; disagreement fails closed. The server
cannot read or change either value.

Discovery has exactly three sources: the advisory heartbeat
hint (clamped, no URL), `sealrun update check`, and — only
when `base_url` is set — a periodic check every
`check_interval_seconds`. There is no server-triggered
update job.

## Manual approval ceremony

In manual mode a verified update is staged and held until
an administrator writes the approval file naming the exact
build and manifest hash:

- Linux: `/etc/sealrun/update-approval.json` (root-owned,
  group-readable by `sealrun`; neither agent nor helper can
  write it);
- Windows: `%ProgramData%\Sealrun\update-approval.json`
  (Administrators/SYSTEM full, agent read — apply the
  documented `icacls` step at provisioning time).

Exact shape (strict JSON, at most 4 KiB, no symlink):

```json
{
  "version": "0.1.1",
  "build_number": 1001,
  "manifest_payload_sha256": "<64 lowercase hex>",
  "approved_at": "2026-06-01T12:00:00Z",
  "expires_at": "2026-06-03T12:00:00Z"
}
```

`build_number` must encode `version`; the approval window is
at most 7 days. Approval for one build never approves
another. Both agent and helper verify the file independently.
The manifest payload hash is in the `update_held` audit entry
(`parameters_sha256`) and in `sealrun update status` output
via the last outcome record; obtain it from the held audit
entry before approving.

## Update revocation mirror ceremony

The helper judges update revocation from its mirrored
signed list, fresh for at most 24 hours:

1. Agent side (after the agent has accepted a fresh update
   revocation list in normal serve operation):
   `sealrun update export-revocation-mirror --output <path>`
   — refuses to overwrite an existing file.
2. Install the output as
   `/etc/sealrun-helper/revocations-update.json` (root-owned)
   or `%ProgramData%\Sealrun\helper\revocations-update.json`
   (Administrators/SYSTEM).
3. The helper also reads its emergency file
   (`revocations-emergency.json` beside its allowlist) whose
   update-role entries apply immediately.

Without a fresh mirror the helper refuses updates;
`service.restart` is unaffected. The agent likewise refuses
when its own `CheckUpdateKey` reports stale.

## Update trust provisioning

- Agent anchor: `<config>/update-trust.json`, role `update`,
  administrator-provisioned. A rotation bundle can never
  create the first anchor.
- Helper anchor copy:
  `/etc/sealrun-helper/update-trust.json` (Linux) or
  `%ProgramData%\Sealrun\helper\update-trust.json`
  (Windows). A rotated successor is accepted by the helper
  only once provisioned into this copy — that copy edit is
  the pinned rotation procedure for the update root and
  needs no code change.
- Shipped `.example` files show the exact record shape.

## What happens during an update

1. Agent fetches the manifest (mTLS `GET
   /v1/update/manifest.json`, or `<base_url>/manifest.json`),
   streams artefacts to `<state>/update/staging-<build>/`,
   verifies steps 1–9, audits `update_staged`.
2. Policy gate: pin veto or missing manual approval holds
   the update (`update_held`, heartbeat outcome `held`).
3. Verified trio is copied to the handoff directory
   (`/var/lib/sealrun-update/<manifest-hash>/` Linux,
   `%ProgramData%\Sealrun\update-handoff\<manifest-hash>\`
   Windows) and `apply_update` is sent to the helper.
4. The helper re-verifies everything from its own trust
   material, persists intent, swaps the pair atomically
   (Linux: `build-<n>` directory + `current` symlink swap;
   Windows: rename-aside with `.prev` retention), restarts
   the agent service, and watches the health marker
   (`<handoff>/health-marker.json`) written by the new agent
   after self-test and its first successful heartbeat.
5. Marker in time: the helper restarts itself; the new
   helper commits at startup (high-water advances) and old
   build directories are cleaned up.
6. No marker by the deadline, self-test failure, clean exit
   or crash-loop: the retained previous pair is restored,
   health-checked the same way, and the failed build is
   recorded and refused on re-offer. The high-water mark is
   never lowered.

`sealrun update status` prints local builds, phase and last
outcome. Heartbeat reports `agent_build_number` and
`update_outcome` only — never paths, URLs or approval state.

## Rollback, failed state and recovery

Rollback exists only as the health-failure path to the
retained previously approved pair. It cannot be triggered by
server data, cannot target any other build, and does not
lower the high-water mark.

If rollback itself fails its health check the machine is
left running whichever binary last started, update state is
`failed`, and no further automatic update is attempted.
Recovery is a deliberate local administrator procedure:

1. Stop the services (`systemctl stop sealrun
   sealrun-helper` / `Stop-Service`).
2. Inspect `update-state.json` in both state directories and
   the audit logs (`sealrun audit verify`).
3. Restore a known-good pair (reinstall the package at or
   above the high-water build), then remove both
   `update-state.json` files **only** as the deliberate
   emergency action that consciously accepts the downgrade,
   and restart the services. No code path performs this
   removal for you.

## Package-manager interplay

A package upgrade installs the packaged build and repoints
`current` (Linux) or replaces the pair (Windows); the
retained `prev`/`.prev` pair and both update state files
survive upgrade and plain removal. After a self-update the
package database still lists the packaged build — that
drift is expected and documented here; the update
high-water state, not the package database, is the
anti-downgrade authority.

A packaged build **below** the high-water mark (downgrade,
MSI repair of an older package, manual reinstall) refuses
fail-closed on both sides: agent serve exits `3` with
`update_invalid` audited once; the helper exits `3`. Neither
lowers the mark. Recovery: install a package at or above
the high-water build, or perform the deliberate emergency
procedure above. A package upgrade above the mark advances
state forward on first start and audits the advance.

## Honest residuals

- A server outage longer than the health window rolls back
  a possibly healthy binary (fail-safe; the window is
  configurable to 3600 s).
- Health-marker forgery requires already controlling the
  agent account (outside the threat model).
- A compromised agent can withhold revocation freshness;
  the helper mirror ceremony bounds this to the list
  validity window.
- The assembled production proof (compromised-server update
  and rollback against the real packaged services) belongs
  to the final phase-3 sibling; this guide claims no
  production-readiness verdict.
