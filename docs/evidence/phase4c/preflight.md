# Phase 4C.2 preflight record (issue #75, iteration 1)

Preflight against fresh `main`, recorded before any lab run.
Executable sources govern over prose wherever they disagree
(amendment J of the amended issue).

- Base commit: `6ad584eb24f6efc74b87cf75d2a876c96666eb44`
  (`Merge pull request #100 from sealrun/feat/phase4c-security-hardening`).
  Merge order on first-parent history confirms the pinned
  sequence: phase 4B.4 (#98), 4B.5 design (#99), 4C.1 (#100)
  merged in order immediately before this base; phase 3 and
  phase 4A are closed ancestors of this commit.
- Amended issue text: SHA-256
  `3dd82d64ac0a03f91307a63fb4c20e16c9f205f514da43a8d1a72bd2ee159fc7`
  re-verified byte-identical on read-back in this worktree
  (old text SHA-256
  `767248423457c1212d791ab4d271bf03b42732b29aa9bbc1df25c5bc76f26bcc`).
  Line-count note: `wc -l` and `awk END` both report 775 lines
  for the amended file on this host; the work order's "776
  lines" figure could not be reproduced. The hash matches
  exactly and governs; the one-line count discrepancy is
  flagged here rather than silently rounded.

## Pin verification against merged code

| Pin | Verified value | Executable source |
|---|---|---|
| Catalogue format | `format_version` 2 (1 grandfathered only for `system.info` + `service.restart`) | `agent/internal/catalogue/payload.go:145` (accepts 1 or 2), `:308` format-1 defaults |
| Catalogue ceilings | declaration must equal compiled contract (risk, sensitivity, schema, platforms subset, timeout/output ≤ caps) | `agent/internal/catalogue/payload.go:300`, `contracts.go:283` (`Consistent`) |
| Policy version | 3, additive; v1/v2 accepted, v3 fields in v1/v2 files refused | `agent/internal/policy/policy.go:883`, `:1318` |
| Policy T5 defaults | max_concurrent 1 (1..4), windows `[]`, sensitive_processes `[]`, update categories `[]`, allow_reboot false, max_updates 50 (1..200), reboot max delay 604800 (60..604800), process allow_force false | `agent/internal/policy/policy.go:160` constants, `:1302` `applyVersion3`; `policy_v3_test.go:81` `TestPolicyV3DefaultsRefuse` |
| Registered commands | exactly 20 (below) | `agent/internal/cli/cli.go:207` `registerCommands`; `agent/internal/catalogue/contracts.go:382` |
| Helper operations | exactly 8: `start_service`, `stop_service`, `schedule_reboot`, `cancel_reboot`, `terminate_process`, `install_updates`, `restart_service`, `apply_update` (T7) | `agent/internal/helperipc/operations.go:21`, `helperipc.go:79`, `applyupdate.go:16` |
| Check types | exactly 9: disk_free_percent, service_state, certificate_expiry, security_updates_pending_age, reboot_pending_age, memory_used_percent, cpu_used_percent, antivirus_state, server_contact_age | `agent/internal/catalogue/checks.go:27`; `agent/internal/policy/policy.go:1104` |
| Operation channel bounds | batch ≤ 20 updates / 256 KiB, queue ≤ 256 updates / 4 MiB, ≤ 64 retained operations, ack ≤ 64 KiB | `agent/internal/operations/operations.go:38` |
| Events channel bounds | batch ≤ 50 events / 256 KiB, queue ≤ 1000 events / 16 MiB | `agent/internal/checks/types.go:22` |

Registered commands (20): `system.info`, `system.resources`,
`storage.volumes`, `network.interfaces`, `service.list`,
`service.status`, `process.list`, `software.inventory`,
`updates.pending`, `security.posture`,
`certificates.inventory`, `session.list`, `logs.query`,
`service.start`, `service.stop`, `system.reboot`,
`system.reboot_cancel`, `process.terminate`,
`updates.install`, `service.restart`.

### Closed rejection-code set: exactly 57

Defined in `agent/internal/rejection/rejection.go`, registered
in `spec/protocol/README.md` §10 (line 954, "closed list, 57
codes"), count pinned by `e2e/docs_test.go:117`.

| # | Code | Source line |
|---|---|---|
| 1 | catalogue_missing | rejection.go:17 |
| 2 | catalogue_invalid | rejection.go:18 |
| 3 | trust_store_invalid | rejection.go:19 |
| 4 | catalogue_state_invalid | rejection.go:20 |
| 5 | catalogue_signature_invalid | rejection.go:21 |
| 6 | catalogue_unknown_key | rejection.go:22 |
| 7 | catalogue_rollback | rejection.go:23 |
| 8 | command_not_in_catalogue | rejection.go:24 |
| 9 | command_not_implemented | rejection.go:25 |
| 10 | platform_not_supported | rejection.go:26 |
| 11 | policy_missing | rejection.go:27 |
| 12 | policy_invalid | rejection.go:28 |
| 13 | policy_command_not_allowed | rejection.go:29 |
| 14 | policy_sensitive_not_authorised | rejection.go:30 |
| 15 | parameters_invalid | rejection.go:31 |
| 16 | audit_unavailable | rejection.go:32 |
| 17 | execution_failed | rejection.go:33 |
| 18 | execution_timeout | rejection.go:34 |
| 19 | output_too_large | rejection.go:35 |
| 20 | config_missing | rejection.go:45 |
| 21 | config_invalid | rejection.go:46 |
| 22 | identity_missing | rejection.go:47 |
| 23 | identity_invalid | rejection.go:48 |
| 24 | enrolment_rejected | rejection.go:49 |
| 25 | server_untrusted | rejection.go:50 |
| 26 | job_invalid | rejection.go:51 |
| 27 | job_signature_invalid | rejection.go:52 |
| 28 | job_unknown_key | rejection.go:53 |
| 29 | job_wrong_target | rejection.go:54 |
| 30 | job_expired | rejection.go:55 |
| 31 | job_replay | rejection.go:56 |
| 32 | job_state_invalid | rejection.go:57 |
| 33 | result_queue_full | rejection.go:58 |
| 34 | operator_authorisation_missing | rejection.go:69 |
| 35 | operator_authorisation_invalid | rejection.go:70 |
| 36 | operator_authorisation_unknown_key | rejection.go:71 |
| 37 | operator_authorisation_expired | rejection.go:72 |
| 38 | operator_authorisation_mismatch | rejection.go:73 |
| 39 | operator_authorisation_replayed | rejection.go:74 |
| 40 | helper_unavailable | rejection.go:75 |
| 41 | helper_rejected | rejection.go:76 |
| 42 | trust_anchor_revoked | rejection.go:77 |
| 43 | certificate_revoked | rejection.go:78 |
| 44 | update_invalid | rejection.go:79 |
| 45 | update_rollback | rejection.go:80 |
| 46 | audit_chain_invalid | rejection.go:81 |
| 47 | policy_data_not_allowed | rejection.go:86 |
| 48 | policy_operate_not_authorised | rejection.go:87 |
| 49 | command_rate_limited | rejection.go:88 |
| 50 | event_invalid | rejection.go:89 |
| 51 | event_queue_full | rejection.go:90 |
| 52 | operation_conflict | rejection.go:99 |
| 53 | operation_channel_unavailable | rejection.go:100 |
| 54 | maintenance_window_closed | rejection.go:101 |
| 55 | operation_not_found | rejection.go:102 |
| 56 | operation_not_cancellable | rejection.go:103 |
| 57 | process_identity_mismatch | rejection.go:104 |

Stale-prose finding (expected, amendment J): the worktree
`AGENTS.md` still says 7 commands (:20) and a pinned count of
51 codes (:68). Both counts are wrong at this base; the code
above (20 commands, 57 codes) governs and is what this
preflight records. No prose was edited to match.

## Matrix vs merged support documentation (finding A)

| Matrix line | Merged documentation | Verdict |
|---|---|---|
| W1 Windows Server 2022 amd64 MSI | "Windows 10 / Windows Server 2019 or later, 64-bit" (`docs/windows-packaging.md:23`) — inside the supported shape, representative not exhaustive | Supported shape; floor releases (Win10, Server 2019) not separately rowed — coverage limit recorded, never claimed proven |
| W2 Windows Server 2025 amd64 MSI | same supported shape | Supported |
| W3 Windows 11 23H2 amd64 MSI | same supported shape (Windows 10 or later) | Supported |
| W4 Windows 11 24H2 arm64 MSI | arm64 MSI built in CI; "installing the arm64 MSI on arm64 Windows" is a named not-proven residual (`docs/windows-packaging.md:665`) | Row proves or fails the residual; never assumed |
| L1 Debian 13 amd64 .deb | CI-tested release: Debian 13 (`docs/linux-packaging.md:34`, CI `debian:trixie` `.github/workflows/ci.yml:619`) | Supported (amended from Debian 12) |
| L2 Ubuntu 24.04 LTS amd64 .deb | CI-tested (`.github/workflows/ci.yml:622`) | Supported |
| L3 Fedora amd64 .rpm | "current Fedora", CI `fedora:latest` (`ci.yml:625`); no release number pinned in docs | Exact release recorded per run in the manifest |
| L4 Rocky Linux 9 amd64 .rpm | CI-pinned Rocky 9 (`ci.yml:628`) | Supported, pinned to 9 |
| L5 Debian 13 arm64 .deb | arm64 artefacts built in CI; installed-on-arm64 is a residual (`docs/linux-packaging.md:492` proof status) | Row proves or fails the residual |
| L6 Ubuntu 24.04 amd64 tarball | Manual install per shipped INSTALL.md (tarball is a merged format) | Supported |

No further divergence found at preflight. Any divergence
discovered during execution remains a stop condition requiring
explicit amendment (see the lab protocol).

## Arbitrated contradictions A–J (resolutions in the amended issue)

The amended issue text (hash above) carries the arbitrated
resolutions; this preflight confirms each against the merged
sources named:

- A — Matrix vs support docs: resolved as the table above
  (Debian 13; Fedora unnumbered with per-run recording; Rocky
  pinned to 9; W1–W4 representative inside the merged Windows
  shape; arm64 rows prove-or-fail the residual).
- B — T7 helper enum: exactly eight values including the
  phase-3 `apply_update` (`helperipc/applyupdate.go:16`),
  bound to the signed-update mechanism, not to any
  `command.*` capability.
- C — P-12/`service.restart`: synchronous, no operation
  family/envelope and no `operations.v1` gate; only the
  `operation_conflict` serialisation refusal applies. The
  long-operation gate applies to `service.start`,
  `service.stop`, `system.reboot`, `process.terminate`,
  `updates.install` (P-19 as amended).
- D — P-16 Linux: merged production wiring has no tick-rate
  source, so every Linux admission refuses
  `process_identity_mismatch` with nothing signalled; that
  refusal is the Linux P-16 evidence. Graceful/forced success
  is claimed on Windows rows only, with this mechanism
  honesty: the helper's Windows graceful path posts
  `WM_CLOSE` to top-level windows, and the console
  `fixtureproc` has no top-level window, so against it helper
  graceful reports unavailable and the Windows P-16 evidence
  is the forced path or the refusal — never a graceful claim
  from a console receipt.
- E — P-17 Fedora/Rocky: merged admission re-collects through
  `updates.pending`, whose dnf snapshot is claim-none, so
  admission refuses source-unavailable with nothing installed;
  that refusal plus a PackageKit-presence observation is the
  L3/L4 evidence. PackageKit install success is claimed on
  Debian/Ubuntu rows only.
- F — P-10 Linux: `security_updates_pending_age` evaluates
  `unavailable` on Linux (collector states no publication
  dates) and `antivirus_state` is `unavailable` where no
  registered product exists; recorded unavailable, never
  claimed fired.
- G — P-06 policy: lab-constructed policy v3 file carrying the
  T5 defaults, recorded by hash and actual version, because
  the shipped example policy is version 1, read-only, allowing
  only `system.info` — a distinct file.
- H — Correspondence granularity: bullet lists are harvested
  one bullet per row; prose/semicolon origins (4A.4–4A.9) are
  whole-sentence rows with sub-items enumerated, verdict at
  row level.
- I — P-24 citation: tarball removal follows `INSTALL.md`
  together with the lifecycle table in
  `docs/linux-packaging.md` (accounts remain after purge).
- J — Executable sources over prose: counts and versions are
  cited from code/spec/test lines (20 commands, 57 codes,
  catalogue format 2, policy version 3), never from the stale
  AGENTS/README/ROADMAP prose.

## Environment reachability (preflight facts, 2027-01-02)

Observed from the operator host running this preflight:

- `172.18.122.203` (authorised Windows test server): SSH
  reachable; remote reports `Microsoft Windows Server 2025
  Standard`, `AMD64`, and an elevated session
  (`IsInRole(Administrator)` = True). This is one Windows
  amd64 lab substrate (W2-shaped); it is not evidence for any
  other row. **Snapshot incapability (iteration 2, explicit):**
  203 offers no hypervisor control from the operator host —
  there is no snapshot create/restore path for this machine.
  Every 203 record therefore carries `snapshot_id`
  `none` with the reason in `observed` (protocol rule), and
  destructive scenarios on 203 (P-05/P-14/P-15/P-24) are
  limited accordingly or recorded `blocked` — never silently
  run without the snapshot the protocol requires.
- Operator host: Linux `aarch64` (Debian 13), Docker server
  `linux/arm64` reachable. Container evidence on this host is
  container-substrate evidence only and is never presented as
  installed-machine proof (see the substrate honesty rule in
  the lab protocol).
- No `/dev/kvm`; no `qemu-system-*` binaries on the operator
  host. Rows requiring amd64/arm64 machines or VMs must be
  provisioned on substrates that actually provide them, or
  recorded `blocked` with the reason — never substituted with
  CI-runner or container results.

These are preflight environment facts. No scenario has been
executed yet; nothing in this record claims a pass.
