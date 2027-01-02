# Installed-system proofs — lab protocol (phase 4C.2, issue #75)

This document is the pinned lab protocol for proving the
merged phase 4A/4B behaviour on real installed Windows and
Linux systems. It is a protocol only: **no scenario in this
document has been executed yet and nothing here is claimed
passed.** Execution produces one evidence manifest record per
scenario run (format below); the 4C.3 balance then closes the
deferred 4A/4B issues one by one against those records.

Companion records:

- [Preflight](evidence/phase4c/preflight.md) — base commit,
  pin verification (57 codes, catalogue format 2, policy v3,
  20 commands, 8 helper operations, 9 check types), matrix vs
  support documentation, arbitrated contradictions A–J,
  environment reachability facts.
- [Correspondence table](evidence/phase4c/correspondence.md)
  — every deferred criterion of 4A.2–4A.11 and 4B.1–4B.4
  harvested verbatim, all initially `still-deferred`.
- [Labserver README](../lab/labserver/README.md) — the manual
  spike steps (build, roots, enrol, serve, job capture)
  verified end-to-end on a Linux host in iteration 1.

## Platform matrix (exact baseline)

Each row is one disposable lab machine, freshly installed or
restored from a clean snapshot, patched to the stated level
before Sealrun is installed, and snapshotted again immediately
before installation. `amd64` and `arm64` are each represented
on both operating systems; no architecture is ever claimed
from cross-compilation alone.

| Row | System | Arch | Artefact |
|---|---|---|---|
| W1 | Windows Server 2022 | amd64 | MSI |
| W2 | Windows Server 2025 | amd64 | MSI |
| W3 | Windows 11 23H2 | amd64 | MSI |
| W4 | Windows 11 24H2 | arm64 | MSI |
| L1 | Debian 13 | amd64 | `.deb` |
| L2 | Ubuntu 24.04 LTS | amd64 | `.deb` |
| L3 | Fedora (current release at provisioning; exact release recorded per run) | amd64 | `.rpm` |
| L4 | Rocky Linux 9 | amd64 | `.rpm` |
| L5 | Debian 13 | arm64 | `.deb` |
| L6 | Ubuntu 24.04 LTS | amd64 | tarball |

The matrix was confirmed line by line against the merged
support documentation at preflight (see the preflight record,
finding A): the merged Windows shape is “Windows 10 /
Windows Server 2019 or later, 64-bit”, inside which W1–W4 are
representative rows — the floor releases are not separately
rowed and that coverage limit is recorded, never claimed as
proven. L1/L5 are Debian 13 (the merged CI-tested release).
Fedora carries no release number in the merged documentation;
the exact release provisioned is recorded in each manifest.
Any further divergence found during execution is a stop
condition requiring an explicit amendment before continuing;
rows are never silently substituted or dropped.

### Substrate honesty rule

Evidence counts only for the substrate it was produced on:

- A *machine proof* requires installation on a real machine
  or a VM of the stated OS/architecture, running the packaged
  artefact under the installed service accounts.
- Container, CI-runner and cross-compilation results are
  useful preparation evidence and are labelled as such. They
  are **never** presented as machine proof, and a scenario
  record names the substrate it actually ran on.
- A row that cannot be provisioned (for example no arm64
  Windows hardware or hypervisor) is recorded `blocked` with
  the reason; its criteria stay open. Preflight found one
  reachable Windows amd64 test server (Server 2025, elevated),
  an arm64 container host with Docker, and no KVM/qemu on the
  operator host — substrates to be used honestly, not
  stretched.
- **Settling rule (iteration 2, B1).** Every record discloses
  its `substrate` (`machine`, `vm`, `container`, `ci-runner`).
  Only `machine` and `vm` records can settle a correspondence
  criterion as proven. A pass on `container` or `ci-runner`
  is a valid record — preparation evidence, honestly
  labelled — but it is non-settling and must be stated as
  such wherever it is reported (`evidence index` marks it).

## Lab safety, provisioning, snapshots, trust roots

- Machines are disposable: dedicated lab hardware or VMs on
  an isolated lab network with no route to production and no
  production credentials present.
- A snapshot is taken before installation, before every
  reboot, patch-installation and uninstall scenario, and
  restored between destructive scenarios so each scenario
  starts from a known state. The snapshot identifier (or
  `none` with the reason) is recorded per run.
- All trust roots are test roots generated for the lab with
  `labtool init` (see Rerun instructions): catalogue,
  job-signing, operator-authorisation, update, revocation,
  and the enrolment CA, plus the labserver mTLS identity.
  Catalogue, operator, update and enrolment keys are distinct
  roots and are never interchanged. Production keys never
  enter the lab.
- The lab server is `lab/labserver` (iteration 1) extended by
  the merged reference-server hostile modes. No third-party
  server is required and none is trusted: every message is
  courier traffic the agent verifies as in production.
- The update source is controlled and local: a test WSUS (or
  the merged-documented equivalent) for Windows rows and a
  local signed repository for Linux rows. The server under
  test never supplies a repository URL, WSUS address, package
  path or any other source; attempting to do so is itself a
  refused scenario (P-17/P-22).
- Lab-side tooling (`lab/evidence`, `lab/labtool`,
  `lab/labserver`) is test-only: never shipped in packages,
  never invoked by the agent or helper at runtime, and kept
  outside `agent/` so the product purity scans remain the
  boundary. Because Go's internal-package rule bars top-level
  `lab/` code from importing `agent/internal/*`, the pinned
  contract values (20 commands with schemas/caps/defaults,
  canonical-parameter digest, helper operation names) are
  transcribed in `lab/labtool/contracts.go` from the merged
  executable sources at the base commit — the same pattern the
  e2e fixtures use. The agent binary is the correctness
  proof for the transcription: it refuses any catalogue that
  diverges from its compiled contracts, and the labtool smoke
  run (Rerun instructions) exercises exactly that on the real
  binary.

## Scenario catalogue

Condensed from the amended issue. “Expected” is the pinned
outcome a passing record must observe; arbitrated clauses
(D/E/F/G/J in the preflight record) are called out inline.
Every action scenario begins with its default-policy and
missing-authorisation refusals before the opt-in run.

| ID | Scenario | Expected (condensed) |
|---|---|---|
| P-01 | Fresh install, no configuration | Install succeeds by the documented silent path; pinned services/units; example config only, no identity or secret created; no firewall rule; labelling exactly as packaged |
| P-02 | Accounts, permissions, ACLs, polkit, SCM | Installed identities, modes, ACLs by SID, sysusers/tmpfiles, unit hardening, polkit rule and SCM config read back equal to the packaging contract; any deviation is `fail` |
| P-03 | Provisioning and enrolment | Documented administrator steps only; outbound mTLS enrolment; heartbeat announces exactly the compiled capabilities and nothing about host, catalogue or policy content; agent unprivileged |
| P-04 | No inbound port | No listening socket owned by agent/helper; no inbound firewall rule naming them; all traffic agent-initiated. Repeated after P-14 and P-21 |
| P-05 | Wrong-artefact and downgrade refusal | Documented refusal, installation unchanged, services healthy; snapshot restored |
| P-06 | Default-policy refusal (amendment G) | Lab-constructed policy v3 with T5 defaults (ceiling `operational`, opt-ins closed, `checks.allowed_types` empty, no 4B permission), recorded by hash and version; operational commands answer in schema; every `sensitive-data` command refused `policy_data_not_allowed`; opt-in fields withheld; no check evaluates, no event emitted |
| P-07 | Opt-in inventory, ground-truthed | All twelve phase 4A commands under explicit opt-in, compared field-by-field with independently observed ground truth on the same machine; schema exactness, ordering, pagination, honest `partial`/`unknown` |
| P-08 | Platform-source honesty | Per-row record of which enumerated sources actually answered (WUA/WSUS, apt/dnf caches, certificate stores, sessions, Security Center/Defender/BitLocker/TPM, firewalld/ufw/LUKS/EFI…), written verbatim, never rounded up |
| P-09 | Ceilings, rate limits, abuse | Pinned refusals (`command_rate_limited`, `parameters_invalid`, `output_too_large` where reachable); nothing executes on refusal; no authorisation consumed by a rate-limit refusal; audit records refusals without values |
| P-10 | Local checks and events, online | All nine check types fire/resolve against real fixtures with hysteresis, coalescing, signed acknowledged events, state surviving restart. Amendments D/F: on Linux `security_updates_pending_age` and (where no product exists) `antivirus_state` are recorded `unavailable`, never claimed fired |
| P-11 | Offline, reconnection, queue bounds | Bounded queue coalesces and survives restart/reboot, delivers in order on reconnection, honest `server_contact_age`, pinned `event_queue_full` path. Multi-hour disconnect on ≥1 Windows + ≥1 Linux row |
| P-12 | Service start/stop/restart | Real SCM/systemd transitions on a lab test service under allowlist + operator authorisation; all negative cases refuse incl. `operation_conflict`. `service.restart` is synchronous (no operation envelope, no channel gate, amendment C); no external process spawned |
| P-13 | Reboot scheduled and cancelled | Scheduled inside the UTC window, persists across restart, cancelled via the `operate` exception bound to the exact operation; outside-window and concurrent requests refuse (`maintenance_window_closed`, `operation_conflict`) |
| P-14 | Real reboot | Machine actually reboots; boot identity changed (read independently); state/queue/audit survive; nothing re-emitted; P-04 repeated |
| P-15 | Crash and `outcome_unknown` | Hypervisor power-off at pinned points during reboot/patch ops yields `outcome_unknown` where effect is unknowable, never auto-retried; un-timable points recorded `blocked` |
| P-16 | Process termination (amendment D) | Graceful/forced termination with PID/name/start-time binding and PID-reuse refusal on Windows rows. Windows graceful honesty: the helper's graceful mechanism posts `WM_CLOSE` to top-level windows, and the console `fixtureproc` has none — so helper graceful reports *unavailable* against it and the Windows evidence is the forced path (`TerminateProcess`, when force is authorised and allowlisted) or the refusal; a console-handler receipt never proves helper graceful. On Linux rows every admission refuses `process_identity_mismatch` (no tick-rate source in merged wiring) with nothing signalled — that refusal is the Linux evidence |
| P-17 | Patch installation, exact list (amendment E) | Exact authorised list installs via real WUA/WSUS or PackageKit from the controlled source only, per-item results honest. On Fedora/Rocky (L3/L4) the claim-none dnf admission refusal with nothing installed, plus a PackageKit-presence observation, is the evidence |
| P-18 | Patch partial failure / reboot-required | Per-item partial-failure reporting; reboot only as authorised inside the window; state survives; no unapproved rollback claimed |
| P-19 | Operation-channel discipline | Without `operations.v1`, every long-operation command refuses `operation_channel_unavailable` (`service.restart` excluded, amendment C); with it, DSSE/ack/bounds/ordering hold, forged envelopes rejected, no generic cancel |
| P-20 | Authorisation expiry at the helper gate | 900-second rule refuses at the correct gate (admission and helper), no machine effect, audited, pinned terminal state |
| P-21 | Signed agent update and rollback | Update to the phase 4B build and rollback via the signed mechanism incl. health-check-failure rollback; state/audit/high-water marks as pinned; wrong-root, rolled-back and tampered manifests refused |
| P-22 | Hostile server vs packaged binaries | Full hostile suite on ≥1 Windows + ≥1 Linux row, catalogue/policy/authorisation subset on every row; fail-closed with codes from the closed set of 57, zero machine effect, secret-free audit |
| P-23 | Audit verification and secret scan | `sealrun audit verify` over both chains, offline export-bundle verification, signed checkpoints; tampered copy fails `audit_chain_invalid`; secret scan zero hits outside opted-in fields |
| P-24 | Uninstall, retained state, purge (amendment I) | Per format: uninstall retains exactly the pinned set (tarball: `INSTALL.md` + the lifecycle table in `docs/linux-packaging.md`, accounts remain after purge); reinstall never silently resets; purge deletes exactly the pinned set incl. identity material; no orphaned unit/rule/ACL |
| P-25 | Evidence completeness | Index rebuilds from manifest records alone; every applicable scenario/row pair has a complete record with verifying hashes; every `fail`/`blocked` names its correspondence rows |

## Evidence manifest format

One record per scenario execution, JSON, exactly the pinned
fields (plus the two disclosed additive fields noted). A
scenario without a complete record does not count as proof.

| Field | Content |
|---|---|
| `scenario_id` | P-01…P-25 |
| `matrix_row` | W1–W4, L1–L6 |
| `substrate` | *Additive field* (disclosed here, iteration 2): `machine`, `vm`, `container` or `ci-runner` — only machine/vm settle (settling rule above) |
| `run_started_at` / `run_finished_at` | RFC 3339 UTC, second precision |
| `base_commit` | Full 40-hex commit the artefacts were built from |
| `artefact_name` / `artefact_version` / `artefact_sha256` | Exact installed package file, version, SHA-256 |
| `os_name` / `os_version` / `os_build` / `arch` | As reported by the installed system (`os_build` key always present; empty only where the platform reports none) |
| `agent_version` / `helper_version` | From the installed binaries/heartbeat |
| `catalogue_version` | Monotonic catalogue version served |
| `policy_version` | Policy version actually provisioned for the run |
| `policy_sha256` | *Additive field* (disclosed here): SHA-256 of the exact policy file bytes, never its contents (required, 64-hex) |
| `snapshot_id` | Snapshot restored before the scenario, or `none` with the reason in `observed` |
| `expected` | Pinned expected outcome from the scenario catalogue |
| `observed` | What actually happened, exit states and reason codes verbatim |
| `verdict` | Exactly `pass`, `fail` or `blocked` |
| `artefacts` | `[{path, sha256}]`, paths relative to the evidence directory; a `pass` requires at least one artefact |
| `redaction_attested` | `true` only when the scan below ran clean over the listed artefacts AND the manual identity checklist was completed (see Redaction rules) |
| `deferred_criteria` | Correspondence row IDs (`C-<origin>-<n>`) this run settles (pass) or names as affected (fail/blocked; required there, empty allowed for pass) |

Validator rules (`lab/evidence`): required fields non-empty
after trimming; scenario/matrix/substrate/arch enums (arch
strict lowercase); RFC 3339 UTC second-precision timestamps
with finished ≥ started; `base_commit` exactly 40 lowercase
hex; `artefact_sha256` and `policy_sha256` required lowercase
hex SHA-256; `catalogue_version` ≥ 1, `policy_version` ∈
{1,2,3}; verdict closed set; consistency — `pass` requires
`redaction_attested=true` and ≥ 1 artefact, `fail`/`blocked`
require at least one `deferred_criteria` entry in row-ID
format (catalogue membership: only IDs listed in the
correspondence table, and a pass record references only rows
whose scenario list includes its scenario — operator rule);
artefact paths relative and non-escaping; strict JSON (no
unknown/duplicate/trailing data at any nesting depth). With
`--evidence-dir`, every artefact hash is verified against the
file on disk **and the redaction scan runs over the
artefacts** (plus the record file when it lives inside the
dir); findings fail validation with exit 1. `blocked` may
legitimately carry zero artefacts.

Tooling:

```bash
go run ./lab/evidence/cmd/evidence validate <manifest.json> [--evidence-dir DIR]
go run ./lab/evidence/cmd/evidence scan <file...>
go run ./lab/evidence/cmd/evidence index <manifest.json...>
go run ./lab/evidence/cmd/evidence record --out FILE [flags]
# exit codes: 0 ok, 1 findings, 2 usage
```

`record` builds one record from flags (`--artefacts-from DIR`
hashes every file under DIR; `--policy-file` hashes the
policy), validates it strictly and refuses to write an
invalid record. `index` rebuilds the P-25 coverage table
from manifest records alone: per-record settling flags,
present/missing scenario-row pairs, settled row IDs and
non-settling passes.

## Redaction rules

Evidence is redacted before it leaves the lab: hostnames,
addresses, serial numbers, user names, session identities,
log message text, process command lines and any key material
are removed or replaced by pinned placeholders, and the
redaction is attested per record.

**Attestation semantics (B2).** `redaction_attested=true`
asserts two things, both completed for that record: (1) the
automated scan below ran over the listed artefacts (the
record file included when it lives in the evidence dir) and
found nothing, and (2) the manual identity checklist below
was completed by a human. `evidence validate
--evidence-dir` enforces (1); (2) is operator procedure and
is stated per run via the record builder's
`--redaction-note` (stored inside `observed`).

**Coverage honesty (S2).** The scan covers secret-shaped
patterns ONLY. It does not detect identity material —
hostnames, IP addresses, serial numbers, usernames, session
identities, log message text, process command lines. Those
are the separate manual checklist the operator completes per
run before attesting: read every artefact, replace hostnames,
addresses, serials, user names and session identities, strip
or placeholder log text and command lines, confirm no key
material or authorisation envelope is present. A clean scan
is necessary, never sufficient.

The scan (`lab/evidence` `ScanBytes`) is deliberately
conservative — when in doubt it flags, and findings are
reviewed by a human, never tuned away so real evidence
passes. Pinned patterns:

- PEM private-key markers (`BEGIN … PRIVATE KEY`)
- Sealrun DSSE envelopes as a class, and operator-authorisation
  markers within them (authorisation envelopes must never
  appear in evidence bundles)
- JWT-shaped tokens, `Bearer` tokens, labelled secret
  assignments (`api_key`/`apikey`, `password`,
  `private_key`, `signing_key`, `seed`, `… = <long value>`),
  and long base64 blobs (≥128 chars)

Deliberately not flagged: bare 64-hex SHA-256 hashes (and the
audit `parameters_sha256` hash field), `CERTIFICATE` PEM
blocks and other public material, short base64 runs. Findings
name the pattern and offset only — never the matched bytes —
so a scan report is itself safe to keep. Positive controls in
the evidence tests prove each pattern fires on planted
fixtures and that a clean fixture passes.

## Lab key retention and destruction

Lab keys live only under the labtool output directory
(`keys/*.key.pem`, mode 0600) on the isolated lab network.
They are never committed, never published with evidence, and
never reused for a release. At the end of a run the operator
either archives them under the evidence-retention rule for the
lab (offline, access-logged) or destroys them (secure
deletion of the keys directory, recorded in the run record);
the choice and date are noted in the evidence index. Public
summaries (`roots.json`, trust anchors, enrolment CA
fingerprint) may be kept with the evidence; private keys may
not be attached to any pull request or external system.

## Rerun instructions (second operator)

From a fresh checkout of this branch at the recorded base
commit, with the Go toolchain from `go.mod`:

```bash
# 1. Build the product and the lab tools (explicit -o paths).
ROOTS=/tmp/lab-roots-pc2
OUT=/tmp/lab-bin
mkdir -p "$OUT"
CGO_ENABLED=0 go build -o "$OUT/sealrun" ./agent/cmd/sealrun
CGO_ENABLED=0 go build -o "$OUT/sealrun-helper" ./agent/cmd/sealrun-helper
go build -o "$OUT/labtool" ./lab/labtool/cmd/labtool
go build -o "$OUT/labserver" ./lab/labserver
go build -o "$OUT/evidence" ./lab/evidence/cmd/evidence

# 2. Run the tooling tests and the gates.
CGO_ENABLED=0 go test ./lab/... -count=1
gofmt -l lab/       # must print nothing
go vet ./lab/...    # must print nothing

# 3. Generate fresh lab roots (keys only under $ROOTS, outside
#    any git worktree; init refuses in-repo paths unless
#    --allow-in-repo is passed deliberately).
"$OUT/labtool" init --out "$ROOTS"
#    -> keys/, catalogue.json (format 2, all 20 contracts),
#       policy-default.yaml, policy-optin.yaml, revocations.json,
#       trust/, operator-trust.json, update-trust.json, roots.json

# 4. Smoke-prove the generated artefacts against the real
#    binary. Fresh state dir per command; full flags spelled.
"$OUT/sealrun" run system.info \
  --catalogue "$ROOTS/catalogue.json" \
  --trust-dir "$ROOTS/trust" \
  --policy "$ROOTS/policy-default.yaml" \
  --state-dir /tmp/pc2-state-info --audit-log /tmp/pc2-state-info/audit.log
"$OUT/sealrun" run system.resources \
  --catalogue "$ROOTS/catalogue.json" \
  --trust-dir "$ROOTS/trust" \
  --policy "$ROOTS/policy-default.yaml" \
  --state-dir /tmp/pc2-state-resources --audit-log /tmp/pc2-state-resources/audit.log
"$OUT/sealrun" run process.list \
  --catalogue "$ROOTS/catalogue.json" \
  --trust-dir "$ROOTS/trust" \
  --policy "$ROOTS/policy-default.yaml" \
  --state-dir /tmp/pc2-state-process-default --audit-log /tmp/pc2-state-process-default/audit.log
#    -> first two exit 0 (status success); process.list exits 3
#       with policy_data_not_allowed under the default policy:
"$OUT/sealrun" run process.list \
  --catalogue "$ROOTS/catalogue.json" \
  --trust-dir "$ROOTS/trust" \
  --policy "$ROOTS/policy-optin.yaml" \
  --state-dir /tmp/pc2-state-process-optin --audit-log /tmp/pc2-state-process-optin/audit.log
#    -> succeeds (exit 0) under the opt-in policy.

# 5. Live spike (optional, proves the managed path):
#    follow lab/labserver/README.md steps 1-6; expect an
#    enrolment, heartbeats with 28 capabilities, and one
#    captured system.info result with ack stored.

# 6. Per scenario run: provision/snapshot the row, install the
#    artefact built from the base commit, run the scenario,
#    redact outputs (manual identity checklist, see Redaction
#    rules), build the record with the record builder (it
#    validates strictly and refuses invalid records):
#    "$OUT/evidence" record --out <evidence dir>/<record>.json \
#      --scenario-id P-XX --matrix-row W2 --substrate machine \
#      --run-started-at <RFC3339> --run-finished-at <RFC3339> \
#      --base-commit <40-hex> --artefact-name <file> \
#      --artefact-version <v> --artefact-sha256 <64-hex> \
#      --os-name <os> --os-version <v> --os-build <build> \
#      --arch amd64 --agent-version <v> --helper-version <v> \
#      --catalogue-version 1 --policy-version 3 \
#      --policy-file <provisioned policy file> \
#      --snapshot-id <id|none:reason> \
#      --expected <text> --observed <text> --verdict pass \
#      --redaction-attested --redaction-note <checklist note> \
#      --artefacts-from <evidence dir> \
#      --deferred-criteria C-<origin>-<n>,...
#    then validate with hashes + scan, and rebuild the index:
#    "$OUT/evidence" validate <evidence dir>/<record>.json --evidence-dir <evidence dir>
#    "$OUT/evidence" index <evidence dir>/*.json
```

Tooling subcommands: `labtool init [--with-checks
--checks-volume-id … --checks-service …]`, `labtool catalogue
--roots … --out … --version N [--with-checks …] [--widen]`
(widen is the hostile catalogue for labserver negatives),
`labtool job-envelope … [--mint-operator-auth]`, `labtool
update-artefacts --agent … --helper … --out-dir …`,
`labtool update-manifest … --version X.Y.Z [--sign-with
update|job]`, `labtool policy --kind default|optin
[--services …] [--processes …] [--allowed-check-types …]
[--window-start HH:MM] [--window-end HH:MM] [--window-days …]`,
`labtool operator-auth --roots DIR --machine-id … --job-id …
--command … [--params JSON]`, `labtool helper-allowlist
--machine-id … --out … [--operations …] [--services …]
[--processes …] [--update-mode …] [--update-pinned-build …]
[--update-health-window-seconds …]`, `labtool revocations
--roots DIR --out … --version N` (version required:
regeneration is a bump; lists carry the agent-capped 24h
next_update window).
The opt-in policy's maintenance window must be configured
to cover the run's UTC span (default 00:00–23:59 all days;
the 23:59 minute is outside by the grammar's end-exclusive
rule). See `lab/labtool/README.md` for the full reference.

### Lab driver scripts (`lab/scripts/`)

On-target capture drivers (lab-side only, never packaged;
read the fixturesvc unit example in
[lab/fixturesvc/README.md](../lab/fixturesvc/README.md)):

- `lab/scripts/linux/container-battery.sh <deb-path> <out-dir>`
  — Linux installed-system battery: `dpkg -i`, readback
  (accounts, paths, units, sockets, journal), the inventory
  battery via `sealrun run`, `audit verify`, then remove +
  purge with before/after listings, all teed to
  `<out-dir>/container-battery.log`. **Purge warning:** it
  removes and *purges* the package (config/state deleted per
  the packaging contract) — it refuses to run (exit 2)
  unless `DISPOSABLE=1` is set explicitly, and `PKG` must be
  exactly `sealrun`. If `dpkg -i` fails the remove/purge
  sections are skipped; without systemd
  (`/run/systemd/system` absent) the sections are labelled
  `NO-SYSTEMD` and systemctl waits are skipped. Env
  overrides: `SEALRUN`, `CATALOGUE`, `TRUST_DIR`, `POLICY`,
  `STATE_DIR`, `AUDIT_LOG`, `SERVICE_NAME`.
- `lab/scripts/windows/run-battery.ps1` — Windows inventory
  battery: runs the inventory commands via
  `sealrun run`, capturing the stdout envelope per command
  to `<OutDir>\<command>.json` (UTF-8, no BOM) and exit code
  to `<command>.exit`. Required: `-SealrunExe`. Optional:
  `-WorkDir`, `-OutDir`, `-Catalogue`, `-TrustDir`,
  `-Policy`, `-StateDir`, `-AuditLog`, `-ParamsFile` (JSON
  command→params map; missing/empty params object = `{}`).
  PS 5.1 compatible. Read-only; nothing is purged.
- `lab/scripts/windows/readback.ps1` — installed-Sealrun
  readback battery (files, accounts, services, ACL-shaped
  surfaces) to stdout and `<OutDir>\readback.txt`.
  Required: `-OutDir`. Optional: `-SealrunRoot` (default
  `C:\Program Files\Sealrun`), `-DataRoot` (default
  `C:\ProgramData\Sealrun`). Read-only.
- `lab/scripts/windows/ground-truth.ps1` — independent
  ground-truth observations made *without* the sealrun
  binary, for field-by-field comparison against battery
  output (stdout + `<OutDir>\ground-truth.txt`). Optional:
  `-OutDir`, `-LabCertFingerprint`, `-FixtureService`
  (default `SealrunLabSvc`). The trailing WUA COM search is
  slow (minutes on a cold cache) — run it deliberately.

## Status of iteration 1

Foundation only: evidence tooling, labtool signing, the
labserver spike (enrol → heartbeat → one `system.info` job →
captured result, verified on this Linux host), this protocol,
the preflight record and the verbatim correspondence harvest.
No matrix row has been provisioned or executed; no scenario
verdict exists yet. A product defect found during execution
is recorded `fail` with evidence first and fixed only under
the issue's narrow bugfix protocol — never by widening the
surface here.

Iteration 2 (reviewer fixes + execution enablement) hardens
the tooling (substrate settling, pass integrity, strict
decoding, labserver dedup/binding/hostile modes) and adds
the execution pieces: `lab/fixturesvc`, `lab/fixtureproc`,
`lab/failprog`, checks-catalogue and update-bundle builders
in labtool, scenario job minting in the labserver, driver
scripts under `lab/scripts/`, and the evidence
record-builder/index. It still executes no scenario and
changes no correspondence verdict — execution on the lab
machines is the next phase, driven by this tooling.

## Execution record (2027-01-02 run)

The first execution of this protocol ran on 2027-01-02 against
base commit `6ad584eb24f6efc74b87cf75d2a876c96666eb44`: one real
Windows Server 2025 amd64 machine (matrix row W2, settling
substrate) plus preliminary systemd containers (Debian 13 arm64,
Fedora 41 arm64; non-settling). Results: `evidence/phase4c/results.md`;
per-scenario records: `evidence/phase4c/manifests.json` (250
records, validator-clean); correspondence verdicts:
`evidence/phase4c/correspondence.md`. Headline honest outcome:
2 of 25 deferred rows proven, 1 failed (Windows
`process.terminate` classification), 22 blocked — mostly for want
of Linux machine/VM, WSUS, arm64-Windows and multi-day substrates
that this lab did not have. Six installed-system defects were
found and fixed in the same PR under the issue's narrow bugfix
protocol; four further findings need separate product decisions
(see results.md). Nothing in this run is rounded up: container
and CI evidence is recorded as preliminary/blocked wherever the
pins require a machine.
