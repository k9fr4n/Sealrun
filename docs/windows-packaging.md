# Windows service packaging

Phase 3 Windows packaging: per-machine MSI artefacts with
two pinned services, exact ACLs under
`%ProgramData%\Sealrun`, a hardened named-pipe DACL,
pinned service recovery, and Event Log registration.
This document is the administrator handbook for the
installed system. The security design behind it is
[`docs/privileged-helper.md`](privileged-helper.md),
[`docs/sensitive-commands.md`](sensitive-commands.md), and
[`docs/THREAT_MODEL.md`](THREAT_MODEL.md); this document
does not restate them, it installs them.

**What the packages are not:** a code-signing scheme (see
*Signing status* — artefacts are unsigned), an enrolment
mechanism, or a remote-management surface. The installer
opens no firewall rule, inbound or outbound, ever; neither
binary listens on any socket (Q1). Packages ship no keys,
no trust anchors, no enrolment token, and no pre-generated
identity. A package never enrols a machine. First
configuration is an administrator act (below).

**Supported shape:** Windows 10 / Windows Server 2019 or
later (enforced by an installer launch condition),
64-bit, per-machine install by an administrator only.
Silent install is the supported path and the one CI
proves; no installer wizard is authored. Per-user installation, MSIX,
Group Policy templates, and SCCM/Intune metadata are out
of scope.

## Artefacts and contents

One MSI per architecture, built in CI with the pinned
WiX Toolset 5.0.2 (CI-only `dotnet tool`; package hashes
recorded in `.github/workflows/ci.yml`). WiX is a build
tool only: no Go dependency (`go.mod` unchanged), no
custom-action DLL or script anywhere in the package.
Sources live in `packaging/windows/` (`sealrun.wxs`,
`services.wxs`, `acls.wxs`, `eventlog.wxs`); all services,
ACLs, registry registration and failure actions are
native WiX/MSI tables.

```text
sealrun-<version>-windows-amd64-unsigned.msi
sealrun-<version>-windows-arm64-unsigned.msi
```

Identity: product `Sealrun`, manufacturer `Sealrun`, a
single committed `UpgradeCode`
`{A8B3DF44-CC7B-4B74-92B5-410946E7E1F2}` (generated once
for this issue, asserted by test; never change it),
`ProductCode` per build, `InstallerVersion` 500,
per-machine scope. Installing the wrong architecture
fails in Windows Installer and half-installs nothing.

Installed files are exactly:

| Path | Notes |
|---|---|
| `%ProgramFiles%\Sealrun\sealrun.exe` | agent daemon (`serve`) and CLI; inherited DACL from the install directory |
| `%ProgramFiles%\Sealrun\sealrun-helper.exe` | privileged helper only; protected DACL, agent and Users have no ACE (cannot read or execute it) |
| `%ProgramData%\Sealrun\config.yaml.example`, `policy.yaml.example`, `operator-trust.json.example`, `update-trust.json.example` | shipped examples, refreshed on upgrade (byte-identical to the Linux examples) |
| `%ProgramData%\Sealrun\helper\allowlist.json.example`, `operator-trust.json.example` | helper examples, refreshed on upgrade |
| `%ProgramData%\Sealrun\helper\state\state.json` | seeded helper state (below), only if absent |

No DLLs, scripts, or batch files are installed.
`%ProgramFiles%` and `%ProgramData%` are resolved by
Windows Installer (`ProgramFiles64Folder`,
`CommonAppDataFolder`), never hardcoded.

## Services and accounts

| Setting | `Sealrun` (agent) | `SealrunHelper` (helper) |
|---|---|---|
| Display name | `Sealrun Agent` | `Sealrun Helper` |
| Description | Outbound-only managed agent; never runs as SYSTEM | Minimal privileged helper for operator-authorised sensitive operations |
| Account | `NT SERVICE\Sealrun` (per-service virtual account, no password) | `LocalSystem` |
| Start type | Automatic, delayed start | Automatic, delayed start |
| Binary path | `"%ProgramFiles%\Sealrun\sealrun.exe" serve --config "%ProgramData%\Sealrun\config.yaml"` | `"%ProgramFiles%\Sealrun\sealrun-helper.exe"` (bare, no arguments) |
| Dependencies | none | none |

The agent service SID is deterministic:
`NT SERVICE\Sealrun` resolves to
`S-1-5-80-787705517-2111034572-353041054-934407914-43127423`;
the smoke test resolves the name and asserts that SID, so
a typo'd service name cannot silently grant a different
principal. No local or domain account is created; the
virtual account has no password, nothing to expire or
leak, and no interactive logon.

**The single most important sentence in this design: the
agent service never runs as SYSTEM (ADR 0003).** Only the
helper does (`LocalSystem`, `S-1-5-18`), justified solely
by the sensitive operations of the first sensitive
command — restarting a named service through the SCM
requires SYSTEM/administrator rights, a virtual account
cannot hold them, and running the whole network-facing
agent as SYSTEM to obtain them would put server-driven
parsing code in the most privileged context on the
machine. The helper therefore holds the privilege,
exposes only the typed IPC of the helper issue, verifies
independently, and contains no network client at all.

There is **no agent-to-helper service dependency** (Q5):
if the helper is stopped or crashed, read-only jobs
continue and sensitive jobs fail closed with
`helper_unavailable`. Neither service may start or stop
the other. This diverges deliberately from the merged
Linux packaging, where the agent unit `Requires=` the
helper (see `docs/linux-packaging.md`, *First
configuration* step 6, which states the same divergence
from the other side).

### Required privileges, failure actions, service DACLs

Required privileges are stripped to the pinned minimum:
the agent requires only `SeChangeNotifyPrivilege`; the
helper requires `SeChangeNotifyPrivilege` and
`SeImpersonatePrivilege` (the latter solely to verify the
named-pipe client's identity, never to execute as the
client). Neither service holds `SeDebugPrivilege`,
`SeTcbPrivilege`, `SeLoadDriverPrivilege`,
`SeTakeOwnershipPrivilege`, `SeBackupPrivilege`, or
`SeRestorePrivilege`. The smoke test asserts the
configured lists with `sc.exe qprivs`.

Failure actions: restart the service after 5 s, then
15 s, then 60 s; reset the failure count after 86400 s.
The failure-actions flag is **off**: actions apply only
when the service terminates without reporting
`SERVICE_STOPPED`, so a deliberate fail-closed exit
(exit 3 on invalid config, reported cleanly as
`SERVICE_STOPPED`) stays stopped and visible instead of
restart-looping against a broken configuration, while a
crash (process death with no report) restarts with the
pinned backoff.

Encoding, honestly (amendment H'): the native MSI
tables (`MsiServiceConfig`,
`MsiServiceConfigFailureActions`) were tried first and
are broken in practice — install failed with Error 1939
(failure-action configuration) and an invalid-argument
required-privileges configuration, the documented WIX1149
behaviour. The fallback is the native registry-value
encoding under each service key, which is where the SCM
stores and reads these settings: `DelayedAutostart`
(DWORD 1), `FailureActionsOnNonCrashFailures` (DWORD 0),
`RequiredPrivileges` (REG_MULTI_SZ), and `FailureActions`
(the `SERVICE_FAILURE_ACTIONS` binary: reset period,
string offsets, count, actions offset, then
type/delay pairs). No custom action is involved. The
smoke test reads every setting back (`sc.exe qfailure`,
`sc.exe qprivs`, the `DelayedAutostart` value) and
asserts equality with the pins; a failed read-back
after this encoding is a stop condition, not a silent
re-pin.

Service-object DACLs (read back and asserted by the
smoke test): SYSTEM full, Administrators full, Users
query-only (mask `0x0002008D`:
`SERVICE_QUERY_CONFIG`, `SERVICE_QUERY_STATUS`,
`SERVICE_ENUMERATE_DEPENDENTS`, `SERVICE_INTERROGATE`,
`READ_CONTROL`). A standard user can see the services
exist and whether they run, and can do nothing else: no
start, no stop, no reconfigure, no delete. The agent
identity has no service-control rights over
`SealrunHelper`.

### SCM mode and foreground fallback

Both binaries support SCM service mode with foreground
fallback (amendment F'). When launched by the SCM, each
registers a control handler, reports
`SERVICE_START_PENDING` (checkpoint + wait hint), then
`SERVICE_RUNNING` once startup has succeeded, accepts
`SERVICE_CONTROL_STOP`/`SERVICE_CONTROL_SHUTDOWN` by
reporting `SERVICE_STOP_PENDING`, cancelling its work
context (in-flight work drains inside the 5-second grace
bound; a sensitive operation is never auto-resumed after
a stop), flushing and closing its audit log, and
reporting `SERVICE_STOPPED` with its exit code. When not
launched by the SCM — an administrator running
`sealrun serve` or the bare `sealrun-helper.exe` in a
terminal — both run in the foreground exactly as on
Linux; that foreground path is the documented debugging
path and is how the smoke test's fail-closed start
checks read exit codes. Service mode is detected through
the SCM dispatcher, never assumed from arguments.

## Filesystem layout and ACLs

```text
%ProgramFiles%\Sealrun\
  sealrun.exe
  sealrun-helper.exe
%ProgramData%\Sealrun\
  config.yaml            administrator-owned, agent read-only (provisioned)
  policy.yaml            administrator-owned, agent read-only (provisioned)
  operator-trust.json    agent operator anchors, administrator-owned (provisioned)
  update-trust.json      agent update anchors, administrator-owned (provisioned)
  config.yaml.example    shipped example, refreshed on upgrade
  policy.yaml.example    shipped example, refreshed on upgrade
  operator-trust.json.example  shipped example, refreshed on upgrade
  update-trust.json.example    shipped example, refreshed on upgrade
  revocations-emergency.json   agent emergency revocations, administrator-owned (provisioned, issue #45)
  revocations-emergency.json.example  shipped example, refreshed on upgrade
  trust\                 bootstrap trust anchors, administrator-owned, agent read-only
  state\                 agent state, agent Modify; including:
    identity\  enrolment\          machine identity and enrolment material
    catalogue.json                   signed catalogue (state, not config)
    catalogue-state.json             anti-rollback state
    operator-authorisation-replay.json
    audit.log                        agent audit JSONL (inside state)
  helper\                helper-only tree, SYSTEM + Administrators only
    allowlist.json       helper allowlist (provisioned)
    operator-trust.json  helper's own operator anchor copy (provisioned)
    revocations-operator.json  helper mirrored operator revocation list (provisioned ceremony copy, issue #45)
    revocations-emergency.json helper emergency revocations (provisioned, issue #45)
    allowlist.json.example          shipped example, refreshed on upgrade
    operator-trust.json.example     shipped example, refreshed on upgrade
    revocations-emergency.json.example  shipped example, refreshed on upgrade
    state\               helper replay/nonce state and audit
      state.json         seeded exact bytes only if absent, never overwritten
      audit.log          helper audit JSONL (inside helper state)
  helper-public\         agent-readable helper audit public key (phase 3)
    audit-public-key.pub helper audit-signing public key, published atomically by the helper
```

Principals: `SY` = `S-1-5-18` (LocalSystem), `BA` =
`S-1-5-32-544` (built-in Administrators), `BU` =
`S-1-5-32-545` (built-in Users), agent =
`S-1-5-80-787705517-2111034572-353041054-934407914-43127423`.
Everyone (`S-1-1-0`) and Authenticated Users (`S-1-5-11`)
receive no ACE anywhere. Every MSI-installed object has
owner and group `BA`, a protected DACL (`D:P`, parent
inheritance disabled), and exactly the listed allow ACEs
— no inherited ACEs, no extra ACEs. `(OI)(CI)` are the
object-/container-inherit flags; "this folder only" ACEs
carry no inheritance flags. Files created later inside
`state\` and `helper\state\` inherit those directories'
ACEs, which is precisely the intended access.

| Object | ACEs (allow only; no deny ACEs anywhere) |
|---|---|
| `%ProgramFiles%\Sealrun\` | `SY` Full `(OI)(CI)`; `BA` Full `(OI)(CI)`; `BU` ReadAndExecute `(OI)(CI)`; agent ReadAndExecute `(OI)(CI)` |
| `sealrun.exe` | inherited from the install directory (no explicit DACL) |
| `sealrun-helper.exe` | protected: `SY` Full; `BA` Full; agent and `BU` have no ACE |
| `%ProgramData%\Sealrun\` | `SY` Full `(OI)(CI)`; `BA` Full `(OI)(CI)`; agent traverse-only this folder (mask `0x001000A0`, no inheritance) |
| `config.yaml`, `policy.yaml`, `operator-trust.json`, `update-trust.json`, `revocations-emergency.json` (provisioned) | `SY` Full; `BA` Full; agent `FILE_GENERIC_READ` only (set by the documented `icacls` steps) |
| `helper\revocations-emergency.json`, `helper\revocations-operator.json` (provisioned, issue #45) | `SY` Full; `BA` Full; agent no ACE (set by the documented `icacls` steps) |
| `*.example` at the root | `SY` Full; `BA` Full; agent `FILE_GENERIC_READ`; `BU` no ACE |
| `trust\` and its files | `SY` Full `(OI)(CI)`; `BA` Full `(OI)(CI)`; agent ReadAndExecute `(OI)(CI)` |
| `state\` and below (incl. `catalogue.json`, `audit.log`) | `SY` Full `(OI)(CI)`; `BA` Full `(OI)(CI)`; agent Modify `(OI)(CI)` (mask `0x001301BF`: read, write, execute, delete; not change-permissions, not take-ownership) |
| `helper\`, `helper\state\` and their files (incl. examples, seeded `state.json`, `audit.log`) | `SY` Full `(OI)(CI)`; `BA` Full `(OI)(CI)`; agent and `BU` no ACE at all |
| `helper-public\` and its files (incl. `audit-public-key.pub`) | `SY` Full `(OI)(CI)`; `BA` Full `(OI)(CI)`; agent ReadAndExecute `(OI)(CI)`; `BU` no ACE (the helper runs as LocalSystem, so SYSTEM Full covers its pinned Modify) |

Masks used above: Full `0x001F01FF`, ReadAndExecute
`0x001200A9`, Modify `0x001301BF`, generic read
`0x00120089`, traverse-only `0x001000A0`.

Consequences: a standard user cannot read `config.yaml`,
the identity private key, the audit log, or helper
state, and cannot write anything under
`%ProgramData%\Sealrun`; the agent cannot modify its own
config, policy, operator anchors, or bootstrap trust,
can atomically replace the signed `state\catalogue.json`
(temp-file-plus-rename inside `state\` — the exact
operation catalogue sync performs), cannot read helper
state or the helper binary, and cannot restart the
helper. The helper, as SYSTEM, can read agent state (an
accepted residual of any SYSTEM helper, bounded by its
minimal typed surface); the agent has no reciprocal
access to helper state. Rotated trust bundles written by
later phase-3 work live under `state\trust\` (agent
Modify) because each bundle is signed by the current
role key; bootstrap anchors under `trust\` stay
administrator-owned.

Because the root grants the agent traverse-only with no
inheritance, provisioned files do **not** inherit usable
access: provisioning applies the explicit `icacls` steps
below per file (amendment K'). The standalone CLI under
a standard user therefore offers help and version only;
`run` and `enrol` are administrator or service-account
operations, stated plainly instead of widening ACLs to
preserve them.

## Named pipe

`\\.\pipe\sealrun-helper` is created by the helper with
`FILE_FLAG_FIRST_PIPE_INSTANCE`,
`PIPE_REJECT_REMOTE_CLIENTS`, and a protected DACL
(owner SYSTEM) with exactly three ACEs: SYSTEM full,
Administrators full, and the agent SID with mask exactly
`0x00100183` (`FILE_READ_DATA`, `FILE_WRITE_DATA`,
`FILE_READ_ATTRIBUTES`, `FILE_WRITE_ATTRIBUTES`,
`SYNCHRONIZE`). The client (agent) opens the pipe with
desired access exactly `0x00100183` — both sides share
one pinned constant, unit-tested on both sides (amendment
D'). The mask deliberately excludes bit `0x0004`
(`FILE_CREATE_PIPE_INSTANCE`/`FILE_APPEND_DATA`), so the
agent can talk to the pipe but cannot create a competing
instance to impersonate the helper. No other principal
has any access; remote clients are rejected by the pipe
itself. The helper additionally verifies the client
process token belongs to the agent SID and the process
image is the installed agent binary; the DACL is defence
in depth, not the only check (see
[`docs/privileged-helper.md`](privileged-helper.md)).

## Event Log

Sources `Sealrun` and `SealrunHelper` are registered
under the `Application` log at install and removed at
uninstall (existing entries remain, as Windows intends).
Pinned IDs, reported with insertion strings and **no
message file** (amendment I'): Event Viewer may show the
generic "description cannot be found" wrapper around the
insertion strings — a cosmetic limitation, never a
reason to ship a message DLL.

| Source | ID | Meaning |
|---|---|---|
| Sealrun | 1000 | started |
| Sealrun | 1001 | stopped cleanly |
| Sealrun | 1002 | fail-closed refusal (insertion string: reason code) |
| Sealrun | 1003 | degraded (transport or helper unavailable) |
| Sealrun | 1004 | recovered |
| SealrunHelper | 2000 | started |
| SealrunHelper | 2001 | stopped |
| SealrunHelper | 2002 | refusal (insertion string: startup refusal) |
| SealrunHelper | 2003 | degraded |

Messages carry lifecycle state and reason codes only —
never secrets, parameter values, tokens, or key
material. The audit JSONL inside the state directories
remains the authoritative execution/rejection record;
the Event Log is operator visibility, not a second
audit trail.

## Installation

Silent (the supported path):

```powershell
msiexec /i sealrun-<version>-windows-amd64.msi /qn /norestart /l*v install.log
```

No public MSI property carries a secret, server URL,
token, or trust material; provisioning stays an
administrator action after install, exactly as pinned
since phase 2. There is no graphical wizard: silent
install above is the supported path.

Fresh install creates the directories with the pinned
ACLs (empty `trust\`, `state\`, `helper\`, and
`helper\state\` skeletons), installs binaries and
examples, registers both services **stopped**, registers
the Event Log sources, creates no firewall rule, writes
no config/policy/trust/identity content, and starts
nothing. The one seeded file (amendment B') is
`helper\state\state.json` with exact bytes
`{"version":1,"replay_records":[],"idempotency_records":[]}`
plus a trailing newline, installed by a `Permanent` +
`NeverOverwrite` component: written only if absent,
never overwritten, repaired over, or removed by upgrade
or uninstall — the helper requires a pre-existing state
file fail-closed, so without the seed a fresh helper
could never start. Re-running the same MSI is a repair.

## First configuration (provisioning)

The order matters and is not automated by the MSI.
Until the helper allowlist and anchors are provisioned
the helper exits fail-closed (exit 3, Event Log 2002)
and creates no pipe; the agent refuses to start
fail-closed (exit 3, Event Log 1002) until config and
identity are valid.

1. **Agent configuration.** Copy the examples and edit:

   ```powershell
   Copy-Item "$env:ProgramData\Sealrun\config.yaml.example" "$env:ProgramData\Sealrun\config.yaml"
   Copy-Item "$env:ProgramData\Sealrun\policy.yaml.example" "$env:ProgramData\Sealrun\policy.yaml"
   ```

   In `config.yaml`, set the real server URL and the
   `ca_fingerprint` provisioned out of band (see
   [`docs/configuration.md`](configuration.md)). The
   example policy is `read-only` with no sensitive
   operation allowed; keep it that way until step 5 is
   deliberately intended.

2. **Enrolment.** Enrolment is an administrator act
   performed with the agent binary (see
   [`docs/enrolment.md`](enrolment.md)); the installer
   never enrols. This creates the machine identity under
   `state\identity\` and enrolment material under
   `state\enrolment\`, and yields the `machine_id` the
   helper allowlist needs.

3. **Trust anchors.** Place bootstrap anchors under
   `trust\`, and the operator anchors in **both** copies
   — `%ProgramData%\Sealrun\operator-trust.json` (agent)
   and `%ProgramData%\Sealrun\helper\operator-trust.json`
   (helper's own copy). They are independent files,
   never synchronised by agent, helper, or server. The
   shipped `.example` files contain an all-zero
   placeholder key that demonstrates the format only.

4. **Helper allowlist.** Create `helper\allowlist.json`
   from the example: real `machine_id`, `allowed_operations`
   at most `restart_service`, exact bare service names in
   `allowed_services`. The example's empty list refuses
   every restart — the safe starting point.

5. **Policy for sensitive operations (only if intended).**
   `service.restart` additionally needs the agent policy:
   `mode: operate`, `service.restart` in
   `allowed_commands`, exact names in `sensitive_services`.
   All four walls must hold; see
   [`docs/sensitive-commands.md`](sensitive-commands.md).

6. **Apply the pinned ACLs to the provisioned files**
   (amendment K'; run as administrator, from an elevated
   prompt). Agent-readable files:

   ```powershell
   icacls "$env:ProgramData\Sealrun\config.yaml" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-80-787705517-2111034572-353041054-934407914-43127423:R"
   icacls "$env:ProgramData\Sealrun\config.yaml" /setowner "*S-1-5-32-544"
   icacls "$env:ProgramData\Sealrun\policy.yaml" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-80-787705517-2111034572-353041054-934407914-43127423:R"
   icacls "$env:ProgramData\Sealrun\policy.yaml" /setowner "*S-1-5-32-544"
   icacls "$env:ProgramData\Sealrun\operator-trust.json" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-80-787705517-2111034572-353041054-934407914-43127423:R"
   icacls "$env:ProgramData\Sealrun\operator-trust.json" /setowner "*S-1-5-32-544"
   icacls "$env:ProgramData\Sealrun\update-trust.json" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-80-787705517-2111034572-353041054-934407914-43127423:R"
   icacls "$env:ProgramData\Sealrun\update-trust.json" /setowner "*S-1-5-32-544"
   icacls "$env:ProgramData\Sealrun\revocations-emergency.json" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-80-787705517-2111034572-353041054-934407914-43127423:R"
   icacls "$env:ProgramData\Sealrun\revocations-emergency.json" /setowner "*S-1-5-32-544"
   ```

   Helper-owned files (no agent ACE):

   ```powershell
   icacls "$env:ProgramData\Sealrun\helper\allowlist.json" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F"
   icacls "$env:ProgramData\Sealrun\helper\allowlist.json" /setowner "*S-1-5-32-544"
   icacls "$env:ProgramData\Sealrun\helper\operator-trust.json" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F"
   icacls "$env:ProgramData\Sealrun\helper\operator-trust.json" /setowner "*S-1-5-32-544"
   icacls "$env:ProgramData\Sealrun\helper\revocations-emergency.json" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F"
   icacls "$env:ProgramData\Sealrun\helper\revocations-emergency.json" /setowner "*S-1-5-32-544"
   icacls "$env:ProgramData\Sealrun\helper\revocations-operator.json" /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F"
   icacls "$env:ProgramData\Sealrun\helper\revocations-operator.json" /setowner "*S-1-5-32-544"
   ```

   The smoke test provisions exactly this way and
   asserts the resulting owner and DACL per file.

7. **Start.** Helper first, then agent:

   ```powershell
   Start-Service SealrunHelper
   Start-Service Sealrun
   ```

   There is no dependency forcing this order (see the
   divergence note under *Services and accounts*); it is
   the documented sequence because sensitive work needs
   the helper's pipe, and a helper that fails its
   self-checks should be noticed before agents pile up
   `helper_unavailable` rejections.

### Helper state seeding, stated plainly

The seed is installed by the MSI only when
`helper\state\state.json` is absent. If the file exists
— valid, grown replay/idempotency records, or corrupt —
upgrade, repair, and uninstall preserve it byte for
byte: never overwritten, never repaired over, never
removed. A corrupt state file makes the helper fail
closed at startup (exit 3, Event Log 2002); recovering
from it is a deliberate administrator decision (stop the
service, inspect, replace with a known-good state file
or a fresh seed, restart), never an installer repair.

## Lifecycle semantics

| Operation | Behaviour |
|---|---|
| Fresh install | Directories/ACLs created, binaries + examples installed, helper state seeded only if absent, services registered **stopped**, Event Log sources registered, nothing started |
| Major upgrade | Both services stopped if running and **left stopped** (amendment M'); binaries replaced; examples refreshed; every pinned ACL, service setting, DACL and Event Log source re-asserted (drift — including an ACL loosened by hand — is restored to the pinned DACL, never widened); `config.yaml`, `policy.yaml`, operator anchors, `trust\`, `state\` (incl. catalogue and audit) and `helper\` (incl. the grown `state.json`) preserved byte for byte. Restart helper first, then agent (step 7 above). A failed upgrade rolls back through Windows Installer with state untouched |
| Downgrade | Refused by the MSI with a clear message; the installation is unchanged. Rolling back a bad release is the signed-update mechanism of a later phase or an explicit administrator decision (uninstall, then install the older MSI, accepting fail-closed state-schema refusal, never auto-reset) |
| Repair (`msiexec /i <msi> /f`, or re-run) | Restores binaries, examples, services, ACLs and Event Log sources to the pinned state; never touches config, policy, trust, state, audit, or helper content; never overwrites `helper\state\state.json` |
| Uninstall | Stops and removes both services, binaries, the install directory, and the Event Log sources; removes no firewall rule because none was created; **preserves the entire `%ProgramData%\Sealrun` tree** — config, policy, trust, identity, state, audit, and helper state — so reinstall reuses the machine identity and history, and uninstalling can never wipe audit evidence. Deleting that tree afterwards is an explicit administrator action with stated consequences (re-enrolment required, audit history destroyed, spent-authorisation replay records destroyed). Uninstall never contacts the server and never deregisters the machine |

The signed catalogue's location (`state\catalogue.json`
on both platforms, with the verified one-time migration
from the legacy config location when state has none) is
specified in [`docs/catalogue-sync.md`](catalogue-sync.md);
trust anchors stay in the administrator-owned config
tree on both platforms.

## Signing status (unsigned, honestly)

**Current MSIs are unsigned.** No signing identity has
been provisioned yet — no release workflow, no tag, no
Actions secret (amendment G') — so CI builds unsigned
artefacts and labels them unsigned in artefact names
(`sealrun-<version>-windows-<arch>-unsigned.msi`), CI
output (including an `Authenticode status` read-back per
artefact), this document, and pull requests. An unsigned
artefact must never be described as signed. SmartScreen
or publisher warnings on first install are therefore
expected until signing exists; administrators should
treat the download source, not a publisher name, as the
provenance evidence for these builds. When a signing
identity is provisioned, a follow-up wires Authenticode
signing (SHA-256, RFC 3161 timestamp) of binaries and
MSI with fail-the-release-on-error; verification is
`Get-AuthenticodeSignature <file>` (a signed artefact
reports `Status: Valid` with the expected signer;
current artefacts report `NotSigned`).

## Troubleshooting

- **Service will not start.** Check the Application log
  first: agent `1002` / helper `2002` carry the refusal
  (reason code / startup refusal) as the insertion
  string. The authoritative local records are
  `%ProgramData%\Sealrun\state\audit.log` (agent) and
  `%ProgramData%\Sealrun\helper\state\audit.log`
  (helper). An unprovisioned helper (missing allowlist
  or anchors) and an unconfigured agent (missing/invalid
  `config.yaml` or identity) exit 3 by design and stay
  stopped — fix provisioning, then start helper first,
  then agent. To see the same refusal on a console, run
  the bare binary in an elevated terminal (foreground
  fallback): `sealrun-helper.exe`, or
  `sealrun.exe serve --config ...`.
- **Exit 3 keeps the service stopped.** That is the
  pinned recovery semantics (failure-actions flag off):
  deliberate fail-closed exits do not restart-loop. A
  crash, by contrast, restarts after 5 s / 15 s / 60 s;
  verify with `sc.exe qfailure Sealrun`.
- **Pipe access denied for the agent.** Confirm the
  helper is running, the agent service account is the
  virtual account (not a domain/user account substituted
  at install time), and the live pipe DACL carries the
  agent SID with mask `0x00100183`. A standard user must
  always be denied — that denial is the control working.
- **ACL drift.** Re-run the same MSI as a repair
  (`msiexec /i <msi> /f /qn /norestart`): pinned ACLs are
  re-asserted and provisioning content is untouched.
  Never widen ACLs to make a standard-user CLI command
  work; the restriction is deliberate.
- **Where logs live.** Event Log: Application log,
  providers `Sealrun` / `SealrunHelper` (insertion
  strings only, no message file — the generic wrapper in
  Event Viewer is expected). Audit JSONL:
  `state\audit.log` and `helper\state\audit.log`.
  Installer diagnosis: `msiexec /l*v` logs.

## Proof status (honest limits)

The `windows-smoke` CI job builds amd64 and arm64 MSIs
with pinned WiX 5.0.2 and, on an amd64 Windows runner,
installs the real MSI and asserts in order: silent
install with pinned service names, display names, binary
paths (helper bare), delayed auto-start, read-back
failure actions (5 s/15 s/60 s, reset 86400) and required
privileges, the pinned agent SID, seeded `state.json`
bytes, `.example` files, unsigned status; the full ACL
table as numeric owner/group/protected/ACE sets with no
Everyone/Authenticated Users/Users ACE under
`%ProgramData%\Sealrun` and nothing for agent/Users on
the helper binary; no firewall rule and no listening
socket; a real standard-user probe (read config /
identity / audit / helper state, write anywhere under
`%ProgramData%\Sealrun`, execute the helper binary, open
the pipe, stop or reconfigure a service — each attempted
and denied); fail-closed unprovisioned starts creating
no pipe; provisioned helper-then-agent start with the
live pipe DACL read back equal to the pin and clean SCM
stops; sentinel-preserving major upgrade (marker
`state.json` never re-seeded, loosened ACL re-asserted,
services left stopped); downgrade refusal; repair;
uninstall preserving the whole tree; and reinstall
reusing the preserved identity.

Not proven here: installing the arm64 MSI on arm64
Windows (built in CI, install-refusal only tested on
amd64), and a real `service.restart` end to end on the
packaged binaries under the installed SCM rights. Both
are deferred to the phase-3 production security tests;
until then this packaging work lands with a `Refs`
relationship to its issue, not a closure claim.
