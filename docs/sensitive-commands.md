# Sensitive commands: `service.restart` via the privileged helper

Phase 3, issue #41. This is the first sensitive command and the
only one: `service.restart` restarts one named operating-system
service, and only through the separately privileged
`sealrun-helper` binary (issue #40, see
[`docs/privileged-helper.md`](privileged-helper.md)). The agent
process never restarts a service itself: it contains no D-Bus
client, no SCM binding and no `os/exec` (proven by the agent
purity test, `TestAgentBinaryPurity`). The operator authorisation
format and verifier are issue #39's
([`docs/operator-authorisation.md`](docs/operator-authorisation.md));
this document pins how they compose into one execution path.

**Status, honestly:** the end-to-end mechanism is implemented
and proven against fakes (fake helper, fake D-Bus transport,
fake SCM API) in unit, pipeline and integration tests on both
operating systems. The production backends are real code
(stdlib-only D-Bus wire client on Linux, stdlib syscall SCM
bindings on Windows), and the operating-system grants they need
— the polkit rule (Linux) and the helper service
identity/SCM rights (Windows, the `LocalSystem` helper
service and its service-object DACL) — are installed by the
packaging siblings (both have landed; see
[`docs/linux-packaging.md`](linux-packaging.md) and
[`docs/windows-packaging.md`](windows-packaging.md)). Until a
grant is installed on a machine, an ungranted production
helper fails closed there. Nothing here is production-ready, and restart of a real
service under installed grants is deferred proof (see
*Deferred proof* below). This is not a production release.

## The four cumulative conditions

A sensitive operation executes only when **all four** hold.
Removing any one wall leaves the others; no wall substitutes
for another.

1. **Signed catalogue declaration (catalogue root).** The
   catalogue declares `service.restart` only in its exact
   compiled-in shape: risk `sensitive`, platforms exactly
   `[linux, windows]`, timeout within the registry cap
   (120s declared maximum), and a parameter schema requiring
   exactly `service_name` (string, `min_length` 1 /
   `max_length` 128, no other property, no enum,
   `additional_properties: false`). Any divergence is
   `catalogue_invalid` at acceptance; the jobs pipeline
   re-checks the same predicate for catalogues accepted under
   an older binary and refuses the job (`command_not_in_catalogue`)
   rather than honouring a widened declaration. A catalogue
   cannot create the command, lower its risk, widen its schema
   or extend its timeout.
2. **Local policy veto (machine owner's root).** The agent's
   local policy, loaded fresh per batch, must allow the
   command, be in `operate` mode, and list the exact service
   in `sensitive_services` (below). Policy can only refuse;
   it can never substitute for an operator authorisation.
3. **Operator authorisation (operator root).** A fresh
   DSSE/Ed25519 authorisation embedded in the job, bound to
   this machine, this job, this command, the canonical
   effective-parameter digest, both catalogue versions, a
   maximum 900-second lifetime and a single-use nonce
   (canonical base64 of exactly 32 bytes, `operator_key_id`
   equal to the envelope `keyid`). The job-signing key — the
   most a compromised server can hold — can only *ask*.
4. **Helper's own allowlist and re-verification (helper
   root).** The helper independently re-verifies the
   authorisation from scratch, enforces its **own** allowlist
   file (`allowed_operations` contains `restart_service`,
   exact `allowed_services` contains the name, optional exact
   `catalogue_version`), and applies its own persistent replay
   store. It never loads agent policy and trusts no agent
   verdict. Both exact allowlists must pass; either one
   refusing is sufficient.

## The command and the service-name grammar

```text
command_id:        service.restart
risk:              sensitive
platforms:         linux, windows
parameters:        { "service_name": "<string>" }   // exactly this
catalogue timeout: default 30s, maximum 120s declared,
                   effective dispatch capped at 30s (IPC deadline)
output:            success data exactly
                   {"service_name": "<name>", "action": "restart"}
```

`service_name` matches `^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$`
(1–128 chars, ASCII; first char alphanumeric or `_`), from one
shared definition (`helperipc.ServiceNameValid`) used by the
catalogue schema bounds, the agent pipeline, the policy list
and the helper. The name is the **bare** service name: no
`.service` suffix (the helper appends it on Linux itself, so
`.socket`/`.timer`/every other unit type is unreachable by
construction), no path separator, whitespace, colon, leading
`-`/`.`/`@`, control or non-ASCII character. Template
instances (`name@instance`) are grammar-valid distinct names
judged by exact allowlist membership. The name is never
normalised, lower-cased or trimmed before authorisation
checks: the exact authorised name (committed by the canonical
digest) is the exact name checked against both allowlists and
passed to the helper. Platform lookup may be case-insensitive
inside the operating system; allowlist comparison is exact
byte equality on both platforms, so `spooler` does not match
an allowlisted `Spooler`.

## Local policy

`sensitive_services` is an optional policy field (issue #41):
0–64 exact grammar names, no duplicates, no wildcards, globs,
prefixes or regular expressions. Absent means empty, and
empty means no service may be restarted. Any malformed entry
makes the whole policy `policy_invalid` — a malformed
allowlist fails closed as a broken policy, never a partial
allowlist. Unknown policy fields keep the existing strict
rejection.

```yaml
version: 1
mode: operate
allowed_commands:
  - system.info
  - service.restart
sensitive_services:
  - sshd
  - Spooler
limits:
  max_parallel_jobs: 1
  default_timeout_seconds: 30
  max_timeout_seconds: 300
  max_output_bytes: 1048576
```

Policy is loaded fresh per batch, so removing a service takes
effect on the next poll without a restart. The helper
allowlist is independent and unsynchronised: either refusing
is sufficient.

## Verification pipeline (agent, steps 11a–21)

Inserted into the phase-2 jobs pipeline exactly as pinned by
#39, with this issue's checks at 12 (grammar) and 12b
(`sensitive_services`). First failure wins; later steps do
not run; unauthorised jobs are audited and **never contact
the helper** (dispatch happens only after step 21).

| Step | Check | Failure code |
|---|---|---|
| 11a | Policy loads; command in `allowed_commands` | `policy_missing` / `policy_invalid` / `policy_command_not_allowed` |
| 11b | Sensitive ⇒ policy mode `operate` | `policy_sensitive_not_authorised` |
| 12 | Parameter schema, `service_name` grammar, canonical effective digest | `parameters_invalid` |
| 12b | Exact `service_name` in `sensitive_services` | `policy_sensitive_not_authorised` |
| 13 | Authorisation present (sensitive); forbidden on read-only | `operator_authorisation_missing` / `operator_authorisation_mismatch` (`null` ⇒ `job_invalid` at payload decoding) |
| 14–17 | Envelope/payload strict decoding, known operator anchor, signature, lifetime ≤ 900s | `operator_authorisation_invalid` / `operator_authorisation_unknown_key` / `trust_anchor_revoked` |
| 18 | Binding: machine, job, command, canonical digest, both catalogue versions, window containment, key-id consistency | `operator_authorisation_mismatch` / `operator_authorisation_invalid` |
| 19 | Temporal validity, local clock, 120s skew | `operator_authorisation_expired` |
| 20–21 | `authorisation_id`/`nonce` not reserved; atomic reservation | `operator_authorisation_replayed` / `job_state_invalid` |

`parameters_sha256` throughout is the SHA-256 of the
**canonical effective parameters** (#39 §3), never raw job
bytes: re-serialised parameters with the same effective value
have the same digest and the same authorisation. Expiry is
re-checked at execution start (agent executor) and again by
the helper at dispatch. Resolution order to note: a
read-only-mode job is refused at 11b before parameters or
authorisation parsing; a grammar failure at 12 and a 12b
veto both precede authorisation presence at 13.

## Helper dispatch (IPC, exactly #40)

One request per connection, strict JSON, 16 KiB cap, eleven
fields (`version`, `request_id`, `operation: "restart_service"`,
`parameters: {"service_name": …}`, `job_id`, `machine_id`,
`command_id: "service.restart"`, `catalogue_version`,
`parameters_sha256` (canonical digest), `operator_authorisation`
(the complete envelope, for independent re-verification),
`deadline_at` RFC 3339 UTC). The response is exactly six
fields (`version`, `request_id`, `status`, `reason_code`,
`audit_id`, `completed_at`) — **no `detail` field**; backend
detail never crosses the wire.

`deadline_at` is future at helper acceptance and at most 30s
after it, so the effective dispatch timeout is
`min(catalogue max, policy max, requested-or-policy-default)`
additionally capped at **30 seconds**, whatever the catalogue
declares up to 120s. The agent builds the request only from a
verified sensitive job through `helperclient.NewRequestFromVerified`
(which recomputes the canonical digest from the typed
parameters and requires equality) and sends it exactly once —
never retries automatically, because the helper may have acted.

Resource bounds: at most one `service.restart` executes at a
time per machine regardless of `max_parallel_jobs` (a dedicated
dispatch mutex in the agent, plus the helper's inherently
sequential handling), status polling at 250ms minimum
interval, one agent audit entry per refusal under flood, and
zero helper contact for unauthorised jobs — a flooding
compromised server meets bounded verification work only.

## Platform backends (helper only)

### Linux: systemd over D-Bus (stdlib wire client)

The helper connects to the system bus at
`/run/dbus/system_bus_socket` as the dedicated `sealrun-helper`
user (packaging #42 installs that identity), authenticates
with `AUTH EXTERNAL`, and calls **only**
`org.freedesktop.systemd1.Manager.RestartUnit(unit =
service_name + ".service", mode = "replace")`. No
`StartUnit`/`StopUnit`/`KillUnit`/property writes, no
`systemctl`, no shell, no new dependency — a minimal
standard-library D-Bus wire implementation lives in the
helper package (`dbuswire.go`, `dbus_linux.go`,
`backend_systemd.go`). Read-only calls support the sequence:
`GetUnit` (existence), unit `ActiveState` (prior state for
tests), `GetUnitFileState` (masked detection), and `GetJob`
while polling. Completion waits for the `JobRemoved` signal
for the returned job, with the 250ms polling fallback
interleaved; job results map as `done` → restarted,
`timeout` → state-timeout, `failed`/`canceled`/`dependency`
→ start failure. Restarting an inactive unit starts it —
that is `RestartUnit` semantics and what the operator
authorised by naming the command. Operating-system
authorisation is polkit: **Linux packaging must install a
rule granting the `sealrun-helper` user
`org.freedesktop.systemd1.manage-units` only when the polkit
details show verb `restart`.** Polkit cannot read
`sensitive_services` dynamically: the allowlist is enforced
by the helper before the D-Bus call, and polkit bounds a
compromised helper to restarting units (never starting,
stopping, masking or reconfiguring). That residual is real
and stated here, not hidden. Until the rule exists, the
denial is a typed outcome mapped to `helper_rejected`.

### Windows: SCM (stdlib lazy-DLL bindings)

`advapi32.dll` through `syscall` lazy DLLs only — no `x/sys`,
no `sc.exe`, no PowerShell, no WMI, no force-kill anywhere.
The SCM is opened with `SC_MANAGER_CONNECT` only; the service
is opened by exact key name with `SERVICE_QUERY_STATUS |
SERVICE_START | SERVICE_STOP` only (never
`SERVICE_CHANGE_CONFIG`, `DELETE` or `WRITE_DAC`). **Windows
packaging must grant exactly those rights on allowlisted
services to the helper service identity** (#43). Sequence:
query status; settle any pending state; if running, stop and
wait for `SERVICE_STOPPED`; start with no arguments and wait
for `SERVICE_RUNNING` — polling at 250ms minimum until the
deadline. Already-stopped services are started, mirroring
Linux. A service ignoring stop is a typed state-timeout
outcome; there is no `TerminateProcess` path. Handles are
closed on every path. `StartService` is always called with
no arguments: this command has no parameter beyond the name.

## Failure mapping (complete)

Backend detail is a typed **internal** helper outcome
(`service_not_found`, `service_masked`, `service_state_timeout`,
`service_stop_failed`, `service_start_failed`,
`os_authorisation_denied`, plus prior state), asserted in
helper tests. It maps to closed reason codes and never
crosses IPC or enters the result:

| Situation | Reason code |
|---|---|
| Missing authorisation | `operator_authorisation_missing` |
| Malformed envelope, bad signature, over-long lifetime | `operator_authorisation_invalid` |
| Unknown operator key | `operator_authorisation_unknown_key` |
| Expired / not-yet-valid authorisation | `operator_authorisation_expired` |
| Binding mismatch (incl. digest, catalogue versions, window) | `operator_authorisation_mismatch` |
| Replayed authorisation | `operator_authorisation_replayed` |
| Read-only mode, or service not in `sensitive_services` | `policy_sensitive_not_authorised` |
| Command not in `allowed_commands` | `policy_command_not_allowed` |
| Malformed policy (incl. malformed `sensitive_services`) | `policy_invalid` |
| Bad `service_name` grammar / schema | `parameters_invalid` |
| Helper unreachable, crashed mid-request, silent past deadline | `helper_unavailable` |
| Helper refusal (re-verification, its allowlist, peer) or OS authorisation denial (polkit / SCM access denied) | `helper_rejected` |
| Service not found / masked, stop or start failure | `execution_failed` |
| Deadline expiry in a backend wait | `execution_timeout` |

Transport failures keep phase-2 classification and are never
mapped into these codes. No operating-system text, path,
command line or environment value is copied into any result.

## Crash semantics: exactly-once dispatch

A restart is not naturally idempotent — restarting twice is a
second outage — so the property is exactly-once *dispatch*,
built from three persistent records written before the act
they guard: (1) the agent job record, extended with
`authorisation_id`, at admission; (2) the agent dispatch
intent (`dispatch_intent_at`, fsync) before IPC; (3) the
helper replay record before the backend call. The terminal
outcome is persisted on the agent before result transmission,
in the pinned order: persist terminal → append the single
agent audit entry → queue the signed result → flag the audit.

| Crash window | Outcome |
|---|---|
| Before the agent intent record | Not dispatched. The admission record closes as interrupted on recovery; the authorisation is already burned at the agent, so redelivery is replay-refused and nothing is re-dispatched automatically. |
| After intent, before the helper receives the request | Terminal `outcome_unknown`: failed result, `execution_failed`, audited once, never auto-retried. A still-wanted restart needs a new job and a new authorisation. |
| Helper consumed the authorisation, crash before the backend call | Same `outcome_unknown`; the helper replay record prevents any re-presentation. |
| During the restart | `outcome_unknown`; the service is wherever the operating system left it. This issue invents no status command to report it. |
| Restart completed, crash before the result persisted | `outcome_unknown` on recovery; the restart happened exactly once and is never repeated to "make sure". |
| Result persisted, crash before transmission | Stored result is transmitted; the job is never re-executed. |

`outcome_unknown` is deliberately not a success and not
retryable by the server: it is a terminal failed result using
the existing `execution_failed` code, with the
outcome-unknown nature recorded in the stored result message
only. Audit failure is fail-closed on both sides: if the
agent audit log cannot be written, the job is not dispatched;
if the helper audit log cannot be written, the helper refuses
before the backend call (`helper_rejected`).

## Result and audit

Success is the phase-2 signed result envelope with the
success status and data exactly
`{"service_name": "<name>", "action": "restart"}` — prior /
final state and backend detail do not cross IPC and are not
invented agent-side. Failures carry the mapped closed code
above.

Audit: exactly one agent entry per terminal outcome in the
existing audit schema (version 2, hash-chained; see [`docs/audit-log.md`](audit-log.md)) (`command_id: "service.restart"`,
`parameter_names: ["service_name"]`, `parameters_sha256` the
canonical digest, job signer key id). **The service name
never appears in agent audit or stderr**; the signed result
payload is the one place it is returned, to the server that
asked for it. The helper writes its twenty-two-field entries
(refusal, or intent + outcome, or idempotent retry), which
include `service_name` only after grammar validation. Time
honesty applies on both sides: local clocks, 120-second skew,
900-second maximum authorisation lifetime, expiry re-checked
at execution and at dispatch — and the **persistent replay
records in two independent stores are the principal replay
protection**; expiry is defence in depth.

## Deferred proof (explicitly not claimed)

Restart of a real service under the installed systemd unit
and polkit rule; restart under the installed Windows service
identity and SCM ACLs; and the compromised-server end-to-end
scenarios against the real packaged binaries (including the
stolen-job-key scenarios against the installed agent). Those
belong to "phase3: Linux service packaging (.deb, .rpm,
tarball, systemd, polkit)", "phase3: Windows service
packaging (MSI, services and ACLs)" and "phase3: production
security tests and hardening audit". Until that proof exists,
the pull request for this issue uses `Refs`, never `Closes`.

## Issue #70 addendum: shared allowlist, restart interaction, denylist asymmetry

`service.start` and `service.stop` reuse the exact
`sensitive_services` list above: there is no per-action
service list. Allowlisting a service in local policy
therefore exposes it to `service.restart`, `service.start`
and `service.stop` alike — each still needs its own
catalogue declaration, `allowed_commands` entry and fresh
single-use operator authorisation, and the helper allowlist
must separately list the operation and the exact service.
Administrators must not allowlist a service "for restart
alone" expecting start/stop to stay impossible.

One deliberate interaction with the synchronous restart
path: a `service.restart` job naming a service with a
non-terminal `service_control` operation (a running
start/stop admitted as a long operation) is refused
`operation_conflict` at pipeline step 12, after the
grammar and `sensitive_services` checks and before
authorisation verification or reservation, so its
authorisation is not consumed. The helper additionally
serialises its backend calls per service.

The compiled critical-service denylist (see
[`docs/command-contracts.md`](command-contracts.md)) applies
to `service.start`/`service.stop` only — agent-side at step
12b after the allowlist check, and helper-side at
registration after its allowlist check — and deliberately
does **not** apply to `service.restart` in this issue.
Applying it retroactively to restart is a behaviour change
recorded as a follow-up decision; until that decision is
taken, an administrator who allowlists a denylisted service
in both lists can still restart it (with a fresh operator
authorisation) but cannot start or stop it.

## Issue #71 addendum: identity-bound process termination

`process.terminate` is the second sensitive surface: it
terminates exactly one process instance identified by
(`pid`, `process_name`, `started_at`, and `session_id` when
supplied), re-verified by the agent at admission and by the
privileged helper immediately before each mechanism. The
agent process never sends any mechanism itself; the helper
`terminate_process` operation does, after its own
allowlist (`allowed_processes` exact names plus
`allow_force_terminate`), authorisation, replay and
critical-process re-verification. Force needs three
independent yeses (operator authorisation binding
`force: true`, agent policy `process.allow_force`, helper
`allow_force_terminate`) and escalates once in the normal
sequence after the graceful attempt (bounded
crash-before-persist residual in
[`docs/command-contracts.md`](command-contracts.md)
excepted). Terminating an allowlisted process
owned by another user is possible by design when
`session_id` is omitted; owner identity is never read,
returned or audited. A PID alone never suffices, the
critical-process list (including `svchost.exe` and kernel
threads) cannot be shortened by any configuration, and on
real Linux the start time is currently unverifiable (the
merged tick-rate degradation), so every real Linux
admission refuses `process_identity_mismatch` and nothing
is signalled. Full semantics:
[`docs/command-contracts.md`](command-contracts.md);
installed proof remains with phase 4C.2.
