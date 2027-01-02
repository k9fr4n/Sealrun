# Long operations (phase 4B contract, issue #69)

This document pins the long-operation contract landed in phase
4B.1: the operation state machine, persistent operation state,
admission semantics, the outbound operation-updates channel,
policy version 3, maintenance windows, concurrency and family
locks, crash recovery, and the helper operation-registration
framework. The business commands consume it verbatim:
`service.start`, `service.stop`, `system.reboot` and
`system.reboot_cancel` compiled in 4B.2 (issue #70),
`process.terminate` in 4B.3 (issue #71), `updates.install`
in 4B.4 (issue #72); no future business entry remains.

The security sentence, proven by the tests named in the README
production-status table: a long operation is admitted exactly
once, under catalogue, local policy, maintenance window,
concurrency limits and a single-use operator authorisation
bound to the exact effective parameters; its intention is
persisted before any privileged dispatch; its outcome is
reported over a signed outbound channel or honestly recorded as
`outcome_unknown`; and a compromised server can neither widen,
replay, duplicate, silently cancel nor force re-execution of an
operation.

## Model

An operation is created only by admission of a long command
(registry `operation_family` non-null). `operation_id` is an
agent-generated UUIDv4, never supplied by the server, never
derived from `job_id`, never reused. Families are exactly
`service_control`, `system_reboot`, `process_terminate`,
`updates_install`. States are exactly `admitted`, `scheduled`,
`running`, `cancelling`, `succeeded`, `failed`, `cancelled`,
`outcome_unknown`; the last four are terminal and absorbing.
Legal transitions are enumerated in the implementation
(`agent/internal/operations`); anything else is refused and
never persisted. Two transitions complete the table where the
pinned admission-refusal and recovery rules require them from
`admitted` (`admitted -> failed`, `admitted ->
outcome_unknown`); the reboot boot-proof passes through
`running`/`verifying_boot` because the table has no direct
`scheduled -> succeeded` edge.

Progress is `{phase, percent, updated_at}`: `phase` is a
closed per-family value (`terminal` iff terminal), `percent`
is null or an integer 0..100, non-decreasing, never returning
to null after a value. Family ceilings from `execute_at`:
`service_control` 300s, `process_terminate` 180s,
`updates_install` 12h, `system_reboot` execute_at + 1800s
proof window. Exceeding a ceiling never re-executes: `failed`
only on helper proof of non-effect, otherwise
`outcome_unknown`.

## Persistent state and queue

`operations-state.json` (schema 1) sits in the agent state
directory: at most 64 operations and 4 MiB, atomic
temp-file/fsync/rename/directory-fsync writes, exact record
fields (digests and lock hashes only — raw service/process
names are never stored agent-side). The dispatch intention is
fsynced before any helper contact. Terminal records are
purged after 30 days only once their terminal update has been
acknowledged; a non-terminal or unacknowledged-terminal record
is never purged. Corruption (any defect) is fail-closed:
admissions refuse `job_state_invalid`, the file is left
untouched for administrator repair, and nothing is silently
reset. An absent file is an empty store.

`operations-updates.json` (schema 1) holds at most 256 queued
updates and 4 MiB under the same discipline. Entries store
their update verbatim; `batch_id`/`sent_at` are assigned and
fsynced **before** first transmission, so a retransmitted
batch is byte-identical. Only progress updates coalesce (an
unsent, unassigned progress update is superseded by a newer
one; sequences simply skip). State-transition updates are
never coalesced: one that cannot fit while the queue is full
is held in an in-memory pending map and retried, in sequence
order, whenever space frees (progress behind a pending
transition is dropped and counted instead). A terminal update
that cannot fit is held as a derived marker on the operation
record (terminal && last_acked < terminal seq) and retried
whenever space frees, so terminal updates are never dropped.
On restart the pending map is rebuilt for one gap only: the
latest-state snapshot at the latest sequence is reconstructed
when that sequence is neither acknowledged nor queued; a
multi-transition sequence during a full queue may still leave
a sequence gap the server can reject (rejected handling then
applies, and the terminal marker still carries the outcome).

## Admission (steps 20c–24)

Steps 0–19 and the rate limit (20b) are unchanged. The 20b
rate token **is consumed** by a fresh job that passes it,
before steps 20d–20f run (pinned order: rate limiting precedes
reservation); steps 20d–20f themselves consume no authorisation
and no rate token beyond that. For a long command:

- **20c redelivery.** After envelope/signature/target/expiry,
  catalogue, policy, parameter-digest and binding verification
  — and before replay check, rate limit and reservation — a
  job whose `job_id` matches a stored operation with identical
  command, digest, catalogue version and `authorisation_id`
  returns the stored admission result through the idempotent
  result queue: no second authorisation, rate token, helper
  contact or operation. Verification here is binding-only
  (envelope, anchor, signature, payload, exact binding, static
  job-window containment); step-19 temporal validity and the
  revocation-freshness gate are **not** re-applied, because no
  authorisation is consumed. Any differing binding field is
  `job_replay`. Every fresh job keeps full temporal validity.
- **20d channel.** Without server opt-in
  (`operations_v1: true`), or when the reserve rule cannot
  accept the admission plus a terminal update, refuse
  `operation_channel_unavailable` before consumption; corrupt
  operation state refuses `job_state_invalid`.
- **20e window/ceilings.** `system.reboot` computes
  `execute_at = now + delay_seconds` (absent = 0, non-integer =
  `parameters_invalid`); delay over
  `reboot.max_delay_seconds` is `policy_sensitive_not_authorised`;
  execute_at outside every maintenance window (or
  `updates.install` starting outside one) is
  `maintenance_window_closed` (`operations.CompletionAllowed`
  provides the start-inside-plus-120-minutes predicate,
  enforced at admission-start level here; completion
  enforcement inside a running installation is consumed by
  the updates issue, 4B.4). Other families need no window.
- **20f concurrency/locks.** A full `operations.max_concurrent`
  slot count (admitted+scheduled+running) or a held family
  lock (service per name, reboot/updates singletons,
  process per full identity tuple — PID, `started_at`,
  `process_name` and `session_id` when supplied, hashed)
  refuses `operation_conflict`. There is no implicit
  admission queue. For `process.terminate` (4B.3, issue
  #71) an identity pre-check (step 20g) runs after this gate
  and before reservation: lock and channel refusals always
  beat identity refusals, and identity refusals consume no
  authorisation.
- **20g identity pre-check (4B.3).** Only
  `process.terminate`: the agent re-reads the process
  identity natively and proves the target disjoint from
  the agent and its ancestors, refusing
  `process_identity_mismatch` or
  `policy_sensitive_not_authorised` (no authorisation
  consumed, no helper contact). See
  [docs/command-contracts.md](command-contracts.md).
- **21–24.** Reserve the authorisation atomically, create and
  fsync the operation, audit `operation_admitted`, persist
  `dispatch_intent_at`, register with the helper, persist
  `helper_registered_at`, and persist the admission job result
  carrying the six-field envelope `{schema_version,
  operation_id, family, state, execute_at, cancellable}`
  (`cancellable` iff `system_reboot` in `scheduled`). Helper
  refusal ends the operation `failed` and the admission result
  reports that failure instead of a live envelope; ambiguous
  registration ends `outcome_unknown` with the envelope naming
  that state. Standalone (`run`) invocation of a long command
  refuses `operation_channel_unavailable`: long commands are
  managed-mode only.

Crash windows follow the pinned table: after reservation but
before the operation record, the authorisation is burnt, no
operation exists, and recovery closes the job
`outcome_unknown`/`execution_failed` with no effect; after the
intention, recovery queries the helper only where a
presentation exists in memory, otherwise `outcome_unknown`;
the action is never re-emitted to find out.

## Updates channel and heartbeat

Delivery is `POST /v1/operations`: one DSSE envelope signed
with the machine identity key, `payloadType`
`application/vnd.sealrun.operation-update.v1+json`, at most 20
updates and 256 KiB serialised per batch, strict
acknowledgement partitioning every sent update (see
`spec/protocol/README.md` §8a). Rejected updates are removed
permanently (a rejected terminal also advances the record so
purge cannot block forever) and counted; malformed
acknowledgements and non-200 statuses retain the batch under
backoff; `404` pauses delivery until opt-in is re-signalled.

Opt-in is the optional boolean heartbeat-response field
`operations_v1` (mirror of `events_v1`): present-and-true is
opt-in, absent/false is none, any other type rejects the whole
response. After opt-in the heartbeat announces the
`operations.v1` capability and carries exactly
`operations: {active, unacked_terminal}` bounded counters — no
identifiers or detail. Before opt-in neither appears, so an
old server sees a byte-identical heartbeat shape. The server
must never send `operations_v1` to a pre-4B.1 agent. Capability
and opt-in authorise nothing.

Honest limits, stated plainly:

- **Capability never authorises.** Catalogue, policy, window,
  lock and operator-authorisation gates apply exactly as
  pinned with or without opt-in.
- **An unreported operation is never started.** A long
  disconnection fills the 256-update queue and then blocks new
  admissions by design (`operation_channel_unavailable`)
  rather than losing outcomes.
- **`outcome_unknown` is terminal and never retried.** No
  automatic re-emission exists anywhere in recovery.
- **Windows boot identity is unavailable in 4B.1.** The boot-id
  hash hook returns "" off Linux (4B.2 pins the Windows
  source), so on Windows the reboot boot-proof can never fire:
  a scheduled reboot whose window passes without a helper
  proof ends `outcome_unknown` past the proof window.
- **Post-restart presentations do not exist.** Raw parameters
  and the authorisation envelope are deliberately not stored
  agent-side, so after a restart registration cannot be
  resumed: a no-intention operation ends
  `failed`/`operator_authorisation_expired`, a scheduled reboot
  is decided by the boot-identity proof alone, and
  running/cancelling operations without helper proof end
  `outcome_unknown`.
- **Downgrade warning.** An agent below 4B.1 does not read
  operation state. Drain operations to terminal (or cancel a
  scheduled reboot) before downgrading; deploy policy v3 only
  after upgrading agents.
- **Corrupt state repair is a local administrator action.**
  Stop the agent, inspect/repair or remove the corrupt
  operations file deliberately, and restart; the server can
  never instruct a reset. Transitions whose only record was a
  corrupt queue file may be unreportable.
- **Local cancellation outside the protocol remains possible**
  (operating-system tooling, helper record removal by the
  administrator). There is no generic `operation.cancel`
  command; only `system.reboot_cancel` (4B.2) cancels, only
  from `scheduled`.

## Recovery per family

In-process, the executor's poll loop applies the same
boot-identity proof continuously to presentation-less and
awaiting-return reboot operations, and sweeps every
non-terminal operation past its family ceiling: a terminal
helper proof is adopted, anything else (still running,
unreachable) ends `outcome_unknown` — a still-running helper
record is never proof of non-effect, so sweeps never choose
`failed`. At startup, before new admissions, every non-terminal
operation is reconciled (never re-emitted): no-intention →
`failed`/`operator_authorisation_expired`; scheduled future →
remains scheduled; scheduled reboot past `execute_at` → boot
hash changed = `succeeded`, unchanged inside 1800s =
`running`/`awaiting_return`, unchanged past = `outcome_unknown`
unless a helper proof (where a presentation exists) converts
it; running/cancelling with intention → helper proof adopted
where present, else `outcome_unknown`. Terminal transitions
and cancellations from recovery are audited.

## Helper framework

Six new typed operations (`start_service`, `stop_service`,
`schedule_reboot`, `cancel_reboot`, `terminate_process`,
`install_updates`) join `restart_service` and byte-identical
`apply_update` for a total enum of exactly eight. Requests gain
`operation_id` and `execute_at` (required for the six, forbidden
for the legacy two) and the schedule-reboot-only
`window_confirmed`; responses gain `operation_state`, `phase`,
`percent`. The helper keeps its own `operations-state.json`
(schema 1, ≤64 records/4 MiB, 30-day terminal retention
separate from the 3600s replay store) beside `state.json`,
re-verifies every authorisation independently (including the
canonical digest recomputed from typed parameters), enforces
its own family locks and a 4-operation concurrency cap, and
recognises re-presentations by `operation_id` lookup before
any expiry check (binding-only verification, no re-execution).
`cancel_reboot` presents no authorisation, is not separately
allowlist-gated, and only ever cancels a recorded scheduled
reboot over the authenticated agent peer. In 4B.1 no
production backend exists for the six: first registrations
fail closed `helper_rejected` after full verification with no
record created; the framework is proven against a test-only
fake backend that ships in no binary. See
[`docs/privileged-helper.md`](privileged-helper.md).

### 4B.3 consumption (issue #71)

`terminate_process` now has a production backend: identity
re-read immediately before each mechanism, one graceful
attempt at registration (reported `running`/`signalling`,
polling into `waiting_exit` on the next presentation),
per-presentation polling, one forced escalation in the
normal sequence after the pinned 20-second graceful wait
(5-second forced
wait), Windows `graceful_unavailable` when no top-level
window exists and force is not authorised, and
PID-reuse-during-wait as earned graceful
success. The backend is invoked once per presentation and
never blocks (the 20s/5s waits are measured from dispatch
timestamps and evaluated at each ≥5s-cadence
re-presentation, so escalation and exit proof land at the
first presentation after expiry); dispatch state is in
memory by `operation_id`, and losing it after a persisted
dispatch intention terminalises `outcome_unknown` without
re-signalling. The one bounded residual: a crash after the
graceful call but before `running`/`signalling` is
persisted leaves the record `admitted`/`queued` with an
empty map, so a re-presentation inside the bounded 30s
registration window may send one further graceful signal
to the same verified instance, while one past the window
ends `outcome_unknown` without signalling. Persisted
dispatch intentions never re-fire after map loss (they end
`outcome_unknown`); the admitted-record 30s registration
window carries the same bounded residual as the graceful
path, now including the immediate
unavailable-to-force path — one further forced invocation
against the same re-verified instance is possible only in
that narrow crash-before-persist window. Terminal details are
`terminated_graceful`,
`terminated_forced`, `already_exited`, `identity_mismatch`,
`refused_critical`, `graceful_unavailable`,
`timeout_still_running`, `outcome_unknown`, carried in the
merged `{result, reason_code, detail}` outcome object (no
IPC result object, no `force_used` field; invocation counts
are asserted at the backend seam in tests). Recovery is the
merged table unchanged: no-intent ends
`failed`/`operator_authorisation_expired`, intent without
proof ends `outcome_unknown`, and a process merely absent
at recovery is never proof of success. Real Linux
`started_at` is always unverifiable today (no pure-stdlib
tick-rate query; the merged `process.list` degradation), so
every real Linux admission refuses
`process_identity_mismatch` and nothing is signalled;
installed proof is deferred to 4C.2. The family lock is the
full identity tuple (see 20f above).

### 4B.2 consumption (issue #70)

`start_service`, `stop_service` and `schedule_reboot` now
have production backends (shared service-control
orchestration over platform drivers; presentation-driven
reboot initiation at `execute_at` after the agent's window
confirmation — the helper has no autonomous timer, and the
due-check text above already describes that flow accurately).
`install_updates` compiled in 4B.4 (issue #72): a
production dispatcher without an updates backend still
refuses it exactly like the missing-backend path
(`helper_rejected`, audited, no record), while the
production backend drives it asynchronously (see
[docs/commands/updates-install.md](commands/updates-install.md));
`terminate_process` compiled in 4B.3
(issue #71, above). Responses gain one
additive field, `detail` (string token or null, always
present; the operation response has ten fields, plus the
additive terminal `result` field on terminal
`install_updates` responses since issue #72),
carrying the per-command detail enumeration into the terminal
outcome `{result, reason_code, detail}`. Service-control
details are `already_running`, `already_stopped`, `started`,
`stopped`, `service_not_found`, `service_masked`,
`service_disabled`, `service_start_failed`,
`service_stop_failed`, `os_authorisation_denied`,
`service_state_timeout`; reboot details are `rebooted`,
`cancelled`, `window_closed`, `os_authorisation_denied`,
`initiation_failed`, `reboot_not_proven`. Boot-proof
terminal outcomes carry their details agent-side (`rebooted`
on proof, `reboot_not_proven` with `execution_timeout` past
the proof window), and `system.reboot_cancel` gives
`operation_not_found` / `operation_not_cancellable` their
first command surface. Installed-system proof of the
backends is deferred to 4C.2.

## Audit

Three agent events follow the `check_lifecycle` precedent:
`operation_admitted` (success, empty reason),
`operation_terminal` (succeeded = success/empty; failed and
outcome_unknown = failed + the outcome's closed-57 code), and
`operation_cancelled` (success, empty reason, carrying the
cancelling job's facts). All three: `exit_code`/`duration_ms`
0, empty signer, no legacy-chain entries, parameter names and
digest only — never values. Refusals audit exactly once like
existing pipeline rejections. Six new reason codes close the
registry at 57 (`operation_conflict`,
`operation_channel_unavailable`, `maintenance_window_closed`
have producers in 4B.1; `operation_not_found` and
`operation_not_cancellable` are produced by the 4B.1 operations
mapping layer (the `system.reboot_cancel` command surface
arrives in 4B.2); `process_identity_mismatch` by 4B.3).
Counts-only delivery aggregates use one jobless aggregate form
of `operation_terminal` (empty job/command, catalogue 0,
failed/`operation_channel_unavailable`, kind + count/reason
tokens, no identifiers) — the only empty-job operation shape
either validator accepts — throttled to once per hour per
kind (`rejected_updates`, `undelivered_terminals`,
`update_dropped`); a failed aggregate write is logged and
never breaks delivery, while admissions remain fail-closed on
audit as before.
