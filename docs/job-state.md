# Persistent job state and anti-replay

> **Status: implemented and unit-tested; managed mode executes
> verified jobs, result transmission and the negative
> end-to-end suite are still pending; not production.** The
> `agent/internal/jobstate` package persists one record per
> accepted job, guarantees at-most-once execution per `job_id`
> and per nonce across crashes, restarts, reconnections,
> duplicate batches and pruning, and wires verified jobs from
> job retrieval (`agent/internal/jobs`) through the v0.1 runner
> pipeline in job mode (`runner.RunJob`). It transmits nothing:
> the terminal result is stored in the record for duplicate
> return and for the result-transmission sibling, which is the
> only writer of `result_acked_at`. Referenced security
> context: threat model §1 (the promise), §4.1–§4.2
> (compromised server, network attacker/replay), §5 (accepted
> residual powers), §6 (anti-replay and idempotence — this
> document is its implementation), ADR 0004 (sensitive commands
> refused until phase 3).

**A replayed job never executes twice.** Even holding a captured
valid signed job (or the bounded job-signing key), a compromised
server can at worst trigger catalogue-and-policy-authorised
read-only commands — each exactly once. Expiry is defence in
depth; this persistent state is the principal anti-replay
protection. The store is not encrypted and has no hash chain in
phase 2: the state directory is inside the trust boundary
(threat model §3.5). No Windows ACL claim is made (phase 3
packaging).

## Layout

Under the state directory (`%ProgramData%\Sealrun\state` /
`/var/lib/sealrun`, or the configured/test state dir):

```text
<state>/
  catalogue-state.json     (v0.1 anti-rollback, unchanged)
  audit.log (+ rotations)  (v0.1, unchanged)
  agent.lock/              (single-instance lock, below)
    owner.json             {pid, hostname, started_at, agent_version}
  jobs/                    (0700 on Linux)
    <job_id>.json          (one record per accepted job, 0600)
    .tmp-*                 (in-flight atomic writes only)
  results/                 (result sibling; not created here)
```

File name is exactly `<job_id>.json` (canonical lowercase
UUIDv4). Any other entry in `jobs/` — a foreign file, a
directory, a symlink (never followed; `Lstat` on Linux, reparse
points where detectable on Windows) — is `job_state_invalid`,
fail-closed. `.tmp-*` leftovers are crashed atomic writes (the
rename never happened, so the previous record or its absence is
authoritative): after every record validates at startup they
are deleted and counted on stderr. Deleting one can never
enable replay, because its job was never durably accepted in
that state.

One file per job (not a single store file): each transition is
an atomic rename of one small file, corruption is confined to
one record (which still fails closed, below), pruning is a
single unlink, and the startup scan that rebuilds the index is
bounded by the caps below.

## Bounds (all pinned, all enforced)

- At most **10,000** records; at most **256 MiB** total across
  `jobs/`; one record at most `policy max_output_bytes + 64 KiB`
  and never more than **65 MiB** absolute (size checked from
  `Stat` before the record is read). The record-size bound
  exists because the terminal result (already capped by policy
  `max_output_bytes`) is stored in the record.
- Load above any cap is `job_state_invalid` before work opens.
- Acceptance pauses (deferral, no audit entry) when
  `received + running` reaches `max_parallel_jobs + 10`, so a
  flooding server cannot turn the store into a queue of stale
  work. At a hard cap with nothing prunable, acceptance is
  refused `job_state_invalid` (row 6 below).

## Record schema (exact, 24 fields since issue #72)

One JSON object, strict decoding (`DisallowUnknownFields`,
duplicate keys rejected, no trailing data), fields in this
order when written. The two issue-#41 fields
(`authorisation_id`, `dispatch_intent_at`) and the three
issue-#72 updates retention fields are additive: records
written before them lack them and still load (all decode
as `null`); every field written since carries them:

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | int, exactly `1` | record format version |
| `job_id` | UUIDv4 string | verified job identifier (= file name) |
| `nonce` | string | verified job nonce, verbatim (64 lowercase hex) |
| `job_payload_sha256` | 64 lowercase hex | SHA-256 of exact DSSE payload bytes |
| `command_id` | string | verified `command_id` |
| `machine_id` | UUIDv4 string | target machine (this machine) |
| `signer_key_id` | string | job-signing key id pinned at enrolment (64 lowercase hex) |
| `catalogue_version` | uint64 | catalogue version verified at execution; `0` until then |
| `issued_at` / `expires_at` | RFC 3339 UTC | from the verified job |
| `state` | enum | `received`, `running`, `completed`, `rejected`, `interrupted` |
| `received_at` | RFC 3339 UTC | first durable acceptance |
| `started_at` | RFC 3339 UTC or `null` | entry into `running` |
| `finished_at` | RFC 3339 UTC or `null` | entry into a terminal state |
| `rejection_code` | string | pinned code iff `rejected`, else `""` |
| `result` | object or `null` | exact v0.1 envelope (below) |
| `audit_recorded` | bool | delivery audit entry durably appended |
| `result_acked_at` | RFC 3339 UTC or `null` | written only by the result sibling |
| `authorisation_id` | UUIDv4 or `null` | operator authorisation the job was admitted under (#41 sensitive jobs; `null` for read-only) |
| `dispatch_intent_at` | RFC 3339 UTC or `null` | fsynced dispatch intent written before helper IPC (#41); equals `started_at` when set |
| `effective_parameters` | object or `null` | exact effective parameters, `updates.install` only (#72 retention triple; `null` otherwise) |
| `operator_authorisation` | object or `null` | exact operator authorisation envelope, `updates.install` only (#72) |
| `updates_admission_context` | object or `null` | admission context `{window_ends_at, source, items:[{category, candidate_version, admission}]}`, `updates.install` only (#72) |
| `updated_at` | RFC 3339 UTC | last persisted transition |

The stored `result` is the exact v0.1 envelope (`job_id`,
`status`, `exit_code`, `started_at`, `finished_at`, `stdout`,
`stderr`, `data`, `agent_version`, and `error{code,message}` on
failure/rejection; `error` omitted on success). The result
sibling materialises the protocol v1 payload from it (adding
`machine_id`, `catalogue_version`, `protocol_version` `"1"` and
`command_id`, with `error: null` on success) without changing
this schema. Parameter **values** are never stored — with
one documented exception (issue #72): an `updates.install`
admitting record additionally retains the effective
parameters, the operator authorisation envelope and the
admission context in the three additive fields above, so
crash recovery can reconstruct the identical helper
re-presentation and per-item proof. The retention triple
is present together or absent together, only the
operations executor sets it, and only for
`updates.install`; every other command's record keeps the
no-parameter-values rule. The state directory remains
inside the local trust boundary either way.

Validation on load, every record, before the store opens:
`schema_version == 1`; `job_id` UUIDv4 and equal to the file
name stem; `machine_id` is this machine (another machine's
record means a copied state directory — fail closed, never
adopt); `nonce`/`job_payload_sha256`/`signer_key_id` are 64
lowercase hex; timestamps are canonical RFC 3339 UTC and
consistent (`received_at ≤ updated_at`, started/finished
consistent with state, terminal `result.job_id == job_id`);
`rejection_code` non-empty iff `rejected` and a pinned code;
`result.status` consistent with state (`completed` ⇔
success|failed|timeout, `rejected` ⇔ rejected, `interrupted` ⇔
failed with `execution_failed`), with matching `exit_code` and
error/data shape. Any violation is `job_state_invalid`. There
is no migration path: unknown `schema_version` is corrupt
state, not an invitation to guess.

## State machine

```text
            accept                begin execution
  (none) ──────────► received ──────────────────► running
                        │                            │
                        │ pipeline rejection         ├─► completed
                        │ (catalogue / implemented / │   (success|failed|timeout)
                        │  platform / policy /       │
                        │  parameters / sensitive)   └─► interrupted
                        ▼                                (crash recovery only)
                     rejected
```

Terminal states (`completed`, `rejected`, `interrupted`) have
no exit, ever. There is no resume transition for any job,
sensitive or read-only: at-most-once is the invariant, and the
server may issue a *new* job (new `job_id`, new nonce) if it
still wants the data. `received → rejected` covers every
pre-execution pipeline refusal, including
`policy_sensitive_not_authorised` — a sensitive command never
enters `running`, so `started_at` stays `null` for rejected
jobs. `running → completed` covers success, failed and timeout
(an execution failure executed exactly once; its result is
final). `running → interrupted` happens only in startup
recovery.

Every transition is persisted (temp file, fsync, rename,
directory fsync) **before** the action it authorises:
`received` before any pipeline check, `running` immediately
before `Execute` and only after all checks pass, terminal
before the result is exposed. Failure to persist `received` or
`running` means no execution and a `job_state_invalid` audit
entry; failure to persist the terminal record holds the result
in memory, retries with backoff, refuses new acceptance, never
re-executes, and never exits claiming success. In-memory state
is a cache: after any persistence error the record is reloaded
from disk before further decisions.

## Uniqueness index and duplicate decision table

At startup the store scans `jobs/`, validates every record and
builds `job_id → record` and `nonce → job_id` in memory (no
persisted index file — the scan is the index build, bounded by
the caps). Duplicate nonce across records at load is
`job_state_invalid`. All index mutations happen under one store
mutex; execution happens outside it, after `running` is durable.

For each verified job delivered by job retrieval, exactly one
row applies, evaluated in order under the mutex:

| # | Condition | Decision | Record change |
|---|---|---|---|
| 1 | `job_id` unknown, `nonce` unknown, below caps | accept: persist `received`, run pipeline | new record |
| 2 | `job_id` known, payload identical, terminal | return stored result byte-for-byte; no re-execution | none |
| 3 | `job_id` known, payload identical, `received`/`running` | refuse duplicate; no second execution | none |
| 4 | `job_id` known, payload **different** | refuse; never return stored result | none |
| 5 | `job_id` unknown, `nonce` known under another `job_id` | refuse nonce reuse | **none created** |
| 6 | unknown, at a cap, nothing prunable | refuse acceptance, fail-closed | none |
| 7 | record pruned, job redelivered | job retrieval rejects it first as `job_expired`; it never reaches this table | none |

Mapping onto the jobs package's `Store.Admit` outcomes (exact):
rows 2–3 → `DuplicateKnown`, row 4 → `DuplicateConflict`,
row 5 → `DuplicateConflict` (the closest f outcome; no record
is created, exactly as pinned), row 6 and degraded-store
refusals → the caller audits one `job_state_invalid` entry
(catalogue `0`, signer `""`) and returns `QueueFull` (the batch
stops; the remainder defers to redelivery), acceptance-pause →
`QueueFull` with no audit entry (deferral, not rejection).

Audit accounting: **exactly one audit entry per delivery
attempt**, including duplicates inside one batch (each array
element is one attempt). Rows 2–5 are audited by the poller as
`job_replay` rejections (one per attempt, its merged contract);
their `catalogue_version` is therefore the snapshot version at
redelivery and `signer_key_id` the pinned key id — normally
identical to the record's, and disclosed here because the
store-side row pin (record fields for rows 2–4, `0`/`""` for
row 5) cannot be produced by the poller without editing the
merged jobs package, which is outside this issue's delta.
Parameter names (sorted) and `parameters_sha256` always come
from the delivered parameters, values never. Row 2's result is
returned to the caller from the record; the delivery attempt
is still audited as replay — both are true and neither cancels
the other. With concurrent execution, completion audit entries
are appended at completion time, so audit *line order* across
distinct jobs may differ from delivery order; per-job entry
counts and codes are exact.

## Execution wiring

Per accepted job, in order (`cli` mediates; `jobstate` imports
neither runner nor jobs, `runner` never imports `jobstate`):

1. Decision + persist `received` under the store mutex.
2. Acquire a policy concurrency slot (`max_parallel_jobs`,
   default 1, bounds 1–16). Jobs waiting for a slot remain
   durably `received`; a crash while waiting recovers them as
   `interrupted`, never silently dropped.
3. Run the v0.1 pipeline in job mode (`runner.RunJob`): audit
   already open (fail-closed at startup), trust store, catalogue
   verify+accept with anti-rollback, in-catalogue, implemented,
   platform, policy load+authorise, parameter validation — with
   the verified `job_id` and parameters, and returning the
   envelope plus audit fields instead of appending audit itself.
   Standalone `sealrun run` is byte-for-byte unchanged.
4. Persist `running` immediately before `Execute`, only after
   every check passed (via the runner's `BeforeExecute` hook).
5. Effective timeout is the more restrictive of the verified
   job's effective timeout (catalogue/policy/requested, folded
   by job retrieval; a requested timeout can only shorten) and
   the recomputed `min(catalogue max_timeout_seconds, policy
   max_timeout_seconds)`. It is never lengthened past either
   bound. (This resolves a tension between the two siblings by
   taking the minimum of both pinned values.) Output cap is
   policy `max_output_bytes`. Timeout, failure and oversized
   output are `completed` outcomes, not rejections.
6. Persist the terminal record (result, verified
   `catalogue_version` — `0` if rejection preceded catalogue
   verification — `finished_at`, `rejection_code`), then append
   the delivery audit entry, then persist
   `audit_recorded: true`. Only then is the result exposed.
7. Release the slot.

Catalogue acceptance inside the pipeline advances anti-rollback
state exactly as in v0.1, even if policy or parameters then
refuse the job; job state and catalogue state are independent
stores and neither rolls the other back.

The heartbeat `jobs_available` hint is **not** wired to the
poller trigger in this issue: `transport.Serve` exposes no
jobs-hint callback (only the catalogue hint), and adding one
is a transport change outside this issue's pinned delta. The
poller runs on its schedule with its 5-second floor.

## Crash windows (exact)

Recovery runs to completion before the first heartbeat or poll.
Every `received`/`running` record becomes `interrupted` with a
synthesised result (`failed`, exit 1, `execution_failed`,
message exactly `job interrupted by agent restart; not
re-executed`, `data: null`, empty stdout/stderr, `started_at`
from the record or `received_at`, current `agent_version`),
persisted, then audited once via the flag mechanism, then
flagged. If an interrupted transition cannot be persisted,
managed mode exits 3 `job_state_invalid` and executes nothing.
Recovery is idempotent.

| Window | Durable state at crash | Recovery | Redelivery | Executions |
|---|---|---|---|---|
| W1 before `received` persist completes | no record (maybe `.tmp-*`) | delete `.tmp-*` | row 1: executed normally | 1 |
| W2 after `received`, before `running` | `received` | interrupted + audit once | row 2: interrupted result + `job_replay` | 0 |
| W3 after `running`, during `Execute` | `running` | interrupted + audit once | row 2: interrupted result | ≤1, never resumed |
| W4 after `Execute`, before terminal persist | `running` | as W3; in-memory result lost, never reconstructed by re-executing | row 2: interrupted result | 1 |
| W5 after terminal persist, before audit append | terminal, `audit_recorded: false` | scan finds nothing → append reconstructed entry, set flag | row 2: stored result | 1 |
| W6 after audit append, before flag persist | terminal, `false`, entry exists | scan finds entry → set flag, append nothing | row 2: stored result | 1 |
| W7 after flag persist | terminal, `true` | nothing | row 2: stored result | 1 |

Audit ordering mechanism: terminal persisted with
`audit_recorded: false` → append audit → persist flag. At
startup, before any fetch or new append, recovery scans the
audit log (current file plus rotations, bounded by the policy
rotation config) for each unaudited terminal job: found → set
flag only; not found → append the reconstructed entry, then
set the flag. An unparseable audit line at scan is
`audit_unavailable`, exit 3, fail-closed. `audit_unavailable`
at managed-mode startup (log cannot be opened/checked) refuses
the whole mode, exit 3, before any fetch.

Residual
...[truncated 1109 chars]