# Result transmission and audit correlation

> **Status: implemented and unit-tested; acknowledged against a
> conforming server over real mTLS in the full
> enrol→heartbeat→catalogue→job→result flow is proven by the
> reference-server sibling (its negative end-to-end suite is
> still pending); not production.** The `agent/internal/results`
> package builds the signed protocol v1 result payload from each
> terminal job record, queues it durably under
> `<state>/results/`, and transmits it idempotently to
> `POST /v1/jobs/{job_id}/result` over the pinned mTLS client,
> appending `result_transmission` audit entries (see
> [`docs/audit-log.md`](audit-log.md)) that correlate by `job_id`
> with the job's single delivery entry. Referenced security
> context: threat model §1 (the promise), §4.1–§4.2 (compromised
> server, network attacker), §5 (accepted residual powers —
> refusal/saturation), §6 (anti-replay and idempotence), ADR 0002
> (separate trust roots — results are signed with the machine
> identity key, never a catalogue/job/enrolment key).

**A result the server never acknowledges is never lost, and a
result the agent acknowledged is never retransmitted.** The job
record is the source of truth for "a result exists" (it already
pins the record until `result_acked_at` is set — see
[`docs/job-state.md`](job-state.md)); the queue entry is the
source of truth for "these exact bytes are being transmitted".
Acknowledgement is persisted in the record *first*, the queue
entry deleted second, so every crash interleaving reconciles
without retransmission and without depending on the server.

## Which jobs produce a transmitted result

- Every **terminal job record** (`completed`, `rejected`,
  `interrupted`) produces exactly one result payload, transmitted
  until acknowledged — including pipeline rejections after
  acceptance (for example `command_not_in_catalogue`,
  `policy_command_not_allowed`, `parameters_invalid`) and the
  synthesised `interrupted` failure. Telling a compromised
  server "refused, with this reason code" leaks nothing it did
  not already attempt.
- Jobs rejected by job retrieval **before** acceptance
  (`job_invalid`, `job_signature_invalid`, `job_unknown_key`,
  `job_wrong_target`, `job_expired`) produce **no** transmission
  and no job record: there is no trusted `job_id`/target binding
  to answer to, and signing answers to unverified identifiers
  would make the agent a signing oracle. Their delivery audit
  entry is the complete record. This is a security pin, not an
  omission.
- Duplicate delivery of a terminal job never creates a second
  queue entry, never re-signs, and never resets or expedites
  backoff. If the result is already acknowledged, nothing is
  retransmitted.
- A result is built **once**, from the terminal record, at
  enqueue time (terminal record persisted → delivery audit
  appended → payload built, signed and queue entry persisted →
  transmission attempts). It is never rebuilt with fresher
  timestamps, a newer `agent_version`, or re-collected `data`.

## Result payload (exact)

One JSON object, 14 fields, serialised deterministically in this
pinned order (struct order, no maps), strict-decoded by receivers
(`spec/protocol/schemas/result-payload.json`):

| Field | Type | Source |
|---|---|---|
| `protocol_version` | string, exactly `"1"` | protocol v1 constant |
| `job_id` | UUIDv4 | terminal record |
| `machine_id` | UUIDv4 | this machine's identity |
| `command_id` | string | terminal record |
| `catalogue_version` | uint64 | version verified at execution; `0` if rejection preceded catalogue verification |
| `status` | `success` \| `failed` \| `timeout` \| `rejected` | runner envelope |
| `exit_code` | int | runner envelope (`0`/`1`/`3`) |
| `started_at` / `finished_at` | RFC 3339 UTC | runner envelope (interrupted: per job-state synthesis) |
| `stdout` / `stderr` | string | runner envelope, empty for native structured commands |
| `data` | object or `null` | runner envelope |
| `agent_version` | string | runner envelope, as executed — never re-stamped |
| `error` | `null` or `{code, message}` | required, never absent: exactly `null` on success, exactly `{code, message}` otherwise, converted from the stored v0.1 envelope (which omits it on success) at build time |

No parameters, no parameter values, no nonce, no signer fields
inside the payload (the DSSE envelope carries the signature).

## Signing (exact)

- DSSE envelope `{payloadType, payload, signatures: [{keyid, sig}]}`:
  `payloadType` exactly `application/vnd.sealrun.result.v1+json`,
  `payload` and `sig` standard padded base64, exactly one
  signature, no `alg` field.
- PAE exactly as DSSE: `DSSEv1 SP len(payloadType) SP payloadType
  SP len(payload) SP payload` (decimal ASCII lengths); signature
  `ed25519.Sign(machinePrivateKey, PAE)` via stdlib
  `crypto/ed25519`.
- `keyid` is the lowercase hex SHA-256 of the raw 32-byte machine
  public key (the machine fingerprint), so a server can bind the
  signature to the enrolled machine certificate's key.
- Retries resend the **stored envelope bytes verbatim** and never
  re-sign, so the idempotency hash is stable across restarts,
  upgrades and clock changes. Signing is deterministic, but the
  stored bytes — not a rebuild — are authoritative after enqueue.
- `result_sha256` is the lowercase hex SHA-256 of the exact
  payload bytes. The idempotency key is `job_id` +
  `result_sha256`, computed by both sides from the request
  itself; no extra header is sent and it is never a payload
  field (`spec/protocol/examples/result.md`).
- The private key is held only in memory, never logged, never
  written anywhere new. If the identity key is missing or invalid
  at managed-mode startup, startup refuses with
  `identity_missing`/`identity_invalid`, exit 3, before any
  polling: the agent must not execute jobs whose results it
  cannot sign.

## Size caps

| Bound | Value | Behaviour |
|---|---|---|
| Managed-mode serialised `data` | 512 KiB | Effective managed cap is `min(policy max_output_bytes, 512 KiB)`; exceeding it is the outcome `output_too_large`, `status: failed`, exit 1, `data: null`, stored and transmitted as such |
| Result payload (serialised) | 640 KiB | Never signed or queued when exceeded (internal error, below); never truncated to fit |
| DSSE envelope on the wire | 1 MiB | Checked before signing completes and before every POST |
| Response body | 4 KiB | Read with a hard limit; larger is a retryable protocol failure, never buffered unboundedly |
| One queue entry file | 1 MiB + 64 KiB | Enforced on write and on load |

**Managed vs standalone cap.** Standalone `sealrun run` keeps
the pure policy cap (up to 64 MiB) unchanged — the 512 KiB bound
is a managed-mode transport bound, not a policy change. An
operator who sets `max_output_bytes` above 512 KiB must
understand that managed-mode results are still capped at
512 KiB and become `output_too_large` beyond it.

A payload that would exceed 640 KiB cannot occur when the data
cap is enforced; encountering one is an internal error: the
transmitter audits `result_transmission`/`failed`/
`job_state_invalid` (exit 1) once per job per process, does not
sign or queue the payload, does not transmit it, and keeps the
record pending for the operator. (The quarantine marker is
in-memory; a restart re-detects and re-audits the same internal
error. Nothing is truncated.)

## Offline queue

Under the state directory, alongside `jobs/`:

```text
<state>/
  jobs/<job_id>.json       (job records, unchanged)
  results/                 (0700 on Linux)
    <job_id>.json          (one entry per unacknowledged result, 0600)
    .tmp-*                 (in-flight atomic writes)
```

Bounds, all pinned and enforced on enqueue and load: at most
**128** entries; at most **64 MiB** total; one entry at most
1 MiB + 64 KiB. Foreign files, symlinks (Linux `Lstat` rule as in
job state), non-regular files, or entries failing validation are
`job_state_invalid`, fail-closed: transmission and job fetching
pause, nothing is deleted or repaired automatically, and the
operator path below applies. `.tmp-*` leftovers at startup are
deleted after every entry validates (the rename never happened,
so the result was never queued; reconciliation re-enqueues it
from the job record).

Queue record schema — exact fields, strict decoding (no unknown
fields, no duplicate keys, no trailing data), this order on disk:

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | int, exactly `1` | queue format version |
| `job_id` | UUIDv4 | equals the file name stem |
| `machine_id` | UUIDv4 | this machine; mismatch is `job_state_invalid` |
| `command_id` | string | audit correlation without opening the job record |
| `catalogue_version` | uint64 | as in the payload |
| `result_sha256` | 64 lowercase hex | SHA-256 of the payload bytes |
| `envelope` | object | the exact DSSE envelope to POST, verbatim |
| `state` | enum | `queued`, `conflict`, `quarantined` |
| `queued_at` | RFC 3339 UTC | first enqueue |
| `finished_at` | RFC 3339 UTC | job finish time; FIFO sort key |
| `attempts` | int ≥ 0 | completed POST attempts |
| `last_attempt_at` | RFC 3339 UTC or `null` | last POST attempt |
| `next_attempt_at` | RFC 3339 UTC | earliest next attempt (persisted backoff) |
| `last_outcome` | string | `""`, `stored`, `duplicate`, `conflict`, `permanent_refusal`, `auth_failure`, `retryable_failure` |

Load validation: schema version, `job_id`/file-name match,
`machine_id` match, envelope `payloadType` exact, payload
strict-decodes with `protocol_version` exactly `"1"`, payload
`job_id`/`machine_id`/`command_id`/`catalogue_version`/
`finished_at` match the record fields, recomputed
`result_sha256` matches, signature verifies against this
machine's public key, timestamps parse, and
`attempts`/`last_attempt_at`/`last_outcome`/`state` are mutually
consistent. Any violation is `job_state_invalid` fail-closed.
Parameter values are never stored in the queue.

Persistence is the pinned atomic form: temp file in the same
directory, fsync, rename over the target, fsync the directory
where supported. Queue timestamps are second-precision RFC 3339
UTC (audit `ts` keeps RFC 3339Nano).

## Reconciliation (startup, before polling)

After job-state crash recovery and before any fetch, the queue
and the records are made to agree:

| Job record | Queue entry | Action |
|---|---|---|
| terminal, `result_acked_at` null | absent | build payload, sign, enqueue (subject to bounds; if full, leave pending in record) |
| terminal, `result_acked_at` null | present, `queued` | transmit per schedule |
| terminal, `result_acked_at` null | present, `conflict`/`quarantined` | do not transmit; operator intervention only |
| terminal, `result_acked_at` set | present | delete queue entry, transmit nothing (ack was persisted before the crash) |
| terminal, `result_acked_at` set | absent | nothing; record is pruning-eligible per job-state retention |
| absent | present | orphan: `job_state_invalid`, fail-closed, transmit nothing, delete nothing |
| non-terminal | present | impossible by construction: `job_state_invalid`, fail-closed |

Present entries are also cross-checked against their records
(rebuilt payload hash included); a mismatch is
`job_state_invalid` fail-closed. Fail-closed here means
transmission and job fetching pause (heartbeat and catalogue
sync continue), the offending evidence stays on disk, and one
stderr line names `job_state_invalid`. Fix the state by hand
(operator path below), then restart.

Acknowledgement ordering is the mirror of enqueue ordering: on
a stored/duplicate acknowledgement, **first** persist
`result_acked_at` in the job record, **then** append the audit
entry, **then** delete the queue entry (fsync directory). If
persisting `result_acked_at` fails, the entry is kept, no audit
is written, and the acknowledgement bookkeeping retries with
backoff — the next attempt re-POSTs the same bytes and a correct
server answers duplicate-same-hash. The result is unacknowledged
until the persist succeeds.

## Transmission loop, ordering and retry

- One transmitter goroutine, **one POST in flight at a time**,
  FIFO by (`finished_at`, `job_id`). Results are acknowledged in
  FIFO order except that `conflict`/`quarantined` entries are
  skipped (they wait for an operator; they do not block the rest
  forever).
- A retryable failure of the head entry blocks later entries
  until it succeeds or reaches a terminal classification
  (head-of-line blocking is the price of the ordering guarantee,
  bounded by backoff). Heartbeat, catalogue sync and — unless
  the queue is full or fetching is otherwise paused — job
  polling/execution continue while transmission retries.
- Per-attempt timeout **30 s** for the whole POST (connect
  through response body) on the pinned mTLS client. Request:
  `POST /v1/jobs/{job_id}/result`, body exactly the stored
  envelope bytes, `Content-Type: application/json`. No extra
  idempotency header.
- Retry backoff is the shared phase 2 rule, per queue entry:
  nominal delay `min(300 s, 5 s × 2^(n−1))` for the n-th
  consecutive retryable failure (1-based), actual sleep uniform
  in `[nominal/2, nominal]` from `crypto/rand`. A well-formed
  `Retry-After` (plain integer seconds on a 429) replaces the
  computed delay, clamped to the pinned 30..300 s window.
  `attempts`, `last_attempt_at`, `next_attempt_at` and
  `last_outcome` are persisted after every attempt, so a restart
  resumes the schedule; an overdue `next_attempt_at` means
  "attempt promptly", still through the single transmitter.
  Duplicate deliveries, heartbeats and new enqueues never reset
  or expedite the schedule. (Persisted timestamps are
  second-precision, so a persisted delay can appear truncated
  by under a second; the in-process sleep uses the exact
  computed duration.)

**Fetching pause.** The jobs poller has no pause seam, so the
cli supervisor runs it under a child context: when fetching
pauses it cancels that context (an in-flight poll finishes under
its grace), and when the pause lifts it starts the poller again
(whose first poll is immediate). Pauses and resumes:

- queue full (below) — heartbeat, catalogue sync and
  transmission continue; already-accepted jobs finish and their
  results pend in their records;
- authentication failure (below) — transmission and fetching
  pause; the transmitter keeps probing the head entry per its
  backoff schedule, and the first non-authentication HTTP
  response lifts the pause (heartbeat/catalogue loops keep
  their own fail-closed backoff throughout);
- invalid queue state or audit-append failure — transmission and
  fetching pause until restart (see honesty limits).

## Server-response table (exact)

Response bodies are strict JSON, capped at 4 KiB. The
acknowledgement is exactly
`{protocol_version, job_id, result_sha256, status, server_time}`
with `protocol_version` exactly `"1"`, `status` `stored` or
`duplicate`, and `server_time` a valid RFC 3339 UTC timestamp.
All five fields are validated — including that `job_id` and
`result_sha256` echo this attempt's values and that `status`
matches the HTTP code — before anything is acknowledged. A
malformed acknowledgement (missing/extra field, wrong
`protocol_version`, invalid `server_time`, mismatched echo or
status) has acknowledged **nothing**: it is the retryable class.

| Response | Classification | Queue/record action | Audit |
|---|---|---|---|
| `200`, ack echoes `job_id` + `result_sha256`, `status: stored` | stored | persist `result_acked_at`, delete queue entry | `result_transmission`, success |
| `409`, ack echoes same `job_id` + **same** `result_sha256`, `status: duplicate` | duplicate, idempotent success | exactly as stored | `result_transmission`, success |
| `409`, ack names this `job_id` but a **different** `result_sha256` | conflict | mark entry `conflict`, stop retrying it, keep file and record, continue with next entry | `result_transmission`, failed, `job_state_invalid` (alarm) |
| `400` / `404` / `422` | permanent refusal | mark entry `quarantined`, stop retrying it, keep everything, continue with next entry | `result_transmission`, failed, `job_invalid` |
| `401` / `403`, or TLS verification failure | authentication failure, `server_untrusted` | pause transmission and fetching, backoff, probe per schedule; never re-enrol automatically, never fall back to plaintext/system roots | `result_transmission`, failed, `server_untrusted`, once per transition |
| `429`, `5xx`, network error, timeout, oversized/malformed/mismatched response, any other status | retryable (transport/protocol failure, **not** a rejection) | persist attempt + backoff, retry same bytes | none per attempt |

The conflict row is an alarm, not a retry class: the same
`job_id` with a different result hash means the server recorded
a result this agent did not produce for that job (server bug,
restored backup, or attack). Overwriting it by force, deleting
local evidence, or silently accepting it are all forbidden;
operator resolution is below. Permanent refusal likewise keeps
the entry: a `404` may mean the server lost the job, and the
signed local result is the evidence. Authentication failure
never triggers re-enrolment: enrolment is an administrator
action with a single-use token.

## Queue full (`result_queue_full`)

The queue is **full** when enqueueing would exceed 128 entries
or 64 MiB. On the transition into full the agent audits one
`result_transmission` entry (`status: rejected`,
`reason_code: result_queue_full`, `exit_code: 3`; the process
does not exit) naming the refused job, and **stops fetching new
jobs**. Heartbeat and catalogue sync continue, transmission
retries continue, and already-accepted jobs finish normally
with their results pending in their job records. A result is
never dropped for lack of space: pending-in-record results are
enqueued whenever an acknowledgement frees space, and there is
no code path that deletes an unacknowledged entry except
acknowledgement and documented manual operator action — never
eviction.

Fetching resumes only when the queue falls to at most **96
entries and 48 MiB** (hysteresis, so the agent does not flap on
every acknowledgement); the transition back is a stderr
diagnostic, not an audit entry. A later return to full is a new
transition and audits again, once. Because fetching pauses
while full, pending-in-record results are bounded by job
state's in-flight acceptance limit (`max_parallel_jobs + 10`);
a server that never acknowledges achieves a bounded, visible
stop of new work — the accepted refusal-of-service residual —
and cannot make the agent forget results.

## Audit correlation

The audit schema is version 2 (the v0.1 14 fields plus the phase-3
hash chain; see [`docs/audit-log.md`](audit-log.md));
the `event` enum gains exactly `result_transmission` (see
[`docs/audit-log.md`](audit-log.md)). One job's story is its
single delivery entry (`execution`/`rejection`) followed by zero
or more `result_transmission` entries with the same `job_id` and
`command_id`. Exactly the pinned outcomes are audited:

| Outcome | Audited | `status` | `reason_code` | `exit_code` |
|---|---|---|---|---|
| acknowledgement (stored or duplicate-same-hash) | yes, once | `success` | `""` | 0 |
| conflict (409 different hash) | yes, once (alarm) | `failed` | `job_state_invalid` | 1 |
| permanent refusal (400/404/422) | yes, once | `failed` | `job_invalid` | 1 |
| authentication-failure transition | yes, once per transition | `failed` | `server_untrusted` | 3 |
| queue-full transition | yes, once per transition | `rejected` | `result_queue_full` | 3 |
| oversize/internal build error | yes, once per job per process | `failed` | `job_state_invalid` | 1 |
| enqueue | no | — | — | — |
| retryable attempt failure | no | — | — | — |

Field mapping for every `result_transmission` entry:
`schema_version: 2` (chain fields stamped by the writer), `ts` RFC 3339Nano UTC, `job_id` and
`command_id` from the queue entry (queue-full: the refused job),
`catalogue_version` from the payload, `signer_key_id` is the
**machine** key fingerprint (the result signer — distinct from
the catalogue/job signers on delivery entries),
`parameter_names: []` (never null), `parameters_sha256: ""`
(no parameters are involved; the result hash is never
overloaded into this field), `status`/`reason_code`/`exit_code`
per the table, `duration_ms` is the POST attempt duration for
acknowledgement/conflict/refusal entries and `0` for transition
entries, `agent_version` current. No result `data`, no envelope
bytes, no hashes of server-supplied content: the audit log
proves *that* a result was acknowledged; the queue/record prove
*what* it was.

If appending a transmission audit entry fails
(`audit_unavailable`): an acknowledgement already persisted
stands (the agent does not un-acknowledge and does not
retransmit to fix the log), transmission pauses, no new jobs are
fetched, and the failure is reported on stderr. The missing
entry is a documented honesty limit; recovery is a restart
after the audit problem is fixed.

## Retention interaction (job state)

This package is the only writer of `result_acked_at`. A job
record becomes pruning-eligible only under job state's rule
(30 days after finish, past `expires_at` + skew + 7 days, **and**
`result_acked_at` set). An unacknowledged result therefore pins
its record indefinitely (bounded by the queue-full fetching
pause, so the store cannot grow without limit);
`conflict`/`quarantined` entries likewise pin their records
until operator resolution. Pruning never deletes a queue entry.

## Operator handling

All operator actions are manual file operations on the stopped
agent, then a restart. Never edit a queue entry's envelope or
hash fields to "fix" it — that is evidence destruction, and the
loader will (correctly) refuse it.

- **Conflict entry** (`results/<job_id>.json`, `state: "conflict"`,
  one alarm audit entry): inspect the queue entry's
  `result_sha256` and the `result_sha256` the server recorded
  for this `job_id` (the 409 acknowledgement echoed the stored
  hash; nothing containing it is kept in the audit log by
  design). Decide which side is authoritative. If the server's
  copy is wrong and must be replaced, that is a server-side
  operator action outside this protocol (the agent will not
  overwrite a conflict by force); if the local result must be
  discarded, remove the queue entry file by hand **and** accept
  that the job record stays unacknowledged — it will be
  re-enqueued at the next startup. To retire the job entirely,
  remove the queue entry and the job record
  (`jobs/<job_id>.json`) together, understanding that this
  forgets the job (a redelivery inside its validity window
  could then execute again — ordinarily expiry prevents this).
- **Quarantined entry** (`state: "quarantined"`, permanent
  refusal): the server refused the result as malformed, unknown
  (`404` — the server lost the job) or unprocessable. The signed
  local result is the evidence; keep it. If the server-side
  cause is fixed (job restored, server corrected), remove the
  queue entry file by hand and restart — reconciliation
  re-enqueues the still-unacknowledged record and transmission
  retries from `attempts: 0` schedule state in the new entry.
  (The old entry's attempt history is lost with the file; the
  job record and audit log remain.)
- **Invalid queue state** (startup pauses with
  `job_state_invalid` on stderr): inspect `results/` for the
  foreign, symlinked, oversized or unparseable entry named or
  implied by the diagnostic. Remove or repair the offending
  file by hand (a corrupt entry's result is still in its job
  record and will be re-enqueued once the directory validates),
  then restart. Deleting a *valid* entry is safe in the same
  way: the record is the source of truth and the entry is
  rebuilt byte-identically (deterministic signing) at startup.
  Deleting the job record instead forgets the job — see the
  conflict note above.
- **Queue full**: do not delete entries to make room. Restore
  server acknowledgement (or accept the bounded stop); fetching
  resumes by itself at the hysteresis bound. Entries may only
  be removed by the operator actions above, accepting the
  stated consequences.
- **Audit-append pause**: fix the audit log problem (disk,
  permissions, rotation), then restart. Acknowledged results
  whose transmission audit entry is missing stay acknowledged;
  that gap is permanent and detectable by the absence of a
  `result_transmission` entry beside a set `result_acked_at`.

## Honest limits

- **Acknowledgement-then-discard is undetectable.** A server
  that acknowledges and then discards a result has claimed
  durable storage; no agent-side mechanism can prove otherwise
  (threat model §7). Acknowledgement semantics are the server
  operator's responsibility.
- **Audit-append honesty limit.** A failed transmission audit
  append leaves no entry; an ack interrupted by a crash between
  persisting `result_acked_at` and appending its audit entry is
  likewise unrecoverable from local state alone (reconciliation
  correctly deletes the entry and transmits nothing). Delivery
  entries keep job state's flag-based reconstruction; transmission
  entries deliberately do not reconstruct — the log proves
  acknowledgement only when the append completed before the
  crash.
- **Attempt-state persistence failure** (disk error while
  recording an attempt) keeps the schedule in memory; a restart
  resumes the last durable schedule. The envelope bytes and the
  job record are unaffected.
- **Windows:** no ACL claim is made for `results/` (Linux modes
  `0700`/`0600` are pinned and tested on Linux; Windows ACL
  hardening is phase 3 packaging). Results at rest have the
  same confidentiality as the audit log and job records.
- **Throughput is deliberately not a goal:** one POST in flight,
  30 s timeout, backoff to 300 s. A dead result endpoint costs
  one goroutine, bounded disk, and — at the queue bound — new
  work, never results and never an audit flood.

## Package map

`agent/internal/results` (payload build, DSSE signing, queue,
transmission loop, response handling) imports `rejection` only;
the caller (cli) supplies the mTLS poster, signing key, record
source, ack persister, clock/sleeper and audit append. Job
state's extension is exactly `MarkResultAcked` (the only writer
of `result_acked_at`) and `ListUnacknowledged`; the audit
package's extension is the single enum value above.
