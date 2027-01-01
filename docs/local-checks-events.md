# Declarative local checks and signed outbound events

Checks are the local half of supervision: the signed catalogue
declares checks chosen from nine compiled types, local policy
decides which types may run at all, the agent evaluates them on a
bounded schedule reusing the merged read-only collectors
internally, and state transitions (`opened`, `updated`,
`resolved`) are queued persistently and delivered outbound over
mTLS in machine-signed batches with exact acknowledgement.

What checks will never do: run a script or shell of any kind,
express free-form logic, restart or repair anything, call the
privileged helper, or carry free text. A check observes and
reports; it never acts. There is no remediation, no auto-restart,
no patch installation.

Nothing runs without a deliberate local opt-in: the policy
default for `checks.allowed_types` is empty, so a default machine
evaluates no checks and sends no events whatever catalogue it
receives.

## Enabling checks (administrator sequence)

1. Upgrade agents first (checks require this release), then
   raise local policy per type:

   ```yaml
   version: 2
   mode: read-only
   allowed_commands: []
   data:
     max_sensitivity: operational        # raise to sensitive-data
                                          # only for certificate_expiry
                                          # and antivirus_state
   checks:
     allowed_types: [disk_free_percent, service_state]
   ```

2. Publish a format 2 catalogue whose `checks[]` declares the
   checks (see below). Policy can only subtract: it may allow a
   type the catalogue declares, never add a check, a type, or a
   wider bound.

`allowed_commands` and the command rate budget are not consulted
by checks, and policy `mode` does not gate them: `mode: read-only`
does not disable checks and `mode: operate` grants them nothing.
Checks need no operator authorisation because they execute
nothing.

## Catalogue `checks[]`

A format 2 catalogue may carry one additional top-level field,
`checks`: an array of 0 to 64 entries. Absent means no checks.
Format 1 catalogues declare no checks (the field itself is
rejected there). Validation is strict and whole-catalogue: an
unknown field at any level, an unknown type, a duplicate `id`, an
out-of-bounds value, or a `params` field outside the per-type
schema rejects the entire catalogue as `catalogue_invalid`; the
previously accepted catalogue and its checks remain in force.
Defaults are applied to form the effective definition, whose
canonical hash (params included) is the check's identity for
state purposes.

Each entry:

| Field | Type | Default | Bounds |
|---|---|---|---|
| `id` | string | required | `^[a-z][a-z0-9_-]{0,63}$`, unique |
| `type` | string | required | one of the nine types below |
| `enabled` | boolean | `true` | — |
| `severity` | string | required | `info`, `warning`, `critical` |
| `interval_seconds` | integer | `300` | 60 to 86400 |
| `failure_threshold` | integer | `2` | 1 to 10 consecutive failing evaluations |
| `recovery_threshold` | integer | `1` | 1 to 10 consecutive passing evaluations |
| `params` | object | `{}` | exact per-type schema below |

```json
{
  "id": "disk-system-low",
  "type": "disk_free_percent",
  "enabled": true,
  "severity": "warning",
  "interval_seconds": 300,
  "failure_threshold": 2,
  "recovery_threshold": 1,
  "params": { "volume_id": "0123456789abcdef0123456789abcdef",
              "threshold_basis_points": 1000 }
}
```

### The nine types and their parameters

All percentages are basis points (10000 = 100.00%); no floating
point crosses the catalogue, the state file, or the event. Every
`params` field is optional with the default shown, except where
noted. Unknown fields reject the catalogue.

1. **`disk_free_percent`** (operational) — fails when the free
   share of one volume is below the threshold.
   `volume_id` (required): a stable volume identifier as reported
   by `storage.volumes` (`^[A-Za-z0-9_-]{1,128}$`; the reserved
   value `system` is rejected — there is no shorthand, because
   the collector exposes no system-volume marker and a check must
   never need mount-path data to decide). `threshold_basis_points`
   (default 1000, 50..5000). `clear_basis_points` (default
   `min(10000, threshold+200)`; must exceed the threshold). The
   band between threshold and clear is neither failing nor
   passing. Metrics: `free_basis_points`,
   `threshold_basis_points`.
2. **`service_state`** (operational) — fails when the named
   service is not in the expected state. `service_name`
   (required; the merged bare service-name grammar, including the
   `.service`-suffix exclusion). `expected_state` (default
   `running`; `running` or `stopped`). A service that does not
   exist is failing (`service_not_found`). Metrics: `state_code`,
   `expected_state_code`.
3. **`certificate_expiry`** (sensitive-data) — fails when a
   certificate expires within the warning window or has expired.
   `store` (default `system`; one of the inventory collector's
   identifiers `machine`, `trust`, `system`, `all`).
   `fingerprint_sha256` (optional; exactly 64 lowercase hex —
   when present, only that certificate is judged; when omitted,
   any certificate in the store inside the window fails it).
   `warn_days` (default 30, 1..365). Metrics: `days_remaining`
   (negative when expired, floored at -3650),
   `certificates_in_window`. The agent's own identity certificate
   is excluded by the collector, as in the inventory command.
4. **`security_updates_pending_age`** (operational) — fails when
   a pending update has been pending at least the minimum age.
   `min_age_days` (default 7, 0..90). `category` (default
   `security`; `security`, `critical`, or `all`). Age comes from
   the collector's publication date; unknown age makes the
   evaluation unavailable, never a guessed failure (on Linux the
   collector states no publication dates, so pending updates
   there report unavailable rather than failing). Metrics:
   `oldest_pending_age_days`, `pending_count`.
5. **`reboot_pending_age`** (operational) — fails when a reboot
   has been pending at least the minimum age. `min_age_hours`
   (default 72, 1..720). Pending-since is the agent's first
   observation of the pending flag, reset when it clears; it is
   never backdated. Metrics: `reboot_pending_age_hours` (0 to
   87600), `reboot_pending` (0 or 1).
6. **`memory_used_percent`** (operational) — fails at or above
   the threshold. `threshold_basis_points` (default 9000,
   5000..9900). `clear_basis_points` (default
   `max(0, threshold-500)`; must be below the threshold). Metrics:
   `used_basis_points`, `threshold_basis_points`.
7. **`cpu_used_percent`** (operational) — fails at or above the
   threshold over the sampling window between successive
   evaluations of the check. `threshold_basis_points` (default
   9000, 5000..10000). `clear_basis_points` (default
   `max(0, threshold-1000)`). The first evaluation after start or
   after a definition change only establishes the cumulative
   counter baseline and is unavailable. Metrics:
   `used_basis_points`, `threshold_basis_points`,
   `sample_window_seconds` (actual elapsed window, capped at
   86400).
8. **`antivirus_state`** (sensitive-data) — fails when
   antivirus/EDR protection is disabled or, when required,
   real-time protection is off. `require_realtime` (default
   `true`). Collector `unknown` and `not_applicable` are
   unavailable, never a failure and never a pass; there is no
   "absent" state — no registered product reports `unknown` and
   stays unavailable. Metrics: `protection_state_code`,
   `realtime_state_code`.
9. **`server_contact_age`** (operational) — fails when no
   successful authenticated exchange with the server (a heartbeat
   success is the recorded exchange) has happened for at least
   the maximum age. `max_age_minutes` (default 1440, 60..43200).
   A bare TCP or TLS success does not reset the age. Metrics:
   `contact_age_minutes` (capped at 525600), `max_age_minutes`.

A check is **active** only when it is enabled in the catalogue,
its type is an exact member of policy `checks.allowed_types`, its
data sensitivity does not exceed `data.max_sensitivity`, and the
check-state file is healthy. With the default `operational`
ceiling, `certificate_expiry` and `antivirus_state` stay inactive
until a local administrator raises the ceiling to
`sensitive-data`.

## Evaluation and the state machine

Each active check is evaluated every `interval_seconds` with a
deterministic jitter of at most ±10% derived from a hash of the
machine identity and check `id` (stable across restarts; a fleet
sharing a catalogue does not evaluate in lockstep). The first
evaluation after activation happens within one jittered interval
— never a burst at startup. Scheduling is monotonic; timestamps
in state and events are wall-clock UTC, so a wall-clock jump
fires no burst. At most two evaluations run concurrently and a
check never overlaps itself; an overrun coalesces missed runs
(the next run is scheduled from completion). The per-evaluation
timeout is the lesser of 10 seconds and half the interval; a
collector exceeding it is unavailable, and a panicking collector
is recovered, counted, audited at most once per check per hour,
and treated as unavailable.

Outcomes are **failing**, **passing**, **unavailable**, plus the
percentage checks' hysteresis band, **in-band**. Partial collector
data sufficient to decide decides; insufficient data is
unavailable. Unavailable and in-band evaluations change no
failure/recovery counter. After 10 consecutive unavailable
evaluations of an open check, one `updated` event with
`check_unavailable` is emitted (then no further unavailable
updates until a decided evaluation occurs).

Per check, persisted state moves through `ok`,
`pending_failure`, `open`, and `pending_recovery`. Failing
evaluations count consecutively toward `failure_threshold` (at
1 the first failure opens immediately); passing evaluations reset
a pending failure silently (a problem that never reached the
threshold was never reported). While open, passing evaluations
count toward `recovery_threshold`; reaching it resolves the
check. `occurrence_count` counts failing evaluations in the
current streak. While open, an `updated` event is emitted at
most once per 6 hours per check, and only when the severity or
summary code changed, a metric crossed its per-type reporting
bucket, or the 6-hour reminder elapsed with the check still
failing.

Catalogue and policy changes reconcile against persisted state:
unchanged definitions continue untouched (a version bump alone
never re-alerts); a severity-only change on an open check emits
`updated` with the new severity and keeps counters; any other
definition change resolves an open check with `check_redefined`
and starts fresh; a removed check resolves with `check_removed`;
a catalogue-disabled check resolves with `check_disabled`. When
policy itself vetoes emission (type removed, sensitivity ceiling
lowered), no event is sent and the suppression is audited
instead — local veto wins over telling the server, and the
server-side alert then needs manual closure. Re-adding a removed
check starts from `ok` with no memory of the earlier alert.

## Events

Each event is a JSON object with exactly fifteen fields:
`protocol_version` (`"1"`), `machine_id`, `event_id` (UUIDv4,
assigned at the transition and never changed across retries),
`check_id`, `check_type`, `state` (`opened`, `updated`, or
`resolved`), `severity`, `observed_at`, `first_seen_at`,
`last_seen_at` (for `resolved`, the last failing evaluation),
`occurrence_count` (wire value saturating at 1000000),
`catalogue_version`, `summary_code`, `metrics` (at most 8 integer
entries with the per-type keys above), and `target_id`.

`summary_code` is exactly one of `threshold_crossed`,
`service_not_running`, `service_not_stopped`, `service_not_found`,
`certificate_expiring`, `certificate_expired`,
`updates_pending_too_long`, `reboot_pending_too_long`,
`antivirus_disabled`, `server_contact_lost`, `recovered`,
`check_removed`, `check_disabled`, `check_redefined`,
`check_unavailable`, `still_failing`.

`target_id` is null for checks without a specific target and
otherwise an opaque 64-hex HMAC-SHA256 over the check type and
target identifier, keyed by a random 32-byte salt generated once
and stored only in the check-state file. The server can correlate
events about the same target on the same machine; it cannot
reverse the identifier. Nothing else exists in the event: no free
text, path, identity, service name, certificate subject, log
text, URL, or command line. The check `id` is the only catalogue
string that can reach the wire.

## Delivery: `POST /v1/events`

Delivery is outbound only, over the existing mTLS transport; the
DSSE signature authenticates the payload and neither substitutes
for the other. The body is a DSSE envelope with exactly one
signature, `payloadType` exactly
`application/vnd.sealrun.event.v1+json`, signed with the machine
identity key (Ed25519, PAE encoding). The signed payload has
exactly five fields: `protocol_version`, `machine_id`, `batch_id`
(fresh per attempt), `sent_at`, and `events` (1 to 50). Batches
cap at 50 events and 262144 bytes of envelope; events go oldest
first, one batch in flight, and an `opened` is never reordered
after its `resolved`.

Acknowledgement is HTTP 200 with a strict JSON body of at most
65536 bytes and exactly six fields: `protocol_version`,
`machine_id`, `batch_id`, and three arrays partitioning the
batch — `accepted_event_ids`, `duplicate_event_ids`, and
`rejected` (`{event_id, reason_code}` with reason exactly
`event_invalid`). Every sent id appears exactly once; no unknown
id appears. Accepted and duplicate events are removed. Rejected
`event_invalid` events are removed, counted, and audited once per
batch (retrying them would poison the queue). A malformed
acknowledgement — wrong batch, missing or duplicated or unknown
ids, oversized body, non-200 status, wrong content type —
removes nothing: the whole batch stays queued and retries under
the existing transport backoff (5s doubling to 300s with full
jitter; a `Retry-After` header is honoured clamped to 30..300s).
A 404 is never delivery, and there is no unsigned or embedded
fallback.

Idempotence is by `event_id`: the server deduplicates on it, and
the same id with a different payload hash is `event_invalid`.
The agent never mutates a queued event.

### Server opt-in

Checks evaluate locally regardless of server support, and events
accumulate in the bounded queue. Nothing is sent until the
server opts in through the optional `events_v1` boolean in the
heartbeat response (absent or false means no opt-in). Only after
opt-in does the heartbeat announce `checks.v1` and `events.v1`
and delivery proceed; before opt-in the heartbeat request is
byte-identical to the shape an old server accepts. If a server
that opted in stops signalling support, delivery pauses and
queueing resumes, audited once per transition. An old server that
never opts in receives nothing and breaks nothing.

### Reconnection

The last successful heartbeat time is persisted in check state
(written at most once per minute; the persisted value may lag
reality by under a minute, absorbed by the 60-minute floor). On
reconnection the order is mTLS, heartbeat, catalogue sync, then
event delivery. A `server_contact_age` check that opened while
disconnected has `first_seen_at` set to the threshold-crossing
time (last success plus `max_age_minutes`); its queued `opened`
is delivered before the `resolved` the restored contact produces,
so the server learns contact was lost, for how long, and that it
recovered — never a silent gap. A machine that boots after being
off behaves the same from its persisted timestamp; a machine with
no recorded contact yet does not open the check until it has had
one successful exchange and then lost it for the full age.

## Queue and persistent state

Two files live in the agent state directory, written atomically
(temp file, fsync, rename, directory fsync), mode 0600:
`checks-state.json` (schema 1, at most 1 MiB: per-check state,
target salt, last-contact timestamp) and `events-queue.json`
(schema 1, at most 16 MiB, at most 1000 events; entries carry the
event, its payload hash, enqueue time, and attempt count). The
state file stores no target identifiers — no service names,
volume identifiers, certificate fingerprints, or paths — only
definition hashes, target hashes, counters, timestamps, and
codes. A leaked state file reveals check identifiers, types,
severities, and timing, and nothing that names a target.

Queue coalescence at enqueue time supersedes an unsent `updated`
with a newer `updated` for the same check; `opened` and
`resolved` are never coalesced, reordered, or dropped by
coalescence. When the queue is full, the oldest `updated` events
are dropped first (counted); if it is still full of
`opened`/`resolved` events, the new transition is held as an
undelivered-transition marker in check state, `event_queue_full`
is recorded in status and audited at most once per hour, and
evaluation never blocks. When space frees, markers enqueue in
transition order before newer events. The honest limit: a
disconnection long enough to generate more than 1000 uncoalesced
transitions cannot guarantee delivery of every transition —
current state always is reported, because a later `updated` or
`resolved` plus the reminder rule re-reports open checks after
reconnection.

Corruption fails closed, asymmetrically by file, and neither
file is ever automatically reset, repaired, or deleted:

- `checks-state.json` unreadable, unparseable, wrong schema,
  oversized, or inconsistent: **all checks are disabled**, one
  audit entry (`state_corrupt`), status shows checks disabled,
  and the rest of the agent keeps working. Recovery is a local
  administrator action: inspect the file, remove or repair it,
  and restart the agent.
- `events-queue.json` corrupt by the same tests: delivery stops,
  checks keep evaluating and transitioning, new events are held
  as markers, and status/audit record `event_queue_full` with the
  corruption distinguished (`queue_corrupt`). When an
  administrator removes or repairs the file and the agent
  restarts, markers re-enqueue; transitions whose only durable
  record was the corrupt queue file are lost — the documentation
  says so plainly.

## Audit and status

Audit entries use the existing schema with the `check_lifecycle`
event value: jobless entries whose `command_id` is the check id
(empty for aggregates) and whose first `parameter_names` token
is the kind (`opened`, `resolved`, `active_set_changed`,
`queue_full`, `state_corrupt`, `queue_corrupt`,
`batch_delivered`, `batch_rejected`, `ack_malformed`, `opt_in`,
`opt_out`, `collector_panic`); later tokens carry summary codes
and counts only. No audit entry contains a target identifier or
a metric value, and there is no entry per evaluation or per
reminder. Status counters (active/open checks, evaluations by
outcome, events queued/delivered/coalesced/dropped/rejected,
queue-full transitions, queue events/bytes, opt-in, disabled and
corrupt flags) are in-memory engine status with no per-target
counter.

Deferred proof, settled in phase 4C: checks against real
installed services, volumes, certificate stores, and antivirus
products; multi-day disconnection and reconnection against a real
server implementing the opt-in; fleet-scale jitter behaviour.
