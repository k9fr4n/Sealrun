# Job retrieval and signed job envelope verification

> **Status: implemented and unit-tested, not wired into
> production execution, not deployable.** The `agent/internal/jobs`
> package polls `GET /v1/jobs`, verifies signed job envelopes
> through the complete pipeline below, audits rejections, and
> hands verified jobs to a `Store` interface. **Production
> `sealrun serve` still executes nothing from the network**: no
> store is wired (persistent job state is the next sibling), the
> polling loop is not started by `serve`, there is no in-memory
> production store and no flag to enable one. Nothing in this
> repository is deployable — no server implementation exists here
> (the `httptest` mTLS fixtures in tests are test-only).

**A compromised server cannot invent a command.** Even holding
the bounded job-signing key, it can at worst trigger read-only
commands that are compiled into the binary, declared in the
signed catalogue, allowed by local policy, schema-valid,
targeted at this machine and inside a short expiry. The
transport authenticates the channel and authorises nothing;
a perfectly authenticated channel carrying a forged job ends
in rejection. Referenced security context: threat model §1
(the promise), §4.1 (compromised server and its exact limits),
§4.2 (network attacker, replay), §5 (accepted residual powers),
§6 (anti-replay; expiry is defence in depth, persistent state —
the next sibling — is the principal protection); ADR 0001
(manifest), ADR 0002 (separate trust roots; the job-signing key
is its own bounded root), ADR 0004 (sensitive operations are
refused in phase 2). Wire contract:
[`spec/protocol/`](../spec/protocol/README.md) §2, §3, §6–§7,
schemas `jobs-response.json`, `dsse-envelope.json`,
`job-payload.json`, and `vectors/job-vectors.json` (exercised
directly by the jobs tests).

## Retrieval request and schedule (exact)

```text
GET /v1/jobs
Accept: application/json
User-Agent: sealrun/<agent_version>
```

No query string, no request body, no capacity hint: the batch
cap is a local bound the server must respect, not a negotiation.
The request travels over the merged mTLS transport (the
transport client sets the pinned `Accept`/`User-Agent` and its
`X-Request-Id`; nothing else is added by this package).

- **Interval:** `polling.job_poll_interval_seconds` (default
  30, bounds 5..3600) with ±10% uniform jitter.
- **Hint:** a `jobs_available: true` heartbeat response may
  trigger an early poll via the poller's trigger entry point,
  but never more often than once per **5 seconds across all
  triggers** (schedule, hint, startup). The first poll runs
  immediately when the loop starts. (Wiring the heartbeat hint
  into a running poller arrives with the sibling that supplies
  a production store; the trigger/coalescing/floor mechanics
  are implemented and tested here.)
- **Backoff:** the shared transport algorithm, unchanged —
  nominal `min(backoff_max, backoff_initial × 2^(n−1))`
  (defaults 5 s → 300 s), full jitter in `[nominal/2, nominal]`,
  clamped `Retry-After` honoured on 429. The failure counter
  resets on a successfully processed batch, **including an
  empty batch and a batch of rejections**: the server is
  reachable and speaking protocol, and backing off because
  jobs were forged would let a forger delay legitimate jobs.
  Transport failures, store errors and audit-write failures
  back off. The 5-second floor also bounds backoff retries:
  no two poll starts are ever closer than 5 seconds.
- **Deadline:** `polling.request_timeout_seconds` bounds the
  whole request. **Single-flight:** at most one poll at a time;
  triggers coalesce into at most one follow-up, subject to the
  floor. Verification is sequential in received order on one
  goroutine — at most 10 signature verifications per poll, no
  goroutine per job.

## Batch response (exact)

Exactly `protocol_version` (`"1"`), `server_time` (RFC 3339
UTC) and `jobs` (array of 0..10 envelopes). `server_time` is
recorded for skew status only and is **never** used for expiry
decisions — the local clock is the only clock. An empty array
is the normal "no work" success.

More than 10 envelopes, a body over 256 KiB, unknown or
duplicate top-level keys, trailing data, wrong types, a
non-array `jobs`, or a `null` required field reject the
**whole batch** with `job_invalid` and exactly one audit entry
(`job_id: ""`): no job in it is processed, even a valid-looking
prefix. Partial acceptance of a malformed batch is forbidden.

HTTP handling follows the transport classification:

| Case | Outcome |
|---|---|
| 200 + `Content-Type: application/json` (optional `charset=utf-8`) | success; strict batch decoding |
| Complete 200 body over 256 KiB, or wrong content type on 200 | whole-batch `job_invalid`, one audit entry |
| Complete 200 body failing strict batch decoding | whole-batch `job_invalid`, one audit entry |
| 401 / 403 / 429 / 5xx, redirects (never followed), I/O truncation, oversized non-200 | transport failure: backoff (429 honours clamped `Retry-After`), no audit entry |
| Other 4xx, non-identity content encoding | protocol violation: backoff, no audit entry |
| TLS trust failure (`server_untrusted`) | backoff; the transport layer keeps its own audit entry for its attempts — this package adds none |

Each envelope inside a well-framed batch is then independent:
one bad job never blocks its neighbours. Every envelope is
accounted exactly once — admitted to the store, rejected with
one audit entry, or deferred (below).

## Job envelope (exact)

One DSSE envelope, the v0.1 catalogue discipline applied to
jobs:

- `payloadType` exactly `application/vnd.sealrun.job.v1+json`
  (35 bytes). Any other value — catalogue or result types, a
  future `v2`, different case — is `job_invalid`. Domain
  separation is tested in both directions available here:
  catalogue/result payload types are not jobs, and keys from
  those roots do not verify jobs (step 2).
- Exactly one signature, no `alg` field, Ed25519 only.
- `payload` and `sig` canonical standard base64 with padding
  (decode-then-re-encode byte-identical); `sig` decodes to
  exactly 64 bytes; `keyid` matches `^[0-9a-f]{64}$` and is the
  hex SHA-256 of the raw job-signing public key.
- Signature over the DSSE PAE —
  `"DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload`
  — over the exact decoded payload bytes, never re-serialised.
  For this payload type the PAE begins
  `DSSEv1 35 application/vnd.sealrun.job.v1+json `.
- Caps, checked before any signature work on oversized input:
  serialised envelope at most 64 KiB as it appears in the
  batch; decoded payload at most 32 KiB and non-empty.

## Job payload (exact fields)

One strict JSON object; unknown fields, duplicate keys at any
depth, trailing data, `null` required fields, wrong types and
non-integer number forms all reject:

| Field | Type | Rule |
|---|---|---|
| `protocol_version` | string | exactly `"1"` |
| `job_id` | string | UUIDv4, lowercase hyphenated |
| `machine_id` | string | UUIDv4; must equal this machine (step 5) |
| `command_id` | string | `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`, at most 64 chars |
| `parameters` | object | object form only here; schema-checked at step 12, never before signature verification |
| `issued_at` / `expires_at` | string | RFC 3339 UTC ending `Z`; expires after issued, lifetime at most 3600 s (3600 exactly is valid, 3601 is `job_invalid`) |
| `nonce` | string | 64 lowercase hex chars |
| `catalogue_version` | integer | at least 1; minimum catalogue version the job was issued against (step 8) |
| `requested_timeout_seconds` | integer, optional | 1..3600 when present; can only shorten the effective timeout |

There is no `script`, `command`, `shell`, `exec`, `argv`,
`priority`, `run_as`, `signer` (or any other unlisted) field:
any of them, validly signed or not, is `job_invalid` by the
allowlist. Effective timeout:
`min(catalogue max, policy max, requested if present else
policy default_timeout_seconds)`, carried on the verified job.

## Verification pipeline (exact order)

One catalogue snapshot is captured at batch start; policy is
loaded fresh for each batch on first use (an administrator
tightening policy takes effect on the next poll, no restart).
The first failing step determines the reason code; later steps
do not run.

| Step | Check | Failure code |
|---|---|---|
| 0 | Batch strict decoding, cap 10, body cap 256 KiB | `job_invalid` (whole batch, one entry) |
| 1 | Envelope strict decoding, exact `payloadType`, one signature, keyid form, canonical base64, size caps, signature length | `job_invalid` |
| 2 | `keyid` equals the pinned enrolment keyid | `job_unknown_key` |
| 3 | Ed25519 signature over the PAE | `job_signature_invalid` |
| 4 | Payload strict decoding and field rules | `job_invalid` |
| 5 | `machine_id` equals this machine | `job_wrong_target` |
| 6 | Temporal validity (below) | `job_expired` |
| 7 | `job_id`/`nonce` not already seen in this batch | `job_replay` |
| 8 | Snapshot exists; version at least the job minimum (after one triggered sync if below); command declared | `catalogue_missing`, else `command_not_in_catalogue` |
| 9 | Command implemented in the binary registry | `command_not_implemented` |
| 10 | Catalogue platforms include the running GOOS (windows/linux) | `platform_not_supported` |
| 11a | Local policy loads; command allowlisted (allowlist first) | `policy_missing` / `policy_invalid` / `policy_command_not_allowed` |
| 11b | Sensitive command in a non-`operate` mode | `policy_sensitive_not_authorised` |
| 12 | Parameters satisfy the catalogue schema (`catalogue.ValidateParameters`); canonical digest for sensitive commands | `parameters_invalid` |
| 13 | Operator-authorisation presence (phase 3): sensitive absent / read-only present | `operator_authorisation_missing` / `operator_authorisation_mismatch` |
| 14–21 | Operator authorisation verification and reservation (phase 3, see [`docs/operator-authorisation.md`](operator-authorisation.md)) | `operator_authorisation_*` / `trust_anchor_revoked` / `job_state_invalid` |
| 20b | Rate limit with the contract burst (1 for sensitive commands since phase 4B, 5 otherwise), before reservation | `command_rate_limited` |
| 20c | Long-operation redelivery of an admitting job: binding-only verification (no step-19 temporal re-check, no revocation-freshness gate) returns the stored admission outcome with no second reservation, rate token or operation; differing binding refuses | `job_replay` |
| 20d–20f | Long-operation gates before reservation: updates-channel opt-in/capacity, maintenance window and policy ceilings, concurrency slot and family lock | `operation_channel_unavailable` / `job_state_invalid`, `maintenance_window_closed` / `policy_sensitive_not_authorised`, `operation_conflict` |
| 22–24 | Long-operation creation, dispatch intention, helper registration and the admission result envelope | `job_state_invalid`, helper codes |

Ordering rationale: signature before payload semantics (a
tampered job is `job_signature_invalid` even if the tampering
also broke the JSON); unknown key before signature (a
catalogue, CA, identity or operator key signing a job is
`job_unknown_key`, however valid); target and expiry before
catalogue and policy (refusals reveal nothing about local
authorisation state); catalogue before policy before
parameters (the v0.1 runner order, reused, not reimplemented —
catalogue lookup, the command registry, platform matching,
`policy.Authorize`, `catalogue.ValidateParameters` and the
snapshot holder are consumed exactly). Phase 3 (issue #39)
splits step 11 as pinned in
[`docs/operator-authorisation.md`](operator-authorisation.md):
the allowlist check runs first (11a, `policy_command_not_allowed`
even for sensitive commands), then the sensitive-mode check
(11b: sensitive + non-`operate` is
`policy_sensitive_not_authorised`), then parameters (12), then
authorisation presence and verification (13–21). This supersedes
the phase-2 boundary at this step (sensitive refused in both
modes, listed or not); `policy.Authorize` still decides every
read-only case in the runner/standalone path. A policy load
failure rejects every
otherwise-valid job in the batch with the policy code, one
audit entry per job.

**Temporal validity (step 6), exact:** with local `now`, the
job is `job_expired` when `now` is after `expires_at + 120s`,
or when `issued_at` is after `now + 120s` (exactly ±120 s is
still valid). The two cases share the code (the closed code
set stays closed) and are distinguished on stderr only.
`server_time` is never consulted. (The issue's security
considerations paragraph says "60-second skew" once; the
detailed design, pipeline and acceptance criteria pin 120 s —
120 s is implemented, documented and tested, and the slip is
disclosed in the pull request.)

**Catalogue-version minimum (step 8):** if the captured
snapshot version is below the job's `catalogue_version`, one
catalogue sync is triggered (subject to the sync loop's
60-second minimum trigger interval), the holder is
re-captured once, and the check repeats once. Still below is
`command_not_in_catalogue`; no snapshot at all is
`catalogue_missing` (and triggers nothing here). The field
never authorises anything by itself.

**In-batch duplicates (step 7):** the second and subsequent
occurrences of a `job_id`, and likewise of a `nonce` under a
different `job_id`, are `job_replay`; the first occurrence
proceeds on its own merits. Cross-poll and cross-restart
anti-replay is the persistent-state sibling's job, through
the store.

## Verified job and the Store interface (exact)

```go
type VerifiedJob struct {
    JobID, MachineID, CommandID string
    Parameters          json.RawMessage // exact raw object bytes, copied
    IssuedAt, ExpiresAt time.Time
    Nonce               string
    SignerKeyID         string // pinned job-signing keyid
    PayloadSHA256       string // hex SHA-256 of exact payload bytes
    CatalogueVersion    uint64 // snapshot version verified against
    CatalogueVersionMin uint64
    EffectiveTimeout    time.Duration
    ReceivedAt          time.Time
}

type Admission int
const (
    Admitted Admission = iota
    DuplicateKnown
    DuplicateConflict
    QueueFull
)

type Store interface {
    Admit(ctx context.Context, job VerifiedJob) (Admission, error)
}
```

Handling, exact:

- `Admitted`: counted accepted. No audit entry here;
  execution and its audit belong to the execution wiring.
- `DuplicateKnown`: counted duplicate, never re-executed,
  exactly one `job_replay` audit entry per delivery attempt.
- `DuplicateConflict`: `job_replay`, one audit entry; the
  originally admitted job is unaffected.
- `QueueFull`: **deferred, not rejected** — no audit entry,
  the rest of the batch stops in order, and the
  queue-full job plus every unprocessed remainder counts as
  deferred. The server redelivers on a later poll.
- Non-nil `Admit` error: the batch stops, the job (and the
  unprocessed remainder) counts deferred, the reason code
  (or a plain internal-error token) goes to stderr, and the
  poll loop backs off. Not rejected, not audited as rejected.
- A nil `Store` is refused at poller construction, never a
  panic. Production wiring passes no store and therefore
  does not start the loop: there is no in-memory production
  store and no flag to enable one. Pre-admission rejections
  create **no** persistent record and **no** result is ever
  transmitted for them (maintainer Option A) — this package
  has no persistence and no result code at all.

## Acknowledgement and redelivery (exact)

There is no acknowledgement endpoint in phase 2 and none is
called. Fetching, rejecting or admitting a job acknowledges
nothing. The server redelivers a job until it receives a
result (the result sibling) or the job expires server-side:
delivery is at-least-once, and exactly-once execution is an
agent-side property (never execute a known `job_id` twice),
not a transport property. A rejected job redelivered is
re-verified and re-audited each time — bounded by the batch
cap and the 5-second poll floor. The agent never asks the
server to stop, never sends a rejection upstream here, and
never treats redelivery count as an authorisation input.

## Status reporting

In-memory only — no file, no inbound endpoint: last poll
time and outcome, batches processed, and cumulative counters
`jobs_accepted`, `jobs_rejected` by reason code (whole-batch
rejections count once under `job_invalid`),
`jobs_duplicate` (in-batch replays plus store duplicates),
`jobs_deferred`. The heartbeat job counters stay honest
zeroes in production until execution exists (`completed_total`
is always 0 here; the poller's counters can feed
`rejected_total` in tests). Stderr lines carry reason codes
and, for authenticated payloads only, the job identifier —
never parameter values, payload bytes or secrets.

## Audit behaviour (exact)

The JSONL audit schema (version 2 with the phase-3 hash chain; see
[`docs/audit-log.md`](audit-log.md)) — this sibling adds no fields. Exactly one rejection entry per rejected job
(including duplicates), `event: "rejection"`,
`status: "rejected"`, `exit_code: 3`:

| Steps | `job_id` / `command_id` | `signer_key_id` | `parameter_names` / `parameters_sha256` | `catalogue_version` |
|---|---|---|---|---|
| Whole batch | `""` / `""` | `""` | `[]` / `""` | 0 |
| 1–3 (unauthenticated) | `""` / `""` | `""` | `[]` / `""` | 0 |
| 4 (payload rules) | `""` / `""` | pinned keyid | `[]` / `""` | 0 |
| 5–12 + store duplicates | payload values | pinned keyid | sorted names / hex SHA-256 of the raw parameters object | snapshot version once step 8 is reached, else 0 |

Parameter **values** are never logged. Accepted and deferred
jobs produce no entry here; transport failures and protocol
violations produce none either. If an audit write fails for a
rejection, the rejection stands, nothing further is admitted
or processed in that batch, stderr reports
`audit_unavailable`, and the loop backs off. (The audit
package's empty-shape allowlist gains exactly `job_invalid`,
`job_unknown_key` and `job_signature_invalid` for the
unauthenticated rows — the same additive mechanism the
transport and catalogue-sync siblings used; the base fields are
unchanged.)

## Bounds summary (all pinned, all enforced)

Batch at most 10 jobs; body at most 256 KiB; envelope at most
64 KiB; payload at most 32 KiB; poll floor 5 s; one poll at a
time; sequential verification; at most 10 signature
verifications per poll; job lifetime at most 3600 s; skew
allowance 120 s. Policy limits (`max_parallel_jobs` 1..16,
timeouts, `max_output_bytes`) are honoured at their pinned
points: authorisation and effective-timeout computation here,
execution enforcement in the persistent-state sibling.

## What is deferred (not claimed here)

Persistent anti-replay across polls and restarts, execution
through the runner with concurrency/timeout/output
enforcement, result transmission and redelivery-until-result
behaviour, and compromised-server end-to-end scenarios
against the real binary belong to "phase2: persistent job
state and anti-replay", "phase2: result transmission and
audit correlation" and "phase2: reference test server and
negative end-to-end tests". Sensitive operations remain
refused, full stop (phase 3).
