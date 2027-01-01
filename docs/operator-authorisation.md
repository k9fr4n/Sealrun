# Operator authorisation (phase 3, issue #39)

Status: specification and agent-side verification implemented and
tested in issue #39. **Production `sealrun serve` still executes no
sensitive command.** No sensitive command is implemented in this
issue, no privileged helper exists yet, and production wiring supplies
no sensitive next stage: a sensitive job in production is refused
before dispatch (in practice at pipeline step 9, because the production
registry implements no sensitive command; with a test registry it
verifies, reserves, and is handed to the test fake only). Sensitive
execution arrives with the sibling issues named under *Deferred* below.

This document pins the authorisation object and its verification so the
helper and the first sensitive command can consume a frozen contract.
The wire-level summary is in `spec/protocol/README.md` §7 (phase-3
subsection); schemas are `spec/protocol/schemas/operator-authorisation-envelope.json`
and `operator-authorisation-payload.json`; conformance vectors are
`spec/protocol/vectors/operator-authorisation-vectors.json`.

The security sentence: a compromised server cannot obtain a sensitive
operation, because it cannot mint, widen, retarget, extend or replay an
operator authorisation, and the agent refuses sensitive work without
one even when the job signature, catalogue and policy all say yes.

## 1. Envelope (exact)

```json
{
  "payloadType": "application/vnd.sealrun.operator-authorisation.v1+json",
  "payload": "<canonical standard base64 of the payload bytes>",
  "signatures": [
    { "keyid": "<64 lowercase hex>", "sig": "<canonical base64 of 64 bytes>" }
  ]
}
```

- Exactly these three keys, exactly one signature, no `alg` field and
  no algorithm negotiation: Ed25519 only, the same DSSE discipline as
  catalogue, job and result envelopes.
- `payloadType` is exactly
  `application/vnd.sealrun.operator-authorisation.v1+json` (54 bytes).
  Any other value — the catalogue, job or result types, a future `v2`,
  different case — is `operator_authorisation_invalid`. Domain
  separation by `payloadType` stops a signed catalogue/job/result being
  replayed as an authorisation (and vice versa); tested both ways that
  are reachable.
- `payload` and `sig` are canonical standard base64 with padding
  (decode-then-re-encode must reproduce the input byte for byte).
  `sig` decodes to exactly 64 bytes. `keyid` matches `^[0-9a-f]{64}$`
  and is the lowercase hex SHA-256 of the raw 32-byte operator public
  key, the same derivation as every other Sealrun root.
- Signature: Ed25519 over the DSSE pre-authentication encoding
  `"DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload`
  (decimal ASCII lengths, exact decoded payload bytes, never
  re-serialised). A known-answer test pins the PAE for this
  `payloadType` (`DSSEv1 54 application/vnd.sealrun.operator-authorisation.v1+json …`).
- Size caps, checked before any signature work: serialised envelope as
  it appears in the job payload ≤ 8192 bytes; decoded payload ≤ 4096
  bytes and non-empty. Exceeding either is
  `operator_authorisation_invalid`. The phase-2 job/batch caps are
  unchanged.

## 2. Payload (exact fields)

One strict JSON object, exactly these eleven fields, all required, no
others (unknown fields, duplicate keys, trailing data, `null` required
fields, wrong types and non-integer number forms are
`operator_authorisation_invalid`):

| Field | Type | Rule |
|---|---|---|
| `protocol_version` | string | exactly `"1"` |
| `authorisation_id` | string | UUIDv4 lowercase hyphenated; single-use replay key |
| `machine_id` | string | UUIDv4; must equal this machine's enrolled `machine_id` |
| `job_id` | string | UUIDv4; must equal the carrying job's `job_id` |
| `command_id` | string | catalogue command-ID grammar, ≤ 64 chars; must equal the job's `command_id` |
| `parameters_sha256` | string | 64 lowercase hex; SHA-256 of canonical effective parameters (§3) |
| `catalogue_version` | integer | ≥ 1; exact equality with the job's `catalogue_version` **and** with the catalogue snapshot version verified against (never a minimum) |
| `issued_at` | string | RFC 3339 UTC ending `Z` |
| `expires_at` | string | RFC 3339 UTC ending `Z`; lifetime ≤ 900 s (§4) |
| `nonce` | string | canonical standard base64 with padding, exactly 32 random bytes; single-use replay key |
| `operator_key_id` | string | 64 lowercase hex; must equal the envelope `keyid` |

There is no `operator_name`, `reason`, `ticket`, `scope`, `commands`,
`machines`, `valid_for`, `reusable` or `max_uses` field. An
authorisation names exactly one job on exactly one machine with exactly
one command and one parameter digest.

## 3. Canonical effective parameters and digests (exact)

Effective parameters are the job parameters after catalogue schema
validation. The phase-2 catalogue schema subset declares **no default
values** (a `default` property key is rejected at catalogue
validation), so the effective set is exactly the validated parameter
object as presented: an omitted optional property stays absent, and
every present property — including an optional one the operator did
not include in the digest — is bound. There is no default-application
step that could diverge between operator, agent and helper.

Canonical serialisation (pinned JSON subset):

- object keys sorted lexicographically by Unicode code point (UTF-8
  byte order, which coincides);
- no whitespace anywhere; arrays in declared order;
- strings as UTF-8 JSON with escapes only for quote, backslash and
  control characters (`\b`, `\f`, `\n`, `\r`, `\t`, otherwise `\u00xx`
  with lowercase hex); all other bytes, including non-ASCII, raw;
- booleans and `null` as literals;
- integers in decimal, no leading zeros, no negative zero (`-0`
  canonicalises to `0`);
- **non-integer numbers are forbidden** in sensitive-command
  parameters (fraction/exponent forms have no canonical form here):
  a catalogue schema admitting one for a sensitive command (a
  `number`-typed property) is rejected at catalogue validation as
  `catalogue_invalid`, and a non-integer value reaching the pipeline
  is `parameters_invalid` at step 12, before any authorisation check.

`parameters_sha256` is the lowercase hex SHA-256 of those canonical
bytes. Two digest definitions now coexist and must not be compared
across the boundary:

- **Sensitive jobs:** canonical effective-parameter digest (this
  section). The audit entry, the authorisation payload and (later)
  the helper request all record this same digest. Once the catalogue
  risk is known (pipeline step 8 onward) a sensitive job's audit
  `parameters_sha256` is this digest whenever the presented parameters
  canonicalise; it equals the authorisation digest exactly when the
  parameters are schema-valid, which is the only case binding compares.
- **Read-only jobs:** unchanged phase-2 definition — hex SHA-256 of the
  raw parameters object bytes as presented.

Parameter values are never logged, never written to stderr and never
included in an error message. Only sorted parameter names and the
digest appear.

Known answers (computed independently of the implementation, pinned in
`agent/internal/operatorauth/canonical_test.go`):
`{"b":2,"a":1}` → `{"a":1,"b":2}` (digest `43258cff…92777`);
`{"n":-0}` → `{"n":0}`; `{"name":"svc"}` (absent optionals) stays
`{"name":"svc"}`; string escapes and Unicode key order are pinned
there too.

## 4. Validity window (exact)

- `expires_at` after `issued_at`; lifetime ≤ 900 s (901 invalid,
  900 valid, however valid the signature).
- Containment in the job window: `issued_at` not earlier than the
  job's `issued_at` − 120 s, and `expires_at` not later than the job's
  `expires_at`. A containment violation is
  `operator_authorisation_mismatch`.
- Temporal validity against the **local clock only**, 120 s skew both
  directions, only here: expired when `now` is after
  `expires_at` + 120 s, and likewise (same code, stderr distinguishes)
  when `issued_at` is after `now` + 120 s. Exactly ±120 s is valid.
  `server_time` is never used, so a lying server cannot extend an
  authorisation. A machine with a badly wrong clock refuses legitimate
  authorisations rather than accepting stale ones.
- Expiry is defence in depth. The principal single-use protection is
  the persistent replay store (§7); expiry does not prevent replay
  inside the window.

## 5. Carriage and heartbeat capability (exact)

- The job payload gains one optional field, `operator_authorisation`,
  carrying the envelope object. Every other job field, rule and cap is
  unchanged. This is additive protocol v1: no version bump, no new
  endpoint. A phase-2 agent strict-rejects the unknown field as
  `job_invalid` and executes nothing (the intended fleet-upgrade
  behaviour); a phase-3 agent receiving read-only jobs without the
  field behaves exactly as phase 2.
- Presence: sensitive without the field →
  `operator_authorisation_missing`; read-only with the field present →
  `operator_authorisation_mismatch` (never silently ignored); `null`
  value → `job_invalid` (step 4, never absence).
- The job signature covers the whole payload including the embedded
  envelope, so a server cannot strip, swap or graft an authorisation
  without invalidating the job signature; the authorisation signature
  independently binds the job. Both must verify, under separate roots.
- Heartbeat capability `operator-authorisation.v1` is advertised only
  when at least one non-revoked operator anchor is provisioned **and**
  local policy mode is `operate`. Otherwise it is omitted. It is a
  hint for a well-behaved server, never an authorisation input; its
  absence changes no verification step.

## 6. Operator trust anchors (exact)

Local trust store file: `<config>/operator-trust.json` (Linux
`/etc/sealrun/operator-trust.json`, Windows
`%ProgramData%\Sealrun\operator-trust.json`), beside `policy.yaml` and
the catalogue trust directory:

```json
{"anchors":[
  {"role":"operator","key_id":"<64 hex>","public_key":"<canonical base64, 32 bytes>",
   "provisioned_at":"2026-12-01T00:00:00Z","revoked":false}
]}
```

- Each record contains exactly `role`, `key_id`, `public_key`,
  `provisioned_at`, `revoked`, plus the optional issue #44
  window fields `not_before`, `not_after`, `status`
  (`active`/`retiring`) and `retire_after` (absent means the
  merged active/no-window semantics; `retiring` requires
  `retire_after`, `active` forbids it). A revoked, not yet
  valid, past-`not_after`, or retiring-past-`retire_after`
  anchor authorises nothing. `role` is exactly `operator`, distinct
  from catalogue, job-signing, CA and identity roles; no key serves two
  roles. The loader recomputes `key_id` from `public_key` and rejects
  the whole store (`trust_store_invalid`, flagged invalid, nothing
  resolves) if a stored `key_id` disagrees, a role differs, a record is
  malformed, or key ids duplicate. On Linux a group/world-writable
  store file is also rejected.
- Provisioning is local and administrative only (administrator writes
  the file out of band, the same posture as the server CA
  fingerprint). No endpoint, job field, catalogue field, heartbeat
  field or enrolment message can create, replace or delete an anchor,
  signed or unsigned — including inside a correctly signed catalogue:
  the catalogue root cannot mint operator trust. Tests prove a job or
  catalogue carrying anchor-like extra fields is rejected and the
  anchor count never changes.
- Multiple anchors may coexist (rotation overlap later). No priority
  order, no fallback: an authorisation verifies against the anchor its
  `keyid` names, or not at all. A `keyid` naming no operator anchor —
  including a catalogue, job-signing, CA or identity key — is
  `operator_authorisation_unknown_key`, however valid the signature.
  A revoked anchor is `trust_anchor_revoked`, checked **before**
  signature verification. The agent never writes this file.
- Permissions the packaging siblings must install (pinned now, installed
  by them, not here): readable by the agent, writable only by root
  (Linux) or Administrators/SYSTEM (Windows), never writable by the
  agent user. Until packaging lands, administrators stage the file with
  those permissions by hand; Windows ACLs are not claimed by this
  issue. The helper keeps its own administrator-owned copy; the two
  copies are provisioned by the administrator, never synchronised by
  agent or server.
- Absent file (or no operator anchor): not an error — read-only runs,
  no capability, sensitive refused `…_missing` (absent envelope) or
  `…_unknown_key` (presented). Malformed file: fail-closed for
  sensitive (`…_unknown_key` for presented authorisations, since no
  anchor resolves), reported on stderr (`trust_store_invalid`) and
  honestly in status (zero trusted anchors); read-only continues.
- Reload: managed `sealrun serve` reloads the anchor store fresh once
  per job batch (like policy), so locally provisioning an anchor or
  setting `revoked: true` takes effect on the next batch without a
  restart; a malformed reload fails that batch's sensitive work closed
  as above. The heartbeat capability decision also reads the store
  fresh. (The standalone `run` pipeline does not consult operator
  anchors at all: it executes no sensitive command in any mode.)

## 7. Persistent replay store (exact)

One JSON file in the existing state directory
(`<state>/operator-authorisation-replay.json`; Linux
`/var/lib/sealrun/…`, Windows `%ProgramData%\Sealrun\state\…`):

```json
{"records":[
  {"authorisation_id":"…","nonce":"…","job_id":"…","operator_key_id":"…",
   "expires_at":"…","reserved_at":"…","outcome_stage":"reserved"}
]}
```

- Each record contains exactly the seven fields above. `outcome_stage`
  is `reserved` for every record this issue writes (the field lets a
  later sibling distinguish reserved from completed without weakening
  single-use: once reserved, an authorisation is never usable again,
  whatever the stage). Records are indexed by `authorisation_id` and
  by `nonce`; a hit on either index is a replay — same id with a
  different nonce, and same nonce under a different id, both replay.
- Reservation (pipeline step 21) is serialised in-process and the
  write — temporary file in the same directory, fsync, rename, fsync
  directory where supported, mode 0600 — completes **before** any
  dispatch. A crash after reservation burns the authorisation; the
  operator issues a new job with a new authorisation. Burning is the
  safe failure; reuse is not.
- Retention: a record is kept until at least `expires_at` + 120 s +
  3600 s. Pruning removes only records past that bound (at exactly the
  bound a record is kept), only during a successful store write, never
  as a side effect of a failed verification.
- Corruption (unreadable, malformed, truncated, schema-invalid,
  duplicate indexes) is fail-closed: every sensitive job is refused
  `job_state_invalid` at steps 20–21 (the existing anti-replay state
  code), the file is never automatically reset, repaired or deleted,
  read-only operation continues, and startup/`serve` stderr reports
  `job_state_invalid`. Manual recovery is an administrator decision:
  deleting the store would resurrect every authorisation still inside
  its window, so recovery must wait out all outstanding authorisation
  windows (≤ 900 s lifetime + skew/grace) before any deletion.
- Job-level anti-replay (phase 2) is unchanged and independent: a
  redelivered job is a job replay; a fresh job carrying a consumed
  authorisation is an authorisation replay. Both walls stand.

## 8. Verification pipeline (exact order, as implemented)

Phase-2 steps 0–10 are unchanged (batch, envelope, job key, job
signature, payload — now admitting the one additive field — target,
job expiry, in-batch duplicates, catalogue, implementation, platform).
The extension, in `agent/internal/jobs` (steps 11a–13) and
`agent/internal/operatorauth` (steps 14–21):

| Step | Check | Failure code |
|---|---|---|
| 11a | Local policy loads; command in `allowed_commands` (allowlist first) | `policy_missing` / `policy_invalid` / `policy_command_not_allowed` |
| 11b | Sensitive risk and policy mode not `operate` | `policy_sensitive_not_authorised` |
| 12 | Parameters satisfy catalogue schema; canonical digest computed (sensitive) | `parameters_invalid` |
| 13 | Presence: sensitive present / read-only absent | `operator_authorisation_missing` / `operator_authorisation_mismatch` |
| 14 | Envelope strict decoding, exact `payloadType`, one signature, keyid form, canonical base64, caps (8192/4096), sig length | `operator_authorisation_invalid` |
| 15 | `keyid` names a provisioned operator anchor; not revoked | `operator_authorisation_unknown_key` / `trust_anchor_revoked` |
| 16 | Ed25519 signature over the PAE | `operator_authorisation_invalid` |
| 17 | Payload strict decoding and field rules incl. lifetime ≤ 900 s | `operator_authorisation_invalid` |
| 18 | `operator_key_id` = envelope `keyid` (`…_invalid`); binding: machine, job, command, digest, both catalogue versions, window containment (`…_mismatch`) | see left |
| 19 | Temporal validity, local clock, 120 s skew both directions | `operator_authorisation_expired` |
| 20 | Neither `authorisation_id` nor `nonce` reserved | `operator_authorisation_replayed` |
| 21 | Atomically reserve, then hand to the next stage | `job_state_invalid` (fail-closed, no dispatch) |

Ordering rationale (pinned, not to be "optimised"): allowlist before
mode before authorisation (local policy is the first veto; a
read-only machine refuses without parsing an authorisation);
parameters before binding (the digest is over validated effective
parameters); envelope shell, known key, signature, then payload
semantics (unauthenticated content gets no parser beyond the shell;
signature before revoked, issue #45 amendment J: unknown key and
signature-invalid beat revoked, revoked beats expiry/mismatch/replay);
binding before temporal before replay
(deterministic codes for multi-fault jobs — e.g. expired *and*
mismatched reports `…_mismatch`, bad parameters *and* bad digest
reports `parameters_invalid`).

Step 21 hand-over is the `operatorauth.NextStage` interface
(`ReceiveSensitive(ctx, VerifiedSensitive)`): job/command identity,
raw and canonical parameters, digest, both catalogue versions, the
authorisation id/nonce/operator key id and window, the job window,
job signer, payload hash and effective timeout. The helper sibling
consumes it through typed IPC and re-verifies independently.
**Production wiring supplies no `NextStage` in this issue**, and the
production registry implements no sensitive command, so production
`sealrun serve` executes no sensitive command (step 9 refusal); tests
supply a fake that records verified jobs. The production poller also
loads anchors/replay store at managed-loop construction and reports
load failures on stderr without stopping read-only operation.

**Phase-4B binding-only paths (issue #69 amendments B/F/I).**
Two replays of an already-verified binding skip step 19, and
only step 19 (plus, agent-side, the revocation-freshness gate):
the step-20c redelivery of an admitting long-operation job
(envelope, anchor validity at now, signature, payload, exact
binding and static job-window containment are verified; no
authorisation is consumed and no helper is contacted — every
fresh job keeps the full steps 14–21 unchanged), and the
helper's idempotent status re-presentation of a recorded
operation (lookup by `operation_id` before any temporal check;
authorisation expiry never blocks a status query that
authorises no new effect, and never assists a first
registration). The command-ID grammar widened with them:
segments are `[a-z][a-z0-9_]*`, so `system.reboot_cancel`
binds like any other command ID.

Known sibling inconsistency (disclosed, not fixed here): issue #41's
text says a read-only job carrying an authorisation is `job_invalid`,
while #39 pins `operator_authorisation_mismatch` (step 13). This issue
implements #39 exactly; #41 is to be aligned in #41.

## 9. Reason codes, audit, status, stderr (exact)

Phase-3 closed set (46 total; the 33 existing codes are unchanged and
never renamed). This issue registers all thirteen now; first producers
beyond this issue are named so no sibling invents a code:

| Code | First produced by |
|---|---|
| `operator_authorisation_missing` | this issue (step 13) |
| `operator_authorisation_invalid` | this issue (steps 14, 16–18) |
| `operator_authorisation_unknown_key` | this issue (step 15) |
| `operator_authorisation_expired` | this issue (step 19) |
| `operator_authorisation_mismatch` | this issue (steps 13, 18) |
| `operator_authorisation_replayed` | this issue (steps 20–21) |
| `trust_anchor_revoked` | this issue (step 15) |
| `helper_unavailable`, `helper_rejected` | privileged-helper sibling |
| `certificate_revoked` | revocation sibling |
| `update_invalid`, `update_rollback` | signed-update sibling |
| `audit_chain_invalid` | audit hash chain (see [`docs/audit-log.md`](audit-log.md)) |

- Audit: schema version 2 with the phase-3 hash chain (see
  [`docs/audit-log.md`](audit-log.md)); this sibling adds no fields. Exactly one rejection entry
  per refused sensitive job: `event` rejection, `status` rejected,
  `exit_code` 3, authenticated `job_id`/`command_id`, catalogue
  snapshot version, `signer_key_id` = the **job** signer (the operator
  key id is never an audit field in this issue), sorted
  `parameter_names`, and `parameters_sha256` per §3. Parameter values
  appear nowhere. Audit-write failure behaviour is phase-2 unchanged
  (rejection stands, batch stops, `audit_unavailable` reported).
  Accepted sensitive jobs produce no audit entry in this issue: the
  executing sibling audits acceptance when it exists, and the next
  stage contract requires it never to dispatch what it cannot audit.
- Status (in-memory only, no file/endpoint): operator anchors
  provisioned count, revoked count, capability advertised or not,
  cumulative sensitive refusal counters by code, and sensitive
  hand-overs — exposed on the poller status snapshot and via the
  heartbeat capability decision.
- Stderr: reason codes plus the public operator key id for
  authorisation refusals; never parameter values, payload bytes,
  secrets, or the nonce.

## 10. Tests and test-only keys

Unit (canonical known answers computed independently, PAE known
answer, strict envelope/payload/anchor/replay decoding),
conformance vectors (26, valid and invalid, generated by an
independent pure-Python Ed25519 implementation validated against the
pinned job key), and pipeline integration tests in
`agent/internal/jobs` cover the mandatory negative table — each case
asserting code, audit count/fields, replay-store state and that
nothing reached the read-only Store or the fake next stage — plus
policy precedence, temporal ±120 s boundaries, replay across restart,
concurrent duplicate reservation (race-detector run in Docker),
capability matrix, corrupt trust/replay stores, mixed-batch
exactly-once audit with no values in audit/stderr, and the
production-registry/nil-next-stage refusal. Concurrent-reservation
tests are named and run in CI in the normal (detector-off,
`CGO_ENABLED=0`) configuration; the pinned 14-job CI has no `-race`
step, and a race-detector execution was not obtainable in the
development container (the race runtime rejects the nested-container
kernel), so no detector-pass is claimed. Test keys are deterministic TEST-ONLY
seeds (public labels, e.g. `sealrun-test-only-operator-key-v1`); no
private key material is committed beyond those public labels, no
production signing code exists, and clock/randomness are injected.

## 11. Deferred (explicitly not claimed here)

Privileged helper and typed IPC with independent re-verification
(helper sibling); the first sensitive command `service.restart`
(service sibling); Linux/Windows packaging installing the pinned
locations and permissions above; anchor/certificate rotation and
revocation distribution; signed update;
production compromised-server proof. Sensitive commands remain NOT
executable end-to-end after this issue.
