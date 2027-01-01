# Local audit log

This document describes the local audit log implemented by the
`agent/internal/audit` package (chain engine in
`agent/internal/auditchain`) and wired into the runner: its
exact schema version 2, the hash chain and signed
checkpoints, the exactly-one-entry invariant, fail-closed
semantics, rotation, the persisted head anchor, the
`sealrun audit verify` / `sealrun audit export` commands,
the helper's separate chained log, the administrator
recovery procedure, and its honest limitations. The audit
log is what makes the trust chain provable: every execution
and every rejection the runner produces appends exactly one
structured entry, correlated by `job_id` to the result
envelope. Phase-2 enrolment (`sealrun enrol`,
[`docs/enrolment.md`](enrolment.md)) appends its own
enrolment entries under the same schema (see "Enrolment
entries" below).

The security sentence governing this log: **the log must be
able to accuse its own editors.** Modification, deletion,
insertion and reordering of retained entries are detectable
by a verifier that trusts nothing but the pinned machine
identity public keys (current and retired generations,
selected by `signer_key_id`) and, for the tail, an anchor
held outside the log itself. Where detection is impossible
in principle, this document says so instead of implying a
guarantee it does not provide (see "Detection limits").

## Schema (exact, versioned)

One JSON object per line, UTF-8, LF-terminated, fields always
in this order, **no `omitempty` anywhere**: every field is
always present, with `0` / `""` / `[]` when not applicable.
`schema_version` is always `2`. The first 14 fields are the
merged v1 fields, unchanged in name, order and meaning; the
last four are the phase-3 chain fields.

| # | Field | Type | Value |
|---|---|---|---|
| 1 | `schema_version` | int | always `2` |
| 2 | `ts` | string | completion time, UTC, `time.RFC3339Nano` format |
| 3 | `job_id` | string | identical to the result envelope `job_id` (UUIDv4); `""` for enrolment, transport refusal, catalogue sync refusal, rotation, revocation and checkpoint entries |
| 4 | `event` | string | `execution` \| `rejection` \| `enrolment_success` \| `enrolment_failure` \| `result_transmission` \| `certificate_renewal` \| `identity_rotation` \| `trust_rotation_catalogue` \| `trust_rotation_job_signing` \| `trust_rotation_operator` \| `trust_rotation_update` \| `trust_rotation_ca` \| `revocation_catalogue` \| `revocation_job_signing` \| `revocation_operator` \| `revocation_update` \| `revocation_ca` \| `revocation_emergency` \| `update_offered` \| `update_rejected` \| `update_staged` \| `update_held` \| `update_installing` \| `update_committed` \| `update_rolled_back` \| `update_failed` \| `audit_checkpoint` \| `check_lifecycle` \| `operation_admitted` \| `operation_terminal` \| `operation_cancelled` |
| 5 | `command_id` | string | command ID as requested, verbatim (JSON-escaped); `""` for enrolment/rotation/revocation entries; the checkpoint kind (`audit.checkpoint.genesis` \| `.migration` \| `.rotation` \| `.startup`) for checkpoint entries |
| 6 | `catalogue_version` | uint64 | verified catalogue version, `0` if none verified (always `0` on rotation, revocation and checkpoint entries) |
| 7 | `signer_key_id` | string | verified signer `keyid`, `""` if none; on `result_transmission` entries the **machine** key fingerprint; on checkpoint entries the checkpoint-signing machine identity fingerprint (`""` only for unsigned pre-enrolment checkpoints) |
| 8 | `parameter_names` | []string | sorted parameter names, `[]` if none; never null |
| 9 | `parameters_sha256` | string | lowercase hex SHA-256 of the raw params JSON, `""` only if no params bytes at all, and on checkpoint entries |
| 10 | `status` | string | `success` \| `failed` \| `timeout` \| `rejected` |
| 11 | `reason_code` | string | rejection/failure reason code, `""` on success only |
| 12 | `exit_code` | int | identical to the envelope `exit_code` |
| 13 | `duration_ms` | int64 | pipeline duration, milliseconds, ≥ 0 |
| 14 | `agent_version` | string | `buildinfo.Version` |
| 15 | `seq` | uint64 | chain sequence: starts at 1, increases by exactly 1 per entry, never reused; the authoritative order (see "Clock skew") |
| 16 | `prev_hash` | string | 64 lowercase hex: the previous entry's `entry_hash`, or the pinned genesis (all-zero) / migration binding value |
| 17 | `checkpoint_signature` | string | 128 lowercase hex Ed25519 signature on checkpoint entries; `""` on all others |
| 18 | `entry_hash` | string | 64 lowercase hex SHA-256 over the domain-separated canonical entry bytes (below) |

Fractional digits in `ts` vary: Go's `RFC3339Nano` trims
trailing zeros. `ts` is the moment the outcome is finalised.
Catalogue fields follow the verified-only rule from v1:
values are logged only once cryptographically verified
(rollback exception unchanged).

### Canonical entry bytes and the hash chain (exact)

The **canonical entry bytes** are the JSON serialisation of
fields 1–17 in the table order with `checkpoint_signature`
present but set to `""` and without `entry_hash`. The stored
line is exactly those bytes with the final `}` replaced by
`,"entry_hash":"<64 hex>"}` plus a trailing LF; for a
checkpoint entry the stored line additionally carries the
real `checkpoint_signature` in field 17. Serialisation
rules are exhaustive: no whitespace; strings minimally
escaped (`"` and `\` backslash-escaped, control characters
below U+0020 as `\u00xx` lowercase hex, every other character
raw UTF-8, no `\n`/`\t` short forms, no HTML escaping of
`<`, `>` or `&`); integers decimal with no leading zeros,
sign or exponent; `parameter_names` in stored (sorted)
order. A verifier reconstructs the canonical bytes by
blanking field 17 and removing field 18; any other
byte-level deviation — field order, whitespace, escaping,
number formatting — is chain-invalid. (Go's `encoding/json`
default marshaling does **not** satisfy these rules — it
HTML-escapes and uses short escapes — so the writer uses the
pinned canonical serialiser; golden vectors in the audit
tests pin the rules independently.)

`entry_hash` is the lowercase hex SHA-256 of
`"sealrun-audit-entry-v2\n" || prev_hash_bytes ||
canonical_entry_bytes`, where `prev_hash_bytes` is the 32
raw bytes decoded from the hex `prev_hash`. `prev_hash` of
entry N (N > 1) is the `entry_hash` of entry N−1, so editing
any field breaks that entry's hash and every later link.

### Genesis, migration and the head anchor (exact)

**Fresh log.** The first entry is a genesis checkpoint:
`seq` 1, `prev_hash` 64 zeros, `event` `audit_checkpoint`,
`command_id` `audit.checkpoint.genesis`, `job_id ""`,
`status success`, `reason_code ""`, `exit_code 0`,
`catalogue_version 0`, `parameter_names []`,
`parameters_sha256 ""`, `duration_ms 0`, `signer_key_id` the
machine identity fingerprint when an identity is loaded,
else `""`. Genesis is written at the **first audit write**,
with the identity loaded if one exists — never eagerly at
file creation before enrolment — always before the outcome
entry that triggered the write. An empty file (zero bytes)
is exactly a fresh log awaiting genesis: not an error;
`verify` reports it valid with `entries: 0`, `head_seq: 0`,
the all-zero head hash and `checkpoints: 0/0 signed`. A
non-empty log whose first entry is not a genesis or
migration checkpoint is chain-invalid.

**Migration from version 1.** On first open by a version 2
binary, the retained v1 set is read oldest to newest, every
line strictly validated as a v1 entry and counted. The
migration checkpoint (`audit.checkpoint.migration`) is
appended to the active file — rotating first if the
rotation rule requires it — with `seq` = v1 entry count + 1
and `prev_hash` = lowercase hex SHA-256 of
`"sealrun-audit-v1-tail-v1\n" || count_decimal || "\n" ||
last_v1_line_bytes` (exact stored bytes of the final v1
line without LF; empty bytes when the v1 log is empty).
From that entry on every entry is version 2 and chained
normally; a v1 entry after the migration checkpoint is
chain-invalid. A malformed v1 line or a partial final line
makes migration refuse with `audit_chain_invalid`: nothing
is appended and nothing is repaired. Honesty: v1 entries
have no internal chain, so tampering *before* migration is
undetectable in principle — migration binds the bytes it
found (count and final line), and export bundles bind
every legacy file by hash. It is not claimed otherwise.

**Head anchor.** A sibling of the log file: for `audit.log`
exactly `audit-head.json` beside it (for another base name,
trailing `.log` replaced by `-head.json`, else appended).
Strict JSON `{format_version: 1, seq, entry_hash,
updated_at}`, Linux `0600`, rewritten atomically (temp,
fsync, rename, directory fsync where supported) after each
entry is appended and fsynced, before the outcome is
reported. Crash ordering is exact: entry fsynced, then
anchor, then report. A crash between entry and anchor
leaves the log ahead of the anchor; startup accepts a log
that extends the anchor by a valid chain and repairs the
anchor forward. A **missing** anchor is an empty anchor
(seq 0, zero hash), repaired forward at startup or first
write; `verify` is read-only and never recreates it. A
present but malformed anchor, a log ending before the
anchor, or disagreement at the anchor's seq is
`head_anchor_mismatch` (chain-invalid). The anchor is a
local tripwire, not proof against an attacker who can
rewrite both files; the export bundle is the external
anchor.

### Signed checkpoints and retired keys (exact)

Checkpoint kinds are exactly four, in `command_id`:
`audit.checkpoint.genesis`, `.migration`, `.rotation`,
`.startup`. A startup checkpoint is written once per
managed `serve` start, after chain verification and before
job polling (in preflight, before job-state recovery
appends), anchoring the verified head under the current
identity. Standalone `run` writes no startup checkpoint.

A checkpoint is signed with the machine identity Ed25519
key when one exists. The signed payload is the canonical
JSON object `{"checkpoint_kind":…,"seq":…,"prev_hash":…,
"entry_hash":…,"ts":…,"agent_version":…}` in exactly that
order, where `entry_hash` is the checkpoint's own hash
(computed with the signature blanked). The signature is
Ed25519 over the standard DSSE PAE of that payload with
`payloadType` exactly
`application/vnd.sealrun.audit-checkpoint.v1+json`, stored
as 128 lowercase hex in `checkpoint_signature`.

**Unsigned checkpoints** (`checkpoint_signature ""`,
`signer_key_id ""`) are accepted **only before the
successful-enrolment entry** in the chain — standalone use
before any identity exists — and reported as unsigned
warnings (visible in the `checkpoints: <signed>/<total>`
count), including after enrolment has since happened, so a
fresh enrol-then-serve never bricks itself on its own
pre-enrolment genesis (enrolment loads the new identity
before its first audit write, so a fresh enrolment genesis
is signed). An unsigned checkpoint at or after the
successful-enrolment entry, a managed startup checkpoint
that cannot be signed, or a retained checkpoint whose
signature does not verify, is `audit_chain_invalid`.

**Retired generation keys.** When an identity generation
is retired — renewal key change (which destroys the old
private key within 24 hours), fresh-key re-enrolment, or
any generation swap — a **public-only record** of its key
is persisted (`<state>/identity/retired-public-keys/
<keyid>.pub`, canonical public-key form below) *before* the
private key is destroyed. The verifier selects each
checkpoint's key by `signer_key_id` from the current key
plus all retired records; an unknown `signer_key_id` or a
failing signature is `checkpoint_signature_invalid`. The
first startup checkpoint under a new identity anchors the
head the new identity verified; older checkpoints keep
verifying under their retired public keys indefinitely.
Deleting a retired record is itself detectable (unknown
signer). Records contain no private material, ever.

Checkpoints contain no parameter names, values, job
identifiers or secrets: they prove a named machine identity
attested to a named chain head at a named time, and nothing
more. Checkpoint `ts` values are attested as *claimed*
times, not proven times.

### Canonical public-key form (exact)

Public-key files everywhere (identity history records, the
helper's published key, `--public-key`, bundle members)
have exactly one form: standard base64 with padding (44
characters) of the raw 32-byte Ed25519 public key followed
by a single LF — 45 bytes. Anything else (PEM, hex, missing
padding, embedded whitespace, wrong length, non-canonical
re-encoding) is rejected.

## Exactly one entry per outcome

Every completed runner pipeline outcome produces **exactly
one** entry — never zero, never two (there is no
started/completed pair). The envelope and the entry are
built from the same outcome values. Checkpoint entries are
the one new entry class and are **additional to, never
instead of**, outcome entries. The outcome mapping is
unchanged from v1:

| Pipeline outcome | `event` | `status` | `reason_code` | `exit_code` |
|---|---|---|---|---|
| Execution success | execution | success | `""` | 0 |
| Execution error | execution | failed | `execution_failed` | 1 |
| Execution timeout | execution | timeout | `execution_timeout` | 1 |
| Output over cap | execution | failed | `output_too_large` | 1 |
| Catalogue missing/invalid, trust-store invalid, state invalid, signature invalid, unknown key | rejection | rejected | the code | 3 |
| Catalogue rollback | rejection | rejected | `catalogue_rollback` | 3 |
| Command not in catalogue / not implemented / platform not supported | rejection | rejected | the code | 3 |
| Policy missing/invalid/not allowed/sensitive not authorised | rejection | rejected | the code | 3 |
| Parameters invalid | rejection | rejected | `parameters_invalid` | 3 |
| Job ID generation failure (zero UUID) | execution | failed | `execution_failed` | 1 |
| Enrolment success | enrolment_success | success | `""` | 0 |
| Enrolment trust/config/identity/token/response rejection | enrolment_failure | rejected | the code (`server_untrusted`, `config_missing`, `config_invalid`, `identity_invalid`, `enrolment_rejected`) | 3 |
| Enrolment transport/local failure (single attempt) | enrolment_failure | failed | `enrolment_rejected` | 1 |


The sole pinned exceptions are unchanged from v1
(audit-open failure, entry-write failure, enrolment audit
exceptions, CLI usage/help/version, pre-pipeline wiring
failures, process death mid-execution), now at schema
version 2. A failed chain verification at startup/`run`
produces **no** entry (appending to a broken chain would
launder it) and is reported as `audit_chain_invalid`
instead (see "Fail-closed semantics").

## Enrolment entries (phase 2)

`sealrun enrol` writes exactly one entry per invocation that
gets past audit-open, with the schema above:
`job_id: ""`, `command_id: ""`, `catalogue_version: 0`,
`signer_key_id: ""`, `parameter_names: []`,
`parameters_sha256: ""`, status/reason/exit matching the
CLI outcome. Enrolment opens the audit log before any
network use and before `identity.Ensure`; genesis is
deferred to the first write, by which time the identity
exists (success path) or a pre-existing one is loaded
(failure paths), so a fresh enrolment genesis is signed.
The successful-enrolment entry (`enrolment_success`) is the
boundary for unsigned-checkpoint acceptance (above); no new
event value marks it. If the chain is broken at enrolment
open, enrolment is not attempted (`audit_chain_invalid`,
exit 3, token not read). If the outcome entry cannot be
appended after artefacts were persisted, the CLI says so
plainly (`audit_unavailable` or `audit_chain_invalid`,
exit 1) instead of claiming audited success. Token, CSR,
certificate contents and response bodies never appear.

## Transport and catalogue sync refusal entries (phase 2)

Unchanged from v1: `sealrun serve` writes rejection entries
with the pinned empty shape for exactly the merged reason
codes (`server_untrusted`, `identity_invalid`, the six
catalogue sync codes), verified-only catalogue fields, and
the writer accepts the empty shape only with those codes in
`rejected` status. Transport failures, protocol violations,
successful heartbeats and successful catalogue syncs write
no entries.

## Result transmission entries (phase 2)

Unchanged field mapping and outcome table from v1, now at
schema version 2: one delivery entry followed by zero or
more `result_transmission` entries with the same `job_id` /
`command_id`, `signer_key_id` the **machine** fingerprint,
`parameter_names: []`, `parameters_sha256: ""`. If appending
a transmission entry fails transiently, transmission pauses
and the missing entry is the documented honesty limit; a
**chain-invalid** append instead stops admission and exits
serve 3 (below) and the result is held, not transmitted.

## Check lifecycle entries (issue #68)

One further event value joins the closed agent enum with no
schema-version bump: `check_lifecycle`. Entries are jobless
(`job_id` empty); `command_id` carries a check id, or is empty
for aggregate entries; the first `parameter_names` token is the
kind — `opened`, `resolved`, `active_set_changed`, `queue_full`,
`state_corrupt`, `queue_corrupt`, `batch_delivered`,
`batch_rejected`, `ack_malformed`, `opt_in`, `opt_out`, or
`collector_panic` — and later tokens carry summary codes and
counts only. No target identifier, parameter value, or metric
value is ever audited. There is no entry per evaluation and none
per `updated` reminder. See `docs/local-checks-events.md`.

## Rotation entries (phase 3 types)

Certificate renewal, identity rotation, trust-anchor and
revocation events are unchanged in meaning and shape from
their merged v1 definitions (empty `job_id`/`command_id`,
`catalogue_version 0`, `signer_key_id` per their docs,
exactly one entry per attempt outcome/acceptance/
transition), now chained at schema version 2. Every builder
in the tree emits schema version 2; no production builder
emits version 1.

## Signed-update entries (amendment E)

Eight update events join the closed agent enum with no
schema-version bump: `update_offered`, `update_rejected`,
`update_staged`, `update_held`, `update_installing`,
`update_committed`, `update_rolled_back`, `update_failed`.
Their carriage is pinned reuse of the existing fields:
`job_id` empty, `catalogue_version` `0`, `command_id`
exactly `update:<transition>:<from_build>-><to_build>:<mode>`
(transition is the event suffix, builds decimal, mode
`manual` or `auto`), `parameter_names` exactly
`["build_number","from_build","manifest_payload_sha256","mode","version"]`,
`parameters_sha256` the manifest payload hash or empty
before a manifest exists, `signer_key_id` the update signer
or empty, `agent_version` the target version when known
else the running version. Statuses: `success` for
offered/staged/held/installing/committed; `rejected` with
the reason code for `update_rejected`; `failed` with
`update_rollback` for `update_rolled_back`; `failed` with
the reason code for `update_failed`. Both validators parse
and enforce this grammar for update events and reject the
carriage on every other event. `update_invalid` and
`update_rollback` are empty-shape rejection codes on both
sides.

Exactly one entry per decision or transition per side;
writer-generated checkpoints (genesis, migration, rotation,
startup) are additional physical lines and exempt, as
merged. Repeated identical update rejections (same manifest
hash or hint build and same reason code) within one hour
are aggregated in the agent update state
(`rejection_count` with first/last timestamps) without a
new entry; a different hash or reason, or the hour
expiring, writes one entry and resets the counter. There
is no append-path rate limit in the writer — aggregation
lives in the update coordinator.

Helper side: `apply_update` uses the merged
`refusal`/`intent`/`outcome`/`idempotent_retry` accounting
with `operation` exactly `apply_update`, `service_name`
empty, the same update command grammar in `command_id`,
`catalogue_version` `0`, `operator_key_id` carrying the
update signer key id (pinned reuse), `authorisation_id`
empty, and `parameters_sha256` the manifest payload hash.
The helper validator accepts exactly this shape for
`apply_update`; `restart_service` shapes are unchanged.

## Long-operation entries (phase 4B, issue #69)

Three operation events join the closed agent enum with no
schema-version bump: `operation_admitted`, `operation_terminal`
and `operation_cancelled`, following the `check_lifecycle`
precedent (status only from the merged vocabulary, never a
`cancelled` status token; `exit_code`/`duration_ms` 0; empty
`signer_key_id`; legacy schema-version-1-chain entries carrying
any of them are invalid). Per operation they carry the admitting
(or cancelling) job's identifiers, sorted `parameter_names`, the
canonical digest and catalogue version: admitted = success with
empty reason; terminal = succeeded (success, empty) or
failed/outcome_unknown (failed, the outcome's closed-57 code);
cancelled = success with empty reason instead of a terminal
entry. One further jobless aggregate form of
`operation_terminal` exists for counts-only delivery evidence
(iteration 2): empty `job_id`/`command_id`,
`catalogue_version` 0, `status` failed, reason
`operation_channel_unavailable`, empty digest, and
`parameter_names` holding exactly one kind token
(`rejected_updates`, `undelivered_terminals`, `update_dropped`)
plus `count_N` / `reason_<enum>_N` tokens, sorted — throttled to
at most one entry per kind per hour. Both validators accept
exactly this aggregate form and reject every other empty-job
operation shape. See [`docs/long-operations.md`](long-operations.md).

## Fail-closed semantics

The audit log opens **first**, before the trust store loads,
with default limits; policy limits apply via `SetLimits`
after a successful policy load (pre-policy entries are
written under defaults, genesis included). Opening now also
**verifies** the retained chain and head anchor: a broken
chain refuses before execution/startup with
`audit_chain_invalid` (exit 3), no entry appended, no
repair. Before executing, the runner confirms the log tail
is unmodified (`Check`: size and last-entry hash against
the in-memory head, no probe byte); a mismatch refuses the
same way. An audit *open* failure that is not a chain
failure keeps the merged `audit_unavailable` mapping
(rejected/exit 3 pre-execution; failed/exit 1 at completion
with data preserved).

**Managed startup.** `serve` verifies the chain and anchor
in preflight, writes exactly one signed startup checkpoint,
then runs job-state crash recovery (whose reconstructed
entries append after the startup checkpoint), and only then
heartbeats or polls. On chain failure it writes nothing to
the log, reports `audit_chain_invalid` with the verifier's
file/line/seq/reason on stderr, and exits 3. There is no
degraded read-only mode on a broken chain.

**Standalone `run`.** The same verification precedes
execution; failure refuses `audit_chain_invalid`, exit 3,
nothing executes, no entry appended. Help/version create no
files, as today.

**Admission and dispatch gates.** The runner re-checks
chain validity (`Check`, tail check) before admitting each
job; the sensitive executor checks again before dispatching
to the helper. A job admitted while valid but not yet
dispatched when invalidity is detected is **not
dispatched**: it stays in its existing non-terminal job
state, is not marked executed, and no result is fabricated
(startup recovery converges it after the administrator
procedure, by the existing job-state rules).

**Mid-run detection.** If the writer's tail check or a
head-anchor update detects external modification, the
agent stops admitting jobs of every class immediately,
reports on stderr, and exits `serve` with code 3 after the
pinned graceful-shutdown bound. It never appends a "chain
broken" entry onto the broken chain. Honest limit: detection
can happen *after* a sensitive operation was dispatched —
an in-flight `service.restart` may already have completed.
There is no retroactive cancellation, and none is claimed.

**Sensitive result held.** If the chain is invalid when a
sensitive operation's outcome would be audited or its
result transmitted, the result is **held in job state** —
not transmitted, not discarded, not marked transmitted —
and no subsequent sensitive admission happens. After the
recovery procedure and a startup that verifies the (fresh)
chain, held results are handled by the existing job-state
rules before any new sensitive admission; a held result is
never silently dropped or double-transmitted. (Read-only
results follow the same hold via the append-then-transmit
ordering: a chain-invalid append never reaches transmission.)

**Recovery** is an explicit administrator procedure, never
performed by the agent and with no force flag:

1. Export or copy the retained set, head anchor and
   retired public-key records aside as evidence.
2. Verify the copy (`sealrun audit verify --audit-log …`)
   to record where it breaks.
3. Remove the active log, rotated files and head anchor
   together (keep the identity and its retired records).
4. Start the agent; the first audit write creates a fresh
   signed genesis. The gap between old head and new genesis
   is visible forever in the exported evidence.

Deleting the log other than by this procedure destroys
evidence; the chain cannot distinguish it from truncation
with no anchor held (below).

## What is never logged

Parameter values are never logged, for any command, ever.
Also never: error messages or free text, stdout/stderr,
result data, hostname, secrets, or environment data.
`parameter_names` are the sorted params-object keys (`[]`
when params are not a JSON object); `parameters_sha256` is
the lowercase hex SHA-256 of the exact raw params bytes.
Caveat unchanged: that hash does not protect low-entropy
values against dictionary attack by a reader of the log —
the log file must stay restricted to the agent account.
`command_id` is logged verbatim as requested (canonically
escaped; embedded newlines/control characters cannot break
the one-line invariant). Checkpoints, manifests and
verifier output contain no parameter names/values or job
identifiers beyond sequence numbers and hashes.

## Location, flags and permissions

`sealrun run` accepts `--audit-log PATH`; the default is
`<state-dir>/audit.log`. The head anchor is always the
sibling `audit-head.json` (rule above). Parent-directory
rule unchanged: a default-derived path creates the state
directory `0700` if missing; an explicit `--audit-log`
parent is never created. Files are created `0600` (Linux),
never `O_TRUNC`, existing permissions never widened; a
wider existing mode is reported at startup but does not by
itself invalidate the chain. On Windows the files inherit
the state directory's packaged ACL (agent Modify;
[`docs/windows-packaging.md`](windows-packaging.md));
`0600` mode bits are largely ignored there and nothing here
claims otherwise. The chain detects tampering; it is not a
substitute for permissions.

One writer process owns the log (service mode); inter-
process writing remains out of scope and the verifier
detects the damage. Within a process one mutex serialises
allocation, hashing, append, fsync, anchor update and
rotation. Before appending, the writer checks the file
still ends where it left it (size and last-entry hash
against its in-memory head), so external truncation or
appending during the run is detected at the next write.

## Rotation: exact algorithm and disk bound

Unchanged trigger and steps from v1 (checked before each
write under the mutex using `Stat` size; equality does not
rotate; oversize single entries written whole, next write
rotates; steps (a)–(g) delete-excess/close/delete-oldest/
descending renames/active→`.1`/reopen `0600`/directory sync;
retention by file count only; disk bound
`max_size × (max_files + 1) + one entry`), with one
addition: **the first entry of each fresh active file after
rotation is a signed rotation checkpoint** whose
`prev_hash` is the previous file's tail hash and whose
`seq` continues the sequence; the triggering outcome entry
follows it. If rotation crashes after the rename but
before the checkpoint (empty active file, retained tail in
`.1`), that is not corruption: the first entry written is
that rotation checkpoint linking the `.1` tail (amendment
G). Genesis is written only when no retained file has any
entry. Verification reads the retained set oldest to newest
(highest suffix first, then the active file) as one logical
sequence; the oldest retained file normally begins with a
rotation checkpoint pointing into a retention-deleted file
— that signed checkpoint anchors the retained segment.

## Clock skew

`seq` is authoritative; `ts` is informational. The writer
never refuses or rewrites for a backwards clock;
`duration_ms` keeps its monotonic meaning clamped at 0.
The verifier never fails for non-monotonic `ts`; it counts
entries whose `ts` precedes their predecessor's as
`clock_skew_warnings` in both output forms.

## Verifier CLI (exact)

```text
sealrun audit verify [--audit-log PATH] [--state-dir PATH] [--bundle PATH]
                     [--expect-head SEQ:HASH] [--public-key PATH]... [--json]
sealrun audit export --output PATH [--audit-log PATH] [--state-dir PATH]
```

`verify` without `--bundle` verifies the retained set for
the resolved audit path (default `<state-dir>/audit.log`,
honouring `--audit-log`/`--state-dir` exactly as `run`
does), plus the sibling head anchor. `--bundle` verifies an
export bundle instead and is mutually exclusive with
`--audit-log`. `--expect-head SEQ:HASH` (canonical decimal
seq, colon, 64 lowercase hex) asserts the verified head
equals it exactly — the external-anchor check for tail
truncation. `--public-key` may repeat (one file per
generation, canonical form above); without it, local
verification loads the current identity key plus every
retired public-only record from `--state-dir` (helper log:
the agent-readable helper public key). Unknown flags,
malformed `--expect-head` and conflicting flags are usage
errors, exit 2.

Verification is read-only: it creates, modifies, rotates
and deletes nothing (a missing anchor is reported via a
valid result, never recreated), takes no blocking lock, and
is safe against a live log with the documented caveat that
a concurrently appended final line may report as a partial
tail — re-running settles it. A partial final line in a
quiescent log is chain-invalid. Verification is streaming:
O(total bytes), constant memory beyond one line buffer
capped at 1 MiB per line; lines over the cap are
`schema_invalid`.

Human success output is exactly, in order: `audit chain
valid`, `entries: <count>`, `head_seq: <seq>`, `head_hash:
<64 hex>`, `checkpoints: <signed>/<total> signed`,
`clock_skew_warnings: <count>`, and when `--expect-head`
matched, `expected_head: matched`. Failure is exactly one
stderr line `audit chain invalid: <file> line <n> seq
<seq>: <reason>`, exit 3, reason one of `hash_mismatch`,
`prev_hash_mismatch`, `seq_gap`, `seq_duplicate`,
`schema_invalid`, `checkpoint_signature_invalid`,
`head_anchor_mismatch`, `expected_head_mismatch`,
`partial_line`, `legacy_segment_mismatch`. Coordinates are
pinned: `<file>` is the base name only, `<n>` the 1-based
line in that file, `<seq>` the offending entry's seq when
parseable, otherwise the expected next seq — specifically
`seq_gap` reports the expected missing seq, `seq_duplicate`
the duplicated seq, `partial_line`/unparseable
`schema_invalid` the expected next seq,
`head_anchor_mismatch` the anchor base name with line 0 and
the anchor's seq, `expected_head_mismatch` the active base
name with line 0 and the expected seq. A missing log or
bundle is `audit chain invalid: <path>: not_found`, exit 3.
Internal I/O failure unrelated to chain content is exit 1
with the OS error on stderr. `--json` prints exactly one
object with fields `valid`, `entries`, `head_seq`,
`head_hash`, `checkpoints_signed`, `checkpoints_total`,
`clock_skew_warnings`, and on failure additionally
`failure` (`file`, `line`, `seq`, `reason`, same
coordinates; `not_found` for a missing log/bundle with the
path as given); exit codes are identical. For a copied or
custom `--audit-log`, pick the keyring with `--public-key`
files (the identity history is loaded from `--state-dir`,
not from beside the copied log). No output form contains
parameter names, values, job identifiers or entry content
beyond sequence numbers and hashes.

## Export bundle (exact)

`sealrun audit export --output PATH` first verifies the
retained set exactly as `verify` does (including the
anchor) and refuses an invalid chain (exit 3, writing
nothing) or an existing output path (exit 3, nothing
overwritten). On success it writes one uncompressed tar
(stdlib `archive/tar`) containing exactly: `manifest.json`,
the retained audit files under their base names oldest to
newest, and one `machine-public-keys/<signer_key_id>.pub`
per public key that signed a retained checkpoint (current
and retired alike; the manifest signer is included when the
manifest is signed). The bundle is written to a temporary
file in the output directory, fsynced, and installed
without replacing an existing file, created Linux `0600`.
Export appends nothing to the log.

`manifest.json` is a DSSE envelope (`payloadType` exactly
`application/vnd.sealrun.audit-export.v1+json`) whose
payload is exactly `{format_version: 1, machine_id,
exported_at, head_seq, head_hash, files: [{name, sha256,
bytes, entries}], public_keys: [{signer_key_id, name,
sha256}]}` with `public_keys` sorted by `signer_key_id` and
`machine_id ""` before enrolment. It is signed by the
machine identity when one exists (agent logs); a bundle for
the *helper* log is necessarily unsigned because the agent
can never hold the helper private key — the verifier
reports it as an unsigned warning in the same way, and the
bundled helper key still verifies every helper checkpoint.
A manifest whose signature keyid selects no bundled key, or
fails under it, is chain-invalid. Bundled keys are a
convenience, not a trust root: compare their fingerprints
with the enrolled machine identity and its retired
generations out of band, because a bundle carrying its own
keys proves consistency, not provenance, until that
comparison is made.

`verify --bundle` checks the manifest signature, every
file hash and size, every bundled key against its manifest
hash and `signer_key_id`, exact key-set membership (a
missing key for a retained signed checkpoint, or a key no
retained checkpoint used other than the manifest signer, is
invalid), then the full chain selecting keys by
`signer_key_id`, then `--expect-head`. Operators who need
truncation evidence must export on a cadence and keep the
bundles elsewhere; the document states the cadence
obligation instead of implying the chain alone suffices.

## Helper audit log (exact)

The helper keeps its own chained log in the helper state
location (`audit.log`): the merged 18 fields in order at
`schema_version` 2 plus `seq`, `prev_hash`,
`checkpoint_signature`, `entry_hash` appended in the same
order as the agent (22 fields). Canonical bytes, hash,
genesis, migration binding, rotation checkpoints, head
anchor (sibling rule), empty-file and missing-anchor rules,
empty-active-after-rotation-crash rule and detection limits
are identical, applied to the helper schema. Intent and
outcome entries chain like any others, so a dispatched
operation's intent cannot be erased without breaking the
outcome's link. Correlation is by `job_id` and
`authorisation_id`. Rotation uses the agent log's size
limit and retention count (10 MiB / 5 files; the helper has
no policy file) with a signed rotation checkpoint first in
each fresh file.

**Helper checkpoint form.** `audit_id` generated as for
other entries; `request_id`, `job_id`, `operation`,
`service_name`, `authorisation_id`, `parameters_sha256`,
`peer` all `""`; `command_id` the checkpoint kind;
`catalogue_version` 0; `operator_key_id` the helper
audit-signing fingerprint (the checkpoint signer field for
checkpoint entries); `event` `audit_checkpoint`; `status
success`; `reason_code ""`; `duration_ms 0`;
`helper_version` current; then the four chain fields, the
signature over the same DSSE PAE and payload type as agent
checkpoints (payload key `helper_version`). A startup
checkpoint is written once per helper start after chain
verification, before accepting requests. Helper checkpoints
are never unsigned.

**Helper signing key and publication.** Generated on first
helper start inside helper state (`audit-signing.key`,
Linux `0600` in the helper-owned directory; the agent has
no access to the private key). The public key is published
atomically, in canonical form, at the agent-readable
location: Linux `/var/lib/sealrun-helper-public/
audit-public-key.pub` (directory `sealrun-helper:sealrun`
`0750`, file `0640`), Windows
`%ProgramData%\Sealrun\helper-public\audit-public-key.pub`
(DACL: SYSTEM/Administrators full — the helper runs as
LocalSystem — plus agent Read, no other ACE). Packaging
creates the directory with exactly those ACLs, preserves it
on upgrade, removes it only on purge. The helper verifies
at every start that the published key matches its private
key and republishes atomically if missing; a mismatched
published key is an audit failure, never silently
overwritten with a different key. The agent never writes
the file. The fingerprint is reported at helper startup on
stderr (`audit signing key_id <fingerprint>`) so an
administrator can pin it out of band; the key attests only
to helper audit heads and authorises nothing.
`sealrun audit verify --audit-log <helper path>` takes the
helper key from that location or from `--public-key` for a
copied log; helper export bundles carry the helper key
under `machine-public-keys/<signer_key_id>.pub` as agent
bundles do.

**Helper failure.** A chain that fails verification at
helper startup, a published-key mismatch, or any audit
write failure means the helper **exits 3** (before accepting
requests at startup; immediately on a mid-run failure) and
reports `audit_chain_invalid` in its own reporting. The
agent therefore observes `helper_unavailable` — not
`helper_rejected` — for a sensitive dispatch attempted
while the helper is down for audit reasons, exactly as
merged audit-failure behaviour presents. Read-only agent
work that never touches the helper is unaffected. Recovery
is the same administrator procedure under the helper
account's layout. The one parameter value anywhere in
either log remains the allowlisted `service_name` in the
helper log.

## Detection limits, stated honestly

| Attack on retained history | Detected? |
|---|---|
| Edit any field of a retained entry | yes: `hash_mismatch` at that entry |
| Delete, insert or reorder retained entries | yes: `seq_gap`, `seq_duplicate` or `prev_hash_mismatch` |
| Rewrite a suffix and recompute every hash | yes, at the next signed checkpoint or head-anchor/export comparison; without any checkpoint, anchor or export covering the suffix, no — a recomputed chain is internally consistent, which is why checkpoints and exports exist |
| Truncate the tail, no anchor or export held | **no**: the remaining prefix is a valid shorter chain; `verify` reports its true head, and only `--expect-head`, the head anchor or an export detects the loss |
| Truncate the tail, head anchor intact | yes: `head_anchor_mismatch` at startup and in `verify` |
| Delete whole retained files beyond rotation policy | indistinguishable from retention; the signed rotation checkpoint anchors what remains |
| Tamper before the migration checkpoint | no, in principle; migration binds the bytes it found |
| Attacker holds the machine identity key and all log copies | no local mechanism detects this; the defence is key protection, exported bundles held elsewhere, and permissions |
| Checkpoint signed by a retired generation whose public record was deleted | `checkpoint_signature_invalid` (unknown `signer_key_id`); retired public-only records are part of the evidence and must be retained/exported |
| External modification detected mid-run after a sensitive dispatch | admission stops and the sensitive result is held, but an in-flight `service.restart` may already have completed: detection after dispatch cannot retroactively cancel it |

## Limitations (stated plainly)

- A truncated prefix with no anchor anywhere is a valid
  chain; `verify` reports its true head. Export on a
  cadence if truncation evidence matters.
- Crash gap unchanged: dying mid-execution before the
  completion write leaves no entry for that outcome
  (entries are fsynced when written; there is no
  started-entry to reconcile against).
- Inter-process concurrency is out of scope: two processes
  appending/rotating one file can interleave or lose
  entries; service mode owns the file exclusively and the
  verifier detects the damage. There is no lock file.
- An older (v1) binary meeting a v2 log rejects
  `schema_version` 2 with its existing `audit_unavailable`
  behaviour — fail-closed, documented, never a mixed-version
  log written by two generations. A v1 entry after the
  migration checkpoint is chain-invalid.
- No remote shipping, syslog, Event Log or journald
  integration, and no server-side audit ingestion: the log
  stays local and the export bundle is carried by the
  administrator. There is no per-entry signature, Merkle
  tree or timestamping authority, by design.

## Reading the log

With standard tools, e.g. one compact object per line:
`jq -c . audit.log` — or, pinned and complete,
`sealrun audit verify` (see above). Corrupt or partial
lines are preserved evidence under the recovery procedure,
not repaired by the agent.
