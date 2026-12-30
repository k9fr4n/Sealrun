# Local audit log

This document describes the local audit log implemented by the
`agent/internal/audit` package and wired into the runner in v0.1
(issue #6): its exact schema, the exactly-one-entry invariant, the
fail-closed semantics, rotation, file handling, and its honest
limitations. The audit log is what makes the trust chain provable:
every execution and every rejection the runner produces appends
exactly one structured entry, correlated by `job_id` to the result
envelope. Phase-2 enrolment (`sealrun enrol`,
[`docs/enrolment.md`](enrolment.md)) appends its own enrolment
entries under the same schema (see "Enrolment entries" below).

## Schema (exact, versioned)

One JSON object per line, UTF-8, LF-terminated, fields always in
this order (Go struct field order), **no `omitempty` anywhere**:
every field is always present, with `0` / `""` / `[]` when not
applicable, so readers never guess whether a field was forgotten.
`schema_version` is always `1` (unchanged by the phase-2 enrolment enum extension, which is an enum extension within the agent's own log, not a schema change).

| Field | Type | Value |
|---|---|---|
| `schema_version` | int | always `1` |
| `ts` | string | completion time, UTC, `time.RFC3339Nano` format |
| `job_id` | string | identical to the result envelope `job_id` (UUIDv4); `""` for enrolment, transport refusal and catalogue sync refusal entries |
| `event` | string | `execution` \| `rejection` \| `enrolment_success` \| `enrolment_failure` \| `result_transmission` \| `certificate_renewal` \| `identity_rotation` \| `trust_rotation_catalogue` \| `trust_rotation_job_signing` \| `trust_rotation_operator` \| `trust_rotation_update` \| `trust_rotation_ca` \| `revocation_catalogue` \| `revocation_job_signing` \| `revocation_operator` \| `revocation_update` \| `revocation_ca` \| `revocation_emergency` |
| `command_id` | string | command ID as requested, verbatim (JSON-escaped); `""` for enrolment entries |
| `catalogue_version` | uint64 | verified catalogue version, `0` if none verified |
| `signer_key_id` | string | verified signer `keyid`, `""` if none; on `result_transmission` entries it is the **machine** key fingerprint (the result signer), never a catalogue/job signer |
| `parameter_names` | []string | sorted parameter names, `[]` if none; never null |
| `parameters_sha256` | string | lowercase hex SHA-256 of the raw params JSON, `""` only if no params bytes at all |
| `status` | string | `success` \| `failed` \| `timeout` \| `rejected` (same vocabulary as the envelope; enrolment uses success/rejected/failed) |
| `reason_code` | string | rejection/failure reason code, `""` on success only |
| `exit_code` | int | identical to the envelope `exit_code` |
| `duration_ms` | int64 | pipeline duration, milliseconds, ≥ 0 |
| `agent_version` | string | `buildinfo.Version` |

Example (success; the hash shown is SHA-256 of `{}`):

```json
{"schema_version":1,"ts":"2026-12-28T20:15:04.123456789Z","job_id":"3f6b0f5e-1234-4abc-8def-0123456789ab","event":"execution","command_id":"system.info","catalogue_version":2,"signer_key_id":"9f2c…(64 hex)","parameter_names":[],"parameters_sha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","status":"success","reason_code":"","exit_code":0,"duration_ms":7,"agent_version":"0.1.0-dev"}
```

Fractional digits in `ts` vary: Go's `RFC3339Nano` trims trailing
zeros; parsers must accept any RFC 3339 form. `ts` is the moment
the outcome is finalised — the same instant as the envelope
`finished_at`, at higher precision; the envelope keeps second
precision.

Catalogue fields follow a verified-only rule: values are logged
only once cryptographically verified. For a missing, invalid,
tampered or unknown-key catalogue the claimed version and key ID
are attacker-controlled and are logged as `0` / `""`. Rollback is
the one exception: the signature *was* verified, only the version
was refused, so a `catalogue_rollback` entry carries the
attempted version and the verified signer.

## Exactly one entry per outcome

Every completed runner pipeline outcome produces **exactly one**
entry — never zero, never two (there is no started/completed
pair). The envelope and the entry are built from the same outcome
values (`job_id`, `status`, `reason_code`, `exit_code`).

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

The sole pinned exceptions:

- **Audit-open failure** (including the pre-execution `Check`
  failure and a `SetLimits` failure, which are treated exactly
  like an open failure): no entry can be written, so there is
  none. The envelope is `rejected` / `audit_unavailable` / exit 3
  and nothing executes.
- **Entry-write failure** (execution or rejection, including
  rotation and fsync failure): the entry is absent or partial,
  and the envelope says so — `failed` / `audit_unavailable` /
  exit 1, never an audited success and never an audited
  rejection. Result `data` already produced is still returned.
- **Enrolment audit-open failure**: no entry can be written, so
  there is none; the CLI outcome is `rejected` /
  `audit_unavailable` / exit 3 and the token is not read
  (pinned in enrolment.md). A config failure before a state
  directory is known also writes no entry (see enrolment.md
  step 1). **Enrolment success-audit-write failure** after the
  artefacts were persisted: no successful entry exists, and the
  CLI says so plainly (`audit_unavailable`, exit 1) instead of
  claiming audited success.
- **CLI usage errors** (exit 2), **help/version**: not pipeline
  outcomes — no entry, and no file is created.
- **Pre-pipeline wiring failures** via the `ImmediateFailure`
  path (default-path resolution or registry registration failure,
  before any audit path is usable): no entry, no file.
- **Process death mid-execution**: no entry. See Limitations.

## Enrolment entries (phase 2)

`sealrun enrol` writes **exactly one** entry per invocation that
gets past audit-open, with the 14 fields above: `job_id: ""`,
`command_id: ""`, `catalogue_version: 0`, `signer_key_id: ""`,
`parameter_names: []`, `parameters_sha256: ""`,
`status: "success"` for `enrolment_success` and `"rejected"`
(trust/config/identity/token/response refusal) or `"failed"`
(transport/local I/O) for `enrolment_failure`,
`reason_code: ""` only on success else the exact registry code
(pure transport and local persistence failures use
`enrolment_rejected` with status `"failed"`), `exit_code`
matching the CLI exit, measured `duration_ms`, the usual
`agent_version` and RFC3339Nano `ts`. This one-shot
administrator-invoked attempt is the single pinned exception to
"transport failures are not rejections": that rule governs
daemon polling (no audit spam per retry); an enrolment attempt
is always audited exactly once. Token, CSR, certificate
contents, job-signing key bytes and response bodies never
appear (the job-signing key id lives in `enrolment.json` and
the CLI success output, not here; `signer_key_id` stays `""`).
The audit writer enforces the enrolment shape: enrolment
events must carry empty `job_id`/`command_id`, while
`execution`/`rejection` keep their non-empty rule (with the one
transport exception below).

## Transport and catalogue sync refusal entries (phase 2)

`sealrun serve` writes rejection entries with the pinned empty
shape (`job_id: ""`, `command_id: ""`, `parameter_names: []`,
`parameters_sha256: ""`, `status: "rejected"`, `exit_code: 3`,
measured `duration_ms`) for exactly these reason codes:
`server_untrusted` (once per refused connection attempt) and
`identity_invalid` (once, when the client certificate expires
mid-run, after which the loop exits 3) from the heartbeat loop,
and catalogue sync refusals (`catalogue_invalid`,
`catalogue_signature_invalid`, `catalogue_unknown_key`,
`catalogue_rollback`, `catalogue_state_invalid`,
`trust_store_invalid`; once per rejected attempt including
startup load). For the transport codes `catalogue_version` and
`signer_key_id` are `0`/`""`; for catalogue codes they follow the
verified-only rule above (rollback carries the attempted version
and verified signer). The audit writer accepts the empty shape
for `rejection` events only with those eight codes in `rejected`
status; every other rejection and every execution keeps the
non-empty `job_id`/`command_id` rule. Transport failures,
protocol violations, successful heartbeats and successful
catalogue syncs (including 304) write no entries. See
[`docs/transport.md`](transport.md) and
[`docs/catalogue-sync.md`](catalogue-sync.md).

## Result transmission entries (phase 2)

Result transmission ([`docs/result-transmission.md`](result-transmission.md))
adds exactly one event value, `result_transmission`; the schema
stays the 14 fields at `schema_version: 1`. One job's story is
its single delivery entry (`execution` or `rejection`) followed
by zero or more `result_transmission` entries with the same
`job_id` and `command_id`. Exactly these outcomes are audited —
enqueue and retryable attempts deliberately are not (transport
failures are not rejections, and per-attempt entries would flood
rotation during an outage and evict delivery history):

| Outcome | `status` | `reason_code` | `exit_code` |
|---|---|---|---|
| acknowledgement (stored or duplicate-same-hash) | success | `""` | 0 |
| conflict (409 different hash — alarm) | failed | `job_state_invalid` | 1 |
| permanent refusal (400/404/422) | failed | `job_invalid` | 1 |
| authentication-failure transition (once per transition) | failed | `server_untrusted` | 3 |
| queue-full transition (once per transition) | rejected | `result_queue_full` | 3 |
| oversize/internal build error (once per job per process) | failed | `job_state_invalid` | 1 |

Field mapping: `job_id`/`command_id` from the queue entry
(queue-full: the refused job), `catalogue_version` from the
payload, `signer_key_id` is the **machine** fingerprint — the
result signer, distinct from the catalogue signer on catalogue
entries and the job-signing key on delivery entries, and the
distinction is what lets an operator attribute each entry to
its trust root — `parameter_names: []` (never null),
`parameters_sha256: ""` (no parameters are involved; the field
is never overloaded with the result hash), `duration_ms` the
POST attempt duration for acknowledgement/conflict/refusal
entries and `0` for transition entries, `agent_version` current,
`ts` RFC 3339Nano. No result `data`, no envelope bytes, no
server-supplied hashes beyond reason codes: the log proves
*that* a result was acknowledged, the queue and job record
prove *what* it was. The writer enforces the correlation shape:
`result_transmission` entries must carry non-empty
`job_id`/`command_id`, like `execution`.

If appending a transmission entry fails (`audit_unavailable`):
an acknowledgement already persisted stands (never
un-acknowledged, never retransmitted to fix the log),
transmission pauses, no new jobs are fetched, and the failure
is reported on stderr until restart. That missing entry is a
documented honesty limit — see
[`docs/result-transmission.md`](result-transmission.md).

## Rotation entries (phase 3, issue #44)

Certificate renewal, identity rotation and trust-anchor
bundle acceptance/rejection add exactly the seven event
values above, in the unchanged 14-field schema
(`schema_version` stays 1). They require empty `job_id` /
`command_id` like enrolment entries. Per-attempt outcome is
`certificate_renewal`; per swap or rollback (and per
retirement deletion) is `identity_rotation`; per bundle
acceptance or rejection is `trust_rotation_<role>`.
Successful outcomes use the merged `success` status and
`rejected` with the pinned reason code on failure; there is
no `accepted` status. `signer_key_id` is the new identity
key id for renewal/rotation events and the bundle signer
key id for trust events (certificate-DER hash for `ca`).
`catalogue_version` is `0` on every rotation event — its
merged meaning (accepted catalogue version) is never
repurposed for bundle versions. Transport failures and
idempotent byte-identical bundle re-fetches produce no
entry. Exactly one entry per attempt outcome, swap or
rollback, and bundle acceptance or rejection. See
[`docs/key-rotation.md`](key-rotation.md).

## Revocation entries (phase 3, issue #45)

Revocation acceptance, rejection and transitions add
exactly the six event values above
(`revocation_<role>` plus `revocation_emergency`), in the
unchanged 14-field schema. They require empty `job_id` /
`command_id` like rotation entries; `catalogue_version` is
`0` on every revocation event (never a list version);
`signer_key_id` is the list signer (certificate-DER hash
for `ca`, empty for `revocation_emergency`);
`parameter_names`/`parameters_sha256` are empty; status is
`success` or `rejected` with exit code 0 or 3. Exactly one
entry per list acceptance (success), per rejected envelope
(role event when the role is known after phase 1, otherwise
the merged `rejection` empty shape with
`trust_store_invalid` — a code the empty-shape set already
allows), per emergency transition (set change, into
malformed with `trust_store_invalid`, out of malformed;
never per reload), per own-certificate transition
(`revocation_ca`, `rejected`, `certificate_revoked`, exit
3), and per server-certificate refusal transition
(`rejection`, `certificate_revoked`, once when refusals
begin for a serial). Artefact rejections keep their merged
shapes with `trust_anchor_revoked` as pinned. The fetch
loop is accept-then-audit like trust synchronisation: a
genuine list stays enforced even if its acceptance entry
cannot be written (reported on stderr; the next fetch is
idempotent and writes no duplicate). See
[`docs/revocation.md`](revocation.md).

## Fail-closed semantics

The audit log is opened **first**, before the trust store loads,
with the default limits (the policy file carrying the configured
limits may be missing or invalid — precisely the cases that must
be logged). Immediately after the policy loads successfully the
runner applies the policy's audit limits via `SetLimits`, so the
completion entry — and any rotation it triggers — uses the
configured bounds; entries for pre-policy rejections are written
under the default limits (bounded and safe).

Before executing, the runner confirms the log is still open
(`Check`: a `Stat` on the open file; no probe byte is ever
written). If the log cannot be opened or checked, nothing
executes: envelope `rejected` / `audit_unavailable` / exit 3,
taking precedence over every other rejection. Opening does not
prove the disk will accept the completion entry (full disk,
quota): a write failure at completion time is reported as
`failed` / `audit_unavailable` / exit 1 with data preserved, as
above. Envelope messages for `audit_unavailable` are fixed
strings with no interpolation of paths, values or OS errors.

The log is owned by the runner (one lazily opened instance,
shared across concurrent `Run` calls; a failed open is not
cached and is retried on the next `Run`). Entries are fsynced
per write, so nothing is lost when the process exits.

## What is never logged

**Parameter values are never logged, for any command, ever, in
v0.1.** There is no sensitivity flag in the parameter schema, so
there is no safe subset to log: names + hash only. Also never
logged: error messages or free text, stdout/stderr, result data,
hostname, or environment data. The reason is carried by
`reason_code` alone.

- `parameter_names`: keys of the params JSON object, sorted
  ascending (byte-wise), duplicates collapsed. If the raw params
  are not a JSON object (invalid JSON, array, scalar — the
  `parameters_invalid` cases), it is `[]`.
- `parameters_sha256`: lowercase hex SHA-256 of the exact raw
  params bytes received (whitespace and key order included — it
  correlates the exact request; it is not a canonical form). Via
  the CLI the raw bytes are the `--params` value, default `{}`.
  Empty/whitespace-only params are normalised to `{}` before
  validation, so through the runner the hash is of the effective
  bytes and is never `""`.

  Caveat: this hash does **not** protect low-entropy values
  against dictionary attack by a reader of the log. Anyone who
  can read the log can brute-force guessable parameter values
  offline. That is another reason the log file must stay
  restricted to the agent account (below).

- `command_id` is logged verbatim as requested, JSON-escaped by
  the encoder (embedded newlines/control characters cannot break
  the one-line invariant). No syntax validation or truncation is
  added.

## Location, flag and permissions

`sealrun run` accepts `--audit-log PATH`. The default audit path
is `<state-dir>/audit.log` (the `--state-dir` value or the OS
default state directory; the file name comes from
`paths.AuditLogFileName`). An explicit `--audit-log` wins over
`--state-dir` for the log location (the state dir still holds
the anti-rollback state). Empty, duplicated, unknown or
value-less `--audit-log` is a usage error (exit 2, no file
created). Help and version create no files.

Parent-directory rule, exactly one case creates directories: if
the audit path is default-derived (state-dir based, including an
explicit `--state-dir`), the runner creates the state directory
if missing with mode `0700` (`MkdirAll`) before opening. An
existing directory's permissions are not changed. If
`--audit-log` is given explicitly, nobody creates the parent —
it must already exist (typo safety); a missing parent is
`audit_unavailable`. The state directory is agent-owned space
the agent may bootstrap; an explicit path is the
administrator's exact instruction. On a stock Linux install,
creating `/var/lib/sealrun` as a non-privileged user will
normally fail until packaging pre-creates it — that failure is
fail-closed by design, and `--state-dir` / `--audit-log` are the
standalone escape hatch. There is never a fallback to a temp or
home directory.

File handling:

- Opened `O_CREATE|O_APPEND|O_WRONLY`, mode `0600` at creation
  (Linux). Never `O_TRUNC`; existing content is never rewritten.
  Existing file permissions are not changed (no chmod).
- Existing content is **not** parsed, validated, repaired or
  truncated, however corrupt. Evidence is preserved; readers
  skip unparseable lines.
- Partial-tail isolation: at open, if the file is non-empty and
  its last byte is not `\n` (crash mid-write), the first write
  prepends a single `\n`, so the partial tail stays its own
  unparseable line and the new entry is clean. This prefix
  counts in the rotation size check. No other repair, ever.
- Durability: `fsync` after every entry; a sync error is a write
  failure. After creating the file or rotating, the parent
  directory is synced best-effort on Linux (ignored on Windows;
  directory-sync alone never fails an outcome).
- Symlinks: no `O_NOFOLLOW` or symlink check in v0.1 (no portable
  stdlib form; the state directory's ownership is the boundary,
  packaging-phase). Documented, not improvised.

**Windows honesty:** `0600` mode bits are largely ignored on
Windows; the file inherits the parent directory's ACL.
Restricting that ACL to the service account is packaging work
(a later phase). Nothing here claims `0600` protection on
Windows. On Linux the created file is `0600` and a created
state directory is `0700`.

## Rotation: exact algorithm and disk bound

Checked **before** each write, under the log mutex, using the
current file size from `Stat` (not a cached counter — external
appends count) and the exact serialised entry length including
the trailing LF (and the partial-tail prefix if pending):

- If `size == 0`: never rotate, even if the single entry exceeds
  `max_size_bytes`. It is written whole: never split, truncated
  or dropped. The next write rotates it away.
- If `size > 0` and `size + entryLen > max_size_bytes`: rotate,
  then write to the fresh file. Equality (`== max`) does not
  rotate.
- Rotation steps, in order: (a) delete any pre-existing
  `<name>.<k>` with numeric `k > max_files` (config shrink since
  last run; non-numeric suffixes such as `audit.log.bak` are not
  ours — never touched); (b) close the active file (mandatory on
  Windows: an open file cannot be renamed); (c) delete
  `<name>.<max_files>` if present; (d) rename descending
  `.(N-1) → .N`, …, `.1 → .2`, so no rename target exists
  (Windows rename does not overwrite); (e) rename
  `<name> → <name>.1`; (f) reopen `<name>` with
  `O_CREATE|O_APPEND|O_WRONLY`, `0600`; (g) best-effort
  directory sync (Linux). Missing intermediate files are fine.
- Rotation failure at any step: the active path is reopened in
  append mode so the log stays usable, and the write fails with
  the `failed`/`audit_unavailable`/exit 1 semantics above. The
  active log is never deleted or truncated to make room.

Disk bound: total audit bytes ≤
`max_size_bytes × (max_files + 1) + one entry`. (Each rotated
file was once an active file bounded by the same rule; the
`+ one entry` is the oversize-single-entry case.)

Retention is by file count only: no age-based retention, no
timestamps in rotated names, no compression. The roadmap's
30-day retention example is **not** v0.1.

Limits live in the policy file (the local administrator's veto
surface the server cannot modify): optional `audit:
{max_size_bytes, max_files}`, defaults 10485760 (10 MiB) and 5,
bounds 65536..1073741824 and 1..50. See
[`docs/policy.md`](policy.md). The catalogue can never widen,
shrink or disable audit bounds.

## Limitations (stated plainly)

- **No hash chain, no tamper-evidence.** Entries are plain JSONL.
  Nothing detects an attacker who can rewrite the file; the log
  is protected only by filesystem permissions/ACLs, and is not
  tamper-proof against the agent account itself or a local
  administrator.
- **Crash gap:** if the process dies mid-execution (kill, power
  loss) before the completion write, that outcome has no entry.
  Entries are fsynced when written, so a completed write
  survives, but there is no started-entry to reconcile against
  afterwards.
- **Inter-process concurrency is out of scope in v0.1:** two
  `sealrun` processes appending/rotating the same file can
  interleave or lose entries on rotation (append atomicity is
  not guaranteed on Windows). There is deliberately no lock file
  (stale-lock denial of service is worse). Standalone use is
  single-invocation; service mode will own the file exclusively.
  Within one process, one mutex serialises all writes and
  rotations on the shared log.
- **No reading/query command:** v0.1 writes only. Operators read
  the file with standard tools; there is no `sealrun audit`
  subcommand, no remote shipping, syslog, journald or Windows
  Event Log integration.

## Reading the log

With standard tools, e.g. one compact object per line:

```bash
jq -c . audit.log
```

Corrupt or partial lines are preserved evidence, not repaired:
readers must skip unparseable lines rather than treating them as
entries, and must not assume the file ends with a complete line
after a crash.
