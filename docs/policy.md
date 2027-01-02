# Local policy

This document describes the local policy implemented by the
`agent/internal/policy` package in v0.1: what it is, where the file
lives, its exact format, how authorisation decisions are made, what
the limits mean, and what is deliberately not enforced by code yet.

## Purpose and place in the trust chain

Sealrun's promise (threat model §1) is that a compromised server, or
any actor controlling the transport, cannot cause the agent to
execute a command unless, among other conditions, the command is
**authorised by the machine's local policy**, which the server cannot
modify. The local policy is the machine-local veto in the trust
chain:

- the **binary** must implement the command (commands are compiled
  into the agent; the catalogue contains no execution definition);
- the **signed catalogue** must declare the command, its platforms,
  its risk level, its parameter schema and its maximum duration —
  a catalogue signature is not by itself an execution authorisation,
  and the catalogue can never widen local policy;
- the **local policy** (this document) must list the command ID and
  the command's risk must be acceptable in v0.1;
- the parameters must satisfy the catalogue schema.

The catalogue can only activate commands already in the binary, and
listing a command in the local policy never overrides catalogue
absence, binary absence, a platform mismatch or a parameter schema
failure. Conversely, the catalogue cannot widen the policy: a
command the catalogue declares sensitive is refused even if listed,
and a catalogue timeout above the policy values is capped, never the
reverse.

In v0.1 this issue delivers the policy as a **library only**
(load + strict validation + authorisation decision + limit
computation). The runner that wires catalogue + policy + commands
and actually enforces the limits is #5; the audit log that records
rejection reasons (and consumes this file's `audit:` limits) is
#6; and the end-to-end negative tests are #7. Nothing in this
document should be read as claiming the #7 proof.

> Policy `version` 2 adds data sensitivity, field opt-ins, log
> sources, check types, a read-only hourly cap and the `operate` risk.
> See [command contracts](command-contracts.md). The tables below
> describe version 1 files, which remain accepted.

## Default location, and no environment variables

The default policy location is `<config>/policy.yaml`:

| OS | Location |
|---|---|
| Linux | `/etc/sealrun/policy.yaml` |
| Windows | `%ProgramData%\Sealrun\policy.yaml` |

(Wiring that default path into the binary happens in #5; the library
in #4 only loads the path it is given.)

There is **no configuration via environment variables, ever**: no
environment variable overrides the path, the mode, the allowlist or
any limit. The library reads only the single path passed to `Load`;
it performs no config-file discovery and no searching of parent
directories. `Load` follows symlinks — configuration management
legitimately symlinks config — but the target must be a regular file
within the size limit below.

## File format: exact schema

The policy file is YAML, UTF-8 without BOM, LF or CRLF line endings,
**at most 65536 bytes** (64 KiB; a file of exactly 65536 bytes is
acceptable if otherwise valid, 65537 bytes is invalid before any
parsing). The top level is a single mapping with exactly the fields
below; there are no others in v0.1.

| Field | Type | Required | Default | Rule |
|---|---|---|---|---|
| `version` | integer | yes | — | exactly `1`, `2` or `3` |
| `mode` | string | yes | — | exactly `read-only` or `operate` (lowercase) |
| `allowed_commands` | list of strings | yes | — | may be empty (`[]`); see ID rules below |
| `limits` | mapping | no | all defaults below | only the four fields below |
| `limits.max_parallel_jobs` | integer | no | `1` | 1..16 |
| `limits.default_timeout_seconds` | integer | no | `30` | 1..3600; validated but reserved for future job duration requests (phase 2) — **no effect on execution in v0.1** |
| `limits.max_timeout_seconds` | integer | no | `300` | 1..3600, and `default ≤ max` after defaults are applied |
| `limits.max_output_bytes` | integer | no | `1048576` (1 MiB) | 1024..67108864 (1 KiB..64 MiB) |
| `audit` | mapping | no | both defaults below | only the two fields below (#6) |
| `audit.max_size_bytes` | integer | no | `10485760` (10 MiB) | 65536..1073741824 (64 KiB..1 GiB) |
| `audit.max_files` | integer | no | `5` | 1..50 rotated files (`audit.log.1` … `.N`); the active file is extra |

Complete annotated example (this is the shipped example in
`docs/examples/policy.yaml`, plus the comments merged inline):

```yaml
version: 1
mode: read-only
allowed_commands:
  - system.info
limits:
  max_parallel_jobs: 1
  default_timeout_seconds: 30
  max_timeout_seconds: 300
  max_output_bytes: 1048576
```

Rules that are part of the schema:

- `version`, `mode` and `allowed_commands` are **required**: absent
  is invalid. There is no implicit default mode and no implicit empty
  allowlist — a truncated or wrong file fails loudly rather than
  silently becoming a valid policy. `allowed_commands: []` is
  present-and-empty: valid, and refuses every command.
  `allowed_commands:` with no value (YAML null) is invalid, as is an
  explicit null for **any** known field, including `limits` and each
  limit. Omitting `limits` entirely, or omitting individual limit
  fields, is the only way to get defaults.
- Integers are decimal integers only, written as YAML integers: `30`
  yes; `"30"`, `30s`, `10MB`, `30.0`, `true`, `0x1e`, `036`, `+30`,
  `3_0` are all invalid (units live in the field names, never in
  values). Strings are YAML strings (plain or quoted, both fine)
  with exact, case-sensitive values: `Read-Only`, `readonly`,
  `operate ` (trailing space), `yes` are invalid modes.
- Bounds are inclusive and checked **after** defaults, and are never
  clamped: for example `default_timeout_seconds: 400` alone is
  invalid because the defaulted `max_timeout_seconds` is 300 and
  `default ≤ max` fails, while `default_timeout_seconds: 400` with
  `max_timeout_seconds: 900` is valid. Out-of-bounds is
  `policy_invalid`, never silently rewritten to the bound.
- Unknown fields at any level are invalid, explicitly including the
  roadmap examples `execution`, `trust`, `run_as`, `agent`,
  `server`, `catalog`, `logging`. The `audit` field (#6) is known
  and defined below; unknown fields *inside* `audit:` are invalid
  like everywhere else.

### Version 2 additions: `data:`, `logs:` and `checks:` (#58, #68)

A `version: 2` file may add `data:` (`max_sensitivity` plus the six
`allow_*` opt-ins, all defaulting off / to `operational`, as pinned
in `docs/command-contracts.md`), `logs:` (`allowed_sources`,
default `[system]`), and `checks:`:

```yaml
checks:
  allowed_types: [disk_free_percent]   # default [] — nothing runs
```

`checks.allowed_types` is an exact-match list drawn from the nine
compiled check types (`disk_free_percent`, `service_state`,
`certificate_expiry`, `security_updates_pending_age`,
`reboot_pending_age`, `memory_used_percent`, `cpu_used_percent`,
`antivirus_state`, `server_contact_age`); duplicates, unknown
names, wildcards, and more than nine entries are `policy_invalid`.
The empty default is the deliberate-enablement sequence of issue
#68: a machine runs local checks only for types its administrator
listed here, and only while the type's data sensitivity fits
`data.max_sensitivity` (with the default `operational` ceiling,
`certificate_expiry` and `antivirus_state` additionally require
`sensitive-data`). Policy can only subtract: it cannot add a
check, a type, or a wider parameter bound, and checks never
consult `allowed_commands`. See
[docs/local-checks-events.md](local-checks-events.md).

### Version 3 additions: `operations:`, windows and family ceilings (phase 4B)

A `version: 3` file may add the long-operation sections. Versions
1 and 2 keep exactly their grammars — any version 3 field in a
v1/v2 file is `policy_invalid` — and every version gets the same
refuse-by-default values below when the sections are omitted.
Deploy policy v3 only **after** upgrading agents to 4B.1: an
older agent meeting a v3 file fails closed with `policy_invalid`
and executes nothing under it.

```yaml
version: 3
mode: operate
allowed_commands: [system.reboot, updates.install, process.terminate]
operations:
  max_concurrent: 1                 # 1..4, default 1 (admitted+scheduled+running)
  maintenance_windows:              # at most 14, default []
    - days: [mon, tue]              # non-empty unique subset of mon..sun
      start: "02:00"                # HH:MM, zero-padded, UTC by definition
      end: "04:00"                  # after start, same day (no midnight crossing)
sensitive_processes: []             # at most 64 exact names, default []
updates:
  allowed_categories: []            # subset of security|critical|other, default []
  allow_reboot: false               # default false
  max_updates_per_operation: 50     # 1..200, default 50
reboot:
  max_delay_seconds: 604800         # 60..604800, default 604800
process:
  allow_force: false                # default false
```

Rules (all `policy_invalid`, never clamped): window `start`/`end`
match `HH:MM` exactly with `end` after `start`; duplicate windows
(same day set, start and end) are invalid while overlapping
windows union; `sensitive_processes` names match
`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` exactly (no wildcard or path);
categories are unique members of the closed set. Evaluation is
pure UTC: an instant is inside when its UTC weekday is listed and
`start <= time < end` (start inclusive, end exclusive).
`system.reboot` needs its `execute_at` inside a window (re-checked
at execution against then-current policy); `updates.install`
needs to start inside one and may complete up to 120 minutes
after it ends; the other families need no window. With the
defaults above, `system.reboot` is refused
(`maintenance_window_closed`, empty windows), `updates.install`
is refused (no category, no window) and `process.terminate` is
refused (empty `sensitive_processes`, `process.allow_force`
false) even when catalogued and allowlisted: opening each
capability is a deliberate local administrator act. For
`process.terminate` (issue #71) the exact `sensitive_processes`
entry and, for forced requests, `process.allow_force: true`
are checked at pipeline step 12b before any platform read
(`policy_sensitive_not_authorised` otherwise, authorisation
unconsumed), independently of the helper's own
`allowed_processes` / `allow_force_terminate` veto; both
sides must say yes. Downgrading an agent below 4B.1 while
operations are non-terminal is unsupported — drain them (or
cancel a scheduled reboot) first. See
[docs/long-operations.md](long-operations.md).

### Audit limits: the `audit:` section (#6)

```yaml
audit:                  # NEW in #6, optional
  max_size_bytes: 10485760
  max_files: 5
```

- `audit` and each of its fields are independently optional;
  omitted = default (`max_size_bytes` 10485760 / 10 MiB,
  `max_files` 5). An explicitly present `0`, negative,
  non-integer, or out-of-bounds value is `policy_invalid` —
  omitted is distinguished from explicit zero with pointer
  fields in the raw decode struct. Bounds are inclusive:
  `max_size_bytes` 65536..1073741824, `max_files` 1..50.
- `max_files` is the number of **rotated** files kept
  (`audit.log.1` … `audit.log.N`); the active file is extra.
  There is no way to disable rotation or keep zero rotated
  files in v0.1. Retention is by file count only — no age-based
  retention (the roadmap's 30-day example is not v0.1).
- Unknown fields inside `audit:` are rejected by strict
  decoding, like everywhere else; duplicate keys and multiple
  documents likewise. The policy package validates the bounds
  at load time and reports `policy_invalid`; it exposes the
  values as plain fields (`AuditLimits()`), with no `audit`
  import (the bounds constants exist on both sides,
  cross-referenced and tested on both sides).
- Schema version stays `1`. Backward compatibility: a #6 binary
  accepts a pre-#6 policy (no `audit:`). A pre-#6 binary rejects
  a policy containing `audit:` as unknown-field — fail-closed,
  which matters for downgrades: expect a downgrade to refuse
  everything until the section is removed.
- Audit configuration lives in the policy file because the
  policy is the local administrator's veto surface the server
  cannot modify; the catalogue can never widen, shrink or
  disable audit bounds. See [`docs/audit-log.md`](audit-log.md)
  for the rotation algorithm and the disk bound
  (`max_size_bytes × (max_files + 1) + one entry`).

### `allowed_commands` entries

Entries are **exact command IDs**, each matching
`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$` (the catalogue ID pattern) and
at most 128 characters. At most 256 entries are allowed, duplicates
are invalid, and:

- **No wildcards in v0.1**: `*`, `system.*`, `system.**`,
  `system.info*` are invalid entries (the whole file is invalid),
  never patterns to expand.
- An entry that is a syntactically valid ID but is **not in the
  catalogue and/or not implemented in the binary is allowed and
  inert**: loading does not know the catalogue, and pre-provisioning
  a policy before a catalogue/binary update is a legitimate
  administrator workflow; the catalogue and binary gates in the
  runner still apply. No warning is emitted (the library does not
  log).
- **Typo warning:** because of the previous point, a typo'd ID in
  `allowed_commands` silently authorises nothing. Double-check every
  ID against the catalogue you expect to receive.

### Strict YAML structure

All of the following are invalid (`policy_invalid`): syntax errors;
empty file; whitespace/comments only; top level not a mapping (list,
scalar, null); `limits` not a mapping; `allowed_commands` not a
list; multiple YAML documents (a second document, even empty after
`---`, is invalid; a single leading `---` is allowed); duplicate
mapping keys at any level; anchors, aliases and merge keys (`<<`)
anywhere; explicit YAML tags (`!!str`, `!foo`); non-string or
complex mapping keys; tabs used for indentation; invalid UTF-8; a
UTF-8 BOM. Comments and blank lines are fine.

Validation is two passes over the same bytes: a structural pass over
the YAML node tree (document count, mapping keys, anchors, aliases,
merge keys, tags, duplicate keys, known fields, and the exact
decimal-integer/string node forms), then a typed strict pass
(`KnownFields`) with pointer fields so presence vs absence is
observable, then required-field, enum, ID, duplicate-entry, count
and bounds validation, then defaults. Either pass failing is
`policy_invalid`.

## Authorisation: the exact table

`Authorize` checks, in this precedence order: (1) the command
descriptor is well-formed, (2) the command ID is listed, (3) the
risk is acceptable in v0.1. The first matching refusal wins, so the
reason code is deterministic when several apply. `Platforms` and
`Parameters` are not the policy's business (platform and schema
checks belong to the runner/catalogue) and are ignored here. A
malformed descriptor (ID not matching the ID pattern, risk not
exactly `read-only`/`sensitive`, or catalogue timeout outside
1..3600) is refused with `catalogue_invalid` and no echoed fields,
before the allowlist check.

| Mode | `cmd.Risk` | Listed | Result |
|---|---|---|---|
| read-only | read-only | yes | **allow** |
| read-only | read-only | no | refuse `policy_command_not_allowed` |
| read-only | sensitive | yes | refuse `policy_sensitive_not_authorised` |
| read-only | sensitive | no | refuse `policy_command_not_allowed` (precedence: allowlist first) |
| operate | read-only | yes | **allow** |
| operate | read-only | no | refuse `policy_command_not_allowed` |
| operate | sensitive | yes | refuse `policy_sensitive_not_authorised` |
| operate | sensitive | no | refuse `policy_command_not_allowed` |

**Operate-mode warning, in plain language:** in v0.1, `operate`
grants **nothing extra**. Sensitive commands are refused in both
modes, because there is no operator-signed authorisation mechanism
yet (ADR 0004 puts sensitive commands and operator authorisation out
of v0.1). `operate` is parsed and preserved so the file format does
not change when the mechanism arrives — but today a sensitive
command listed in an `operate` policy is still refused, with the
message stating that operator authorisation is not available in this
version. Do not write `mode: operate` expecting it to enable
anything sensitive in v0.1.

Refusal messages are pinned templates (the command ID is echoed only
after it has passed the ID-pattern check, never unvalidated input):

- not listed: `command "<id>" is not allowed by local policy`
- sensitive, read-only mode: `command "<id>" is sensitive and policy mode is read-only`
- sensitive, operate mode: `command "<id>" is sensitive and operator authorisation is not available in this version`

On refusal the returned error is a rejection whose code equals the
decision's reason code; on allow the error is nil and the reason
code is empty. No other combination occurs.

## Fail-closed behaviour and reason codes

Loading is fail-closed. There is no fallback policy, no partially
filled policy and no degraded mode: on any error the loaded policy
is nil, an invalid or missing policy refuses **all** execution, and
defaults are never used as a fallback for a broken file (defaults
apply only to omitted optional fields in an otherwise valid file).

| Code | Meaning |
|---|---|
| `policy_missing` | The policy file does not exist (including a dangling symlink or a missing parent directory). Message: `policy file is missing`. |
| `policy_invalid` | Everything else wrong: unreadable file (permission), not a regular file, too large, invalid UTF-8/BOM, syntax error, schema or bounds violation. Message: `policy is invalid: <field-or-rule>` naming the field or rule, never the offending value. |
| `policy_command_not_allowed` | The command ID is not in `allowed_commands` (including when the allowlist is validly empty). |
| `policy_sensitive_not_authorised` | The command is listed but sensitive; refused in both modes in v0.1 (see the operate-mode warning above). |

`catalogue_invalid` also appears from authorisation for a malformed
command descriptor (a programming-error guard; a verified catalogue
can never produce one). Error messages contain no file content, no
raw parser error text, no allowed-command list and no parameter
values — parser errors can echo values, so they are discarded.

In the standalone v0.1 slice there is no daemon startup to fail:
"causes startup to fail" is interpreted as "`Load` fails, and the #5
runner must therefore refuse execution (exit 3) without running
anything". That runner behaviour is proven in #5/#7, not here; the
audit entry recording the logged reason is #6 (`docs/audit-log.md`).

## Limits semantics: what is computed vs what is enforced

| Limit | This library (#4) | Runner (#5, later) |
|---|---|---|
| `max_parallel_jobs` | validate 1..16, expose via `Limits()` | semaphore honouring it |
| `default_timeout_seconds` | validate only (reserved for future job duration requests, phase 2; **no effect in v0.1**) | — |
| `max_timeout_seconds` | validate, compute `EffectiveTimeout` with the catalogue maximum | context deadline from `EffectiveTimeout`; expiry → `execution_timeout`, exit 1 |
| `max_output_bytes` | validate, expose via `Limits()` | serialised `data` larger than the cap → `output_too_large`, exit 1, data null |
| `audit.max_size_bytes`, `audit.max_files` (#6) | validate (65536..1073741824, 1..50; omitted = defaults), expose via `AuditLimits()` | runner applies them with `SetLimits` after policy load; size-based rotation with the pinned disk bound |

`EffectiveTimeout(cmd)` is exactly
`min(cmd.MaxTimeoutSeconds, limits.MaxTimeoutSeconds)` seconds, for
a well-formed descriptor and a non-nil policy; `0` otherwise (nil
policy or malformed descriptor). `default_timeout_seconds` plays no
part in the computation. Worked examples:

| Catalogue max | Policy default | Policy max | Effective timeout |
|---|---|---|---|
| 10 | 30 | 300 | 10s (catalogue binds) |
| 600 | 30 | 300 | 300s (policy binds) |
| 600 | 400 | 900 | 600s (catalogue binds) |
| 3600 | 3600 | 3600 | 3600s |

Honest split: #4 proves validation, computation and non-widening
(no policy value makes `EffectiveTimeout` exceed the catalogue
maximum, and no policy value authorises a sensitive or unlisted
command; there is no "unlimited" value — 0, negative and
above-bound values are invalid input, not sentinels). The
*effective bounding of a real execution* (deadline, output cap,
concurrency) is enforced and proven by #5 and end-to-end by #7.

**`default_timeout_seconds` has no effect on execution in v0.1.** It
is validated and reserved for future job duration requests
(phase 2); changing it alone changes nothing today.

A zero effective timeout must never be treated as "no timeout": the
runner authorises first and never executes on a refusal or on a
zero effective timeout.

## Immutability and file permissions

No code path writes the policy: the policy package contains no file
creation, writing, chmod, rename or removal, `Load` opens read-only,
and a test proves the file's bytes are unchanged and no sibling
files appear after load. A loaded `Policy` is immutable (unexported
fields, no setters; `AllowedCommands` returns a copy in file order,
`Limits` a value copy), there is no reload or hot reload — a policy
change takes effect on the next process invocation — and the
catalogue cannot modify the policy (unknown catalogue fields are
already rejected, and the catalogue package does not import the
policy package). There is no CLI, flag, environment variable or API
to edit the policy. The only writer is the local administrator with
a text editor — by design (threat model §3 assumption 5: the local
administrator who writes the policy is trusted; the policy is a
veto, not a boundary against them).

**Expected permissions — documented, NOT checked in code in v0.1.**
Owner/ACL inspection would need platform APIs and would break
standalone use; packaging enforces permissions later. This document
states the expectation rather than implying a check, and a
world-writable policy file still loads in v0.1:

- Linux `/etc/sealrun/policy.yaml`: owned by root (or
  `root:sealrun`), mode `0640`, directory `0750` — the service
  account reads, only administrators write.
- Windows `%ProgramData%\Sealrun\policy.yaml` ACL: Administrators
  and SYSTEM full control, the Sealrun service account read-only,
  standard users no write (and preferably no read: the allowlist is
  inventory information). A non-privileged local user must not be
  able to modify the policy (threat model §4.5).

Standalone note: whoever can write the policy file and invoke the
binary locally is the local administrator; that is the threat
model's assumption, not a bypass. Service-mode packaging later fixes
paths and ACLs.

## Editing the file as an administrator

Edit the file with a text editor. There is no validation CLI yet
(no `policy validate`/`policy show` command in v0.1): a mistake
refuses everything rather than allowing anything (fail-closed), so
**keep a known-good copy** before editing, and expect a restart of
the invoking process — the change takes effect on the next
invocation, not live. The shipped `docs/examples/policy.yaml` is an
example only: it is not installed, embedded or read automatically
and is never used as a fallback (a missing file stays
`policy_missing`, never silently becomes the example). Copy it to
the config location above, edit it, and protect it with the
permissions above.

## Not in v0.1

Wildcards and patterns in `allowed_commands` (`system.*`), per-signer
permissions, `trust.trusted_signers`, `run_as`, rate limiting/quotas
beyond the four pinned limits, and per-command limit overrides are
**not available in v0.1**; they appear only in the roadmap's later
phases (§6.3/§11 examples are background, not the v0.1 format). A
policy file copied from the roadmap §6.3 example will be rejected as
invalid (unknown fields such as `execution`, `trust` and `run_as`) —
that rejection is correct v0.1 behaviour, not a bug.
