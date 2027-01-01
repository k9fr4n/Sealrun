# `logs.query`: bounded log query

`logs.query` returns one bounded, paginated page of log
entries from a small enumerated set of operating-system
log sources. It is the most confidentiality-sensitive
read-only command: a log message is free text written by
arbitrary software and routinely contains user names,
file paths, network addresses, tokens and business data.

Sealrun makes **no redaction promise**. No filter can
prove a message secret-free, and this command performs no
redaction or secret scrubbing of any kind. The protection
is structural instead: enumerated sources only, a local
source allowlist, metadata by default, message text only
behind two independent local opt-ins, strict bounds, and
no server-supplied query language. Enabling message text
is a data-protection decision for the machine owner.

## Contract

| | |
|---|---|
| Command | `logs.query` |
| Risk | `read-only` |
| Data sensitivity | `sensitive-data` |
| Platforms | Linux, Windows |
| Schema versions | 1 (parameters and result) |
| Registry timeout | 30 s (catalogue/policy may only tighten) |
| Registry output cap | 131072 bytes (may only tighten) |
| Rate interval | 30 s (burst 5, then one per 30 s; global read-only cap 120/h) |
| Capability | `command.logs.query.v1` |
| Operator authorisation | never required, never accepted |
| Privileged helper | never contacted |

Because the command is `sensitive-data` and
`data.max_sensitivity` defaults to `operational`, a
default policy refuses `logs.query` entirely, metadata
included. Timestamps, providers, event identifiers and
levels are themselves revealing (service failures, logon
patterns, incident timing), so there is no metadata
carve-out below `sensitive-data`.

## Parameters

All fields are optional; absent means the default. The
effective parameters (defaults applied) are what policy
checks, the cursor binding and the audit digest use.
Unknown fields, duplicate keys, wrong types,
non-integer numbers and out-of-enum or out-of-bounds
values are `parameters_invalid`. No value is normalised,
trimmed, lower-cased or coerced: `"System"` and
`" system"` are invalid, and so is a `null` cursor (the
convention of every paginated sibling command).

| Field | Type | Default | Bounds / enum |
|---|---|---|---|
| `source` | string | `"system"` | `system`, `security`, `application`, `auth`, `journal` |
| `window_seconds` | integer | `3600` | 60 to 86400 inclusive |
| `min_level` | string | `"warning"` | `debug`, `info`, `warning`, `error`, `critical` |
| `limit` | integer | `100` | 1 to 200 inclusive |
| `cursor` | string | `""` | opaque, at most 512 characters; empty means first page |
| `include_message` | boolean | `false` | — |

`window_seconds` defines the half-open window
`[collected_at - window_seconds, collected_at)` from the
agent clock at execution start. Entries timestamped in
the future are excluded; only entries more than 300
seconds beyond `collected_at` (clock-skew tolerance) are
additionally counted as invalid source data. The window
never exceeds 24 hours.

`min_level` is a floor on the normalised severity order
`debug < info < warning < error < critical`. An entry
whose level cannot be determined is normalised to
`info` and therefore excluded by the default `warning`
floor; it is never promoted.

## Result

```json
{
  "schema_version": 1,
  "collected_at": "2026-12-30T18:00:00Z",
  "partial": false,
  "unavailable": [],
  "source": "system",
  "window_start": "2026-12-30T17:00:00Z",
  "window_end": "2026-12-30T18:00:00Z",
  "items": [
    {
      "timestamp": "2026-12-30T17:59:41Z",
      "source": "system",
      "level": "error",
      "event_id": "7036",
      "provider": "Service Control Manager",
      "message": null,
      "message_truncated": false
    }
  ],
  "page": { "limit": 100, "returned": 1, "next_cursor": null, "truncated": false }
}
```

Per item exactly seven fields: `timestamp`, `source`
(the effective source, repeated so forwarded items stay
attributable), `level`, `event_id` (string or null, at
most 128 bytes), `provider` (string or null, at most 256
bytes), `message` (string or null, at most 1024 bytes)
and `message_truncated`.

`message` is non-null only when `include_message` was
true and policy allowed it. When messages are off,
`message` is null and `message_truncated` is false for
every item, and the backend does not render message text
at all: on Windows only system properties are read (no
message formatting call), on Linux the parser extracts
timestamp, level and provider tag without copying the
remainder into the result path beyond the keyword check.

Truncation is by bytes on a UTF-8 rune boundary.
Invalid UTF-8 is replaced with U+FFFD before capping;
control characters other than tab are stripped from
`provider` and `message`. Nothing else is transformed.

Order is deterministic: `timestamp` descending, then
`source` ascending, then `event_id` ascending bytewise
with nulls last, then `provider` ascending bytewise
with nulls last, then severity rank descending.
Remaining ties (identical metadata) are broken by a
backend-internal fingerprint of the raw entry that is
never returned.

The serialised data object never exceeds the effective
`max_output_bytes`. If a full page would, items are
dropped from the end until it fits, `page.truncated` is
true, and `next_cursor` resumes after the last returned
item.

## Pagination and the cursor

The cursor is an opaque base64url string of at most 512
characters. It binds by SHA-256 hash the exact effective
filter set (`source`, `window_seconds`, `min_level`,
`include_message`) and the fixed `window_start` /
`window_end` of the first page, and carries the count of
already-returned items, the identity hash of the last
returned item's sort tuple, and a fingerprint chain over
the returned prefix. It contains no message text, no
provider string and no path. `limit` is deliberately not
bound: page size may change between pages.

A cursor whose binding does not match, or that is
malformed, oversized or of an unknown format version, is
`parameters_invalid`. The server cannot transplant a
cursor across sources, levels, windows or the message
flag to widen a query.

Resumption re-scans the same fixed window and skips the
items already returned. This is position resumption, not
snapshot isolation: entries appended, rotated or deleted
between pages can cause an item to be repeated or
skipped. What is guaranteed: the window never widens,
the filters never change, ordering within each page is
deterministic on a static source, and pagination over a
static source returns every matching item exactly once.

`next_cursor` is non-null exactly when at least one more
matching item exists beyond the returned page (or was
dropped by the byte cap). `page.truncated` is true
exactly when the byte cap or a backend scan cap cut the
page short while more data may exist; it is not a
synonym for "more pages exist".

## Local policy

Checked in the agent pipeline before any log source is
touched; the first failure decides:

1. `logs.query` in `allowed_commands`, else
   `policy_command_not_allowed`.
2. `data.max_sensitivity` is `sensitive-data`, else
   `policy_data_not_allowed`.
3. The gated field `include_message` (step 12b, same
   refusal code as the source gate below, so their
   relative order is not observable): when the parameter
   is true, `data.allow_log_messages` must be true **and**
   `data.max_sensitivity` must be `sensitive-data`, else
   `policy_data_not_allowed`. Both conditions are
   required; neither substitutes for the other.
4. `source` must be an exact member of
   `logs.allowed_sources`, else `policy_data_not_allowed`.
   The default `["system"]` refuses `security`,
   `application`, `auth` and `journal` until a local
   administrator opts each in by name. Policy parsing
   rejects duplicates, unknown enum values and (by
   construction, against the five-value set) more than
   five entries as `policy_invalid`.
5. Rate limit: burst 5, then one execution per 30
   seconds, inside the global 120 read-only executions
   per hour, else `command_rate_limited`. The rate check
   consumes budget only for jobs that passed the steps
   above.

`mode: read-only` does not refuse this command;
`mode: operate` grants it nothing extra.

Metadata-only enablement (the recommended posture):

```yaml
version: 2
mode: read-only
allowed_commands:
  - logs.query
data:
  max_sensitivity: sensitive-data
logs:
  allowed_sources:
    - system
```

With message text (handle with care — messages may
contain secrets and personal data, and Sealrun performs
no redaction):

```yaml
version: 2
mode: read-only
allowed_commands:
  - logs.query
data:
  max_sensitivity: sensitive-data
  allow_log_messages: true
logs:
  allowed_sources:
    - system
    - security
```

## Source mapping

### Windows

Native Event Log API (`EvtQuery`, `EvtNext`, `EvtRender`,
`EvtFormatMessage` only when allowed, `EvtClose` in
`wevtapi.dll`, through standard-library lazy DLL
bindings). No shell, no event-log utility, no WMI, no COM.

| `source` | Channel |
|---|---|
| `system` | `System` |
| `security` | `Security` |
| `application` | `Application` |
| `auth` | `Security`, restricted to event IDs 4624, 4625, 4634, 4647, 4648, 4672, 4776, 4778, 4779 |
| `journal` | not supported on Windows (`not_supported` partial) |

The XPath predicate is compiled locally from the
validated enums and window only. Its shape is fixed:

```text
*[System[(Level>=1 and Level<=N) and TimeCreated[@SystemTime>='START' and @SystemTime<'END']]]
```

with `N` from the compiled level table (critical 1,
error 2, warning 3, info 4, debug 5), and an explicit
`or Level=0` clause exactly when the bound admits info
(level 0 "log always" is treated as info). For `auth` a
compiled `(EventID=4624 or ...)` clause from the fixed
set is added. No server-supplied string ever enters the
query; reverse-chronological order is requested so the
first page is the newest. At most 10000 candidate events
are examined per job; hitting the cap yields a
`truncated` partial, never a pretence of completeness.
Level mapping: 1 critical, 2 error, 3 warning, 4 info,
5 debug, 0 and any other value info (never promoted).

Access denied opening a channel (the common case for
`Security` under the unprivileged agent) yields a
successful partial result with `permission_denied`; a
missing channel yields `not_found`; other API failures
yield `source_unavailable`. No error string, channel
path or account name is copied into the result or audit.
A message-rendering failure for one event yields a null
message for that item and one aggregated
`{field: "message", reason: "invalid_source_data"}`
entry; it does not fail the query.

### Linux

Bounded tail reading of enumerated files only. No glob,
no directory listing, no server-influenced path.

| `source` | Files (in order) |
|---|---|
| `system` | `/var/log/syslog`, falling back to `/var/log/messages` only when `syslog` does not exist |
| `application` | the same pair, same order (application entries live in the general syslog file on the supported distributions) |
| `security` | `/var/log/auth.log`, falling back to `/var/log/secure`; every entry returned |
| `auth` | same pair, keeping only provider tags `sshd`, `sudo`, `su`, `login`, `systemd-logind`, `PAM`, `polkitd` |
| `journal` | not read in version 1 (`source_unavailable` partial, see below) |

The selected path is checked with `lstat` before
opening: it must be a regular file, or a symlink whose
resolved target is a regular file under `/var/log/`.
Devices, FIFOs, sockets, directories and symlink escapes
are refused as `source_unavailable`. The file is opened
read-only; the agent never writes, truncates or rotates
it.

Reading is a bounded tail scan: at most the last 16 MiB
of the file, at most 200000 lines examined, at most 8192
bytes per line. Longer lines are skipped and reported
(`truncated`). When the tail cap prevents reaching
`window_start`, the result is partial with the same
`truncated` entry rather than implying the log was
quiet. After the current file, the single plain rotated
sibling `<path>.1` is read under the same caps when the
current file's coverage does not reach `window_start`;
compressed rotations are never opened. If the file's
inode or size changes incompatibly during the read
(size shrink, inode replacement), the read is discarded
and retried once; a second inconsistency yields a
`source_unavailable` partial. An unreadable `.1` yields
its partial entry while current-file items are still
returned. Neither candidate existing yields `not_found`;
permission denied (the common case for `auth.log` /
`secure` under the unprivileged agent) yields
`permission_denied`. Partial success is the honest
answer; elevation is never the answer.

Two line shapes are parsed; everything else is skipped,
counted and aggregated into `invalid_source_data`:

1. RFC 3164 style: optional `<PRI>`, `Mmm dd hh:mm:ss`,
   hostname, tag with optional `[pid]`, colon, remainder.
   The year is inferred as the most recent year placing
   the timestamp at or before `window_end`; a line whose
   inferred timestamp falls outside the window is simply
   out of window, not invalid. The timestamp carries no
   zone and is treated as UTC like every collected time.
2. ISO 8601 style: optional `<PRI>`, RFC 3339 timestamp
   with offset, hostname, tag with optional `[pid]`,
   colon, remainder (the rsyslog `RSYSLOG_FileFormat`
   shape). Offsets are converted to UTC.

Level comes from the `PRI` severity when present
(0-2 critical, 3 error, 4 warning, 5-6 info, 7 debug),
else from a compiled keyword table matched at the start
of the remainder (`emerg`, `alert`, `crit`, `err`,
`error`, `warn`, `warning`, `notice`, `info`, `debug`,
case-insensitive, followed by a non-letter), else
`info`. The hostname is parsed for shape and discarded;
`event_id` is always null on Linux; `provider` is the
tag without the pid.

### The journal limitation

`source: "journal"` is an honest partial on both
platforms (`not_supported` on Windows,
`source_unavailable` on Linux): the systemd journal
binary format is not parsed in version 1, and no
external tool or library is invoked. Journal-only
systems should enable syslog forwarding to a file or
wait for a later issue.

## Partial results: what to do about each

Source-level problems are partial results, not job
failures. The `unavailable` reasons and the operator
response:

| Reason (field `items` unless noted) | Meaning | Operator action |
|---|---|---|
| `permission_denied` | The unprivileged agent cannot read the channel/file | Expected for `Security` / `auth.log` on most machines; grant nothing — decide whether the source is needed at all |
| `not_found` | No candidate file/channel exists | Check the OS logging configuration for this distribution |
| `not_supported` | `journal` on Windows | Use a file-backed source instead |
| `source_unavailable` | Refused path type, unreadable source, repeated mid-read rotation, or `journal` on Linux | Check the path with `lstat` semantics; journal-only systems need syslog forwarding |
| `truncated` | A scan cap (tail, line count/length, candidate events) or the byte cap cut the scan/page short | Narrow the window or accept the coverage gap; the result says so explicitly |
| `invalid_source_data` | Unparseable lines were skipped; far-future entries beyond clock-skew tolerance; or (field `message`) one event's message failed to render | Usually nothing: unparseable lines are a property of the source, such as another writer's shape |
| `timeout` | The internal collection deadline passed with a representable partial page | Retry later; a timeout with no representable page is an `execution_timeout` refusal with no invented page |

## What this command will never do

- Accept any free-form query surface: no XPath, regular
  expression, glob, substring, provider name, channel
  name, file path, unit name or free text from the
  server, in parameters or anywhere else. The server
  selects among enums; the agent compiles the query.
- Export, stream, tail or follow logs, or retrieve a
  complete file or channel. One bounded page per job is
  the entire surface.
- Read the systemd journal binary format, invoke an
  external log tool, or link a system logging library.
- Contact the privileged helper, change any ACL, group,
  account or packaging to make more logs readable, or
  elevate the agent in any way.
- Redact, scrub or otherwise claim message text safe.
- Write, rotate, clear, archive or delete any log.
- Emit events or evaluate checks (a later issue), or
  grow into an `operate` or `sensitive` action.

Audit entries name the parameter set and its canonical
digest only — never source values beyond the parameter
names, never providers, event identifiers or message
text. Status counters carry no per-source or
per-provider breakdown, so the status surface cannot
become a side channel for log activity.

Installed-system proof (reading the real `Security`
channel and real `auth.log`/`secure` under the installed
unprivileged identities, real rotation under load, and
journal-only distributions) is deferred to phase 4C.
