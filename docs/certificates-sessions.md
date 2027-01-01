# `certificates.inventory` and `session.list` — certificate and session inventories

*Which certificates does this machine hold, and who is signed in?*
Both commands answer with bounded, read-only metadata. Neither
changes anything: no certificate is imported, deleted, trusted
or used, and no session is created, locked, logged off or
otherwise touched. Certificate key material is never read, and
session source addresses, client names and activity are never
queried into the result at all.

## Classification and enabling

Both commands are `read-only` in action risk but
`sensitive-data` in data sensitivity: a fingerprint-level
certificate map and a signed-in-user map of a fleet are exactly
what an attacker would want. Both are refused under the default
policy ceiling (`data.max_sensitivity: operational`) with
`policy_data_not_allowed` before anything is collected, and by
a version 1 policy. Enabling them is a deliberate local
decision:

```yaml
version: 2
mode: read-only
allowed_commands:
  - certificates.inventory
  - session.list
data:
  max_sensitivity: sensitive-data
  allow_session_identity: false   # only if session.list identity is wanted
```

The registry values are: `certificates.inventory` timeout
ceiling 30 s, output ceiling 131072 bytes, rate interval 300 s;
`session.list` timeout ceiling 10 s, output ceiling 32768
bytes, rate interval 30 s (each with the usual burst of 5 plus
the global read-only bucket). Platforms are Linux and Windows,
there is no helper operation, and no operator authorisation is
needed or accepted (one attached to a job is refused as a
read-only mismatch). Refusals follow the merged pipeline in
order — allowlist, mode, data sensitivity, parameters including
any gated field, rate limit — each audited once under the
generic merged audit schema, which is unchanged: no partial
flag, certificate count, session count, fingerprint or identity
value enters audit.

Format 1 catalogues cannot declare either command
(`catalogue_invalid`); upgrade agents first, then publish
format 2. Neither command caches anything between jobs.

## `certificates.inventory`

Parameters (exactly these; anything else, including any path,
thumbprint or key selector, is `parameters_invalid`):

- `store`: `machine` (default), `trust`, `system` or `all`.
- `expiring_within_days`: integer 0..3650, optional and
  presence-aware. Absent means no expiry filter; `0` is a real
  filter meaning expired or expiring-now only. With a value
  `d`, only certificates with
  `not_after <= collected_at + d days` are kept (inclusive
  boundary).
- `limit`: integer 1..500, default 100.
- `cursor`: string, at most 512 characters. Omitted or `""`
  starts at the first page; `null` is `parameters_invalid`. A
  cursor is bound to the requested store and expiry filter
  (presence and value) and is fully validated before any store
  is read; a deviation is `parameters_invalid` with no backend
  call.

`data` carries the common envelope, a `page` object and
`items`. Each item has exactly nine fields:
`fingerprint_sha256` (lowercase hex SHA-256 of the DER body),
`subject`, `issuer`, `serial_number`, `not_before`,
`not_after`, `key_usage`, `private_key_present` and `store`.

- `subject`/`issuer` are the certificate's standard string
  form, sanitised and truncated to at most 512 bytes on a UTF-8
  boundary, with `truncated` entries on `items[].subject` /
  `items[].issuer` when shortened.
- `serial_number` is lowercase hex, even-length padded
  (serial 0 renders as `"00"`). A serial longer than 128 hex
  characters drops the item with an `invalid_source_data`
  entry.
- `key_usage` comes from the extended-key-usage extension
  only, mapped in the pinned order `server_auth`,
  `client_auth`, `code_signing`, `email_protection`,
  `time_stamping`, `ocsp_signing`; any other usage collapses to
  a single `other`, and an absent extension renders as `[]`.
- `private_key_present` is described under the platform
  evidence below.

Order is `not_after` ascending, then fingerprint, then store
(`machine` < `trust` < `system`), so pagination is stable
across pages. Duplicates collapse by fingerprint within one
store; the same certificate in two stores survives in both.
Collection is bounded: at most 20000 certificates are read
across the requested stores in deterministic order, and the
survivors kept for expiry ordering number at most 5000 soonest
expiring — hitting either ceiling renders the kept prefix with
a `truncated` entry.

### The machine's own identity certificate is silently excluded

Sealrun's active machine identity certificate is excluded from
every result, in every store, before expiry filtering,
counting, ordering and pagination. The exclusion is silent: the
result is exactly as if that certificate had never been
enumerated, so the inventory cannot be used to confirm the
agent's own certificate. Only the active generation is
excluded; a previous identity generation still in a store is
reported like any other certificate (a documented residual).
If the identity certificate cannot be resolved locally, the
command fails closed with `items: null` and a
`source_unavailable` entry rather than emitting an unexcluded
list.

### Platform evidence

| Store | Linux | Windows |
|---|---|---|
| `machine` | Not supported: `items: null` with `not_supported` alone; under `all`, that entry accompanies the other stores' items | `LocalMachine\MY` |
| `trust` | First existing bundle of `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt` | `LocalMachine\ROOT` |
| `system` | Directory paired with the first existing bundle, else the first existing readable candidate directory: regular `.pem`/`.crt` files only, symlink targets must stay inside the resolved directory | `LocalMachine\CA` |

Linux parsing: only PEM `CERTIFICATE` blocks are read from a
bundle (other blocks are ignored, so a private-key block in a
bundle contributes nothing and is never retained); a malformed
certificate block is skipped with an `invalid_source_data`
entry, and a bundle with no certificate blocks is invalid
evidence rather than an empty store. Each system-directory file
is parsed as PEM or DER. Bounds: bundle at most 8 MiB and 10000
certificate blocks (exceeding the block cap stops parsing and
keeps the collected prefix with a `truncated` entry), at most
2000 files, 1 MiB per file, 32 MiB total, 256 KiB per
certificate DER. Linux has no honest private-key signal,
so `private_key_present` is `null` with an
`items[].private_key_present` `not_supported` entry whenever
any item is returned.

Windows uses the CryptoAPI certificate store APIs opened
read-only in the local-machine hive. Certificate DER bodies are
copied out under the same 256 KiB bound and every context is
freed. Private-key presence is a size-only property probe: the
property being present renders `true`, the documented
not-found error renders `false`, an access-denied probe error
renders `null` with a `permission_denied` entry, and any other
probe error renders `null` with a `source_unavailable` entry. No key is
ever opened, used or exported, and no provider or container
name is read. A store that cannot be opened degrades per store
(access denied is `permission_denied`); a single requested
store that cannot be read makes `items` `null`.

Timeout follows the merged pattern: an internal deadline
reserves a render margin inside the job deadline. Stores read
in full still render with a `timeout` entry; a store read only
in part when the deadline passes is discarded whole. Nothing
readable before the deadline is a wholesale `execution_timeout`
instead of a partial result.

## `session.list`

The only parameter is `include_identity` (boolean, default
`false`). It is gated by the local policy opt-in
`allow_session_identity`: requesting identity without the
opt-in refuses the whole job with `policy_data_not_allowed` at
the gated-field step, before any session evidence is read.
When identity is not requested it is never read at all — the
identity information classes are not queried and the account
database is not opened. Any other parameter (a user, session,
state or pagination selector) is `parameters_invalid`. There
is no pagination.

`data` carries the common envelope, a `summary` object and
`items` (and no `page`). The summary has exactly `total`,
`active`, `locked`, `disconnected` and `remote`. Each item has
exactly five fields: `session_id`, `kind` (`console`, `remote`,
`local` or `unknown`), `state` (`active`, `locked`,
`disconnected` or `unknown`), `started_at` and `identity`.

When the session source cannot be read at all, every summary
field is `null`, `items` is `null`, and both carry the same
unavailable entry. A readable but empty source renders numeric
zeroes and `items: []`. Ordering is `started_at` ascending with
nulls last, then `session_id` bytewise; at most 500 items are
returned (more renders the first 500 with a `truncated` entry,
while the summary still counts the full pre-cap set). The
marshalled result is then byte-budgeted to the effective
output ceiling — the tightest of the policy limit, the
catalogue declaration and the 32768-byte registry cap,
carried into execution by the runner: items are dropped
from the tail, preserving the order prefix, until the result
fits, with a `truncated` entry when any item was dropped for
size; the summary is unchanged. Only when even the empty
result exceeds the ceiling does the command fail wholesale
with `output_too_large` and no items. A session whose start time cannot be stated renders
`started_at: null` with an `items[].started_at` entry; an
identity that was requested and allowed but cannot be resolved
renders `identity: null` with an `items[].identity`
`not_found` entry. A resolved identity longer than 256 bytes
is truncated on a UTF-8 boundary with an `items[].identity`
`truncated` entry.

### Windows evidence

Sessions are enumerated at level 0 through the Terminal
Services APIs against the local machine, and each session is
then queried for only the pinned evidence: the
session-info-ex structure (always), which supplies both the
logon time (`started_at`) and the lock flags — an active
session is `locked` or `active` only when the flags say so,
and `unknown` when they cannot be read, never assumed
unlocked — and the client protocol type for the kind (0 is
console, 1 and 2 are remote, anything else or a failed query
is `unknown`). The dedicated logon-time information class is
never queried: Microsoft documents it as always returning
`ERROR_NOT_SUPPORTED`. Connected sessions are
`active`; disconnected sessions are `disconnected`; idle and
the remaining connect states are `unknown`. Session 0 reports like
any other session. User and domain names are queried only
under the identity double opt-in and render as `DOMAIN\user`
(or the bare user). The session name is never emitted, client
address, client name, workstation, display and program classes
are never queried, session-token APIs are structurally absent,
and every returned buffer is freed on all paths. An enumeration
failure (access denied is `permission_denied`) is the all-null
shape above.

### Linux evidence

The primary source is logind: when `/run/systemd/sessions`
exists it is authoritative — even empty (numeric zeroes) or
unreadable (the all-null shape) — and the utmp file is never
consulted as a fallback. Only when that directory does not
exist does the utmp fallback engage (`/var/run/utmp`, then
`/run/utmp`; neither existing is all-null `not_supported`).

Logind files (at most 10000, 64 KiB each, 8192 bytes per line)
are read as strict key/value pairs; only the pinned keys `UID`,
`TYPE`, `CLASS`, `STATE`, `ACTIVE`, `SEAT`, `TTY`, `REMOTE` and
`REALTIME` are consumed, and remote-host, service, scope,
display and leader values are never retained. Kind is `remote`
when `REMOTE=1`, `console` when a seat is present with
`STATE=active` and `ACTIVE=1`, `local` when a seat is present
otherwise, and `unknown` without a seat. State is `locked`
when `CLASS=lock-screen`, `active` for `STATE=active`,
`disconnected` for `STATE=closing`, and `unknown` otherwise
(logind has no locked `STATE` string). `started_at` comes from
the `REALTIME` microsecond key only, never from file times; an
absent key renders null with `not_supported`, an unparseable
or out-of-range one (beyond 9999-12-31) with
`invalid_source_data`. A session file whose name cannot be a
session id (over 128 bytes, or outside the pinned character
set) is still counted in the summary but is not listed, with
an `invalid_source_data` entry. Identity, when opted in, is
resolved from the numeric `UID` through `/etc/passwd` only; the
`USER` value is never used as identity, so a session without a
usable `UID` renders `not_found` even if `USER` is present.

The utmp fallback parses fixed 384-byte records and reports
`USER_PROCESS` entries only, at most 4 MiB of file. Identity is
always unresolved there (`not_found` under opt-in): the user
field is never decoded into a retained value, and the host
field's content is never read into the result — its mere
presence only distinguishes a remote `pts/` terminal. A
truncated tail is ignored with an `invalid_source_data` entry.

Timeout follows the merged pattern with one session-specific
outcome: sessions read before the internal deadline render as
a partial with a `timeout` entry, and a source-known result
with nothing read yet still renders the all-null partial
(`items`/`summary` `timeout` entries) while the parent job
deadline is live. A wholesale `execution_timeout` happens
only when the parent deadline itself passes.

## Deferred proof (explicitly not claimed)

Both commands are proven in CI against fake backends and seams:
generated certificates with planted key material that must be
ignored, a byte-identical planted identity certificate that
must vanish silently, and fake CryptoAPI/Terminal Services
seams that record every query class, plus native-adapter smoke
tests where a Windows host is available. That a real installed
agent enumerates the real machine store, the real logind
directory and the real utmp file on installed systems is
deferred installed-system proof (phase 4C); until it exists
these commands are not claimed as proven on installed systems.
