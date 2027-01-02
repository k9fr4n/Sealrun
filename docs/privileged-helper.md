# Privileged helper and typed IPC (phase 3, issue #40)

Status: the `sealrun-helper` binary, the typed IPC v1 protocol,
peer authentication on both platforms, independent
authorisation verification, the helper allowlist, the helper
replay/idempotency state, the helper audit log, the
fail-closed production service controller and the agent-side
IPC client library are implemented and tested in this issue.
**Production `sealrun serve` still executes no sensitive
command**, and the production helper controller refuses every
dispatch until the packaging siblings install a real platform
controller (see *Deferred*). The security sentence: privilege
is reachable only through a typed, enumerated, locally
allowlisted operation carrying a fresh, single-use operator
authorisation that the helper itself verified, presented by
the authenticated agent identity — and every other path fails
closed and is audited.

## 1. Binary, startup and shutdown

- Separate binary `sealrun-helper`, built from
  `agent/cmd/sealrun-helper` and importing the agent's shared
  `operatorauth`, `rejection`, `buildinfo`, `paths` and new
  `helper`/`helperipc` packages under `agent/internal`. It
  shares no network, job-retrieval, catalogue-sync or result
  code; an import-graph test proves no `net/http`, `os/exec`,
  DNS/outbound-dial surface, and no transport/jobs/catalogue/
  cli imports in the helper or client transitive repository
  graph. The only listener is the pinned socket/pipe below.
- Command surface is exactly: run (default) and `version`
  (also `--version`/`-version`); `--help` prints usage. There
  is no configuration, endpoint, path or debug flag, and no
  environment variable is read for any security decision (the
  Windows `ProgramData` base is the OS-defined location,
  exactly as for the agent paths). Usage errors exit 2.
  Tests inject paths, identities, clock and controller
  through internal constructors only.
- Startup self-checks, in order, all fail-closed (exit 3, one
  stderr line naming the failed check, no endpoint left
  behind): (1) process identity is not the agent identity;
  (2) operator anchors load from the helper's
  administrator-owned copy and at least one non-revoked
  operator anchor exists, and on Linux the copy is not
  writable by the agent uid/gid; (3) the allowlist loads and
  validates (same agent-writable check on Linux); (4) the
  combined state file loads and validates; (5) the audit log's
  existing lines validate and it opens for append; (6) the
  endpoint is created with the pinned permissions and no
  other instance holds it. The helper does not inspect
  Windows file DACLs at startup: the MSI-installed ACLs
  ([`docs/windows-packaging.md`](windows-packaging.md)) are
  the protection, asserted read-back by the packaging
  smoke test, and the helper states this limit plainly
  rather than skipping it silently.
- Shutdown (SIGINT/SIGTERM; Windows service stop arrives with
  packaging): stop accepting, finish the in-flight request,
  remove the Unix socket file this instance created (matched
  by device+inode), exit 0. State is never deleted and the
  audit log never truncated. There is no config reload: restart
  the helper to reconfigure (a reload mechanism, if ever
  added, must be administrator-signalled and revalidate fully
  per the issue pin).
- One operation at a time: connections are accepted and
  handled sequentially, one request per connection, with a
  listen backlog of 4 pending connections (Linux) / one pipe
  instance (Windows). There is no request queue.

## 2. IPC framing (exact)

One request and one response per connection, then the helper
closes. A frame is a 4-byte big-endian unsigned length prefix
plus exactly that many bytes of strict JSON; length must be
1..16384. Zero/oversized lengths are refused from the prefix
alone, without reading or allocating the claimed body.
Deadlines: complete frame within 5s of acceptance; operation
complete by the request `deadline_at` and within 30s of
acceptance; response written within 5s of completion.
JSON is strict (the Sealrun regime): valid UTF-8, no BOM, no
duplicate keys at any depth, no unknown fields, no `null` for
required fields, no trailing bytes, plain integer syntax for
integers, no embedded NUL in strings. No field is ever a path,
command, unit file, registry key or format string.

## 3. Request and response (exact fields)

Request — exactly these 11 fields for `restart_service`,
all required (the `apply_update` shape follows below):

| Field | Rule |
|---|---|
| `version` | integer `1`; anything else `helper_rejected` |
| `request_id` | UUIDv4; the idempotency key; authorises nothing |
| `operation` | enum with exactly two values: `restart_service`, `apply_update` (phase 4B adds six more below; total exactly eight) |
| `parameters` | exactly `{"service_name": string}` |
| `job_id`, `machine_id` | UUIDv4; repeat the authorisation bindings |
| `command_id` | exactly `service.restart` |
| `catalogue_version` | integer ≥ 1 (snapshot version) |
| `parameters_sha256` | 64 lowercase hex; helper recomputes it from the typed parameters |
| `operator_authorisation` | the complete DSSE envelope, byte-for-byte the job's object, ≤ 8192 bytes |
| `deadline_at` | RFC 3339 UTC (`Z`), future at acceptance, ≤ acceptance + 30s |

`service_name` grammar is
`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}$`. `restart_service` maps
only to `service.restart`; any other operation is
`helper_rejected`. There is deliberately no `verified` field.

**Long-operation requests (phase 4B, issue #69)** — the six new
operations `start_service` (`service.start`), `stop_service`
(`service.stop`), `schedule_reboot` (`system.reboot`),
`cancel_reboot` (`system.reboot_cancel`), `terminate_process`
(`process.terminate`) and `install_updates` (`updates.install`)
carry the eleven base fields plus `operation_id` (UUIDv4, the
agent operation) and `execute_at` (RFC 3339 UTC, at most seven
days after acceptance), and `window_confirmed` (boolean, legal
only on a `schedule_reboot` re-presentation asserting the agent
re-checked local policy and the window still contains
`execute_at`; forbidden on first registration and everywhere
else). `operator_authorisation` is required and fully
re-verified for five of them; for `cancel_reboot` it must be
absent (a present authorisation is `helper_rejected`),
`parameters` is exactly `{"operation_id": …}` and
`parameters_sha256` its canonical digest. `start_service` /
`stop_service` parameters are exactly `{"service_name": …}` in
the pinned grammar; `terminate_process` parameters are
exactly `{pid, process_name, started_at, force}` plus
`session_id` only when supplied, under the same strict
grammar helper-side (issue #71); `install_updates`
parameters are exactly `{update_ids, reboot_policy,
max_duration_minutes}` under the strict typed grammar
(issue #72), and its registration carries the additional
`window_ends_at` field (RFC 3339 UTC, required iff
`install_updates`, forbidden otherwise). The digest is
always recomputed here from the typed parameters. The
`restart_service` and `apply_update` shapes are
byte-identical to phase 3: neither carries any new field, and
each decoder rejects the other's fields. Responses for the six
gain exactly `operation_state` (the eight-state vocabulary),
`phase` and `percent` (null or 0..100); `status` reports the
registration/query outcome and `operation_state` the lifecycle.
A first registration in 4B.1 has no production backend: after
full verification it is refused `helper_rejected`, audited,
with no record created (the framework is proven against a
test-only fake backend in the helper test suite only).

**`apply_update` request (signed update, amendment C)** —
exactly these 8 fields, all required, same framing and
16,384-byte cap: `version` (integer `1`), `request_id`
(UUIDv4), `operation` (exactly `apply_update`), `machine_id`
(UUIDv4), `manifest_payload_sha256` (64 lowercase hex),
`from_build` and `to_build` (integers `1..999999999`,
`to_build` strictly greater), `deadline_at` (RFC 3339 UTC,
future, ≤ acceptance + 30s). No operator envelope, no job
fields, no path, no service name, no command line: the
helper derives every path from its own packaged
configuration and the manifest hash, re-verifies the
handoff manifest independently (signature, revocation
mirror plus emergency file, hashes, policy mirror and the
same approval file), and only then swaps. The decoder
discriminates on `operation` and rejects any field set that
is not exactly one of the two pinned shapes. An `ok`
response means *accepted* (verified, intent persisted);
the swap and restart proceed asynchronously. Response
reason codes for `apply_update` stay in the closed set:
`update_invalid`, `trust_anchor_revoked`, `helper_rejected`
(allowlist/peer/shape/policy), `audit_chain_invalid`.
The allowlist must list `apply_update` (opt-in); its
catalogue-version pin does not apply (there is no catalogue
version in the request). Helper startup does not fail when
update material is absent: `apply_update` refuses until
provisioned and `service.restart` keeps working.

**Rollback mode.** The helper binary also accepts exactly
one argument form, `sealrun-helper update-rollback`
(supervisor failure hooks invoke the retained previous
helper binary with it). Outside a health transition past
its deadline it changes nothing and exits `0`; otherwise it
restores the retained pair, restarts the agent, health-
checks it, and records the outcome. See
[`docs/update.md`](update.md).

Response — exactly these 6 fields: `version` (1),
`request_id` (echoed; the zero UUIDv4 form when the frame was
too malformed to carry one), `status` (`ok`|`rejected`|
`failed`), `reason_code` (empty iff `ok`, otherwise a
closed-set code: an `operator_authorisation_*` code or
`trust_anchor_revoked` for verification refusals,
`helper_rejected` for peer/framing/schema/allowlist/deadline/
idempotency-conflict and controller failures), `audit_id`
(UUIDv4 naming the helper audit entry), `completed_at`
(RFC 3339 UTC, helper clock, correlation only). No free-text
error, OS message, path or service output ever crosses back.

## 4. Endpoints and peer authentication

Linux: Unix socket `/run/sealrun-helper/helper.sock`
(directory created by packaging, `sealrun-helper:sealrun`
0710). The helper sets socket mode `0660` explicitly after
bind, chowns to (euid, sealrun group), and verifies
mode/group/owner expectations **before accepting**.
Peer check immediately after accept, before reading a frame:
`SO_PEERCRED` uid must equal the `sealrun` agent uid resolved
at startup from the pinned account name. Root, the helper's
own uid and every other uid are refused and audited with the
peer uid recorded; no response is written to an
unauthenticated peer. A stale socket is removed only when no
live helper answers **and** its ownership matches the pin; a
foreign-owned socket is a startup failure and is never
unlinked. Second live instance fails startup.

**Socket ownership:** a dedicated `sealrun-helper` user
cannot chown a socket to root, so the ownership pin is
mode `0660` + group `sealrun` + owner = this process's uid,
enforced as the walls alongside the peer-uid check. Linux
packaging (amendment D) makes the unprivileged path work:
the helper's supplementary `sealrun` membership lets it
chgrp its socket to `sealrun` while keeping itself as
owner. Running as root, the helper still chowns to
`root:sealrun` exactly as before. The helper never runs as
root to satisfy an ownership pin.

Windows: pipe `\\.\pipe\sealrun-helper`, exactly one instance
(`FILE_FLAG_FIRST_PIPE_INSTANCE`), remote clients rejected
(`PIPE_REJECT_REMOTE_CLIENTS`), security descriptor granting
access only to SYSTEM, Administrators and the agent service
SID (SDDL built from the `NT SERVICE\Sealrun` SID resolved at
startup; the agent ACE mask is exactly `0x00100183` —
`FILE_READ_DATA|FILE_WRITE_DATA|FILE_READ_ATTRIBUTES|
FILE_WRITE_ATTRIBUTES|SYNCHRONIZE`, no create-instance bit —
and the client opens with exactly that mask: amendment D' of
issue #43, one shared pinned constant on both sides). After connect, the helper impersonates the client
only to read its token (token user SID must equal
the agent service SID), obtains the client PID
(`GetNamedPipeClientProcessId`), verifies the process image
is the installed agent binary (`sealrun.exe`, query-limited
image query) where the platform permits, then **reverts
impersonation before reading the request**. Mismatches are
refused and audited with peer SID + PID. The helper never acts
while impersonating. Implemented with `syscall.NewLazyDLL`
raw Win32 calls — standard library only, no
`golang.org/x/sys` (Q11); `go.mod`/`go.sum` are unchanged.

Proof honesty: Linux CI proves the real socket + `SO_PEERCRED`
seam (peer = test process; expected agent uid injected) and
Windows CI proves the real pipe + impersonation/token/PID/
image seam (peer = test binary; expected SID/image injected).
Installed-account proof (real `sealrun` uid / real service
SID) is packaging (#42/#43), not claimed here.

## 5. Verification pipeline (exact order)

1. Peer authentication → `helper_rejected`
2. Framing + strict decode → `helper_rejected`
3. Schema/enum/grammar/deadline bounds → `helper_rejected`
4. Helper allowlist → `helper_rejected`
5. Envelope strict decode → `operator_authorisation_invalid`
6. Known operator anchor (window) → `operator_authorisation_unknown_key`
7. Ed25519 over PAE → `operator_authorisation_invalid`; then revoked (anchor flag, mirrored list, own emergency file) → `trust_anchor_revoked` (issue #45 amendment J/D order)
8. Payload strict decode → `operator_authorisation_invalid`
9. Binding (machine/job/command/catalogue equal; digest =
   helper-recomputed from typed parameters = request digest;
   `operator_key_id` == envelope `keyid`) → `operator_authorisation_mismatch`, key-id inconsistency `…_invalid`
10. Temporal validity, helper clock, 120s skew → `operator_authorisation_expired`
11. Idempotency: exact retry → recorded outcome; same
    `request_id`, different frame bytes → `helper_rejected`
12. Replay: reserve authorisation_id + nonce atomically and
    persist before acting → `operator_authorisation_replayed`
13. Intent audit → dispatch → outcome audit → respond.
    Intent-audit failure: no action, `helper_rejected`.
    Outcome-audit failure: response reports failure, the
    authorisation stays burned, accepting stops.

Steps 5–10 are `operatorauth.VerifyHelper`, the shared core
of the agent verifier (`Verify`) minus job-window containment
and the job/snapshot catalogue distinction, which the helper
cannot know; its request `catalogue_version` must equal the
payload's exactly. Agent-side checks and behaviour are
unchanged (the #39 test suite passes unmodified in
behaviour); the helper takes no agent verdict as input.

## 6. Allowlist, anchors, state

Allowlist (Linux `/etc/sealrun-helper/allowlist.json`,
Windows `%ProgramData%\Sealrun\helper\allowlist.json`):
strict JSON with exactly `version` (1), `machine_id`
(UUIDv4), `allowed_operations` (subset of the eight-value enum
`restart_service`, `apply_update` and the six phase-4B
operations, no duplicates; listing a 4B operation authorises
nothing until its backend ships), `allowed_services`
(exact grammar names; wildcard/regex/prefix/duplicate entries
fail startup validation), the optional `allowed_processes`
(exact base names under
`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, at most 64, no
wildcards or duplicates; absent means empty and refuses
every termination) and the optional `allow_force_terminate`
(strict boolean, default `false`) added by issue #71 —
deployment order is helper binary first, then these fields,
then agent policy, so an older helper never silently accepts
the new operation or fields — optional `catalogue_version`
(≥1; exact match when present, `restart_service` only), and
the signed-update mirror fields `update_mode` (`manual`
default or `auto`), `update_pinned_build` (default `0`) and
`update_health_window_seconds` (default `600`, bounds
180..3600). Empty `allowed_services` is valid and refuses
every `restart_service`; an allowlist without `apply_update`
refuses every update while restarts keep working. The
shipped example lists `restart_service` only.

Anchors: the helper's own administrator-owned copies beside
the allowlist (`operator-trust.json` for the operator role
and `update-trust.json` for the update role, same record
format as the agent trust stores:
`role,key_id,public_key,provisioned_at,revoked`, plus the
optional issue #44 window fields), provisioned by the
administrator, never synchronised by agent/server/helper
itself. The helper loads anchors once at startup: after
provisioning a successor operator anchor during rotation,
restart the helper so it loads the new copy (see
[`docs/key-rotation.md`](key-rotation.md)); the identical
window/retire rules are enforced independently here.

Revocation (issue #45 amendment D): the helper also holds
a mirrored operator revocation list
(`revocations-operator.json` beside the anchors: the
agent's accepted operator envelope with its signer key and
payload hash), administrator-copied and verified fully at
startup against the helper's own anchors, with an
anti-rollback high-water mark in helper state; refreshing
it means restarting the helper, like anchor rotation. Its
own emergency file (`revocations-emergency.json` beside
the allowlist) is re-read at every invocation; a malformed
helper emergency file, or a malformed/rolled-back mirror,
refuses sensitive work fail-closed. The helper judges the
revoked set only — freshness is the agent's pre-dispatch
gate. See [`docs/revocation.md`](revocation.md).

**Operation records (phase 4B)** live in a dedicated
`operations-state.json` (schema 1, at most 64 records and
4 MiB, atomic fsync writes) beside `state.json` — never inside
it, whose strict decoder would reject new fields. Each record
holds exactly `operation_id`, `operation`, `command_id`,
`job_id`, `machine_id`, `catalogue_version`,
`parameters_sha256`, the typed `parameters` (the one place raw
target values persist, inside the helper boundary),
`authorisation_id` (null only for a cancel record),
`execute_at`, `state`, `phase`, `percent`, `registered_at`,
`updated_at`, `terminal_at` and `outcome`. Terminal records
purge after 30 days; non-terminal records never purge. Absence
means an empty store (created on first registration); corruption
refuses registrations and re-presentations with
`helper_rejected`, leaves the file untouched, and does not fail
startup. This retention is separate from the 3600-second replay
retention in `state.json` below. Re-presentations look the
record up by `operation_id` **before** any temporal check and
return its recorded state on an exact binding match (fresh
`request_id`/`deadline_at` each time; binding-only
verification, no re-execution); any differing field is
`helper_rejected` and audited. A `schedule_reboot` record
executes only after a `window_confirmed` re-presentation inside
`execute_at` ±300s; unconfirmed past `execute_at` + 300s it ends
`failed`/`maintenance_window_closed` without rebooting.
Registration enforces the family locks again helper-side and at
most four concurrent non-terminal operations; `cancel_reboot`
is not separately allowlist-gated and only ever cancels a
recorded `scheduled` reboot over the authenticated agent peer.
See [`docs/long-operations.md`](long-operations.md).

State: one JSON file (Linux `/var/lib/sealrun-helper/state.json`,
Windows `%ProgramData%\Sealrun\helper\state\state.json`):

```json
{"version":1,
 "replay_records":[{"authorisation_id":…,"nonce":…,"job_id":…,
   "operator_key_id":…,"expires_at":…,"reserved_at":…,"outcome_stage":"reserved"}],
 "idempotency_records":[{"request_id":…,"frame_sha256":…,
   "status":…,"reason_code":…,"audit_id":…,"completed_at":…}]}
```

Replay records are the agent store's fields and retention
(kept until expiry + 120s + 3600s, pruned only past that bound
during a successful write). Idempotency records key
`request_id` to the SHA-256 of the exact request frame bytes
and the recorded outcome (status/reason/audit_id/completed_at),
retained 3600s; a pending record (empty status) exists between
reservation and finalisation, so a crash in that window burns
the authorisation and a retry is refused, never re-dispatched.
Writes are atomic (temp file same dir, fsync, rename, fsync
dir where supported), helper-only (0600 create). Corrupt,
missing (production startup), malformed anchors/allowlist/
state/audit is fail-closed startup (exit 3) and the files are
never reset, repaired or deleted.

## 7. Service controller

One interface method: restart the named service under a
context deadline, returning a typed internal outcome (kind +
closed detail enum + prior state, issue #41) with no OS error
text. The production controllers are real since #41: systemd
over a stdlib-only D-Bus wire client on Linux (`RestartUnit`
only, plus read-only existence/state/masked checks; polkit
denial is a typed outcome) and the Windows SCM via stdlib
lazy-DLL bindings (minimal rights, stop→wait→start→wait, no
force-kill). Outcomes map in the pipeline to the closed codes
(`execution_failed` / `execution_timeout` /
`helper_rejected`); detail never crosses IPC. Until packaging
installs the polkit rule (Linux: landed, see
[`docs/linux-packaging.md`](linux-packaging.md)) / SCM rights
(Windows sibling), a production helper without its grant
fails closed through those typed outcomes. Tests
inject fakes. No `systemctl`, `sc.exe`, shell or `os/exec`
exists anywhere in helper or client (production or their
tests). See [`docs/sensitive-commands.md`](sensitive-commands.md).

## 8. Audit (exact, hash-chained)

Own append-only JSONL log in the helper state location
(`audit.log`), one object per entry, exactly 22 fields:
`schema_version` (**2**, pinned here), `ts`, `audit_id`,
`request_id`, `job_id`, `operation`, `command_id`,
`service_name`, `catalogue_version`, `operator_key_id`,
`authorisation_id`, `parameters_sha256`, `peer`, `event`,
`status`, `reason_code`, `duration_ms`, `helper_version`,
then the phase-3 chain fields in the agent log's order —
`seq`, `prev_hash`, `checkpoint_signature`, `entry_hash` —
with the identical canonical bytes, SHA-256 hash chain,
signed checkpoints, rotation checkpoints, head anchor
(`audit-head.json` beside the log), genesis/migration and
empty-file rules as the agent log (see
[`docs/audit-log.md`](audit-log.md) for the shared
constructions; they are not restated here). Events:
`refusal`, `intent`, `outcome`, `idempotent_retry`, plus
`audit_checkpoint` for writer-generated checkpoints.
Unauthenticated identifiers are empty/zero: `job_id`,
`authorisation_id`, `operator_key_id` and
`parameters_sha256` are recorded only after the signed
payload verifies and binds; `request_id` only once it
decoded as UUIDv4; `service_name` only after grammar
validation; `peer` always carries the (`uid:N` |
`sid:… pid:N`) identity, including for peer refusals
(checkpoint entries carry `peer: ""`). Accounting: exactly
one refusal entry per refused request (peer refusals get no
response, authenticated refusals get the pinned response);
intent before + outcome after every dispatch; one
`idempotent_retry` entry naming the original `audit_id`
for an exact retry.

**Helper checkpoint form.** `audit_id` generated as for
other entries; `request_id`, `job_id`, `operation`,
`service_name`, `authorisation_id`, `parameters_sha256` and
`peer` all `""`; `command_id` the checkpoint kind
(`audit.checkpoint.genesis` / `.migration` / `.rotation` /
`.startup` — a startup checkpoint once per helper start,
after chain verification and before accepting requests);
`catalogue_version` 0; `operator_key_id` the helper
audit-signing fingerprint (the checkpoint signer field for
checkpoint entries); `event` `audit_checkpoint`; `status`
`success`; `reason_code ""`; `duration_ms` 0;
`helper_version` current. No other field values are
permitted for a helper checkpoint entry.

**Rotation.** The same size limit and retention count as
the agent log defaults (10 MiB, 5 files), the same file
naming (`audit.log.1`, …) and oversize-entry rule, with a
signed rotation checkpoint first in each fresh active file
and the retained set verifying as one chain (sibling b
deferred rotation to the audit-chain issue, which pins it
here).

**Signing key and publication.** Checkpoints are signed by
a helper audit-signing Ed25519 key generated on first start
inside helper state (`audit-signing.key`, Linux `0600` in
the helper-owned directory; the agent has no access to the
private key). It authorises nothing, is distinct from every
trust root, and its fingerprint is reported at startup on
stderr (`audit signing key_id <hex>`) so an administrator
can pin it out of band. The public key is published
atomically, in canonical base64 form (44 characters + LF),
at the agent-readable location — Linux
`/var/lib/sealrun-helper-public/audit-public-key.pub`
(directory `sealrun-helper:sealrun` 0750, file 0640),
Windows `%ProgramData%\Sealrun\helper-public\
audit-public-key.pub` (SYSTEM/Administrators full, agent
Read) — created by packaging with exactly those ACLs,
preserved on upgrade, removed only on purge. The helper
verifies at every start that the published key matches its
private key and republishes atomically if missing; a
mismatch is an audit failure, never silently overwritten
with a different key. Helper checkpoints are never
unsigned. `sealrun audit verify --audit-log <helper path>`
takes the key from that location or `--public-key`; helper
export bundles carry it under
`machine-public-keys/<signer_key_id>.pub`.

**Failure.** A chain that fails verification at startup, a
published-key mismatch, or any audit write failure means
the helper exits 3 (before accepting requests at startup;
immediately on a mid-run failure) reporting
`audit_chain_invalid` in its own reporting; the agent
observes `helper_unavailable` exactly as merged
audit-failure behaviour presents. Read-only agent work
that never touches the helper is unaffected. Recovery is
the same administrator procedure as the agent log (see
[`docs/audit-log.md`](audit-log.md)).

## 9. Agent-side client

`agent/internal/helperclient`: production `NewClient()` dials
only the pinned endpoint; the Linux side verifies the endpoint
is a socket before dialling where the platform permits.
`NewRequestFromVerified` builds requests only from a
`VerifiedSensitive` (which now also carries the exact envelope
bytes, populated by the jobs pipeline — transport only, not a
verdict) plus a caller request_id/deadline: it strictly parses
`service_name`, recomputes the digest and requires equality
with the verified digest. `RestartService` sends one frame,
reads one response under the pinned deadlines, strict-decodes
it, checks version + echoed `request_id`, and maps
connect/missing/timeout/EOF/malformed/oversized/mismatch/crash
to `helper_unavailable` (a `rejection.Error` with that code),
preserves explicit `rejected`/`failed` reason codes in the
returned result, and never retries. Since issue #41 it is
wired to production job execution through the sensitive
executor (`agent/internal/servicerestart`): `sealrun serve`
dispatches verified `service.restart` jobs only through this
client to the pinned endpoint, maps transport failures to
`helper_unavailable` terminal results, and never touches a
service itself. No new heartbeat capability; read-only
behaviour unchanged.

## 10. Deferred (explicitly not claimed)

The phase-4B long-operation framework (enum, IPC fields,
records, re-presentation, cancellation mechanics) has landed
with test-only fake backends. Since issue #70 the production
dispatcher (§11) serves `start_service`, `stop_service` and
`schedule_reboot` (plus `cancel_reboot` state handling) in
the shipped binary; since issue #71 it also serves
`terminate_process`; `install_updates` still fails closed
with no record until 4B.4, and installed-system proofs for
all backends remain with 4C.2 and are not claimed here. End-to-end `service.restart` through a server job and result
reporting landed in #41 (proven against fakes; see
[`docs/sensitive-commands.md`](sensitive-commands.md));
installed service accounts, socket/pipe permissions, and the
polkit rule / SCM rights/ACLs (Linux packaging landed —
accounts, socket permissions, and the polkit rule are
installed and smoke-tested in containers, with booted-system
proof deferred per `docs/linux-packaging.md`; Windows
packaging has landed per `docs/windows-packaging.md` — MSI,
service identities, ACL table and pipe DACL smoke-tested on
Windows CI, with arm64 install and a real service restart
under the installed SCM rights still unproven);
rotation/revocation distribution; audit hash chaining;
compromised-agent/server production proof (phase-3
hardening issue). Signed update has landed (see
[`docs/update.md`](update.md)); its assembled production
proof against real packaged services remains with the
final phase-3 sibling. Known sibling divergences are disclosed in
the PR body (read-only-with-authorisation code, raw-parameter
digest vs canonical digest, `deadline_unix_ms`, response
`detail`, helper-loaded agent policy, grammar first char,
real controllers in #41) — #40/#39 pins govern here.

## 11. Production long-operation backends (issue #70)

The production dispatcher installed through `Config`
(`OperationBackend` / `OperationBackendAvailable`) routes
by typed operation. `install_updates` has its backend
since issue #72 (below): a dispatcher constructed without
one still refuses its first registration exactly like a
missing backend (`helper_rejected`, audited, no record),
while test fakes that set `Server.operationBackend`
directly keep the older nil-means-available semantics.
`terminate_process` has its backend since issue #71 (below).

- **`start_service` / `stop_service`** — shared
  prior-state orchestration over a platform driver
  (`Snapshot` / `Control` / `JobStatus`). Linux reads
  `ActiveState`/`SubState`/`UnitFileState` (masked is a
  typed failure for both actions) and calls exactly
  `StartUnit`/`StopUnit` with the helper-appended
  `.service` suffix and mode `replace` — never a restart
  verb from these operations, never a kill. Windows opens
  the SCM with `SC_MANAGER_CONNECT`, reads state through
  `QueryServiceStatusEx` and the start type through
  `QueryServiceConfig` (`SERVICE_DISABLED` fails a start
  typed), and controls through per-action opens
  (`SERVICE_START|SERVICE_QUERY_STATUS` /
  `SERVICE_STOP|SERVICE_QUERY_STATUS`) with one
  `StartService` (no arguments) or one
  `SERVICE_CONTROL_STOP`. State mapping mirrors the 4A.4
  inventory vocabulary on both platforms. Settlement is
  polled across agent re-presentations (at most every
  250 ms driver-side where a wait exists); the 120-second
  backend deadline ends `outcome_unknown` — there is no
  force-kill path. Exactly one control call is made per
  operation; dispatch bookkeeping is in-memory, with a
  deadline-bounded fallback after a helper restart.
- **`schedule_reboot`** — registration records the typed
  intention only. Initiation happens on the agent's
  confirmed re-presentation at `execute_at` (no helper
  timer): Linux calls logind `Manager.Reboot("b", false)`;
  Windows enables `SeShutdownPrivilege` around
  `InitiateSystemShutdownExW` (null machine/message,
  timeout 0, no forced app close) with planned reason
  flags mapped from `reason_code` (`maintenance` =
  operating-system/reconfig, `updates` =
  operating-system/hotfix, `operator_request` =
  other/other, each planned), disabling the privilege and
  closing the handle on every path. Note honestly: the MSI
  `RequiredPrivileges` assignment may leave
  `SeShutdownPrivilege` enabled in the helper token from
  service start (the LocalSystem residual), while Sealrun
  also adjusts it around the initiation call — the
  privilege is machine-wide while enabled either way. A refresh of an
  already-running record never re-initiates. An
  unconfirmed re-presentation past `execute_at` + 300 s
  ends the record `failed`/`maintenance_window_closed`
  with detail `window_closed`. Stopping the agent vetoes
  execution because confirmation can then never arrive —
  the intended power balance. `schedule_reboot`
  parameters are strictly re-extracted helper-side (both
  `delay_seconds` 60..604800 and `reason_code` required;
  the agent materialises defaults, so legitimate flow
  always carries both).
- **`terminate_process`** (issue #71) — per-presentation
  orchestration (invoked once per presentation, never
  blocking beyond one short platform action). Registration
  re-verifies identity, criticality and both ancestry
  chains (helper self plus the authenticated peer PID,
  plumb from `Accept`), re-verifies identity immediately
  before the mechanism, sends the graceful mechanism and
  returns `running`/`signalling` (next presentation:
  `waiting_exit`); refreshes re-read identity, poll exit,
  and escalate once in the normal sequence after the
  pinned 20-second graceful wait (5-second forced wait).
  Dispatch state is in memory by `operation_id`; losing it
  after a persisted dispatch intention terminalises
  `outcome_unknown` without re-signalling. The one bounded
  residual is a crash after the graceful call but before
  `running`/`signalling` is persisted: inside the bounded
  30-second registration window one further graceful signal
  to the same verified instance may be sent, past it the
  record ends `outcome_unknown` without signalling.
  Persisted dispatch intentions never re-fire after map
  loss (they end `outcome_unknown`); the admitted-record
  30-second registration window carries the same bounded
  residual as the graceful path, now including the
  immediate unavailable-to-force path — one further forced
  invocation against the same re-verified instance is
  possible only in that narrow crash-before-persist window.
  Linux reads
  `/proc/<pid>/stat` only (plus `/proc/stat` `btime` under
  an injected tick rate; production tick rate is unknown,
  so real Linux identity is unverifiable and fails as
  `identity_mismatch` without signalling — the merged
  `process.list` degradation), SIGTERM then one SIGKILL to
  the single positive PID only. Windows reads Toolhelp32
  identity plus query-limited creation times, posts
  WM_CLOSE to at most 64 top-level windows of the PID
  (`graceful_unavailable` when none exists and force is
  unauthorised), and forces through exactly
  `PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE`
  with exit code 1, handles closed always. Every refusal
  before the first signal is audited with no platform
  action; the validated process name rides the existing
  audit target field. Helper allowlist failures (operation,
  exact name, force permission) are `helper_rejected`, and
  refresh re-checks all three. Replay of a consumed
  authorisation is `operator_authorisation_replayed`.
- **`cancel_reboot`** — unchanged mechanics: no operator
  authorisation, no separate allowlist gate, only a
  recorded `scheduled` reboot over the authenticated
  agent peer, serialised with initiation on the helper's
  one-request-at-a-time handling.
- **`install_updates`** (issue #72) — asynchronous
  per-operation driver: re-collection through the native
  mechanism (Windows Update Agent COM on Windows,
  PackageKit D-Bus on Linux), category reconcile against
  `allowed_update_categories`, the `allow_update_reboot`
  gate, installed-only-exact-identifiers in one native
  batch, verification by re-collection, and the
  in-window reboot only under `if_required_in_window`
  with the intention persisted before initiation. The
  helper record extension (source, window end, boot
  hash, reboot flags, per-item outcomes) is written from
  the first persisted moment; terminal transitions happen
  only through the Invoke return path so the outcome is
  audited exactly once. Terminal responses carry the
  additive five-field `result` object. Full contract:
  [`docs/commands/updates-install.md`](commands/updates-install.md).

Execution-time re-checks: first registrations re-verify
signature, binding, digest, allowlists, locks and replay
exactly as before, and now also the compiled
critical-service denylist for start/stop (after the helper
allowlist; `helper_rejected`, no backend call — the
denylist does not apply to `restart_service`, see
[`docs/sensitive-commands.md`](sensitive-commands.md)).
Before any backend invocation on a refresh (due reboot
initiation and every service-control refresh), the helper
re-checks its allowlist for the recorded operation; a
tightened allowlist terminalises the record `failed` /
`helper_rejected` with detail `os_authorisation_denied`
and the backend is never invoked. Reboot initiation
otherwise re-checks the helper allowlist through
the normal re-presentation path; the maintenance-window
re-check at execution time is the agent's freshly reloaded
policy (the helper never loads agent policy), conveyed by
`window_confirmed`. Responses gain the additive `detail`
field (always present, string token or null; ten response
fields, plus the additive terminal `result` field on
terminal `install_updates` responses since issue #72)
carrying the per-command detail
enumeration into the terminal outcome. Helper audit intent
is written before the control/initiation call and outcome
after, with the validated service-name field as before;
the cancel outcome carries no authorisation identifier.
