# Signed catalogue synchronisation (`sealrun serve`)

> **Status: implemented, not deployable.** `sealrun serve` now
> heartbeats over mTLS **and synchronises its signed catalogue**
> (`GET /v1/catalogue`). It still executes **nothing** from the
> network: no job polling, no execution, no result transmission
> yet, and **nothing in this repository is deployable** — no server
> implementation exists here (the `httptest` fixtures in tests are
> test-only and never shipped). The next phase-2 issues consume
> the snapshot holder defined here for job verification.

**The server is a courier, not an authority.** It can deliver a
catalogue, withhold one, or replay an old one. It cannot make the
agent accept a catalogue that is not signed by a locally trusted
catalogue key, cannot roll the agent back, cannot substitute
content at the same version, and cannot introduce a command that
is not compiled into the binary. The mTLS channel authenticates
the server and authorises nothing (threat model §4.2); a perfectly
authenticated channel carrying a forged catalogue ends in
rejection.

Referenced security context: threat model §1 (promise, condition
2: signed catalogue, version at least the last accepted), §4.1
(compromised server), §4.2 (network attacker replaying an older
catalogue), §4.3 (malicious or downgraded catalogue), §5
(withholding a newer catalogue is an accepted residual power;
flooding with large catalogues must be bounded locally); ADR 0001
(manifest, not code), ADR 0002 (catalogue key is its own trust
root; its private key never resides on the operational server or
the agent; monotonic version with persisted anti-rollback). Wire
format: [`spec/protocol/`](../spec/protocol/README.md) §2–3, §6 and
[`spec/catalogue/`](../spec/catalogue/README.md) — reused byte for
byte, never extended here.

## Local files

| File | Default location | Role |
|---|---|---|
| Catalogue envelope | `<state>/catalogue.json` | Last accepted DSSE envelope, installed atomically by sync (phase-3 amendment J': state, not config, so the agent identity can rename it into place) |
| Trust directory | `<config>/trust/` | Locally configured catalogue public keys, `<keyid>.pub` |
| Anti-rollback state | `<state>/catalogue-state.json` | `last_accepted_version`, `catalogue_sha256`, `signer_key_id`, `accepted_at` |
| Audit log | `<state>/audit.log` | Existing JSONL audit, rotation unchanged |

`<config>`/`<state>` resolve exactly as in v0.1 (`%ProgramData%\Sealrun\`
and `%ProgramData%\Sealrun\state\` on Windows; `/etc/sealrun/` and
`/var/lib/sealrun/` on Linux), with `paths.state_dir` from the agent
configuration overriding the state directory. When `sealrun serve`
is given an explicit `--config` file outside the default location,
`<config>` is that file's directory (its sibling `trust/` and
`policy.yaml`) while the catalogue lives under the state directory
(`<state>/catalogue.json`); with no explicit `--config` the
default locations above apply. One-time migration (amendment J'):
if `<state>/catalogue.json` is absent and a legacy
`<config>/catalogue.json` exists, the agent copies its bytes
atomically into state at startup — never overwriting an existing
state catalogue, never deleting the legacy file (the config
directory is read-only to the agent) — and verifies the copy
exactly like a synced catalogue, so migration grants no trust.
Trust anchors stay under `<config>/trust/`. Once a
catalogue trust bundle has been accepted (issue #44,
amendment F), sync consults the effective bundle set per
attempt instead: any currently trusted key may have signed
the accepted catalogue, expired bundle anchors are excluded
(no new catalogue is accepted under an expired catalogue
key), and bootstrap standby keys not listed in the bundle
are dropped. See [`docs/key-rotation.md`](key-rotation.md).
Linux packaged modes:
state and config directories `0700`, files `0600` at creation.
Windows packaged ACLs: see [`docs/windows-packaging.md`](windows-packaging.md);
outside a packaged install, only the deployment's default ACLs
apply and nothing further is claimed. No environment variable
redirects any of these paths (other than the OS-defined
`ProgramData` location itself).

## Trust anchors are local only (absolute)

- The catalogue trust store is loaded from the local trust
  directory **on every synchronisation attempt**, so an
  administrator's key rotation or revocation takes effect without
  a restart. Loading uses the exact v0.1 fail-closed loader: any
  malformed entry fails the whole load with `trust_store_invalid`;
  a missing or empty trust directory is the
  `catalogue_unknown_key` path. Nothing is silently skipped.
- Enrolment never creates, replaces, extends or deletes catalogue
  trust keys. The job-signing key pinned at enrolment is a
  different trust root and must **never** verify a catalogue: a
  catalogue signed by the job-signing key is
  `catalogue_unknown_key` unless that key was also placed in the
  trust directory by the administrator — which operators must not
  do, as it would collapse the root separation of ADR 0002. The
  server CA likewise never verifies a catalogue.
- A catalogue response containing key material, a trust bundle, a
  rotation instruction or any field beyond the DSSE envelope is
  not a feature: the response body is exactly one DSSE envelope,
  and anything else fails strict envelope decoding as
  `catalogue_invalid`.

## Request (exact)

```text
GET /v1/catalogue
Accept: application/json
User-Agent: sealrun/<agent_version>
If-None-Match: "<payload_sha256_hex>"
```

- `If-None-Match` is sent only when a catalogue is in force: its
  value is exactly the quoted `catalogue_sha256` from local
  accepted (anti-rollback) state — never a server-supplied
  `ETag`, which is ignored if present. On first sync (nothing
  accepted yet) it is omitted; no fabricated validator is sent.
- One guard exists for the crash-ordering repair path (below):
  when no snapshot is in force, or the on-disk `catalogue.json` no
  longer holds the envelope the snapshot was installed from (file
  deleted by an administrator, or state persisted but the rename
  never happened), the validator is omitted so a conforming server
  re-delivers the accepted envelope and the file is repaired. A
  missing validator can only cause a full, verified re-fetch;
  omitting it can never weaken acceptance.
- No query string, no request body, no other headers. No token,
  parameter value or secret is sent; the heartbeat's
  `catalogue_version` hint is the only version signal used
  elsewhere, and it discloses only the version the heartbeat
  already reports.
- Whole-request deadline `polling.request_timeout_seconds`
  (default 30s, applied by the transport client). Response body
  cap **1 MiB** (1,048,576 bytes, the v0.1 envelope limit),
  enforced while reading with `io.LimitReader(cap+1)` inside the
  transport client; an oversized body is refused unparsed.

## Response handling (exact, exhaustive)

| Response | Handling |
|---|---|
| `200`, `Content-Type: application/json` (optional `charset=utf-8`), body ≤ 1 MiB | Body is exactly one DSSE catalogue envelope, byte for byte what `catalogue.json` would contain. No wrapper object. Verify-and-accept and install (below) |
| `304` | No change, **if the body is empty**. Last-good catalogue and snapshot are kept, the failure counter resets, next sync on the normal schedule, no audit entry. A 304 with a body is a protocol violation |
| `404` | Transport-class failure: this server currently offers no catalogue. Backoff, no audit entry, last-good kept |
| `401` / `403` / `429` / `5xx` | Transport failure per the transport classification, including clamped `Retry-After` on 429. Backoff, no audit entry, last-good kept |
| Redirect `3xx` | Transport failure, never followed. Backoff, no audit entry, last-good kept |
| Other `4xx` | Protocol violation. Backoff, no audit entry, last-good kept |
| `200` with body > 1 MiB | Transport-class failure, body refused unparsed. Backoff, no audit entry, last-good kept |
| `200` with wrong `Content-Type`, or a complete body within cap that is not a strict DSSE envelope | Catalogue rejection: `catalogue_invalid`, exactly one audit entry, last-good kept byte-identical |
| Truncated body / connection drop mid-body / read timeout | Transport failure (the bytes never arrived; nothing to verify or reject). Backoff, no audit entry, last-good kept, no partial file left behind |
| TLS trust failure (`server_untrusted` from the transport) | Exactly one `server_untrusted` audit entry for the attempt (the transport loop rule, written by this loop), then backoff. Last-good kept |

The truncated-versus-invalid distinction is pinned: an I/O error
while reading the body is a transport failure; a completely
received body that then fails strict decoding or verification is a
catalogue rejection with its reason code. A flaky network cannot
fill the audit log, and a forged catalogue cannot hide as a
network error.

**304-body detection, honestly.** Go's HTTP transport discards
wire bytes on `304` before the caller can see them (measured by
test probe: a raw-socket 304 with a 17-byte body surfaces with an
empty body). The agent therefore classifies a 304 as a protocol
violation when it observes a body **or** a declared
`Content-Length > 0` — Sealrun's protocol pins an empty-body 304,
so a declared length is a body. The one residual form is an
*undeclared* (chunked) 304 body: it is discarded by the standard
library before it can be observed. It is inert — never parsed,
verified or installed; the attempt is treated as an empty-body
304. This residual is pinned by a named test
(`Test304ChunkedBodyResidual`) so it cannot silently change.

## Verification and acceptance (reuse, do not reimplement)

For a complete 200 body, in exact order:

1. Load the trust store from the local trust directory
   (fail-closed rules above). Load failure is the rejection:
   `trust_store_invalid` or `catalogue_unknown_key`, one audit
   entry, nothing installed.
2. `catalogue.VerifyAndAcceptWithVerified(body, trustStore, stateDir)`
   — the v0.1 function (the additive exposure of
   `VerifyAndAccept` unchanged, used exactly as the runner uses
   it): envelope strict decoding (`catalogue_invalid`), trust
   lookup by `keyid` (`catalogue_unknown_key`; the payload is
   never parsed before this point), Ed25519 verification over the
   DSSE PAE (`catalogue_signature_invalid`), payload strict
   decoding and semantic validation (`catalogue_invalid`,
   including any execution field such as `script`/`shell`/`exec`
   anywhere), then anti-rollback against persisted state
   (`catalogue_rollback` for a lower version or an equal version
   with a different payload hash; `catalogue_state_invalid` for
   corrupt state or failed state persistence, state left
   untouched, never reset).
3. Only on acceptance: install the envelope and swap the snapshot.
   On any rejection: install nothing, swap nothing, audit exactly
   once, keep serving the last-good snapshot.

Payload `format_version` 1 and 2 are accepted; see
[command contracts](command-contracts.md) for the version 2 grammar
and the consistency checks against compiled commands.

Equal version with the same payload hash is idempotent acceptance,
exactly as v0.1: the state file is **not** rewritten (the original
`accepted_at` stands). If the local `catalogue.json` is missing or
holds different envelope bytes for the same payload (administrator
deleted the file, or a crash between state persistence and
installation), the fetched envelope **is** installed to repair the
file; this is the one case where installation happens without a
version increase, and it is tested.

Downgrade and same-version substitution are `catalogue_rollback`
and are audited with the attempted version and the verified signer
(the signature did verify; that is precisely what makes the
attempt noteworthy). Unknown-key and signature-invalid attempts
audit `catalogue_version: 0` and `signer_key_id: ""`, because
nothing was verified. All other rejection codes follow the merged
v0.1 verified-only rule (see `docs/audit-log.md`): catalogue
fields are logged only once cryptographically verified, with
rollback as the one exception the `WithVerified` exposure
returns. In particular a correctly signed but payload-invalid
catalogue audits `catalogue_invalid` with `0`/`""`, exactly as
the v0.1 runner audits it today.

Format 2 catalogues may additionally carry `checks[]` (issue #68).
The field is part of the signed payload and is validated with the
same whole-catalogue strictness at acceptance: a hostile or broken
`checks[]` rejects the entire catalogue as `catalogue_invalid` and
the previously accepted catalogue (with its checks) remains in
force — no prefix of a broken `checks[]` is ever applied. The
snapshot holder publishes the verified checks with the catalogue;
the local checks engine reconciles its active set from each new
snapshot. See `docs/local-checks-events.md`.

## Atomic installation and crash ordering (exact)

Installation of an accepted envelope, in exact order:

1. Write the exact received bytes to a temporary file in the
   state directory (`os.CreateTemp(stateDir, "catalogue.json.tmp-*")`,
   created `0600`), write fully, fsync the file, close it. On any
   failure remove the temporary file; the existing
   `catalogue.json` is untouched.
2. Run verification-and-acceptance on the in-memory bytes —
   acceptance persists anti-rollback state **before** the
   catalogue file changes. If verification or state persistence
   fails, remove the temporary file and stop: no installation, no
   snapshot swap, one audit entry with the rejection code.
3. Rename the temporary file over `catalogue.json`
   (`os.Rename` semantics on both operating systems — the same
   primitive v0.1 state persistence already relies on in CI), then
   fsync the state directory where supported (Linux; skipped on
   Windows, as in v0.1).
4. Swap the in-memory snapshot and update status. Only now does
   the new catalogue become visible to heartbeat reporting and,
   later, to job verification.

Crash analysis, stated honestly:

- Crash before step 2 completes: old catalogue file, old state,
  consistent. The next sync re-fetches.
- Crash after state persistence but before the rename: state
  records the new version and payload hash; `catalogue.json`
  still holds the old envelope. On restart the agent loads the
  old file, verifies it against state, finds it is a lower
  version than the accepted state, and must **not** serve it as
  current (that would be a rollback the agent inflicted on
  itself). Startup handles this: no snapshot is published from a
  file that contradicts state, an immediate sync is triggered
  (with the validator omitted, per the request guard above), and
  the server re-delivering the same version and hash is
  idempotent acceptance that repairs the file. If the server
  withholds it, the agent runs with no catalogue snapshot and
  therefore authorises nothing: fail-closed, never rolled back.
- Crash after the rename: new file, new state, consistent.

If step 3 fails after state was persisted (disk full, permission
change): report `catalogue_state_invalid` in status and on
stderr, audit one rejection entry with that code (attempted
version and verified signer, since acceptance happened), keep the
old snapshot in memory, and let the next sync repair via
idempotent re-acceptance. The anti-rollback state is never deleted
or rewritten backwards to "match" the old file: state only ever
moves forward. A leftover `catalogue.json.tmp-*` after a crash is
inert and ignored, as in v0.1. One Windows-specific transient
belongs here: `os.Rename` cannot replace a destination file that
another process currently holds open, so a concurrent reader
(e.g. a standalone `sealrun run` starting at that instant) can
make step 3 fail with access denied. That lands in exactly this
fail-closed path — old file and snapshot kept, state already
advanced, next sync repairs — never in a partial install. The
serve process itself does not hold `catalogue.json` open while
installing (its bounded reads close before the fetch), and the
atomicity test stresses this contention explicitly on both
operating systems.

## Snapshot holder (the API the job issue consumes)

```go
type Snapshot struct {
    Catalogue     *catalogue.Catalogue // verified, immutable after publication
    Version       uint64
    PayloadSHA256 string
    SignerKeyID   string
    AcceptedAt    time.Time
}

func (h *Holder) Current() *Snapshot        // nil when none accepted/loaded
func (h *Holder) CatalogueVersion() uint64  // 0 when nil; heartbeat provider
```

Publication is a single atomic pointer swap. A `Snapshot` and the
`catalogue.Catalogue` inside it are immutable after publication;
synchronisation never mutates a published snapshot, and consumers
must not mutate one either. A job verification that captured a
snapshot completes against that version even if a newer catalogue
lands mid-verification; the next job sees the new one. There is no
torn read and no lock held during execution. The holder also
implements the heartbeat `StatusProvider` (`CatalogueVersion`
from the snapshot, job counters honest zeroes until jobs exist),
so the heartbeat always reports the snapshot version actually in
force (or 0).

Synchronisation itself is single-flight: a mutex guarantees at
most one fetch-verify-install sequence at a time, whether
triggered by schedule, heartbeat hint or startup. Concurrent
triggers coalesce: a trigger arriving during an attempt schedules
at most one follow-up attempt, subject to the minimum interval
below. No goroutine-per-trigger pile-up.

## Schedule, hints and backoff (exact)

- First sync attempt immediately at `serve` startup, after the
  startup load below, without waiting one interval.
- Regular interval: `polling.catalogue_sync_interval_seconds`
  (default **300 seconds**, bounds 60..86400) after a successful
  sync (200 accepted or 304), with ±10% uniform jitter so a fleet
  does not synchronise. The bounds are the security property: an
  operator may tune freshness within them but cannot disable
  synchronisation or turn it into a fetch flood.
- Heartbeat hint: when a heartbeat response carries
  `catalogue_version` **greater** than the snapshot version, a
  sync attempt is triggered promptly, but never more often than
  once per **60 seconds** across all triggers (schedule, hint,
  explicit request). A hint equal to or lower than the local
  version triggers nothing and is never obeyed as a downgrade. A
  lying server gains only bounded extra fetches of a size-capped,
  signature-checked document.
- Failure backoff: the shared transport algorithm, unchanged —
  nominal `min(300s, 5s × 2^(n−1))` (from
  `polling.backoff_initial_seconds` / `backoff_max_seconds`),
  full jitter in `[nominal/2, nominal]`, reset on success (200
  accepted or 304), clamped `Retry-After` honoured on its 429
  retry. Catalogue rejections (forged, downgraded, unknown key)
  back off on the same schedule: the agent does not hammer a
  server that keeps offering bad catalogues, and the audit-entry
  rate for repeated rejections is bounded by the backoff.
- One loop, one goroutine for scheduling, under the `serve`
  shutdown context. Shutdown during a fetch cancels the request
  context after the 5-second grace (matching the transport
  sibling); shutdown during install completes or abandons the
  sequence at a step boundary such that the crash-ordering
  guarantees above hold (a temporary file may remain; it is inert
  and ignored).

Freshness, stated honestly: a withdrawn command stops being
authorised within roughly one sync interval — **300 seconds by
default** — of the server offering the new catalogue, sooner when
the heartbeat hint path works. (The originating issue text says
"15-minute interval" in its freshness paragraph while pinning the
300-second default; the implemented and documented default is
300s.) A server that withholds the new catalogue defeats freshness
entirely; that is the accepted residual power, mitigated by the
operator noticing a stale `catalogue_version` in heartbeats.

## Startup load (exact)

At `serve` startup, before the first sync and before the first
heartbeat reports a version:

1. If `catalogue.json` exists, read it with the v0.1 size-bounded
   reader and run it through verification against the local trust
   store and anti-rollback state (`VerifyAndAccept` semantics —
   idempotent for the already-accepted file). Publish the snapshot
   only if it verifies and is consistent with state.
2. If the file is missing: no snapshot, version 0, proceed to
   first sync. Missing is not an error in managed mode; the server
   is the normal delivery path. No audit entry.
3. If the file is present but invalid, unverifiable, or
   contradicts state (including the crash-ordering case above):
   publish no snapshot, audit one rejection entry with the precise
   reason code, log to stderr, and proceed to first sync. Startup
   does not refuse to run — the server may deliver the correct
   catalogue — but until a catalogue verifies, the agent
   authorises nothing. Fail-closed means no authorisation, not
   necessarily no process.
4. If anti-rollback state is corrupt (`catalogue_state_invalid`):
   publish no snapshot, audit, and keep attempting sync; every
   acceptance fails closed the same way until an administrator
   repairs state. State is never reset to make startup succeed.
   The heartbeat still runs so the operator can see the machine
   is alive and degraded.

Standalone `sealrun run system.info` is unchanged by catalogue
synchronisation: it keeps reading the local catalogue file with
v0.1 semantics and never touches the network.

## Status reporting (exact)

In-memory status, memory-only, no file, no inbound endpoint:

- `catalogue_version`, `catalogue_sha256`, `signer_key_id` of the
  current snapshot (zero values when none);
- `last_sync_attempt_at`, `last_sync_success_at` (local-clock
  instants; consumers format RFC 3339 UTC), `last_sync_result`:
  one of `accepted`, `not_modified`, `rejected` (with its reason
  code), `transport_failure`, `protocol_violation`;
- `consecutive_sync_failures` and the effective next-attempt
  delay.

Stderr lines on transitions only, each prefixed `sealrun serve:`:
first acceptance, version change (old → new), startup load,
rejection with reason code, first failure of a run (degraded),
recovery after failures, startup with no usable catalogue. No
line per routine 304. No secret, no parameter values, no envelope
bytes in any log line. The heartbeat reports only
`catalogue_version`; richer status stays local until a later phase
pins a channel for it.

## Audit behaviour (exact)

- The JSONL audit schema (version 2 with the phase-3 hash chain; see [`docs/audit-log.md`](audit-log.md)); this sibling adds no fields.
- Exactly one rejection entry per rejected catalogue attempt
  (including startup-load rejection and install-after-acceptance
  failure). Shape: `event: "rejection"`, `job_id: ""`,
  `command_id: ""`, `parameter_names: []`,
  `parameters_sha256: ""`, `status: "rejected"`, `exit_code: 3`,
  `duration_ms` measured, `reason_code` the precise v0.1 code,
  `catalogue_version`/`signer_key_id` per the v0.1 verified-only
  rule (attempted version and verified signer for rollback — and
  for install-after-acceptance failure, where acceptance
  happened — otherwise `0` and `""`).
- Successful sync, 304, transport failure and protocol violation
  produce **no** audit entry. The audit log records executions
  and rejections, not routine synchronisation. (The one transport
  exception is `server_untrusted`, audited once per refused
  attempt by the calling loop, as in the heartbeat loop.)
- If the audit log cannot be written when a rejection must be
  recorded, the catalogue is not installed and the snapshot is not
  swapped, even if it verified: an unaudited trust change must not
  happen. Report `audit_unavailable` on stderr, back off, retry.
  (Acceptance state may already have persisted in that attempt;
  the idempotent-repair path covers the retry, as pinned above.)

## Security considerations

- A compromised server's catalogue powers are exactly: withhold
  (accepted), replay an older signed catalogue (rejected,
  `catalogue_rollback`), substitute at the same version (rejected,
  `catalogue_rollback`), offer a forged or tampered catalogue
  (rejected, signature/unknown-key/invalid), flood with large or
  frequent responses (bounded by the 1 MiB cap, the 60-second
  minimum trigger interval and backoff), and deliver a valid newer
  catalogue sooner (which is its job). It cannot invent a command,
  widen local policy, authorise a sensitive operation, or replace
  trust keys.
- The kill-switch still works through sync: a validly signed newer
  catalogue with an empty `commands` list is accepted, installed
  and swapped like any other, withdrawing every command. Empty is
  valid; it is not special-cased as an error.
- Verification order is inherited from v0.1 and matters:
  unauthenticated payload content is never parsed beyond the
  envelope shell before trust lookup and signature verification,
  so a forged catalogue gets no parser attack surface beyond
  strict envelope decoding and base64.
- Last-good retention is a security property, not just
  availability: no failure mode — network, server, disk, audit —
  may leave the agent with a partially installed, unverified or
  rolled-back catalogue in force. The snapshot in force is always
  one that fully verified and was atomically installed.
- Sensitive operations are unaffected: a synchronised catalogue
  declaring a sensitive command changes nothing about its refusal
  downstream (policy refuses sensitive operations in phase 2).
  Catalogue expiry (`expires_at`) remains absent by design;
  withholding is the accepted residual power.

## Operator failure modes

| Stderr line | Meaning | Operator action |
|---|---|---|
| `catalogue loaded (version N)` | Startup load published the local catalogue | — |
| `catalogue startup: no usable catalogue (<code>)` | Startup found nothing usable; agent authorises nothing until a sync verifies | Check `<state>/catalogue.json`, trust directory and state; ensure the server offers a catalogue |
| `catalogue accepted (version N)` | First acceptance | — |
| `catalogue changed (version A -> B)` | Newer catalogue installed and swapped | — (check the kill-switch semantics if B withdrew commands unexpectedly) |
| `catalogue sync rejected (<code>)` | One attempt refused, audited once | Investigate per code: forged/downgraded/unknown-key offers, trust directory, or corrupt state (administrator repair; never auto-reset `catalogue-state.json`) |
| `catalogue sync degraded (transport failure)` | First failure of a run (network/server) | Check reachability and server catalogue offering |
| `catalogue sync degraded (protocol violation)` | First failure of a run (peer broke the response table) | Check server implementation |
| `catalogue sync recovered` | Success after failures | — |
| `catalogue sync audit_unavailable …` | A required rejection entry could not be written; nothing installed/swapped for that attempt | Repair state-directory permissions/disk; the loop backs off and retries |

## Limitations (stated plainly)

- **Not deployable.** No server ships here; certificate renewal is
  re-enrolment; Windows service packaging landed in phase 3
  ([`docs/windows-packaging.md`](windows-packaging.md)), while
  standalone runs outside the packaged tree keep only the
  deployment's ACL defaults. `serve` heartbeats and syncs its
  catalogue and executes nothing from the network.
- **No catalogue expiry.** Withholding a newer catalogue (including
  a kill-switch) is an accepted residual power; freshness is
  bounded by the sync interval and hints, not by expiry.
- **Key rotation is operational.** Add the new key file, publish
  catalogues signed by it at a higher version, then remove the old
  file. Revocation is removing the file; there is no signed
  revocation list in phase 2 (phase 3).
- **304 declared-length residual.** See "304-body detection,
  honestly" above: a chunked 304 body is discarded by Go's HTTP
  transport before it can be observed (and is inert). Everything
  else in the response table is enforced as written.
- **Crash window.** Between state persistence and the rename, a
  crash leaves state ahead of the file by design; startup refuses
  the stale file and the next delivery repairs it (see crash
  analysis). Until repair, the agent authorises nothing from the
  stale file.
