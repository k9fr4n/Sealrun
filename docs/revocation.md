# Revocation lists (phase 3, issue #45)

Signed, monotonic revocation lists are the emergency brake for trust
anchors and machine certificates: "this key or certificate must never be
trusted again, starting now." There is no CRL and no OCSP (see the issue
for the rationale: a pinned offline CA, one outbound courier channel,
and keys that are not certificates at all). Revocation data is trusted
because of who signed it, never because of who delivered it. The server
can withhold or replay lists; it cannot forge, un-revoke, roll back, or
extend freshness. Withholding becomes a visible, bounded outage.

## Format (exact)

One DSSE list per root role — `ca`, `catalogue`, `operator`,
`job-signing`, `update` — as **separate envelopes**, never co-signed.
`payloadType` is exactly `application/vnd.sealrun.revocations.v1+json`,
exactly one signature, `keyid` equal to the signer's `key_id`:
lowercase hex SHA-256 of the raw 32-byte Ed25519 public key for the four
key roles, and of the signer **certificate DER** for `ca` (the single
exception, sibling f amendment B). No SubjectPublicKeyInfo hashing
exists anywhere.

Payload (strict, no other fields): `format_version` exactly `1`,
`root_role`, `signer_key_id` (must equal the envelope `keyid` and be in
the role's effective anchor set, unrevoked), `list_version` (uint64 ≥ 1,
strictly monotonic per role), `issued_at`/`next_update` (RFC 3339 UTC,
second precision; `issued_at < next_update ≤ issued_at + 24h`),
`entries` (at most **512**, possibly empty — an empty list is the
routine freshness heartbeat and producers must re-issue well inside
24 hours even when nothing changed).

Entries (strict): `key_id`, `certificate_serial`, `machine_id`,
`reason` (`key_compromise`, `superseded`, `cessation_of_operation`,
`privilege_withdrawn`, `unspecified`), `revoked_at`. In the four key
lists every entry has a non-empty `key_id` and empty serial/machine.
In the `ca` list every entry has a non-empty canonical serial
(lowercase hex of the minimal big-endian bytes, zero as `00`);
`machine_id` is non-empty exactly for machine certificates; `key_id`
may carry the certificate's raw-key hash or be empty and is
informational only — matching is by canonical serial (and `machine_id`
for the own certificate). No entry may name the signer. Entries are
sorted ascending by (`key_id`, `certificate_serial`, `machine_id`);
duplicates and unsorted lists are invalid. Enforcement is not
backdated: a key is distrusted from acceptance.

Cap arithmetic (disclosed): a maximal entry serialises to 287 bytes,
288 with its comma; 512 entries ⇒ under 148,000 bytes of payload,
under 198,000 bytes base64 inside the DSSE envelope (cap 256 KiB), and
five maximal envelopes stay under 990,000 bytes inside the 1 MiB
response cap. A list at the cap always fits both caps.

The `ca` list is reserved to **Ed25519 CA signers**: a deployment whose
bootstrap CA is not Ed25519 cannot produce or accept a signed `ca`
list. That role then stays never-fetched (sensitive work blocked,
read-only work inside the never-fetched grace), the emergency file
still revokes server and own serials locally, and recovery is
out-of-band re-provisioning of an Ed25519 CA bootstrap (new fingerprint
and `ca-bundle.pem`, then a first signed list). There is no
non-Ed25519 DSSE variant and no silent exemption.

## Verification and acceptance (two-phase)

Phase 1 per envelope, in bundle order: strict envelope decode →
trust lookup by `keyid` in the union of effective anchor sets
(payload unparsed) → Ed25519 verification (payload still unparsed) →
strict payload decode, `signer_key_id` must equal the verified
`keyid`, payload role must be the signer's role. Phase 2: two verified
envelopes for one role are **both** rejected; then per survivor the
signer-revoked check against the previously accepted list and the
emergency file; semantic validation (window ≤ 24 h, `issued_at` not
more than 120 s in the future, entry shapes, 512 cap, sorting,
duplicates, no signer-naming entry); anti-rollback (lower version, or
equal version with a different payload hash —
SHA-256 of the exact decoded payload bytes — rejected; equal version
and hash is idempotent). Acceptance persists the envelope file, then
the state file, then swaps the in-memory snapshot, then audits
(accept-then-audit, like trust synchronisation): an audit failure
after acceptance leaves the list enforced and is reported on stderr.
A newer list whose `next_update` is already past is accepted for its
revocations but never restores freshness.

## Delivery

`GET /v1/revocations` over the existing mTLS transport. Request
headers are exactly `Accept: application/json`,
`User-Agent: sealrun/<version>`, and the transport's `X-Request-Id`;
no query, body, or conditional validator. A 200
`application/json` body is `{"protocol_version":"1","lists":[...]}` —
strict wrapper, at most five envelopes. Whole response ≤ 1 MiB, each
envelope ≤ 256 KiB, enforced while reading: oversized is a transport
failure (no audit, last lists kept); a complete-but-invalid body is a
`trust_store_invalid` rejection (one audit entry). `304` and any
redirect are protocol violations (backoff, no audit); `404/401/403/
429/5xx` are transport failures with shared backoff and clamped
`Retry-After`; other 4xx are protocol violations. Schedule: first
fetch at `serve` startup before the first job poll, then hourly ±10%
jitter after success; the heartbeat `revocation_versions` hint may
accelerate, clamped to once per 60 seconds across all triggers;
single-flight with at most one coalesced follow-up.

## Persistent state

- `<state>/revocation-state.json` — per-role
  `{list_version, payload_sha256, issued_at, next_update, accepted_at,
  signer_key_id, signer_public_key}`, the explicit
  `own_certificate_revoked` flag (`null` or
  `{certificate_serial, machine_id, source, detected_at}`), and
  `first_seen_at`. `signer_public_key` (canonical base64 raw key) lets
  persisted envelopes re-verify after the signer rotates out.
- `<state>/revocation/<role>.list.json` — the accepted envelope per
  role, byte-identical, written before the state that references it.
  On startup each envelope is re-verified in full (decode, signature
  against the recorded key, payload hash, role/version/window against
  state, shapes/sorting/duplicates/cap) before enforcing anything.
- `<state>/revocation-first-seen.json` — `first_seen_at`, created at
  enrolment or first `serve` startup, never moved. Later absence,
  disagreement between marker and state, or any corruption is
  fail-closed: no list accepted, no admission (read-only grace is not
  computed from corrupt data), heartbeat/fetch/result transmission
  continue, one `trust_store_invalid` audit entry per startup attempt,
  files never reset or repaired by the agent. Wholesale deletion of
  marker, state and envelopes together is indistinguishable from first
  startup and is a state-directory-owner power, documented as such.
- Writes are atomic (temp, fsync, rename, directory fsync), `0600` in
  a `0700` directory.

## Staleness (exact)

Freshness is per role from the signed `next_update`, never from fetch
time; no skew extends any bound. **Sensitive** work (operator
authorisation, anything through the helper, update installation)
requires `now ≤ next_update` for every depended-on role (`operator`,
`catalogue`, `job-signing`, plus `ca`; update: `update`, `catalogue`,
`ca`) — past it, admission stops `trust_store_invalid`. **Read-only**
work may continue while `now ≤ next_update + 7 days`, exactly; past
that, read-only admission stops while heartbeat, fetching and
queued-result transmission continue. **Never fetched**: sensitive work
is blocked from the first instant; read-only grace runs to
`first_seen_at + 7 days`. One stale role blocks only its dependents.

## Enforcement and precedence

Every path asks the revocation question after signature verification:
unknown key beats revoked, signature-invalid beats revoked, revoked
beats every later check (expiry, mismatch, replay, policy, parameters,
rollback), beats staleness, and beats the 72-hour anchor grace.
Catalogue acceptance, job admission/execution-start (job-signing and
the installed catalogue's **recorded** signer), operator verification
(agent and helper), the update query, server-certificate checking
(after chain/SAN, inside the shared peer verifier, audited once per
transition as `certificate_revoked`), and the own-certificate check
(at startup, after `ca` acceptance, after emergency reloads, and
before renewal) all enforce identically. The agent checks freshness
before helper dispatch; the helper enforces the revoked set (below)
but not freshness.

## Emergency files and the helper mirror

Agent copy `<config>/revocations-emergency.json` and helper copy
`<helper-config>/revocations-emergency.json`: strict
`{format_version: 1, entries: [...]}` (max 1,000; per-entry
`root_role`; sorting not required), administrator-owned, unsigned by
design, never written by the agent or helper. Linux `0640
root:sealrun` / `0640 root:sealrun-helper`; Windows DACLs mirror the
operator-trust rows (see the packaging docs). Effect is union and
add-only — emergency content can never un-revoke or extend freshness.
The agent re-reads at every decision batch and at least every 60
seconds even when idle (cached by mtime/size, at most once per
second); the helper re-reads per invocation. A present-but-malformed
file fails closed (both admission classes stop; heartbeat and fetching
continue) with one `revocation_emergency` audit entry per transition.
Examples ship beside the operator examples on both platforms.

The helper additionally holds a **mirrored operator list**
(`<helper-config>/revocations-operator.json`: `format_version`,
`envelope`, `signer_public_key`, `payload_sha256`), provisioned by the
administrator ceremony that also provisions helper anchors: copy the
agent's accepted operator envelope and signer key in, restart the
helper. The helper fully verifies it at startup (signature, signer in
its own anchor set with the recorded key, payload hash, role, shapes)
and records a high-water mark in helper state — a rolled-back mirror
is refused at startup. Refresh it on the list-production cadence; the
emergency file is the no-restart brake meanwhile. The helper judges
the revoked set, never freshness: a compromised agent could dispatch
against a stale mirror, but still needs a valid authorisation from a
helper-trusted key inside the allowlist with anti-replay.

The helper likewise holds a **mirrored update list**
(`<helper-config>/revocations-update.json`, produced by
`sealrun update export-revocation-mirror` and installed by
the administrator ceremony in [`docs/update.md`](update.md)).
Unlike the operator mirror it is verified at apply time
against the helper's own update anchors, with the same
no-grace freshness rule as the agent's `CheckUpdateKey`:
absent, stale, forged or rolled-back mirrors refuse the
update (never `service.restart`), and the helper's own
emergency file update-role entries apply union-style.

## Own certificate revoked

Judged on the active certificate of `current.json` (canonical serial +
`machine_id` both matching; a non-active previous generation changes
nothing). On revocation: admission stops, queued jobs are rejected
`certificate_revoked` with terminal records persisted, a running
read-only job finishes and its result queues locally, a running
sensitive operation **completes honestly** (there is no cancellation
path — the helper finishes and audits it; nothing is auto-resumed),
polling/transmission/heartbeat/fetching stop, exactly one
`revocation_ca` audit entry is written, the terminal flag persists,
and `serve` exits 3 after the graceful-shutdown bound. A restart
re-enters the terminal state from disk with no network. Renewal is
guarded: a revoked active certificate never renews, and a renewed
certificate already named by a list is never committed. Recovery is
explicit re-enrolment with a **fresh identity key** keeping the same
`machine_id` only: `sealrun enrol --force-reenrol --fresh-key`
generates a new key pair, destroys the quarantined key, clears the
terminal flag after commit (roles, envelopes and `first_seen_at`
survive), and audits the transition. When the server issues for the
same `machine_id` the machine keeps its identity; a different
assignment is accepted and recorded.

## In-flight behaviour

Revocation is evaluated at admission and again at execution start;
admitted-but-not-started work is treated as not admitted. Queued
read-only/sensitive jobs whose signer is revoked are rejected
`trust_anchor_revoked` at execution start (terminal record, result
transmitted). Running work completes under its captured snapshot and
is audited honestly; nothing subsequent is admitted under a revoked
key and nothing is re-executed, re-signed, or rewritten. Completed
results keep transmitting. A staged update whose key is revoked is
discarded, never installed; an installed update is never uninstalled
by revocation. The update contract for the signed-update sibling is
`revocation.Store.CheckUpdateKey(keyID, now) UpdateDecision{Revoked,
Stale, ListVersion, NextUpdate}` — revoked beats stale, update has no
grace in the query, and the query performs no I/O or audit.

## Audit

Six events (`revocation_catalogue`, `revocation_job_signing`,
`revocation_operator`, `revocation_update`, `revocation_ca`,
`revocation_emergency`) join the closed enum (chained at schema_version 2;
see [`docs/audit-log.md`](audit-log.md)):
empty job/command, `catalogue_version` 0, signer = list signer
(empty for emergency), success/rejected with exit 0/3. Envelopes
rejected before their role is known use the merged `rejection`
empty shape with `trust_store_invalid`. Exactly one entry per
acceptance, per rejection, per emergency transition, per
own-certificate transition, and per server-certificate refusal
transition. See [`docs/audit-log.md`](audit-log.md).

## Playbooks (revoke first, rotate second, investigate throughout)

- **Operator**: land the `operator` revocation (signed by the other
  overlapping key, or emergency file + re-provisioning), re-issue
  authorisations under a fresh key, refresh every helper mirror and
  restart helpers, audit-review sensitive executions by the revoked
  key.
- **Catalogue**: revoke, publish a higher-version or kill-switch
  catalogue under a non-revoked key, confirm fleet catalogue versions
  advance; jobs authorised by the revoked-signer catalogue refuse
  until then.
- **Job-signing**: revoke, rotate the server-side key via the
  trust-anchor bundle, expect queued old-key jobs rejected `trust_anchor_revoked`
  at execution start and re-issued under the new key.
- **Update**: revoke, staged updates discard per the in-flight
  contract, re-issue at a higher version under a non-revoked key, never
  roll installed agents back.
- **Machine certificate**: revoke serial + `machine_id` in the `ca`
  list (or emergency file), treat the identity key as compromised,
  explicit fresh-key re-enrolment per machine, review old-identity
  results (queued results signed by the old key are not transmissible
  after recovery).
- **Server certificate**: revoke the serial in the `ca` list, rotate
  via the CA bundle; agents refuse the old certificate as
  `certificate_revoked` (audited once per transition) meanwhile.
- **Non-Ed25519 bootstrap CA**: no signed `ca` list is possible —
  emergency-file serial revocation meanwhile, out-of-band
  re-provisioning of an Ed25519 CA bootstrap (new `ca_fingerprint` and
  `ca-bundle.pem` on every machine), then a first signed list. The
  `ca` role stays never-fetched until then: sensitive work blocked,
  read-only work inside the never-fetched grace. Never a silent
  exemption.
- **Helper mirror refresh**: copy the accepted operator envelope into
  `<helper-config>/revocations-operator.json` (with its
  `signer_public_key` and `payload_sha256`), restart the helper, on
  the list-production cadence as a dated ceremony checklist — exactly
  like helper anchor provisioning.
- **The only key of a role**: no server-delivered artefact can fix
  it, because every such artefact is verified by that key and a key
  cannot credibly revoke itself. Emergency-file revocation on every
  machine first, then out-of-band re-provisioning of bootstrap trust
  and a new anchor bundle, then fresh lists. Fleets needing more than
  512 simultaneous revocations per role rotate keys and re-issue.
