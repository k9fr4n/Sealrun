# Key rotation and certificate renewal

This document is the operator ceremony for issue #44: how every
Sealrun trust key is generated, held, rotated and retired, what
the operational server may and may not hold, and what to do when
a rotation stalls. It is the runbook referenced by
`docs/THREAT_MODEL.md` §4.1/§5 and ADR 0002. Rotation is the
planned path; a compromised anchor is revocation (issue #45),
not rotation — see the last section.

The single rule the whole design rests on: **the server is a
courier, never an author.** A new machine certificate is accepted
only for the same `machine_id` and the locally generated key it
was requested for, proven by signatures from both the old and
the new identity key. A new trust anchor is accepted only when
the current key of that same role signed the bundle introducing
it, at a strictly higher `bundle_version`. A compromised server
can delay rotation; it cannot direct it.

## Roles and custody

Five trust-anchor roles plus the machine identity key
(ADR 0002). No private key below ever lives on the agent except
the machine identity key, and no role key except job-signing
ever lives on the operational server.

| Role | Private key custody | Bootstrap anchor (version 0) |
|---|---|---|
| `catalogue` | Offline signing workstation, ideally hardware token/HSM; never on the server, in CI, or on a developer laptop | `<config>/trust/<keyid>.pub` files (multi-key set) |
| `job-signing` | May reside on the operational server (the bounded phase-2 root); the enrolled pin is the starting point | `job_signing_public_key` in `<state>/enrolment/enrolment.json` |
| `operator` | Offline, two-person control; never on the server | `<config>/operator-trust.json` (agent copy) and the helper's own copy |
| `update` | Offline, two-person control; never on the server | `<config>/update-trust.json` (administrator-provisioned first anchor) |
| `ca` | Enrolment CA ceremony, separated from every signing role; Ed25519 only for bundle rotation (see below) | `server.ca_fingerprint` in `config.yaml` plus `<state>/enrolment/ca-bundle.pem` |

Generation rules, all roles:

- Generate keys offline (air-gapped or dedicated signing
  workstation), ideally in a hardware token/HSM. The operator
  and update keys require two-person control for generation,
  signing and backup.
- Back up private keys sealed (split or escrowed) with the
  ceremony record. Never copy a private key to the operational
  server, a CI system, or a developer laptop. The job-signing
  key's possible server residence is the one documented
  exception, bounded exactly as job signing itself is bounded:
  read-only commands already authorised by catalogue and local
  policy, never sensitive, never another role. A compromised
  job-signing key can rotate itself; it cannot reach sensitive
  operations or any other role.
- The CA key ceremony is separate from every signing role. CA
  rotation by bundle is **Ed25519-only**: the signing CA key
  and every introduced CA certificate must be Ed25519. A
  bootstrap CA that is not Ed25519 cannot rotate by bundle —
  administrator re-provisioning of `config.yaml` and the
  enrolment bundle is the path for such deployments.

The update role has no anchor until an administrator provisions
`<config>/update-trust.json` (0640 root:sealrun on Linux,
administrator-owned on Windows). **A bundle can never create
the first anchor of a role**: with no bootstrap anchor, every
update bundle is rejected as unknown-signer. Provision the
first anchor deliberately, like every other bootstrap file.

## Machine certificate renewal (automatic)

No ceremony step is needed per machine. The agent renews at
two-thirds of the active certificate's lifetime (jittered
±1 hour, checked at startup, hourly, and before heartbeats
once due, with phase-2 backoff capped at 300 s in between).
Every renewal generates a fresh Ed25519 identity key locally;
the private key never leaves the machine. The CSR carries the
same `machine_id` subject/SAN encoding as enrolment. The proof
of possession binds machine, CSR hash, server origin, the
bootstrap CA fingerprint, a fresh nonce and a 600-second
window, signed by both old and new keys. On success the
candidate is proven by a heartbeat over a fresh mTLS
connection, then `current.json` is replaced atomically (the
single commit point), then the client/signer pair swaps
atomically. The previous generation is deleted at the earlier
of its certificate expiry and 24 hours after the swap. Before
that destruction, a **public-only record** of its key is kept
in `<state>/identity/retired-public-keys/<keyid>.pub`
(canonical base64 form, no private material) so audit
checkpoints it signed stay verifiable indefinitely: the
audit verifier selects each checkpoint's key by
`signer_key_id` from the current key plus all retired
records, and export bundles carry every key that signed a
retained checkpoint (see [`docs/audit-log.md`](audit-log.md)).
Deleting a retired record is detectable as an unknown
signer; records are evidence and must be retained/exported
with the log.

Operational duties:

- Choose certificate lifetimes against the two-thirds trigger:
  the server must support `POST /v1/renew` **before** the first
  fleet certificate reaches two-thirds of its life. An old
  server answering 404 degrades rotation (backoff, degraded
  status), never security — the agent keeps operating until
  expiry.
- Monitor renewal failures before expiry (audit
  `certificate_renewal` rejections, heartbeat degraded state).
  A machine whose certificate expires before renewal exits 3
  with `identity_invalid`; recovery is explicit administrator
  re-enrolment, exactly as in phase 2. Renewal prevents
  expiry; it does not resurrect.
- Results signed before a swap remain transmissible during
  the overlap window.

## Trust-anchor rotation procedure

Per role, independently (rotating one role never touches
another):

1. **Generate the successor key** offline under the custody
   rules above. Record its `key_id` (raw-key SHA-256;
   certificate-DER SHA-256 for `ca`).
2. **Author the rotation bundle** signed by the *current* key
   of the same role: successor as `active`, predecessor as
   `retiring` with `retire_after` exactly 30 days after the
   bundle's `issued_at`, `bundle_version` = previous + 1,
   `expires_at` at most 180 days after `issued_at`. The agent
   rejects anything else fail-closed (wrong signer, rollback,
   three keys, duplicated ids, windows over 2 years).
3. **Publish the bundle to the server as courier.** The
   server stores and forwards envelopes it cannot author.
   Withholding is delay, bounded by the table below.
4. **Operator role only:** provision the successor anchor
   into *every helper's* administrator-owned copy
   (`<helper config>/operator-trust.json`), then **restart
   each helper** so it loads the new copy — the helper reads
   anchors once at startup and never reads rotated bundles.
   Until both steps are done, successor-signed
   authorisations are refused at the helper with
   `operator_authorisation_unknown_key`, fail-closed. This
   step is a dated checklist item per helper, not a hope.
5. **Watch convergence** in heartbeat status
   (`trust_bundle_versions` per role) until the fleet reports
   the new version. Debris: a machine that never converges is
   usually offline, on the old server path, or failing bundle
   verification — its audit log shows the pinned rejection
   code per attempt.
6. **Wait out the 30-day `retire_after`**, then publish the
   removal bundle (successor only, next `bundle_version`).
   Removal before `retire_after` is rejected; a bundle still
   listing the retiring key after 90 days is rejected as
   stale. Once removed, the key is gone forever: later
   bundles reintroducing it are rejected, and artefacts it
   signed fail as unknown-key.
7. **Destroy or archive the retired private key** per policy
   (the ceremony record keeps the destruction date).

### Timelines against the pinned windows

Worked example for one rotation starting at day 0:

| Day | Step | Bound that enforces it |
|---|---|---|
| 0 | Latest safe start: successor generated, bundle authored and couriered | — |
| 0 | Operator: helper copies provisioned **and helpers restarted** | Successor authorisations refuse at helpers until done |
| 0–30 | Overlap: either key verifies (operator retiring authority ends at day 30 sharp) | `retire_after` = issued + 30d |
| 30 | Retiring operator key authorises nothing sensitive, even before the removal bundle arrives | agent and helper enforce identically |
| 30–90 | Removal window: publish removal bundle any time from day 30 | removal before `retire_after` rejected |
| 90 | Hard deadline: a bundle still listing the retiring key is stale-rejected | 90-day stale bound |
| +180 | Bundle expiry ceiling: author bundles expiring at most 180 days after issue, and re-issue before expiry | `expires_at` ≤ issued + 180d |

**Monthly operator cadence:** once rotation has begun for the
operator role, re-issue a fresh operator bundle at least
monthly. Sensitive operations refuse from 30 days past the
last accepted bundle's `issued_at` until a fresher valid
bundle is accepted (bootstrap-only fleets with no accepted
bundle have no such bound). The server withholding bundles
runs the fleet into exactly these bounds — detectable in
heartbeat status and audit, never silent authority extension.

**Catalogue standby warning:** accepting a catalogue bundle
replaces the whole `.pub` set. Standby catalogue keys not
listed in the bundle are dropped at acceptance and do not
survive silently — re-provision them as bootstrap anchors
(only meaningful before any bundle exists) or introduce them
by a later bundle signed by the then-current key. Any
currently trusted catalogue key (including a standby `.pub`
key) may sign the next catalogue bundle.

**Update first anchor:** provisioning
`<config>/update-trust.json` is a one-time administrator step
per machine (shipped example `update-trust.json.example`
beside the operator example). Until it exists, update bundles
are rejected and signed updates have no anchor to verify
against. The helper additionally holds its own copy of the
update anchor (`update-trust.json` beside its allowlist):
a rotated successor is accepted by the helper only once the
administrator provisions it into that copy, which is the
pinned rotation procedure for the update root (see
[`docs/update.md`](update.md)).

### Failure bounds (exact)

| Situation | Sensitive | Read-only | Heartbeat/results |
|---|---|---|---|
| Renewal failing, certificate valid | continue to expiry | continue | continue; backoff |
| Certificate expired | refused, exit 3 `identity_invalid` | managed stops; standalone `run` unaffected | stops; re-enrol |
| Operator anchor expired/unknown/removed, bundle expired | refused immediately, zero grace | unaffected | continue |
| Operator bundle 30d stale (after first accepted bundle) | refused until fresh bundle | unaffected | continue; degraded |
| Catalogue/job-signing anchor past `not_after` | refused | 72h grace (below), then refused | continue while cert valid |
| Update anchor expired/unknown | unaffected | unaffected | continue; signed updates refuse |
| CA anchor expired, no successor | refused (no trusted channel) | refused for new jobs | `server_untrusted`; no fallback CA, ever |
| Bundle rollback/bad signature/unknown signer | refused for that role; previous set stays | same per role | continue; audited |

The 72-hour grace exists only for bundle-issued catalogue or
job-signing anchors carrying `not_after` (bootstrap anchors
have no window and never enter grace). It runs from the
anchor's `not_after`, covers new read-only jobs only, only
against the catalogue version accepted before expiry, only
when local policy allows, and only for jobs whose own expiry
falls inside the grace window. It never covers sensitive
operations or accepting new trust material.

## When rotation stalls

- **Bundle rejected fleet-wide:** read the audit reason code.
  `*_unknown_key` means the bundle signer is not in the
  current trusted set (wrong key, dropped standby, or helper
  copy not yet provisioned/restarted for the operator role).
  Signature-invalid codes mean the envelope or signature is
  corrupt. `trust_anchor_revoked` means rollback, stale
  overlap, early removal, or resurrection — check
  `bundle_version` monotonicity and the 30/90-day windows
  against the fleet's reported versions.
- **Server withholds bundles:** the bounds above are the
  detection: operator sensitive refusal at day 30 after the
  last accepted bundle, read-only refusal 72h after anchor
  expiry, managed stop at certificate expiry. Restore courier
  service; no machine state needs repair — the next valid
  bundle the agent fetches is accepted on its merits.
- **Corrupt rotation state** (`state/trust/state.json`,
  bundle files, `identity/current.json`): the agent fails
  closed per role and never auto-resets. Recovery is an
  administrator act: inspect, then re-provision by hand or
  re-enrol the machine. Tampering with agent state can deny
  service; it cannot manufacture trust.

## Rotation is not revocation

A compromised anchor key is **revocation** (issue #45:
revocation lists, emergency withdrawal), not rotation.
Rotation is the planned, slow path with 30-day overlaps — it
cannot emergency-stop a stolen key today. Use rotation for
ageing keys and planned replacement; use revocation for
compromise. Bootstrap trust replacement by an administrator
(re-provisioning `trust/`, `operator-trust.json`,
`update-trust.json`, or the config CA fingerprint) remains
possible at any time and is the ultimate recovery; it is a
deliberate, audited-by-procedure act, never an agent
behaviour. The agent never writes bootstrap trust.
Revocation itself is implemented agent-side (issue #45,
[`docs/revocation.md`](revocation.md)): per-role signed
lists with 24 h sensitive freshness and the 7-day read-only
grace, the emergency files, and the helper mirror. Renewal
is revocation-guarded (amendment F): a revoked active
certificate enters the terminal state instead of renewing,
and a renewed certificate already named by a list is never
committed.

Accepted residuals, stated plainly: a compromised job-signing
key can rotate itself (bounded to read-only,
catalogue-and-policy-gated execution); a compromised CA can
issue certificates and rotate the CA anchor (bounded to
transport identity, never command authorisation); an attacker
with the agent account can delete rotated bundles or identity
generations and deny service, but cannot forge a bundle, a
certificate or an operator authorisation.
