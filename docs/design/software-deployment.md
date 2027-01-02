# Software deployment — frozen design (phase 4B.5, issue #73)

> **DESIGN ONLY — nothing in this document is implemented.**
> There is no `software.install` or `software.uninstall`
> command in the shipped agent, no heartbeat capability for
> deployment, no accepted `deployment` policy field, no helper
> operation, no endpoint, no manifest parser and no reason code
> added by this issue. The identifiers named below are future,
> unimplemented subjects. A future implementation (phase 5,
> unless the maintainer decides otherwise in writing) may only
> be built behind the go/no-go criteria in section 18, and only
> by re-pinning, in writing, anything this design leaves to
> phase 5. Test-only conformance vectors under
> `testdata/conformance/software-deployment-manifest-v1/` are
> executed by a test-only validator; they are not product code
> and ship in no binary.

This document freezes the complete future model: trust roots,
the signed package-manifest contract, publisher verification,
the download-source constraint, compiled silent/uninstall
profiles, the future local-policy shape, the operator
authorisation binding, detection before and after through
`software.inventory`, anti-rollback and the signed rescue
procedure, audit, the refusal mapping, and the go/no-go gate.
The protocol grammars and verification order are stated
normatively in
[`spec/protocol/README.md`](../../spec/protocol/README.md)
section 8b; this document is the normative detail behind them.
Where this document and that section ever disagree, both must
be corrected together; neither silently wins.

The security sentence, true on paper before any installer code
exists and required to stay true in any future implementation:
**a future deployment implementation can only ever install one
exact artifact, of one exact product and monotone version, from
one locally allowlisted source, with one compiled silent
profile, under one single-use operator authorisation bound to
that manifest and that machine, after local policy has allowed
the product, the publisher and the source; a compromised
server, a substituted artifact, a downgrade or a free-form
argument each independently make installation impossible.**

## 1. Future command shape (specified, not implemented)

The future implementation is expected to add exactly two
`sensitive` commands, named here only so the design has
concrete subjects: `software.install` and
`software.uninstall` (schema version 1, platforms `windows`
and `linux`, helper-backed, running as long operations under
[`docs/long-operations.md`](../long-operations.md)). Naming
them creates nothing today.

Phase 5 must explicitly re-pin, consuming this design: the
operation family (either a new `software_deployment` family by
explicit re-pin of the four-family contract, or a proof that
an existing family fits — never a silent fifth family); the
capability names; catalogue and policy version handling; any
new reason codes (section 16 lists where phase 5 must decide);
and the carriage of the rescue envelope — job field versus
command parameter (section 11) is a named phase-5 re-pin.

macOS deployment is not designed here and is not implied by
any field or enum (decided question 2). A macOS design reopens
this document rather than extending it silently.

## 2. Trust roots

Deployment introduces exactly one new trust root, separate
from every existing root (ADR 0002): the **deployment root**.
It is not the catalogue key, not the job-signing key, not the
operator key, not the update root, not the enrolment CA and
not the machine identity key, and no key ever serves two
roles. Transport (mTLS) is never a source of trust; a
capability announcement authorises nothing.

1. **Root anchor, local provisioning only.** The deployment
   root public key is provisioned locally by an administrator
   through the same local-provisioning discipline as the other
   anchors (administrator-owned files, never written by the
   agent, never delivered by the server, catalogue, job or
   manifest). The privileged helper holds its own
   administrator-provisioned copy of the deployment anchor,
   provisioned and reloaded exactly like the helper's operator
   and update copies; a phase-5 spike that cannot prove this
   split without widening helper peer authentication is a
   no-go finding (criterion 4), not a detail to absorb. A
   machine with no provisioned deployment root can never
   install software, whatever else it is told: absence of the
   anchor is a refusing default, not an error state to be
   repaired remotely.
2. **Signing keys.** Day-to-day manifests are signed by a
   deployment signing key certified by the root through a
   signed deployment key set (section 3), reusing the phase-3
   rotation mechanics by reference
   ([`docs/key-rotation.md`](../key-rotation.md)): DSSE
   envelope, monotone version with persisted anti-rollback,
   explicit validity windows, and rejection of a key set that
   is expired, rolled back, malformed or signed by anything
   other than the root anchor.
3. **Rotation stops at acceptance.** Publishing a
   higher-version key set is rotation. The moment a new key
   set is accepted, keys it no longer lists stop being
   accepted for new manifests. Manifests already admitted as
   operations keep their admission record (manifest hash) and
   are governed by the long-operation contract; there is no
   other overlap window. Two signing keys are both accepted
   for new admissions only when one accepted key set
   explicitly lists both.
4. **Revocation.** A root-signed deployment revocation list
   (section 4) names revoked signing keys and revoked manifest
   hashes, reusing the phase-3 revocation mechanics by
   reference ([`docs/revocation.md`](../revocation.md)). A
   revoked signing key or manifest hash is refused even if
   every other check passes. Freshness is bounded as pinned in
   section 4, so a server that withholds revocation updates
   cannot keep a compromised key useful indefinitely;
   withholding is otherwise accepted (anti-rollback prevents
   moving backwards, not withholding) and the staleness bound
   converts withholding into refusal.
5. **Root compromise is local recovery only.** Compromise of
   the deployment root itself cannot be repaired remotely,
   exactly like the other roots. Recovery is local
   re-provisioning of the anchor by an administrator: replace
   the anchor file, reset the persisted key-set and revocation
   versions under local control, and audit the event
   (section 13). Every other guarantee (catalogue, policy,
   operator authorisation, audit) still holds and still
   constrains even a root-signed manifest in the meantime.
6. **Publisher trust is separate again.** The deployment root
   attests that this artifact is approved for deployment; the
   publisher signature attests who built it (section 7).
   Neither substitutes for the other. With local policy
   allowlists and the operator authorisation, these are four
   independent decisions held by four different holders.

**TEST-ONLY keys.** The conformance vectors use deterministic
test keys derived from public seed labels
(`sealrun-test-only-deployment-root-v1`,
`sealrun-test-only-deployment-signing-v1`,
`sealrun-test-only-deployment-signing-revoked-v1`,
`sealrun-test-only-deployment-unknown-v1`). Anyone can
reproduce those private keys. They are labelled test-only in
every vector file and in this document, are accepted by no
product code (none exists), and must never anchor a real
deployment.

## 3. Deployment key set (frozen)

Payload type: `application/vnd.sealrun.deployment-key-set.v1+json`,
one DSSE envelope (spec section 6), exactly one Ed25519
signature by the pinned deployment root, `keyid` the lowercase
hex SHA-256 of the raw 32-byte root public key. Decoded
payload at most 65536 bytes. The payload is a strict JSON
object with exactly these fields, following the phase-3
trust-bundle shape ([`spec/protocol/schemas/trust-bundle-payload.json`](../../spec/protocol/schemas/trust-bundle-payload.json)):

| Field | Exact rule |
|---|---|
| `protocol_version` | String, exactly `"1"`. |
| `key_set_version` | Integer ≥ 1, plain integer syntax, monotone per machine: a new acceptance requires a version strictly greater than the persisted accepted version, except that an equal version whose decoded payload is byte-identical to the previously accepted payload (SHA-256 of the decoded payload bytes) is an idempotent re-presentation; equal version with a different payload, and any lower version, are rollback refusals (phase-3 precedent: `agent/internal/trustanchor/bundle.go:446-461` for the equal/lower rule, `agent/internal/revocation/accept.go:182-198` for comparing payload hashes). |
| `issued_at` | RFC 3339 UTC, `Z` suffix, second precision. |
| `expires_at` | RFC 3339 UTC, `Z` suffix, second precision; strictly after `issued_at` and at most 180 days after it (the trust-bundle precedent). |
| `keys` | Array of 1..4 entries, sorted ascending by `key_id`, no duplicates. |

Each `keys` entry is an object with exactly the fields
`key_id`, `public_key`, `not_before`, `not_after` — no more,
no fewer:

| Entry field | Exact rule |
|---|---|
| `key_id` | 64 lowercase hex characters, equal to the SHA-256 of the decoded raw public key. |
| `public_key` | Canonical standard base64 (padded) of exactly 32 raw Ed25519 bytes. |
| `not_before` | RFC 3339 UTC, `Z`, second precision. |
| `not_after` | RFC 3339 UTC, `Z`, second precision; strictly after `not_before` and at most `not_before` + 2 calendar years (`AddDate(2, 0, 0)`, the trust-bundle entry rule at `agent/internal/trustanchor/bundle.go:317`). |

**Named deviations from the trust-bundle shape** (each is a
deliberate decision, not an improvisation):

- No `role` field: the payload type itself names the sole
  deployment role, and a role field would only create a
  mismatch to check.
- No `status` (`active`/`retiring`) and no `retire_after`:
  acceptance is stop-on-acceptance (section 2). A key the new
  set stops listing is dead for new manifests at acceptance;
  the 30/90-day overlap machinery of trust bundles is not
  imported, because manifests (unlike catalogue trust) are
  short-lived authorisations already bound into admitted
  operation records.
- At most **4** active signing keys, not the bundle's 2: the
  accepted set may explicitly overlap during a planned
  rotation, and 4 bounds that explicit overlap (plus
  emergency succession) without turning the accepted set into
  a key directory. A fifth listed key is invalid, not ignored.
- No `certificate_pem` form and no `ca`-style exception: the
  deployment role signs with raw Ed25519 keys only.
- Idempotence compares the **decoded payload hash**, not the
  whole-envelope hash the trust-bundle store compares
  (`agent/internal/trustanchor/bundle.go:448-455` hashes the
  envelope bytes; `agent/internal/revocation/accept.go:189-194`
  compares `payloadSHA256`). The equal-version semantics —
  byte-identical is idempotent, equal-but-different and lower
  are rollback — are adopted unchanged; only the compared
  bytes differ, deliberately, so a re-signed identical
  payload is the same accepted state.
- No "active key window covers `now`" acceptance check
  (`agent/internal/trustanchor/bundle.go:469-471`): with no
  `active`/`retiring` distinction there is no single active
  entry to check. Instead each signing key's window is
  enforced per manifest against the manifest `issued_at`
  (section 12 step 4), and set freshness is the
  expiry/age bounds below.
- No removed-key resurrection registry and no
  retire-after/removal timing (`agent/internal/trustanchor/bundle.go:472-529`):
  permanent exclusion lives in the deployment revocation
  list (section 4), not in key-set history. A key dropped by
  one accepted set can be re-listed only by a later
  root-signed set, and stays banned while the revocation
  list names it.
- The pinned deployment root anchor is **windowless**
  (bootstrap-anchor discipline): it carries no
  `not_before`/`not_after` of its own. Rotating the root
  itself is local re-provisioning (section 2), never a key
  set signed by the key it replaces.

Everything else in the trust-bundle acceptance path is
adopted by reference and mirrored above: exact field set,
180-day `expires_at` window (`bundle.go:250`), entry-window
grammar (`bundle.go:317`), signer-trusted-then-signature
order (`bundle.go:431-445`, here: pinned-root `keyid` then
Ed25519), and expiry strictly after `now` at acceptance
(`bundle.go:466-468`).

**Freshness (pinned).** At admission, the accepted key-set
state must be fresh: the accepted set's `expires_at` must be
strictly after `now`, and the accepted-state age
(`now − key_set_accepted_at`) must not exceed 7 days (either
failure is `stale_keyset`, section 16). Producers must
re-issue well inside these bounds even when nothing changed,
exactly as phase-3 revocation producers must re-issue inside
24 hours. Verification order for a key set presented at
admission: strict envelope decode → exact payload type →
payload size cap → pinned-root `keyid` → Ed25519 signature →
strict payload decode → exact field set → field grammars and
window bounds (180-day expiry window, entry windows) →
monotone version step (greater passes; equal with
byte-identical payload hash passes idempotently; equal with
a different payload or lower is rollback) → `issued_at` at
most `now` + 300 s (`bundle.go:463-465`; further in the
future is `keyset_issued_in_future`) → `expires_at` strictly
after `now` → accepted-age at most 7 days. This is the order
the test-only validator executes
(`TestSoftwareDeploymentManifestVectors`).

## 4. Deployment revocation list (frozen)

Payload type: `application/vnd.sealrun.deployment-revocation.v1+json`,
one DSSE envelope signed only by the pinned deployment root
(exactly one signature, `keyid` the SHA-256 of the raw root
public key). Decoded payload at most 65536 bytes. The payload
is a strict JSON object with exactly these fields:

| Field | Exact rule |
|---|---|
| `protocol_version` | String, exactly `"1"`. |
| `list_version` | Integer ≥ 1, plain integer syntax, monotone per machine: a new acceptance requires a version strictly greater than the persisted accepted version, except that an equal version whose decoded payload SHA-256 is byte-identical to the previously accepted payload hash is an idempotent re-presentation; equal version with a different payload hash, and any lower version, are rollback refusals (`agent/internal/revocation/accept.go:182-198`). |
| `issued_at` | RFC 3339 UTC, `Z`, second precision. |
| `next_update` | RFC 3339 UTC, `Z`, second precision; strictly after `issued_at` and at most 24 hours after it (the phase-3 revocation precedent). |
| `entries` | Array of at most 512 entries (possibly empty: the routine freshness heartbeat), sorted ascending by (`kind`, `value`), no duplicates. |

Each entry is an object with exactly the fields `kind`,
`value`, `reason`, `revoked_at`:

| Entry field | Exact rule |
|---|---|
| `kind` | Exactly `signing_key` or `manifest`. |
| `value` | 64 lowercase hex characters: for `signing_key`, the revoked key's `key_id`; for `manifest`, the hex SHA-256 of the exact manifest payload bytes. |
| `reason` | Exactly one of `key_compromise`, `superseded`, `cessation_of_operation`, `privilege_withdrawn`, `unspecified` (the phase-3 enum, mirrored). |
| `revoked_at` | RFC 3339 UTC, `Z`, second precision, and at most `issued_at` + 120 s (the phase-3 entry rule, `agent/internal/revocation/verify/verify.go:361-366`). No entry may name the signer: a `signing_key` entry whose `value` is the list signer's own (root) `key_id` is invalid (the `ValidateSemantics` signer-self-entry ban, `verify.go:315-317`). |

**Freshness (pinned, mirroring phase 3 within the 7-day
bound).** A revocation list whose `next_update` is more than
24 hours after `issued_at` is malformed. Admission requires
`now ≤ next_update` **and** an accepted-state age
(`now − revocation_accepted_at`) of at most 7 days; either
failure is `stale_revocation` (section 16). No skew extends
either freshness bound (the phase-3 `ClockSkew` comment is
explicit: it "never extends staleness",
`agent/internal/revocation/verify/verify.go:46-48`): freshness
is read from signed fields and local acceptance time, never
from fetch time. Enforcement is not backdated: a key or
manifest is distrusted from acceptance, and stays distrusted
while the list is the accepted one.

**Adopted precedent semantics and named deviations.**
Adopted from `ValidateSemantics`
(`agent/internal/revocation/verify/verify.go:297-331`) and
acceptance (`agent/internal/revocation/accept.go:148-198`):
semantic validation before anti-rollback (steps 7 then 8);
the 24-hour window; `issued_at` at most `now` + 120 s
(`ClockSkew`, `verify.go:48` and `304-306` — further in the
future is `revocation_issued_in_future`); the 512-entry cap
checked **before** the per-entry loop (`verify.go:307-309`);
per-entry shape including `revoked_at ≤ issued_at` + 120 s;
the signer-self-entry ban; duplicates and byte-wise sorting;
and payload-hash idempotent equality. The phase-3
signer-revoked pre-check (`accept.go:155-164`) needs no
separate deployment analogue: the signer is the root, and
the self-entry ban already forbids any accepted list from
naming it. Named deviations (the genuine remainder): the
payload carries `protocol_version` instead of phase 3's
`format_version`/`root_role`/`signer_key_id` fields — the
envelope `keyid` plus the pinned-root check is the signer
identity, and the payload type names the sole deployment
role; entries are `{kind, value, reason, revoked_at}` with
no certificate-serial or machine dimensions, and `manifest`
entries naming revoked manifest payload hashes are a
deployment-only addition; and there is **no unsigned
emergency revocation file** in deployment v1 (phase 3's
union emergency file is a possible phase-5 re-pin, never
assumed here).

Verification order: strict envelope decode → exact payload
type → payload size cap → pinned-root `keyid` → Ed25519
signature → strict payload decode → exact field set → field
grammars → 24-hour `next_update` window → `issued_at` at
most `now` + 120 s → 512-entry cap → per-entry grammars
(including the `revoked_at` bound and the signer-self-entry
ban) → entry sorting/duplicates → monotone version step
(greater passes; equal with byte-identical payload hash
passes idempotently; equal with a different payload hash or
lower is rollback) → `now ≤ next_update` → accepted-age
bound. This is the order the test-only validator executes.

**Named deviation (check order only).** The precedent
interleaves duplicate/sorting checks per entry within its
single loop (`agent/internal/revocation/verify/verify.go:323-328`:
shape, signer-self-entry ban, duplicate identity and ordering
against the predecessor are judged entry by entry). This
design and its validator instead check in phases — per-entry
grammars → sortedness → duplicates — across the whole entry
list. For a list carrying a single defect the outcome and
first-failure label are identical under either order; for a
multi-defect list the first-failure label can differ. Phase 5
may align the order to the precedent interleaving by re-pin;
validator behaviour is intentionally unchanged by this
deviation note.

## 5. Package manifest (frozen)

The unit of deployment approval is one **package manifest**:
a DSSE envelope whose payload type is exactly
`application/vnd.sealrun.package-manifest.v1+json`, signed
with Ed25519 by a deployment signing key from the accepted
key set, using the same DSSE pre-auth-encoding and
strict-decoding discipline as phases 2–3 (`protocol_version`
is not a manifest field; the payload type versions the
format). The decoded payload is at most 65536 bytes (64 KiB).
Producers serialise the payload as canonical JSON via sorted
object keys and plain integers; verifiers always verify over
the exact presented payload bytes, never a re-serialisation.
Unknown, missing, duplicated or wrongly typed fields make the
manifest invalid.

The payload has exactly these 17 fields:

| Field | Type and exact rule |
|---|---|
| `product_id` | String, grammar `^[a-z0-9][a-z0-9._-]{1,63}$`; the stable deployment identity of the product, never derived from a display name, never reused for a different product. |
| `publisher_id` | String, same grammar; the stable deployment identity of the publisher, mapped to publisher-signature identities only through local policy, never through the manifest. |
| `version_code` | Integer, 1..9223372036854775807, plain integer syntax; strictly monotone per (`product_id`, `platform`, `arch`) across every manifest the authority issues. The only version ever compared; a re-issued artifact always takes a higher `version_code`. |
| `display_version` | String, 1..128 characters, printable, no control characters; the human version string as the product reports it (for example in `software.inventory`). Displayed and matched for detection; never ordered or compared arithmetically. |
| `platform` | String, exactly `windows` or `linux`. `darwin` and every other value are invalid, not ignored. |
| `arch` | String, exactly `amd64`, `arm64` or `all`. Coupling in section 5.1. |
| `installer_type` | String, exactly `msi`, `deb` or `rpm`. No `exe`, `pkg`, `msix`/`appx`, `snap`, `flatpak`, archive or script type exists, and adding one is a new design decision, not an extension of this enum by configuration. |
| `artifact_sha256` | String, exactly 64 lowercase hex characters: the SHA-256 of the exact artifact bytes. Uppercase, prefixed or truncated forms are invalid. |
| `artifact_size` | Integer, 1..2147483648 (2 GiB), plain syntax: the exact artifact size in bytes. A downloaded artifact differing by one byte is refused before hashing is even considered. |
| `source_id` | String, the `product_id` grammar, naming a download source. An identifier resolved only against local policy; never a URL, host name, path or repository address. A URL-shaped value in any field is invalid by grammar. |
| `silent_profile_id` | String, the `product_id` grammar, naming a compiled silent-install profile (section 9). It selects compiled behaviour; it never carries arguments. |
| `detection` | Object with exactly the five fields in section 6. |
| `uninstall_profile_id` | String with the `silent_profile_id` grammar, or `null`. `null` means uninstallation of this product version is never offered; there is no default or derived uninstall profile. |
| `min_agent_version` | String, `^\d+\.\d+\.\d+$` with each component 0..99999 and no leading zeros except the component `0` itself; the oldest agent version allowed to act on this manifest. An older agent refuses; it never attempts a partial interpretation. |
| `issued_at` | String, RFC 3339 UTC, `Z` suffix, second precision. |
| `expires_at` | String, RFC 3339 UTC, `Z` suffix, second precision; strictly after `issued_at` and at most 90 days after it. An expired manifest is refused at admission; no server assertion, catalogue state or operator authorisation extends it. |
| `supersedes` | Integer with the `version_code` bounds, or `null`; when non-null, strictly less than `version_code`. Informational for ordering audits and operator display; anti-rollback never depends on it. |

### 5.1 Cross-field rules (each with an invalid vector)

Applied after the field grammars, in this order, first
failure wins:

1. **Installer/platform coupling:** `msi` requires
   `platform` `windows`; `deb` and `rpm` require `linux`.
2. **Arch `all` coupling:** `all` is valid only when
   `platform` is `linux` and `installer_type` is `deb` or
   `rpm` (architecture-independent package). `all` on
   Windows is invalid.
3. **Supersedes below version:** non-null `supersedes` is
   strictly less than `version_code`.
4. **Expiry window:** `expires_at` is strictly after
   `issued_at` and at most 90 days after it.
5. **Detection coupling** (section 6): source consistent
   with platform/installer; publisher presence consistent
   with the source; detection architecture consistent with
   manifest `arch`; `version_match` exactly
   `exact_display_version`.

Then, in order: temporal validity against the local clock
(`issued_at ≤ now ≤ expires_at`, no skew extension; before
issue is `manifest_not_yet_valid`, after expiry is
`manifest_expired`); `min_agent_version` not greater than
the acting agent version; `platform` and `arch` matching
this machine; and the anti-rollback comparison of section
13. An `amd64` manifest never installs on an `arm64` machine
or the reverse; there is no emulation fallback.

### 5.2 Who chooses each field (exact)

A field the server can influence is a field the server can
attack. Every field is chosen by the deployment authority
when it signs; the courier server can only carry the signed
bytes.

| Field | Chosen by | Origin / note |
|---|---|---|
| `product_id` | Deployment authority | Stable identity it assigns; local policy allowlists it. |
| `publisher_id` | Deployment authority | Mapped to a verified signer identity only by local policy. |
| `version_code` | Deployment authority | Its monotone issuance counter per product/platform/arch. |
| `display_version` | Deployment authority | The string the product reports, pinned by the authority for exact detection matching. |
| `platform` | Deployment authority | Attests the target platform class. |
| `arch` | Deployment authority | Attests the artifact architecture class. |
| `installer_type` | Deployment authority | Attests the sole permitted native mechanism family. |
| `artifact_sha256` | Derived from the publisher artifact; attested by the authority | Computed over the exact publisher-supplied bytes the authority approves; the agent recomputes it over the downloaded bytes and compares. |
| `artifact_size` | Derived from the publisher artifact; attested by the authority | Exact byte count of that same artifact; enforced while streaming. |
| `source_id` | Deployment authority | A local-policy identifier only; the authority cannot choose a URL through it. |
| `silent_profile_id` | Deployment authority | Selects one compiled profile triple (section 9). |
| `detection` | Deployment authority | Pins the exact inventory recognition rule (section 6). |
| `uninstall_profile_id` | Deployment authority | Selects a compiled uninstall profile, or `null` to offer none. |
| `min_agent_version` | Deployment authority | Floor attested by the authority; the local agent version is compared locally. |
| `issued_at` / `expires_at` | Deployment authority | Its issuance instant and bounded validity window. |
| `supersedes` | Deployment authority | Its issuance record of the predecessor; informational only. |

## 6. Detection object and before/after semantics

`detection` is an object with exactly these five fields:

| Field | Type and exact rule |
|---|---|
| `inventory_source` | String, exactly `windows_registry`, `debian` or `rpm`: the `software.inventory` source that must report the product, coupled to platform and installer type (section 5.1 rule 5). |
| `name` | String, 1..256 characters, printable, no control characters: the exact inventory `name` expected. Matching is exact after the inventory command's pinned trimming and case-folding; no pattern, substring or regular expression exists. |
| `publisher` | String (1..256 printable) or `null`. When non-null, the inventory `publisher` must match exactly under the same folding. `null` is permitted only where the inventory source cannot report a publisher (the Debian source: always `null`, section 6.1); that weakening is compensated by the signed-repository binding of section 7, not by guessing. On `windows_registry`, `publisher` must be non-null. On `rpm` either form is schema-valid today, but see the rpm no-go below. |
| `architecture` | String exactly `x86`, `x86_64` or `arm64`, or `null`, in the inventory command's architecture vocabulary. `null` means architecture-independent and is valid only with manifest `arch` `all`; consistency is pinned by the arch mapping in section 6.1. |
| `version_match` | String. The only defined value is `exact_display_version`: the inventory `version` must equal `display_version` exactly. Any other value is a detection-coupling failure. Range, prefix and ordering matches are future design decisions. |

Detection is consumed through the internal collector behind
`software.inventory` ([`docs/command-contracts.md`](../command-contracts.md),
`software.inventory` section), never by the server asserting
installed state, and never by reading uninstall strings,
product codes or install paths, which that command
deliberately never reads. Detection reads only the inventory
item fields `name`, `publisher`, `version`, `architecture`
and `source` that the collector already reports, matched
exactly (with the inventory command's pinned trimming and
case-folding) against the detection object and the manifest
`arch` mapping. Two products sharing a display name are
indistinguishable and therefore not deployable on that
platform until detection improves; the design does not paper
over it with heuristics.

### 6.1 Pinned platform limits (plainly stated)

- **Architecture mapping (pinned):** manifest `amd64`
  matches inventory architecture `x86_64`; manifest `arm64`
  matches `arm64`; manifest `all` matches inventory
  architecture `null`. The inventory vocabulary also
  contains `x86` (32-bit registry view, Debian `i386`), for
  which **no v1 manifest `arch` exists**: 32-bit x86 Windows
  (and 32-bit Debian) products are **not deployable in v1**.
  That is a stated v1 limit and a phase-5 go/no-go input
  (criterion 3), not a gap to improvise around.
- **Debian partial is not indeterminate (per-field
  relevance).** Every Debian inventory result is `partial`
  because the pinned Debian `publisher` and `installed_at`
  entries are `not_supported` — the merged precedent is
  "partial is not failure here". Those entries concern
  fields this detection never needs (Debian detection
  publisher is `null` by construction, and install date is
  never used), so they do **not** make detection
  indeterminate. Detection **is** indeterminate when: an
  `items`-level source entry is unavailable/needs a field
  detection depends on for this source; a needed matched
  item field (`name`, `version`, `architecture`, or the
  contemplated `publisher` where the source reports one) is
  `null` or unusable; or truncation affected a needed field.
  A source-level `items` `source_unavailable` entry always
  makes detection indeterminate for that source.
- **RPM has no detection producer in v1.** The rpm
  inventory source is always `source_unavailable` in the
  shipped collector (no stdlib reader for the RPM database
  exists; see the `software.inventory` section of
  `docs/command-contracts.md`). The manifest schema retains
  `rpm` and a schema-valid rpm manifest vector exists, but
  before/after detection can never prove state for rpm
  today. **RPM deployability is therefore NO-GO in v1**
  (go/no-go criteria 2 and 3). Never claim rpm is deployable
  under this design; lifting the no-go requires a proven
  detection producer and a re-pin, not a schema change.

### 6.2 Before installation

Agent-side before-detection runs at admission, **before any
download and before the consumption point** (section 12
step 7), and is re-run by the helper on the dispatch path
(step 11). It decides which of these exact cases holds:

- **Exact product and `display_version` already detected:**
  the already-installed no-op, pinned as follows. (i) The
  agent-side proof above establishes the no-op at admission,
  pre-download and pre-consumption. (ii) The no-op then
  proceeds through the remaining admission steps like every
  sensitive operation — maintenance window (step 8) and
  **operator-authorisation consumption (step 9)**: no-op
  success **does consume** the authorisation. This is the
  T6-consistent reading, with step references exactly as in
  section 12: consumption reserves atomically at step 9,
  before the intention record is persisted at step 10, and
  the no-op operation then terminates at step 10 as
  `succeeded` with the `already_installed` outcome, without
  helper dispatch, download or execution — terminal and
  outcome handling then follow step 12. The download phase
  never starts on this path, which is what "without
  downloading" means in sequence terms.
  (iii) The anti-rollback record is mutated **only
  post-consumption, only on detection proof, and only
  upward** (`recorded = max(recorded, version_code)`;
  section 13): the pre-consumption proof alone never writes
  the record, and no server or installer assertion ever
  does. A `version_code` below the recorded value is still
  refused before this point unless the detected exact
  version equals the manifest's own `display_version` *and*
  `version_code` equals the recorded code (the
  already-installed no-op); a lower code with a matching
  display string is a downgrade attempt, not a no-op.
- **A different detected version of the product:** recorded
  by `display_version` only in the operation record;
  installation proceeds only as an upgrade under the
  anti-rollback rule (section 13).
- **Indeterminate detection** (per section 6.1 relevance),
  source unavailable, or the product cannot be
  distinguished: admission is refused rather than guessing,
  because installing blind and then being unable to prove
  the result destroys the outcome semantics.

### 6.3 After installation (bounded settle, pinned exactly)

Installer transactions can finish asynchronously, so
after-detection is a bounded poll at fixed offsets from the
native transaction's completion signal: checks at
**t=0, +5s, +15s, +30s and +60s**, then the outcome is
decided — there is no sixth check and no open-ended wait.

- Any check that detects the exact product at the exact
  `display_version` (and, for uninstall, detects the product
  no longer present) decides success at that check; polling
  stops. Success is then proven by detection, and the
  anti-rollback record is updated post-consumption from
  that proof, upward only (install) or left unchanged
  (uninstall, section 13).
- A check that is indeterminate does not decide success or
  failure; the next pinned offset is tried.
- At +60s: if the exact desired state was never proven —
  including installer success without detection, detection
  of a different version, or persistent indeterminacy — the
  outcome is **`outcome_unknown`** with the installer status
  recorded. Installer success without detection is not
  success: the machine state, not the installer's opinion,
  is the truth the operator authorised. Detection of a
  different version is likewise `outcome_unknown`, never
  rounded to success or failure.
- Uninstall success requires the product no longer detected
  under the same offsets; anything else at +60s is
  `outcome_unknown`.

## 7. Publisher signature verification (per platform)

A valid deployment manifest is necessary and never
sufficient. The artifact itself must carry a publisher
signature that verifies, under the platform's native
mechanism, against a publisher identity that local policy
maps from `publisher_id`. An unsigned artifact, an
unverifiable signature or a mismatched identity is refused.
There is no unsigned exception, no "internal package"
bypass and no policy switch that disables publisher
verification; a product that cannot be signed cannot be
deployed by Sealrun, and that is a feature. The verified
publisher identity — never the manifest's claim — is what is
compared with policy, and the comparison result is audited
by identifier only, never by certificate contents or key
material.

Each mechanism below is labelled **proven** or **unproven**
as of this design. **None of the three publisher mechanisms
is proven today** (section 14 states the boundary of what
issue #72 actually proved). Claiming otherwise in any
phase-5 document without new lab evidence fails criterion 2.

### 7.1 Windows / `msi` — Authenticode (UNPROVEN)

- **Required mechanism:** native Authenticode verification
  of the MSI through the Windows trust APIs — `WinVerifyTrust`
  (wintrust.dll) over the file with the Authenticode action,
  building the chain to a root in the machine's trusted root
  store, driven from Go standard-library `syscall` lazy DLL
  bindings only (no cgo, no external process — criteria 1–2).
- The verified signer identity (certificate subject DN and
  issuer DN, each exactly as presented by the native chain
  verification, no normalisation beyond the identity
  string's pinned form in local policy) must equal the
  identity local policy maps from `publisher_id`
  (section 10). A countersignature timestamp, when present,
  is honoured by the native chain evaluation at the
  countersigned instant; without one, the signing
  certificate must be valid at verification time.
- **Revocation:** certificate revocation checking is
  enabled for the whole chain. When the revocation endpoint
  is unreachable, verification **fails closed** for new
  admissions — no soft-fail, no grace window import.
- **Status: UNPROVEN.** No Authenticode verification code
  exists in the agent today; whether it is achievable
  stdlib-only, without a new dependency (R11) and without
  spawning a process (T13), is go/no-go criteria 1 and 2,
  to be answered with lab evidence (valid, unsigned,
  wrong-publisher, revoked-certificate and tampered MSI),
  never by assumption.

### 7.2 Linux / `deb` — signed repository binding (UNPROVEN)

- **Required mechanism:** the artifact is obtained only as
  part of a signed repository. The repository metadata
  signature over `InRelease` verifies against a locally
  provisioned repository key (OpenPGP — see below); the
  signed metadata binds the package name, version and
  artifact SHA-256, which must equal `artifact_sha256`.
  A standalone `.deb` fetched outside signed repository
  metadata is **refused**: the format carries no publisher
  signature the agent can verify natively.
- Pinned metadata shape (v1): a flat repository under the
  locally configured base (section 8). Signature carriage
  is pinned exactly: fetch `{base_url}/InRelease` and
  verify its inline (clear-signed) signature over the exact
  fetched bytes against the key local policy maps from
  `publisher_id` (repository-key identity). Only when
  `InRelease` is **absent** (404) may the detached form be
  used instead: fetch `{base_url}/Release` plus its
  detached signature at `{base_url}/Release.gpg` (same
  derivation rules — locally configured base, no server
  path) and verify the detached OpenPGP signature over the
  exact `Release` bytes against the same mapped key; a
  `Release` without a valid `Release.gpg` refuses. An
  `InRelease` that is present but whose signature does not
  verify refuses outright — there is no fallback to
  `Release` on an invalid signature, only on absence. Then
  fetch the plain `Packages` file named by the signed
  metadata (size-capped while streaming at 16 MiB;
  compressed forms are out of v1 scope). Select the single
  paragraph whose `SHA256` field equals `artifact_sha256`;
  zero or multiple matches refuse. Its `Filename` must be a
  single path component matching
  `^[A-Za-z0-9][A-Za-z0-9._-]*$`: the first character is
  alphanumeric, so `.` and `..` (and every dot-leading
  name) are impossible by grammar, and no slash can appear.
  The artifact is fetched from the pinned derivation of
  section 8. Package name/version from the paragraph are
  recorded by identifier only, never trusted beyond the
  hash binding. This `Filename` grammar is enforced by the
  future deb metadata parser (a phase-5 fuzz obligation,
  section 18 criterion 10), not by the manifest validator:
  no vector carries repository metadata, so no vector is
  needed for it.
- **Status: UNPROVEN, and the blocker is named plainly:**
  the Go standard library contains **no OpenPGP
  implementation**, so InRelease/Release OpenPGP
  verification cannot be claimed with stdlib-only code
  today. Whether a native mechanism (system tooling is
  forbidden; a new dependency needs a separate R11
  decision) can carry this is go/no-go criterion 2. Parsing
  repository metadata is a new parser surface requiring
  fuzzing (S13) in any future implementation.
- The signed-repository binding, not PackageKit, is what
  binds publisher identity for `deb` (section 14): #72's
  PackageKit path proves installation of locally resolved
  pending-update identifiers, not this binding.

### 7.3 Linux / `rpm` — native package signature (UNPROVEN; NO-GO v1)

- **Required mechanism:** RPM package-signature
  verification through the native package mechanism,
  against a locally provisioned publisher key whose
  fingerprint local policy maps from `publisher_id`, without
  spawning an external process. A package with no signature,
  a signature from an unmapped key, or a signature the
  native mechanism cannot check stdlib-only is refused.
- **Status: UNPROVEN — no-go in v1** for two independent
  reasons: (1) no RPM reader or signature mechanism exists
  in the stdlib-only agent (the inventory rpm source is
  always `source_unavailable`; there is no RPM database
  reader in the Go standard library), so neither publisher
  verification (criterion 2) nor detection (criterion 3)
  can be proven; (2) section 6.1's detection no-go applies
  regardless. The schema retains `rpm` so a future proven
  mechanism reopens by re-pin, not redesign. The worked
  profile example in section 9.3 is schema-complete with
  mechanism explicitly "none proven — no-go v1".

## 8. Source constraint (exact)

The server never supplies a download location. `source_id`
resolves only through local policy (section 10): the future
policy maps each allowed source identifier to a locally
configured source definition with **exactly** the fields
`source_id`, `base_url`, `kind` — no other field exists.

- **`kind` is a closed enum pinned here:** exactly
  `artifact_https` or `debian_repository`. An `rpm`-specific
  repository kind is not pinned in v1 because rpm itself is
  no-go (section 7.3); adding one is a re-pin. A manifest
  whose `installer_type` needs a kind the definition does
  not carry refuses before any network activity (`deb`
  requires `debian_repository`; `msi` and any future
  artifact-by-hash fetch use `artifact_https`).
- **HTTPS only.** `base_url` is an `https://` URL with a DNS
  name or IP literal host and optional explicit port, **no
  userinfo, no credentials embedded in the URL, no query, no
  fragment**, and no trailing slash (the administrator
  writes it unslashed; a trailing slash is invalid policy,
  never silently stripped). The base URL exists only in
  local policy — never in the manifest, catalogue, job or
  authorisation.
- **No redirects are followed.** Any 3xx response is a
  refusal, never a silent re-targeting (mirroring protocol
  section 1). TLS verification uses the **platform trust
  store only**: no server-supplied CA, no custom CA field
  in the v1 source definition, no skip-verify equivalent.
- **Path derivation is pinned exactly** from locally
  configured source data plus manifest-bound identifiers —
  never from a free-form server string:
  - `artifact_https`: `GET {base_url}/{artifact_sha256}.{ext}`
    where `ext` is exactly `msi`, `deb` or `rpm` by
    `installer_type`. The manifest binds the filename; the
    source cannot choose a different artifact name. The
    `rpm` extension/path in this derivation is explicitly
    **unpinned and no-go in v1**: schema-valid rpm manifests
    exist, but no rpm artifact may be fetched under this
    derivation until a future re-pin proves the mechanism
    and detection (sections 7.3, 6.1) — the derivation
    naming an `rpm` form is not an available v1 behaviour.
  - `debian_repository`: metadata at `{base_url}/InRelease`
    (only when absent, the detached form
    `{base_url}/Release` + `{base_url}/Release.gpg`),
    then `{base_url}/Packages` as named by the signed
    metadata, then the artifact at `{base_url}/{Filename}`
    where `Filename` is the single component from the
    signed `Packages` paragraph whose `SHA256` equals
    `artifact_sha256` (section 7.2). A source definition
    that would let the server choose a path beyond these
    derivations is a design defect.
- **Ownership split (quarantine).** The unprivileged agent
  resolves `source_id`, downloads, and streams the artifact
  to a quarantine file under an agent-owned directory
  (0700, created by the agent service account; Windows DACLs
  equivalent). Size is enforced **while streaming** at
  `min(artifact_size, policy maximum)` (section 10): more
  bytes than `artifact_size` abort the download. The agent
  hashes the quarantined bytes before any other use. The
  privileged helper has **no network access** (a split that
  needs one is a no-go finding, criterion 4): it re-opens
  the quarantined file itself (regular-file check, no
  follow of a swapped symlink), re-hashes it immediately
  before execution, verifies publisher signature and
  profile inputs, and runs the native mechanism. The file
  is deleted on every refusal path and after the terminal
  outcome.
- **TOCTOU residual, stated plainly.** The helper re-hash
  closes substitution before its check, but native
  installer APIs take a pathname, so a swap between the
  helper's re-hash and the installer's open remains
  possible for an attacker who already controls the agent
  service account (kernel/admin compromise is out of scope,
  threat model section 3). Quarantine ownership (agent
  account only; the helper reads but does not write there)
  bounds this to the agent-account attacker, who is
  documented as able to deny service but not to widen trust
  (section 2). No design with pathname-based installer APIs
  eliminates this residue; phase 5 must prove on a lab
  system that the pinned ownership holds (criterion 4) and
  must not pretend the residue is zero.
- **No fallback source.** `source_id` resolves to exactly
  one local definition. Download failure, size mismatch
  and hash mismatch are distinct audited refusals (section
  16), and none retries with a different source: a fallback
  the server can trigger is a source the server can choose.

## 9. Compiled silent and uninstall profiles (exact)

Installer arguments are never free-form: not from the
server, not from the manifest, not from the catalogue, not
from policy, not from the operator authorisation.
`silent_profile_id` and `uninstall_profile_id` select
entries in a **compiled profile registry** in the future
implementation, keyed by the exact triple
(`installer_type`, `product_id`, profile identifier). An
identifier unknown for that product and installer type is
refused; a profile defined for one product never applies to
another, even of the same installer type, unless the
compiled registry explicitly contains that triple.

### 9.1 Fixed profile definition fields

Every compiled profile is a fixed, reviewed definition
containing exactly:

| Field | Meaning |
|---|---|
| `installer_type`, `product_id`, `profile_id` | The registry key triple. |
| `action` | Exactly `install` or `uninstall`; a profile serves only its action. |
| `native_mechanism` | The pinned native mechanism token for the installer type (section 14); a profile naming an unproven mechanism cannot ship until criterion 1 proves it. |
| `silent_invocation` | The fixed native invocation shape (API call parameters or fixed argument vector) reviewed in code. Only the quarantined artifact path and the local log path are substituted at runtime; no manifest field, product name, version string or server value is ever substituted into an argument. |
| `silent_guarantee` | Statement that installation is silent and non-interactive: no user interface, no prompt, no licence-acceptance interaction beyond what the profile explicitly encodes. |
| `reboot_behaviour` | Always `never`: a required reboot is reported as an operation outcome and handled, if at all, by the separate `system.reboot` contract inside a maintenance window. |
| `timeout_seconds` | The compiled timeout bound for the native transaction. |
| `exit_status_mapping` | The exact mapping of native statuses to `success`, `success_reboot_required`, `already_installed`, `failure`, `unknown`. |
| `install_scope` | Always `machine`: machine-wide only. Per-user installation, installation into a user profile, or anything requiring a logged-on user is refused by design. |
| `log_handling` | Installer logs go to a locally derived path, size-capped, never returned to the server and never audited by content. |
| `maintainer_script_statement` | Whether the product's package is known to carry maintainer scripts / MSI custom actions (third-party code executing with privilege, section 14), as reviewed at profile-review time. |

Adding a profile for a new product is a code change with
review and tests in the future implementation, exactly like
adding a command; it is never a configuration change. A
product whose installer cannot run silently under a compiled
profile, or that demands interaction, credential entry or
licence acceptance at install time, is not deployable, and
the profile review is where that is decided.

### 9.2 Worked illustrative examples (msi, deb)

The following are **illustrative until phase 5 compiles real
ones** after lab proof; each is schema-complete against
section 9.1.

**`msi` install example** (key: `msi` / `example-agent` /
`example-agent-msi-v1`):

| Field | Illustrative value |
|---|---|
| `action` | `install` |
| `native_mechanism` | Windows Installer API (msi.dll), driven stdlib-only; Authenticode verification per section 7.1 first. Status: **unproven** (criterion 1). |
| `silent_invocation` | Fixed install of the quarantined artifact path at UI level none, with compiled properties `REBOOT=ReallySuppress`, `MSIENABLEUIPROHIBIT=1`; only the artifact and log paths substituted. |
| `silent_guarantee` | No UI, no prompt; a package that shows UI under these properties fails review. |
| `reboot_behaviour` | `never` (3010-class outcomes map to `success_reboot_required` and stop). |
| `timeout_seconds` | 1800 |
| `exit_status_mapping` | success → `success`; reboot-required status → `success_reboot_required`; already-installed status → `already_installed`; other non-zero → `failure`; no trustworthy status → `unknown`. Exact native codes are compiled only after lab proof. |
| `install_scope` | `machine` |
| `log_handling` | Local capped log beside quarantine; never returned or audited by content. |
| `maintainer_script_statement` | Reviewed per product: whether the MSI carries custom actions, stated in the profile review record. |

**`deb` install example** (key: `deb` / `example-tool` /
`example-tool-deb-v1`):

| Field | Illustrative value |
|---|---|
| `action` | `install` |
| `native_mechanism` | PackageKit `InstallFiles` over the system bus with the locally resolved quarantined file (section 14), after signed-repository binding per section 7.2. Status: **unproven** — `InstallFiles` exact-file/hash/publisher binding is not proven by #72 (criterion 1). |
| `silent_invocation` | Fixed transaction for the one resolved local file, trusted-packages-only flags (0), no repo resolution beyond the signed binding; only the artifact and log paths substituted. |
| `silent_guarantee` | No configuration questions are ever answered by Sealrun; a transaction requiring interaction ends per the mapping, never prompts. |
| `reboot_behaviour` | `never` |
| `timeout_seconds` | 1800 |
| `exit_status_mapping` | PackageKit success → `success`; restart-required result → `success_reboot_required`; already-installed result → `already_installed`; interaction-required error → `failure` (profile review decides deployability); anything unclassifiable → `unknown`. |
| `install_scope` | `machine` |
| `log_handling` | Local capped log; PackageKit/native text never returned or audited by content. |
| `maintainer_script_statement` | Reviewed per product: maintainer scripts in the `.deb` execute with privilege inside the native transaction (accepted residual, section 14). |

### 9.3 Worked illustrative example (rpm) — schema-complete, mechanism none

Key: `rpm` / `example-rpm-tool` / `example-rpm-tool-rpm-v1`,
`action` `install`, `silent_guarantee` and `reboot_behaviour
never`, `timeout_seconds` 1800, `install_scope` `machine`,
`log_handling` as above, `exit_status_mapping` with the same
five slots, `maintainer_script_statement` reviewed per
product. **`native_mechanism`: none proven — no-go v1.**
`silent_invocation`: **none proven — no-go v1** (no compiled
invocation shape exists to substitute the artifact and log
paths into; inventing one now would imply a mechanism that
has not been proven).
There is today no stdlib-only RPM signature mechanism and no
inventory detection producer, so this profile cannot be
compiled into a shipped registry until criteria 1–3 are
answered with evidence and this design is re-pinned. The
example exists so the registry schema is complete for all
three installer types, not to imply rpm works.

## 10. Future local policy shape (specified, not accepted)

The future implementation extends local policy with a
`deployment` section. This issue specifies its shape; the
shipped agent does not accept it (a policy file containing
`deployment` is refused `policy_invalid` today — absence
test). Defaults refuse everything: a policy without the
section, or with the section present but empty, allows no
deployment at all. Phase 5 re-pins the policy version
handling for this section (a future policy version, never a
silent extension of v3).

| Field | Exact rule |
|---|---|
| `deployment.allowed_products` | List of `product_id` strings (section 5 grammar), exact match, no wildcards, no patterns, at most 256 entries, duplicates invalid. Default empty: no product may be installed or uninstalled. |
| `deployment.allowed_publishers` | List of at most 256 objects, one mapping per `publisher_id`, each exactly `{publisher_id, installer_type, identity}`: `identity` is the exact publisher-signature identity accepted for that publisher and installer type (msi: signer subject DN and issuer DN from the verified chain, in the policy-pinned string form; deb: the repository key `key_id`, 64 lowercase hex SHA-256 of the raw key; rpm: the publisher key fingerprint, 64 lowercase hex). Default empty. A manifest whose `publisher_id` has no mapping for its installer type, or whose verified signer differs, is refused. |
| `deployment.allowed_sources` | List of source definitions keyed by `source_id`, each exactly `{source_id, base_url, kind}` per section 8, at most 64 entries, one definition per `source_id`. Default empty. A manifest naming a `source_id` with no local definition is refused before any network activity. |
| `deployment.allow_uninstall` | Boolean, default `false`. Uninstallation requires `true` in addition to every other gate; installing a product never implies permission to remove it. |
| `deployment.max_artifact_size_bytes` | Optional tightening bound, integer 1..2147483648, default 2147483648 (2 GiB). The effective download cap is the minimum of this value and the manifest `artifact_size` bound; policy may only subtract. |

Further pinned interactions:

- **Maintenance window:** deployment requires an open T4
  maintenance window for install and uninstall exactly as
  for reboot and patch installation; an empty window list
  refuses (`maintenance_window_closed`). The existing
  start-inside rule and 120-minute completion grace apply.
- **Mode:** deployment is `sensitive`, so policy mode
  `operate`, exact `allowed_commands` membership for the
  future command, and operator authorisation are all
  required (section 11).
- **Policy only subtracts:** no policy value widens a
  manifest, a profile or a compiled bound — not the artifact
  size, not an expiry, not a profile timeout, not a source.
- Policy remains a local file under administrator control;
  the server cannot read it, propose it or learn its contents
  beyond refusal codes already defined.

## 11. Operator authorisation binding (exact)

Deployment is `sensitive` and consumes the phase-3
operator-authorisation mechanism with the T6 rules: verified
at admission, re-verified by the helper before execution,
900-second validity bound, single-use, never delegable,
scheduled intention recorded before dispatch. Temporal
validity inherits the phase-3 wording exactly: the local
clock only, with the ±120 s skew allowance both directions
(`server_time` is never used).

So that the canonical effective-parameter digest of phases
2–3 (`parameters_sha256` over the canonical parameter object)
covers every deployment binding without ambiguity, the
future command parameters are pinned here as exactly:

| Parameter | Rule |
|---|---|
| `action` | Exactly `install`, `uninstall` or `rollback_rescue`, subject to the per-command subsets immediately below. |
| `product_id` | The section 5 grammar; must equal the manifest `product_id`. |
| `version_code` | Integer with the manifest `version_code` bounds; must equal the manifest `version_code` (for `rollback_rescue`, the target version being installed). |
| `manifest_sha256` | 64 lowercase hex: the SHA-256 of the exact manifest payload bytes. |
| `artifact_sha256` | 64 lowercase hex; must equal the manifest `artifact_sha256`. |
| `rollback_rescue_sha256` | 64 lowercase hex: the SHA-256 of the exact rescue payload bytes. **Required if and only if `action` is `rollback_rescue`; forbidden otherwise** (present on install/uninstall is `parameters_invalid`). |

Per-command action subsets are pinned: the future
`software.install` command accepts exactly `install` and
`rollback_rescue`; the future `software.uninstall` command
accepts exactly `uninstall` and nothing else. An action
outside the addressed command's subset (including `uninstall`
sent to `software.install` and `install`/`rollback_rescue`
sent to `software.uninstall`) is `parameters_invalid` —
the parameters do not satisfy that command's schema —
refused before any authorisation consumption (section 16.2
runtime mapping).

In addition to the phase-3 bindings (machine, job, command,
exact parameters via the canonical digest, catalogue version,
validity window, nonce), the authorisation therefore binds
the action, product, version code, manifest hash and artifact
hash: an authorisation for one manifest never authorises
another manifest of the same product, a different version,
the reverse action, or the same action on another machine.
The helper recomputes the canonical digest from the typed
parameters it receives and re-verifies it against the
authorisation (merged phase-3/4B mechanics) — substitution
of the manifest between admission and helper execution is
detected by the helper re-verifying the manifest hash
against the authorisation and the admission record, and is
refused.

**Rescue carriage is a named phase-5 re-pin.** Whether the
rescue DSSE envelope itself rides in a job field or as a
command parameter is decided by the phase-5 issue. What is
pinned now: the command parameters always carry
`rollback_rescue_sha256` (above), so the authorisation binds
the rescue payload hash whichever carriage phase 5 chooses,
and a rescue alone authorises nothing (section 12.1).

## 12. Admission and execution order (future, exact)

Each step refuses before the next begins; no step consumes
the operator authorisation until the pinned point. Freshness
of key-set and revocation state (sections 3–4) is checked at
step 4, before any authorisation consumption, and re-checked
by the helper at step 11 against its mirrored state.

1. Existing job envelope, signature, expiry, replay and
   catalogue-snapshot checks, unchanged.
2. Command compiled, declared consistently in the catalogue,
   exactly allowed by policy, mode `operate`.
3. Operation channel available (T3) and family lock free
   (T8), refused before authorisation consumption.
4. Manifest DSSE envelope strict-decoded, payload type
   exact, payload size cap, signature verified against the
   accepted deployment key set, signer key not revoked,
   manifest hash not revoked, and **key-set and revocation
   state fresh within their bounds** (key-set accepted-age
   ≤ 7 days and unexpired; revocation `now ≤ next_update`
   and accepted-age ≤ 7 days).
5. Manifest schema, grammars, bounds and cross-field
   coupling validated; `platform` and `arch` match this
   machine; `min_agent_version` satisfied; manifest within
   its validity window.
6. Local policy gates: `product_id` in `allowed_products`,
   `publisher_id` mapped in `allowed_publishers`,
   `source_id` defined in `allowed_sources` with a kind
   matching the installer type, and for uninstall
   `allow_uninstall` true and `uninstall_profile_id`
   non-null; artifact size within the policy tightening
   bound (section 10). Compiled profile for the exact
   triple exists.
7. Anti-rollback and agent-side before-detection:
   `version_code` strictly greater than the highest recorded
   installed `version_code` for the product on this machine,
   or equal only when the agent's pre-download
   before-detection (section 6.2) proves that exact version
   already installed and the operation is the no-op there
   pinned; anything lower is refused unless a valid rescue
   (section 12.1) covers it. Indeterminate before-detection
   refuses here, before consumption. No record mutation
   happens at this step.
8. Maintenance window open (T4), checked at admission and
   again before dispatch.
9. **Operator authorisation consumption point.** Verified
   against every binding above (section 11) and reserved
   atomically here, after every refusal that must not
   consume it. The already-installed no-op consumes here
   exactly like a dispatching operation (section 6.2).
10. Intention record persisted and fsynced (T2), audited
    (T11), then dispatch to the helper. On the no-op path
    the operation instead terminates here as `succeeded`
    (`already_installed`) with no helper dispatch and no
    download; the anti-rollback record is then mutated
    post-consumption on the detection proof, upward only
    (sections 6.2, 13).
11. Helper re-verifies authorisation, manifest hash, policy
    gates that must hold at execution time, key-set/
    revocation freshness against its mirror, and window
    state; the agent-side download has quarantined the
    artifact (section 8); the helper re-hashes the
    quarantined file, verifies size and publisher
    signature, re-runs before-detection, executes the compiled
    profile through the native mechanism, runs
    after-detection (section 6.3), and records the outcome.
12. Terminal state, audit and operation update follow
    T2/T3/T11. A crash at any point after dispatch without
    proof of outcome is `outcome_unknown`, never
    automatically re-issued; reconciliation is by detection
    on a later, separately authorised operation, never by
    silent retry.

### 12.1 Rollback rescue (frozen)

The single exception to anti-rollback is the **rollback
rescue**: a DSSE envelope of payload type
`application/vnd.sealrun.rollback-rescue.v1+json`, signed by
the deployment root itself (not a signing key), decoded
payload at most 65536 bytes, with exactly these fields:

| Field | Exact rule |
|---|---|
| `protocol_version` | String, exactly `"1"`. |
| `product_id` | The section 5 grammar. |
| `from_version_code` | Integer, section 5 bounds: the version being left. |
| `to_version_code` | Integer, section 5 bounds, strictly below `from_version_code`: the version being restored. |
| `manifest_sha256` | 64 lowercase hex: the SHA-256 of the exact target-version manifest payload. |
| `machine_scope` | Exactly `{kind: "machine", machine_id}` with a canonical UUIDv4 `machine_id`, or exactly `{kind: "list", machine_ids}` with 1..256 distinct canonical UUIDv4 `machine_id` values. Never a wildcard, never a group name the server resolves; the string `"*"` anywhere is invalid. |
| `issued_at` | RFC 3339 UTC, `Z`, second precision. |
| `expires_at` | RFC 3339 UTC, `Z`, second precision; strictly after `issued_at` and at most 24 hours after it. |
| `nonce` | Canonical standard base64 of exactly 32 bytes (the operator-authorisation nonce form), single-use. |

A rescue is consumed as follows, in order: strict envelope
decode → exact payload type → size cap → pinned-root `keyid`
and signature (a signing-key signer is
`rescue_not_root_signed`) → strict decode and exact fields →
grammars → `to_version_code < from_version_code` → expiry
window (≤ issued + 24h) and temporal validity → scope shape
(wildcard refused) → this machine in scope → nonce not
previously consumed. Consumed nonces persist until the
rescue's `expires_at` under the phase-3 replay discipline.
Additionally a rescue requires a normal operator
authorisation for the `rollback_rescue` action (section 11,
which binds `rollback_rescue_sha256`): the rescue alone
authorises nothing, and the operator authorisation alone
never overrides anti-rollback. Every rescue use is audited
with product, version codes and rescue hash. After a rescue
installation, the recorded `version_code` becomes the
rescued version only through the same detection proof
(section 6.3), with the rescue event permanently visible in
audit; the record then measures monotonicity from the
rescued baseline. Rescue exists for the case where a new
version is itself the incident; its root signature, 24-hour
expiry and single use are what keep it from becoming a
downgrade channel.

## 13. Anti-rollback record (exact)

The agent persists, per (`product_id`, `platform`, `arch`),
the highest `version_code` proven installed by detection, in
`deployment-state.json` schema 1 in the agent state
directory, under the same persistent-state discipline as
phases 2–3: atomic temp-file/fsync/rename/directory-fsync
writes, `0600` in a `0700` directory. Exact shape:

```json
{
  "schema_version": 1,
  "products": [
    {
      "product_id": "example-agent",
      "platform": "windows",
      "arch": "amd64",
      "recorded_version_code": 10,
      "updated_at": "2026-12-30T12:00:00Z"
    }
  ]
}
```

`products` is sorted ascending by the triple, entries are
unique by triple, `recorded_version_code` uses the section 5
bounds, and any other field, unsorted entry, duplicate
triple or malformed value makes the file corrupt.

Rules:

- Installing a `version_code` below the recorded value is
  refused (section 12 step 7); installing the recorded code
  is the already-installed no-op of section 6.2 only.
  **Record mutation is post-consumption only, on detection
  proof, and upward only** (`recorded = max(recorded,
  version_code)`): pre-consumption detection (including the
  no-op proof), installer claims and server assertions never
  write the record; installing above updates it exactly on
  the after-detection proof of section 6.3, the no-op on its
  post-consumption reconciliation (section 6.2).
- **The record is never lowered by uninstallation:**
  removing a product does not make its old vulnerable
  version installable again. Uninstall leaves the record
  byte-identical in value (an uninstall may refresh nothing).
- The sole lowering path is a rescue installation proven by
  detection (section 12.1), audited with the rescue hash.
- The record is local state, never server-writable.
  **Corruption fails closed:** any defect refuses deployment
  (for every product, since the file is one integrity unit)
  until a local administrator repairs it; the agent never
  auto-resets it and never treats an absent-after-corruption
  file as empty.
- **Local repair shape (procedure, not agent behaviour):**
  (1) stop the agent; (2) inspect the file and the installed
  product through inventory; (3) repair by restoring a
  structurally valid schema-1 file whose recorded codes are
  equal to or above the corrupt values the administrator can
  evidence (evidence = the inventory-proven installed
  versions), or by removing the file only when the
  administrator accepts that the next admission re-proves
  state by detection from scratch — removal is an explicit,
  logged-by-procedure act, never an agent default; (4)
  restart the agent. **Audit:** the repair is recorded in
  the audit log at the next agent startup as a state-repair
  transition (the agent detects the repaired/absent file
  against its startup state and audits the transition before
  admitting anything; an unrepaired corrupt file audits its
  refusal instead). Phase 5 pins the exact audit event
  spelling; the semantics above are frozen.

## 14. Native mechanism constraint (exact, with the #72 boundary)

T13 applies with full force: installation uses native
platform mechanisms only, and any step requiring spawning
an external process stops the design. Per installer type:

- **`msi`:** the Windows Installer API surface
  (machine-wide, silent, no-reboot transaction semantics)
  plus `WinVerifyTrust` Authenticode verification
  (section 7.1). **UNPROVEN go/no-go item** (criteria 1–2):
  no code today invokes either from the stdlib-only agent.
- **`deb`:** the native package mechanism over the system
  bus (PackageKit, as 4B.4 already relies on it for pending
  updates), including single-artifact transaction,
  dependency and maintainer-script behaviour and
  exit-status reporting. **UNPROVEN go/no-go item:** the
  exact-file install path (`InstallFiles`), hash binding
  and publisher verification of section 7.2 are not proven
  by #72.
- **`rpm`:** a native mechanism that checks RPM package
  signatures stdlib-only. **UNPROVEN — NO-GO in v1**
  (sections 7.3, 6.1).

**The #72 boundary, plainly:** issue #72's PackageKit path
proves `UpdatePackages` by **locally resolved package IDs**
for already-pending updates (trusted packages only,
transaction flags 0, no package-manager process spawned; see
[`docs/commands/updates-install.md`](../commands/updates-install.md)).
It proves **nothing** about exact-file installation, artifact
hash binding, or publisher-signature verification. Those
(Microsoft Installer API, PackageKit `InstallFiles`,
Authenticode, deb OpenPGP metadata verification — for which
**no stdlib OpenPGP exists in Go** — and RPM signature
checks) are all unproven go/no-go items. Never claim they
work today.

If a mechanism cannot install one exact artifact without
resolving and fetching additional unsigned or unbound
packages, cannot report a trustworthy outcome, or cannot be
driven from the standard library plus native calls, that
installer type is recorded **no-go with the evidence** —
never reached for `msiexec`, `dpkg`, `rpm` or any other
external process. Dependency handling is whatever the native
transaction does inside the one signed artifact transaction
(decided question 10); Sealrun never resolves, fetches or
approves additional packages beyond the manifest-bound
artifact and its signed repository binding.

Maintainer scripts and MSI custom actions inside a native
package are third-party code executing with privilege. The
design treats that as an accepted, named residual power of
the publisher (threat model section 4.8), never as a Sealrun
script facility, and a profile review must state whether the
product's package is known to carry such code (section 9.1).

## 15. Uninstallation (exact)

Uninstallation is a separate sensitive action, never a side
effect of installation failure and never an automatic
rollback. It requires, cumulatively:

- `deployment.allow_uninstall` is `true` (section 10);
- the product and publisher allowlisted exactly as for
  installation, and the manifest's `publisher_id` mapped for
  the manifest's installer type;
- a manifest for the installed version carrying a non-null
  `uninstall_profile_id` naming a compiled uninstall profile
  for that exact triple;
- detection proving the product present at that exact
  `display_version` (section 6.2, mirrored);
- a maintenance window (step 8);
- an operator authorisation for the `uninstall` action bound
  as pinned in section 11.

The compiled uninstall profile carries the same guarantees
as a silent profile (section 9.1): fixed invocation, no
interaction, never reboot, bounded timeout, exact
exit-status mapping, no substituted values beyond locally
derived paths. **Uninstall strings from the registry or any
other machine-recorded command line are never read or
executed**; the inventory contract already refuses to read
them, and this design keeps that refusal absolute. A product
whose only removal path is a recorded uninstall string is
not uninstallable by Sealrun. Success requires the product
no longer detected (section 6.3), and the anti-rollback
record is unchanged (section 13).

## 16. Audit (exact field list) and refusal mapping

### 16.1 Audit

Future deployment audit events follow T11 and the phase-3
audit schema: intention before dispatch, terminal outcome
after, hash-chained, no secrets. The deployment-specific
audited fields are exactly: `action`, `product_id`,
`publisher_id`, `version_code`, `manifest_sha256`,
`artifact_sha256`, `source_id`, the profile identifier,
`operation_id`, `outcome`, and the refusal/reason code; for
`rollback_rescue` additionally `rollback_rescue_sha256` and
the rescue `from_version_code`/`to_version_code`. (The
common audit fields — timestamps, job/command identity,
exit/duration, signer — are the existing schema's, unchanged.)
Never audited: URLs, file paths, installer log contents,
certificate contents, detection display strings beyond the
pinned identifiers, or any parameter value (agent audit
carries parameter names plus `parameters_sha256`, never
values; helper audit carries the validated identifier fields
above). Refusals before admission are audited once with the
refusal code, exactly as the existing pipeline pins.

### 16.2 Refusal mapping onto the existing 57 codes

This issue mints **no** reason code. Every rule label below
is a test-only validator label (sections 3–6, 12.1 and spec
section 8b). "Proposed" is the mapping phase 5 is expected to
confirm by its re-pin; "phase-5 mint-or-map" means no existing
code honestly covers the refusal and phase 5 must explicitly
either mint a code (spec PR first, registry grows by that
decision) or accept the named candidate in writing —
silently reusing a misleading code is not an option.

Structural, schema and coupling rules — all → `job_invalid`
(proposed; justification: the manifest/rescue is job-carried
signed material, and section 10's `job_invalid` covers
malformed job/envelope content; these are exactly the strict
decoding, grammar, bound and coupling defects of that
material. In this table "job-carried" is shorthand for
job-carried **(or phase-5-pinned carriage)** material: rescue
envelope carriage is deferred to phase 5 (section 11), and
these mappings apply to rescue material whichever carriage
phase 5 pins). Distinguishing rationale for the split among
the phase-3 `ValidateSemantics` siblings (all mappings in
this section remain **proposed**, to be confirmed at the
phase-5 re-pin): entry-list structural and field-form defects
— `duplicate_entry`, `entries_unsorted`, and the `revoked_at`
bound (`grammar_revoked_at`, in the `grammar_*` row) — ride
the job-carried `job_invalid` family with the other strict
decoding, grammar and coupling defects of the presented
material, because they describe a malformed list as
presented; `signer_self_entry` and
`revocation_issued_in_future` instead ride the trust-store
family, because they describe defective trust state itself
(a list attacking its own signer, or signed trust material
implausible at acceptance time), following the precedent's
uniform `trust_store_invalid` acceptance refusal
(`agent/internal/revocation/accept.go:152,166-168`). If phase
5 judges that uniformity cleaner, it may align every semantic
rule to `trust_store_invalid` by explicit re-pin — this
design invents no code either way:

| Validator rule(s) | Proposed existing code | Basis / phase-5 decision |
|---|---|---|
| `envelope_invalid`, `invalid_encoding`, `keyset_invalid`, `revocation_invalid` | `job_invalid` | Malformed envelope or payload encoding of job-carried material. |
| `wrong_payload_type`, `payload_oversized` | `job_invalid` | Exact-type and size-cap defects of the envelope (protocol sections 6, 2). |
| `duplicate_field`, `unknown_field`, `missing_field`, `duplicate_entry`, `entries_unsorted` | `job_invalid` | Strict-decoding / exact-field-set defects. |
| `grammar_*` (every field grammar: identifiers, `version_code`, `display_version`, `platform`, `arch`, `installer_type`, `artifact_sha256`, `artifact_size`, `source_id`, profile ids, `min_agent_version`, timestamps, `supersedes`, `protocol_version`, `key_set_version`, `list_version`, `next_update`, the detection object and its subfields (including `inventory_source`), `keys`/`key_id`/`public_key`/`not_before`/`not_after`, `entries`/`kind`/`value`/`reason`/`revoked_at`, rescue `from_`/`to_version_code`, `manifest_sha256`, `nonce`, `machine_id(s)`, `machine_scope`) | `job_invalid` | Wrong type, form or bound in job-carried material. |
| `installer_platform_coupling`, `arch_all_coupling`, `supersedes_not_below`, `expiry_window`, `keyset_expiry_window`, `revocation_window`, `detection_coupling_source_platform`, `detection_coupling_publisher`, `detection_coupling_architecture`, `detection_coupling_version_match`, `rescue_version_order`, `rescue_expiry_window`, `rescue_wildcard_scope` | `job_invalid` | Cross-field coupling defects in job-carried material. |

Trust, freshness and temporal rules:

| Validator rule(s) | Proposed existing code | Basis / phase-5 decision |
|---|---|---|
| `keyset_not_root_signed`, `revocation_not_root_signed`, `rescue_not_root_signed`, `unknown_signing_key` | `job_unknown_key` | Signer `keyid` is not the pinned root / not in the accepted key set — the DSSE unknown-key case of section 7. |
| `keyset_bad_signature`, `revocation_bad_signature`, `rescue_bad_signature`, `bad_signature` | `job_signature_invalid` | Ed25519 verification over the PAE failed. |
| `revoked_signing_key` | `trust_anchor_revoked` | The signing key is revoked in the accepted revocation list. Distinguishing justification: deployment signing keys **are** anchor-role keys — certified by the deployment root in the accepted key set exactly as phase-3 role anchors are certified — so revoking one is precisely the `trust_anchor_revoked` case; a revoked *manifest hash* is not an anchor and is therefore mapped separately below. |
| `revocation_issued_in_future`, `signer_self_entry` | `trust_store_invalid` (proposed) | Phase-3 precedent: revocation semantic validation (including the `issued_at` skew bound and the signer-self-entry ban) refuses at acceptance with `trust_store_invalid` (`agent/internal/revocation/accept.go:152,166-168`); these deployment semantics are the same class. |
| `stale_keyset`, `stale_revocation` | `trust_store_invalid` | Precedent: phase-3 revocation staleness refuses sensitive work `trust_store_invalid`; expired/unfresh accepted trust state is the same class. |
| `manifest_expired`, `manifest_not_yet_valid`, `rescue_expired`, `rescue_not_yet_valid`, `rescue_expiry_over_24h` | `job_expired` (proposed) | Temporal validity of job-carried material. Phase 5 confirms; a distinct expiry code is a mint-or-map candidate if reviewers judge `job_expired` too job-specific. |
| `platform_mismatch`, `arch_mismatch` | `platform_not_supported` | The manifest's platform/arch is not supported on this machine (section 10 meaning, applied to the manifest). |
| `rescue_wrong_machine` | `job_wrong_target` | The rescue addresses another machine (section 10 meaning). |
| `rescue_replayed_nonce` | `job_replay` (proposed) | Single-use nonce replay. Phase 5 confirms against `operator_authorisation_replayed` (authorisation nonces) — a mint-or-map candidate. |

Phase-5 mint-or-map decisions (no honest existing code):

| Validator rule(s) | Phase-5 decision required |
|---|---|
| `revoked_manifest_hash` | No code names a revoked artifact hash; `trust_anchor_revoked` is anchor-scoped and would mislead. Phase 5 mints a code or explicitly accepts a named reuse in the spec PR. |
| `keyset_rollback`, `revocation_rollback` | `catalogue_rollback` is catalogue-only and `update_rollback` means health-check restoration — neither is honest here. Phase 5 mints or explicitly redefines scope by spec PR. |
| `anti_rollback_refused` | Same defect as above: no existing code means "product version below the recorded high-water mark". Phase 5 mints or explicitly accepts a candidate. |
| `signing_key_window` | Signer outside its key-set validity window: candidates `job_unknown_key` / `trust_store_invalid`; phase 5 picks one explicitly. |
| `min_agent_above_agent` | Agent too old for the manifest: no honest existing code (`platform_not_supported` and `command_not_implemented` both misdescribe it). Phase 5 mints or accepts a candidate explicitly. |
| `keyset_issued_in_future` | Key-set `issued_at` beyond the 300 s bundle-precedent skew: the bundle precedent rejects with the role's unknown-key code (`bundle.go:463-465`), which has no deployment-root analogue, so phase 5 mints or explicitly accepts a candidate (named candidate: `trust_store_invalid`, by analogy with `revocation_issued_in_future` above). |

Future runtime refusals (admission/execution, not validator
rules), for completeness: a catalogue-declared but
uncompiled deployment command refuses `command_not_implemented`
at pipeline step 9 (today's behaviour); future parameter
defects refuse `parameters_invalid` (including an `action`
outside the addressed command's subset, section 11); a
malformed future `deployment` policy refuses
`policy_invalid`; product/publisher/source not allowlisted
maps (proposed) to `policy_command_not_allowed`,
uninstall-disabled (`allow_uninstall` false) and a null
`uninstall_profile_id` map (proposed) to
`policy_sensitive_not_authorised` — justification by
precedent: the merged pipeline already refuses a sensitive
command whose exact-name allowlist membership fails
(`sensitive_services`, pipeline step 12b) with
`policy_sensitive_not_authorised`, and `allow_uninstall` is
the deployment allowlist of exactly that kind, refusing a
sensitive action the local administrator has not opened; window/channel/lock
refusals use the exact existing `maintenance_window_closed`,
`operation_channel_unavailable`, `operation_conflict`;
operator-authorisation failures use the exact existing
`operator_authorisation_*` set; helper failures use
`helper_unavailable`/`helper_rejected`; unprovisioned root
and corrupt deployment state map (proposed) to
`trust_store_invalid` / `job_state_invalid` respectively.
Download failure, size/hash mismatch, publisher-verification
failure and pre-install detection indeterminacy have **no
honest distinct existing code**: phase 5 must mint-or-map
them explicitly (candidate `execution_failed` for
operation-terminal execution-stage failures is stated here
only as a candidate, not adopted). Post-install detection
non-proof is the terminal `outcome_unknown` state, whose
reason code phase 5 likewise pins by the same decision.

## 17. Security considerations (summary)

Refusing defaults everywhere: no deployment root provisioned,
no allowlist entries, uninstall off, empty maintenance
windows and absent operation channel each independently make
deployment impossible; upgrading an agent never enables
deployment on a machine that did not deliberately opt in
locally. The manifest is an authorisation manifest in the
ADR 0001 sense, never code: any future field carrying an
argument, path, URL, script fragment or template is a design
violation. Data minimisation: operation outcomes and
identifiers only leave the machine. The honest limits —
publisher code runs with privilege, detection has platform
gaps (Debian publisher, rpm no producer, 32-bit x86), a
signing-key compromise has a real blast radius until
revocation lands, and installer types may prove no-go under
T13/R11 — are part of the deliverable, not footnotes.

## 18. Go/no-go criteria for a future implementation phase

Phase 5 implementation starts only when every criterion
below is answered with evidence in a preflight report the
maintainer accepts. A single no-go keeps deployment
unimplemented; partial implementation for one installer type
is permitted only by explicit decision against this list.
As of this design, criteria 1–3 are **not met for any
installer type** and criterion 3 is **failed for rpm**
(section 6.1), which is the recorded v1 no-go position.

1. **Native invocation proven.** For each installer type
   claimed, a lab demonstration on a real installed system
   shows one exact artifact installed silently, machine-wide,
   without reboot, without spawning an external process,
   shell or `os/exec`, and without a new Go dependency; or
   that installer type is declared no-go with the blocking
   evidence.
2. **Publisher verification proven.** Authenticode
   verification for `msi`, signed-repository binding for
   `deb` and package-signature verification for `rpm` each
   demonstrated with valid, unsigned, wrong-publisher,
   revoked and tampered artifacts, under the same
   no-external-process and no-new-dependency constraints,
   failing closed in every negative case. (Today: none
   proven — Authenticode and PackageKit `InstallFiles` are
   unproven, deb OpenPGP has no stdlib implementation, and
   rpm has no mechanism at all.)
3. **Detection sufficiency proven.** `software.inventory`
   detection distinguishes the target products on each
   platform, including the rpm-source and Debian-publisher
   limits and the 32-bit `x86` gap; any platform where
   detection cannot prove before/after state is no-go for
   deployment until detection improves. (Today: rpm fails;
   32-bit x86 products have no v1 manifest arch.)
4. **Helper split proven.** The agent/helper ownership
   split for download, quarantine, hashing, verification
   and execution (section 8) is proven in a spike or by
   design review to need no helper network access, no
   general file path across IPC and no widening of helper
   peer authentication.
5. **Outcome semantics proven.** Crash injection at every
   pinned point yields `outcome_unknown` or a proven
   terminal state, never a silent retry, a double
   installation or a false success, on both platforms.
6. **Profile review process exists.** At least one real
   product per claimed installer type has a reviewed
   compiled profile with documented silent behaviour,
   exit-status mapping, maintainer-script/custom-action
   statement and lab evidence; a profile that cannot be
   reviewed to that standard does not ship.
7. **Key management operated.** Deployment root
   provisioning, signing-key rotation and revocation have
   been exercised end to end in a lab, including staleness
   refusal and root-compromise local recovery, with timings
   an operator can actually meet.
8. **Threat model accepted.** The maintainer has accepted,
   in writing, the residual powers in
   [`docs/THREAT_MODEL.md`](../THREAT_MODEL.md) section 4.8,
   including publisher code execution with privilege and
   the deployment signing key blast radius.
9. **Contract re-pins decided.** The phase-5 issue has
   explicitly pinned the operation family, any new reason
   codes (section 16.2), catalogue and policy version
   handling, capability names, the rescue carriage
   (section 11), the helper file/anchor provisioning,
   **and key-set/revocation mirror synchronisation between
   agent and helper** (which accepted key-set/revocation
   state the helper mirrors, how mirrors are provisioned
   and refreshed, high-water/rollback handling on a stale
   or rolled-back mirror, and helper restart semantics —
   the phase-3 operator/update mirror ceremonies are the
   precedent shape, not an assumed answer) — consuming this
   design without silent deviation.
10. **Installed proof plan exists.** Lab machines, test
    products and the installed-proof matrix for deployment
    are defined before implementation, so proof debt is
    planned rather than discovered. Fuzzing the future
    product parser (including the deb metadata parser) is a
    recorded phase-5 obligation; this design adds no fuzz
    target because it adds no product parser.

## 19. Design questions decided by this issue

Each question carries its exact decision; none is left open
for an implementer to choose.

1. Installer types are exactly `msi`, `deb`, `rpm`. No
   `exe`, `pkg`, `msix`, `snap`, `flatpak`, archive or
   script type.
2. macOS deployment is not designed here and not implied by
   any field or enum.
3. Unsigned artifacts are never deployable; there is no
   policy exception.
4. The server never supplies a URL, path, argument, profile
   content or source definition.
5. Arguments exist only inside compiled profiles keyed by
   exact product triple; adding a product is a code change.
6. Installation is machine-wide only, silent only, never
   rebooting from the installer.
7. Detection is exact-match through `software.inventory`;
   indeterminate detection refuses (per-field relevance,
   section 6.1).
8. Anti-rollback is monotone `version_code` with a persisted
   record that uninstallation never lowers; the only
   downgrade path is the root-signed rescue plus operator
   authorisation.
9. Uninstallation is separately allowlisted, separately
   authorised, profile-based only, and never reads a
   recorded uninstall string.
10. Dependency handling is whatever the native transaction
    does inside the one signed artifact; Sealrun never
    resolves, fetches or approves additional packages beyond
    the manifest-bound artifact and its signed repository
    binding, and a mechanism that must do so is no-go for
    that type.
11. Download sources are local-policy definitions resolved
    from `source_id`; there is no fallback source.
12. The deployment root is a new separate root with local
    provisioning, rotatable signing keys, revocable keys and
    manifests, and staleness-bounded state.
13. Every installation and uninstallation is a sensitive
    long operation in a maintenance window with a single-use
    operator authorisation bound to manifest and artifact
    hashes.
14. Installer success without detection proof is
    `outcome_unknown`, never success.
15. Nothing in this design is implemented, announced or
    accepted by the agent shipping from this issue.

## 20. References

- Protocol grammars, caps and verification order:
  [`spec/protocol/README.md`](../../spec/protocol/README.md)
  section 8b; DSSE discipline section 6; reason-code registry
  section 10.
- Conformance vectors and verdicts:
  [`testdata/conformance/software-deployment-manifest-v1/`](../../testdata/conformance/software-deployment-manifest-v1/README.md),
  executed by `TestSoftwareDeploymentManifestVectors`.
- Threat model for deployment:
  [`docs/THREAT_MODEL.md`](../THREAT_MODEL.md) section 4.8.
- Decision record:
  [`docs/adr/0006-software-deployment-trust-model.md`](../adr/0006-software-deployment-trust-model.md).
- Consumed contracts: long operations
  ([`docs/long-operations.md`](../long-operations.md)),
  approved patch installation and the PackageKit boundary
  ([`docs/commands/updates-install.md`](../commands/updates-install.md)),
  `software.inventory` detection primitive
  ([`docs/command-contracts.md`](../command-contracts.md)),
  phase-3 rotation and revocation mechanics
  ([`docs/key-rotation.md`](../key-rotation.md),
  [`docs/revocation.md`](../revocation.md)).
