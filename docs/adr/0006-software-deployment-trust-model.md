# ADR 0006 — Software-deployment trust model (design only)

Status: accepted as a design decision (issue #73; implementation
deferred behind the go/no-go criteria in
[`docs/design/software-deployment.md`](../design/software-deployment.md))

## Context

Phase 4 turns Sealrun into a bounded RMM-style agent, and
general software deployment is the feature closest to a remote
shell: installing software means executing third-party code
with privilege, so a free-form manifest, download source or
installer argument would collapse the project's central
promise the moment any of them is even slightly server-chosen.
Decision R9 therefore splits the work: phase 4 freezes the
trust model, the signed package-manifest contract, the
local-policy shape, the operator-authorisation binding, the
detection and anti-rollback rules, the threat model and the
conformance vectors; a later phase implements it behind those
frozen contracts, or not at all if the go/no-go criteria are
not met with evidence. ADR 0002 already requires separate
trust roots with independent lifecycles, and ADR 0001 defines
a signed catalogue as an authorisation manifest rather than
code; deployment needs one more root under exactly those
disciplines — never a widening of an existing one.

Three honest blockers shape the decision. First, what issue
#72 proved with PackageKit is `UpdatePackages` by locally
resolved identifiers for already-pending updates — not
exact-file installation, artifact-hash binding or publisher
verification, and Authenticode, PackageKit `InstallFiles`,
deb OpenPGP metadata verification (for which Go's standard
library has no OpenPGP implementation) and RPM signature
checks are all unproven in the stdlib-only agent. Second, the
`software.inventory` rpm source has no producer in v1 (always
`source_unavailable`), so rpm detection cannot prove
before/after state. Third, 32-bit x86 inventory entries have
no v1 manifest architecture. Naming these as no-go/limits,
rather than designing around them with free-form fields, is
part of the decision.

## Decision

Accept the software-deployment trust model frozen in
[`docs/design/software-deployment.md`](../design/software-deployment.md)
and [`spec/protocol/README.md`](../../spec/protocol/README.md)
section 8b, with implementation explicitly deferred:

- **A separate deployment root**, provisioned locally only,
  distinct from the catalogue, job-signing, operator, update,
  enrolment-CA and machine-identity keys (ADR 0002). It
  certifies rotatable deployment signing keys (at most four
  listed, stop-on-acceptance) and signs the revocation list
  and rollback rescues; key-set and revocation freshness are
  staleness-bounded (7-day accepted-age ceilings, 24-hour
  revocation `next_update`) so withholding state converts to
  refusal.
- **A DSSE-signed package manifest** (Ed25519, strict payload
  of exactly 17 fields, at most 64 KiB) names one exact
  artifact by SHA-256 and size, one monotone `version_code`,
  one locally defined `source_id` and one compiled profile
  identifier. **No server-supplied URL, path, argument or
  profile content exists anywhere in the model.**
- **No unsigned artifact, ever:** the artifact must carry a
  publisher signature verified through the platform's native
  mechanism against a locally mapped publisher identity
  (Authenticode for `msi`, signed-repository binding for
  `deb`, native package signature for `rpm`), with no policy
  switch to disable it. A product that cannot be signed
  cannot be deployed by Sealrun.
- **Compiled profiles only:** silent/uninstall behaviour
  lives exclusively in reviewed profiles keyed by
  (`installer_type`, `product_id`, profile identifier);
  adding a product is a code change. Machine-wide, silent,
  never-reboot only; uninstallation is separately
  allowlisted and authorised and never reads a recorded
  uninstall string.
- **Detection is the proof:** before/after state is proven
  by exact-match detection through `software.inventory`
  (bounded settle checks, then `outcome_unknown`); installer
  success without detection is never success. Anti-rollback
  is a persisted, never-uninstall-lowered high-water mark
  whose only exception is the root-signed, 24-hour,
  single-use rescue plus operator authorisation.
- **Four independent gates:** deployment-signed manifest,
  publisher signature mapped by local policy, local
  allowlists (product, publisher, source), and a single-use
  operator authorisation bound to manifest and artifact
  hashes — consumed at the pinned admission point, inside a
  maintenance window, as a `sensitive` long operation.
- **Implementation is gated, not scheduled:** phase 5 starts
  only when each of the ten go/no-go criteria in the design
  document is answered with evidence (native invocation and
  publisher verification proven per installer type, detection
  sufficiency — today failed for rpm and for 32-bit x86 —
  helper split, outcome semantics, profile review, operated
  key management, accepted residual powers, contract
  re-pins, installed-proof plan). Partial implementation for
  one installer type requires an explicit decision against
  that list.
- **Nothing ships from this decision:** no command, no
  capability, no policy field, no helper operation, no
  endpoint and no reason code is added. The threat-model
  consequences are recorded in
  [`docs/THREAT_MODEL.md`](../THREAT_MODEL.md) section 4.8.

## Rationale

- Installation is privileged third-party code execution; the
  only safe shape is an authorisation manifest (ADR 0001)
  naming one exact artifact and selecting compiled behaviour,
  with every other decision (publisher identity, source,
  allowlists, operator authorisation) held by a different
  holder. Compromise of any one holder — server, catalogue,
  deployment signer, publisher, operator — is then bounded
  by the others plus anti-rollback, maintenance windows and
  audit.
- Freezing grammars, bounds, verification order, refusal
  mapping and vectors *before* installer code exists is what
  prevents a future implementation from improvising a
  weakened variant under delivery pressure; the vectors make
  the frozen rules executable in CI today without adding a
  product parser.
- Recording the unproven mechanisms and the rpm/32-bit limits
  as no-go findings, instead of asserting they work, keeps
  the honest-status discipline the project applies elsewhere:
  an approximation is never rounded up to a proof.

## Consequences

- Operations must eventually run one more offline key
  ceremony (deployment root and signing keys), with rotation,
  revocation and staleness timings an operator can meet —
  exercised in a lab before any phase-5 claim (criterion 7).
- A future phase must explicitly re-pin the operation
  family, reason codes (the design lists the mint-or-map
  decisions), catalogue/policy versions, capability names,
  rescue carriage and helper anchor/file provisioning;
  anything not re-pinned there stays undecided, never
  improvised.
- The publisher-trust warning is now on record in advance:
  allowlisting a publisher is a trust decision about that
  publisher's build and signing pipeline, and maintainer
  scripts / MSI custom actions execute with privilege as an
  accepted residual. Accepting this ADR is accepting those
  residual powers, which is why implementation waits for the
  maintainer's written acceptance (criterion 8).
- Deployment remains unavailable in the shipped agent:
  operators must not expect any policy, catalogue or server
  message to enable it, and the roadmap states it as
  designed-not-implemented until the gate is met.

## Rejected alternatives

- **Server-supplied URL, path or installer arguments** (the
  classic RMM shape): makes the untrusted courier the author
  of privileged execution. Rejected outright; sources are
  local-policy definitions resolved from `source_id`, and
  arguments exist only inside compiled profiles.
- **Unsigned/internal-package bypass** (a policy switch for
  artifacts without publisher signatures): silently removes
  one of the four gates exactly where it matters most.
  Rejected; an unsignable product is simply not deployable.
- **`exe`/`pkg`/archive/script installer types**, or treating
  the enum as extensible by configuration: each type is a
  distinct native trust mechanism requiring its own proof.
  Rejected for v1; `msi`/`deb`/`rpm` only, with `rpm`
  currently no-go in v1.
- **Claiming #72's PackageKit `UpdatePackages` path proves
  deployment installation**: it proves locally-resolved-ID
  pending-update installation only — not exact-file install,
  hash binding or publisher verification. Rejected as a
  proof claim; the boundary is stated in the design and the
  threat model.
- **Implementing (or scaffolding) the commands now**, with
  capabilities or policy fields accepted "in preparation":
  creates executable surface and server-visible signals
  before the go/no-go evidence exists, and violates the
  design-only scope. Rejected; absence tests pin the current
  absence so early implementation cannot merge unnoticed.
- **Giving the helper network access or a general file
  path** to make the download split easy: widens the
  privileged boundary beyond the typed, network-free helper
  discipline of phase 3/4B. Rejected as a design input; if
  it proves necessary, that is a no-go finding for the
  maintainer to decide in writing, not an implementation
  detail.
