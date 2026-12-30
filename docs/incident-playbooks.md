# Sealrun incident playbooks

One playbook per incident family. Every playbook follows
the same order: **detection signals** (the audit reason
codes that betray the incident), **preserve evidence
first**, containment, eradication/rotation, and recovery
verification. Evidence preservation is identical in spirit
everywhere and stated once here: stop touching the affected
service, copy its state directory aside (audit log, head
anchor, job/update/revocation state, helper audit and
state) before any repair, and record who took the copies
and when. The agent never edits these files on your behalf;
an operator copy is evidence, the original stays untouched
until the playbook says otherwise.

The reason codes below are from the pinned registry in
[`spec/protocol/`](../spec/protocol/README.md); each one is
written to the local audit log by the agent that observed
it. Server-side logs corroborate; the machine audit log is
the evidence of what the machine accepted or refused.

## Playbook: compromised server

**Detection signals.** Refusal floods with codes the
legitimate server never causes: `catalogue_unknown_key`,
`catalogue_signature_invalid`, `catalogue_rollback`,
`job_unknown_key`, `job_signature_invalid`, `job_expired`,
`job_replay`, `server_untrusted`, and sensitive jobs
refused as `operator_authorisation_missing`. Inventory the
fleet audit logs for the first occurrence.

**Preserve evidence.** Server images and logs, plus one
machine's full state copy per representative machine.
Note what the server served (request logs) before
restarting it.

**Containment.** The agent is built for exactly this
attacker: a compromised server cannot invent commands,
sign catalogues, authorise sensitive work or push updates,
and cannot modify local policy. Do not "compensate" by
widening policy. Replace or isolate the server; machines
keep working standalone and through any compatible courier
endpoint. If the server also held the job-signing key,
treat the incident as the stolen job-signing key playbook
in parallel.

**Eradication.** Rebuild the server from known-good
sources, rotate any credential that lived on it (the
job-signing key above all), and re-issue enrolment
capability only through the normal administrator channel.
No machine state needs repair: nothing the server sent was
trusted without its own signature.

**Recovery verification.** `sealrun audit verify` passes on
sample machines; a legitimate catalogue sync, read-only job
and signed result round-trip succeed; refusal codes return
to the pre-incident baseline.

## Playbook: stolen job-signing key

**Detection signals.** Jobs signed by the job key that the
catalogue or policy refuses (`command_not_in_catalogue`,
`policy_command_not_allowed`, `parameters_invalid`), and
sensitive attempts refused as
`operator_authorisation_missing`. Successful executions
remain bounded to catalogue-declared read-only commands —
audit them anyway; the key's holder could read everything
those commands return.

**Preserve evidence.** The served jobs (server logs), the
machine audit logs showing every execution under the
suspect key id, and the result payloads already received.

**Containment.** Catalogue plus local policy already bound
the damage; tighten nothing blindly (widening catalogue or
policy to "keep service up" would widen the blast radius).
The bound is the mitigation until rotation lands.

**Eradication.** Rotate the job-signing anchor. With an
overlapping second key: revoke the stolen key by signed
list (see the revocation playbook) and publish the
rotation bundle introducing the replacement. Without an
overlap, emergency-file revocation on every machine plus
deliberate bootstrap re-provisioning is the only credible
path — anyone holding the sole job key can otherwise
rotate it themselves. Re-issue pending legitimate jobs
under the new key; queued jobs signed by the revoked key
are refused `trust_anchor_revoked` at execution start by
design.

**Recovery verification.** Old-key jobs refused
`trust_anchor_revoked` or `job_unknown_key`; new-key jobs
execute; audit review accounts for every execution the
stolen key caused.

## Playbook: stolen operator key

**Detection signals.** `service.restart` executions in
agent and helper audit logs under the suspect operator key
id, authorisations refused as
`operator_authorisation_replayed` or
`operator_authorisation_mismatch` (a thief probing
bindings), and any `helper_rejected` spikes. The residual
power is real and stated plainly: with catalogue and
policy in place, the stolen key **can** authorise the
declared sensitive operations. Bounds are catalogue,
policy veto and the helper allowlist — never minimised.

**Preserve evidence.** Helper audit logs first (they name
the service and the authorisation id per dispatch), then
agent audit logs. Export both before rotating anything.

**Containment.** Revoke the operator anchor immediately:
signed operator revocation (other overlapping key) plus
emergency-file entries, refresh every helper mirror and
restart every helper. Emergency files take effect without
a courier round-trip.

**Eradication.** Generate a fresh operator key under the
ceremony in [key ceremony](key-ceremony.md), provision it
to agents and every helper copy, restart helpers, and
re-issue approve capability only under the new key. Review
every sensitive execution the stolen key authorised and
treat each restarted service as operator-inspected.

**Recovery verification.** Authorisations from the stolen
key refused `trust_anchor_revoked` on a canary machine;
new-key authorisation completes exactly one restart;
heartbeat and audit agree the fleet converged.

## Playbook: revoked or compromised trust anchor

**Detection signals.** `trust_anchor_revoked` refusals for
the role, freshness refusals `trust_store_invalid` after a
revocation lands, and bundle refusals (`*_unknown_key`
family per role) during attempted rotation.

**Preserve evidence.** The ceremony record for the role,
the audit entries around the first refusal, and the exact
list versions each machine reports in heartbeat.

**Containment.** Revoke first, rotate second: land the
signed revocation and emergency entries (revocation
document), refresh helper mirrors, restart helpers. A
revoked anchor's artefacts refuse everywhere regardless of
freshness; read-only grace rules in the revocation document
say precisely what continues meanwhile.

**Eradication.** Introduce the replacement anchor by
bundle signed by a surviving key of the role; if the
compromised key was the only key, emergency files plus
bootstrap re-provisioning (see the key ceremony). Destroy
or archive the compromised private key per ceremony policy
once investigators release it.

**Recovery verification.** Canary artefacts under the
revoked key refuse with `trust_anchor_revoked`; new-key
artefacts verify; fleet versions converge in heartbeat.

## Playbook: revoked machine certificate

**Detection signals.** `certificate_revoked` audit entries,
the terminal exit-3 state (serve stops and stays stopped
across restarts), or `identity_invalid` at startup after
expiry. One machine is affected; the identity key is
treated as compromised from the first signal.

**Preserve evidence.** The machine's audit log and
enrolment identity directory copy, taken before any
re-enrolment. Queued results signed by the old key stay
queued and are not transmissible after recovery — note
them as lost evidence or legitimate loss per your records.

**Containment.** The terminal state is the containment:
no admission, no polling, no transmission. Do not edit the
terminal flag or identity files to look alive again.

**Eradication.** Explicit fresh-key re-enrolment keeping
the same machine id (administrator procedure in the
[revocation document](revocation.md)): a new identity key
is generated on the machine, the quarantined key is
destroyed by the procedure, and the terminal flag clears
only through that commit. Review results the old identity
signed.

**Recovery verification.** The machine heartbeats under
the fresh certificate, enrolment shows the same machine
id, and the audit log shows the single terminal transition
followed by the re-enrolment entries — never a silent gap.

## Playbook: broken audit chain

**Detection signals.** `audit_chain_invalid` at startup
(refusal before any heartbeat), `audit_chain_invalid`
gates refusing sensitive operations and updates mid-run, or
a negative `sealrun audit verify` result with coordinates.
A chain break is fail-closed by design: sensitive work
stops, and no code path repairs the log.

**Preserve evidence.** Everything, before anything:
copies of the audit log, head anchor, rotated segments and
state directory, plus any off-machine export bundles.
Run `sealrun audit verify` against the copy to record the
first-break coordinates (reason and sequence) from the
verifier output.

**Containment.** Leave the service stopped (or read-only
only, exactly as the refusal leaves it). Do not append,
truncate, re-order or "repair" entries to make verify
pass — that destroys the evidence the break just gave you
and teaches nothing.

**Eradication.** Determine the break class from the
verifier coordinates: edited entry, deleted/reordered
segment, truncated tail against the head anchor or an
export bundle, or a checkpoint signed by a key whose
retired public record is missing (retain and restore the
public record from backup; records are evidence). An
in-flight sensitive operation may already have completed
before mid-run detection; audit honestly per operation,
never retroactively.

**Recovery verification.** Only the documented
administrator procedure in the [audit log document](audit-log.md)
restores service (trusted-backup restore or the prescribed
new-generation path), followed by a passing
`sealrun audit verify`, a fresh startup checkpoint, and an
export bundle taken immediately as the new external anchor.

## Playbook: bad or rolled-back update

**Detection signals.** `update_invalid` offer refusals,
`update_rollback` outcomes, heartbeat `update_outcome`
reporting `rolled_back` or `failed`, and `audit_chain_invalid`
refusing an install. A failed health check already
restored the retained previous pair automatically; the
failed build is recorded and refused on re-offer.

**Preserve evidence.** Both update state files, the audit
entries for the transition (`update_staged` through
`update_committed` or the rollback entries), and the
offered manifest bytes from the server.

**Containment.** If the bad build is installed and running
despite a health pass, treat the update root as suspect
(the stolen-anchor playbook) and stop there first. If
rollback already restored the previous pair, containment
is complete: do not re-offer the failed build, and do not
clear state to force it.

**Eradication.** Rebuild and re-sign a corrected build
above the high-water mark under a known-good update key,
or revoke and replace the update anchor per the ceremony.
A machine in the failed state recovers only by the
deliberate procedure in the [signed update guide](update.md):
stop, inspect both state files and audit logs, restore a
known-good pair at or above the high-water mark, and only
then the conscious emergency state removal that procedure
describes.

**Recovery verification.** `sealrun update status` shows
the expected build and phase, a fresh heartbeat reports
the new build with outcome `committed`, and the audit
chain verifies end to end.

## Playbook: helper compromise suspicion

**Detection signals.** `helper_rejected` or
`helper_unavailable` spikes without a maintenance cause,
helper audit entries dispatching services nobody
authorised, `audit_chain_invalid` from the helper log at
startup, or journal-visible unit restarts with no matching
agent audit execution. Remember the stated residual: the
polkit grant is verb-level, so a fully compromised helper
process could restart other units (disruptive and
journal-visible) though it cannot start, stop or
reconfigure them, and it holds no network access.

**Preserve evidence.** Helper audit log and state,
helper allowlist and anchor copies, and the system journal
around the suspect window — before restarting anything.

**Containment.** Stop the helper service. Sensitive
operations then fail `helper_unavailable` and read-only
work continues; there is deliberately no agent-side
fallback. If abuse used operator authorisations, run the
stolen operator key playbook in parallel.

**Eradication.** Rebuild the helper from the known-good
package (never in place from running binaries), re-provision
its allowlist and anchors from the ceremony record,
consider operator anchor rotation if any authorisation
reached the helper under suspicion, and restart helper
first, agent second.

**Recovery verification.** Helper audit chain verifies,
a canary authorised restart executes exactly once through
poller, executor and helper, and journal restarts match
audit entries one-for-one afterwards.
