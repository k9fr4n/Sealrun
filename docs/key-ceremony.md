# Sealrun key ceremony

This document is the human procedure for generating,
storing, backing up, rotating and revoking every Sealrun
trust key. It adds no key-generation product surface: keys
are generated offline by the administrator with standard
Ed25519 tooling on an air-gapped or dedicated signing
workstation, and only **public** material is ever placed on
machines or servers. The single rule: the operational
server is a courier, never an author — it may hold the
bounded job-signing key and no other private root.

## 1. The roots and their custody

Five trust-anchor roles plus the per-machine identity key
(ADR 0002, separate trust roots). No two roles ever share a
key, and a signature valid under one role is never accepted
for another role's artefact.

| Role | Private key custody | Public material lives in |
|---|---|---|
| `catalogue` | Offline signing workstation, ideally a hardware token or HSM; never on the server, in CI, or on a developer laptop | `<config>/trust/<keyid>.pub` on each agent |
| `job-signing` | May reside on the operational server — the one bounded exception (its compromise can trigger only catalogue- and policy-authorised read-only work, never a sensitive operation or an update). Protect it like a server secret regardless | Pinned in each machine's enrolment record at enrolment time |
| `operator` | Offline, two-person control; never on the server | `<config>/operator-trust.json` (agent copy) and the helper's own copy beside its allowlist |
| `update` | Offline, two-person control; never on the server | `<config>/update-trust.json` (agent) and the helper's own copy |
| `ca` | Enrolment CA ceremony, separated from every signing role. Ed25519 only: bundle rotation and signed `ca` revocation lists exist only for Ed25519 CAs | `server.ca_fingerprint` in `config.yaml` plus the enrolment CA bundle on each machine |
| machine identity | Generated on the machine itself; the private key never leaves it, in any ceremony | Derived public key is the machine fingerprint |

Generation rules for every offline root: generate offline,
under two-person control for operator and update; record
the key id (lowercase hex SHA-256 of the raw 32-byte public
key; certificate-DER SHA-256 for `ca`) in the ceremony
record; back up the private key sealed (split or escrowed)
with that record; never copy it to the server, a CI system
or a laptop. A bundle can never create the **first** anchor
of a role — bootstrap anchors are provisioned deliberately
by the administrator (files in the runbook's first-
configuration table), and only then can signed bundles
rotate them.

## 2. Compromised-root boundaries

State these plainly in the ceremony record so nobody
discovers them during an incident:

- A compromised **job-signing** key can sign jobs and can
  rotate the job-signing anchor itself. The damage stays
  bounded to read-only commands already authorised by the
  catalogue and local policy. It can never authorise a
  sensitive operation, a catalogue, or an update.
- A compromised **catalogue** key can authorise commands
  already compiled into the agent binary that the catalogue
  declares, still under local policy and (for sensitive
  commands) operator authorisation. It contains no code
  execution definition.
- A compromised **operator** key can authorise exactly the
  sensitive operations the catalogue declares and local
  policy permits, on machines whose policy allows them and
  whose helper allowlist names the service. It cannot
  invent commands, exceed policy, or sign catalogues,
  jobs or updates. Revocation stops it (section 4).
- A compromised **update** key can push a malicious build.
  This is the highest-impact root: two-person control,
  offline storage and rehearsed revocation are mandatory.
- A compromised **ca** key can issue machine certificates
  and rotate the CA anchor. Transport identity only: it
  grants no command authorisation.

## 3. Rotation (planned)

Per role, independently, following the timelines in the
[key rotation document](key-rotation.md): generate the
successor offline; author a bundle signed by the current
key with the successor active and the predecessor retiring
(`retire_after` thirty days after issue, bundle expiry at
most 180 days); publish the bundle to the server as
courier; for the operator and update roles also provision
the successor public anchor into **every** helper's own
administrator-owned copy and restart each helper (helpers
read anchors once at startup); watch convergence in
heartbeat bundle versions; publish the removal bundle after
the overlap and destroy or archive the retired private key
per policy, recording the date. Monthly cadence applies
while an operator rotation is open: re-issue a fresh bundle
at least monthly, since sensitive work pauses when the last
accepted operator bundle ages past its freshness bound.

Machine certificates need no ceremony step: the agent
renews automatically at two-thirds of lifetime with a
fresh locally generated key, proven by both old and new
keys. The retired generation's public key is kept as a
public-only record so audit checkpoints it signed stay
verifiable; never delete those records.

## 4. Revocation (emergency)

A compromised anchor is revoked, not merely rotated: the
slow rotation overlap cannot emergency-stop a stolen key
today. Revocation uses signed per-role lists (the
[revocation document](revocation.md) pins the format,
24-hour freshness for sensitive work and the seven-day
read-only grace) plus administrator-owned emergency files
on each machine as the no-restart brake. Ceremony duties on
compromise:

1. Land the signed revocation for the role (signed by a
   surviving overlapping key of the same role) and, in
   parallel, the emergency-file entries on every machine
   and helper, so no machine waits for courier delivery.
2. Refresh every helper mirror (operator list, and the
   update mirror via `sealrun update export-revocation-mirror`)
   and restart the affected helpers.
3. Issue replacement authorisations, catalogues or updates
   only under a fresh, non-revoked key of that role.
4. If the compromised key is the **only** key of its role,
   no server-delivered artefact can revoke it credibly (a
   key cannot revoke itself): emergency files fleet-wide
   first, then out-of-band re-provisioning of bootstrap
   trust and a fresh anchor bundle. This is why overlap —
   a second live key per offline role — is the standing
   recommendation.
5. Record the incident in the ceremony record: detection
   audit codes, machines confirmed to have accepted the
   revocation, and the review of operations the compromised
   key authorised while live (the audit logs are the
   evidence; preserve them before touching state).

Machine-certificate compromise follows the `ca` list path:
revoke the serial plus machine id, treat the machine
identity key as compromised, and re-enrol that machine
with a fresh identity key keeping the same machine id
(explicit administrator procedure in the revocation
document). Server-certificate compromise revokes the server
serial in the `ca` list while the CA rotates.

## 5. Ceremony record checklist

Keep one record per role, stored with the key backup (not
on the server): role and key id; generation date, place and
the two operators present; custody location and backup
seals; every bundle version published with dates; every
revocation with its detection evidence; retirement or
destruction date and witnesses. Review the record whenever
an audit log shows a signer or bundle version nobody
recognises — that review is a detection step in every
playbook in the [incident playbooks](incident-playbooks.md).
