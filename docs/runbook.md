# Sealrun operator runbook

This runbook is the executable operator procedure for a
production Sealrun deployment: install, first configuration,
enrolment, day-to-day operation, signed updates, certificate
and anchor rotation, audit verification, failure recovery and
uninstall. Every command names the real shipped binary
(`sealrun` for the agent, `sealrun-helper` for the helper)
and the real packaged locations. Companion documents:
[key ceremony](key-ceremony.md) for every trust root,
[incident playbooks](incident-playbooks.md) for compromise
scenarios, [configuration](configuration.md) for the config
schema, [signed update](update.md) for update policy and
recovery, [revocation](revocation.md) and
[key rotation](key-rotation.md) for lifecycle procedures,
[audit log](audit-log.md) for the chain and its verifier.

Two rules govern everything below:

- **Never disable verification.** There is no supported way
  to skip catalogue, job, authorisation, update or audit
  verification, and this runbook never asks for one. A
  refusal is information: read its reason code (see the
  registry in [`spec/protocol/`](../spec/protocol/README.md))
  and correct provisioning, never the checks.
- **Never copy a private root onto the server.** Catalogue,
  operator and update private keys stay offline (see the
  key ceremony). The operational server is a courier for
  signed artefacts; it holds at most the bounded job-signing
  key.

## 1. Prerequisites

- A supported packaged build for the machine architecture
  (Linux `.deb`/`.rpm`/tarball or Windows MSI; see
  [Linux packaging](linux-packaging.md) and
  [Windows packaging](windows-packaging.md)).
- The server enrolment CA certificate and its SHA-256
  fingerprint obtained **out of band** (never from the
  server being enrolled to): compute the fingerprint over
  the DER encoding (`openssl x509 -in ca.pem -outform DER |
  sha256sum`) and compare two independent channels before
  use.
- A single-use enrolment token from the server operator,
  delivered over a channel independent of the enrolment
  connection, with a short lifetime.
- Local administrator rights on the machine (root on Linux,
  Administrator on Windows) for installation and for every
  provisioning edit below. The agent itself never runs with
  those rights.

## 2. Install

Linux (Debian/Ubuntu `.deb`, Fedora/Rocky `.rpm`):

```sh
sudo apt install ./sealrun-<version>-linux-<arch>.deb
# or: sudo dnf install ./sealrun-<version>-linux-<arch>.rpm
```

Windows (elevated PowerShell):

```powershell
msiexec /i sealrun-<version>-windows-<arch>-unsigned.msi
```

Installation creates the dedicated accounts (`sealrun` and
`sealrun-helper` on Linux; the `NT SERVICE\Sealrun` virtual
account for the agent and `LocalSystem` for the helper alone
on Windows), directories with pinned permissions, example
configuration files, and the services registered but not yet
provisioned. An unprovisioned install fails closed: the
helper exits with a startup refusal until its allowlist and
anchors exist, and the agent exits until `config.yaml` and
identity exist. That is the design, not a broken install.

Current packages are unsigned on Windows; see the signing
status in the Windows packaging document. Treat the
download source, not a publisher name, as provenance.

## 3. First configuration

Provision these administrator-owned files (paths shown for
Linux; Windows equivalents live under
`%ProgramData%\Sealrun` — see the packaging documents):

| File | Purpose |
|---|---|
| `/etc/sealrun/config.yaml` | Server URL, out-of-band `ca_fingerprint`, polling and update policy |
| `/etc/sealrun/policy.yaml` | Local policy: mode, allowed commands, `sensitive_services` allowlist, limits |
| `/etc/sealrun/trust/<keyid>.pub` | Bootstrap catalogue trust anchors (public keys only) |
| `/etc/sealrun/operator-trust.json` | Agent copy of the operator anchors (public keys only) |
| `/etc/sealrun/update-trust.json` | Agent copy of the update anchor (public key only) |
| `/etc/sealrun-helper/allowlist.json` | Helper allowlist: machine id, operations, exact services |
| `/etc/sealrun-helper/operator-trust.json` | Helper's own operator anchor copy |
| `/etc/sealrun-helper/update-trust.json` | Helper's own update anchor copy |

Start from the shipped `.example` files beside these paths,
edit with a text editor, and validate before starting
anything:

```sh
sealrun config validate --config /etc/sealrun/config.yaml
```

Policy guidance: start from mode `read-only` with only the
commands the machine needs. Enable `operate` mode plus an
exact `sensitive_services` list only where the sensitive
command is genuinely required; every entry is an exact
service name, never a pattern. The helper allowlist must
mirror that decision independently: a service the helper
allowlist does not name is refused by the helper even with
a valid operator authorisation, and a service missing from
agent policy is refused before dispatch.

Provision the helper copies deliberately, then start the
services helper first, agent second:

```sh
sudo systemctl start sealrun-helper
sudo systemctl start sealrun
```

```powershell
Start-Service SealrunHelper
Start-Service Sealrun
```

There is no configuration reload: after editing anchors,
allowlists, mirrors or emergency files, restart the affected
service (the helper reads its copies once at startup; the
agent re-reads anchors and policy per job batch, but a
restart is the safe operator habit after any trust change).

## 4. Enrolment

Enrol once, foreground, per machine:

```sh
sealrun enrol --token-file <token-file> --config /etc/sealrun/config.yaml
```

The agent generates its machine identity locally (the
private key never leaves the machine), presents a CSR with
the single-use token over fingerprint-pinned TLS, and stores
the issued certificate, CA bundle and job-signing pin under
the state enrolment directory. The token is consumed on
success and never stored. Enrolment failures are audited;
read the reason code before retrying, and obtain a fresh
token if the first was consumed. Re-enrolment and the
fresh-key recovery path after certificate revocation are in
the [revocation document](revocation.md) — never hand-edit
identity files.

Verify the result before leaving the machine:

```sh
sealrun identity show --config /etc/sealrun/config.yaml
sealrun audit verify --config /etc/sealrun/config.yaml
```

## 5. Day-to-day operation

- **Liveness:** watch heartbeat health server-side and the
  local audit log. The agent opens no inbound port; if a
  firewall rule or listener appears to belong to Sealrun,
  treat it as foreign and investigate.
- **Jobs:** the server proposes jobs; the agent verifies
  the signed catalogue, local policy, parameter schema and
  (for the sensitive command) the operator authorisation
  independently of the transport. Refusals are audited with
  their reason codes and never execute partially.
- **Sensitive operations:** `service.restart` additionally
  requires all of: operate-mode policy allowing the command,
  the exact service in `sensitive_services`, a fresh
  single-use operator authorisation bound to this machine,
  job, command and parameters, and the helper's own
  allowlist and replay store. Missing any one is a refusal.
- **Audit:** every execution, rejection and security
  transition is appended to the hash-chained local log.
  Verify it on a cadence (see section 8) and export bundles
  off-machine if truncation evidence matters.

## 6. Signed updates

Update policy is local only (agent config `update:` section
mirrored in the helper allowlist): mode `manual` (default)
or `auto`, an optional pinned build ceiling, and courier
mode (mTLS routes) or an HTTPS base URL. The server can
offer bytes; only the offline update root can authorise
them. See the [signed update guide](update.md) for the full
procedure; the operator steps are:

1. Check what is on offer without installing anything:

   ```sh
   sealrun update status --config /etc/sealrun/config.yaml
   sealrun update check --config /etc/sealrun/config.yaml
   ```

   In manual mode a verified update is staged and held
   (`update_staged`, then `update_held` in the audit log).
   The held entry carries the manifest payload hash to
   approve.
2. Approve deliberately: write the approval file at
   `/etc/sealrun/update-approval.json` (Windows:
   `%ProgramData%\Sealrun\update-approval.json`) with
   exactly the held version, build number, manifest payload
   hash and a validity window of at most seven days
   (shape in the update guide). Approval for one build
   never approves another, and neither agent nor helper can
   write this file.
3. Re-run `sealrun update check`. The agent re-verifies
   everything, the helper independently re-verifies against
   its own anchor copy and mirror, the pair swaps
   atomically, and the new build must pass its health check
   or the retained previous pair is restored automatically
   (rollback is only ever to that retained pair).
4. Confirm with `sealrun update status` and a fresh
   heartbeat reporting the new build.

Never clear state files to force an update through. A
machine left in the failed state recovers only by the
deliberate local procedure in the update guide (stop,
inspect, restore a known-good pair at or above the
high-water build).

## 7. Certificate and anchor rotation

Machine certificates renew automatically at two-thirds of
lifetime when the server offers renewal; monitor renewal
failures in the audit log before expiry — an expired
certificate stops managed mode with `identity_invalid` and
recovery is explicit re-enrolment, never a clock or file
edit. Trust anchors rotate by per-role bundles signed by
the role's current key (see the
[key rotation document](key-rotation.md) for the timelines):
publish bundles to the server as courier, provision every
successor operator/update anchor into each helper's own
copy and restart each helper, and watch fleet convergence
in heartbeat bundle versions. Rotation is the planned slow
path; a compromised anchor is revocation, not rotation.

## 8. Audit verification and export

```sh
sealrun audit verify --config /etc/sealrun/config.yaml
sealrun audit export --config /etc/sealrun/config.yaml --output <bundle-path>
```

`verify` is read-only: it checks the retained hash chain,
signed checkpoints and the head anchor and reports the
first coordinates of any break. A negative result is
`audit_chain_invalid`: preserve the log and state exactly
as found (copy the state directory aside before touching
anything) and follow the broken-chain playbook in the
[incident playbooks](incident-playbooks.md). Export bundles
to an off-machine location on your cadence; they are the
external anchor that makes tail truncation detectable.

## 9. Failed-state recovery (general rules)

State is fail-closed and never auto-reset, per family:

- **Job state corrupt:** managed startup refuses with exit
  3 and `job_state_invalid` before any heartbeat. Copy the
  state directory aside as evidence, inspect the named
  record, restore the whole state directory from a trusted
  backup if one exists. Deleting records by hand destroys
  anti-replay evidence; only the documented administrator
  recovery for the family applies.
- **Update state corrupt:** updates are disabled (reported
  on stderr at startup) while serve continues normally.
  Follow the update guide's failed-state procedure; do not
  delete state files as a first resort.
- **Revocation state corrupt:** admission stops with
  `trust_store_invalid` while heartbeat continues. Preserve
  the files, restore from backup or re-provision bootstrap
  trust deliberately (see the revocation document); never
  edit state to manufacture freshness.
- **Audit chain broken:** startup refuses with
  `audit_chain_invalid` and nothing is appended or repaired.
  Follow the broken-chain playbook.

In every case: stop the service, copy state aside, read the
audit and stderr reason codes, and only then act. The agent
never repairs, regenerates or deletes security state on its
own, and neither should an operator script.

## 10. Uninstall

Linux: package removal stops and disables the services and
removes binaries while preserving configuration, identity,
state and audit history — reinstalling resumes the same
machine. Purge additionally deletes configuration and state
**including the machine identity and audit trail**; a purged
machine must re-enrol as a new machine. Windows uninstall
likewise preserves the whole `%ProgramData%\Sealrun` tree;
deleting it afterwards is a deliberate administrator act
with the same consequences. See the packaging documents for
the exact retained paths per platform.
