# Linux service packaging

Phase 3 Linux packaging: `.deb`, `.rpm`, and tarball
artefacts with systemd units, dedicated accounts, a pinned
filesystem layout, and one narrow polkit grant. This
document is the administrator handbook for the installed
system. The security design behind it is
[`docs/privileged-helper.md`](privileged-helper.md),
[`docs/sensitive-commands.md`](sensitive-commands.md), and
[`docs/THREAT_MODEL.md`](THREAT_MODEL.md); this document
does not restate them, it installs them.

**What the packages are not:** a distribution repository, a
signing scheme, or an enrolment mechanism. Artefacts are
built and checksummed in CI; where they are published and
with what signatures is a maintainer decision outside the
packages. Package signing, when it exists, is a software
distribution control only — never a runtime trust root
(ADR 0002). Packages ship no keys, no trust anchors, no
enrolment token, and no pre-generated identity. A package
never enrols a machine. First configuration is an
administrator act (below).

**Supported shape:** Linux with systemd as PID 1 and polkit
with the JavaScript rules engine (polkit 0.106 or newer;
every currently supported Debian, Ubuntu, Fedora, and Rocky
Linux release in the CI matrix ships a much newer polkit).
Distributions with only the legacy `.pkla` format are
deliberately unsupported: a `.pkla` grant cannot check the
polkit verb and would silently widen the grant to every
verb. A non-systemd Linux install is out of scope; the
tarball does not pretend to support it. The hardened units
assume a systemd new enough for the directives they use
(the CI-tested releases — Debian 13, Ubuntu 24.04, current
Fedora, Rocky Linux 9 — are all well past that floor).

## Artefacts and contents

One package per format contains both binaries, both units,
the sysusers and tmpfiles fragments, the polkit rule,
examples, and documentation:

```text
sealrun_<version>_amd64.deb        sealrun-<version>-1.x86_64.rpm        sealrun-<version>-linux-amd64.tar.gz
sealrun_<version>_arm64.deb        sealrun-<version>-1.aarch64.rpm       sealrun-<version>-linux-arm64.tar.gz
SHA256SUMS                         (one file, every artefact)
```

Installed files are exactly (`packaging/linux/installed-files.txt`
is the pinned list CI asserts against):

| Path | Owner | Mode |
|---|---|---|
| `/usr/bin/sealrun` | `root:root` | 0755 |
| `/usr/bin/sealrun-helper` | `root:root` | 0755 |
| `/lib/systemd/system/sealrun.service` | `root:root` | 0644 |
| `/lib/systemd/system/sealrun-helper.service` | `root:root` | 0644 |
| `/usr/lib/sysusers.d/sealrun.conf` | `root:root` | 0644 |
| `/usr/lib/tmpfiles.d/sealrun.conf` | `root:root` | 0644 |
| `/usr/share/polkit-1/rules.d/50-sealrun-helper.rules` | `root:root` | 0644 |
| `/etc/sealrun/config.yaml.example`, `policy.yaml.example`, `operator-trust.json.example`, `update-trust.json.example`, `revocations-emergency.json.example` | `root:root` | 0644 |
| `/etc/sealrun-helper/allowlist.json.example`, `operator-trust.json.example`, `revocations-emergency.json.example` | `root:root` | 0644 |
| `/usr/share/doc/sealrun/LICENSE`, `linux-packaging.md` | `root:root` | 0644 |

Directories created by the maintainer scripts and tmpfiles:

| Path | Owner | Mode | Purpose |
|---|---|---|---|
| `/etc/sealrun/` | `root:sealrun` | 0750 | agent configuration |
| `/etc/sealrun/trust/` | `root:sealrun` | 0750 | pinned trust anchors |
| `/etc/sealrun-helper/` | `root:sealrun-helper` | 0750 | helper configuration |
| `/var/lib/sealrun/` | `sealrun:sealrun` | 0700 | identity, job/replay state, audit |
| `/var/lib/sealrun-helper/` | `sealrun-helper:sealrun-helper` | 0700 | replay/idempotency state, audit |
| `/var/lib/sealrun-helper-public/` | `sealrun-helper:sealrun` | 0750 | published helper audit-signing public key (agent-readable; phase 3) |
| `/run/sealrun-helper/` | `sealrun-helper:sealrun` | 0710 | helper IPC socket directory |
| `/run/sealrun-helper/helper.sock` | `sealrun-helper:sealrun` | 0660 | IPC socket (created by the running helper) |

Administrator-provisioned files (never shipped, never
written by maintainer scripts), all root-owned and never
writable by either service account:

| Path | Owner | Mode |
|---|---|---|
| `/etc/sealrun/config.yaml` | `root:sealrun` | 0640 |
| `/etc/sealrun/policy.yaml` | `root:sealrun` | 0640 |
| `/etc/sealrun/trust/*.json` | `root:sealrun` | 0640 |
| `/etc/sealrun/operator-trust.json` | `root:sealrun` | 0640 |
| `/etc/sealrun/update-trust.json` | `root:sealrun` | 0640 |
| `/etc/sealrun/revocations-emergency.json` | `root:sealrun` | 0640 |
| `/etc/sealrun-helper/allowlist.json` | `root:sealrun-helper` | 0640 |
| `/etc/sealrun-helper/operator-trust.json` | `root:sealrun-helper` | 0640 |
| `/etc/sealrun-helper/revocations-emergency.json` | `root:sealrun-helper` | 0640 |
| `/etc/sealrun-helper/revocations-operator.json` (helper mirror, administrator ceremony copy) | `root:sealrun-helper` | 0640 |
| `/var/lib/sealrun-helper/state.json` (seeded empty when absent) | `sealrun-helper:sealrun-helper` | 0600 |
| audit logs `/var/lib/sealrun/audit.log`, `/var/lib/sealrun-helper/audit.log` | respective service account | 0600 |
| `/var/lib/sealrun-helper-public/audit-public-key.pub` (published by the helper, canonical base64) | `sealrun-helper:sealrun` | 0640 |

Audit logs live **inside the state directories**, exactly
where the binaries write them (with the binaries' own
bounded rotation). There is no `/var/log/sealrun*` location
and no logrotate fragment: a second location would split
the trail, and external rotation of a self-rotated file
would corrupt that discipline.

The signed catalogue lives with agent state, not
configuration: `catalogue.json` is
`/var/lib/sealrun/catalogue.json` (agent-writable, so
catalogue sync's atomic temp-file-plus-rename works under
the unit's `ReadOnlyPaths=/etc/sealrun`; phase-3 amendment
J' moved it from the legacy `/etc/sealrun/catalogue.json`,
which the packaged unit previously made unwritable — the
same defect the Windows ACL pin fixed). One-time
migration: if the state catalogue is absent and a legacy
config catalogue exists, the agent copies its bytes
atomically into state at startup (temp file plus rename,
never overwriting an existing state catalogue, never
deleting the legacy file) and then verifies the copy
exactly like a synced catalogue — migration grants no
trust. Trust anchors stay in `/etc/sealrun/trust/`.

## Accounts

Two system accounts are created idempotently by
`systemd-sysusers` (`/usr/lib/sysusers.d/sealrun.conf`)
with dynamically allocated UIDs, no password, a
`/usr/sbin/nologin` shell, and home directories equal to
their state directories:

```text
u sealrun - "Sealrun agent" /var/lib/sealrun /usr/sbin/nologin
u sealrun-helper - "Sealrun helper" /var/lib/sealrun-helper /usr/sbin/nologin
g sealrun -
m sealrun-helper sealrun
```

The single cross-membership (`m sealrun-helper sealrun`)
exists for one purpose: an unprivileged owner may set a
file's group only to a group it belongs to, so membership
is what lets the helper create its socket with group
`sealrun` (0660) without running as root. It opens nothing
else: agent state sits under a 0700 directory, and the
helper never opens anything under `/etc/sealrun`. The agent
is never a member of `sealrun-helper`. If
`systemd-sysusers` is unavailable, maintainer scripts fall
back to equivalent idempotent account creation; that
fallback is the only hand-rolled account logic.

Accounts are never deleted by remove or purge. A leftover
system account is locked and shell-less; deleting a UID
that may own files elsewhere invites UID-reuse problems, so
removing the accounts is a deliberate separate administrator
act after purge.

## Installation

```sh
# Debian / Ubuntu
apt install ./sealrun_<version>_<arch>.deb
# Fedora / Rocky Linux
dnf install ./sealrun-<version>-1.<arch>.rpm
```

Fresh installation creates accounts and directories, seeds
the helper state (below), and **enables both units but does
not start them** unless the installation is already
provisioned (see *First configuration* for the exact gate).
The post-install message prints the next steps. Starting an
unconfigured agent or an unprovisioned helper would only
manufacture crash failures: both exit 3 by design until
provisioned.

Tarball: extract and follow the included `INSTALL.md`
manual steps (install the files, run the shipped sysusers
and tmpfiles fragments, seed the state file, enable the
units). There is no install script and nothing runs as root
on extraction. Manual installation reaches the same
asserted end state as the packages.

## First configuration

The order matters: the helper allowlist names the machine,
and the machine identity exists only after enrolment.

1. **Agent configuration.** Copy the examples and edit them:

   ```sh
   install -o root -g sealrun -m 0640 /etc/sealrun/config.yaml.example /etc/sealrun/config.yaml
   install -o root -g sealrun -m 0640 /etc/sealrun/policy.yaml.example /etc/sealrun/policy.yaml
   ```

   In `config.yaml`, set the real server URL and the
   `ca_fingerprint` provisioned out of band (see
   [`docs/configuration.md`](configuration.md)). The example
   in the package is a placeholder and must not be used
   as-is. The example policy is `read-only` with no
   sensitive operation allowed; keep it that way until
   step 4 is deliberately intended.

2. **Enrolment hand-off.** Enrolment is an administrator
   act performed with the agent binary as the `sealrun`
   account; packages never enrol. Stage the single-use
   enrolment token in a root-only 0600 file, feed it to
   the agent on stdin so no token copy lands in
   sealrun-readable storage, and delete the staged file
   afterwards:

   ```sh
   runuser -u sealrun -- /usr/bin/sealrun enrol --token-stdin < /run/secrets/sealrun-enrol-token
   rm /run/secrets/sealrun-enrol-token
   ```

   Full enrolment semantics are in
   [`docs/enrolment.md`](enrolment.md). This creates the
   machine identity under `/var/lib/sealrun/enrolment/`
   and yields the `machine_id` the helper allowlist needs
   (`sealrun identity show` run as `sealrun` prints it).

3. **Trust anchors.** Provision out of band, root-owned
   0640: the catalogue/job trust anchors under
   `/etc/sealrun/trust/` (formats in
   [`docs/catalogue-sync.md`](catalogue-sync.md)) and the
   operator anchors in **both** copies —
   `/etc/sealrun/operator-trust.json` (the agent's copy)
   and `/etc/sealrun-helper/operator-trust.json` (the
   helper's own copy). They are independent files: the
   helper never reads the agent's copy, and neither copy is
   ever synchronised by the agent, the helper, or the
   server. The shipped `operator-trust.json.example` files
   contain an all-zero placeholder public key that
   demonstrates the format only: copying an example
   verbatim provisions no real operator (no authorisation
   can ever verify against it); replace the content with
   the real administrator-provisioned anchors.

4. **Helper allowlist.** Create
   `/etc/sealrun-helper/allowlist.json` (root:sealrun-helper
   0640) from the example: set the real `machine_id`, keep
   `allowed_operations` to exactly what is intended (at
   most `restart_service`), and list the exact bare service
   names in `allowed_services` (no `.service` suffix, no
   wildcards). The example's empty `allowed_services`
   refuses every restart — the safe starting point. Format
   and semantics: [`docs/privileged-helper.md`](privileged-helper.md).

5. **Policy for sensitive operations (only if intended).**
   `service.restart` additionally needs the agent policy:
   `mode: operate`, `service.restart` in `allowed_commands`,
   and the exact service name in `sensitive_services`.
   All four walls (catalogue, policy, operator
   authorisation, helper allowlist) must hold; see
   [`docs/sensitive-commands.md`](sensitive-commands.md).
   Policy is reloaded by the agent per job batch; helper
   allowlist and anchor changes take effect on helper
   restart (`systemctl restart sealrun-helper`); agent
   configuration changes take effect on agent restart.

6. **Start.**

   ```sh
   systemctl start sealrun
   ```

   The agent unit `Requires=` the helper, so starting the
   agent starts the helper first. Read-only operation
   without the helper is not a supported installed
   configuration: a silently degraded sensitive path is
   worse than a visibly stopped agent. The agent exits 3
   with `config_missing` when unconfigured and systemd does
   not restart-loop it (`RestartPreventExitStatus=3`).

   **Windows diverges deliberately.** The Windows MSI
   registers the two services independently with no
   agent-to-helper dependency: read-only operation
   survives a dead helper and sensitive jobs fail closed
   with `helper_unavailable` (Q5), with the documented
   start sequence helper first, then agent. Linux pairs
   the services (`Requires=`); Windows leaves them
   independent. Both positions are pinned in their
   packaging documents (`docs/linux-packaging.md` here,
   `docs/windows-packaging.md` there); neither is a typo.

### The provisioned-start gate

Maintainer scripts start units on fresh install only when
all three files exist (presence only — scripts never parse
administrator files; validation is the binaries' fail-closed
startup job):

- `/etc/sealrun/config.yaml`
- `/etc/sealrun-helper/allowlist.json`
- `/etc/sealrun-helper/operator-trust.json`

Otherwise the units are enabled-not-started, and the helper
in particular exits 3 without creating a socket until its
allowlist and anchors exist.

### Helper state seeding

On install and upgrade, if `/var/lib/sealrun-helper/state.json`
is absent, maintainer scripts write exactly
`{"version":1,"replay_records":[],"idempotency_records":[]}`
plus a trailing newline, owner `sealrun-helper`, mode 0600,
atomically (temporary file in the same directory, rename).
If the file exists — valid, corrupt, or anything else — it
is preserved byte-for-byte: never overwritten, never
repaired. A corrupt state file makes the helper fail closed
at startup; recovering from it is a deliberate administrator
decision, never a maintainer-script repair.

## The polkit grant, stated plainly

The package installs exactly one polkit rule
(`/usr/share/polkit-1/rules.d/50-sealrun-helper.rules`,
root:root 0644 — the package-owned location, so an
administrator rule in `/etc/polkit-1/rules.d/` can still
override it deliberately and visibly):

```javascript
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        subject.user == "sealrun-helper" &&
        action.lookup("verb") == "restart") {
        return polkit.Result.YES;
    }
});
```

One action, one subject user, one verb: `restart`, and
nothing else. No `auth_admin` fallback, no grant for any
other user or verb, no `.pkla` companion, no generated
rules.

**The residual, honestly:** polkit cannot read the local
allowlist, so this grant is verb-level, not unit-level. A
fully compromised helper process (but not a compromised
configuration, which the helper cannot write) could restart
*any* unit — disruptive, and journal-visible — though it
still could not start, stop, mask, enable, or reconfigure
anything, and it holds no network access. The unit-level
decision remains where it belongs: the helper enforces its
own allowlist and independently re-verifies the operator
authorisation before any D-Bus call. Generating polkit
rules from policy, granting `root`, or giving the agent
service-control rights directly would each be worse and are
refused by design.

## systemd units and hardening

`sealrun.service` runs `/usr/bin/sealrun serve --config
/etc/sealrun/config.yaml` as `User=sealrun`, after
`network-online.target` and its required helper, restarting
on failure after 10s, never on exit 3.
`sealrun-helper.service` runs the bare
`/usr/bin/sealrun-helper` (the merged binary takes no
arguments; all paths are compiled defaults) as
`sealrun-helper` with supplementary group `sealrun`. The
helper is always-running, not socket-activated: socket
activation would hand it a systemd-created socket and
change the peer-authentication story the helper issue
pinned.

Both units carry the enumerated hardening set
(`NoNewPrivileges`, empty `CapabilityBoundingSet` and
`AmbientCapabilities`, `ProtectSystem=strict`,
`ProtectHome`, private tmp/devices, kernel and clock
protections, `ProtectProc=invisible` with `ProcSubset=pid`,
`RemoveIPC`, `LockPersonality`, `MemoryDenyWriteExecute`,
`RestrictRealtime`, `RestrictSUIDSGID`, `RestrictNamespaces`,
private keyring, `@system-service` syscall filter with
`EPERM` errors, `UMask=0077`), asserted by CI tests so it
cannot silently rot. Differences:

- Agent: `PrivateUsers=true`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`
  (outbound mTLS, DNS, helper socket; no raw sockets),
  writable only `/var/lib/sealrun`, read-only `/etc/sealrun`.
- Helper: `PrivateNetwork=true` and `IPAddressDeny=any`
  (it has no network purpose; the system bus and IPC are
  filesystem Unix sockets), `AF_UNIX` only, writable only
  its state directory and `/run/sealrun-helper`, read-only
  `/etc/sealrun-helper` — and **no path to `/etc/sealrun`
  at all**. `PrivateUsers` is deliberately absent on the
  helper: user-namespace remapping would change the UID
  polkit and D-Bus see, breaking the pinned grant. The unit
  file comments this and a test asserts the absence.
  Neither binary is setuid; neither unit gains a capability
  without a new decision and a new threat-model entry.

## Lifecycle semantics

| Operation | Behaviour |
|---|---|
| Fresh install | Accounts/directories created; helper state seeded only if absent; example files installed; units enabled; started only when provisioned (gate above), helper first |
| Upgrade | Configuration, policy, anchors, identity, state, replay stores, and audit logs preserved byte-for-byte; examples refreshed; units try-restarted only if they were running (helper first; stopped stays stopped); modes loosened above the pin restored, modes tightened below the pin preserved |
| Downgrade | Refused by the maintainer script with `downgrade refused: installed version <installed> is newer than <candidate>` and a non-zero exit; the installed version is untouched. State and replay formats only move forward; a silent downgrade could resurrect spent authorisations |
| Remove (deb) / erase (rpm) | Units stopped and disabled; binaries, units, fragments, polkit rule, examples removed; `/etc/sealrun`, `/etc/sealrun-helper`, both state directories (identity, state, audit), and both accounts preserved. Reinstalling resumes the same machine identity — remove is not decommissioning |
| Purge (deb only) | Everything remove does, plus deletion of `/etc/sealrun`, `/etc/sealrun-helper`, `/var/lib/sealrun`, `/var/lib/sealrun-helper`, `/var/lib/sealrun-helper-public` — identity, replay stores, and audit history included. **Purge destroys the machine identity and the audit trail; a purged machine must re-enrol as a new machine.** Accounts remain |
| RPM purge equivalent | RPM has no purge. After `dnf remove sealrun`, deleting the same five paths by hand is the documented manual equivalent, with the same warning |

Maintainer scripts are small, idempotent, shellcheck-clean
root shell: they invoke sysusers and tmpfiles, ensure the
pinned directories (non-recursively, never over administrator
file contents), seed the state file only when absent,
`daemon-reload`, and apply the enable/start policy above.
They never enrol, never generate keys, never write or edit
real configuration/policy/trust files, never delete state
outside purge, never use the network, and never prompt. A
failed sysusers or tmpfiles invocation fails the install
loudly rather than proceeding with wrong ownership.
Symlinked configuration is not followed beyond what the
distribution tools do by default.

Note on modes: `systemd-tmpfiles --create` resets modes of
existing directories it manages. To honour "tightened is
preserved", the maintainer scripts snapshot pre-upgrade
modes (in `%pre` on RPM, where payload application would
otherwise reset them first; in postinst on deb, where dpkg
leaves existing directory modes alone) and restore exactly
the modes that were strictly tighter than the pin.

## Proof status (honest limits)

CI builds all artefacts for amd64 and arm64 plus
`SHA256SUMS`, asserts exact package contents (no key,
token, anchor, catalogue, or setuid/setgid file), runs
unit-file and maintainer-script assertions, and smoke-tests
install/upgrade/remove/purge plus the fail-closed and
permission-separation scenarios in Debian, Ubuntu, Fedora,
and Rocky Linux containers with the real accounts. Container
CI is not a booted systemd system and does not claim proof
for: units starting under PID 1 with the full hardening set
applied, the helper under `PrivateNetwork=true` reaching
the system bus, polkit live-granting `restart` and denying
other verbs for the helper account, and a real allowlisted
service restarted end to end through the installed packages.
Those need a booted system and are deferred to the phase-3
production security tests; until then this packaging work
lands with a `Refs` relationship to its issue, not a closure
claim.
