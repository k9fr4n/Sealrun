# Sealrun tarball manual installation (Linux, systemd)

This tarball mirrors the packaged installation layout under a
single top directory. It contains no install script: the
steps below are the whole installation, performed by an
administrator. They require systemd (including
`systemd-sysusers` and `systemd-tmpfiles`), polkit with the
JavaScript rules engine, and root. A non-systemd Linux
install is not supported.

1. Install the sysusers and tmpfiles fragments and create
   the accounts (they must exist before the versioned tree
   below is installed with its pinned owners):

   ```sh
   install -D -m 0644 usr/lib/sysusers.d/sealrun.conf /usr/lib/sysusers.d/sealrun.conf
   install -D -m 0644 usr/lib/tmpfiles.d/sealrun.conf /usr/lib/tmpfiles.d/sealrun.conf
   systemd-sysusers /usr/lib/sysusers.d/sealrun.conf
   ```

2. Install the versioned binary tree, the units, the polkit
   rule, and the examples. The binaries ship in
   `/usr/lib/sealrun/build-<build_number>/`; `current` points
   at the packaged build, and `/usr/bin` holds symlinks
   through `current`. The `prev` symlink is not shipped and
   must not be created by hand: the first signed update
   creates it.

   ```sh
   builddir=$(basename -- usr/lib/sealrun/build-*)
   install -d -o sealrun-helper -g sealrun -m 0750 /usr/lib/sealrun "/usr/lib/sealrun/$builddir"
   install -o sealrun-helper -g sealrun -m 0750 "usr/lib/sealrun/$builddir/sealrun" "/usr/lib/sealrun/$builddir/sealrun"
   install -o sealrun-helper -g sealrun-helper -m 0700 "usr/lib/sealrun/$builddir/sealrun-helper" "/usr/lib/sealrun/$builddir/sealrun-helper"
   install -o sealrun-helper -g sealrun -m 0640 "usr/lib/sealrun/$builddir/manifest.json" "/usr/lib/sealrun/$builddir/manifest.json"
   ln -sfn "$builddir" /usr/lib/sealrun/current
   ln -sfn ../lib/sealrun/current/sealrun /usr/bin/sealrun
   ln -sfn ../lib/sealrun/current/sealrun-helper /usr/bin/sealrun-helper
   install -D -m 0644 lib/systemd/system/sealrun.service /lib/systemd/system/sealrun.service
   install -D -m 0644 lib/systemd/system/sealrun-helper.service /lib/systemd/system/sealrun-helper.service
   install -D -m 0644 lib/systemd/system/sealrun-update-rollback.service /lib/systemd/system/sealrun-update-rollback.service
   install -D -m 0644 usr/share/polkit-1/rules.d/50-sealrun-helper.rules /usr/share/polkit-1/rules.d/50-sealrun-helper.rules
   install -D -m 0644 etc/sealrun/config.yaml.example /etc/sealrun/config.yaml.example
   install -D -m 0644 etc/sealrun/policy.yaml.example /etc/sealrun/policy.yaml.example
   install -D -m 0644 etc/sealrun/operator-trust.json.example /etc/sealrun/operator-trust.json.example
   install -D -m 0644 etc/sealrun/update-trust.json.example /etc/sealrun/update-trust.json.example
   install -D -m 0644 etc/sealrun/revocations-emergency.json.example /etc/sealrun/revocations-emergency.json.example
   install -D -m 0644 etc/sealrun-helper/allowlist.json.example /etc/sealrun-helper/allowlist.json.example
   install -D -m 0644 etc/sealrun-helper/operator-trust.json.example /etc/sealrun-helper/operator-trust.json.example
   install -D -m 0644 etc/sealrun-helper/revocations-emergency.json.example /etc/sealrun-helper/revocations-emergency.json.example
   install -D -m 0644 etc/sealrun-helper/update-trust.json.example /etc/sealrun-helper/update-trust.json.example
   install -D -m 0644 etc/sealrun-helper/revocations-update.json.example /etc/sealrun-helper/revocations-update.json.example
   install -D -m 0644 usr/share/doc/sealrun/LICENSE /usr/share/doc/sealrun/LICENSE
   install -D -m 0644 usr/share/doc/sealrun/linux-packaging.md /usr/share/doc/sealrun/linux-packaging.md
   ```

3. Create the pinned directories (including
   `/usr/lib/sealrun` and the signed-update handoff
   directory `/var/lib/sealrun-update`):

   ```sh
   systemd-tmpfiles --create /usr/lib/tmpfiles.d/sealrun.conf
   ```

4. Seed the helper state file only when absent (an existing
   file is preserved byte-for-byte and never repaired):

   ```sh
   if [ ! -e /var/lib/sealrun-helper/state.json ]; then
     tmp=$(mktemp /var/lib/sealrun-helper/.state.json.tmp.XXXXXX)
     printf '%s\n' '{"version":1,"replay_records":[],"idempotency_records":[]}' > "$tmp"
     chown sealrun-helper:sealrun-helper "$tmp"
     chmod 0600 "$tmp"
     mv "$tmp" /var/lib/sealrun-helper/state.json
   fi
   ```

5. Enable the units. Do not start them until Sealrun is
   provisioned (step 6): an unconfigured agent exits 3 and
   an unprovisioned helper exits 3 without a socket, by
   design. The rollback unit is not enabled: it runs only
   when a long-running unit fails and a `prev` build exists.

   ```sh
   systemctl daemon-reload
   systemctl enable sealrun-helper.service sealrun.service
   ```

6. Provision, by hand out of band: create
   `/etc/sealrun/config.yaml` and `/etc/sealrun/policy.yaml`
   (root:sealrun, 0640), the trust anchors under
   `/etc/sealrun/trust/`, `/etc/sealrun/operator-trust.json`
   and `/etc/sealrun/update-trust.json`
   (root:sealrun, 0640), and the helper's own
   `/etc/sealrun-helper/allowlist.json`,
   `/etc/sealrun-helper/operator-trust.json`,
   `/etc/sealrun-helper/update-trust.json`, and
   `/etc/sealrun-helper/revocations-update.json`
   (root:sealrun-helper, 0640), then:

   ```sh
   systemctl start sealrun
   ```

Full lifecycle semantics (upgrade, removal, purge-equivalent
manual deletion), first configuration, and enrolment
hand-off are documented in
`/usr/share/doc/sealrun/linux-packaging.md`.
