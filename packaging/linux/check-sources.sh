#!/bin/sh
# Static packaging source assertions (run by CI before any
# package build). Verifies the pinned unit hardening (the
# agent, helper, and signed-update rollback units), the
# exact polkit grant, the sysusers fragment, the example
# anchor copies, and maintainer-script hygiene (shellcheck,
# no network tools, no prompts, no recursive chmod/chown,
# no deletion outside the deb purge block, no key
# generation, no configuration writes).
#
# Set REQUIRE_SHELLCHECK=1 to fail when shellcheck is absent
# (CI does); otherwise shellcheck checks are skipped with a
# notice when the tool is unavailable.
set -eu

SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" >/dev/null && pwd)
SRC_ROOT=$(cd -- "$SCRIPT_DIR/../.." >/dev/null && pwd)
PKG=$SRC_ROOT/packaging/linux

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT INT TERM

fail() {
    echo "check-sources: FAIL: $*" >&2
    exit 1
}

assert_line() {
    # $1 file, $2 exact line
    if ! grep -qxF "$2" "$1"; then
        fail "$1 missing exact line: $2"
    fi
}

assert_both_units() {
    assert_line "$PKG/systemd/sealrun.service" "$1"
    assert_line "$PKG/systemd/sealrun-helper.service" "$1"
}

for f in \
    "$PKG/systemd/sealrun.service" \
    "$PKG/systemd/sealrun-helper.service" \
    "$PKG/systemd/sealrun-update-rollback.service" \
    "$PKG/sysusers.d/sealrun.conf" \
    "$PKG/tmpfiles.d/sealrun.conf" \
    "$PKG/polkit/50-sealrun-helper.rules" \
    "$PKG/examples/config.yaml.example" \
    "$PKG/examples/policy.yaml.example" \
    "$PKG/examples/operator-trust.json.example" \
    "$PKG/examples/update-trust.json.example" \
    "$PKG/examples/helper/allowlist.json.example" \
    "$PKG/examples/helper/operator-trust.json.example" \
    "$PKG/examples/helper/update-trust.json.example" \
    "$PKG/examples/helper/revocations-update.json.example" \
    "$PKG/deb/control.in" \
    "$PKG/deb/preinst" \
    "$PKG/deb/postinst" \
    "$PKG/deb/prerm" \
    "$PKG/deb/postrm" \
    "$PKG/rpm/sealrun.spec" \
    "$PKG/INSTALL.md" \
    "$PKG/installed-files.txt" \
    "$PKG/build-packages.sh" \
    "$SRC_ROOT/docs/linux-packaging.md" \
    "$SRC_ROOT/LICENSE"
do
    [ -f "$f" ] || fail "missing packaging source: $f"
done

AGENT=$PKG/systemd/sealrun.service
HELPER=$PKG/systemd/sealrun-helper.service
ROLLBACK=$PKG/systemd/sealrun-update-rollback.service

# Exact ExecStart lines, exactly once each (amendment C for
# the helper: the bare binary, no invented flags; amendment
# B: both run through the current build symlink).
[ "$(grep -c '^ExecStart=/usr/lib/sealrun/current/sealrun serve --config /etc/sealrun/config.yaml$' "$AGENT")" = "1" ] ||
    fail "agent ExecStart line mismatch"
[ "$(grep -c '^ExecStart=/usr/lib/sealrun/current/sealrun-helper$' "$HELPER")" = "1" ] ||
    fail "helper ExecStart line mismatch"
[ "$(grep -c '^ExecStart=/usr/lib/sealrun/prev/sealrun-helper update-rollback$' "$ROLLBACK")" = "1" ] ||
    fail "rollback ExecStart line mismatch"

# Both long-running units carry the pinned start-limit and
# signed-update rollback trigger (amendments B/D).
for line in \
    'StartLimitIntervalSec=300' \
    'StartLimitBurst=3' \
    'OnFailure=sealrun-update-rollback.service'
do
    assert_both_units "$line"
done

for line in \
    'After=network-online.target sealrun-helper.service' \
    'Wants=network-online.target' \
    'Requires=sealrun-helper.service' \
    'Type=simple' \
    'User=sealrun' \
    'Group=sealrun' \
    'Restart=on-failure' \
    'RestartSec=10s' \
    'RestartPreventExitStatus=3' \
    'UMask=0077' \
    'StateDirectory=sealrun' \
    'StateDirectoryMode=0700' \
    'PrivateUsers=true' \
    'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK' \
    'ReadWritePaths=/var/lib/sealrun /var/lib/sealrun-update' \
    'ReadOnlyPaths=/etc/sealrun'
do
    assert_line "$AGENT" "$line"
done

for line in \
    'Before=sealrun.service' \
    'Type=simple' \
    'User=sealrun-helper' \
    'Group=sealrun-helper' \
    'SupplementaryGroups=sealrun' \
    'Restart=on-failure' \
    'RestartSec=5s' \
    'UMask=0077' \
    'RuntimeDirectory=sealrun-helper' \
    'RuntimeDirectoryMode=0710' \
    'StateDirectory=sealrun-helper' \
    'StateDirectoryMode=0700' \
    'PrivateNetwork=true' \
    'IPAddressDeny=any' \
    'RestrictAddressFamilies=AF_UNIX' \
    'ReadWritePaths=/var/lib/sealrun-helper /var/lib/sealrun-helper-public /run/sealrun-helper /usr/lib/sealrun /var/lib/sealrun-update' \
    'ReadOnlyPaths=/etc/sealrun-helper'
do
    assert_line "$HELPER" "$line"
done

# The rollback unit is a oneshot pinned to the prev helper
# binary, hardened like the helper unit, and gated on the
# prev helper existing (no prev, no rollback attempt).
for line in \
    'Type=oneshot' \
    'User=sealrun-helper' \
    'Group=sealrun-helper' \
    'SupplementaryGroups=sealrun' \
    'TimeoutStartSec=3900' \
    'UMask=0077' \
    'ConditionPathExists=/usr/lib/sealrun/prev/sealrun-helper' \
    'PrivateNetwork=true' \
    'IPAddressDeny=any' \
    'RestrictAddressFamilies=AF_UNIX' \
    'ReadWritePaths=/var/lib/sealrun-helper /var/lib/sealrun-helper-public /run/sealrun-helper /usr/lib/sealrun /var/lib/sealrun-update' \
    'ReadOnlyPaths=/etc/sealrun-helper'
do
    assert_line "$ROLLBACK" "$line"
done

# PrivateUsers must stay absent on the helper (polkit and
# D-Bus must see the real sealrun-helper UID), and on the
# rollback unit, which runs the same helper binary.
if grep -q '^PrivateUsers=' "$HELPER"; then
    fail "helper unit must not set PrivateUsers"
fi
if grep -q '^PrivateUsers=' "$ROLLBACK"; then
    fail "rollback unit must not set PrivateUsers"
fi
if grep -q '^RestartPreventExitStatus=' "$HELPER"; then
    fail "helper unit must not set RestartPreventExitStatus"
fi
for line in \
    'NoNewPrivileges=true' \
    'CapabilityBoundingSet=' \
    'AmbientCapabilities=' \
    'ProtectSystem=strict' \
    'ProtectHome=true' \
    'PrivateTmp=true' \
    'PrivateDevices=true' \
    'ProtectKernelTunables=true' \
    'ProtectKernelModules=true' \
    'ProtectKernelLogs=true' \
    'ProtectControlGroups=true' \
    'ProtectClock=true' \
    'ProtectHostname=true' \
    'ProtectProc=invisible' \
    'ProcSubset=pid' \
    'RemoveIPC=true' \
    'LockPersonality=true' \
    'MemoryDenyWriteExecute=true' \
    'RestrictRealtime=true' \
    'RestrictSUIDSGID=true' \
    'RestrictNamespaces=true' \
    'KeyringMode=private' \
    'SystemCallArchitectures=native' \
    'SystemCallFilter=@system-service' \
    'SystemCallErrorNumber=EPERM'
do
    assert_both_units "$line"
    assert_line "$ROLLBACK" "$line"
done

# No capability anywhere in any unit.
if grep -qE '^(AmbientCapabilities|CapabilityBoundingSet)=\+' "$AGENT" "$HELPER" "$ROLLBACK"; then
    fail "units must not grant capabilities"
fi

# Polkit rule: byte-exact pinned grant (manage-units verbs
# start/stop/restart plus logind reboot plus the PackageKit
# update-packages action only, one subject user, nothing
# else; issues #70/#72).
cat > "$WORKDIR/polkit-expected" <<'EOF'
// /usr/share/polkit-1/rules.d/50-sealrun-helper.rules
polkit.addRule(function(action, subject) {
    if (subject.user != "sealrun-helper") {
        return;
    }
    if (action.id == "org.freedesktop.systemd1.manage-units") {
        var verb = action.lookup("verb");
        if (verb == "start" || verb == "stop" || verb == "restart") {
            return polkit.Result.YES;
        }
    }
    if (action.id == "org.freedesktop.login1.reboot") {
        return polkit.Result.YES;
    }
    if (action.id == "org.freedesktop.packagekit.update-packages") {
        return polkit.Result.YES;
    }
});
EOF
cmp "$WORKDIR/polkit-expected" "$PKG/polkit/50-sealrun-helper.rules" ||
    fail "polkit rule content differs from the pinned grant"

# Sysusers fragment: exactly the four pinned non-comment lines.
cat > "$WORKDIR/sysusers-expected" <<'EOF'
u sealrun - "Sealrun agent" /var/lib/sealrun /usr/sbin/nologin
u sealrun-helper - "Sealrun helper" /var/lib/sealrun-helper /usr/sbin/nologin
g sealrun -
m sealrun-helper sealrun
EOF
grep -v '^#' "$PKG/sysusers.d/sealrun.conf" | grep -v '^$' > "$WORKDIR/sysusers-actual"
cmp "$WORKDIR/sysusers-expected" "$WORKDIR/sysusers-actual" ||
    fail "sysusers fragment differs from the pinned lines"

for line in \
    'd /etc/sealrun 0750 root sealrun -' \
    'd /etc/sealrun/trust 0750 root sealrun -' \
    'd /etc/sealrun-helper 0750 root sealrun-helper -' \
    'd /var/lib/sealrun 0700 sealrun sealrun -' \
    'd /var/lib/sealrun-helper 0700 sealrun-helper sealrun-helper -' \
    'd /var/lib/sealrun-helper-public 0750 sealrun-helper sealrun -' \
    'd /run/sealrun-helper 0710 sealrun-helper sealrun -' \
    'd /usr/lib/sealrun 0750 sealrun-helper sealrun -' \
    'd /var/lib/sealrun-update 0770 sealrun sealrun-helper -'
do
    assert_line "$PKG/tmpfiles.d/sealrun.conf" "$line"
done

# The two operator-anchor example copies are byte-identical;
# no /var/log layout and no logrotate fragment anywhere.
cmp "$PKG/examples/operator-trust.json.example" \
    "$PKG/examples/helper/operator-trust.json.example" ||
    fail "operator-trust examples differ between agent and helper copies"
cmp "$PKG/examples/update-trust.json.example" \
    "$PKG/examples/helper/update-trust.json.example" ||
    fail "update-trust examples differ between agent and helper copies"
if grep -Rqs '/var/log/seal''run' "$PKG"; then
    fail "a split /var/log layout for sealrun must not appear in packaging sources"
fi
if grep -q 'logrotate' "$PKG/systemd/sealrun.service" "$PKG/systemd/sealrun-helper.service" "$ROLLBACK"; then
    fail "logrotate must not appear in the units"
fi

# Extract RPM scriptlets for shellcheck and hygiene checks.
# Macros are scrubbed so the result is plain shell.
extract_scriptlet() {
    # $1 section name (pre, post, preun, postun), $2 output file
    awk -v sec="%$1" '
        BEGIN { inside = 0 }
        $0 == sec { inside = 1; next }
        inside && /^%[a-z]/ { inside = 0 }
        inside { print }
    ' "$PKG/rpm/sealrun.spec" | sed \
        -e 's/%%{/SEALRUNMACRO_/g' \
        -e 's/%{[A-Za-z0-9_]*}//g' \
        -e 's/SEALRUNMACRO_/%{/g' > "$2"
    [ -s "$2" ] || fail "empty extracted scriptlet: $1"
}
for section in pre post preun postun; do
    extract_scriptlet "$section" "$WORKDIR/rpm-$section.sh"
done

# The %pre sysusers heredoc must mirror the shipped fragment.
grep -E '^(u|g|m) ' "$WORKDIR/rpm-pre.sh" > "$WORKDIR/rpm-pre-sysusers"
cmp "$WORKDIR/sysusers-expected" "$WORKDIR/rpm-pre-sysusers" ||
    fail "RPM %pre sysusers lines differ from the shipped fragment"

set -- "$PKG/deb/preinst" "$PKG/deb/postinst" "$PKG/deb/prerm" "$PKG/deb/postrm" "$WORKDIR/rpm-pre.sh" "$WORKDIR/rpm-post.sh" "$WORKDIR/rpm-preun.sh" "$WORKDIR/rpm-postun.sh"

# No network tools, no installers, no key generation.
if grep -wqE 'curl|wget|apt|apt-get|dnf|yum|microdnf|nc|ncat|socat|openssl|ssh|scp|telnet|ftp|ssh-keygen' "$@"; then
    fail "maintainer scripts contain a network or key-generation tool"
fi
# No interactive prompts.
if grep -qE '(^|[;|&])[[:space:]]*read([[:space:]]|$)' "$@"; then
    fail "maintainer scripts contain a prompt-style read"
fi
# No recursive permission changes anywhere.
if grep -qE '(chmod|chown|rm)[[:space:]]+-[A-Za-z]*R' "$@"; then
    fail "maintainer scripts contain a recursive chmod/chown/rm"
fi
# No shell execution helpers beyond the account tools.
if grep -qE '(^|[;|&])[[:space:]]*(sh|bash)[[:space:]]+-c' "$@"; then
    fail "maintainer scripts contain a nested shell invocation"
fi
# Deletion only in the deb purge block, exactly the pinned set.
for f in "$PKG/deb/preinst" "$PKG/deb/postinst" "$PKG/deb/prerm" \
    "$WORKDIR/rpm-pre.sh" "$WORKDIR/rpm-post.sh" \
    "$WORKDIR/rpm-preun.sh" "$WORKDIR/rpm-postun.sh"; do
    if grep -qw 'rm' "$f"; then
        fail "rm outside deb purge found in: $f"
    fi
done
[ "$(grep -c 'rm -rf' "$PKG/deb/postrm")" = "5" ] ||
    fail "deb postrm must contain exactly the five pinned purge deletions"
for p in /etc/sealrun /etc/sealrun-helper /var/lib/sealrun /var/lib/sealrun-helper /var/lib/sealrun-helper-public; do
    if ! grep -qxF "        rm -rf $p" "$PKG/deb/postrm"; then
        fail "deb postrm purge line missing: rm -rf $p"
    fi
done
# No account deletion anywhere.
if grep -qE '(userdel|groupdel|deluser|delgroup)' "$@"; then
    fail "maintainer scripts must never delete accounts"
fi
# Every hand-rolled account creation (the documented
# fallback only) is a system, no-home, nologin creation.
for f in "$@"; do
    _n_all=$(grep -c 'useradd' "$f" || true)
    _n_ok=$(grep -c 'useradd.*--system.*--gid.*--home-dir.*--no-create-home.*--shell' "$f" || true)
    [ "$_n_all" = "$_n_ok" ] || fail "nonconforming useradd line in: $f"
done
# The fallback helper is only ever invoked with a nologin shell.
for f in "$PKG/deb/postinst" "$WORKDIR/rpm-post.sh"; do
    _n_nologin=$(grep -c 'ensure_user .* /usr/sbin/nologin ' "$f" || true)
    [ "$_n_nologin" = "2" ] || fail "ensure_user must be called with /usr/sbin/nologin twice in: $f"
done
# No edits of real configuration, policy, or trust files:
# no in-place editor, no redirection into the pinned paths.
if grep -qE '(sed[[:space:]]+-i|>[[:space:]]*/etc/sealrun/(config|policy|operator-trust|update-trust)|>[[:space:]]*/etc/sealrun-helper/(allowlist|operator-trust))' "$@"; then
    fail "maintainer scripts must not write configuration, policy, or trust files"
fi
# Helper state seeding: exact bytes, only when absent.
for f in "$PKG/deb/postinst" "$WORKDIR/rpm-post.sh"; do
    if ! grep -qF '{"version":1,"replay_records":[],"idempotency_records":[]}' "$f"; then
        fail "state seeding exact bytes missing in: $f"
    fi
    if ! grep -qF "printf '%s\\n'" "$f"; then
        fail "state seeding printf missing in: $f"
    fi
    if ! grep -qF "[ ! -e \"\$_state\" ]" "$f"; then
        fail "state seeding absent-guard missing in: $f"
    fi
done

# The installed-files list pins the versioned tree (with
# the @BUILD@ placeholder check-artefacts.sh substitutes),
# the shipped symlinks, the rollback unit, and the helper
# update examples. prev is never shipped.
for line in \
    'usr/lib/sealrun/build-@BUILD@/sealrun' \
    'usr/lib/sealrun/build-@BUILD@/sealrun-helper' \
    'usr/lib/sealrun/build-@BUILD@/manifest.json' \
    'usr/lib/sealrun/current' \
    'usr/bin/sealrun' \
    'usr/bin/sealrun-helper' \
    'lib/systemd/system/sealrun-update-rollback.service' \
    'etc/sealrun-helper/update-trust.json.example' \
    'etc/sealrun-helper/revocations-update.json.example'
do
    assert_line "$PKG/installed-files.txt" "$line"
done
if grep -q 'sealrun/prev' "$PKG/installed-files.txt"; then
    fail "installed-files.txt must not ship the prev symlink"
fi

if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -s sh \
        "$PKG/deb/preinst" "$PKG/deb/postinst" "$PKG/deb/prerm" "$PKG/deb/postrm" \
        "$PKG/build-packages.sh" "$PKG/check-sources.sh" "$PKG/check-artefacts.sh" \
        "$PKG/smoke/smoke.sh" \
        "$WORKDIR/rpm-pre.sh" "$WORKDIR/rpm-post.sh" \
        "$WORKDIR/rpm-preun.sh" "$WORKDIR/rpm-postun.sh"
    echo "check-sources: shellcheck clean"
else
    if [ "${REQUIRE_SHELLCHECK:-0}" = "1" ]; then
        fail "shellcheck required but not found"
    fi
    echo "check-sources: shellcheck not found, skipping shellcheck (local only)"
fi

echo "check-sources: all assertions passed"
