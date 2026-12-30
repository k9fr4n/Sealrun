#!/bin/sh
# Sealrun Linux packaging smoke test (runs inside a
# distribution container; there is no PID 1 systemd here and
# the script never pretends otherwise).
#
# Usage: smoke.sh <deb|rpm|tarball> <amd64|arm64>
#
# Artefacts are read from $ARTIFACTS_DIR (primary version)
# and $ARTIFACTS_OLD_DIR (older version for the upgrade and
# downgrade-refusal simulations), mounted read-only by CI.
# PRIMARY_VERSION and OLD_VERSION name the artefact
# versions. The deb/rpm flow installs the old package fresh,
# provisions by hand, runs the helper under its real account,
# upgrades, proves preservation, refuses a downgrade, then
# removes (and purges on deb). The tarball flow follows
# INSTALL.md manual steps in a fresh container.
set -eu

FAMILY=${1:?usage: smoke.sh <deb|rpm|tarball> <arch>}
ARCH=${2:?usage: smoke.sh <deb|rpm|tarball> <arch>}
ARTIFACTS_DIR=${ARTIFACTS_DIR:-/artifacts}
ARTIFACTS_OLD_DIR=${ARTIFACTS_OLD_DIR:-/artifacts-old}
PRIMARY_VERSION=${PRIMARY_VERSION:?PRIMARY_VERSION must be set}
OLD_VERSION=${OLD_VERSION:-0.0.9}

case "$ARCH" in
    amd64)
        RPMARCH=x86_64
        ;;
    arm64)
        RPMARCH=aarch64
        ;;
    *)
        echo "smoke: unsupported arch: $ARCH" >&2
        exit 1
        ;;
esac

fail() {
    echo "SMOKE FAIL: $*" >&2
    exit 1
}

note() {
    echo "SMOKE: $*"
}

# Print a mode without a leading zero (0750 -> 750).
norm_mode() {
    case "$1" in
        0*) printf '%s' "$(printf '%s' "$1" | cut -c 2-)" ;;
        *) printf '%s' "$1" ;;
    esac
}

assert_stat() {
    # $1 path, $2 expected mode (e.g. 750), $3 owner, $4 group
    _path=$1
    [ -e "$_path" ] || fail "missing path: $_path"
    _mode=$(stat -c %a "$_path")
    _owner=$(stat -c %U "$_path")
    _group=$(stat -c %G "$_path")
    [ "$_mode" = "$2" ] || fail "$_path mode is $_mode, want $2"
    [ "$_owner" = "$3" ] || fail "$_path owner is $_owner, want $3"
    [ "$_group" = "$4" ] || fail "$_path group is $_group, want $4"
    note "ok: $_path $_mode $_owner:$_group"
}

assert_absent() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        fail "path should be absent: $1"
    fi
    note "ok: absent: $1"
}

assert_present() {
    [ -e "$1" ] || fail "missing path: $1"
    note "ok: present: $1"
}

sha_of() {
    sha256sum "$1" | awk '{ print $1 }'
}

record_hash() {
    # $1 hashes file, $2 path
    sha256sum "$2" >> "$1"
}

assert_hashes() {
    # $1 hashes file (lines: "<sha>  <path>")
    while IFS= read -r _line; do
        _want=$(printf '%s' "$_line" | awk '{ print $1 }')
        _path=$(printf '%s' "$_line" | awk '{ print $2 }')
        [ -f "$_path" ] || fail "preserved file missing after upgrade: $_path"
        _got=$(sha_of "$_path")
        [ "$_got" = "$_want" ] || fail "file changed across upgrade: $_path"
    done < "$1"
    note "ok: all recorded hashes preserved"
}

assert_denied() {
    # $1 user, $2 label, $3 shell command run as that user
    if runuser -u "$1" -- /bin/sh -c "$3" >/dev/null 2>&1; then
        fail "expected permission denied ($2) for user $1"
    fi
    note "ok: denied as expected: $2"
}

assert_allowed() {
    # $1 user, $2 label, $3 shell command run as that user
    if ! runuser -u "$1" -- /bin/sh -c "$3" >/dev/null 2>&1; then
        fail "expected permission allowed ($2) for user $1"
    fi
    note "ok: allowed as expected: $2"
}

version_build() {
    # $1 MAJOR.MINOR.PATCH version -> amendment-A build number
    _v=$1
    _major=${_v%%.*}
    _rest=${_v#*.}
    _minor=${_rest%%.*}
    _patch=${_rest##*.}
    printf '%s' $((_major * 1000000 + _minor * 1000 + _patch))
}

assert_link() {
    # $1 path, $2 expected symlink target
    [ -L "$1" ] || fail "expected symlink: $1"
    _target=$(readlink "$1")
    [ "$_target" = "$2" ] || fail "symlink $1 -> $_target, want $2"
    note "ok: symlink $1 -> $2"
}

assert_unit_line() {
    # $1 unit path, $2 exact line
    grep -qxF "$2" "$1" || fail "$1 missing exact line: $2"
    note "ok: unit line in $1: $2"
}

setup_tools_deb() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null 2>&1
    apt-get install -y -qq systemd polkitd socat util-linux procps diffutils >/dev/null 2>&1 ||
        fail "setup: apt install of smoke prerequisites failed"
}

setup_tools_rpm() {
    dnf install -y -q systemd polkit socat util-linux procps-ng diffutils >/dev/null 2>&1 ||
        dnf install -y systemd polkit socat util-linux procps-ng diffutils ||
        fail "setup: dnf install of smoke prerequisites failed"
}

install_old() {
    # $1 log file
    case "$FAMILY" in
        deb)
            dpkg -i "$ARTIFACTS_OLD_DIR/sealrun_${OLD_VERSION}_${ARCH}.deb" > "$1" 2>&1 ||
                { cat "$1"; fail "fresh deb install failed"; }
            ;;
        rpm)
            rpm -i --nosignature "$ARTIFACTS_OLD_DIR/sealrun-$OLD_VERSION-1.$RPMARCH.rpm" > "$1" 2>&1 ||
                { cat "$1"; fail "fresh rpm install failed"; }
            ;;
    esac
}

install_new() {
    # $1 log file
    case "$FAMILY" in
        deb)
            dpkg -i "$ARTIFACTS_DIR/sealrun_${PRIMARY_VERSION}_${ARCH}.deb" > "$1" 2>&1 ||
                { cat "$1"; fail "deb upgrade/reinstall failed"; }
            ;;
        rpm)
            rpm -U --nosignature "$ARTIFACTS_DIR/sealrun-$PRIMARY_VERSION-1.$RPMARCH.rpm" > "$1" 2>&1 ||
                { cat "$1"; fail "rpm upgrade/reinstall failed"; }
            ;;
    esac
}

try_downgrade() {
    # $1 log file; must fail with the pinned refusal message
    case "$FAMILY" in
        deb)
            if dpkg -i "$ARTIFACTS_OLD_DIR/sealrun_${OLD_VERSION}_${ARCH}.deb" > "$1" 2>&1; then
                cat "$1"
                fail "downgrade was not refused (deb)"
            fi
            ;;
        rpm)
            # --oldpackage lets the transaction reach the %pre
            # scriptlet, whose version check is the pinned
            # refusal (plain rpm -U refuses earlier itself).
            if rpm -U --nosignature --oldpackage "$ARTIFACTS_OLD_DIR/sealrun-$OLD_VERSION-1.$RPMARCH.rpm" > "$1" 2>&1; then
                cat "$1"
                fail "downgrade was not refused (rpm)"
            fi
            ;;
    esac
    grep -qi 'downgrade refused' "$1" || { cat "$1"; fail "downgrade refusal message missing"; }
    note "ok: downgrade refused with pinned message"
}

installed_version() {
    case "$FAMILY" in
        deb)
            dpkg-query -W -f='${Version}' sealrun
            ;;
        rpm)
            rpm -q --queryformat '%{VERSION}' sealrun
            ;;
    esac
}

remove_pkg() {
    case "$FAMILY" in
        deb)
            dpkg -r sealrun >/dev/null 2>&1 || fail "deb remove failed"
            ;;
        rpm)
            rpm -e sealrun >/dev/null 2>&1 || fail "rpm erase failed"
            ;;
    esac
}

assert_users() {
    _shell_agent=$(getent passwd sealrun | cut -d: -f7)
    _shell_helper=$(getent passwd sealrun-helper | cut -d: -f7)
    [ "$_shell_agent" = "/usr/sbin/nologin" ] ||
        fail "sealrun shell is $_shell_agent, want /usr/sbin/nologin"
    [ "$_shell_helper" = "/usr/sbin/nologin" ] ||
        fail "sealrun-helper shell is $_shell_helper, want /usr/sbin/nologin"
    case " $(id -nG sealrun-helper) " in
        *" sealrun "*) ;;
        *) fail "sealrun-helper is not a member of group sealrun" ;;
    esac
    case " $(id -nG sealrun) " in
        *" sealrun-helper "*)
            fail "sealrun must not be a member of group sealrun-helper"
            ;;
    esac
    note "ok: users, shells, supplementary membership"
}

assert_layout() {
    # $1 installed version (its build number names the tree)
    _ver=$1
    _build=$(version_build "$_ver")
    assert_link /usr/bin/sealrun ../lib/sealrun/current/sealrun
    assert_link /usr/bin/sealrun-helper ../lib/sealrun/current/sealrun-helper
    assert_stat /usr/lib/sealrun 750 sealrun-helper sealrun
    assert_link /usr/lib/sealrun/current "build-$_build"
    assert_stat "/usr/lib/sealrun/build-$_build" 750 sealrun-helper sealrun
    assert_stat "/usr/lib/sealrun/build-$_build/sealrun" 750 sealrun-helper sealrun
    assert_stat "/usr/lib/sealrun/build-$_build/sealrun-helper" 700 sealrun-helper sealrun-helper
    assert_stat "/usr/lib/sealrun/build-$_build/manifest.json" 640 sealrun-helper sealrun
    printf '%s\n' "{\"version\":\"$_ver\",\"build_number\":$_build,\"source\":\"package\"}" > /tmp/smoke-expected-manifest.json
    cmp "/usr/lib/sealrun/build-$_build/manifest.json" /tmp/smoke-expected-manifest.json ||
        fail "manifest.json provenance record differs for version $_ver"
    note "ok: manifest.json provenance record for $_ver (build $_build)"
    assert_stat /lib/systemd/system/sealrun.service 644 root root
    assert_stat /lib/systemd/system/sealrun-helper.service 644 root root
    assert_stat /lib/systemd/system/sealrun-update-rollback.service 644 root root
    assert_stat /usr/lib/sysusers.d/sealrun.conf 644 root root
    assert_stat /usr/lib/tmpfiles.d/sealrun.conf 644 root root
    assert_stat /usr/share/polkit-1/rules.d/50-sealrun-helper.rules 644 root root
    assert_stat /etc/sealrun 750 root sealrun
    assert_stat /etc/sealrun/trust 750 root sealrun
    assert_stat /etc/sealrun-helper 750 root sealrun-helper
    assert_stat /var/lib/sealrun 700 sealrun sealrun
    assert_stat /var/lib/sealrun-helper 700 sealrun-helper sealrun-helper
    assert_stat /var/lib/sealrun-update 770 sealrun sealrun-helper
    assert_stat /run/sealrun-helper 710 sealrun-helper sealrun
    assert_stat /etc/sealrun/config.yaml.example 644 root root
    assert_stat /etc/sealrun/policy.yaml.example 644 root root
    assert_stat /etc/sealrun/operator-trust.json.example 644 root root
    assert_stat /etc/sealrun/update-trust.json.example 644 root root
    assert_stat /etc/sealrun-helper/allowlist.json.example 644 root root
    assert_stat /etc/sealrun-helper/operator-trust.json.example 644 root root
    assert_stat /etc/sealrun-helper/update-trust.json.example 644 root root
    assert_stat /etc/sealrun-helper/revocations-update.json.example 644 root root
    # Pinned unit lines: ExecStart through the versioned
    # tree, start limits, rollback trigger, ReadWritePaths.
    assert_unit_line /lib/systemd/system/sealrun.service "ExecStart=/usr/lib/sealrun/current/sealrun serve --config /etc/sealrun/config.yaml"
    assert_unit_line /lib/systemd/system/sealrun.service "StartLimitIntervalSec=300"
    assert_unit_line /lib/systemd/system/sealrun.service "StartLimitBurst=3"
    assert_unit_line /lib/systemd/system/sealrun.service "OnFailure=sealrun-update-rollback.service"
    assert_unit_line /lib/systemd/system/sealrun.service "ReadWritePaths=/var/lib/sealrun /var/lib/sealrun-update"
    assert_unit_line /lib/systemd/system/sealrun-helper.service "ExecStart=/usr/lib/sealrun/current/sealrun-helper"
    assert_unit_line /lib/systemd/system/sealrun-helper.service "StartLimitIntervalSec=300"
    assert_unit_line /lib/systemd/system/sealrun-helper.service "StartLimitBurst=3"
    assert_unit_line /lib/systemd/system/sealrun-helper.service "OnFailure=sealrun-update-rollback.service"
    assert_unit_line /lib/systemd/system/sealrun-helper.service "ReadWritePaths=/var/lib/sealrun-helper /var/lib/sealrun-helper-public /run/sealrun-helper /usr/lib/sealrun /var/lib/sealrun-update"
    assert_unit_line /lib/systemd/system/sealrun-update-rollback.service "Type=oneshot"
    assert_unit_line /lib/systemd/system/sealrun-update-rollback.service "ConditionPathExists=/usr/lib/sealrun/prev/sealrun-helper"
    assert_unit_line /lib/systemd/system/sealrun-update-rollback.service "ExecStart=/usr/lib/sealrun/prev/sealrun-helper update-rollback"
    assert_unit_line /lib/systemd/system/sealrun-update-rollback.service "TimeoutStartSec=3900"
    assert_unit_line /lib/systemd/system/sealrun-update-rollback.service "User=sealrun-helper"
    assert_unit_line /lib/systemd/system/sealrun-update-rollback.service "Group=sealrun-helper"
    # Real configuration must not exist after a fresh install.
    assert_absent /etc/sealrun/config.yaml
    assert_absent /etc/sealrun/policy.yaml
    assert_absent /etc/sealrun/operator-trust.json
    assert_absent /etc/sealrun/update-trust.json
    assert_absent /etc/sealrun-helper/allowlist.json
    assert_absent /etc/sealrun-helper/operator-trust.json
    assert_absent /etc/sealrun-helper/update-trust.json
    assert_absent /etc/sealrun-helper/revocations-update.json
    # Audit files live inside the state directories only.
    assert_absent "/var/log/seal""run"
    assert_absent "/var/log/seal""run-helper"
    _va=0
    for _entry in "/var/log/seal""run"*; do
        if [ -e "$_entry" ]; then
            _va=1
        fi
    done
    [ "$_va" = "0" ] || fail "sealrun files appeared under /var/log"
}

assert_seeded_state() {
    assert_stat /var/lib/sealrun-helper/state.json 600 sealrun-helper sealrun-helper
    printf '%s\n' '{"version":1,"replay_records":[],"idempotency_records":[]}' > /tmp/smoke-expected-state.json
    cmp /var/lib/sealrun-helper/state.json /tmp/smoke-expected-state.json ||
        fail "helper state.json content is not the exact seeded bytes"
    note "ok: helper state seeded with exact bytes"
}

assert_enabled() {
    [ -L /etc/systemd/system/multi-user.target.wants/sealrun.service ] ||
        fail "sealrun.service is not enabled"
    [ -L /etc/systemd/system/multi-user.target.wants/sealrun-helper.service ] ||
        fail "sealrun-helper.service is not enabled"
    note "ok: both units enabled"
}

run_agent_no_config() {
    set +e
    runuser -u sealrun -- /usr/bin/sealrun serve --config /etc/sealrun/config.yaml \
        > /tmp/agent-noconfig.out 2> /tmp/agent-noconfig.err
    _code=$?
    set -e
    [ "$_code" = "3" ] || fail "agent without config exited $_code, want 3"
    grep -q 'config_missing' /tmp/agent-noconfig.err ||
        fail "agent without config did not report config_missing: $(cat /tmp/agent-noconfig.err)"
    [ -z "$(ls -A /var/lib/sealrun)" ] ||
        fail "agent without config created state material"
    note "ok: agent without config exits 3 config_missing, no state created"
}

run_helper_unprovisioned() {
    _before=$(sha_of /var/lib/sealrun-helper/state.json)
    set +e
    runuser -u sealrun-helper -- /usr/bin/sealrun-helper \
        > /tmp/helper-unprovisioned.out 2> /tmp/helper-unprovisioned.err
    _code=$?
    set -e
    [ "$_code" = "3" ] || fail "unprovisioned helper exited $_code, want 3"
    assert_absent /run/sealrun-helper/helper.sock
    [ "$(sha_of /var/lib/sealrun-helper/state.json)" = "$_before" ] ||
        fail "unprovisioned helper touched state.json"
    note "ok: unprovisioned helper exits 3, no socket, state untouched"
}

stop_helper() {
    if [ -n "${HELPER_PID:-}" ]; then
        kill -TERM "$HELPER_PID" 2>/dev/null || true
    fi
    _i=0
    while [ "$_i" -lt 50 ]; do
        [ ! -e /run/sealrun-helper/helper.sock ] && break
        sleep 0.1
        _i=$((_i + 1))
    done
    if [ -e /run/sealrun-helper/helper.sock ]; then
        # runuser may parent the helper; terminate by name.
        pkill -TERM -x sealrun-helper 2>/dev/null || true
        _i=0
        while [ "$_i" -lt 50 ]; do
            [ ! -e /run/sealrun-helper/helper.sock ] && break
            sleep 0.1
            _i=$((_i + 1))
        done
    fi
    [ ! -e /run/sealrun-helper/helper.sock ] || fail "helper did not stop or socket remains"
    note "ok: helper stopped, socket removed"
}

run_helper_provisioned() {
    runuser -u sealrun-helper -- /usr/bin/sealrun-helper > /tmp/helper.log 2>&1 &
    HELPER_PID=$!
    _i=0
    while [ "$_i" -lt 50 ]; do
        [ -S /run/sealrun-helper/helper.sock ] && break
        sleep 0.1
        _i=$((_i + 1))
    done
    [ -S /run/sealrun-helper/helper.sock ] ||
        { cat /tmp/helper.log; fail "provisioned helper did not create the socket"; }
    assert_stat /run/sealrun-helper/helper.sock 660 sealrun-helper sealrun
    assert_stat /run/sealrun-helper 710 sealrun-helper sealrun

    # Wrong peer (root): filesystem access succeeds, peer
    # authentication must refuse with no response bytes.
    printf '\000\000\000\000' | timeout 5 socat - UNIX-CONNECT:/run/sealrun-helper/helper.sock \
        > /tmp/wrongpeer.out 2> /tmp/wrongpeer.err || true
    [ ! -s /tmp/wrongpeer.out ] ||
        fail "wrong peer (root) received response bytes from the helper"
    note "ok: wrong peer refused, no response"

    # Correct peer (the agent user, supplementary group
    # access to the socket): a zero-length frame is refused
    # by framing with a helper_rejected response — response
    # bytes prove peer authentication accepted the agent.
    runuser -u sealrun -- /bin/sh -c \
        "printf '\000\000\000\000' | socat - UNIX-CONNECT:/run/sealrun-helper/helper.sock" \
        > /tmp/correctpeer.out 2> /tmp/correctpeer.err || true
    _size=$(wc -c < /tmp/correctpeer.out)
    [ "$_size" -gt 4 ] ||
        fail "correct peer (sealrun) got no helper response (bytes=$_size)"
    note "ok: correct peer authenticated by the helper (response bytes=$_size)"

    # An unrelated account cannot even traverse the socket
    # directory (0710 helper:sealrun).
    if runuser -u nobody -- /bin/sh -c \
        "printf '\000\000\000\000' | socat - UNIX-CONNECT:/run/sealrun-helper/helper.sock" \
        >/dev/null 2>&1; then
        fail "unrelated user nobody reached the helper socket"
    fi
    note "ok: unrelated user cannot reach the socket"

    stop_helper
    HELPER_PID=""
}

provision() {
    # Administrator provisioning from the shipped examples
    # plus markers whose preservation is asserted later.
    install -o root -g sealrun -m 0640 /etc/sealrun/config.yaml.example /etc/sealrun/config.yaml
    install -o root -g sealrun -m 0640 /etc/sealrun/policy.yaml.example /etc/sealrun/policy.yaml
    install -o root -g sealrun -m 0640 /etc/sealrun/operator-trust.json.example /etc/sealrun/operator-trust.json
    install -o root -g sealrun-helper -m 0640 /etc/sealrun-helper/allowlist.json.example /etc/sealrun-helper/allowlist.json
    install -o root -g sealrun-helper -m 0640 /etc/sealrun-helper/operator-trust.json.example /etc/sealrun-helper/operator-trust.json
    printf '%s\n' '{"marker":"trust-anchor"}' > /etc/sealrun/trust/marker.json
    chown root:sealrun /etc/sealrun/trust/marker.json
    chmod 0640 /etc/sealrun/trust/marker.json
    printf '%s\n' 'agent-state-marker' > /var/lib/sealrun/MARKER
    chown sealrun:sealrun /var/lib/sealrun/MARKER
    chmod 0600 /var/lib/sealrun/MARKER
    printf '%s\n' '{"marker":"agent-audit"}' > /var/lib/sealrun/audit.log
    chown sealrun:sealrun /var/lib/sealrun/audit.log
    chmod 0600 /var/lib/sealrun/audit.log
    note "ok: provisioned from examples with markers"
}

permission_separation() {
    assert_allowed sealrun "agent reads its config" 'cat /etc/sealrun/config.yaml'
    assert_denied sealrun "agent cannot read helper state" 'cat /var/lib/sealrun-helper/state.json'
    assert_denied sealrun "agent cannot read helper audit" 'cat /var/lib/sealrun-helper/audit.log'
    assert_allowed sealrun "agent reads helper audit public key" 'cat /var/lib/sealrun-helper-public/audit-public-key.pub'
    assert_denied sealrun "agent cannot write helper public key" 'printf x >> /var/lib/sealrun-helper-public/audit-public-key.pub'
    assert_denied sealrun "agent cannot write policy" 'printf x >> /etc/sealrun/policy.yaml'
    assert_denied sealrun "agent cannot write trust anchors" 'printf x >> /etc/sealrun/operator-trust.json'
    _b=$(version_build "$OLD_VERSION")
    assert_denied sealrun "agent cannot write its binary through current" 'printf x >> /usr/lib/sealrun/current/sealrun'
    assert_denied sealrun "agent cannot write its build binary" "printf x >> /usr/lib/sealrun/build-$_b/sealrun"
    assert_denied sealrun "agent cannot create files in the install tree" 'printf x > /usr/lib/sealrun/marker'
    assert_denied sealrun "agent cannot replace the current symlink" 'ln -sfn build-1 /usr/lib/sealrun/current'
    assert_denied sealrun "agent cannot write its unit" 'printf x >> /lib/systemd/system/sealrun.service'
    assert_denied sealrun-helper "helper cannot read agent state marker" 'cat /var/lib/sealrun/MARKER'
    assert_denied sealrun-helper "helper cannot read agent audit" 'cat /var/lib/sealrun/audit.log'
    assert_denied sealrun-helper "helper cannot write policy" 'printf x >> /etc/sealrun/policy.yaml'
    assert_denied sealrun-helper "helper cannot write agent anchors" 'printf x >> /etc/sealrun/operator-trust.json'
    assert_denied sealrun-helper "helper cannot write allowlist" 'printf x >> /etc/sealrun-helper/allowlist.json'
    assert_denied sealrun-helper "helper cannot replace the /usr/bin symlink" 'ln -sfn ../lib/sealrun/current/sealrun-helper /usr/bin/sealrun-helper'
    assert_denied sealrun-helper "helper cannot write its unit" 'printf x >> /lib/systemd/system/sealrun-helper.service'
}

base_flow() {
    case "$FAMILY" in
        deb)
            setup_tools_deb
            ;;
        rpm)
            setup_tools_rpm
            ;;
    esac
    command -v runuser >/dev/null 2>&1 || fail "runuser missing after setup"
    command -v socat >/dev/null 2>&1 || fail "socat missing after setup"

    # Fresh install of the old version.
    install_old /tmp/install-old.log
    grep -q 'not started' /tmp/install-old.log ||
        { cat /tmp/install-old.log; fail "fresh install did not print the not-started next steps"; }
    note "ok: fresh install prints next steps (enabled, not started)"
    [ "$(installed_version)" = "$OLD_VERSION" ] ||
        fail "installed version is $(installed_version), want $OLD_VERSION"
    assert_users
    assert_layout "$OLD_VERSION"
    assert_absent /usr/lib/sealrun/prev
    assert_seeded_state
    assert_enabled
    assert_absent /run/sealrun-helper/helper.sock

    _uid_agent=$(id -u sealrun)
    _uid_helper=$(id -u sealrun-helper)

    # Idempotency: repeated sysusers/tmpfiles change nothing.
    _state_before=$(sha_of /var/lib/sealrun-helper/state.json)
    systemd-sysusers /usr/lib/sysusers.d/sealrun.conf >/dev/null 2>&1 ||
        fail "second systemd-sysusers invocation failed"
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/sealrun.conf >/dev/null 2>&1 ||
        fail "second systemd-tmpfiles invocation failed"
    systemd-sysusers /usr/lib/sysusers.d/sealrun.conf >/dev/null 2>&1 ||
        fail "third systemd-sysusers invocation failed"
    [ "$(id -u sealrun)" = "$_uid_agent" ] || fail "agent UID changed on re-provisioning"
    [ "$(id -u sealrun-helper)" = "$_uid_helper" ] || fail "helper UID changed on re-provisioning"
    [ "$(sha_of /var/lib/sealrun-helper/state.json)" = "$_state_before" ] ||
        fail "repeated provisioning changed helper state"
    note "ok: sysusers/tmpfiles idempotent"

    # Unit validity + informational security scoring.
    # The rollback unit is verified separately below, once
    # a prev build exists: on a fresh install prev is
    # legitimately absent and verify would (correctly)
    # report its ExecStart binary as not executable.
    if ! systemd-analyze verify sealrun.service sealrun-helper.service > /tmp/verify.log 2>&1; then
        cat /tmp/verify.log
        fail "systemd-analyze verify failed"
    fi
    cat /tmp/verify.log
    note "ok: systemd-analyze verify passed"
    systemd-analyze security --offline=true sealrun.service sealrun-helper.service > /tmp/security.log 2>&1 ||
        systemd-analyze security sealrun.service sealrun-helper.service > /tmp/security.log 2>&1 || true
    cat /tmp/security.log || true

    # Fail-closed first run.
    run_agent_no_config
    run_helper_unprovisioned

    # Provision, exercise the real helper as its account,
    # and prove permission separation with the real users.
    provision
    run_helper_provisioned
    assert_present /var/lib/sealrun-helper/audit.log
    assert_present /var/lib/sealrun-helper-public/audit-public-key.pub
    permission_separation

    # Preservation markers for the upgrade: a pre-existing
    # (here deliberately non-state) helper state file must
    # survive byte-for-byte, never overwritten or repaired.
    printf '%s\n' 'marker-state-must-survive-upgrade' > /var/lib/sealrun-helper/state.json
    chown sealrun-helper:sealrun-helper /var/lib/sealrun-helper/state.json
    chmod 0600 /var/lib/sealrun-helper/state.json

    # Signed-update retention fixtures: a previous build
    # (prev symlink plus its build directory) and fake
    # handoff state that a package upgrade must preserve.
    install -d -o sealrun-helper -g sealrun -m 0750 /usr/lib/sealrun/build-1
    printf '%s\n' 'prev-agent-must-survive-upgrade' > /usr/lib/sealrun/build-1/sealrun
    chown sealrun-helper:sealrun /usr/lib/sealrun/build-1/sealrun
    chmod 0750 /usr/lib/sealrun/build-1/sealrun
    printf '%s\n' 'prev-helper-must-survive-upgrade' > /usr/lib/sealrun/build-1/sealrun-helper
    chown sealrun-helper:sealrun-helper /usr/lib/sealrun/build-1/sealrun-helper
    chmod 0700 /usr/lib/sealrun/build-1/sealrun-helper
    printf '%s\n' '{"version":"0.0.1","build_number":1,"source":"package"}' > /usr/lib/sealrun/build-1/manifest.json
    chown sealrun-helper:sealrun /usr/lib/sealrun/build-1/manifest.json
    chmod 0640 /usr/lib/sealrun/build-1/manifest.json
    ln -sfn build-1 /usr/lib/sealrun/prev
    printf '%s\n' 'handoff-state-must-survive-upgrade' > /var/lib/sealrun-update/MARKER
    chown sealrun:sealrun-helper /var/lib/sealrun-update/MARKER
    chmod 0640 /var/lib/sealrun-update/MARKER
    note "ok: planted prev build and handoff state markers"

    # With prev planted, the rollback unit verifies too.
    if ! systemd-analyze verify sealrun-update-rollback.service > /tmp/verify-rollback.log 2>&1; then
        cat /tmp/verify-rollback.log
        fail "systemd-analyze verify failed for the rollback unit"
    fi
    cat /tmp/verify-rollback.log
    note "ok: rollback unit verifies with prev present"

    HASHES=/tmp/preserved-hashes.txt
    : > "$HASHES"
    for p in \
        /etc/sealrun/config.yaml \
        /etc/sealrun/policy.yaml \
        /etc/sealrun/operator-trust.json \
        /etc/sealrun/trust/marker.json \
        /etc/sealrun-helper/allowlist.json \
        /etc/sealrun-helper/operator-trust.json \
        /var/lib/sealrun/MARKER \
        /var/lib/sealrun/audit.log \
        /var/lib/sealrun-helper/state.json \
        /var/lib/sealrun-helper/audit.log \
        /usr/lib/sealrun/build-1/sealrun \
        /usr/lib/sealrun/build-1/sealrun-helper \
        /usr/lib/sealrun/build-1/manifest.json \
        /var/lib/sealrun-update/MARKER
    do
        record_hash "$HASHES" "$p"
    done

    # Loosened mode must be restored; tightened preserved.
    chmod 0755 /etc/sealrun
    chmod 0500 /var/lib/sealrun

    # Upgrade to the primary version.
    install_new /tmp/upgrade.log
    [ "$(installed_version)" = "$PRIMARY_VERSION" ] ||
        fail "upgraded version is $(installed_version), want $PRIMARY_VERSION"
    assert_hashes "$HASHES"
    _build_new=$(version_build "$PRIMARY_VERSION")
    assert_link /usr/lib/sealrun/current "build-$_build_new"
    assert_link /usr/lib/sealrun/prev build-1
    assert_stat /usr/lib/sealrun/build-1 750 sealrun-helper sealrun
    assert_stat "/usr/lib/sealrun/build-$_build_new" 750 sealrun-helper sealrun
    assert_stat "/usr/lib/sealrun/build-$_build_new/sealrun" 750 sealrun-helper sealrun
    assert_stat "/usr/lib/sealrun/build-$_build_new/sealrun-helper" 700 sealrun-helper sealrun-helper
    assert_stat "/usr/lib/sealrun/build-$_build_new/manifest.json" 640 sealrun-helper sealrun
    assert_stat /var/lib/sealrun-update 770 sealrun sealrun-helper
    note "ok: package upgrade repointed current, preserved prev, other builds, handoff state"
    /usr/bin/sealrun --version >/dev/null 2>&1 ||
        fail "upgraded sealrun --version via /usr/bin symlink failed"
    /usr/bin/sealrun-helper --version >/dev/null 2>&1 ||
        fail "upgraded sealrun-helper --version via /usr/bin symlink failed"
    note "ok: upgraded binaries run through the /usr/bin symlinks"
    assert_stat /etc/sealrun 750 root sealrun
    assert_stat /var/lib/sealrun 500 sealrun sealrun
    note "ok: loosened mode restored, tightened mode preserved"
    chmod 0700 /var/lib/sealrun
    assert_present /etc/sealrun/config.yaml.example
    assert_enabled
    [ "$(id -u sealrun)" = "$_uid_agent" ] || fail "agent UID changed on upgrade"
    [ "$(id -u sealrun-helper)" = "$_uid_helper" ] || fail "helper UID changed on upgrade"

    # Downgrade refusal.
    try_downgrade /tmp/downgrade.log
    [ "$(installed_version)" = "$PRIMARY_VERSION" ] ||
        fail "version changed after refused downgrade: $(installed_version)"

    # Remove/erase: program files gone, data preserved.
    remove_pkg
    assert_absent /usr/bin/sealrun
    assert_absent /usr/bin/sealrun-helper
    assert_absent /usr/lib/sealrun/current
    assert_absent "/usr/lib/sealrun/build-$_build_new/sealrun"
    assert_absent "/usr/lib/sealrun/build-$_build_new/sealrun-helper"
    assert_absent /lib/systemd/system/sealrun.service
    assert_absent /lib/systemd/system/sealrun-helper.service
    assert_absent /lib/systemd/system/sealrun-update-rollback.service
    assert_absent /usr/lib/sysusers.d/sealrun.conf
    assert_absent /usr/lib/tmpfiles.d/sealrun.conf
    assert_absent /usr/share/polkit-1/rules.d/50-sealrun-helper.rules
    assert_absent /etc/sealrun/config.yaml.example
    assert_absent /etc/sealrun-helper/allowlist.json.example
    assert_absent /etc/systemd/system/multi-user.target.wants/sealrun.service
    assert_absent /etc/systemd/system/multi-user.target.wants/sealrun-helper.service
    assert_present /etc/sealrun/config.yaml
    assert_present /etc/sealrun/policy.yaml
    assert_present /etc/sealrun/operator-trust.json
    assert_present /etc/sealrun-helper/allowlist.json
    assert_present /var/lib/sealrun/MARKER
    assert_present /var/lib/sealrun-helper/state.json
    assert_present /var/lib/sealrun-helper/audit.log
    assert_present /var/lib/sealrun-helper-public/audit-public-key.pub
    assert_link /usr/lib/sealrun/prev build-1
    assert_present /usr/lib/sealrun/build-1/sealrun
    assert_present /usr/lib/sealrun/build-1/sealrun-helper
    assert_present /usr/lib/sealrun/build-1/manifest.json
    assert_present /var/lib/sealrun-update/MARKER
    getent passwd sealrun >/dev/null || fail "sealrun account deleted on remove"
    getent passwd sealrun-helper >/dev/null || fail "sealrun-helper account deleted on remove"
    note "ok: remove preserves config, state, audit, accounts"
    note "ok: remove preserves prev symlink, retained build dirs, handoff state"

    if [ "$FAMILY" = "deb" ]; then
        # Reinstall over preserved state: the marker state
        # file is still not overwritten by seeding.
        install_new /tmp/reinstall.log
        _marker_now=$(sha_of /var/lib/sealrun-helper/state.json)
        _marker_want=$(grep 'state\.json$' "$HASHES" | awk '{ print $1 }')
        [ "$_marker_now" = "$_marker_want" ] ||
            fail "reinstall overwrote the pre-existing helper state file"
        note "ok: reinstall preserves pre-existing helper state"
        dpkg --purge sealrun >/dev/null 2>&1 || fail "deb purge failed"
        assert_absent /etc/sealrun
        assert_absent /etc/sealrun-helper
        assert_absent /var/lib/sealrun
        assert_absent /var/lib/sealrun-helper
        assert_absent /var/lib/sealrun-helper-public
        getent passwd sealrun >/dev/null || fail "sealrun account deleted on purge"
        getent passwd sealrun-helper >/dev/null || fail "sealrun-helper account deleted on purge"
        note "ok: purge deletes pinned set, accounts remain"
    else
        note "ok: rpm has no purge operation (manual steps documented)"
    fi
}

tarball_flow() {
    setup_tools_deb
    _tarball=$ARTIFACTS_DIR/sealrun-$PRIMARY_VERSION-linux-$ARCH.tar.gz
    [ -f "$_tarball" ] || fail "missing tarball artefact: $_tarball"
    mkdir -p /tmp/tarball-src
    tar -xzf "$_tarball" -C /tmp/tarball-src
    _top=/tmp/tarball-src/sealrun-$PRIMARY_VERSION-linux-$ARCH
    [ -f "$_top/INSTALL.md" ] || fail "tarball has no top-level INSTALL.md"
    cd "$_top" || fail "cannot enter tarball tree"
    # The INSTALL.md steps, verbatim in effect.
    _build=$(version_build "$PRIMARY_VERSION")
    install -D -m 0644 usr/lib/sysusers.d/sealrun.conf /usr/lib/sysusers.d/sealrun.conf
    install -D -m 0644 usr/lib/tmpfiles.d/sealrun.conf /usr/lib/tmpfiles.d/sealrun.conf
    systemd-sysusers /usr/lib/sysusers.d/sealrun.conf >/dev/null 2>&1 ||
        fail "tarball flow: systemd-sysusers failed"
    install -d -o sealrun-helper -g sealrun -m 0750 /usr/lib/sealrun "/usr/lib/sealrun/build-$_build"
    install -o sealrun-helper -g sealrun -m 0750 "usr/lib/sealrun/build-$_build/sealrun" "/usr/lib/sealrun/build-$_build/sealrun"
    install -o sealrun-helper -g sealrun-helper -m 0700 "usr/lib/sealrun/build-$_build/sealrun-helper" "/usr/lib/sealrun/build-$_build/sealrun-helper"
    install -o sealrun-helper -g sealrun -m 0640 "usr/lib/sealrun/build-$_build/manifest.json" "/usr/lib/sealrun/build-$_build/manifest.json"
    ln -sfn "build-$_build" /usr/lib/sealrun/current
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
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/sealrun.conf >/dev/null 2>&1 ||
        fail "tarball flow: systemd-tmpfiles failed"
    if [ ! -e /var/lib/sealrun-helper/state.json ]; then
        _tmp=$(mktemp /var/lib/sealrun-helper/.state.json.tmp.XXXXXX)
        printf '%s\n' '{"version":1,"replay_records":[],"idempotency_records":[]}' > "$_tmp"
        chown sealrun-helper:sealrun-helper "$_tmp"
        chmod 0600 "$_tmp"
        mv "$_tmp" /var/lib/sealrun-helper/state.json
    fi
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable sealrun-helper.service sealrun.service >/dev/null 2>&1 ||
        fail "tarball flow: systemctl enable failed"
    cd / || fail "cannot leave tarball tree"

    assert_users
    assert_layout "$PRIMARY_VERSION"
    assert_absent /usr/lib/sealrun/prev
    assert_seeded_state
    assert_enabled
    /usr/bin/sealrun --version >/dev/null 2>&1 || fail "tarball sealrun --version failed"
    /usr/bin/sealrun-helper --version >/dev/null 2>&1 || fail "tarball sealrun-helper --version failed"
    note "ok: tarball binaries run and report version"
    # Verify all three units. The rollback unit's ExecStart
    # binary lives under prev, which a fresh install does
    # not ship, so plant a temporary prev build (a copy of
    # the installed helper binary), verify, then remove the
    # fixture and re-assert the fresh-install absence.
    install -d -o sealrun-helper -g sealrun -m 0750 /usr/lib/sealrun/build-1
    install -o sealrun-helper -g sealrun-helper -m 0700 /usr/lib/sealrun/current/sealrun-helper /usr/lib/sealrun/build-1/sealrun-helper
    ln -sfn build-1 /usr/lib/sealrun/prev
    if ! systemd-analyze verify sealrun.service sealrun-helper.service sealrun-update-rollback.service > /tmp/verify.log 2>&1; then
        cat /tmp/verify.log
        fail "tarball flow: systemd-analyze verify failed"
    fi
    rm -f /usr/lib/sealrun/prev
    rm -rf /usr/lib/sealrun/build-1
    assert_absent /usr/lib/sealrun/prev
    note "ok: tarball flow systemd-analyze verify passed (rollback via temporary prev fixture)"
    run_agent_no_config
    run_helper_unprovisioned
    note "ok: tarball manual install reaches the asserted end state"
}

case "$FAMILY" in
    deb|rpm)
        base_flow
        ;;
    tarball)
        tarball_flow
        ;;
    *)
        echo "smoke: unsupported family: $FAMILY" >&2
        exit 1
        ;;
esac

echo "SMOKE PASS: family=$FAMILY arch=$ARCH primary=$PRIMARY_VERSION"
