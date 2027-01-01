# Sealrun RPM spec (Linux packaging).
#
# Built only by packaging/linux/build-packages.sh, which
# supplies prebuilt binaries in SOURCES/payload and defines
# the sealrun_version and sealrun_build macros:
#   rpmbuild -bb --define "sealrun_version <version>" \
#       --define "sealrun_build <build>" \
#       --target <x86_64|aarch64> sealrun.spec
# There is no compile step here: the spec packages the exact
# binaries CI built, so no network access happens at package
# build time.
#
# AutoReqProv is off deliberately: payload directory
# ownership names the sealrun accounts, which would otherwise
# generate unsatisfiable user/group requirements on the
# build host. The real runtime requirements are declared
# explicitly below, and the %pre scriptlet creates the
# accounts (via sysusers) before payload ownership applies.
#
# __os_install_post is empty deliberately: buildroot polish
# steps such as stripping would modify the prebuilt binaries
# (and fail for the cross-architecture build) instead of
# packaging them untouched.

%if !%{defined sealrun_version}
%error sealrun_version must be defined (see build-packages.sh)
%endif

%if !%{defined sealrun_build}
%error sealrun_build must be defined (see build-packages.sh)
%endif

Name: sealrun
Version: %{sealrun_version}
Release: 1
Summary: Sealrun agent and privileged helper
License: Apache-2.0
URL: https://github.com/sealrun/sealrun-agent

AutoReqProv: no
Requires: systemd
Requires: polkit

%global __os_install_post %{nil}

%description
Sealrun is a lightweight agent for system inventory and
remote operations. The unprivileged agent talks outbound
only; sensitive operations go through the separate
sealrun-helper binary under a dedicated account and one
narrow polkit grant. This package ships examples only: real
configuration, policy, and trust anchors are administrator
provisioned and are never created by maintainer scripts.

%prep
# No sources to unpack or patch: the payload is assembled by
# build-packages.sh from repository texts and prebuilt
# binaries. This section is intentionally empty.

%build
# Intentionally empty: packaging consumes the exact binaries
# CI built; it never recompiles with different flags.

%install
mkdir -p %{buildroot}
cp -a %{_sourcedir}/payload/. %{buildroot}/

%pre
# Snapshot directory modes an administrator may have
# tightened below the pins. RPM reapplies payload %dir
# modes on upgrade before %post runs, so %post cannot see
# the pre-upgrade modes afterwards; the snapshot travels
# through this volatile /run file and is truncated by %post
# after use (/run is cleared at reboot).
_snap=""
for _d in /etc/sealrun /etc/sealrun/trust /etc/sealrun-helper /var/lib/sealrun /var/lib/sealrun-helper /var/lib/sealrun-helper-public /run/sealrun-helper /usr/lib/sealrun /var/lib/sealrun-update; do
    if [ -d "$_d" ]; then
        _m=$(stat -c %a "$_d" 2>/dev/null || true)
        if [ -n "$_m" ]; then
            _snap="$_snap|$_d $_m"
        fi
    fi
done
printf '%s' "$_snap" > /run/sealrun-mode-snapshot
chmod 0600 /run/sealrun-mode-snapshot

# Create the accounts before payload ownership is applied.
# Sysusers is the normal path; the fallback account tools
# exist only for distributions without sysusers support and
# perform the same idempotent creation.
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers - <<'EOF'
u sealrun - "Sealrun agent" /var/lib/sealrun /usr/sbin/nologin
u sealrun-helper - "Sealrun helper" /var/lib/sealrun-helper /usr/sbin/nologin
g sealrun -
m sealrun-helper sealrun
EOF
else
    getent group sealrun >/dev/null 2>&1 || groupadd --system sealrun
    getent group sealrun-helper >/dev/null 2>&1 || groupadd --system sealrun-helper
    id sealrun >/dev/null 2>&1 || useradd --system --gid sealrun --home-dir /var/lib/sealrun --no-create-home --shell /usr/sbin/nologin sealrun
    id sealrun-helper >/dev/null 2>&1 || useradd --system --gid sealrun-helper --home-dir /var/lib/sealrun-helper --no-create-home --shell /usr/sbin/nologin sealrun-helper
    case " $(id -nG sealrun-helper) " in
        *" sealrun "*) ;;
        *) usermod -aG sealrun sealrun-helper ;;
    esac
fi

# Refuse downgrades ($1 = 2 on upgrade): state and replay
# formats only move forward, and a silent downgrade could
# resurrect spent authorisations.
if [ "$1" -eq 2 ]; then
    _installed=$(rpm -q --queryformat '%%{VERSION}-%%{RELEASE}' sealrun 2>/dev/null || true)
    _new='%{version}-%{release}'
    if [ -n "$_installed" ] && [ "$_installed" != "$_new" ]; then
        _oldest=$(printf '%s\n%s\n' "$_new" "$_installed" | sort -V | head -n 1)
        if [ "$_oldest" = "$_new" ]; then
            echo "sealrun: downgrade refused: installed version $_installed is newer than $_new" >&2
            exit 1
        fi
    fi
fi
exit 0

%post
# Provision accounts and directories, seed the helper state
# file only when absent, enable the units, and start or
# try-restart per the pinned lifecycle ($1 = 1 fresh
# install, $1 = 2 upgrade). Never enrols, never generates
# keys, never writes real configuration, never deletes
# state.

ensure_group() {
    if ! getent group "$1" >/dev/null 2>&1; then
        groupadd --system "$1"
    fi
}

ensure_user() {
    if ! id "$1" >/dev/null 2>&1; then
        useradd --system --gid "$4" --home-dir "$2" --no-create-home --shell "$3" "$1"
    fi
}

ensure_membership() {
    case " $(id -nG "$1") " in
        *" $2 "*) ;;
        *) usermod -aG "$2" "$1" ;;
    esac
}

run_sysusers() {
    if command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers /usr/lib/sysusers.d/sealrun.conf
    else
        ensure_group sealrun
        ensure_group sealrun-helper
        ensure_user sealrun /var/lib/sealrun /usr/sbin/nologin sealrun
        ensure_user sealrun-helper /var/lib/sealrun-helper /usr/sbin/nologin sealrun-helper
        ensure_membership sealrun-helper sealrun
    fi
}

ensure_dir() {
    if [ ! -d "$1" ]; then
        mkdir -p "$1"
    fi
    chown "$2:$3" "$1"
    chmod "$4" "$1"
}

octal_value() {
    printf '%s' "$1" | awk '{ v = 0; for (i = 1; i <= length($0); i++) v = v * 8 + substr($0, i, 1); print v }'
}

# Restore a mode tightened below the pinned value; loosened
# modes stay at the pin. See run_tmpfiles.
restore_tightened() {
    if [ -z "$3" ]; then
        return 0
    fi
    _cur=$(octal_value "$3")
    _pin=$(octal_value "$2")
    if [ "$((_cur & ~_pin))" -eq 0 ]; then
        chmod "$3" "$1"
    fi
}

run_tmpfiles() {
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
        systemd-tmpfiles --create /usr/lib/tmpfiles.d/sealrun.conf
    else
        ensure_dir /etc/sealrun root sealrun 0750
        ensure_dir /etc/sealrun/trust root sealrun 0750
        ensure_dir /etc/sealrun-helper root sealrun-helper 0750
        ensure_dir /var/lib/sealrun sealrun sealrun 0700
        ensure_dir /var/lib/sealrun-helper sealrun-helper sealrun-helper 0700
        ensure_dir /var/lib/sealrun-helper-public sealrun-helper sealrun 0750
        ensure_dir /run/sealrun-helper sealrun-helper sealrun 0710
        ensure_dir /usr/lib/sealrun sealrun-helper sealrun 0750
        ensure_dir /var/lib/sealrun-update sealrun sealrun-helper 0770
    fi
    # Restore modes tightened below the pins (snapshotted by
    # %pre before the payload applied; see %pre), then
    # truncate the snapshot file. Loosened modes stay at the
    # pin tmpfiles or the fallback applied.
    _snap_all=$(cat /run/sealrun-mode-snapshot 2>/dev/null || true)
    _snap_all=${_snap_all#|}
    while [ -n "$_snap_all" ]; do
        case "$_snap_all" in
            *"|"*)
                # %%%% is the spec-level escape for %% in the
                # scriptlet (longest-suffix removal here).
                _entry=${_snap_all%%%%|*}
                _snap_all=${_snap_all#*|}
                ;;
            *)
                _entry=$_snap_all
                _snap_all=""
                ;;
        esac
        _path=${_entry% *}
        _mode=${_entry##* }
        case "$_path" in
            /etc/sealrun|/etc/sealrun/trust|/etc/sealrun-helper)
                _pinned=0750
                ;;
            /var/lib/sealrun|/var/lib/sealrun-helper)
                _pinned=0700
                ;;
            /run/sealrun-helper)
                _pinned=0710
                ;;
            /usr/lib/sealrun)
                _pinned=0750
                ;;
            /var/lib/sealrun-update)
                _pinned=0770
                ;;
            /var/lib/sealrun-helper-public)
                _pinned=0750
                ;;
            *)
                continue
                ;;
        esac
        restore_tightened "$_path" "$_pinned" "$_mode"
    done
    : > /run/sealrun-mode-snapshot
}

# Pin the packaged build tree and repoint current at the
# packaged build. The payload %attr entries already carry
# these owners and modes; re-asserting them here (per file,
# never recursively) keeps the deb and rpm paths identical.
# The prev symlink, any other build-* directory, and all
# update state are left untouched: a package upgrade must
# never delete the retained previous build or handoff state.
ensure_install_tree() {
    _build_dir=/usr/lib/sealrun/build-%{sealrun_build}
    chown sealrun-helper:sealrun "$_build_dir"
    chmod 0750 "$_build_dir"
    chown sealrun-helper:sealrun "$_build_dir/sealrun"
    chmod 0750 "$_build_dir/sealrun"
    chown sealrun-helper:sealrun-helper "$_build_dir/sealrun-helper"
    chmod 0700 "$_build_dir/sealrun-helper"
    chown sealrun-helper:sealrun "$_build_dir/manifest.json"
    chmod 0640 "$_build_dir/manifest.json"
    ln -sfn "build-%{sealrun_build}" /usr/lib/sealrun/current
}

# Seed the exact empty helper state only when absent; an
# existing file is preserved byte-for-byte, never repaired.
seed_helper_state() {
    _state=/var/lib/sealrun-helper/state.json
    if [ ! -e "$_state" ]; then
        _tmp=$(mktemp /var/lib/sealrun-helper/.state.json.tmp.XXXXXX)
        printf '%s\n' '{"version":1,"replay_records":[],"idempotency_records":[]}' > "$_tmp"
        chown sealrun-helper:sealrun-helper "$_tmp"
        chmod 0600 "$_tmp"
        mv "$_tmp" "$_state"
    fi
}

systemd_running() {
    [ -d /run/systemd/system ]
}

provisioned() {
    [ -f /etc/sealrun/config.yaml ] &&
        [ -f /etc/sealrun-helper/allowlist.json ] &&
        [ -f /etc/sealrun-helper/operator-trust.json ]
}

print_next_steps() {
    cat <<'EOF'
Sealrun is installed and enabled, but not started: it is not
provisioned yet.
Next steps:
  1. Copy /etc/sealrun/config.yaml.example to
     /etc/sealrun/config.yaml and
     /etc/sealrun/policy.yaml.example to
     /etc/sealrun/policy.yaml, edit both, and protect them
     root:sealrun 0640.
  2. Provision trust anchors out of band: the catalogue and
     job anchors under /etc/sealrun/trust/ and the operator
     anchors in /etc/sealrun/operator-trust.json
     (root:sealrun 0640), plus the enrolment token.
  3. Copy /etc/sealrun-helper/allowlist.json.example to
     /etc/sealrun-helper/allowlist.json and
     /etc/sealrun-helper/operator-trust.json.example to
     /etc/sealrun-helper/operator-trust.json, edit them
     (root:sealrun-helper 0640), and set the real machine_id
     and allowed_services in the allowlist.
  4. Start with: systemctl start sealrun
See docs/linux-packaging.md.
EOF
}

run_sysusers
run_tmpfiles
ensure_install_tree
seed_helper_state
if systemd_running; then
    systemctl daemon-reload
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl enable sealrun-helper.service sealrun.service
fi
if [ "$1" -eq 1 ]; then
    # Fresh install: start only when provisioned.
    if provisioned; then
        if systemd_running; then
            systemctl start sealrun-helper.service
            systemctl start sealrun.service
        fi
    else
        print_next_steps
    fi
elif [ "$1" -eq 2 ]; then
    # Upgrade: try-restart only units that were running,
    # helper first; a stopped installation stays stopped.
    if systemd_running; then
        systemctl try-restart sealrun-helper.service || true
        systemctl try-restart sealrun.service || true
    fi
fi
exit 0

%preun
# Final erase ($1 = 0): stop and disable. On upgrade
# ($1 >= 1) leave running units to %post try-restart.
# Erase never deletes configuration, state, or audit data:
# the payload is removed by RPM, and the non-empty
# configuration and state directories remain.
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop sealrun.service sealrun-helper.service || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable sealrun-helper.service sealrun.service >/dev/null 2>&1 || true
    fi
fi
exit 0

%postun
# Final erase ($1 = 0) only reloads the manager. RPM has no
# purge operation: deleting configuration, state, identity,
# and audit data after erase is a documented manual
# administrator action (see docs/linux-packaging.md), never
# a scriptlet path.
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi
fi
exit 0

%files
%attr(-,root,root) /usr/bin/sealrun
%attr(-,root,root) /usr/bin/sealrun-helper
%attr(0750,sealrun-helper,sealrun) /usr/lib/sealrun/build-%{sealrun_build}/sealrun
%attr(0700,sealrun-helper,sealrun-helper) /usr/lib/sealrun/build-%{sealrun_build}/sealrun-helper
%attr(0640,sealrun-helper,sealrun) /usr/lib/sealrun/build-%{sealrun_build}/manifest.json
%attr(-,root,root) /usr/lib/sealrun/current
%attr(0644,root,root) /lib/systemd/system/sealrun.service
%attr(0644,root,root) /lib/systemd/system/sealrun-helper.service
%attr(0644,root,root) /lib/systemd/system/sealrun-update-rollback.service
%attr(0644,root,root) /usr/lib/sysusers.d/sealrun.conf
%attr(0644,root,root) /usr/lib/tmpfiles.d/sealrun.conf
%attr(0644,root,root) /usr/share/polkit-1/rules.d/50-sealrun-helper.rules
%attr(0644,root,root) /etc/sealrun/config.yaml.example
%attr(0644,root,root) /etc/sealrun/policy.yaml.example
%attr(0644,root,root) /etc/sealrun/operator-trust.json.example
%attr(0644,root,root) /etc/sealrun/update-trust.json.example
%attr(0644,root,root) /etc/sealrun/revocations-emergency.json.example
%attr(0644,root,root) /etc/sealrun-helper/allowlist.json.example
%attr(0644,root,root) /etc/sealrun-helper/operator-trust.json.example
%attr(0644,root,root) /etc/sealrun-helper/revocations-emergency.json.example
%attr(0644,root,root) /etc/sealrun-helper/update-trust.json.example
%attr(0644,root,root) /etc/sealrun-helper/revocations-update.json.example
%attr(0644,root,root) /usr/share/doc/sealrun/LICENSE
%attr(0644,root,root) /usr/share/doc/sealrun/linux-packaging.md
%attr(0750,root,sealrun) %dir /etc/sealrun
%attr(0750,root,sealrun) %dir /etc/sealrun/trust
%attr(0750,root,sealrun-helper) %dir /etc/sealrun-helper
%attr(0750,sealrun-helper,sealrun) %dir /usr/lib/sealrun
%attr(0750,sealrun-helper,sealrun) %dir /usr/lib/sealrun/build-%{sealrun_build}
%attr(0700,sealrun,sealrun) %dir /var/lib/sealrun
%attr(0700,sealrun-helper,sealrun-helper) %dir /var/lib/sealrun-helper
%attr(0750,sealrun-helper,sealrun) %dir /var/lib/sealrun-helper-public
%attr(0770,sealrun,sealrun-helper) %dir /var/lib/sealrun-update

%changelog
* Wed Dec 30 2026 Sealrun packagers - %{version}-%{release}
- Linux service packaging: agent and helper units, accounts,
  polkit rule, examples, and pinned lifecycle semantics.
