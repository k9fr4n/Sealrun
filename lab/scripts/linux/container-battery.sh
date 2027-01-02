#!/usr/bin/env bash
# container-battery.sh - installed-system battery for a Linux
# lab container/host (issue #75): install the .deb, read back,
# run the inventory battery via `sealrun run`, audit verify,
# then remove + purge with before/after listings. Lab-side
# tooling only; never part of any package.
#
# Usage: container-battery.sh <deb-path> <out-dir>
# Required env: DISPOSABLE=1 (explicit opt-in). Without it the
# script exits 2 before doing anything: it removes and PURGES
# the package, so it must only ever run on a disposable lab
# machine/container whose state nobody cares about.
# PKG must be exactly "sealrun" (allowlist; anything else
# exits 2). Env overrides: SEALRUN (default sealrun),
# CATALOGUE, TRUST_DIR, POLICY, STATE_DIR, AUDIT_LOG,
# SERVICE_NAME (service.status param; empty = {} params).
# Sections are labelled and teed to <out-dir>/container-battery.log;
# a failing step is recorded with its exit code and the battery
# continues (evidence completeness over fragility). If
# dpkg -i fails, the remove/purge sections are skipped. On
# hosts without systemd (/run/systemd/system absent) the
# systemd sections are labelled NO-SYSTEMD and systemctl
# waits/status calls are skipped with a message.
set -u
set -o pipefail

DEB="${1:-}"
OUT="${2:-}"
if [ -z "$DEB" ] || [ -z "$OUT" ]; then
  echo "usage: container-battery.sh <deb-path> <out-dir>" >&2
  exit 2
fi
PKG="${PKG:-sealrun}"
if [ "$PKG" != "sealrun" ]; then
  echo "container-battery: PKG must be exactly 'sealrun' (got '$PKG'); refusing" >&2
  exit 2
fi
if [ "${DISPOSABLE:-}" != "1" ]; then
  echo "container-battery: DISPOSABLE=1 is required (this script removes and purges the package); refusing" >&2
  exit 2
fi
SEALRUN="${SEALRUN:-sealrun}"
CATALOGUE="${CATALOGUE:-/etc/sealrun/catalogue.json}"
TRUST_DIR="${TRUST_DIR:-/etc/sealrun/trust}"
POLICY="${POLICY:-/etc/sealrun/policy.yaml}"
STATE_DIR="${STATE_DIR:-/var/lib/sealrun}"
AUDIT_LOG="${AUDIT_LOG:-$STATE_DIR/audit.log}"
SERVICE_NAME="${SERVICE_NAME:-}"

HAS_SYSTEMD=0
if [ -d /run/systemd/system ]; then
  HAS_SYSTEMD=1
fi

mkdir -p "$OUT"
LOG="$OUT/container-battery.log"
: > "$LOG"

section() {
  echo "=== $* ===" | tee -a "$LOG"
}

run() {
  echo "+ $*" | tee -a "$LOG"
  "$@" 2>&1 | tee -a "$LOG"
  local rc=$?
  echo "exit=$rc" | tee -a "$LOG"
  return "$rc"
}

section "preamble"
run hostname
run date -Is
run id

section "install $DEB"
DPKG_INSTALL_OK=0
if run dpkg -i "$DEB"; then
  DPKG_INSTALL_OK=1
fi
if [ "$HAS_SYSTEMD" = "1" ]; then
  # Wait for the postinst to settle (units enabled/started).
  for _ in $(seq 1 30); do
    if systemctl is-active --quiet sealrun 2>/dev/null; then
      break
    fi
    sleep 2
  done
  run systemctl is-active sealrun
else
  echo "NO-SYSTEMD: /run/systemd/system absent; skipping systemctl wait" | tee -a "$LOG"
fi

section "accounts"
run id sealrun
run id sealrun-helper
run getent passwd sealrun sealrun-helper

section "installed paths (dpkg -L vs on-disk)"
run dpkg -L "$PKG"
for p in $(dpkg -L "$PKG" 2>/dev/null); do
  run ls -ld "$p"
done
run ls -lR /usr/share/doc/"$PKG"

if [ "$HAS_SYSTEMD" = "1" ]; then
  section "units"
  run systemctl status sealrun --no-pager
  run systemctl status sealrun-helper --no-pager
  run systemctl status polkit --no-pager
else
  section "units NO-SYSTEMD (skipped: no /run/systemd/system)"
  echo "NO-SYSTEMD: systemctl status calls skipped" | tee -a "$LOG"
fi

section "listening sockets"
run ss -lntup

if [ "$HAS_SYSTEMD" = "1" ]; then
  section "journal (last 50 lines each unit)"
  run journalctl -u sealrun --no-pager -n 50
  run journalctl -u sealrun-helper --no-pager -n 50
else
  section "journal NO-SYSTEMD (skipped: no /run/systemd/system)"
  echo "NO-SYSTEMD: journalctl calls skipped" | tee -a "$LOG"
fi

section "inventory battery via sealrun run"
mkdir -p "$OUT/battery"
for cmd in \
  system.info system.resources storage.volumes network.interfaces \
  service.list service.status process.list software.inventory \
  updates.pending security.posture certificates.inventory \
  session.list logs.query; do
  params='{}'
  if [ "$cmd" = "service.status" ] && [ -n "$SERVICE_NAME" ]; then
    params="{\"service_name\":\"$SERVICE_NAME\"}"
  fi
  echo "--- $cmd params=$params" | tee -a "$LOG"
  "$SEALRUN" run "$cmd" --params "$params" \
    --catalogue "$CATALOGUE" --trust-dir "$TRUST_DIR" \
    --policy "$POLICY" --state-dir "$STATE_DIR" \
    --audit-log "$AUDIT_LOG" > "$OUT/battery/$cmd.json" 2>>"$LOG"
  echo "$?" > "$OUT/battery/$cmd.exit"
  echo "$cmd exit=$(cat "$OUT/battery/$cmd.exit")" | tee -a "$LOG"
done

section "audit verify"
run "$SEALRUN" audit verify --audit-log "$AUDIT_LOG" --state-dir "$STATE_DIR"

section "before-remove listings"
run ls -ld /etc/sealrun /var/lib/sealrun /usr/share/doc/"$PKG"

if [ "$DPKG_INSTALL_OK" != "1" ]; then
  section "remove/purge SKIPPED (dpkg -i failed)"
  echo "dpkg -i did not succeed; remove and purge steps skipped" | tee -a "$LOG"
else
  section "remove (dpkg -r, config retained)"
  run dpkg -r "$PKG"
  run ls -ld /etc/sealrun /var/lib/sealrun

  section "after-remove listings"
  run ls -ld /etc/sealrun /var/lib/sealrun /usr/share/doc/"$PKG"
  run id sealrun

  section "purge (dpkg --purge)"
  run dpkg --purge "$PKG"

  section "after-purge listings"
  run ls -ld /etc/sealrun /var/lib/sealrun /usr/share/doc/"$PKG"
  run id sealrun
  run id sealrun-helper
fi

section "end container-battery"
