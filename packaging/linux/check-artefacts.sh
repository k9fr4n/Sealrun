#!/bin/sh
# Artefact assertions (run by CI after build-packages.sh).
#
# Usage:
#   check-artefacts.sh <outdir> <version> [arch ...]
#
# Verifies SHA256SUMS, exact artefact names, package
# architecture and version metadata, exact installed file
# lists for the deb, rpm, and tarball (including the
# versioned build tree and its symlinks: /usr/bin entries
# are symlinks through current, never regular 0755 files,
# and prev is never shipped), and the absence of
# setuid/setgid/sticky files and of any secret-shaped file
# (keys, tokens, anchors, catalogues) in every artefact.
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: check-artefacts.sh <outdir> <version> [arch ...]" >&2
    exit 2
fi

OUTDIR=$1
VERSION=$2
shift 2
if [ "$#" -gt 0 ]; then
    ARCHES=$*
else
    ARCHES="amd64 arm64"
fi

SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" >/dev/null && pwd)
EXPECTED=$SCRIPT_DIR/installed-files.txt

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT INT TERM

fail() {
    echo "check-artefacts: FAIL: $*" >&2
    exit 1
}

for tool in dpkg-deb rpm tar sha256sum awk sed sort readlink stat; do
    command -v "$tool" >/dev/null 2>&1 || fail "required tool missing: $tool"
done

assert_link() {
    # $1 path, $2 expected symlink target
    [ -L "$1" ] || fail "expected symlink: $1"
    _got=$(readlink "$1")
    [ "$_got" = "$2" ] || fail "symlink $1 -> $_got, want $2"
    note_link_ok "$1 -> $2"
}

note_link_ok() {
    echo "check-artefacts: ok: symlink $1"
}

assert_mode() {
    # $1 path, $2 expected mode without leading zero (e.g. 750)
    _got=$(stat -c %a "$1")
    [ "$_got" = "$2" ] || fail "$1 mode is $_got, want $2"
}

assert_no_link() {
    # $1 path must not be shipped at all (symlink prev)
    if [ -e "$1" ] || [ -L "$1" ]; then
        fail "path must not be shipped: $1"
    fi
}

[ -f "$OUTDIR/SHA256SUMS" ] || fail "missing SHA256SUMS in $OUTDIR"
(cd -- "$OUTDIR" >/dev/null && sha256sum -c SHA256SUMS >/dev/null) ||
    fail "sha256sum -c failed in $OUTDIR"

# Version grammar (signed-update amendment A): exactly
# MAJOR.MINOR.PATCH, each component 0..999 with no leading
# zero unless zero itself. installed-files.txt names the
# shipped build directory with the @BUILD@ placeholder,
# substituted with MAJOR*1000000 + MINOR*1000 + PATCH here.
case "$VERSION" in
    *.*.*.*)
        fail "version must be MAJOR.MINOR.PATCH: $VERSION"
        ;;
    *.*.*) ;;
    *)
        fail "version must be MAJOR.MINOR.PATCH: $VERSION"
        ;;
esac
_major=${VERSION%%.*}
_rest=${VERSION#*.}
_minor=${_rest%%.*}
_patch=${_rest##*.}
for _part in "$_major" "$_minor" "$_patch"; do
    case "$_part" in
        ''|*[!0-9]*)
            fail "version component is not a decimal integer: $VERSION"
            ;;
    esac
    if [ "${#_part}" -gt 3 ]; then
        fail "version component exceeds 999: $VERSION"
    fi
    case "$_part" in
        0) ;;
        0?*)
            fail "version component has a leading zero: $VERSION"
            ;;
    esac
done
BUILD=$((_major * 1000000 + _minor * 1000 + _patch))

sed "s/@BUILD@/$BUILD/g" "$EXPECTED" | sort > "$WORKDIR/expected-files"
printf '%s\n' "INSTALL.md" >> "$WORKDIR/expected-tar"
cat "$WORKDIR/expected-files" >> "$WORKDIR/expected-tar"
sort -o "$WORKDIR/expected-tar" "$WORKDIR/expected-tar"

expected_count=0
for arch in $ARCHES; do
    expected_count=$((expected_count + 3))
done
actual_count=$(grep -c '' "$OUTDIR/SHA256SUMS")
[ "$actual_count" = "$expected_count" ] ||
    fail "SHA256SUMS covers $actual_count artefacts, want $expected_count"

for arch in $ARCHES; do
    case "$arch" in
        amd64)
            rpmarch=x86_64
            ;;
        arm64)
            rpmarch=aarch64
            ;;
        *)
            fail "unsupported architecture: $arch"
            ;;
    esac

    # --- Debian package ---
    deb=$OUTDIR/sealrun_${VERSION}_${arch}.deb
    [ -f "$deb" ] || fail "missing artefact: $deb"
    [ "$(dpkg-deb -f "$deb" Architecture)" = "$arch" ] ||
        fail "deb architecture mismatch: $deb"
    [ "$(dpkg-deb -f "$deb" Version)" = "$VERSION" ] ||
        fail "deb version mismatch: $deb"
    dpkg-deb -c "$deb" > "$WORKDIR/deb-listing"
    awk '$6 ~ /\/$/ { next } { sub(/^\.\//, "", $6); print $6 }' \
        "$WORKDIR/deb-listing" | sort > "$WORKDIR/deb-files"
    cmp "$WORKDIR/expected-files" "$WORKDIR/deb-files" ||
        fail "deb file list differs from installed-files.txt ($arch)"
    if awk '$1 ~ /^-/ && (substr($1, 4, 1) ~ /[sS]/ || substr($1, 7, 1) ~ /[sS]/ || substr($1, 10, 1) ~ /[tT]/) { bad = 1 } END { exit bad }' "$WORKDIR/deb-listing"; then
        :
    else
        fail "setuid/setgid/sticky file in deb ($arch)"
    fi
    # The versioned tree and its symlinks, checked on the
    # extracted payload: /usr/bin entries must be symlinks
    # through current (not regular 0755 files), current must
    # point at the packaged build, and prev must not ship.
    debroot=$WORKDIR/deb-extract-$arch
    mkdir -p "$debroot"
    dpkg-deb -x "$deb" "$debroot" || fail "deb extraction failed ($arch)"
    assert_link "$debroot/usr/bin/sealrun" "../lib/sealrun/current/sealrun"
    assert_link "$debroot/usr/bin/sealrun-helper" "../lib/sealrun/current/sealrun-helper"
    assert_link "$debroot/usr/lib/sealrun/current" "build-$BUILD"
    assert_mode "$debroot/usr/lib/sealrun/build-$BUILD/sealrun" 750
    assert_mode "$debroot/usr/lib/sealrun/build-$BUILD/sealrun-helper" 700
    assert_mode "$debroot/usr/lib/sealrun/build-$BUILD/manifest.json" 640
    assert_no_link "$debroot/usr/lib/sealrun/prev"

    # --- RPM package ---
    rpmfile=$OUTDIR/sealrun-$VERSION-1.$rpmarch.rpm
    [ -f "$rpmfile" ] || fail "missing artefact: $rpmfile"
    [ "$(rpm -qp --queryformat '%{ARCH}' "$rpmfile")" = "$rpmarch" ] ||
        fail "rpm architecture mismatch: $rpmfile"
    [ "$(rpm -qp --queryformat '%{VERSION}' "$rpmfile")" = "$VERSION" ] ||
        fail "rpm version mismatch: $rpmfile"
    rpm -qp --dump "$rpmfile" > "$WORKDIR/rpm-dump"
    awk '$5 ~ /^04/ { next } { sub(/^\//, "", $1); print $1 }' \
        "$WORKDIR/rpm-dump" | sort > "$WORKDIR/rpm-files"
    cmp "$WORKDIR/expected-files" "$WORKDIR/rpm-files" ||
        fail "rpm file list differs from installed-files.txt ($arch)"
    if awk '$5 ~ /^01/ { special = substr($5, length($5) - 3, 1); if (special ~ /^[2-7]$/) { bad = 1 } } END { exit bad }' "$WORKDIR/rpm-dump"; then
        :
    else
        fail "setuid/setgid file mode in rpm ($arch)"
    fi
    # Symlink types and pinned build-file modes from the
    # dump (mode field $5): the /usr/bin entries and current
    # must be symlinks (type bits 12), never regular files,
    # and prev must not appear. Build-file permission bits
    # are the last three octal digits of the mode.
    awk '
        $1 == "/usr/bin/sealrun" || $1 == "/usr/bin/sealrun-helper" || $1 == "/usr/lib/sealrun/current" {
            if ($5 ~ /^0?12[0-7][0-7][0-7][0-7]$/) { links++ } else { bad = 1 }
        }
        $1 == "/usr/lib/sealrun/prev" { bad = 1 }
        END { exit !(links == 3 && !bad) }
    ' "$WORKDIR/rpm-dump" ||
        fail "rpm symlink entries are not symlinks, or prev shipped ($arch)"
    awk -v b="$BUILD" '
        $1 == "/usr/lib/sealrun/build-" b "/sealrun" && substr($5, length($5) - 2, 3) == "750" { a = 1 }
        $1 == "/usr/lib/sealrun/build-" b "/sealrun-helper" && substr($5, length($5) - 2, 3) == "700" { h = 1 }
        $1 == "/usr/lib/sealrun/build-" b "/manifest.json" && substr($5, length($5) - 2, 3) == "640" { m = 1 }
        END { exit !(a && h && m) }
    ' "$WORKDIR/rpm-dump" ||
        fail "rpm build-file modes differ from the pins ($arch)"

    # --- Tarball ---
    tarball=$OUTDIR/sealrun-$VERSION-linux-$arch.tar.gz
    [ -f "$tarball" ] || fail "missing artefact: $tarball"
    top=sealrun-$VERSION-linux-$arch
    tar -tzf "$tarball" > "$WORKDIR/tar-listing"
    awk -v top="$top" '
        $0 ~ /\/$/ { next }
        {
            sub("^" top "/", "", $0)
            if ($0 != top) print $0
        }
    ' "$WORKDIR/tar-listing" | sort > "$WORKDIR/tar-files"
    cmp "$WORKDIR/expected-tar" "$WORKDIR/tar-files" ||
        fail "tarball file list differs from installed-files.txt plus INSTALL.md ($arch)"
    if tar -tvzf "$tarball" | awk '$1 ~ /^-/ && (substr($1, 4, 1) ~ /[sS]/ || substr($1, 7, 1) ~ /[sS]/ || substr($1, 10, 1) ~ /[tT]/) { bad = 1 } END { exit bad }'; then
        :
    else
        fail "setuid/setgid/sticky file in tarball ($arch)"
    fi
    # Same extracted-payload symlink and mode assertions as
    # the deb, on the tarball tree.
    tarroot=$WORKDIR/tar-extract-$arch
    mkdir -p "$tarroot"
    tar -xzf "$tarball" -C "$tarroot" || fail "tarball extraction failed ($arch)"
    assert_link "$tarroot/$top/usr/bin/sealrun" "../lib/sealrun/current/sealrun"
    assert_link "$tarroot/$top/usr/bin/sealrun-helper" "../lib/sealrun/current/sealrun-helper"
    assert_link "$tarroot/$top/usr/lib/sealrun/current" "build-$BUILD"
    assert_mode "$tarroot/$top/usr/lib/sealrun/build-$BUILD/sealrun" 750
    assert_mode "$tarroot/$top/usr/lib/sealrun/build-$BUILD/sealrun-helper" 700
    assert_mode "$tarroot/$top/usr/lib/sealrun/build-$BUILD/manifest.json" 640
    assert_no_link "$tarroot/$top/usr/lib/sealrun/prev"

    # Secret-shaped names must never ride along. Examples
    # (which end in .example) are the only permitted forms.
    for list in "$WORKDIR/deb-files" "$WORKDIR/rpm-files" "$WORKDIR/tar-files"; do
        if grep -qE '\.(key|pem|p12|pfx|token)$|id_ed25519|client\.key$|catalogue\.json$|operator-trust\.json$|allowlist\.json$|config\.yaml$|policy\.yaml$' "$list"; then
            fail "secret-shaped file present in $list ($arch)"
        fi
    done
done

echo "check-artefacts: all assertions passed for version $VERSION"
