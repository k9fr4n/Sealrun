#!/bin/sh
# Artefact assertions (run by CI after build-packages.sh).
#
# Usage:
#   check-artefacts.sh <outdir> <version> [arch ...]
#
# Verifies SHA256SUMS, exact artefact names, package
# architecture and version metadata, exact installed file
# lists for the deb, rpm, and tarball, and the absence of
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

for tool in dpkg-deb rpm tar sha256sum awk sed sort; do
    command -v "$tool" >/dev/null 2>&1 || fail "required tool missing: $tool"
done

[ -f "$OUTDIR/SHA256SUMS" ] || fail "missing SHA256SUMS in $OUTDIR"
(cd -- "$OUTDIR" >/dev/null && sha256sum -c SHA256SUMS >/dev/null) ||
    fail "sha256sum -c failed in $OUTDIR"

sort "$EXPECTED" > "$WORKDIR/expected-files"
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

    # Secret-shaped names must never ride along. Examples
    # (which end in .example) are the only permitted forms.
    for list in "$WORKDIR/deb-files" "$WORKDIR/rpm-files" "$WORKDIR/tar-files"; do
        if grep -qE '\.(key|pem|p12|pfx|token)$|id_ed25519|client\.key$|catalogue\.json$|operator-trust\.json$|allowlist\.json$|config\.yaml$|policy\.yaml$' "$list"; then
            fail "secret-shaped file present in $list ($arch)"
        fi
    done
done

echo "check-artefacts: all assertions passed for version $VERSION"
