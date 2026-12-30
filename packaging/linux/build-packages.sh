#!/bin/sh
# Sealrun Linux package builder (invoked by CI).
#
# Usage:
#   build-packages.sh <version> <bindir> <outdir> [arch ...]
#
# <bindir> contains <arch>/sealrun and <arch>/sealrun-helper
# for each requested architecture (amd64, arm64). The script
# packages exactly those prebuilt binaries with dpkg-deb,
# rpmbuild, and tar only. It never compiles, never installs
# tools, and never touches the network: missing tools or
# binaries are a loud failure.
set -eu

if [ "$#" -lt 3 ]; then
    echo "usage: build-packages.sh <version> <bindir> <outdir> [arch ...]" >&2
    exit 2
fi

VERSION=$1
BINDIR=$2
OUTDIR=$3
shift 3
if [ "$#" -gt 0 ]; then
    ARCHES=$*
else
    ARCHES="amd64 arm64"
fi

SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" >/dev/null && pwd)
SRC_ROOT=$(cd -- "$SCRIPT_DIR/../.." >/dev/null && pwd)

# Version grammar (signed-update amendment A): exactly
# MAJOR.MINOR.PATCH, each component 0..999 with no leading
# zero unless the component is zero itself. The build number
# is MAJOR*1000000 + MINOR*1000 + PATCH and names the shipped
# build-<build> directory. Anything outside the grammar
# fails loudly here rather than staging a misnamed tree.
case "$VERSION" in
    *.*.*.*)
        echo "build-packages.sh: version must be MAJOR.MINOR.PATCH: $VERSION" >&2
        exit 1
        ;;
    *.*.*) ;;
    *)
        echo "build-packages.sh: version must be MAJOR.MINOR.PATCH: $VERSION" >&2
        exit 1
        ;;
esac
_major=${VERSION%%.*}
_rest=${VERSION#*.}
_minor=${_rest%%.*}
_patch=${_rest##*.}
for _part in "$_major" "$_minor" "$_patch"; do
    case "$_part" in
        ''|*[!0-9]*)
            echo "build-packages.sh: version component is not a decimal integer: $VERSION" >&2
            exit 1
            ;;
    esac
    if [ "${#_part}" -gt 3 ]; then
        echo "build-packages.sh: version component exceeds 999: $VERSION" >&2
        exit 1
    fi
    case "$_part" in
        0) ;;
        0?*)
            echo "build-packages.sh: version component has a leading zero: $VERSION" >&2
            exit 1
            ;;
    esac
done
BUILD=$((_major * 1000000 + _minor * 1000 + _patch))

for tool in dpkg-deb rpmbuild tar sha256sum install awk sed du sort; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "build-packages.sh: required tool missing: $tool" >&2
        exit 1
    fi
done

mkdir -p "$OUTDIR"
WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT INT TERM
PRODUCED=$WORKDIR/produced.txt
: > "$PRODUCED"

# Populate a payload tree mirroring the installed layout.
# $1 = payload root, $2 = directory holding the binaries.
# The binaries ship in the helper-writable versioned tree
# /usr/lib/sealrun/build-<BUILD>/ (signed-update amendment
# B): /usr/lib/sealrun/current points at the packaged build
# and /usr/bin holds symlinks through it. The prev symlink
# is deliberately not shipped; the first signed update
# creates it. Ownership of the tree contents is pinned by
# the maintainer scripts (deb, tarball) and by %attr (rpm).
stage_payload() {
    install -d -m 0750 "$1/usr/lib/sealrun" "$1/usr/lib/sealrun/build-$BUILD"
    install -m 0750 "$2/sealrun" "$1/usr/lib/sealrun/build-$BUILD/sealrun"
    install -m 0700 "$2/sealrun-helper" "$1/usr/lib/sealrun/build-$BUILD/sealrun-helper"
    printf '%s\n' "{\"version\":\"$VERSION\",\"build_number\":$BUILD,\"source\":\"package\"}" > "$1/usr/lib/sealrun/build-$BUILD/manifest.json"
    chmod 0640 "$1/usr/lib/sealrun/build-$BUILD/manifest.json"
    ln -s "build-$BUILD" "$1/usr/lib/sealrun/current"
    install -d -m 0755 "$1/usr/bin"
    ln -s ../lib/sealrun/current/sealrun "$1/usr/bin/sealrun"
    ln -s ../lib/sealrun/current/sealrun-helper "$1/usr/bin/sealrun-helper"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/systemd/sealrun.service" "$1/lib/systemd/system/sealrun.service"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/systemd/sealrun-helper.service" "$1/lib/systemd/system/sealrun-helper.service"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/systemd/sealrun-update-rollback.service" "$1/lib/systemd/system/sealrun-update-rollback.service"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/sysusers.d/sealrun.conf" "$1/usr/lib/sysusers.d/sealrun.conf"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/tmpfiles.d/sealrun.conf" "$1/usr/lib/tmpfiles.d/sealrun.conf"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/polkit/50-sealrun-helper.rules" "$1/usr/share/polkit-1/rules.d/50-sealrun-helper.rules"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/config.yaml.example" "$1/etc/sealrun/config.yaml.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/policy.yaml.example" "$1/etc/sealrun/policy.yaml.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/operator-trust.json.example" "$1/etc/sealrun/operator-trust.json.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/update-trust.json.example" "$1/etc/sealrun/update-trust.json.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/revocations-emergency.json.example" "$1/etc/sealrun/revocations-emergency.json.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/helper/allowlist.json.example" "$1/etc/sealrun-helper/allowlist.json.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/helper/operator-trust.json.example" "$1/etc/sealrun-helper/operator-trust.json.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/helper/revocations-emergency.json.example" "$1/etc/sealrun-helper/revocations-emergency.json.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/helper/update-trust.json.example" "$1/etc/sealrun-helper/update-trust.json.example"
    install -D -m 0644 "$SRC_ROOT/packaging/linux/examples/helper/revocations-update.json.example" "$1/etc/sealrun-helper/revocations-update.json.example"
    install -D -m 0644 "$SRC_ROOT/LICENSE" "$1/usr/share/doc/sealrun/LICENSE"
    install -D -m 0644 "$SRC_ROOT/docs/linux-packaging.md" "$1/usr/share/doc/sealrun/linux-packaging.md"
    install -d -m 0750 "$1/etc/sealrun" "$1/etc/sealrun/trust" "$1/etc/sealrun-helper"
    install -d -m 0700 "$1/var/lib/sealrun" "$1/var/lib/sealrun-helper"
    install -d -m 0750 "$1/var/lib/sealrun-helper-public"
    install -d -m 0770 "$1/var/lib/sealrun-update"
}

record() {
    printf '%s\n' "$1" >> "$PRODUCED"
}

for arch in $ARCHES; do
    case "$arch" in
        amd64)
            rpmarch=x86_64
            ;;
        arm64)
            rpmarch=aarch64
            ;;
        *)
            echo "build-packages.sh: unsupported architecture: $arch (want amd64 or arm64)" >&2
            exit 1
            ;;
    esac

    archbin=$BINDIR/$arch
    for bin in sealrun sealrun-helper; do
        if [ ! -x "$archbin/$bin" ]; then
            echo "build-packages.sh: missing executable binary: $archbin/$bin" >&2
            exit 1
        fi
    done

    # --- Debian package ---
    debroot=$WORKDIR/deb-$arch
    mkdir -p "$debroot"
    stage_payload "$debroot" "$archbin"
    mkdir -p "$debroot/DEBIAN"
    for script in preinst postinst prerm postrm; do
        sed -e "s/@SEALRUN_VERSION@/$VERSION/g" -e "s/@SEALRUN_BUILD@/$BUILD/g" \
            "$SRC_ROOT/packaging/linux/deb/$script" > "$debroot/DEBIAN/$script"
        chmod 0755 "$debroot/DEBIAN/$script"
    done
    size=$(du -sk --apparent-size "$debroot/etc" "$debroot/var" "$debroot/lib" "$debroot/usr" | awk '{ total += $1 } END { print total }')
    sed -e "s/@SEALRUN_VERSION@/$VERSION/g" -e "s/@SEALRUN_ARCH@/$arch/g" \
        "$SRC_ROOT/packaging/linux/deb/control.in" |
        awk -v size="$size" '/^Architecture:/ { print; print "Installed-Size: " size; next } { print }' \
        > "$debroot/DEBIAN/control"
    debname=sealrun_${VERSION}_${arch}.deb
    dpkg-deb --build --root-owner-group "$debroot" "$OUTDIR/$debname"
    record "$debname"

    # --- RPM package ---
    payload=$WORKDIR/payload-$arch
    mkdir -p "$payload"
    stage_payload "$payload" "$archbin"
    rpmroot=$WORKDIR/rpm-$arch
    mkdir -p "$rpmroot/BUILD" "$rpmroot/RPMS" "$rpmroot/SOURCES/payload" "$rpmroot/SPECS" "$rpmroot/SRPMS"
    cp -a "$payload/." "$rpmroot/SOURCES/payload/"
    rpmbuild -bb \
        --define "_topdir $rpmroot" \
        --define "sealrun_version $VERSION" \
        --define "sealrun_build $BUILD" \
        --target "$rpmarch" \
        "$SRC_ROOT/packaging/linux/rpm/sealrun.spec"
    rpmname=sealrun-$VERSION-1.$rpmarch.rpm
    cp "$rpmroot/RPMS/$rpmarch/$rpmname" "$OUTDIR/$rpmname"
    record "$rpmname"

    # --- Tarball ---
    topname=sealrun-$VERSION-linux-$arch
    tarroot=$WORKDIR/tar-$arch
    mkdir -p "$tarroot/$topname"
    stage_payload "$tarroot/$topname" "$archbin"
    install -m 0644 "$SRC_ROOT/packaging/linux/INSTALL.md" "$tarroot/$topname/INSTALL.md"
    tarname=$topname.tar.gz
    tar -czf "$OUTDIR/$tarname" \
        --sort=name --owner=0 --group=0 --numeric-owner \
        -C "$tarroot" "$topname"
    record "$tarname"
done

sort -o "$PRODUCED" "$PRODUCED"
: > "$OUTDIR/SHA256SUMS"
while IFS= read -r f; do
    (cd -- "$OUTDIR" >/dev/null && sha256sum "$f")
done < "$PRODUCED" >> "$OUTDIR/SHA256SUMS"

echo "build-packages.sh: built $VERSION artefacts in $OUTDIR"
cat "$OUTDIR/SHA256SUMS"
