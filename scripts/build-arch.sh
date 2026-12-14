#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Build restate's Arch Linux packages on the Arch this runs on, with makepkg:
#
#   scripts/build-arch.sh [TARBALL] [OUTDIR]
#
# TARBALL is restate-VERSION.tar.gz, the release's (default: one made from
# this tree, scripts/source-tarball.sh); OUTDIR (default dist) gets
#
#   restate-VERSION-1-archlinux-ARCH.pkg.tar.zst         the program, its hooks
#   restate-proxy-VERSION-1-archlinux-ARCH.pkg.tar.zst   the proxy
#
# named for the architecture they were built on. Run as root, in a throwaway
# container: it installs what the build needs with pacman, then builds as a
# user of its own, since makepkg will not run as root.
#
# Not signed: Arch's own packages are signed by Arch's packagers, which these
# are not. pacman -U installs them, the release's checksums and attestation
# vouching for them instead.
set -eu

TARBALL="${1:-}"
OUTDIR="${2:-dist}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(cat "$REPO_ROOT/VERSION")"

ok()  { printf '  \033[92m✓\033[0m %s\n' "$*"; }
die() { printf '  \033[91m✗\033[0m %s\n' "$*" >&2; exit 1; }

[ -f /etc/arch-release ] || die "not Arch Linux"
[ "$(id -u)" = 0 ] || die "run as root"
# base-devel for makepkg and the compiler; perl for OpenSSL's build; what
# the packages depend on, which makepkg checks is installed before it builds.
pacman -Syu --noconfirm --needed base-devel perl gnupg gzip > /dev/null
mkdir -p "$OUTDIR"
case "$OUTDIR" in
  /*) ;;
  *) OUTDIR="$PWD/$OUTDIR" ;;
esac
WORK="$(mktemp -d "${TMPDIR:-/tmp}/restate-arch.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/build" "$WORK/packages"

if [ -n "$TARBALL" ]; then
  cp "$TARBALL" "$WORK/build/restate-$VERSION.tar.gz"
else
  "$REPO_ROOT/scripts/source-tarball.sh" "$WORK/build/restate-$VERSION.tar.gz"
fi
sum="$(sha256sum "$WORK/build/restate-$VERSION.tar.gz" | cut -d' ' -f1)"
sed -e "s|@VERSION@|$VERSION|g" -e "s|@SHA256@|$sum|g" \
  "$REPO_ROOT/packaging/arch/PKGBUILD.in" > "$WORK/build/PKGBUILD"

# makepkg refuses root: a user for the build alone.
id restate-build > /dev/null 2>&1 || useradd -r -m -d "$WORK/home" restate-build
chown -R restate-build "$WORK"
( cd "$WORK/build" &&
  runuser -u restate-build -- env PKGDEST="$WORK/packages" makepkg -f --noconfirm )

arch="$(uname -m)"
made=""
for f in "$WORK"/packages/restate-*.pkg.tar.zst; do
  name="$(basename "$f" .pkg.tar.zst)"
  # NAME-VERSION-1-ARCH, named for Arch too beside the other systems' packages.
  stem="${name%-*}"
  to="$stem-archlinux-$arch.pkg.tar.zst"
  cp "$f" "$OUTDIR/$to"
  made="$made$to "
done
[ -n "$made" ] || die "makepkg made no package"
ok "${made}in $OUTDIR"
