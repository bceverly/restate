#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# restate's macOS installer package, in two steps:
#
#   scripts/build-macos-pkg.sh stage DIR
#       build restate and restate-proxy for this Mac's processor and install
#       them into DIR as the package lays them out: the programs in
#       /usr/local/sbin, the manuals in /usr/local/share/man/man8, the hooks
#       in /usr/local/libexec/restate/hooks, /etc/restate/jobs.d and
#       /etc/restate/proxy.d (under private/etc: /etc is a symlink to it,
#       which a package must not replace).
#
#   scripts/build-macos-pkg.sh package OUTDIR STAGE...
#       one package from one or more stages, each another processor's (the
#       release's arm64 and x86_64): each program made one universal binary
#       of them with lipo, the rest taken from the first. Writes
#         OUTDIR/restate-VERSION-macos-universal.pkg      (or -ARCH, from one)
#         OUTDIR/restate-VERSION-macos-universal.tar.gz   the same files
#
# `make macos-pkg` does both for this Mac alone.
#
# restate and restate-proxy link OpenSSL statically -- the pinned one, built
# from its source (scripts/openssl.sh) -- so the package needs nothing of
# Homebrew's to build or to run, and nothing beyond the system's C library.
#
# Signed with restate's Apple Developer ID where RESTATE_SIGN_APP and
# RESTATE_SIGN_INSTALLER name the identities (and RESTATE_KEYCHAIN the
# keychain holding them: scripts/macos-sign.sh setup, on the release's
# runner): each program with the hardened runtime and a timestamp, as
# notarization requires, and the package with productsign. A Developer ID
# signature's designated requirement is the same in every release, so Full
# Disk Access given to restate stays given across upgrades.
#
# Without them -- `make macos-pkg`, or a release with no signing secrets --
# the package is unsigned, and the programs in it are signed ad hoc, each
# half of each universal binary: lipo keeps only the arm64 half's linker
# signature and the x86_64 half has none, and a program not signed whole can
# never be given Full Disk Access -- macOS records a cdhash for it that
# matches neither half. An ad-hoc signature is new with every build, so an
# upgrade needs its Full Disk Access entry removed and added again.
# `sudo installer -pkg FILE -target /` installs it all the same; the
# release's checksums and its signed build-provenance attestation vouch for
# it. Everything in it is root's, which is what lets
# restate, run as root, run its own hooks. /usr/local/libexec/restate/uninstall
# removes it: macOS's installer has no way to.
set -eu

ID=com.github.bceverly.restate
PREFIX=/usr/local
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

info() { printf '  \033[96m→\033[0m %s\n' "$*"; }
ok()   { printf '  \033[92m✓\033[0m %s\n' "$*"; }
die()  { printf '  \033[91m✗\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || die "this builds macOS's package, on macOS"
VERSION="$(cat "$REPO_ROOT/VERSION")"

absolute() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$PWD" "$1" ;;
  esac
}

stage() {
  dir="$(absolute "$1")"
  [ ! -e "$dir" ] || die "$dir is there already"
  cd "$REPO_ROOT"
  info "restate and restate-proxy $VERSION for $(uname -m)"
  make --no-print-directory build proxy VERSION="$VERSION" > /dev/null
  # Nothing of Homebrew's left to load: the system's libraries alone.
  for p in bin/restate bin/restate-proxy; do
    if otool -L "$p" | tail -n +2 | grep -v -E '^[[:space:]]+/(usr/lib|System/Library)/' |
      grep -q .; then
      otool -L "$p" >&2
      die "$p loads a library macOS does not have"
    fi
  done
  make --no-print-directory install-tree install-proxy-tree DESTDIR="$dir" prefix="$PREFIX" \
    sysconfdir=/private/etc VERSION="$VERSION" > /dev/null
  install -m 0755 "$REPO_ROOT/packaging/macos/uninstall" "$dir$PREFIX/libexec/restate/uninstall"
  ok "staged in $dir"
}

# A program signed with the Developer ID, or ad hoc without one.
sign_program() {
  if [ -n "${RESTATE_SIGN_APP:-}" ]; then
    if [ -n "${RESTATE_KEYCHAIN:-}" ]; then
      set -- "$1" "$2" --keychain "$RESTATE_KEYCHAIN"
    fi
    file="$1"
    ident="$2"
    shift 2
    codesign --force --sign "$RESTATE_SIGN_APP" "$@" --options runtime --timestamp \
      --identifier "$ident" "$file" || die "codesign failed on $file"
  else
    codesign --force --sign - --identifier "$2" "$1" || die "codesign failed on $1"
  fi
}

package() {
  out="$(absolute "$1")"
  shift
  [ "$#" -ge 1 ] || die "usage: build-macos-pkg.sh package OUTDIR STAGE..."
  first="$(absolute "$1")"
  work="$(mktemp -d "${TMPDIR:-/tmp}/restate-macos-pkg.XXXXXX")"
  trap 'rm -rf "$work"' EXIT INT TERM
  mkdir -p "$out"

  # The first stage whole, then each program made one binary of every
  # stage's.
  root="$work/root"
  cp -R "$first" "$root"
  archs=""
  for prog in restate restate-proxy; do
    slices=""
    for s in "$@"; do
      s="$(absolute "$s")"
      [ -x "$s$PREFIX/sbin/$prog" ] || die "$s has no $PREFIX/sbin/$prog"
      slices="$slices $s$PREFIX/sbin/$prog"
    done
    # shellcheck disable=SC2086  # the paths have no spaces: mktemp's and ours
    lipo -create $slices -output "$root$PREFIX/sbin/$prog"
    chmod 0755 "$root$PREFIX/sbin/$prog"
    # Signed whole, so Full Disk Access can be given to it.
    sign_program "$root$PREFIX/sbin/$prog" "$ID.$prog"
    archs="$(lipo -archs "$root$PREFIX/sbin/$prog")"
  done
  case "$archs" in
    *" "*) kind=universal ;;
    *) kind="$archs" ;;
  esac
  info "restate $VERSION for macOS: $archs"

  name="restate-$VERSION-macos-$kind"
  # --ownership recommended: every file root's and wheel's in the package,
  # whoever built it.
  pkgbuild --root "$root" --identifier "$ID" --version "$VERSION" --install-location / \
    --ownership recommended "$work/raw.pkg" > /dev/null
  # The payload holds the directories its files are in, /usr/local's among
  # them, and pkgbuild has the installer overwrite what is there with their
  # permissions: a /usr/local Homebrew owns, on an Intel Mac, made root's.
  # The package's own files and directories are made as it says; what is
  # there already is left as it is.
  pkgutil --expand "$work/raw.pkg" "$work/expanded"
  sed 's/overwrite-permissions="true"/overwrite-permissions="false"/' \
    "$work/expanded/PackageInfo" > "$work/PackageInfo"
  grep -q 'overwrite-permissions="false"' "$work/PackageInfo" ||
    die "pkgbuild's PackageInfo has no overwrite-permissions to turn off"
  mv "$work/PackageInfo" "$work/expanded/PackageInfo"
  rm -f "$out/$name.pkg"
  pkgutil --flatten "$work/expanded" "$work/flat.pkg"
  if [ -n "${RESTATE_SIGN_INSTALLER:-}" ]; then
    if [ -n "${RESTATE_KEYCHAIN:-}" ]; then
      set -- --keychain "$RESTATE_KEYCHAIN"
    else
      set --
    fi
    productsign --sign "$RESTATE_SIGN_INSTALLER" "$@" --timestamp "$work/flat.pkg" \
      "$out/$name.pkg" > /dev/null || die "productsign failed"
    ok "the package signed as $RESTATE_SIGN_INSTALLER"
  else
    mv "$work/flat.pkg" "$out/$name.pkg"
  fi
  # The same files, for those who would rather not run an installer: tar
  # them out as root with -p, from /.
  ( cd "$root" && tar --uid 0 --gid 0 -czf "$out/$name.tar.gz" usr private )
  ok "$out/$name.pkg"
  ok "$out/$name.tar.gz"
}

case "${1:-}" in
  stage)
    [ "$#" -eq 2 ] || die "usage: build-macos-pkg.sh stage DIR"
    stage "$2"
    ;;
  package)
    shift
    package "$@"
    ;;
  *)
    die "usage: build-macos-pkg.sh stage DIR | package OUTDIR STAGE..."
    ;;
esac
