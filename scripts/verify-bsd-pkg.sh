#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Install a BSD package make bsd-pkg built, with the system's own tool, check
# what it put there, and remove it -- as a person installing it from the
# release would, on a machine with no restate on it already:
#
#   scripts/verify-bsd-pkg.sh PACKAGE [PROXY-PACKAGE]
#
# Run as root (sudo or doas). It refuses a machine that has restate under
# the prefix already (/usr/local, or pkgsrc's /usr/pkg on NetBSD), since
# removing the package would take that one too.
#
# PROXY-PACKAGE, restate-proxy's, is installed beside restate's once that has
# been checked, checked by what every package's verify runs
# (scripts/verify-proxy.sh), and removed. `verify-bsd-pkg.sh dist/restate-*`
# gives both, restate's first.
set -eu

PKG="${1:?usage: verify-bsd-pkg.sh PACKAGE [PROXY-PACKAGE]}"
PROXY_PKG="${2:-}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(cat "$REPO_ROOT/VERSION")"
case "$(uname -s)" in
  NetBSD) PREFIX=/usr/pkg ;;
  *) PREFIX=/usr/local ;;
esac
HOOKS="$PREFIX/libexec/restate/hooks"

ok()  { printf '  \033[92m✓\033[0m %s\n' "$*"; }
die() { printf '  \033[91m✗\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root: the package is installed and removed"
[ -f "$PKG" ] || die "no such package: $PKG"
case "$PKG" in
  /*) ;;
  *) PKG="$PWD/$PKG" ;;
esac
[ ! -e "$PREFIX/sbin/restate" ] || die "$PREFIX/sbin/restate is there already"
if [ -n "$PROXY_PKG" ]; then
  [ -f "$PROXY_PKG" ] || die "no such package: $PROXY_PKG"
  case "$PROXY_PKG" in
    /*) ;;
    *) PROXY_PKG="$PWD/$PROXY_PKG" ;;
  esac
  case "$(basename "$PROXY_PKG")" in
    restate-proxy-*) ;;
    *) die "$PROXY_PKG is not restate-proxy's package" ;;
  esac
  [ ! -e "$PREFIX/sbin/restate-proxy" ] || die "$PREFIX/sbin/restate-proxy is there already"
fi

case "$(uname -s)" in
FreeBSD)
  pkg add "$PKG"
  remove() { pkg delete -y restate; }
  mandir="$PREFIX/share/man"
  ;;
OpenBSD)
  # Not signed by OpenBSD's means: the release's checksums and attestation
  # are what vouch for it.
  # pkg_add takes the package's name from the file's and refuses a file
  # named otherwise, so the release's name (with its system and release in
  # it) is installed from a copy named as the package is.
  named="$(mktemp -d "${TMPDIR:-/tmp}/restate-verify.XXXXXX")"
  trap 'rm -rf "$named"' EXIT
  cp "$PKG" "$named/restate-$VERSION.tgz"
  pkg_add -D unsigned "$named/restate-$VERSION.tgz"
  remove() { pkg_delete restate; }
  mandir="$PREFIX/man"
  ;;
NetBSD)
  pkg_add "$PKG"
  remove() { pkg_delete restate; }
  mandir="$PREFIX/man"
  ;;
*)
  die "not a BSD: $(uname -s)"
  ;;
esac

# Exactly VERSION from a release's tarball; VERSION-dev from a checkout.
got="$("$PREFIX/sbin/restate" --version | head -n 1)"
case "$got" in
  "restate $VERSION" | "restate $VERSION-dev") ;;
  *) die "installed restate says \"$got\", not restate $VERSION" ;;
esac
ok "it runs: $got"
"$PREFIX/sbin/restate" --version | grep -q '^Cryptography: OpenSSL .* self-test passed$' ||
  die "restate's OpenSSL self-test did not pass: $("$PREFIX/sbin/restate" --version | tail -n +4)"
ok "its OpenSSL passes its ML-KEM self-test"
[ -f "$mandir/man8/restate.8" ] || die "no manual page at $mandir/man8/restate.8"
ok "its manual page is at $mandir/man8/restate.8"
# restate runs only hooks root owns that no one else may write: the package's
# must be such, whoever built it.
bad="$(find "$PREFIX/sbin/restate" "$HOOKS" \( ! -user 0 -o -perm -020 -o -perm -002 \) -print)"
[ -z "$bad" ] || die "not root's alone: $bad"
[ -x "$HOOKS/postgresql" ] || die "no hooks in $HOOKS"
ok "it and its hooks are root's, and no one else's to write"
"$PREFIX/sbin/restate" features --json > /dev/null
ok "restate features runs"

if [ -n "$PROXY_PKG" ]; then
  case "$(uname -s)" in
  FreeBSD)
    pkg add "$PROXY_PKG"
    proxy_user=restate-proxy
    proxy_rc="$PREFIX/etc/rc.d/restate_proxy"
    proxy_remove() { pkg delete -y restate-proxy; }
    ;;
  OpenBSD)
    cp "$PROXY_PKG" "$named/restate-proxy-$VERSION.tgz"
    pkg_add -D unsigned "$named/restate-proxy-$VERSION.tgz"
    proxy_user=_restate-proxy
    proxy_rc=/etc/rc.d/restate_proxy
    proxy_remove() { pkg_delete restate-proxy; }
    ;;
  NetBSD)
    pkg_add "$PROXY_PKG"
    proxy_user=restate-proxy
    proxy_rc="$PREFIX/share/examples/rc.d/restate_proxy"
    proxy_remove() { pkg_delete restate-proxy; }
    ;;
  esac
  [ -d /etc/restate/proxy.d ] || die "the package did not make /etc/restate/proxy.d"
  bad="$(find "$PREFIX/sbin/restate-proxy" \( ! -user 0 -o -perm -020 -o -perm -002 \) -print)"
  [ -z "$bad" ] || die "not root's alone: $bad"
  sh "$REPO_ROOT/scripts/verify-proxy.sh" "$PREFIX/sbin" "$proxy_user" "$proxy_rc"
  proxy_remove
  [ ! -e "$PREFIX/sbin/restate-proxy" ] || die "removing restate-proxy left $PREFIX/sbin/restate-proxy"
  [ ! -e "$proxy_rc" ] || die "removing restate-proxy left $proxy_rc"
  ok "restate-proxy installed, checked and removed"
fi

remove
[ ! -e "$PREFIX/sbin/restate" ] || die "removing the package left $PREFIX/sbin/restate"
[ ! -e "$PREFIX/libexec/restate" ] || die "removing the package left $PREFIX/libexec/restate"
ok "removed, and nothing of it left"
