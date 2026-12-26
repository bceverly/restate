#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Install restate's macOS package as a user would, check it, and remove it
# with its own uninstall, as the release does on a clean runner:
#
#   sudo scripts/verify-macos-pkg.sh restate-VERSION-macos-universal.pkg [ARCHS [signed]]
#
# ARCHS, "arm64 x86_64" for the release's, is what each program must hold.
# "signed": the package must be signed with a Developer ID Installer
# identity and carry Apple's notarization ticket, and each program be signed
# with a Developer ID Application identity and the hardened runtime
# (scripts/macos-sign.sh); its designated requirement is printed.
# It refuses a Mac with restate in /usr/local/sbin already, since removing
# the package would take that one too.
set -eu

PKG="${1:?usage: verify-macos-pkg.sh PACKAGE [ARCHS]}"
WANT_ARCHS="${2:-}"
SIGNED="${3:-}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(cat "$REPO_ROOT/VERSION")"
PREFIX=/usr/local
ID=com.github.bceverly.restate

ok()  { printf '  \033[92m✓\033[0m %s\n' "$*"; }
die() { printf '  \033[91m✗\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run it as root (sudo)"
[ -f "$PKG" ] || die "no such package: $PKG"
[ ! -e "$PREFIX/sbin/restate" ] || die "$PREFIX/sbin/restate is there already"

if [ "$SIGNED" = signed ]; then
  pkgutil --check-signature "$PKG" | grep -q 'Developer ID Installer: ' ||
    die "$PKG is not signed with a Developer ID Installer identity"
  xcrun stapler validate "$PKG" > /dev/null || die "$PKG has no valid notarization ticket"
  spctl --assess --type install "$PKG" 2> /dev/null ||
    die "Gatekeeper refuses $PKG: $(spctl --assess -vv --type install "$PKG" 2>&1)"
  ok "signed with a Developer ID, notarized, and Gatekeeper accepts it"
fi

# What is there already is left as it was: /usr/local's owner and mode (a
# Homebrew's, on an Intel Mac) among them.
before="$(stat -f '%Su:%Sg %Lp' /usr/local 2> /dev/null || echo none)"
installer -pkg "$PKG" -target / > /dev/null || die "installer refused $PKG"
after="$(stat -f '%Su:%Sg %Lp' /usr/local)"
[ "$before" = none ] || [ "$before" = "$after" ] ||
  die "installing it changed /usr/local from $before to $after"
ok "installed $(basename "$PKG")"

got="$("$PREFIX/sbin/restate" --version | head -1)"
case "$got" in
  *"$VERSION"*) ;;
  *) die "restate --version says $got, not $VERSION" ;;
esac
ok "it runs: $got"
"$PREFIX/sbin/restate" --version | grep -q '^Cryptography: OpenSSL .* self-test passed$' ||
  die "restate's OpenSSL self-test did not pass: $("$PREFIX/sbin/restate" --version | tail -n +4)"
ok "its OpenSSL passes its ML-KEM self-test"
got="$("$PREFIX/sbin/restate-proxy" --version)"
case "$got" in
  *"$VERSION"*) ;;
  *) die "restate-proxy --version says $got, not $VERSION" ;;
esac
ok "restate-proxy runs: $got"
"$PREFIX/sbin/restate-proxy" --features > /dev/null || die "restate-proxy --features failed"

for p in restate restate-proxy; do
  archs="$(lipo -archs "$PREFIX/sbin/$p")"
  for a in $WANT_ARCHS; do
    case " $archs " in
      *" $a "*) ;;
      *) die "$p holds $archs, not $a" ;;
    esac
  done
  # Nothing of Homebrew's, or anyone's, to load: macOS's own libraries.
  # Each processor's half by itself: otool -L of a universal file heads each
  # half's list with a line of its own, "FILE (architecture A):".
  for a in $archs; do
    other="$(otool -arch "$a" -L "$PREFIX/sbin/$p" | tail -n +2 |
      grep -v -E '^[[:space:]]+/(usr/lib|System/Library)/' || true)"
    [ -z "$other" ] || die "$p ($a) loads a library macOS does not have: $other"
    # Signed, each half: a half without a signature never gets Full Disk
    # Access (scripts/build-macos-pkg.sh).
    codesign --verify --strict --arch "$a" "$PREFIX/sbin/$p" 2> /dev/null ||
      die "$p ($a) is not signed: Full Disk Access could never be given to it"
  done
done
if [ "$SIGNED" = signed ]; then
  for p in restate restate-proxy; do
    info="$(codesign -d -vv "$PREFIX/sbin/$p" 2>&1)"
    printf '%s\n' "$info" | grep -q '^Authority=Developer ID Application: ' ||
      die "$p is not signed with a Developer ID Application identity"
    printf '%s\n' "$info" | grep -q 'flags=.*runtime' ||
      die "$p is not signed with the hardened runtime"
    printf '%s\n' "$info" | grep -q '^Timestamp=' || die "$p's signature has no timestamp"
    # What a Full Disk Access or other privacy grant is checked against.
    printf '  %s: ' "$p"
    codesign -d -r- "$PREFIX/sbin/$p" 2>&1 | sed -n 's/^designated => //p'
  done
fi
held="${WANT_ARCHS:-$(uname -m)}"
ok "each holds $held, signed, and loads only macOS's libraries"

HOOKS="$PREFIX/libexec/restate/hooks"
bad="$(find "$PREFIX/sbin/restate" "$PREFIX/sbin/restate-proxy" "$HOOKS" \
  \( ! -user 0 -o -perm -020 -o -perm -002 \) -print)"
[ -z "$bad" ] || die "not root's alone: $bad"
[ -x "$HOOKS/postgresql" ] || die "no hooks in $HOOKS"
ok "it and its hooks are root's, and no one else's to write"
"$PREFIX/sbin/restate" features --json > /dev/null || die "restate features failed"
ok "restate features runs"
[ -f "$PREFIX/share/man/man8/restate.8" ] || die "no manual page"
man -w restate > /dev/null 2>&1 || die "man does not find restate(8)"
ok "its manual page is found"
[ -d /etc/restate/jobs.d ] && [ -d /etc/restate/proxy.d ] || die "no /etc/restate/jobs.d or proxy.d"
[ -L /etc ] || die "/etc is no longer a symlink: the package replaced it"
ok "/etc/restate made, through /etc's symlink"

"$PREFIX/libexec/restate/uninstall" > /dev/null || die "its uninstall failed"
[ ! -e "$PREFIX/sbin/restate" ] || die "$PREFIX/sbin/restate is still there"
[ ! -e "$PREFIX/sbin/restate-proxy" ] || die "$PREFIX/sbin/restate-proxy is still there"
[ ! -e "$PREFIX/libexec/restate" ] || die "$PREFIX/libexec/restate is still there"
! pkgutil --pkg-info "$ID" > /dev/null 2>&1 || die "the installer still knows $ID"
ok "its uninstall removes it"
