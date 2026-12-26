#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Signing restate's macOS package with its Apple Developer ID, and having
# Apple notarize it, on the release's macOS runner:
#
#   scripts/macos-sign.sh setup
#       a keychain of the job's own, in $RUNNER_TEMP, holding the Developer
#       ID Application and Developer ID Installer certificates; writes
#       RESTATE_KEYCHAIN, RESTATE_SIGN_APP and RESTATE_SIGN_INSTALLER to
#       $GITHUB_ENV, which scripts/build-macos-pkg.sh signs with.
#         APPLE_DEVID_APP_P12        the Application certificate and key, .p12, base64
#         APPLE_DEVID_INSTALLER_P12  the Installer certificate and key, .p12, base64
#         APPLE_P12_PASSWORD         the password both .p12 files were exported with
#         APPLE_TEAM_ID              optional: the team both must be issued to
#
#   scripts/macos-sign.sh notarize PKG
#       PKG sent to Apple's notary service, waited for, and the ticket
#       stapled to it, with an App Store Connect API key:
#         APPLE_NOTARY_KEY_P8        the key, AuthKey_ID.p8 as Apple gave it, or base64
#         APPLE_NOTARY_KEY_ID        its key ID
#         APPLE_NOTARY_ISSUER_ID     its issuer ID
# (The same names as SysManage's releases use, so one set of values serves
# both.)
#       The programs in it are notarized with it: the same programs in the
#       release's tarball pass Gatekeeper too, asked of Apple online, since a
#       ticket cannot be stapled to a program by itself.
#
#   scripts/macos-sign.sh cleanup
#       the keychain, and anything of the keys' left in $RUNNER_TEMP, removed.
#
# The secrets are never on a command line nor in the log: each is written to
# a file only its owner can read, in $RUNNER_TEMP, and removed once used.
set -eu

ok()   { printf '  \033[92m✓\033[0m %s\n' "$*"; }
die()  { printf '  \033[91m✗\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || die "this signs on macOS"
: "${RUNNER_TEMP:?RUNNER_TEMP is not set}"
KC="$RUNNER_TEMP/restate-signing.keychain-db"

need() {
  for v in "$@"; do
    eval "val=\${$v:-}"
    # shellcheck disable=SC2154  # set by the eval
    [ -n "$val" ] || die "$v is not set: the release has no Apple signing secrets"
  done
}

# The one identity of `kind` ("Developer ID Application") in the keychain.
identity() {
  # -p basic lists the Installer identity, which the default policy may not.
  { security find-identity -v "$KC"; security find-identity -v -p basic "$KC"; } |
    sed -n "s/^.*\"\\($1: .*\\)\"\$/\\1/p" | sort -u | head -n 1
}

setup() {
  need APPLE_DEVID_APP_P12 APPLE_DEVID_INSTALLER_P12 APPLE_P12_PASSWORD
  [ -n "${GITHUB_ENV:-}" ] || die "GITHUB_ENV is not set"
  umask 077
  pw="$(openssl rand -hex 24)"
  rm -f "$KC"
  security create-keychain -p "$pw" "$KC"
  security set-keychain-settings -lut 7200 "$KC"
  security unlock-keychain -p "$pw" "$KC"
  for which in APPLE_DEVID_APP_P12 APPLE_DEVID_INSTALLER_P12; do
    f="$RUNNER_TEMP/restate-$which.p12"
    eval "printf '%s' \"\$$which\"" | base64 --decode > "$f" || die "$which is not base64"
    security import "$f" -k "$KC" -f pkcs12 -P "$APPLE_P12_PASSWORD" \
      -T /usr/bin/codesign -T /usr/bin/productsign > /dev/null ||
      die "$which could not be imported (is APPLE_P12_PASSWORD its?)"
    rm -f "$f"
  done
  # codesign and productsign may use the keys without asking.
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pw" "$KC" > /dev/null
  # Searched, after the user's own keychains, for the certificates' chain.
  # shellcheck disable=SC2046  # the list is the user's keychain paths, quoted by security
  security list-keychains -d user -s "$KC" $(security list-keychains -d user | tr -d '"')
  app="$(identity 'Developer ID Application')"
  inst="$(identity 'Developer ID Installer')"
  [ -n "$app" ] || die "APPLE_DEVID_APP_P12 holds no Developer ID Application identity"
  [ -n "$inst" ] || die "APPLE_DEVID_INSTALLER_P12 holds no Developer ID Installer identity"
  # Optional: the team the certificates must be, as SysManage's checks too.
  if [ -n "${APPLE_TEAM_ID:-}" ]; then
    for i in "$app" "$inst"; do
      case "$i" in
        *"($APPLE_TEAM_ID)") ;;
        *) die "$i is not team $APPLE_TEAM_ID's" ;;
      esac
    done
  fi
  {
    echo "RESTATE_KEYCHAIN=$KC"
    echo "RESTATE_SIGN_APP=$app"
    echo "RESTATE_SIGN_INSTALLER=$inst"
  } >> "$GITHUB_ENV"
  ok "signing as $app"
  ok "and the package as $inst"
}

notarize() {
  pkg="$1"
  [ -f "$pkg" ] || die "no such package: $pkg"
  need APPLE_NOTARY_KEY_P8 APPLE_NOTARY_KEY_ID APPLE_NOTARY_ISSUER_ID
  umask 077
  key="$RUNNER_TEMP/restate-notary.p8"
  out="$RUNNER_TEMP/restate-notary.json"
  # As Apple gave it, or that base64'd.
  case "$APPLE_NOTARY_KEY_P8" in
    *"-----BEGIN PRIVATE KEY-----"*) printf '%s\n' "$APPLE_NOTARY_KEY_P8" > "$key" ;;
    *) printf '%s' "$APPLE_NOTARY_KEY_P8" | base64 --decode > "$key" ||
         die "APPLE_NOTARY_KEY_P8 is neither a .p8 key nor base64 of one" ;;
  esac
  # Apple usually answers in minutes; the job's own timeout bounds it too.
  if ! xcrun notarytool submit "$pkg" --key "$key" --key-id "$APPLE_NOTARY_KEY_ID" \
    --issuer "$APPLE_NOTARY_ISSUER_ID" --wait --timeout 25m --output-format json > "$out"; then
    cat "$out" >&2 || true
  fi
  status="$(plutil -extract status raw -o - "$out" 2> /dev/null || echo none)"
  id="$(plutil -extract id raw -o - "$out" 2> /dev/null || true)"
  if [ "$status" != Accepted ]; then
    # Apple's reasons, file by file.
    [ -z "$id" ] || xcrun notarytool log "$id" --key "$key" --key-id "$APPLE_NOTARY_KEY_ID" \
      --issuer "$APPLE_NOTARY_ISSUER_ID" >&2 || true
    rm -f "$key"
    die "Apple did not notarize $(basename "$pkg"): $status"
  fi
  rm -f "$key"
  ok "notarized by Apple ($id)"
  xcrun stapler staple "$pkg" > /dev/null || die "the ticket could not be stapled to $pkg"
  xcrun stapler validate "$pkg" > /dev/null || die "the stapled ticket does not validate"
  ok "its ticket stapled to $(basename "$pkg")"
}

cleanup() {
  if [ -f "$KC" ]; then
    security delete-keychain "$KC" || true
  fi
  rm -f "$RUNNER_TEMP"/restate-*.p12 "$RUNNER_TEMP/restate-notary.p8"
  ok "the signing keychain removed"
}

case "${1:-}" in
  setup)
    [ "$#" -eq 1 ] || die "usage: macos-sign.sh setup"
    setup
    ;;
  notarize)
    [ "$#" -eq 2 ] || die "usage: macos-sign.sh notarize PKG"
    notarize "$2"
    ;;
  cleanup)
    [ "$#" -eq 1 ] || die "usage: macos-sign.sh cleanup"
    cleanup
    ;;
  *)
    die "usage: macos-sign.sh setup | notarize PKG | cleanup"
    ;;
esac
