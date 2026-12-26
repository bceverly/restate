#!/bin/sh
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# The macOS paragraph of a release's notes, between markers, so that a
# package built after the release was published can be added to it later
# (.github/workflows/release.yml: sign, publish, macos-late).
#
#   macos-release-note.sh STATE VERSION      print the paragraph
#   macos-release-note.sh replace FILE VERSION
#                                            put the "added" paragraph in
#                                            place of FILE's, in place
#
# STATE:
#   included      the package is in the release, under its one attestation
#   added         the package was added after the release, with its own
#   no-runner     not in the release yet: GitHub had no macOS runner for it
#   build-failed  not in the release yet: its build failed
#   tests-failed  not in this release: restate's tests failed on macOS
#
# MACOS_SIGNED=yes (the repository variable the release passes) says the
# package is signed with restate's Developer ID and notarized by Apple.

set -eu

BEGIN='<!-- restate-macos -->'
END='<!-- /restate-macos -->'

usage() {
  echo "usage: $0 included|added|no-runner|build-failed|tests-failed VERSION" >&2
  echo "       $0 replace FILE VERSION" >&2
  exit 2
}

install_text() {
  if [ "${MACOS_SIGNED:-}" = yes ]; then
    how="signed with restate's Developer ID and notarized by Apple"
  else
    how="unsigned: the checksums and the attestation vouch for it"
  fi
  cat <<EOF
Install on macOS 15 or later, Apple silicon or Intel, from the
package here ($how), which puts restate and restate-proxy in
/usr/local/sbin, root's:

    sudo installer -pkg restate-$1-macos-universal.pkg -target /

and remove it with sudo /usr/local/libexec/restate/uninstall. Give
restate, or what runs it, Full Disk Access.
EOF
}

note() {
  printf '%s\n' "$BEGIN"
  case "$1" in
    included)
      install_text "$2"
      ;;
    added)
      install_text "$2"
      cat <<EOF

The macOS package was added after the rest of this release, with its
own lines in SHA256SUMS and its own attestation; offline, check it with

    gh attestation verify restate-$2-macos-universal.pkg --repo bceverly/restate \\
        --bundle restate-$2-macos.sigstore.json
EOF
      ;;
    no-runner)
      cat <<EOF
The macOS package is not in this release yet: GitHub had no macOS
runner for it in time. It is added here, with its checksums and its
attestation, when it has been built.
EOF
      ;;
    build-failed)
      cat <<EOF
The macOS package is not in this release yet: its build failed. It is
added here, with its checksums and its attestation, if a rebuild
succeeds.
EOF
      ;;
    tests-failed)
      cat <<EOF
There is no macOS package in this release: restate's tests failed on
macOS for this commit.
EOF
      ;;
    *) usage ;;
  esac
  printf '%s\n' "$END"
}

[ $# -ge 2 ] || usage
if [ "$1" = replace ]; then
  [ $# -eq 3 ] || usage
  FILE=$2
  grep -qxF "$BEGIN" "$FILE" || {
    echo "$0: $FILE has no macOS paragraph to replace" >&2
    exit 1
  }
  NEW=$(note added "$3")
  # Through the environment, not -v: -v would take its backslashes as
  # escapes.
  NEW="$NEW" awk -v b="$BEGIN" -v e="$END" '
    $0 == b { print ENVIRON["NEW"]; skip = 1; next }
    skip && $0 == e { skip = 0; next }
    !skip { print }
  ' "$FILE" > "$FILE.new"
  mv "$FILE.new" "$FILE"
else
  [ $# -eq 2 ] || usage
  note "$1" "$2"
fi
