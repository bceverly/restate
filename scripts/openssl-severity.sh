#!/usr/bin/env bash
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# What moving OpenSSL from OLD to NEW fixes, as OpenSSL itself rates it:
#
#   scripts/openssl-severity.sh OLD NEW
#
# Prints a line for each vulnerability fixed in between --
#   CVE-2026-9076 Low
# -- then, last, the highest severity among them: "severity critical",
# "high", "moderate", "low", or "none" when the release fixes nothing
# OpenSSL has published an advisory for.
#
# Read from OpenSSL's machine-readable advisories (github.com/openssl/
# release-metadata, secjson/: one CVE record each, its severity under
# metrics, and for each release line the version that fixes it). A CVE
# counts when the fix for OLD's line is newer than OLD and no newer than
# NEW. The repository is downloaded as one tarball, not file by file.
set -euo pipefail

OLD="${1:?usage: openssl-severity.sh OLD NEW}"
NEW="${2:?usage: openssl-severity.sh OLD NEW}"
LINE="${OLD%.*}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/openssl-severity.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

curl -fsSL --retry 3 -o "$WORK/meta.tar.gz" \
  https://codeload.github.com/openssl/release-metadata/tar.gz/refs/heads/main
tar -xzf "$WORK/meta.tar.gz" -C "$WORK"

# newer A B: whether version A is newer than B.
newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]; }

rank() {
  case "${1,,}" in
  critical) echo 4 ;; high) echo 3 ;; moderate) echo 2 ;; low) echo 1 ;; *) echo 0 ;;
  esac
}

worst=0
names=(none low moderate high critical)
for f in "$WORK"/release-metadata-*/secjson/CVE-*.json; do
  # The version that fixes it on this line, and its severity.
  read -r fixed severity < <(jq -r --arg line "$LINE." '
    .containers.cna as $c
    | ([$c.affected[]?.versions[]? | select(.version | startswith($line)) | .lessThan][0] // "")
      + " " + ([$c.metrics[]?.other?.content?.text // empty][0] // "unrated")' "$f") || continue
  [ -n "$fixed" ] || continue
  if newer "$fixed" "$OLD" && ! newer "$fixed" "$NEW"; then
    echo "$(basename "$f" .json) $severity"
    r="$(rank "$severity")"
    [ "$r" -le "$worst" ] || worst="$r"
  fi
done
echo "severity ${names[$worst]}"
