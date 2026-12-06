#!/usr/bin/env bash
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Keep a pinned third-party source current, within its release line:
#
#   scripts/pin-update.sh current PIN        the version PIN names
#   scripts/pin-update.sh newest PIN         the newest release of PIN's line
#   scripts/pin-update.sh fetch PIN VERSION DIR
#                                            download VERSION into DIR and
#                                            check it; print its SHA-256
#   scripts/pin-update.sh set PIN VERSION SHA256
#                                            rewrite PIN's version, sha256
#                                            and url for VERSION
#
# Generic, for any pin file of this form (third_party/openssl.pin is one):
#
#   version 3.5.10                    what is built now
#   sha256  <64 hex digits>           of the asset, as downloaded
#   url     https://...               where it is downloaded from
#   line    3.5                       the release line followed: 3.5.N only
#   github  OWNER/REPO                where the releases are published
#   tag     openssl-{version}         each release's tag
#   asset   openssl-{version}.tar.gz  the release asset that is the source
#   keys    https://...               the OpenPGP certificates to check with
#   signer  <40 hex digits>           a primary key fingerprint whose
#                                     signature is accepted (one per line)
#
# Nothing is accepted on the strength of a checksum from the same place as
# the file: a release counts only if ASSET.asc is a good signature by a key
# whose primary fingerprint is a `signer` -- read from gpgv's VALIDSIG, so a
# new signing subkey of the same primary key is accepted and any other key
# refused, whatever `keys` happens to hold -- and the publisher's
# ASSET.sha256, where there is one, agrees.
#
# The newest release is asked of GitHub's API: a draft, a prerelease, or a
# tag outside `line` (3.6.0, 3.5.11-alpha1) is never one. GH_TOKEN or
# GITHUB_TOKEN, when set, is sent with the requests, for the rate limit.
set -euo pipefail

die() { echo "pin-update.sh: $*" >&2; exit 1; }

field() { sed -n "s/^$2[[:space:]][[:space:]]*//p" "$1" | head -1; }

expand() { printf '%s' "${1//\{version\}/$2}"; }

curl_get() {
  local token="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
  if [ -n "$token" ] && [[ "$1" == https://api.github.com/* ]]; then
    curl -fsSL --retry 3 -H "Authorization: Bearer $token" "$@"
  else
    curl -fsSL --retry 3 "$@"
  fi
}

asset_url() {
  local pin="$1" version="$2"
  printf 'https://github.com/%s/releases/download/%s/%s' "$(field "$pin" github)" \
    "$(expand "$(field "$pin" tag)" "$version")" "$(expand "$(field "$pin" asset)" "$version")"
}

newest() {
  local pin="$1" repo line tag prefix suffix page out found=""
  repo="$(field "$pin" github)"
  line="$(field "$pin" line)"
  tag="$(field "$pin" tag)"
  [ -n "$repo" ] && [ -n "$line" ] && [ -n "$tag" ] || die "$pin names no github, line and tag"
  prefix="${tag%%\{version\}*}"
  suffix="${tag#*\{version\}}"
  for page in 1 2 3 4 5; do
    out="$(curl_get "https://api.github.com/repos/$repo/releases?per_page=100&page=$page")" ||
      die "could not list $repo's releases"
    [ "$(jq 'length' <<< "$out")" -gt 0 ] || break
    found+="$(jq -r '.[] | select(.draft | not) | select(.prerelease | not) | .tag_name' <<< "$out")"$'\n'
  done
  # The tags of this line, made versions again, newest last.
  while IFS= read -r t; do
    [ -n "$t" ] || continue
    [[ "$t" == "$prefix"*"$suffix" ]] || continue
    t="${t#"$prefix"}"
    t="${t%"$suffix"}"
    [[ "$t" =~ ^${line//./\\.}\.[0-9]+$ ]] && echo "$t"
  done <<< "$found" | sort -V | tail -1
}

fetch() {
  local pin="$1" version="$2" dir="$3" url asset got published keys status primary signer ok=""
  url="$(asset_url "$pin" "$version")"
  asset="$dir/$(basename "$url")"
  mkdir -p "$dir"
  curl_get -o "$asset" "$url" || die "could not download $url"
  curl_get -o "$asset.asc" "$url.asc" || die "$url has no signature ($url.asc)"
  got="$(sha256sum "$asset" | cut -d' ' -f1)"
  if curl_get -o "$asset.sha256" "$url.sha256" 2> /dev/null; then
    published="$(grep -oE '[0-9a-f]{64}' "$asset.sha256" | head -1)"
    [ "$published" = "$got" ] || die "$url: its published SHA-256 is $published, not $got"
  fi
  keys="$(field "$pin" keys)"
  [ -n "$keys" ] || die "$pin names no keys"
  curl_get -o "$dir/keys.asc" "$keys" || die "could not download $keys"
  mkdir -p "$dir/gnupg"
  chmod 700 "$dir/gnupg"
  GNUPGHOME="$dir/gnupg" gpg --batch --quiet --dearmor < "$dir/keys.asc" > "$dir/keys.gpg" ||
    die "$keys holds no OpenPGP certificates"
  status="$(gpgv --status-fd 1 --keyring "$dir/keys.gpg" "$asset.asc" "$asset" 2> /dev/null || true)"
  # VALIDSIG <signing key> <date> <time> <expires> <version> <reserved>
  #          <pubkey algo> <hash algo> <class> <primary key>
  primary="$(awk '$2 == "VALIDSIG" { print $NF }' <<< "$status" | head -1)"
  [ -n "$primary" ] || die "$url: no good signature by any key in $keys"
  while IFS= read -r signer; do
    [ "${signer^^}" = "${primary^^}" ] && ok=1
  done < <(sed -n 's/^signer[[:space:]][[:space:]]*//p' "$pin")
  [ -n "$ok" ] || die "$url: signed by $primary, which is not a signer $pin names"
  echo "$got"
}

set_pin() {
  local pin="$1" version="$2" sha="$3" url tmp
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || die "not a SHA-256: $sha"
  url="$(asset_url "$pin" "$version")"
  tmp="$pin.$$"
  awk -v v="$version" -v s="$sha" -v u="$url" '
    /^version[ \t]/ { print "version " v; next }
    /^sha256[ \t]/  { print "sha256 " s; next }
    /^url[ \t]/     { print "url " u; next }
    { print }' "$pin" > "$tmp"
  mv "$tmp" "$pin"
}

case "${1:-}" in
current)
  field "${2:?PIN}" version
  ;;
newest)
  newest "${2:?PIN}"
  ;;
fetch)
  fetch "${2:?PIN}" "${3:?VERSION}" "${4:?DIR}"
  ;;
set)
  set_pin "${2:?PIN}" "${3:?VERSION}" "${4:?SHA256}"
  ;;
*)
  echo "usage: scripts/pin-update.sh current PIN | newest PIN | fetch PIN VERSION DIR" \
       "| set PIN VERSION SHA256" >&2
  exit 2
  ;;
esac
