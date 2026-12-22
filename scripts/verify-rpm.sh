#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Installs the restate RPM in DIR on a clean Fedora, EL or openSUSE, as root,
# uses it and removes it again:
#
#   scripts/verify-rpm.sh DIR
#
# Meant for a throwaway container of the distribution the package was built
# on, as the release workflow runs it before anything reaches COPR or the
# openSUSE Build Service:
#
#   docker run --rm -v "$PWD/dist:/packages:ro" -v "$PWD/scripts:/s:ro" \
#     fedora:latest sh /s/verify-rpm.sh /packages
#
# What it proves is the package, not the program -- the tests do that: that
# dnf or zypper installs it with what it depends on, that it puts the
# program, the manual and the hooks where the program looks for them, and
# that it removes cleanly. As verify-deb.sh does for the .deb.
set -eux

DIR="${1:?usage: verify-rpm.sh DIR}"
# By glob: a bare image has no find until the tools below are installed.
RPM=""
for f in "$DIR"/restate-[0-9]*.rpm; do
  case "$f" in
    *.src.rpm) ;;
    *) RPM="$f" && break ;;
  esac
done
test -f "$RPM"

# A package manager's command, tried again when it fails: a mirror partway
# through a sync serves an empty or half-written repomd.xml ("Document is
# empty") or a repository with packages missing, and the next try, with the
# metadata cleared, asks afresh of whichever mirror the redirector picks then
# (openSUSE's own server, for zypper, rather than its CDN).
# Five tries, 30 seconds apart, as CI's own setup does. A failure that is not
# the mirror's fails all five, a couple of minutes later than it would have.
pm() {
  pm_n=1
  until "$@"; do
    if [ "$pm_n" -ge 5 ]; then
      echo "$1 failed $pm_n times: $*" >&2
      return 1
    fi
    echo "$1 attempt $pm_n failed; clearing its metadata and trying again in 30s" >&2
    pm_n=$((pm_n + 1))
    sleep 30
    case "$1" in
      dnf) dnf clean metadata > /dev/null 2>&1 || true ;;
      zypper)
        zypper --non-interactive clean --all > /dev/null 2>&1 || true
        # The CDN openSUSE's redirector sends to can fail as well, the same
        # file timing out on every try: openSUSE's own server from here on,
        # with any service kept from putting the CDN back on refresh.
        zypper --non-interactive modifyservice --all --no-refresh > /dev/null 2>&1 || true
        sed -i -E 's#^baseurl=https?://(download|cdn)\.opensuse\.org/#baseurl=https://downloadcontent.opensuse.org/#' \
          /etc/zypp/repos.d/*.repo 2> /dev/null || true
        ;;
    esac
  done
}

# The package manager, as installing from COPR or OBS would use it: it
# resolves what the package depends on. The package itself is not signed --
# the release's checksums and attestation vouch for it -- and COPR and OBS
# sign their own builds.
if command -v dnf > /dev/null 2>&1; then
  # The images keep no documentation, to stay small; the manual is checked.
  sed -i '/^tsflags=nodocs/d' /etc/dnf/dnf.conf 2> /dev/null || true
  # man-db to look the manual up as a user would; find and cmp for the
  # checks below. Nothing restate itself needs: the install has to bring that.
  pm dnf install -y -q man-db findutils diffutils
  pm dnf install -y -q "$RPM"
  remove() { dnf remove -y -q restate; }
  # By path: EL's image has curl-minimal, which conflicts with curl and
  # provides /usr/bin/curl as well.
  proxy_add() { pm dnf install -y -q /usr/bin/openssl /usr/bin/curl && pm dnf install -y -q "$1"; }
  proxy_remove() { dnf remove -y -q restate-proxy; }
elif command -v zypper > /dev/null 2>&1; then
  # The images leave out documentation, the manpage with it. Leap says so in
  # zypp.conf; Tumbleweed in a drop-in under /usr/etc, whose name has changed
  # (excludedocs.conf, then 50-excludedocs.conf). One of the same name under
  # /etc replaces it, whatever it is called, and one sorting last overrides
  # any that comes after.
  sed -i 's/^rpm.install.excludedocs.*/rpm.install.excludedocs = no/' /etc/zypp/zypp.conf \
    2> /dev/null || true
  mkdir -p /etc/zypp/zypp.conf.d
  for f in /usr/etc/zypp/zypp.conf.d/*.conf; do
    if [ -f "$f" ] && grep -q 'rpm.install.excludedocs' "$f"; then
      printf '[main]\nrpm.install.excludedocs = no\n' > "/etc/zypp/zypp.conf.d/${f##*/}"
    fi
  done
  printf '[main]\nrpm.install.excludedocs = no\n' > /etc/zypp/zypp.conf.d/99-restate-docs.conf
  pm zypper --non-interactive install -y man findutils diffutils
  pm zypper --non-interactive install -y --allow-unsigned-rpm "$RPM"
  remove() { zypper --non-interactive remove -y restate; }
  proxy_add() {
    pm zypper --non-interactive install -y openssl curl &&
      pm zypper --non-interactive install -y --allow-unsigned-rpm "$1"
  }
  proxy_remove() { zypper --non-interactive remove -y restate-proxy; }
else
  echo "neither dnf nor zypper" >&2
  exit 1
fi
rpm -q restate
rpm -ql restate

test -x /usr/sbin/restate
command -v gpgv
test -n "$(find /usr/share/man/man8 -name 'restate.8*' -print -quit)"
man -w restate
for hook in postgresql mysql mongodb redis libvirt lxd docker; do
  test -x "/usr/libexec/restate/hooks/$hook"
done
# restate runs only hooks root owns and no one else may write.
test -z "$(find /usr/sbin/restate /usr/libexec/restate \( ! -user 0 -o -perm -020 -o -perm -002 \) -print)"
test -d /etc/restate/jobs.d
test -f /usr/lib/systemd/system/restate-job@.service
# /usr/bin on Fedora 42 and later, where sbin is bin; /usr/sbin elsewhere.
grep -Eq '^ExecStart=/usr/s?bin/restate ' /usr/lib/systemd/system/restate-job@.service

restate --version
# The pinned OpenSSL, built in, and its ML-KEM self-test passing.
restate --version | grep -q '^Cryptography: OpenSSL .* self-test passed$'
restate --help > /dev/null
mkdir -p /tmp/tree/etc /tmp/tree/home/pat
echo 'hello' > /tmp/tree/etc/motd
echo 'notes' > /tmp/tree/home/pat/notes.txt
restate capture --root /tmp/tree -o /tmp/tree.tar
restate verify --root /tmp/tree /tmp/tree.tar
mkdir -p /tmp/back
restate restore --allow-unverified --root /tmp/back /tmp/tree.tar
cmp /tmp/tree/home/pat/notes.txt /tmp/back/home/pat/notes.txt
restate packages > /dev/null

# restate-proxy, beside it: installed, checked by what every package's verify
# runs (verify-proxy.sh), which serves with a certificate openssl makes and
# captures through it with curl, and removed.
PROXY_RPM=""
for f in "$DIR"/restate-proxy-[0-9]*.rpm; do
  [ -f "$f" ] && PROXY_RPM="$f" && break
done
test -f "$PROXY_RPM"
proxy_add "$PROXY_RPM"
rpm -q restate-proxy
rpm -ql restate-proxy
test -z "$(find /usr/sbin/restate-proxy \( ! -user 0 -o -perm -020 -o -perm -002 \) -print)"
sh "$(dirname "$0")/verify-proxy.sh" /usr/sbin restate-proxy \
  /usr/lib/systemd/system/restate-proxy.service
proxy_remove
test ! -e /usr/sbin/restate-proxy

remove
test ! -e /usr/sbin/restate
test ! -e /usr/libexec/restate/hooks/postgresql
echo VERIFIED
