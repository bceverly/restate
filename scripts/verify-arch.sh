#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Installs the restate Arch Linux packages in DIR on a clean Arch, as root,
# uses them and removes them again:
#
#   scripts/verify-arch.sh DIR
#
# Meant for a throwaway Arch container, as the release workflow runs it
# before a release:
#
#   docker run --rm -v "$PWD/dist:/packages:ro" -v "$PWD/scripts:/s:ro" \
#     archlinux:latest sh /s/verify-arch.sh /packages
#
# What it proves is the package, not the program -- the tests do that: that
# pacman installs it with what it depends on, that it puts the program, the
# manual and the hooks where the program looks for them, and that it removes
# cleanly. As verify-rpm.sh and verify-apk.sh do for theirs.
set -eux

DIR="${1:?usage: verify-arch.sh DIR}"
PKG=""
PROXY_PKG=""
for f in "$DIR"/restate-[0-9]*.pkg.tar.zst; do
  [ -f "$f" ] && PKG="$f" && break
done
for f in "$DIR"/restate-proxy-[0-9]*.pkg.tar.zst; do
  [ -f "$f" ] && PROXY_PKG="$f" && break
done
test -f "$PKG" && test -f "$PROXY_PKG"

# The image keeps no manual pages, to stay small; the manual is checked.
sed -i '/^NoExtract/d' /etc/pacman.conf
# man-db to look the manual up as a user would; find and cmp for the checks
# below. Nothing restate itself needs: the install has to bring that.
pacman -Syu --noconfirm --needed man-db findutils diffutils
pacman -U --noconfirm "$PKG"
pacman -Q restate
pacman -Ql restate

# Arch's sbin is bin.
test -x /usr/bin/restate
command -v gpgv
man -w restate
for hook in postgresql mysql mongodb redis libvirt lxd docker; do
  test -x "/usr/libexec/restate/hooks/$hook"
done
# restate runs only hooks root owns and no one else may write.
test -z "$(find /usr/bin/restate /usr/libexec/restate \( ! -user 0 -o -perm -020 -o -perm -002 \) -print)"
test -d /etc/restate/jobs.d
test -f /usr/lib/systemd/system/restate-job@.service
grep -q '^ExecStart=/usr/bin/restate ' /usr/lib/systemd/system/restate-job@.service
test -f /usr/share/licenses/restate/LICENSE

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

# restate-proxy, beside it: installed, its user made by systemd-sysusers from
# the package's sysusers.d file, checked by what every package's verify runs
# (verify-proxy.sh), which serves with a certificate openssl makes and
# captures through it, and removed.
pacman -S --noconfirm --needed openssl curl
pacman -U --noconfirm "$PROXY_PKG"
pacman -Q restate-proxy
pacman -Ql restate-proxy
test -z "$(find /usr/bin/restate-proxy \( ! -user 0 -o -perm -020 -o -perm -002 \) -print)"
sh "$(dirname "$0")/verify-proxy.sh" /usr/bin restate-proxy \
  /usr/lib/systemd/system/restate-proxy.service
pacman -R --noconfirm restate-proxy
test ! -e /usr/bin/restate-proxy

pacman -R --noconfirm restate
test ! -e /usr/bin/restate
test ! -e /usr/libexec/restate/hooks/postgresql
echo VERIFIED
