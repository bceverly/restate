#!/usr/bin/env sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# The TLS library restate-proxy is built with: the OpenSSL restate itself
# links, the version third_party/openssl.pin names, built statically from its
# source by scripts/openssl.sh -- on every platform, OpenBSD's included. One
# program cannot hold two copies of libcrypto, and restate's code that
# restate-proxy is built from needs the pinned one's ML-KEM; so the system's
# own OpenSSL, or OpenBSD's libtls, is no longer used.
#
#   scripts/tls.sh --cflags     what to compile proxy/ with
#   scripts/tls.sh --libs       what to link restate-proxy with
#   scripts/tls.sh --check      exit 0 if it can be built here (perl, for
#                               OpenSSL's Configure), 1 if not
#   scripts/tls.sh --name       "OpenSSL 3.5.10", for messages
#
# One place, as scripts/features.sh is, because the Makefile and every
# analysis script compile proxy/ and must agree on how.
#
# sh rather than bash: the Makefile runs this.
set -eu

here="$(dirname "$0")"

case "${1:-}" in
--cflags)
    "$here/openssl.sh" --cflags
    ;;
--libs)
    "$here/openssl.sh" --ssl-libs
    ;;
--name)
    echo "OpenSSL $("$here/openssl.sh" --version)"
    ;;
--check)
    command -v perl > /dev/null 2>&1
    ;;
*)
    echo "usage: scripts/tls.sh --cflags | --libs | --check | --name" >&2
    exit 2
    ;;
esac
