#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# The OpenSSL restate and restate-proxy link, statically: the version
# third_party/openssl.pin names, built here from its source, the same on every
# platform. Distributions' own OpenSSL is not used: most supported releases
# ship 3.0 to 3.3, without ML-KEM, and a recovery tool must not need a library
# the broken machine may be missing.
#
#   scripts/openssl.sh source
#       make third_party/openssl-VERSION/ the pinned source, trimmed of its
#       tests and documentation: from a tarball beside it, else from
#       .openssl/, else downloaded -- refused unless its SHA-256 is the pin's.
#       A release's source tarball has the directory already.
#
#   scripts/openssl.sh build [KEY]
#       build libcrypto.a and libssl.a into .openssl/KEY-VERSION/, unless
#       they are there already, built from the same pin with the same
#       compiler. KEY is native (the default: for this machine, with $CC),
#       windows-x86_64 or windows-aarch64 (cross-compiled with llvm-mingw's
#       clang, WINDOWS_CC's directory on PATH).
#
#   scripts/openssl.sh --cflags [KEY]    what to compile against it with
#   scripts/openssl.sh --libs [KEY]      what to link restate with: libssl,
#                                        for its own HTTPS client to
#                                        restate-proxy, and libcrypto
#   scripts/openssl.sh --ssl-libs [KEY]  what to link restate-proxy with: the
#                                        same
#   scripts/openssl.sh --version         the pinned version
#   scripts/openssl.sh --dir [KEY]       where KEY's build is
#
# The build is kept in .openssl/, which `make clean` leaves (it takes minutes
# to make) and `make distclean` removes. $CFLAGS and the rest are not passed
# to it: a sanitizer's or a coverage build's flags would be built into the
# one copy every build shares. OpenSSL is trusted as OpenSSL builds itself.
#
# sh rather than bash: the Makefile runs this, on every platform.
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PIN="$REPO_ROOT/third_party/openssl.pin"
CACHE="$REPO_ROOT/.openssl"

pin() { sed -n "s/^$1 //p" "$PIN"; }
VERSION="$(pin version)"
SHA256="$(pin sha256)"
URL="$(pin url)"
SRC="$REPO_ROOT/third_party/openssl-$VERSION"

die() { echo "scripts/openssl.sh: $*" >&2; exit 1; }

[ -n "$VERSION" ] && [ -n "$SHA256" ] && [ -n "$URL" ] || die "$PIN names no version, sha256 and url"

# What OpenSSL is configured with, the same everywhere: the two static
# libraries and nothing else -- no programs, tests, documentation, engines,
# loadable modules or legacy ciphers -- and no openssl.cnf read at startup,
# so nothing on the machine changes what the libraries do.
CONFIG="no-shared no-module no-dso no-engine no-legacy no-apps no-tests no-docs
        no-ui-console no-quic no-ssl3 no-dtls no-comp no-zlib no-async
        no-autoload-config"

sha256_of() {
    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v sha256 > /dev/null 2>&1; then
        sha256 -q "$1" 2> /dev/null || sha256 "$1" | sed 's/.*= *//'
    elif command -v shasum > /dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    elif command -v openssl > /dev/null 2>&1; then
        openssl dgst -sha256 "$1" | sed 's/.*= *//'
    else
        die "no sha256sum, sha256, shasum or openssl to check $1 with"
    fi
}

download() {
    if command -v curl > /dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$2" "$1"
    elif command -v wget > /dev/null 2>&1; then
        wget -q -O "$2" "$1"
    elif command -v fetch > /dev/null 2>&1; then
        fetch -q -o "$2" "$1"
    elif command -v ftp > /dev/null 2>&1; then
        ftp -o "$2" "$1"
    else
        die "no curl, wget, fetch or ftp to download $1 with"
    fi
}

ncpu() {
    getconf _NPROCESSORS_ONLN 2> /dev/null || sysctl -n hw.ncpu 2> /dev/null || echo 2
}

# GNU make where there is one by that name (the BSDs' make is not), else make.
gnu_make() {
    if command -v gmake > /dev/null 2>&1; then echo gmake; else echo make; fi
}

# The names of the files in the source tree, hashed: what .restate-source
# records, so a tree that lost a file -- copied in part, or committed to git
# with a file its ignore rules kept out -- is told from a whole one.
tree_hash() {
    list="$(mktemp "${TMPDIR:-/tmp}/restate-openssl-list.XXXXXX")"
    (cd "$1" && find . -type f ! -name .restate-source | LC_ALL=C sort) > "$list"
    sha256_of "$list"
    rm -f "$list"
}

source_dir() {
    if [ -f "$SRC/.restate-source" ]; then
        want="$(sed -n 's/^files //p' "$SRC/.restate-source")"
        [ -n "$want" ] && [ "$(tree_hash "$SRC")" = "$want" ] && return 0
        echo "  $SRC is not the whole of OpenSSL $VERSION's source (a file is missing or" \
             "was added); it is made again" >&2
        rm -rf "$SRC"
    fi
    tarball=""
    for t in "$REPO_ROOT/third_party/openssl-$VERSION.tar.gz" "$CACHE/openssl-$VERSION.tar.gz"; do
        if [ -f "$t" ]; then tarball="$t"; break; fi
    done
    if [ -z "$tarball" ]; then
        mkdir -p "$CACHE"
        tarball="$CACHE/openssl-$VERSION.tar.gz"
        echo "  downloading OpenSSL $VERSION ($URL)" >&2
        download "$URL" "$tarball.part" || { rm -f "$tarball.part"; die "could not download $URL"; }
        mv "$tarball.part" "$tarball"
    fi
    got="$(sha256_of "$tarball")"
    if [ "$got" != "$SHA256" ]; then
        die "$tarball has SHA-256 $got, not $SHA256 as third_party/openssl.pin says; it is not used"
    fi
    work="$REPO_ROOT/third_party/.openssl-$VERSION.$$"
    rm -rf "$work"
    mkdir -p "$work"
    gzip -dc "$tarball" | (cd "$work" && tar -xf -)
    [ -d "$work/openssl-$VERSION" ] || die "$tarball does not hold openssl-$VERSION/"
    # Trimmed of what building the libraries never reads -- the tests and
    # their submodules, the documentation, the demos, the ctags settings --
    # leaving each build.info, which Configure reads in every directory
    # whatever is turned off. .ctags.d went because a packager's ignore
    # rules dropped it (debian/source/options: *.d), and the tree that
    # reached Launchpad was then not the whole one, and was refused.
    (
        cd "$work/openssl-$VERSION"
        rm -rf cloudflare-quiche oqs-provider pkcs11-provider python-ecdsa tlsfuzzer \
               tlslite-ng wycheproof demos .ctags.d
        for d in test fuzz doc; do
            find "$d" -type f ! -name build.info -exec rm -f {} +
            find "$d" -depth -type d -empty -exec rmdir {} +
        done
        printf 'OpenSSL %s from %s\nsha256 %s\ntrimmed of its tests, documentation and demos by scripts/openssl.sh\n' \
            "$VERSION" "$URL" "$SHA256" > .restate-source
    )
    printf 'files %s\n' "$(tree_hash "$work/openssl-$VERSION")" >> "$work/openssl-$VERSION/.restate-source"
    rm -rf "$SRC"
    mv "$work/openssl-$VERSION" "$SRC"
    rm -rf "$work"
}

key_of() {
    k="${1:-native}"
    case "$k" in
    native|windows-x86_64|windows-aarch64) echo "$k" ;;
    *) die "KEY is native, windows-x86_64 or windows-aarch64, not $k" ;;
    esac
}

build_dir() { echo "$CACHE/$1-$VERSION"; }

# The hardening restate is built with (the Makefile's RS_HARDEN), for
# OpenSSL's objects too, each flag probed as the Makefile probes it: they end
# up in the same binary, and a distribution's compiler does not turn them all
# on by default.
hardening() {
    for f in -fstack-protector-strong -fstack-clash-protection -fcf-protection=full \
             "-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2"; do
        # shellcheck disable=SC2086  # the fortify pair is two flags
        if printf '#include <string.h>\nint main(void){return 0;}\n' |
            "$1" $f -O2 -Werror -x c - -o /dev/null > /dev/null 2>&1; then
            printf ' %s' "$f"
        fi
    done
}

build() {
    key="$(key_of "${1:-}")"
    dir="$(build_dir "$key")"
    case "$key" in
    native)
        cc="${CC:-cc}"
        target=""
        extra="-fPIC$(hardening "$cc")"
        cross=""
        ;;
    windows-*)
        arch="${key#windows-}"
        cc=clang
        target=mingw64
        # OpenSSL has no target of its own for Arm64 Windows: mingw64's,
        # without its x86_64 assembly.
        if [ "$arch" = aarch64 ]; then extra="no-asm"; else extra=""; fi
        cross="--cross-compile-prefix=$arch-w64-mingw32-"
        ;;
    esac
    # shellcheck disable=SC2086  # $CONFIG and $extra are lists of words
    stamp="$(printf '%s\n' "$SHA256" "$key" "$cc" "$("$cc" --version 2> /dev/null | head -1)" \
               $CONFIG $extra)"
    if [ -f "$dir/libcrypto.a" ] && [ -f "$dir/libssl.a" ] &&
       [ "$(cat "$dir/.restate-stamp" 2> /dev/null)" = "$stamp" ]; then
        return 0
    fi
    source_dir
    command -v perl > /dev/null 2>&1 || die "building OpenSSL needs perl"
    mkdir -p "$CACHE"
    work="$dir.$$"
    rm -rf "$work"
    mkdir -p "$work"
    echo "  building OpenSSL $VERSION ($key), once: it takes a few minutes" >&2
    gm="$(gnu_make)"
    (
        cd "$work"
        unset CFLAGS CPPFLAGS CXXFLAGS LDFLAGS MAKEFLAGS MFLAGS MAKELEVEL
        if [ -n "$cross" ]; then
            # shellcheck disable=SC2086
            perl "$SRC/Configure" $target $extra "$cross" CC="$cc" $CONFIG > configure.log 2>&1
        else
            # shellcheck disable=SC2086
            CC="$cc" perl "$SRC/Configure" $extra $CONFIG > configure.log 2>&1
        fi || { tail -20 configure.log >&2; exit 1; }
        # The generated headers first, alone: built in the same parallel run
        # as the objects that include them, they can be read half-written.
        "$gm" build_generated > build.log 2>&1 &&
            "$gm" -j"$(ncpu)" libcrypto.a libssl.a >> build.log 2>&1 ||
            { tail -30 build.log >&2; exit 1; }
    ) || { rm -rf "$work"; die "building OpenSSL $VERSION ($key) failed"; }
    printf '%s\n' "$stamp" > "$work/.restate-stamp"
    rm -rf "$dir"
    mv "$work" "$dir"
}

# What the libraries need of the system, as OpenSSL's own build says
# (libcrypto.pc's Libs.private): threads, and on Windows its sockets and
# cryptography API.
private_libs() {
    pc="$1/libcrypto.pc"
    if [ -f "$pc" ]; then
        sed -n 's/^Libs.private: *//p' "$pc"
    else
        echo "-pthread"
    fi
}

case "${1:-}" in
source)
    source_dir
    ;;
build)
    build "${2:-}"
    ;;
--cflags)
    dir="$(build_dir "$(key_of "${2:-}")")"
    # -isystem: OpenSSL's headers are not held to restate's warnings. The
    # build's own include/ first, which has the generated headers.
    echo "-isystem $dir/include -isystem $SRC/include"
    ;;
--libs)
    dir="$(build_dir "$(key_of "${2:-}")")"
    echo "$dir/libssl.a $dir/libcrypto.a $(private_libs "$dir")"
    ;;
--ssl-libs)
    dir="$(build_dir "$(key_of "${2:-}")")"
    echo "$dir/libssl.a $dir/libcrypto.a $(private_libs "$dir")"
    ;;
--version)
    echo "$VERSION"
    ;;
--dir)
    build_dir "$(key_of "${2:-}")"
    ;;
*)
    echo "usage: scripts/openssl.sh source | build [KEY] | --cflags [KEY] | --libs [KEY]" \
         "| --ssl-libs [KEY] | --version | --dir [KEY]" >&2
    exit 2
    ;;
esac
