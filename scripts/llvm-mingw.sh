#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Fetch the llvm-mingw toolchain restate's Windows build is made with -- one
# release, checked against its SHA-256 -- and unpack it into DIR:
#
#   scripts/llvm-mingw.sh DIR
#
# then build with it on the PATH:
#
#   PATH="DIR/bin:$PATH" make windows WINDOWS_ARCH=aarch64
#
# It is clang with Windows' C runtime (UCRT) and headers, for x86_64 and
# aarch64 both, on an x86_64 Linux. Used by CI and the release; nothing here
# is installed anywhere but DIR.
set -eu

VERSION=20261117
NAME="llvm-mingw-$VERSION-ucrt-ubuntu-22.04-x86_64"
SHA256=e7a15a49a2ea95e9f3d8a9d0cfabe5052a4b10fb4777cc54de5a8c27b64bb701
URL="https://github.com/mstorsjo/llvm-mingw/releases/download/$VERSION/$NAME.tar.xz"

DIR="${1:?usage: llvm-mingw.sh DIR}"
mkdir -p "$DIR"
cd "$DIR"
curl -fsSL --retry 3 -o "$NAME.tar.xz" "$URL"
echo "$SHA256  $NAME.tar.xz" | sha256sum -c - > /dev/null
tar -xJf "$NAME.tar.xz" --strip-components=1
rm -f "$NAME.tar.xz"
echo "llvm-mingw $VERSION in $DIR/bin"
