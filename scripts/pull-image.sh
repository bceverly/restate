#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Pull a container image for CI without depending on any one registry:
#
#   scripts/pull-image.sh [--platform PLATFORM] IMAGE
#
# IMAGE as a Docker official image's short name (alpine:3.25, debian:13,
# archlinux:base-devel) is tried from AWS's copy of the official images
# (public.ecr.aws/docker/library), then Google's (mirror.gcr.io/library),
# then Docker Hub itself, in up to three rounds with a longer wait each time,
# and the first to answer is tagged IMAGE: `docker run --pull=never IMAGE`
# then runs it. The copies are the same images, by digest. An IMAGE that
# names its registry (quay.io/..., registry.fedoraproject.org/...) is the
# distribution's own, and is pulled from there, with the same rounds.
#
# Why: on 2026-12-16 Docker Hub refused anonymous pulls from GitHub's
# runners ("incorrect username or password", 429 from auth.docker.io) and
# failed a release. The workflows pull every image through this, and run
# them with --pull=never, so that nothing reaches Docker Hub by default;
# scripts/lint.sh holds them to it. As SysManage's CI does.
#
# Docker Hub is asked anonymously, through an empty client configuration:
# GitHub's runners carry a Docker Hub login of their own, and on 2026-12-16
# it was a broken one -- "incorrect username or password" on a pull that
# sent nothing of ours, reproduced word for word with a wrong login in
# ~/.docker/config.json. The copies are other hosts, never sent that login.
#
# DOCKER (default docker) names the tool, podman for one.
set -eu

DOCKER="${DOCKER:-docker}"
PLATFORM=""
if [ "${1:-}" = "--platform" ]; then
  PLATFORM="${2:?usage: pull-image.sh [--platform PLATFORM] IMAGE}"
  shift 2
fi
IMAGE="${1:?usage: pull-image.sh [--platform PLATFORM] IMAGE}"

case "$IMAGE" in
  */*)
    SOURCES="$IMAGE"
    ;;
  *)
    case "$IMAGE" in
      *:*) ;;
      *) IMAGE="$IMAGE:latest" ;;
    esac
    SOURCES="public.ecr.aws/docker/library/$IMAGE mirror.gcr.io/library/$IMAGE docker.io/library/$IMAGE"
    ;;
esac

ANON="$(mktemp -d "${TMPDIR:-/tmp}/pull-image.XXXXXX")"
trap 'rm -rf "$ANON"' EXIT
echo '{}' > "$ANON/config.json"
echo '{}' > "$ANON/auth.json"

set --
if [ -n "$PLATFORM" ]; then
  set -- --platform "$PLATFORM"
fi

round=1
while :; do
  for src in $SOURCES; do
    case "$src" in
      docker.io/*) pulled() { DOCKER_CONFIG="$ANON" REGISTRY_AUTH_FILE="$ANON/auth.json" "$DOCKER" pull -q "$@"; } ;;
      *) pulled() { "$DOCKER" pull -q "$@"; } ;;
    esac
    if pulled "$@" "$src" > /dev/null; then
      if [ "$src" != "$IMAGE" ]; then
        "$DOCKER" tag "$src" "$IMAGE"
      fi
      echo "$IMAGE${PLATFORM:+ ($PLATFORM)}: from $src"
      exit 0
    fi
    echo "$src: not pulled (round $round of 3)" >&2
  done
  if [ "$round" -ge 3 ]; then
    break
  fi
  sleep $((round * 30))
  round=$((round + 1))
done
echo "::error::$IMAGE could not be pulled from any of: $SOURCES"
exit 1
