# shellcheck shell=sh
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# What restate's hooks share: services stopped and started, and programs
# run as another user, as each system has them. Sourced by a hook, never run:
#
#   . "${RESTATE_HOOK_LIB:-${0%/*}/lib}/service.sh"
#
# restate gives a hook RESTATE_HOOK_LIB, the directory this is in, where it
# is root's and writable by no one else; a copy of a hook in
# /etc/restate/hooks.d finds it there too.
#
# A service is named as its system names it -- a systemd unit on Linux, an
# rc.d script on FreeBSD and NetBSD, an rcctl name on OpenBSD -- and, on
# macOS, as "launchd DOMAIN LABEL PLIST": launchd starts again at once what
# it keeps alive, so it is booted out and bootstrapped, not killed.

# RESTATE_HOOK_OS, RESTATE_HOOK_STATE and RESTATE_HOOK_ETC are the tests'
# (tests/cli/hooks.sh): restate runs a hook with an environment of its own,
# which has none of them.
rs_os=${RESTATE_HOOK_OS:-$(uname -s)}
# Where a site's settings for the hooks are: postgresql.conf, also.d.
# shellcheck disable=SC2034  # the hooks' own, read where this is sourced
rs_etc=${RESTATE_HOOK_ETC:-/etc/restate}

# A macOS service as "launchd DOMAIN LABEL PLIST", into $1..$4; a label
# alone -- in also.d -- is a system daemon's, in /Library/LaunchDaemons.
rs_launchd_spec() {
  # shellcheck disable=SC2086  # the spec's words, split
  set -- $1
  if [ "$#" -eq 1 ]; then
    set -- launchd system "$1" "/Library/LaunchDaemons/$1.plist"
  fi
  printf '%s\n' "$*"
}

# Where a hook keeps what it stopped: /run where there is one, /var/run
# where there is not (the BSDs, macOS).
rs_state_dir() {
  if [ -n "${RESTATE_HOOK_STATE:-}" ]; then
    echo "$RESTATE_HOOK_STATE"
  elif [ -d /run ]; then
    echo /run/restate/hooks
  else
    echo /var/run/restate/hooks
  fi
}

# Each argument quoted for sh, for a command line su hands to one.
rs_quote() {
  for a in "$@"; do
    printf "'%s' " "$(printf '%s' "$a" | sed "s/'/'\\\\''/g")"
  done
}

# rs_as USER COMMAND [ARG...]: COMMAND as USER -- runuser where there is
# one (Linux), su elsewhere, with root's environment and sh, since a
# service's user often has no shell of its own to log in with.
rs_as() {
  u=$1
  shift
  if [ "$(id -un)" = "$u" ]; then
    "$@"
  elif command -v runuser > /dev/null 2>&1; then
    runuser -u "$u" -- "$@"
  elif [ "$rs_os" = OpenBSD ]; then
    su -s /bin/sh "$u" -c "$(rs_quote "$@")"
  else
    su -m "$u" -c "$(rs_quote "$@")"
  fi
}

# Who owns PATH, by name.
rs_owner() {
  # shellcheck disable=SC2012  # one path, given: ls says whose it is everywhere
  ls -ld "$1" 2> /dev/null | awk 'NR == 1 { print $3 }'
}

# The real path of the directory DIR, or nothing.
rs_realdir() {
  (cd -P "$1" 2> /dev/null && pwd -P)
}

# rs_svc_active SERVICE: whether it is running.
rs_svc_active() {
  case "$rs_os" in
  Linux) systemctl is-active --quiet "$1" ;;
  OpenBSD) rcctl check "$1" > /dev/null 2>&1 ;;
  Darwin)
    # shellcheck disable=SC2046  # "launchd DOMAIN LABEL PLIST", split
    set -- $(rs_launchd_spec "$1")
    launchctl print "$2/$3" > /dev/null 2>&1
    ;;
  *) service "$1" status > /dev/null 2>&1 ;;
  esac
}

# rs_svc_stop SERVICE, rs_svc_start SERVICE. On the BSDs, onestop and
# onestart, and rcctl -f: a service started by hand, not enabled, is
# stopped and started again all the same.
rs_svc_stop() {
  case "$rs_os" in
  Linux) systemctl stop "$1" ;;
  OpenBSD) rcctl stop "$1" > /dev/null ;;
  Darwin)
    # shellcheck disable=SC2046
    set -- $(rs_launchd_spec "$1")
    launchctl bootout "$2/$3"
    ;;
  *) service "$1" onestop ;;
  esac
}

rs_svc_start() {
  case "$rs_os" in
  Linux) systemctl start "$1" ;;
  OpenBSD) rcctl -f start "$1" > /dev/null ;;
  Darwin)
    # shellcheck disable=SC2046
    set -- $(rs_launchd_spec "$1")
    launchctl bootstrap "$2" "$4"
    ;;
  *) service "$1" onestart ;;
  esac
}

# rs_launchd PID DIR: the launchd job that runs PID, the one whose plist
# names DIR among its arguments, as "launchd DOMAIN LABEL PLIST"; nothing
# where launchd does not keep it running.
rs_launchd() {
  domain=$(launchctl procinfo "$1" 2> /dev/null |
    awk '$1 == "domain" && $2 == "=" { print $3; exit }')
  [ -n "$domain" ] || return 0
  case "$domain" in
  system) dirs=/Library/LaunchDaemons ;;
  user/* | gui/*)
    home=$(dscl . -list /Users UniqueID 2> /dev/null |
      awk -v u="${domain#*/}" '$2 == u { print $1; exit }')
    dirs="/Users/$home/Library/LaunchAgents /Library/LaunchAgents"
    ;;
  *) return 0 ;;
  esac
  for d in $dirs; do
    for p in "$d"/*.plist; do
      [ -f "$p" ] || continue
      # Each directory the plist names, resolved as DIR is: /tmp is
      # /private/tmp on macOS, and a plist may name either.
      found=$(tr '<' '\n' < "$p" 2> /dev/null | sed -n 's/^string>//p' |
        while IFS= read -r v; do
          if [ -d "$v" ] && [ "$(rs_realdir "$v")" = "$2" ]; then
            echo yes
            break
          fi
        done)
      if [ -n "$found" ]; then
        printf 'launchd %s %s %s\n' "$domain" "$(basename "$p" .plist)" "$p"
        return 0
      fi
    done
  done
}

# rs_brew FORMULA: Homebrew's launchd job for FORMULA, as rs_svc_* take one
# -- a user's (brew services start), in their GUI session's domain where
# they are signed in, or their own where not; or the system's (sudo brew
# services start) -- or "-" where FORMULA has none.
rs_brew() {
  label="homebrew.mxcl.$1"
  for p in /Users/*/Library/LaunchAgents/"$label".plist; do
    [ -f "$p" ] || continue
    # shellcheck disable=SC2012  # one file, given: whose it is, by number
    uid=$(ls -ln "$p" | awk 'NR == 1 { print $3 }')
    if launchctl print "gui/$uid/$label" > /dev/null 2>&1; then
      echo "launchd gui/$uid $label $p"
    else
      echo "launchd user/$uid $label $p"
    fi
    return 0
  done
  if [ -f "/Library/LaunchDaemons/$label.plist" ]; then
    echo "launchd system $label /Library/LaunchDaemons/$label.plist"
    return 0
  fi
  echo -
}

# rs_service LINUX FREEBSD OPENBSD NETBSD FORMULA: a service's name here, as
# each system's package of it names it -- on macOS, Homebrew's FORMULA's
# launchd job -- or "-" where it has none ("-" given for that system).
rs_service() {
  case "$rs_os" in
  FreeBSD | DragonFly) echo "$2" ;;
  OpenBSD) echo "$3" ;;
  NetBSD) echo "$4" ;;
  Darwin)
    if [ "$5" = - ]; then
      echo -
    else
      rs_brew "$5"
    fi
    ;;
  *) echo "$1" ;;
  esac
}
