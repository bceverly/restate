#!/usr/bin/env bash
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# The shipped hooks off Linux, with stand-ins for each system's tools:
#
#   tests/cli/hooks.sh
#
# PostgreSQL's hook as FreeBSD, OpenBSD, NetBSD and macOS run it: the cluster
# found from ps (or data_directory, where there are two), its programs run
# as its data directory's owner on its socket and port, stopped and started
# by the service that runs it -- service, rcctl, launchd -- and by pg_ctl,
# as it was started, where none does; paths naming its data directory and
# tablespaces. RESTATE_HOOK_OS says which system the hook is on, and
# RESTATE_HOOK_STATE where it keeps what it stopped: no root is needed, and
# nothing of this machine's is touched. (Linux's, with systemd, is
# tests/cli/run.sh's, as root in a container.)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PG="$HERE/../../hooks/postgresql"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/restate-hooks.XXXXXX")" || exit 2
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 2

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); }
fail() { FAIL=$((FAIL + 1)); printf '  \033[91mFAIL\033[0m %s\n' "$*"; }
# expect STATUS DESCRIPTION -- COMMAND...: its output in $OUT and $ERR.
expect() {
  local want="$1" what="$2"
  shift 3
  "$@" > out.txt 2> err.txt < /dev/null
  local got=$?
  OUT="$(cat out.txt)"
  ERR="$(cat err.txt)"
  if [ "$got" -eq "$want" ]; then
    ok
  else
    fail "$what: exit $got, wanted $want"
    sed 's/^/        /' err.txt | head -6
  fi
}
contains() {
  case "$1" in
    *"$2"*) ok ;;
    *) fail "$3: no \"$2\""; printf '%s\n' "$1" | head -6 | sed 's/^/        /' ;;
  esac
}
lacks() {
  case "$1" in
    *"$2"*) fail "$3: \"$2\" is there" ;;
    *) ok ;;
  esac
}

printf '\n\033[1mThe hooks off Linux\033[0m\n\n'

# A cluster: its data directory, with what a postmaster leaves in it, and a
# tablespace linked from it.
mkdir -p data/pg_tblspc space stubs pgbin state dump
ln -s "$WORK/space" data/pg_tblspc/16384
printf '4242\n%s\n1764460800\n5499\n/tmp/pgsock\n*\n' "$WORK/data" > data/postmaster.pid
printf '%s "-D" "%s" "-p" "5499"\n' "$WORK/pgbin/postgres" "$WORK/data" > data/postmaster.opts
# PostgreSQL's own, beside its postgres: each says how it was run.
cat > pgbin/pg_ctl << EOF
#!/bin/sh
echo "pg_ctl \$*" >> "$WORK/log"
EOF
cat > pgbin/psql << EOF
#!/bin/sh
echo "psql PGHOST=\$PGHOST PGPORT=\$PGPORT" >> "$WORK/log"
echo 1000
EOF
cat > pgbin/pg_dumpall << EOF
#!/bin/sh
echo "pg_dumpall PGHOST=\$PGHOST PGPORT=\$PGPORT" >> "$WORK/log"
echo "-- a dump"
EOF
# The system's, as each answers: ps lists the postmaster(s) PS_LIST names.
cat > stubs/ps << EOF
#!/bin/sh
# (The default is set apart: in OpenBSD's sh, a backslash inside "\${X-...}"
# is dropped, and \n in it would be an n.)
if [ -z "\${PS_LIST+set}" ]; then
  PS_LIST='4242 $WORK/pgbin/postgres -D $WORK/data\n'
fi
printf '%b' "\$PS_LIST"
echo "4300 /usr/sbin/sshd -D"
EOF
cat > stubs/service << EOF
#!/bin/sh
echo "service \$*" >> "$WORK/log"
if [ "\$2" = status ] && [ "\$1" = "\${SERVICE_NAME:-none}" ]; then
  echo "pg_ctl: server is running (PID: 4242)"
  echo "$WORK/pgbin/postgres \"-D\" \"\${SERVICE_DATA:-$WORK/data}\""
  exit 0
fi
[ "\$2" != status ]
EOF
cat > stubs/rcctl << EOF
#!/bin/sh
echo "rcctl \$*" >> "$WORK/log"
case "\$*" in
"check postgresql") [ -n "\${RCCTL_FLAGS:-}" ] ;;
"get postgresql flags") echo "\$RCCTL_FLAGS" ;;
esac
EOF
cat > stubs/launchctl << EOF
#!/bin/sh
echo "launchctl \$*" >> "$WORK/log"
EOF
chmod 0755 pgbin/* stubs/*

# hook OS [VAR=VALUE...] ARGS...: the hook as it runs on OS, with the stand-ins.
# shellcheck disable=SC2329  # run by expect
hook() {
  local os="$1"
  shift
  env PATH="$WORK/stubs:$PATH" RESTATE_HOOK_OS="$os" RESTATE_HOOK_STATE="$WORK/state" \
    RESTATE_HOOK_ETC="$WORK/etc" RESTATE_DUMP_DIR="$WORK/dump" "$@"
}
log() { cat "$WORK/log" 2> /dev/null; }

# --- What it covers -----------------------------------------------------
expect 0 "present, where a postmaster runs" -- hook FreeBSD sh "$PG" present postgresql
contains "$OUT" "present" "says so"
expect 0 "paths" -- hook FreeBSD sh "$PG" paths postgresql
contains "$OUT" "$(cd -P data && pwd -P)" "names its data directory"
contains "$OUT" "$(cd -P space && pwd -P)" "and its tablespace"
# With no cluster running, nothing to name -- and asked by anyone, root or
# not: where it keeps what it stopped is not made, and need not be makeable.
expect 2 "paths, with no cluster running" -- \
  hook FreeBSD PS_LIST= RESTATE_HOOK_STATE="$WORK/data/postmaster.pid/x" sh "$PG" paths postgresql
if [ -z "$ERR" ]; then ok; else fail "paths, with no cluster, said: $ERR"; fi

# --- FreeBSD: its service, where it runs this cluster ---------------------------
: > log
expect 0 "pause, on FreeBSD, by its service" -- \
  hook FreeBSD SERVICE_NAME=postgresql sh "$PG" pause postgresql
contains "$(log)" "pg_dumpall PGHOST=/tmp/pgsock PGPORT=5499" "dumps on its socket and port"
contains "$(gzip -dc dump/pg_dumpall.sql.gz 2> /dev/null)" "-- a dump" "gzipped"
contains "$(log)" "service postgresql onestop" "and stops it by its service"
lacks "$(log)" "pg_ctl stop" "not by pg_ctl"
expect 0 "resume" -- hook FreeBSD SERVICE_NAME=postgresql sh "$PG" resume postgresql
contains "$(log)" "service postgresql onestart" "starts it by its service"

# The service names the data directory as it was started with it, through a
# link (FreeBSD's /home is /usr/home; macOS's /var is /private/var): the
# same directory, all the same.
ln -s "$WORK/data" datalink
: > log
expect 0 "pause, where the service names it through a link" -- \
  hook FreeBSD SERVICE_NAME=postgresql SERVICE_DATA="$WORK/datalink/" sh "$PG" pause postgresql
contains "$(log)" "service postgresql onestop" "stops it by its service"
expect 0 "resume" -- hook FreeBSD SERVICE_NAME=postgresql sh "$PG" resume postgresql

# --- NetBSD: pkgsrc's pgsql -----------------------------------------------
: > log
expect 0 "pause, on NetBSD, by pgsql" -- hook NetBSD SERVICE_NAME=pgsql sh "$PG" pause postgresql
contains "$(log)" "service pgsql onestop" "stops pgsql"
expect 0 "resume" -- hook NetBSD SERVICE_NAME=pgsql sh "$PG" resume postgresql
contains "$(log)" "service pgsql onestart" "starts it"

# --- A service of another cluster's is not this one's -------------------
: > log
expect 0 "pause, where the service runs another data directory" -- \
  hook FreeBSD SERVICE_NAME=postgresql SERVICE_DATA=/var/db/postgres/data18 sh "$PG" pause postgresql
lacks "$(log)" "onestop" "stops no service"
contains "$(log)" "pg_ctl stop -D $(cd -P data && pwd -P) -m fast -w" "but the cluster, by pg_ctl"
expect 0 "resume" -- hook FreeBSD sh "$PG" resume postgresql
contains "$(log)" "pg_ctl start -D $(cd -P data && pwd -P) -w -l /dev/null -o" \
  "starts it by pg_ctl"
contains "$(log)" "-p\" \"5499\"" "as it was started"

# --- OpenBSD: rcctl ------------------------------------------------------------
: > log
expect 0 "pause, on OpenBSD, by rcctl" -- \
  hook OpenBSD RCCTL_FLAGS="-D $WORK/data -w -l /var/postgresql/logfile" sh "$PG" pause postgresql
contains "$(log)" "rcctl stop postgresql" "stops it"
expect 0 "resume" -- hook OpenBSD sh "$PG" resume postgresql
contains "$(log)" "rcctl -f start postgresql" "starts it"

# --- macOS: a cluster launchd does not keep, by pg_ctl ---------------------------
: > log
expect 0 "pause, on macOS, started by hand" -- hook Darwin sh "$PG" pause postgresql
contains "$(log)" "launchctl procinfo 4242" "asks launchd about it"
contains "$(log)" "pg_ctl stop" "and stops it by pg_ctl"
expect 0 "resume" -- hook Darwin sh "$PG" resume postgresql
contains "$(log)" "pg_ctl start" "starting it so"

# --- What writes to it, stopped first and started after, as each names it --
mkdir -p etc/also.d
printf '# what writes to the database\ncom.example.app\n' > etc/also.d/postgresql
cat > stubs/launchctl << EOF
#!/bin/sh
echo "launchctl \$*" >> "$WORK/log"
[ "\$1" != print ]
EOF
: > log
expect 0 "pause, on macOS, with what also.d names" -- hook Darwin sh "$PG" pause postgresql
contains "$(log)" "launchctl print system/com.example.app" "asks whether it runs"
cat > stubs/launchctl << EOF
#!/bin/sh
echo "launchctl \$*" >> "$WORK/log"
EOF
: > log
expect 0 "and with it running" -- hook Darwin sh "$PG" pause postgresql
contains "$(log)" "launchctl bootout system/com.example.app" "boots it out"
expect 0 "resume" -- hook Darwin sh "$PG" resume postgresql
contains "$(log)" "launchctl bootstrap system /Library/LaunchDaemons/com.example.app.plist" \
  "bootstraps it again"
rm -f etc/also.d/postgresql

# --- Which cluster -------------------------------------------------------
mkdir other
two="4242 $WORK/pgbin/postgres -D $WORK/data\n4343 $WORK/pgbin/postgres -D $WORK/other\n"
expect 1 "two clusters, and none named" -- hook FreeBSD PS_LIST="$two" sh "$PG" pause postgresql
contains "$ERR" "2 PostgreSQL clusters are running: say which with data_directory" "says so"
: > log
expect 0 "two, and data_directory names one" -- \
  hook FreeBSD PS_LIST="$two" RESTATE_SETTINGS="data_directory=$WORK/data" sh "$PG" pause postgresql
contains "$(log)" "pg_ctl stop -D $(cd -P data && pwd -P)" "pauses that one"
lacks "$(log)" "$WORK/other" "and not the other"
expect 0 "resume" -- hook FreeBSD sh "$PG" resume postgresql
expect 1 "none running" -- hook FreeBSD PS_LIST="" sh "$PG" pause postgresql
contains "$ERR" "no PostgreSQL cluster is running" "says so"
expect 1 "data_directory that is not one" -- \
  hook FreeBSD RESTATE_SETTINGS="data_directory=$WORK/nowhere" sh "$PG" pause postgresql
contains "$ERR" "is not a directory" "says so"

# --- stop = never, as anywhere: nothing stopped --------------------------
: > log
: > reply
expect 0 "stop = never" -- \
  hook FreeBSD RESTATE_SETTINGS="stop=never" RESTATE_REPLY="$WORK/reply" sh "$PG" pause postgresql
contains "$(cat dump/pg_dumpall.sql)" "-- a dump" "dumps it uncompressed"
lacks "$(log)" "stop" "stops nothing"
contains "$(cat reply)" "leave-out" "and leaves its files out"

# --- The others: each stopped and started by its system's own name -------
HOOKS="$HERE/../../hooks"
printf '#!/bin/sh\nexit 0\n' > stubs/bao
chmod 0755 stubs/bao
: > log
expect 0 "redis, on FreeBSD" -- hook FreeBSD sh "$HOOKS/redis" pause redis
contains "$(log)" "service redis onestop" "stops redis"
expect 0 "and resumes" -- hook FreeBSD sh "$HOOKS/redis" resume redis
contains "$(log)" "service redis onestart" "starting it"
: > log
expect 0 "redis, on OpenBSD" -- hook OpenBSD sh "$HOOKS/redis" pause redis
contains "$(log)" "rcctl stop redis" "by rcctl"
: > log
expect 0 "mongodb, on NetBSD" -- hook NetBSD RESTATE_DUMP_DIR= sh "$HOOKS/mongodb" pause mongod
contains "$(log)" "service mongodb onestop" "stops pkgsrc's mongodb"
: > log
expect 0 "mysql, on FreeBSD" -- hook FreeBSD RESTATE_DUMP_DIR= sh "$HOOKS/mysql" pause mysql
contains "$(log)" "service mysql-server onestop" "stops mysql-server"
expect 0 "and resumes" -- hook FreeBSD RESTATE_DUMP_DIR= sh "$HOOKS/mysql" resume mysql
contains "$(log)" "service mysql-server onestart" "starting it"
: > log
expect 0 "mysql, on OpenBSD" -- hook OpenBSD RESTATE_DUMP_DIR= sh "$HOOKS/mysql" pause mysql
contains "$(log)" "rcctl stop mysqld" "stops mysqld"
expect 1 "unifi, where it has no service" -- hook OpenBSD sh "$HOOKS/unifi" pause unifi
contains "$ERR" "no service of its own on this system to stop" "says so"
: > log
bao_settings="$(printf 'storage=file\nunseal_wait=0')"
expect 0 "openbao's file storage, on FreeBSD" -- \
  hook FreeBSD SERVICE_NAME=openbao RESTATE_SETTINGS="$bao_settings" sh "$HOOKS/openbao" pause openbao
contains "$(log)" "service openbao onestop" "stops openbao"
expect 0 "and resumes, unsealed" -- \
  hook FreeBSD RESTATE_SETTINGS="$bao_settings" sh "$HOOKS/openbao" resume openbao
contains "$(log)" "service openbao onestart" "starting it"

printf '\n'
if [ "$FAIL" -eq 0 ]; then
  printf '  \033[92m✓\033[0m %d hook checks passed\n\n' "$PASS"
  exit 0
fi
printf '  \033[91m✗\033[0m %d of %d hook checks failed\n\n' "$FAIL" "$((PASS + FAIL))"
exit 1
