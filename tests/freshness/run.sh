#!/bin/sh
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# The tests of scripts/os-freshness.py: every rule, the workflow check and
# the build-service checks, each on made-up targets with saved answers
# (--offline), so nothing is fetched and the day is fixed (--today).
#
#   tests/freshness/run.sh
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CHECK="$ROOT/scripts/os-freshness.py"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/restate-freshness.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
PASS=0
FAIL=0

ok()   { PASS=$((PASS + 1)); printf '  \033[92m✓\033[0m %s\n' "$*"; }
bad()  { FAIL=$((FAIL + 1)); printf '  \033[91m✗\033[0m %s\n' "$*"; }

# run NAME EXPECTED-EXIT ARGS...: the check, its output in $OUT.
run() {
  name="$1"
  want="$2"
  shift 2
  rc=0
  python3 "$CHECK" --today 2026-12-14 --root "$WORK/tree" "$@" > "$WORK/out" 2>&1 || rc=$?
  OUT="$(cat "$WORK/out")"
  if [ "$rc" = "$want" ]; then
    ok "$name: exits $want"
  else
    bad "$name: exits $rc, not $want"
    cat "$WORK/out"
  fi
}
has()  { if printf '%s\n' "$OUT" | grep -qF -- "$1"; then ok "$2"; else bad "$2 (no \"$1\")"; printf '%s\n' "$OUT"; fi; }
lacks() { if printf '%s\n' "$OUT" | grep -qF -- "$1"; then bad "$2 (\"$1\")"; printf '%s\n' "$OUT"; else ok "$2"; fi; }

mkdir -p "$WORK/tree/.github/workflows"
cat > "$WORK/tree/.github/workflows/w.yml" <<'EOF'
name: w
on: push
jobs:
  pkg:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        version: ["3.1", "3.2"]
    steps: [{run: "true"}]
  bsd:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        include:
          - {os: freebsd, version: "14.4"}
          - {os: freebsd, version: "15.1"}
          - {os: netbsd, version: "10.1"}
    steps: [{run: "true"}]
  rpm:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        distro: [el9, el10, leap16]
    steps: [{run: "true"}]
  ppa:
    runs-on: ubuntu-latest
    steps:
      - env:
          SERIES: ${{ vars.LAUNCHPAD_SERIES || 'jammy noble' }}
        run: "true"
EOF

# endoflife.date's answers, as of 2026-12-14.
cat > "$WORK/answers.json" <<'EOF'
{
 "https://endoflife.date/api/alpha.json": "[{\"cycle\":\"3.3\",\"releaseDate\":\"2026-11-01\",\"eol\":\"2028-11-01\"},{\"cycle\":\"3.2\",\"releaseDate\":\"2025-11-01\",\"eol\":\"2027-11-01\"},{\"cycle\":\"3.1\",\"releaseDate\":\"2024-11-01\",\"eol\":\"2026-11-01\"},{\"cycle\":\"3.4\",\"releaseDate\":\"2027-05-01\",\"eol\":\"2029-05-01\"}]",
 "https://endoflife.date/api/ubu.json": "[{\"cycle\":\"26.10\",\"lts\":false,\"releaseDate\":\"2026-10-09\",\"eol\":\"2027-07-15\"},{\"cycle\":\"26.04\",\"lts\":true,\"releaseDate\":\"2026-04-23\",\"eol\":\"2031-05-29\"},{\"cycle\":\"24.04\",\"lts\":true,\"releaseDate\":\"2024-04-25\",\"eol\":\"2029-05-31\"},{\"cycle\":\"22.04\",\"lts\":true,\"releaseDate\":\"2022-04-21\",\"eol\":\"2027-01-20\"}]",
 "https://endoflife.date/api/obsd.json": "[{\"cycle\":\"8.0\",\"releaseDate\":\"2026-10-20\",\"eol\":false},{\"cycle\":\"7.9\",\"releaseDate\":\"2026-04-20\",\"eol\":false},{\"cycle\":\"7.8\",\"releaseDate\":\"2025-10-20\",\"eol\":false}]",
 "https://endoflife.date/api/fbsd.json": "[{\"cycle\":\"15\",\"releaseDate\":\"2025-12-02\",\"eol\":\"2029-12-31\"},{\"cycle\":\"15.1\",\"releaseDate\":\"2026-06-02\",\"eol\":\"2027-03-31\"},{\"cycle\":\"15.0\",\"releaseDate\":\"2025-12-02\",\"eol\":\"2026-09-30\"},{\"cycle\":\"14\",\"releaseDate\":\"2024-01-01\",\"eol\":\"2028-11-30\"},{\"cycle\":\"14.5\",\"releaseDate\":\"2026-06-09\",\"eol\":\"2027-06-30\"},{\"cycle\":\"14.4\",\"releaseDate\":\"2025-12-09\",\"eol\":\"2026-12-31\"}]",
 "https://endoflife.date/api/nbsd.json": "[{\"cycle\":\"11\",\"releaseDate\":\"2026-04-01\",\"eol\":false,\"latest\":\"11.1\"},{\"cycle\":\"10\",\"releaseDate\":\"2024-03-28\",\"eol\":false,\"latest\":\"10.2\"}]",
 "https://endoflife.date/api/mac.json": "[{\"cycle\":\"27\",\"releaseDate\":\"2026-09-15\",\"eol\":false},{\"cycle\":\"15\",\"releaseDate\":\"2024-09-16\",\"eol\":false},{\"cycle\":\"14\",\"releaseDate\":\"2023-09-26\",\"eol\":\"2026-11-30\"}]",
 "https://endoflife.date/api/el.json": "[{\"cycle\":\"10\",\"releaseDate\":\"2025-05-27\",\"eol\":\"2035-05-31\"},{\"cycle\":\"9\",\"releaseDate\":\"2022-05-26\",\"eol\":\"2032-05-31\"},{\"cycle\":\"8\",\"releaseDate\":\"2021-03-30\",\"eol\":\"2029-05-31\"}]",
 "https://copr.fedorainfracloud.org/api_3/project?ownername=me&projectname=pkg": "{\"chroot_repos\":{\"epel-9-x86_64\":\"\",\"epel-10-x86_64\":\"\",\"fedora-43-x86_64\":\"\"}}",
 "https://api.launchpad.net/devel/~me/+archive/ubuntu/pkg/processors": "{\"entries\":[{\"name\":\"amd64\"},{\"name\":\"armhf\"}]}",
 "https://api.launchpad.net/devel/~me/+archive/ubuntu/pkg?ws.op=getPublishedSources&status=Published&ws.size=300": "{\"entries\":[{\"source_package_name\":\"restate\",\"distro_series_link\":\"https://api.launchpad.net/devel/ubuntu/jammy\"},{\"source_package_name\":\"restate\",\"distro_series_link\":\"https://api.launchpad.net/devel/ubuntu/plucky\"}]}",
 "https://download.example/obs/": "<a href=\"./16.0/\">16.0/</a> <a href=\"./15.6/\">15.6/</a>",
 "https://download.example/obs/16.0/": "<a href=\"./x86_64/\">x86_64/</a> <a href=\"./s390x/\">s390x/</a> <a href=\"./repodata/\">repodata/</a>",
 "https://download.example/obs/16.0/x86_64/": "<a href=\"./restate-5.5.0.2-lp160.1.1.x86_64.rpm\">r</a>",
 "https://download.example/obs/16.0/s390x/": "<a href=\"./restate-5.5.0.2-lp160.1.1.s390x.rpm\">r</a>"
}
EOF

# targets NAME JSON-SYSTEMS: a build-targets.json with these systems.
targets() {
  cat > "$WORK/$1.json" <<EOF
{"schema": 1, "systems": [$2],
 "services": {"copr": {"project": "me/pkg", "settings": "https://copr.example/edit/"},
              "obs": {"project": "home:me", "package": "restate",
                      "download": "https://download.example/obs",
                      "settings": "https://obs.example/repositories"}}}
EOF
}

echo "all_supported"
targets all '{"name": "Alpha", "slug": "alpha", "rule": "all_supported", "releases": ["3.1", "3.2"],
  "workflows": [{"file": ".github/workflows/w.yml", "job": "pkg", "axis": "version"}]}'
run "all_supported" 1 --targets "$WORK/all.json" --offline "$WORK/answers.json" --no-live
has "Alpha 3.1 reached its end of life on 2026-11-01" "a release past its end of life is an error"
has "Alpha 3.3 is supported" "a supported release not declared is an error"
lacks "Alpha 3.4" "a release not out yet is not asked for"
has "Remove 3.1 from \"releases\" for Alpha" "and says how to put it right"

echo "the workflows"
targets wf '{"name": "Alpha", "slug": "alpha", "rule": "all_supported", "releases": ["3.2", "3.3"],
  "workflows": [{"file": ".github/workflows/w.yml", "job": "pkg", "axis": "version"}]}'
run "a matrix that disagrees" 1 --targets "$WORK/wf.json" --offline "$WORK/answers.json" --no-live
has "Alpha 3.3 is declared and .github/workflows/w.yml, job pkg, matrix version does not build it" \
  "a declared release the matrix lacks"
has "Alpha 3.1 is built by .github/workflows/w.yml, job pkg, matrix version and not declared" \
  "a matrix release not declared"
targets map '{"name": "EL", "slug": "el", "rule": "all_supported", "releases": ["8", "9", "10"],
  "workflows": [{"file": ".github/workflows/w.yml", "job": "rpm", "axis": "distro",
                 "map": {"el8": "8", "el9": "9", "el10": "10"}}]}'
run "a mapped matrix" 1 --targets "$WORK/map.json" --offline "$WORK/answers.json" --no-live
has "Add el8 to .github/workflows/w.yml, job rpm, matrix distro" "names the matrix value to add"
lacks "leap16" "and leaves out the values that are another system's"

echo "lts"
targets lts '{"name": "Ubu", "slug": "ubu", "rule": "lts", "releases": ["22.04", "24.04"],
  "launchpad": {"archive": "~me/+archive/ubuntu/pkg", "page": "https://lp.example/pkg",
                "series": {"22.04": "jammy", "24.04": "noble", "26.04": "resolute"},
                "processors": ["amd64", "arm64"]},
  "workflows": [{"file": ".github/workflows/w.yml", "variable": "LAUNCHPAD_SERIES"}]}'
run "lts" 1 --targets "$WORK/lts.json" --offline "$WORK/answers.json" --no-live
has "Ubu 26.04 is supported" "an LTS release not declared is an error"
lacks "Ubu 26.10" "an interim release is not asked for"
has "Ubu 22.04 reaches its end of life on 2027-01-20, in 37 days" "within 60 days is a warning"

echo "newest"
targets newest '{"name": "OBSD", "slug": "obsd", "rule": "newest", "count": 2, "releases": ["7.8", "7.9"]}'
run "newest" 1 --targets "$WORK/newest.json" --offline "$WORK/answers.json" --no-live
has "OBSD 8.0 is supported" "the newest two are asked for"

echo "newest_point_per_major"
targets fbsd '{"name": "FBSD", "slug": "fbsd", "rule": "newest_point_per_major", "releases": ["14.4", "15.1"],
  "workflows": [{"file": ".github/workflows/w.yml", "job": "bsd", "axis": "version", "filter": {"os": "freebsd"}}]}'
run "newest_point_per_major" 1 --targets "$WORK/fbsd.json" --offline "$WORK/answers.json" --no-live
has "FBSD 14.5 is supported" "the newest point of each major is asked for"
has "FBSD 14.4 reaches its end of life on 2026-12-31" "an older point near its end is a warning"
lacks "FBSD 15.0 is supported" "an older point is not asked for"
lacks "FBSD 14 is" "nor the major itself"

echo "a release waiting for an image"
# The page a waiting release waits on: without it, then with it.
python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
a = json.load(open(w + "/answers.json"))
a["https://image.example/readme"] = "### [FreeBSD]\n| 15.1 | yes |\n### [NetBSD]\n| 14.5 | yes |\n"
json.dump(a, open(w + "/wait-no.json", "w"))
a["https://image.example/readme"] = "### [FreeBSD]\n| 15.1 | yes |\n| 14.5 | yes |\n"
json.dump(a, open(w + "/wait-yes.json", "w"))
PY
WAIT='"waiting": {"14.5": {"reason": "no image of it", "url": "https://image.example/readme",
  "pattern": "### \\[FreeBSD\\][^#]*\\| *14\\.5 *\\|"}}'
targets wait "{\"name\": \"FBSD\", \"slug\": \"fbsd\", \"rule\": \"newest_point_per_major\", \"releases\": [\"15.1\"], $WAIT}"
run "waiting, not live" 0 --targets "$WORK/wait.json" --offline "$WORK/answers.json" --no-live
has "WARNING: FBSD 14.5 is supported (released 2026-06-09, end of life 2027-06-30) and restate is not built for it yet: no image of it" \
  "a waiting release is a warning, with its reason"
run "waiting, live, not listed" 1 --targets "$WORK/wait.json" --offline "$WORK/wait-no.json"
has "WARNING: FBSD 14.5 is supported" "is still a warning while the page does not list it"
lacks "can be built now" "only the system's own section of the page counts"
run "waiting, live, listed" 1 --targets "$WORK/wait.json" --offline "$WORK/wait-yes.json"
has "ERROR: FBSD 14.5 can be built now: https://image.example/readme lists it" "is an error once the page lists it"
lacks "WARNING: FBSD 14.5" "and no longer a warning"
run "waiting, live, page unreadable" 1 --targets "$WORK/wait.json" --offline "$WORK/answers.json"
has "NOTE: FBSD 14.5: https://image.example/readme could not be read" "an unreadable page is said"
has "WARNING: FBSD 14.5 is supported" "and the release still waits"
targets wait2 '{"name": "FBSD", "slug": "fbsd", "rule": "newest_point_per_major", "releases": ["14.5", "15.1"],
  "waiting": {"15.1": {"reason": "r", "url": "u", "pattern": "p"}, "15.0": {"reason": "r", "url": "u", "pattern": "p"}}}'
run "stale waiting entries" 1 --targets "$WORK/wait2.json" --offline "$WORK/answers.json" --no-live
has "FBSD 15.1 is built, and still listed as waiting" "a waiting release that is built is an error"
has "FBSD 15.0 is listed as waiting, and is not a release restate is to be built for" \
  "a waiting release the rule does not ask for is an error"

echo "a major cycle"
targets nbsd '{"name": "NBSD", "slug": "nbsd", "rule": "all_supported", "cycle": "major", "releases": ["10.1", "11.1"],
  "workflows": [{"file": ".github/workflows/w.yml", "job": "bsd", "axis": "version", "filter": {"os": "netbsd"}}]}'
run "a major cycle" 1 --targets "$WORK/nbsd.json" --offline "$WORK/answers.json" --no-live
has "NBSD 10's newest release is 10.2; restate is built on 10.1" "a newer point release is a warning"
has "NBSD 11.1 is declared and .github/workflows/w.yml, job bsd, matrix version (os: netbsd) does not build it" \
  "the filter keeps to its own entries"

echo "floor"
targets floor '{"name": "Mac", "slug": "mac", "rule": "floor", "min": "14"}'
run "floor past its end" 1 --targets "$WORK/floor.json" --offline "$WORK/answers.json" --no-live
has "Mac 14, the oldest restate is built for, reached its end of life" "a floor past its end is an error"
has "Raise \"min\" for Mac in build-targets.json to 15" "and names the next"
targets floor2 '{"name": "Mac", "slug": "mac", "rule": "floor", "min": "15"}'
run "floor supported" 0 --targets "$WORK/floor2.json" --offline "$WORK/answers.json" --no-live

echo "rolling"
targets roll '{"name": "Arch", "rule": "rolling"}'
run "rolling" 0 --targets "$WORK/roll.json" --offline "$WORK/answers.json" --no-live
has "0 errors, 0 warnings" "nothing to check"

echo "the build services"
targets live '{"name": "EL", "slug": "el", "rule": "all_supported", "releases": ["8", "9", "10"],
  "copr": {"chroot": "epel-{release}-{arch}", "processors": ["x86_64"]}},
  {"name": "Ubu", "slug": "ubu", "rule": "lts", "releases": ["22.04", "24.04", "26.04"],
   "launchpad": {"archive": "~me/+archive/ubuntu/pkg", "page": "https://lp.example/pkg",
                 "series": {"22.04": "jammy", "24.04": "noble", "26.04": "resolute"},
                 "processors": ["amd64", "arm64"]}},
  {"name": "Leap", "rule": "rolling", "releases": ["16.0", "16.1"],
   "obs": {"repository": "{release}", "processors": ["x86_64", "aarch64"]}}'
run "the build services" 1 --targets "$WORK/live.json" --offline "$WORK/answers.json"
has "COPR me/pkg does not build for epel-8-x86_64" "a chroot missing from COPR"
has "COPR me/pkg builds for fedora-43-x86_64, which build-targets.json does not declare" \
  "a chroot COPR builds and should not"
has "the PPA does not build for arm64" "a processor missing from the PPA"
has "the PPA builds for armhf" "a processor the PPA builds and should not"
has "the PPA has nothing published for noble" "a series with nothing published"
has "the PPA still publishes restate for plucky" "a series published and not declared"
has "publishes no 16.1 repository" "an OBS repository missing"
has "publishes no restate for 16.0 on aarch64" "an OBS architecture missing"
has "publishes restate for 16.0 on s390x, which build-targets.json does not declare" \
  "an OBS architecture not declared is a warning"
has "also has the repository 15.6" "another package's repository is a note"

echo "an answer that is not there"
echo '{}' > "$WORK/none.json"
run "a missing answer" 1 --targets "$WORK/all.json" --offline "$WORK/none.json" --no-live
has "Alpha: endoflife.date could not be read" "is an error that says so"

echo
if [ "$FAIL" -gt 0 ]; then
  printf '  \033[91m✗\033[0m %d of %d checks failed\n' "$FAIL" $((PASS + FAIL))
  exit 1
fi
printf '  \033[92m✓\033[0m %d checks, all passed\n' "$PASS"
