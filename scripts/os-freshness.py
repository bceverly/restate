#!/usr/bin/env python3
#
# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Whether restate is built for every operating system release it should be,
# and for none that has reached its end of life:
#
#   scripts/os-freshness.py [--targets FILE] [--today YYYY-MM-DD]
#                           [--offline FILE] [--record FILE] [--no-live]
#
# build-targets.json declares each system, its releases and processors, the
# rule its releases follow, and where each is built. This checks it against
#
#   - endoflife.date (https://endoflife.date/api/<slug>.json): a declared
#     release past its end of life, or one the rule says is supported and is
#     not declared, is an error; one within 60 days of its end, a warning
#   - the workflows: a matrix that disagrees with the declared releases
#
# A supported release restate cannot be built for yet -- the VM action has no
# image of it -- goes in the system's "waiting" ({release: {"reason", "url",
# "pattern"}}): a warning, not an error, while it waits. Live, the page at
# "url" is read, and once "pattern" (a regular expression) is found there --
# the action lists the release -- the wait is over, and it is an error again.
# A "waiting" entry for a release that is declared, or that the rule does not
# ask for, is an error: it would hide nothing, and only go stale.
#   - the build services, live: the chroots COPR builds, the processors and
#     series of the Launchpad PPA, and what the openSUSE Build Service
#     publishes -- either way: one missing, or one there that should not be
#
# Each finding says what is wrong and how to put it right, step by step.
# Exits 1 on any error, 0 with warnings alone. --offline reads every answer
# from a file --record wrote (a JSON object of URL to body), for the tests;
# --no-live leaves the build services out. As SysManage's
# scripts/check_os_freshness.py does for its own.
import argparse
import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.request

WARN_DAYS = 60
EOL_API = "https://endoflife.date/api/{slug}.json"
COPR_API = "https://copr.fedorainfracloud.org/api_3/project?ownername={owner}&projectname={name}"
LP_API = "https://api.launchpad.net/devel/{archive}"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Answers:
    """Every answer from the network, or from a file of earlier ones."""

    def __init__(self, offline=None):
        self.offline = None
        self.seen = {}
        if offline:
            with open(offline, encoding="utf-8") as f:
                self.offline = json.load(f)

    def get(self, url):
        if self.offline is not None:
            if url not in self.offline:
                raise LookupError("no saved answer for " + url)
            body = self.offline[url]
        else:
            req = urllib.request.Request(url, headers={"User-Agent": "restate-os-freshness"})
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read().decode("utf-8", "replace")
        self.seen[url] = body
        return body

    def json(self, url):
        return json.loads(self.get(url))


class Findings:
    def __init__(self):
        self.items = []

    def error(self, text, steps):
        self.items.append(("ERROR", text, steps))

    def warn(self, text, steps):
        self.items.append(("WARNING", text, steps))

    def note(self, text):
        self.items.append(("NOTE", text, []))

    def errors(self):
        return sum(1 for i in self.items if i[0] == "ERROR")

    def show(self, out):
        for level, text, steps in self.items:
            out.write("%s: %s\n" % (level, text))
            for n, step in enumerate(steps, 1):
                out.write("    %d. %s\n" % (n, step))


def version_key(v):
    return [int(p) if p.isdigit() else p for p in re.split(r"[.\-]", str(v))]


def day(text):
    return datetime.date.fromisoformat(text)


def ended(cycle, today):
    eol = cycle.get("eol")
    if eol is True:
        return True
    if not eol:
        return False
    return day(eol) <= today


def released(cycle, today):
    rel = cycle.get("releaseDate")
    return rel is None or day(rel) <= today


def cycle_of(system, release):
    if system.get("cycle") == "major":
        return str(release).split(".")[0]
    return str(release)


def expected_cycles(system, data, today):
    """The cycles the system's rule says are to be built for."""
    live = [c for c in data if released(c, today) and not ended(c, today)]
    rule = system["rule"]
    if rule == "all_supported":
        return {str(c["cycle"]) for c in live}
    if rule == "lts":
        return {str(c["cycle"]) for c in live if c.get("lts")}
    if rule == "newest":
        live.sort(key=lambda c: c.get("releaseDate") or "", reverse=True)
        return {str(c["cycle"]) for c in live[: int(system.get("count", 1))]}
    if rule == "newest_point_per_major":
        majors = {str(c["cycle"]) for c in live if "." not in str(c["cycle"])}
        want = set()
        for major in majors:
            points = [str(c["cycle"]) for c in live if str(c["cycle"]).startswith(major + ".")]
            if points:
                want.add(max(points, key=version_key))
        return want
    return None


def check_lifecycle(system, answers, today, f, live=True):
    slug = system.get("slug")
    rule = system["rule"]
    if not slug or rule == "rolling":
        return
    name = system["name"]
    try:
        data = answers.json(EOL_API.format(slug=slug))
    except (LookupError, OSError, ValueError) as e:
        f.error("%s: endoflife.date could not be read (%s)" % (name, e),
                ["Run the check again later; if it keeps failing, see whether the slug "
                 "\"%s\" in build-targets.json is still endoflife.date's." % slug])
        return
    by_cycle = {str(c["cycle"]): c for c in data}
    if rule == "floor":
        low = by_cycle.get(str(system["min"]))
        if low is None:
            f.error("%s: endoflife.date has no release %s, the oldest declared" % (name, system["min"]),
                    ["Correct \"min\" for %s in build-targets.json." % name])
        elif ended(low, today):
            oldest = min((str(c["cycle"]) for c in data if not ended(c, today)), key=version_key)
            f.error("%s %s, the oldest restate is built for, reached its end of life on %s"
                    % (name, system["min"], low.get("eol")),
                    ["Raise \"min\" for %s in build-targets.json to %s." % (name, oldest),
                     "Raise the minimum the README and the release notes name, and the "
                     "deployment target the build uses, to match."])
        return
    declared = {}
    for release in system.get("releases", []):
        declared.setdefault(cycle_of(system, release), []).append(str(release))
    for cyc, releases in sorted(declared.items(), key=lambda kv: version_key(kv[0])):
        c = by_cycle.get(cyc)
        if c is None:
            f.error("%s %s: endoflife.date has no such release" % (name, cyc),
                    ["Correct the release in build-targets.json, or remove it."])
            continue
        if ended(c, today):
            f.error("%s %s reached its end of life on %s, and restate is still built for it"
                    % (name, cyc, c.get("eol")),
                    ["Remove %s from \"releases\" for %s in build-targets.json." % (cyc, name),
                     "Remove it from every workflow matrix and build service named below or "
                     "in build-targets.json, and from the README."])
            continue
        eol = c.get("eol")
        if isinstance(eol, str) and (day(eol) - today).days <= WARN_DAYS:
            f.warn("%s %s reaches its end of life on %s, in %d days"
                   % (name, cyc, eol, (day(eol) - today).days),
                   ["On that day, remove it from build-targets.json, the workflows, the "
                    "build services and the README."])
        latest = c.get("latest")
        if system.get("cycle") == "major" and latest and str(latest) not in releases:
            f.warn("%s %s's newest release is %s; restate is built on %s"
                   % (name, cyc, latest, ", ".join(releases)),
                   ["Change %s to %s in build-targets.json and the workflow matrices, "
                    "once the VM action has an image of it." % (", ".join(releases), latest)])
    want = expected_cycles(system, data, today)
    waiting = system.get("waiting") or {}
    for cyc in sorted(waiting, key=version_key):
        if cyc in declared:
            f.error("%s %s is built, and still listed as waiting" % (name, cyc),
                    ["Remove %s from \"waiting\" for %s in build-targets.json." % (cyc, name)])
        elif want is not None and cyc not in want:
            f.error("%s %s is listed as waiting, and is not a release restate is to be built for"
                    % (name, cyc),
                    ["Remove %s from \"waiting\" for %s in build-targets.json." % (cyc, name)])
    for cyc in sorted((want or set()) - set(declared), key=version_key):
        c = by_cycle[cyc]
        wait = waiting.get(cyc)
        if wait and not (live and waited_for(wait, answers, name, cyc, f)):
            f.warn("%s %s is supported (released %s, end of life %s) and restate is not built "
                   "for it yet: %s" % (name, cyc, c.get("releaseDate"), c.get("eol"), wait["reason"]),
                   ["Nothing to do until it can be built; the weekly check says when %s lists it."
                    % wait["url"]])
            continue
        if wait:
            f.error("%s %s can be built now: %s lists it" % (name, cyc, wait["url"]),
                    ["Update the pinned action to a release that has it, if the pin is older.",
                     "Remove %s from \"waiting\" for %s in build-targets.json." % (cyc, name),
                     "Add %s to \"releases\" for %s there, to the workflow matrices and build "
                     "services it names for %s, and to the README." % (cyc, name, name)])
            continue
        f.error("%s %s is supported (released %s, end of life %s) and restate is not built for it"
                % (name, cyc, c.get("releaseDate"), c.get("eol")),
                ["Add %s to \"releases\" for %s in build-targets.json." % (cyc, name),
                 "Add it to the workflow matrices and build services build-targets.json "
                 "names for %s, and to the README." % name])


def waited_for(wait, answers, name, cyc, f):
    """Whether the page a waiting release waits on now lists it."""
    try:
        return re.search(wait["pattern"], answers.get(wait["url"])) is not None
    except (LookupError, OSError) as e:
        f.note("%s %s: %s could not be read (%s); still waiting" % (name, cyc, wait["url"], e))
        return False


def matrix_values(job, axis, filt):
    matrix = (job.get("strategy") or {}).get("matrix") or {}
    values = []
    if not filt and isinstance(matrix.get(axis), list):
        values.extend(str(v) for v in matrix[axis])
    for entry in matrix.get("include") or []:
        if axis in entry and all(str(entry.get(k)) == str(v) for k, v in (filt or {}).items()):
            if str(entry[axis]) not in values:
                values.append(str(entry[axis]))
    return values


def check_workflows(system, root, f, cache):
    name = system["name"]
    declared = {str(r) for r in system.get("releases", [])}
    for spec in system.get("workflows", []):
        path = os.path.join(root, spec["file"])
        if spec.get("variable"):
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            m = re.search(r"vars\.%s \|\| '([^']*)'" % re.escape(spec["variable"]), text)
            if not m:
                f.error("%s: %s has no default for %s" % (name, spec["file"], spec["variable"]),
                        ["Give it one: ${{ vars.%s || '...' }}." % spec["variable"]])
                continue
            have = set(m.group(1).split())
            series = system["launchpad"]["series"]
            want = {series[r] for r in declared if r in series}
            for r in declared - set(series):
                f.error("%s %s: build-targets.json names no Ubuntu series for it" % (name, r),
                        ["Add \"%s\": \"<codename>\" to launchpad.series." % r])
            if have != want:
                f.error("%s: %s builds for the series %s; build-targets.json says %s"
                        % (name, spec["file"], " ".join(sorted(have)), " ".join(sorted(want))),
                        ["Make the default of %s in %s \"%s\"."
                         % (spec["variable"], spec["file"], " ".join(sorted(want))),
                         "If the repository variable %s is set (Settings > Secrets and "
                         "variables > Actions > Variables), make it the same, or delete it."
                         % spec["variable"]])
            continue
        if yaml is None:
            f.error("PyYAML is not installed, so the workflows were not checked",
                    ["pip install pyyaml (or apt install python3-yaml), then run it again."])
            return
        if path not in cache:
            with open(path, encoding="utf-8") as fh:
                cache[path] = yaml.safe_load(fh)
        job = (cache[path].get("jobs") or {}).get(spec["job"])
        if job is None:
            f.error("%s: %s has no job %s" % (name, spec["file"], spec["job"]),
                    ["Correct the job named for %s in build-targets.json." % name])
            continue
        values = matrix_values(job, spec["axis"], spec.get("filter"))
        mapping = spec.get("map")
        if mapping:
            have = {mapping[v] for v in values if v in mapping}
        else:
            have = set(values)
        where = "%s, job %s, matrix %s" % (spec["file"], spec["job"], spec["axis"])
        if spec.get("filter"):
            where += " (%s)" % ", ".join("%s: %s" % kv for kv in spec["filter"].items())
        back = {v: k for k, v in mapping.items()} if mapping else {}
        for r in sorted(declared - have, key=version_key):
            f.error("%s %s is declared and %s does not build it" % (name, r, where),
                    ["Add %s to %s." % (back.get(r, r), where)])
        for r in sorted(have - declared, key=version_key):
            f.error("%s %s is built by %s and not declared" % (name, r, where),
                    ["If it is past its end of life, remove %s from %s; if not, add %s to "
                     "build-targets.json." % (back.get(r, r), where, r)])


def check_copr(targets, answers, f):
    copr = targets["services"]["copr"]
    owner, project = copr["project"].split("/")
    want = set()
    for system in targets["systems"]:
        c = system.get("copr")
        if not c:
            continue
        for release in system["releases"]:
            for arch in c["processors"]:
                want.add(c["chroot"].format(release=release, arch=arch))
    try:
        have = set(answers.json(COPR_API.format(owner=owner, name=project))["chroot_repos"])
    except (LookupError, OSError, ValueError, KeyError) as e:
        f.error("COPR %s could not be read (%s)" % (copr["project"], e),
                ["Run the check again later; the API is %s." % COPR_API.format(owner=owner, name=project)])
        return
    missing = sorted(want - have)
    extra = sorted(have - want)
    if missing:
        f.error("COPR %s does not build for %s" % (copr["project"], ", ".join(missing)),
                ["Open %s (signed in as the project's owner)." % copr["settings"],
                 "Under Chroots, check %s, then Update." % ", ".join(missing),
                 "Resubmit the newest build (Builds > the newest > Resubmit) for them, or "
                 "wait for the next release to build them."])
    if extra:
        f.error("COPR %s builds for %s, which build-targets.json does not declare"
                % (copr["project"], ", ".join(extra)),
                ["If they are past their end of life: open %s, uncheck %s under Chroots, "
                 "then Update." % (copr["settings"], ", ".join(extra)),
                 "If not: add them to build-targets.json."])


def check_launchpad(system, answers, f):
    lp = system["launchpad"]
    name = system["name"]
    base = LP_API.format(archive=lp["archive"])
    try:
        procs = {p["name"] for p in answers.json(base + "/processors")["entries"]}
        pub = answers.json(base + "?ws.op=getPublishedSources&status=Published&ws.size=300")
        series = {e["distro_series_link"].rsplit("/", 1)[1] for e in pub["entries"]
                  if e.get("source_package_name") == "restate"}
    except (LookupError, OSError, ValueError, KeyError) as e:
        f.error("Launchpad %s could not be read (%s)" % (lp["archive"], e),
                ["Run the check again later."])
        return
    want_procs = set(lp["processors"])
    missing = sorted(want_procs - procs)
    extra = sorted(procs - want_procs)
    if missing:
        f.error("the PPA does not build for %s" % ", ".join(missing),
                ["Open %s/+edit (signed in as its owner)." % lp["page"],
                 "Under Processors, check %s, then Save." % ", ".join(missing),
                 "The next release's upload builds for them: Launchpad does not build an "
                 "upload already there for a processor turned on later."])
    if extra:
        f.error("the PPA builds for %s, which build-targets.json does not declare"
                % ", ".join(extra),
                ["Open %s/+edit and uncheck %s under Processors, or add them to "
                 "build-targets.json." % (lp["page"], ", ".join(extra))])
    want_series = {lp["series"][r] for r in system["releases"] if r in lp["series"]}
    for s in sorted(want_series - series):
        f.error("the PPA has nothing published for %s" % s,
                ["See %s/+packages: a failed build for %s says why." % (lp["page"], s),
                 "If there has been no release since %s was added, the next one uploads it." % s])
    for s in sorted(series - want_series):
        f.error("the PPA still publishes restate for %s, which build-targets.json does not "
                "declare" % s,
                ["If %s is past its end of life: open %s/+delete-packages, select restate in "
                 "%s, and delete it." % (s, lp["page"], s),
                 "If not: add its release to build-targets.json."])
    f.note("%s: the PPA builds for %s, and publishes for %s"
           % (name, " ".join(sorted(procs)), " ".join(sorted(series))))


def listing(answers, url):
    return set(re.findall(r'href="\./([^"/?]+)/"', answers.get(url)))


def check_obs(targets, answers, f):
    obs = targets["services"]["obs"]
    want = {}
    for system in targets["systems"]:
        o = system.get("obs")
        if not o:
            continue
        for release in system.get("releases") or [None]:
            repo = o["repository"].format(release=release)
            want.setdefault(repo, set()).update(o["processors"])
    try:
        repos = listing(answers, obs["download"] + "/")
    except (LookupError, OSError) as e:
        f.error("the openSUSE Build Service's %s could not be read (%s)" % (obs["project"], e),
                ["Run the check again later."])
        return
    for repo in sorted(want):
        if repo not in repos:
            f.error("the openSUSE Build Service publishes no %s repository for %s"
                    % (repo, obs["project"]),
                    ["Open %s (signed in)." % obs["settings"],
                     "Add a repository for %s with the architectures %s, then let it build."
                     % (repo, ", ".join(sorted(want[repo])))])
            continue
        try:
            arches = listing(answers, "%s/%s/" % (obs["download"], repo))
        except (LookupError, OSError) as e:
            f.error("OBS %s could not be read (%s)" % (repo, e), ["Run the check again later."])
            continue
        built = set()
        for arch in sorted(arches - {"repodata", "src", "noarch"}):
            try:
                text = answers.get("%s/%s/%s/" % (obs["download"], repo, arch))
            except (LookupError, OSError):
                continue
            if re.search(r'href="\./%s-[0-9][^"]*\.rpm"' % re.escape(obs["package"]), text):
                built.add(arch)
        for arch in sorted(want[repo] - built):
            f.error("the openSUSE Build Service publishes no %s for %s on %s"
                    % (obs["package"], repo, arch),
                    ["Open %s (signed in), repository %s." % (obs["settings"], repo),
                     "Check the architecture %s, then see the package's build results "
                     "for why it has none." % arch])
        for arch in sorted(built - want[repo]):
            f.warn("the openSUSE Build Service publishes %s for %s on %s, which "
                   "build-targets.json does not declare" % (obs["package"], repo, arch),
                   ["Add %s to the processors for %s in build-targets.json, or disable the "
                    "build of %s there for %s." % (arch, repo, obs["package"], arch)])
    # The project's repositories are shared with other packages (SysManage's):
    # one restate does not use is said, not an error.
    for repo in sorted(repos - set(want)):
        f.note("the openSUSE Build Service project %s also has the repository %s, which "
               "restate does not declare" % (obs["project"], repo))


try:
    import yaml  # noqa: E402
except ImportError:
    yaml = None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--targets", default=os.path.join(ROOT, "build-targets.json"))
    ap.add_argument("--root", default=ROOT, help="the tree the workflows are in")
    ap.add_argument("--today", help="YYYY-MM-DD, instead of today")
    ap.add_argument("--offline", help="answers saved with --record, instead of the network")
    ap.add_argument("--record", help="save every answer read to this file")
    ap.add_argument("--no-live", action="store_true", help="leave the build services out")
    args = ap.parse_args(argv)

    today = day(args.today) if args.today else datetime.date.today()
    with open(args.targets, encoding="utf-8") as fh:
        targets = json.load(fh)
    answers = Answers(args.offline)
    f = Findings()
    cache = {}
    for system in targets["systems"]:
        check_lifecycle(system, answers, today, f, live=not args.no_live)
        check_workflows(system, args.root, f, cache)
    if not args.no_live:
        check_copr(targets, answers, f)
        for system in targets["systems"]:
            if system.get("launchpad"):
                check_launchpad(system, answers, f)
        check_obs(targets, answers, f)
    if args.record:
        with open(args.record, "w", encoding="utf-8") as fh:
            json.dump(answers.seen, fh, indent=1, sort_keys=True)
    f.show(sys.stdout)
    n = f.errors()
    warns = sum(1 for i in f.items if i[0] == "WARNING")
    print("%d error%s, %d warning%s (as of %s)"
          % (n, "" if n == 1 else "s", warns, "" if warns == 1 else "s", today))
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
