/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "cmd.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "arch.h"
#include "autoinstall.h"
#include "baseline.h"
#include "bsdrebuild.h"
#include "buildsheet.h"
#include "clones.h"
#include "crypto.h"
#include "diff.h"
#include "fda.h"
#include "fsflags.h"
#include "fstab.h"
#include "grant.h"
#include "gzip.h"
#include "hooks.h"
#include "identity.h"
#include "image.h"
#include "index.h"
#include "installer.h"
#include "jobs.h"
#include "live.h"
#include "machine.h"
#include "meta.h"
#include "mounts.h"
#include "packages.h"
#include "pgp.h"
#include "progress.h"
#include "reinstall.h"
#include "remote.h"
#include "repo.h"
#include "repos.h"
#include "restore.h"
#include "result.h"
#include "rules.h"
#include "run.h"
#include "scan.h"
#include "seal.h"
#include "self.h"
#include "sha256.h"
#include "sign.h"
#include "snap.h"
#include "sources.h"
#include "tar.h"
#include "token.h"
#include "util.h"
#include "vmspec.h"

/* The paths a restore's result names, of all it puts back. */
#define RESTORE_PLAN_MAX 1000

/* A machine description read on its own is refused beyond this size. */
#define MACHINE_MAX ((size_t)16 * 1024 * 1024)

/* ------------------------------------------------------------------------- */
/* Rules                                                                     */
/* ------------------------------------------------------------------------- */

/* The rules the capture recorded, `o->classified`, if verify or status has
 * them; otherwise the built-in rules for the chosen system, then every
 * --rules file in the order given. `os_used` is set to the system whose
 * built-ins were taken. */
static bool load_rules(const struct rs_options *o, struct rs_rules *rules,
                       const char **os_used)
{
    struct rs_buf err;
    size_t        i;

    rs_rules_init(rules);
    *os_used = o->os ? o->os : rs_rules_host_os();
    if (o->classified)
    {
        if (!rs_rules_from_json(rules, o->classified, "the capture's rules"))
        {
            rs_error("the index's classification is not a list of rules; give --rules (or "
                     "--no-default-rules) to classify by instead");
            rs_rules_free(rules);
            return false;
        }
        return true;
    }
    if (!o->no_default_rules)
    {
        if (!*os_used)
        {
            rs_warn("no built-in rules for this system; pass --os=NAME or --rules=FILE");
        } else
        {
            (void)rs_rules_add_builtin(rules, *os_used);
        }
    }
    rs_buf_init(&err);
    for (i = 0; i < o->nrules_files; i++)
    {
        if (!rs_rules_load_file(rules, o->rules_files[i], &err))
        {
            rs_error("%s", err.data);
            rs_buf_free(&err);
            rs_rules_free(rules);
            return false;
        }
    }
    rs_buf_free(&err);
    return true;
}

/* How a scan classifies, as the index records it (index.h): every rule in
 * effect, built-in or read, so that verify and status classify by exactly
 * these whatever restate later runs them. Left out (null) if a pattern is
 * not UTF-8, which the index's JSON cannot hold as a string. */
static void record_classification(const struct rs_options *o, const struct rs_rules *rules,
                                  struct rs_jval *out)
{
    struct rs_jval *list;
    size_t          i;

    for (i = 0; i < rules->count; i++)
    {
        if (!rs_utf8_valid(rules->rules[i].pattern, strlen(rules->rules[i].pattern)))
        {
            return;
        }
    }
    rs_jval_set_object(out);
    list = rs_jobj_add(out, "rules");
    rs_jval_set_array(list);
    for (i = 0; i < rules->count; i++)
    {
        struct rs_jval *pair = rs_jarr_add(list);

        rs_jval_set_array(pair);
        rs_jval_set_string(rs_jarr_add(pair), rs_class_name(rules->rules[i].cls));
        rs_jval_set_string(rs_jarr_add(pair), rules->rules[i].pattern);
    }
    rs_jobj_bool(out, "all", o->all);
    rs_jobj_bool(out, "one_file_system", o->one_fs);
    rs_jobj_bool(out, "rules_only", o->rules_only);
    /* Every walk leaves out network filesystems and automounts (mounts.h):
     * those it was told to walk all the same. */
    if (o->ninclude_mounts > 0)
    {
        list = rs_jobj_add(out, "include_mounts");
        rs_jval_set_array(list);
        for (i = 0; i < o->ninclude_mounts; i++)
        {
            rs_jval_set_string(rs_jarr_add(list), o->include_mounts[i]);
        }
    }
    /* And restate repositories: an index without this was made by a walk
     * that went into them, and verify and status of it walk them too. */
    rs_jobj_bool(out, "leaves_out_repositories", true);
    if (o->ninclude_repositories > 0)
    {
        list = rs_jobj_add(out, "include_repositories");
        rs_jval_set_array(list);
        for (i = 0; i < o->ninclude_repositories; i++)
        {
            rs_jval_set_string(rs_jarr_add(list), o->include_repositories[i]);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Output                                                                    */
/* ------------------------------------------------------------------------- */

/*
 * Where a command writes. Standard output, or a file -- and a file is written
 * beside its final name and renamed into place only once it is complete, so
 * an interrupted scan never leaves half an index where the last good one used
 * to be. The temporary is created 0600 by mkstemp and stays that way: an
 * index is a map of everything on the machine and who owns it, which is
 * nobody else's business.
 */
/*
 * gcc's analyzer loses track of a FILE held in a struct output across the
 * call that closes it, and reports a leak at the end of each function that
 * holds one -- a leak that is not there. Said around those functions alone;
 * a real leak there is still found at run time, by ASan, LeakSanitizer and
 * valgrind, which the tests all run under.
 */
/* The analyzer, and its warning's name, came with gcc 10: an older gcc
 * rejects the name under -Werror=pragmas (EL 8's gcc 8). */
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 10
#define OUTPUT_HELD_BEGIN \
    _Pragma("GCC diagnostic push") _Pragma("GCC diagnostic ignored \"-Wanalyzer-malloc-leak\"")
#define OUTPUT_HELD_END _Pragma("GCC diagnostic pop")
#else
#define OUTPUT_HELD_BEGIN
#define OUTPUT_HELD_END
#endif

struct output {
    FILE       *fp;
    char       *tmp;
    const char *final;
};

static bool output_open(const struct rs_options *o, struct output *out)
{
    int fd;

    out->tmp = NULL;
    out->final = o->output;
    if (!o->output || strcmp(o->output, "-") == 0)
    {
        out->fp = stdout;
        out->final = NULL;
        return true;
    }
    /* Readable by --report-group, as the result is. */
    fd = rs_result_open(o->output, o->report_group, &out->tmp);
    if (fd < 0 || !out->tmp)
    {
        if (fd >= 0)
        {
            (void)close(fd);
        }
        return false;
    }
    out->fp = fdopen(fd, "w");
    if (!out->fp)
    {
        rs_error("%s: %s", out->tmp, strerror(errno));
        (void)close(fd);
        (void)unlink(out->tmp);
        free(out->tmp);
        out->tmp = NULL;
        return false;
    }
    return true;
}

/* Finishes the output: renames it into place if `ok`, discards it if not.
 * Returns whether the output is now complete and where it should be. */
static bool output_close(struct output *out, bool ok)
{
    if (!out->tmp)
    {
        if (fflush(stdout) != 0 || ferror(stdout))
        {
            rs_error("standard output: %s", strerror(errno));
            return false;
        }
        return ok;
    }
    if (ok && (fflush(out->fp) != 0 || fsync(fileno(out->fp)) != 0))
    {
        rs_error("%s: %s", out->tmp, strerror(errno));
        ok = false;
    }
    if (fclose(out->fp) != 0 && ok)
    {
        rs_error("%s: %s", out->tmp, strerror(errno));
        ok = false;
    }
    if (ok && rename(out->tmp, out->final) != 0)
    {
        rs_error("%s: %s", out->final, strerror(errno));
        ok = false;
    }
    if (!ok)
    {
        (void)unlink(out->tmp);
    }
    free(out->tmp);
    out->tmp = NULL;
    return ok;
}

/* Writes `text` where --output says, and frees it. */
OUTPUT_HELD_BEGIN
static int emit(const struct rs_options *o, struct rs_buf *text)
{
    struct output out;
    bool          ok;

    if (!output_open(o, &out))
    {
        rs_buf_free(text);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = !text->data ? text->len == 0 : fwrite(text->data, 1, text->len, out.fp) == text->len;
    rs_buf_free(text);
    return output_close(&out, ok) ? RESTATE_EXIT_OK : RESTATE_EXIT_TROUBLE;
}

OUTPUT_HELD_END

/* ------------------------------------------------------------------------- */
/* Scanning                                                                  */
/* ------------------------------------------------------------------------- */

/*
 * The creation time, in the index's own time format. SOURCE_DATE_EPOCH, when set,
 * replaces the clock -- the reproducible-builds convention -- which is what
 * lets the end-to-end tests compare two images byte for byte.
 */
static char *created_now(void)
{
    /* Read once, and accepted only as a plain non-negative number below;
     * anything else is ignored rather than trusted. */
    const char     *sde = getenv("SOURCE_DATE_EPOCH"); /* Flawfinder: ignore */
    struct rs_time  now;
    struct timespec ts;
    char            buf[RS_TIME_STR_MAX];

    memset(&now, 0, sizeof(now));
    now.set = true;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0)
    {
        now.sec = (int64_t)ts.tv_sec;
        now.nsec = (int32_t)ts.tv_nsec;
    } else
    {
        now.sec = (int64_t)time(NULL);
    }
    if (sde && *sde)
    {
        char     *end = NULL;
        long long v;

        errno = 0;
        v = strtoll(sde, &end, 10);
        if (errno == 0 && end && *end == '\0' && v >= 0)
        {
            now.sec = (int64_t)v;
            now.nsec = 0;
        }
    }
    rs_time_format(&now, buf);
    return rs_xstrdup(buf);
}

static char *host_name(void)
{
    char buf[256];

    if (gethostname(buf, sizeof(buf)) != 0)
    {
        return rs_xstrdup("unknown");
    }
    buf[sizeof(buf) - 1] = '\0';
    return rs_xstrdup(buf);
}

static void scan_summary(const struct rs_options *o, const struct rs_scan_stats *st)
{
    if (o->quiet)
    {
        return;
    }
    (void)fflush(stdout);
    (void)fprintf(stderr, "restate: recorded %" PRIu64 " paths (%" PRIu64 " state, %" PRIu64
                          " identity, %" PRIu64 " baseline, %" PRIu64 " expendable); kept the "
                          "content of %" PRIu64 "\n",
                  st->recorded, st->by_class[RS_CLASS_STATE], st->by_class[RS_CLASS_IDENTITY],
                  st->by_class[RS_CLASS_BASELINE], st->by_class[RS_CLASS_EXPENDABLE], st->stored);
    (void)fprintf(stderr, "restate: skipped %" PRIu64 " ephemeral, %" PRIu64 " expendable, %"
                          PRIu64 " sockets, %" PRIu64 " mount points, %" PRIu64 " network "
                          "filesystems and automounts, %" PRIu64 " restate repositories\n",
                  st->skipped_ephemeral, st->skipped_expendable, st->skipped_sockets,
                  st->skipped_mounts, st->skipped_remote, st->skipped_repositories);
    if (st->bytes_hashed > 0)
    {
        (void)fprintf(stderr, "restate: hashed %" PRIu64 " bytes\n", st->bytes_hashed);
    }
    if (st->pkg_unmodified + st->pkg_modified + st->unpackaged > 0)
    {
        (void)fprintf(stderr, "restate: %" PRIu64 " files as their packages installed them; "
                      "%" PRIu64 " changed since, and %" PRIu64 " where only packages put "
                      "files that no package did, kept\n",
                      st->pkg_unmodified, st->pkg_modified, st->unpackaged);
    }
    if (st->grew > 0)
    {
        (void)fprintf(stderr, "restate: %" PRIu64 " files were written to while they were "
                      "copied (logs, usually), and are kept as they were when the copy "
                      "began\n", st->grew);
    }
    if (st->vanished > 0)
    {
        (void)fprintf(stderr, "restate: %" PRIu64 " paths were removed while the capture ran, "
                      "before they were read, and are left out (-v names them)\n",
                      st->vanished);
    }
    if (st->skipped_cloud_only > 0)
    {
        (void)fprintf(stderr, "restate: %" PRIu64 " paths are only in the cloud (OneDrive, "
                      "iCloud Drive and the like), and are recorded but not downloaded; their "
                      "provider puts them back (-v names them)\n", st->skipped_cloud_only);
    }
    if (st->skipped_protected > 0)
    {
        (void)fprintf(stderr, "restate: %" PRIu64 " paths macOS keeps from every program, Full "
                      "Disk Access or not, are left out; a reinstall makes them again (-v names "
                      "them)\n", st->skipped_protected);
    }
    if (st->unreadable > 0)
    {
        (void)fprintf(stderr, "restate: %" PRIu64 " paths could not be read; "
                      "the index is incomplete\n", st->unreadable);
    }
    if (st->pause_failed > 0)
    {
        (void)fprintf(stderr, "restate: %" PRIu64 " of the %" PRIu64 " things paused were not "
                      "paused or not resumed (see above); the capture is incomplete\n",
                      st->pause_failed, st->paused);
    }
}

/*
 * Whether `root` is the running system's own root. The machine description --
 * disks, firmware, mounts -- is of the running machine, so it belongs only in
 * an index of that machine's root, not in one of a tree mounted from some
 * other disk.
 */
static bool is_live_root(const char *root)
{
    struct stat a;
    struct stat b;

    return stat(root, &a) == 0 && stat("/", &b) == 0 && a.st_dev == b.st_dev &&
           a.st_ino == b.st_ino;
}

/* This program's own path, where the system says (self.h); else NULL. */
static char *self_path(void)
{
    return rs_self_path();
}

/*
 * apt's sources checked, each one apt cannot use recorded in the inventory
 * with why; and with `warn`, named, since a rebuild will not install from it
 * either. The time is the real one, not SOURCE_DATE_EPOCH: an index expires
 * by the clock.
 */
static void check_sources(const struct rs_options *o, const char *root, struct rs_jval *packages,
                          bool warn)
{
    const struct rs_jval *apt;
    const struct rs_jval *sources;
    bool                  checked = false;
    bool                  online = o->fetch_sources;
    size_t                i;

    if (online && !rs_program_path(RS_PROG_CURL))
    {
        rs_warn("--fetch-sources needs curl, which is not installed (or not owned by root): "
                "apt's sources are checked as apt last fetched them only");
        online = false;
    }
    if (rs_sources_check(root, packages, (int64_t)time(NULL), online, &checked) == 0 || !warn)
    {
        if (!checked && warn && rs_jobject_get(packages, "apt"))
        {
            rs_warn("gpgv is not installed: apt's sources were not checked");
        }
        return;
    }
    apt = rs_jobject_get(packages, "apt");
    sources = apt ? rs_jobject_get(apt, "sources") : NULL;
    for (i = 0; sources && i < sources->n; i++)
    {
        const char *problem = rs_jobject_str(&sources->items[i], "problem");
        const char *file = rs_jobject_str(&sources->items[i], "file");

        if (problem)
        {
            rs_warn("apt cannot use a source in %s -- %s; a rebuild will not install from it "
                    "until that is put right", file ? file : "its sources", problem);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* What is running: warned about, or paused while its files are copied        */
/* ------------------------------------------------------------------------- */

struct quiesce {
    struct rs_live       *live;     /* what was found, and matters, then what was named */
    size_t                nlive;
    bool                 *declared; /* named by --quiesce-with, not found */
    size_t               *covered;  /* 1 + the named one whose paths hold all of its */
    char                **hooks;    /* each one's hook, NULL for none */
    char                **dumps;    /* each one's dump directory, or NULL */
    struct rs_scan_group *groups;   /* one per thing with a hook and paths */
    size_t               *of;       /* the thing each group is */
    size_t                ngroups;
    const char         ***paths;    /* each group's paths */
    size_t               *whole;    /* the things paused for the whole walk */
    size_t                nwhole;
    time_t               *paused_at;
    bool                 *pause_ok;
    bool                 *left_out; /* its pause said its paths are not to be copied */
    char                **said;     /* why a pause or a resume failed */
    uint64_t              paused;
    uint64_t              failed;
    unsigned              depth;    /* signals are held while anything is paused */
    sigset_t              held;
    sigset_t              saved;
};

/* Whether the walk would record anything of `path`. */
static bool matters(const struct rs_rules *rules, const struct rs_options *o, const char *path)
{
    enum rs_class cls = rs_rules_classify(rules, path, NULL);

    return cls != RS_CLASS_EPHEMERAL && (cls != RS_CLASS_EXPENDABLE || o->all);
}

/* Each live thing's name and files, as messages give them. */
static void describe_live(const struct rs_live *l, struct rs_buf *b)
{
    size_t i;

    rs_buf_addf(b, "%s %s (", rs_live_what(l), l->name);
    for (i = 0; i < l->npaths; i++)
    {
        if (i > 0)
        {
            rs_buf_addstr(b, ", ");
        }
        rs_escape(b, l->paths[i]);
    }
    rs_buf_addc(b, ')');
}

/* A line for the terminal and the system log alike: a capture run from cron
 * leaves its record of what it paused and resumed there. */
static void tell(const struct rs_options *o, int priority, const char *fmt, ...)
    RESTATE_PRINTF(3, 4);

static void tell(const struct rs_options *o, int priority, const char *fmt, ...)
{
    va_list ap;
    char   *msg;

    va_start(ap, fmt);
    msg = rs_xvasprintf(fmt, ap);
    va_end(ap);
    syslog(priority, "%s", msg);
    rs_progress_clear();
    if (priority <= LOG_WARNING)
    {
        rs_warn("%s", msg);
    } else if (!o->quiet)
    {
        (void)fflush(stdout);
        (void)fprintf(stderr, "restate: %s\n", msg);
    }
    free(msg);
}

/* Whether something of the kind `kind` was found running, and has a hook. */
static bool found_kind(const struct quiesce *q, size_t n, const char *kind)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        if (strcmp(q->live[i].kind, kind) == 0 && q->hooks[i])
        {
            return true;
        }
    }
    return false;
}

/*
 * The named thing whose paths hold every one of the found thing `l`'s, as
 * 1 + its index; 0 for none (rs_live_within).
 */
static size_t covered_by(const struct quiesce *q, size_t found, const struct rs_live *l)
{
    size_t j;

    for (j = found; j < q->nlive; j++)
    {
        if (rs_live_within(l, &q->live[j]))
        {
            return j + 1;
        }
    }
    return 0;
}

/*
 * The live things whose files the walk would copy: named, with the command
 * that would stop each, when not quiescing; given a hook and a dump
 * directory, and left to the end of the walk, when quiescing. Then each hook
 * --quiesce-with names, with the paths it says it covers, or for the whole
 * walk if it names none; and the same, when quiescing, for each program
 * running that has a hook of its name in RS_HOOKS_SITE_DIR. False, having
 * said why, if a named hook is not there to run.
 */
static bool quiesce_plan(const struct rs_options *o, const struct rs_rules *rules,
                         const char *root, struct quiesce *q)
{
    struct rs_live *all = NULL;
    struct rs_live *progs = NULL;
    size_t          n = 0;
    size_t          nprogs = 0;
    size_t          found;
    size_t          i;
    size_t          k;
    bool            ok = true;

    memset(q, 0, sizeof(*q));
    rs_live_detect("/proc", &all, &n);
    if (o->quiesce)
    {
        rs_live_programs("/proc", &progs, &nprogs);
    }
    q->live = rs_xcalloc(n + o->nquiesce_with + nprogs + 1, sizeof(*q->live));
    for (i = 0; i < n; i++)
    {
        bool keep = false;

        for (k = 0; k < all[i].npaths; k++)
        {
            keep = keep || matters(rules, o, all[i].paths[k]);
        }
        if (keep)
        {
            q->live[q->nlive++] = all[i];
        } else
        {
            for (k = 0; k < all[i].npaths; k++)
            {
                free(all[i].paths[k]);
            }
            free(all[i].paths);
            free(all[i].name);
        }
    }
    free(all);
    found = q->nlive;
    n = found + o->nquiesce_with + nprogs + 1;
    q->declared = rs_xcalloc(n, sizeof(*q->declared));
    q->covered = rs_xcalloc(n, sizeof(*q->covered));
    q->hooks = rs_xcalloc(n, sizeof(*q->hooks));
    q->dumps = rs_xcalloc(n, sizeof(*q->dumps));
    q->groups = rs_xcalloc(n, sizeof(*q->groups));
    q->of = rs_xcalloc(n, sizeof(*q->of));
    q->paths = rs_xcalloc(n, sizeof(*q->paths));
    q->whole = rs_xcalloc(n, sizeof(*q->whole));
    q->paused_at = rs_xcalloc(n, sizeof(*q->paused_at));
    q->pause_ok = rs_xcalloc(n, sizeof(*q->pause_ok));
    q->left_out = rs_xcalloc(n, sizeof(*q->left_out));
    q->said = rs_xcalloc(n, sizeof(*q->said));
    for (i = 0; i < found; i++)
    {
        if (o->quiesce)
        {
            q->hooks[i] = rs_hook_find(q->live[i].kind);
        }
    }
    /* What --quiesce-with names, unless --quiesce pauses it already. */
    for (k = 0; k < o->nquiesce_with; k++)
    {
        const char     *name = o->quiesce_with[k];
        struct rs_live *l;
        struct rs_buf   err;
        char           *hook;

        if (found_kind(q, found, name))
        {
            continue;
        }
        hook = rs_hook_find(name);
        if (!hook)
        {
            rs_error("--quiesce-with %s: there is no hook by that name that restate would run "
                     "(%s/%s, root's and writable by no one else, or one restate ships)", name,
                     RS_HOOKS_SITE_DIR, name);
            ok = false;
            continue;
        }
        /* Named by a policy that every host shares, it may have nothing to
         * pause here: so it says, and is not run. */
        if (rs_hook_present(hook, name) == RS_HOOK_ABSENT)
        {
            tell(o, LOG_NOTICE, "--quiesce-with %s: %s says there is none on this host to pause",
                 name, hook);
            free(hook);
            continue;
        }
        l = &q->live[q->nlive];
        memset(l, 0, sizeof(*l));
        l->kind = name;
        l->name = rs_xstrdup(name);
        rs_buf_init(&err);
        if (!rs_hook_paths(hook, name, &l->paths, &l->npaths, &err))
        {
            rs_warn("%s paths: %s; it is paused for the whole walk", hook, err.data);
        }
        rs_buf_free(&err);
        q->hooks[q->nlive] = hook;
        q->declared[q->nlive] = true;
        q->nlive++;
    }
    /* A program no kind covers, with a hook of its name in the site's own
     * directory: paused as one --quiesce-with names, unless it is named. */
    for (k = 0; k < nprogs; k++)
    {
        struct rs_live *l;
        struct rs_buf   err;
        char           *hook = found_kind(q, q->nlive, progs[k].name)
                                   ? NULL
                                   : rs_hook_for_program(progs[k].name);

        if (!hook)
        {
            free(progs[k].name);
            continue;
        }
        l = &q->live[q->nlive];
        *l = progs[k];
        rs_buf_init(&err);
        if (!rs_hook_paths(hook, l->name, &l->paths, &l->npaths, &err))
        {
            rs_warn("%s paths: %s; it is paused for the whole walk", hook, err.data);
        }
        rs_buf_free(&err);
        q->hooks[q->nlive] = hook;
        q->declared[q->nlive] = true;
        q->nlive++;
    }
    free(progs);
    for (i = 0; i < found; i++)
    {
        q->covered[i] = covered_by(q, found, &q->live[i]);
        if (q->covered[i])
        {
            free(q->hooks[i]);
            q->hooks[i] = NULL;
        }
    }
    for (i = 0; i < q->nlive; i++)
    {
        const struct rs_live *l = &q->live[i];
        struct rs_buf         what;
        struct rs_buf         hint;
        struct rs_buf         err;

        if (q->covered[i])
        {
            tell(o, LOG_NOTICE, "%s %s is %s's own, and paused with it", rs_live_what(l), l->name,
                 q->live[q->covered[i] - 1].name);
            continue;
        }
        rs_buf_init(&what);
        rs_buf_init(&hint);
        rs_buf_init(&err);
        describe_live(l, &what);
        if (!q->declared[i])
        {
            rs_live_hint(l, &hint);
        }
        if (!q->declared[i] && !o->quiesce)
        {
            rs_warn("%s is running, and its files will be copied as they change: stop it "
                    "first (%s), or capture with --quiesce", what.data, hint.data);
        } else if (!q->hooks[i])
        {
            rs_warn("%s is running, and no hook pauses %s (%s/%s): its files will be copied as "
                    "they change; stop it first (%s)", what.data, l->kind, RS_HOOKS_SITE_DIR,
                    l->kind, hint.data);
        } else
        {
            if (!rs_hook_dump_dir(root, l, &q->dumps[i], &err))
            {
                rs_warn("no dump directory for %s: %s", what.data, err.data);
            }
            if (l->npaths == 0)
            {
                /* A hook that names no paths: paused for all of it. */
                q->whole[q->nwhole++] = i;
            } else
            {
                size_t np = 0;

                q->paths[q->ngroups] = rs_xcalloc(l->npaths + 2, sizeof(char *));
                for (k = 0; k < l->npaths; k++)
                {
                    q->paths[q->ngroups][np++] = l->paths[k];
                }
                if (q->dumps[i])
                {
                    q->paths[q->ngroups][np++] = q->dumps[i];
                }
                q->groups[q->ngroups].paths = q->paths[q->ngroups];
                q->groups[q->ngroups].npaths = np;
                q->groups[q->ngroups].always = q->dumps[i] ? 1 : 0;
                q->of[q->ngroups++] = i;
            }
        }
        rs_buf_free(&what);
        rs_buf_free(&hint);
        rs_buf_free(&err);
    }
    return ok;
}

static void quiesce_free(struct quiesce *q)
{
    size_t i;

    for (i = 0; i < q->nlive; i++)
    {
        free(q->hooks[i]);
        free(q->dumps[i]);
        free(q->said[i]);
    }
    for (i = 0; i < q->ngroups; i++)
    {
        free(q->paths[i]);
    }
    rs_live_free(q->live, q->nlive);
    free(q->declared);
    free(q->covered);
    free(q->hooks);
    free(q->dumps);
    free(q->groups);
    free(q->of);
    free(q->paths);
    free(q->whole);
    free(q->paused_at);
    free(q->pause_ok);
    free(q->left_out);
    free(q->said);
}

struct around_ctx {
    const struct rs_options *o;
    struct quiesce          *q;
    bool                     snapshot;  /* paused and resumed around it already */
};

/* Whether a signal that ends restate came while something was paused. */
static bool interrupted(void)
{
    sigset_t pending;

    return sigpending(&pending) == 0 &&
           (sigismember(&pending, SIGINT) == 1 || sigismember(&pending, SIGTERM) == 1 ||
            sigismember(&pending, SIGHUP) == 1 || sigismember(&pending, SIGQUIT) == 1);
}

/* The signals that end restate, while held through a prune that removes. */
static sigset_t stops_saved;
static bool     stops_held;

/*
 * Holds the signals that would end restate, so that one stops a prune
 * between one removal and the next and its record still follows what went;
 * let_stops lets it through once the result is written.
 */
static void hold_stops(void)
{
    sigset_t held;

    (void)sigemptyset(&held);
    (void)sigaddset(&held, SIGINT);
    (void)sigaddset(&held, SIGTERM);
    (void)sigaddset(&held, SIGHUP);
    (void)sigaddset(&held, SIGQUIT);
    (void)sigprocmask(SIG_BLOCK, &held, &stops_saved);
    stops_held = true;
}

/* The held signal that would end restate, by name. */
static const char *stop_signal(void)
{
    static const int         sigs[] = { SIGTERM, SIGINT, SIGHUP, SIGQUIT };
    static const char *const names[] = { "SIGTERM", "SIGINT", "SIGHUP", "SIGQUIT" };
    sigset_t                 pending;
    size_t                   i;

    for (i = 0; sigpending(&pending) == 0 && i < sizeof(sigs) / sizeof(sigs[0]); i++)
    {
        if (sigismember(&pending, sigs[i]) == 1)
        {
            return names[i];
        }
    }
    return "a signal";
}

/* Lets a signal hold_stops held end restate, the way it says. */
static void let_stops(void)
{
    if (stops_held)
    {
        stops_held = false;
        (void)fflush(NULL);
        (void)sigprocmask(SIG_SETMASK, &stops_saved, NULL);
    }
}

/* What every hook of this capture is given, with `dump_dir` its own. */
static struct rs_hook_call hook_call(const struct rs_options *o, const char *dump_dir)
{
    struct rs_hook_call c;

    c.dump_dir = dump_dir;
    c.quiescing = o->quiesce;
    c.settings = o->hook_options;
    c.nsettings = o->nhook_options;
    return c;
}

/*
 * Pauses the live thing `i`. While anything is paused the signals that would
 * end restate are held, so nothing can stop it between the pause and the
 * resume; a Ctrl-C reaches the hook itself, and once everything is resumed
 * restate goes the way the signal says. False if a signal came meanwhile.
 */
static bool pause_one(const struct around_ctx *a, size_t i, bool grouped)
{
    struct quiesce       *q = a->q;
    const struct rs_live *l = &q->live[i];
    struct rs_hook_call   c = hook_call(a->o, q->dumps[i]);
    struct rs_buf         err;

    if (q->depth++ == 0)
    {
        (void)sigemptyset(&q->held);
        (void)sigaddset(&q->held, SIGINT);
        (void)sigaddset(&q->held, SIGTERM);
        (void)sigaddset(&q->held, SIGHUP);
        (void)sigaddset(&q->held, SIGQUIT);
        (void)sigprocmask(SIG_BLOCK, &q->held, &q->saved);
    }
    rs_buf_init(&err);
    tell(a->o, LOG_NOTICE, "pausing %s %s", rs_live_what(l), l->name);
    rs_progress_hook(l->name);
    q->paused++;
    q->paused_at[i] = time(NULL);
    /* Only what has paths of its own walked between its pause and resume
     * can have them left out; one paused for the whole walk cannot. */
    q->pause_ok[i] = rs_hook_run(q->hooks[i], "pause", l, &c, grouped ? &q->left_out[i] : NULL,
                                 &err);
    if (!q->pause_ok[i])
    {
        tell(a->o, LOG_WARNING, "%s %s was not paused (%s): %s", rs_live_what(l), l->name,
             err.data,
             q->left_out[i] ? "its files are left out" : "its files are copied as they are");
        q->said[i] = rs_xstrdup(err.data ? err.data : "");
    } else if (q->left_out[i])
    {
        tell(a->o, LOG_NOTICE,
             "%s %s: its files are left out, as its hook says: its dump is the copy",
             rs_live_what(l), l->name);
    }
    rs_buf_free(&err);
    return !interrupted();
}

static void resume_one(const struct around_ctx *a, size_t i)
{
    struct quiesce       *q = a->q;
    const struct rs_live *l = &q->live[i];
    struct rs_buf         err;
    bool                  ok;

    rs_buf_init(&err);
    {
        struct rs_hook_call c = hook_call(a->o, q->dumps[i]);

        ok = rs_hook_run(q->hooks[i], "resume", l, &c, NULL, &err);
    }
    if (!ok)
    {
        tell(a->o, LOG_ERR, "%s %s was not resumed, and may still be stopped: %s",
             rs_live_what(l), l->name, err.data);
        free(q->said[i]);
        q->said[i] = rs_xstrdup(err.data ? err.data : "");
    } else
    {
        tell(a->o, LOG_NOTICE, "resumed %s %s", rs_live_what(l), l->name);
    }
    if (!ok || !q->pause_ok[i])
    {
        q->failed++;
    }
    rs_result_quiesce(l->kind, l->name, q->paused_at[i], ok ? time(NULL) : 0,
                      ok && q->pause_ok[i], q->left_out[i], q->said[i]);
    rs_progress_hook(NULL);
    rs_buf_free(&err);
    if (--q->depth == 0)
    {
        (void)sigprocmask(SIG_SETMASK, &q->saved, NULL);
    }
}

/* The scan's call on each side of a group: pause before, resume after. */
static enum rs_around around(const void *ctx, size_t group, bool before)
{
    const struct around_ctx *a = ctx;
    size_t                   i = a->q->of[group];

    /* Read from a snapshot, taken while it was paused: its files are what
     * they were then, and only what its pause said decides. */
    if (a->snapshot)
    {
        return before && a->q->left_out[i] ? RS_AROUND_LEAVE_OUT : RS_AROUND_WALK;
    }
    if (before)
    {
        if (!pause_one(a, i, true))
        {
            return RS_AROUND_STOP;
        }
        return a->q->left_out[i] ? RS_AROUND_LEAVE_OUT : RS_AROUND_WALK;
    }
    resume_one(a, i);
    return RS_AROUND_WALK;
}

/*
 * capture --from-snapshot: the snapshots of the filesystems the tree at `root`
 * is on, planned and taken, into *z, for the walk to read. What --quiesce
 * pauses is paused for the moment they are taken and resumed straight
 * after. The signals that would end restate are held from here until the
 * walk is done and they are destroyed (snapshot_release), and a signal ends
 * the walk instead, so no snapshot is left behind by a Ctrl-C.
 */
/* What snapshot_take asks of each place a snapshot would be read. */
struct snapshot_wanted {
    const struct rs_rules   *rules;
    const struct rs_options *o;
};

static bool snapshot_wanted(const char *tree, const void *ctx)
{
    const struct snapshot_wanted *w = ctx;

    return matters(w->rules, w->o, tree);
}

static bool snapshot_take(const struct rs_options *o, const struct rs_rules *rules,
                          const char *root, struct around_ctx *actx, bool live,
                          struct rs_snap *z, struct rs_buf *err)
{
    struct quiesce          *q = actx->q;
    struct rs_mount         *mounts;
    size_t                   nmounts;
    struct rs_buf            shown;
    struct rs_snap_leftover *left;
    size_t                   nleft;
    char                    *name = rs_snap_name(time(NULL), getpid());
    size_t                   i;
    bool                     ok;

    /* Before anything is planned: a snapshot, its device and its mount are
     * all root's to make. */
    if (geteuid() != 0)
    {
        rs_buf_addstr(err, "--from-snapshot: snapshots are root's to take; run the capture as "
                           "root");
        free(name);
        return false;
    }
    rs_mounts_all(&mounts, &nmounts);
    ok = rs_snap_plan(root, mounts, nmounts, o->one_fs, name, z, err);
    rs_mounts_free(mounts, nmounts);
    free(name);
    if (!ok)
    {
        return false;
    }
    /* Nothing snapshotted that the walk would leave out: macOS's VM and
     * Preboot volumes, a dataset under an excluded directory. */
    {
        const struct snapshot_wanted w = { rules, o };

        if (!rs_snap_keep(z, snapshot_wanted, &w, err))
        {
            rs_snap_free(z);
            return false;
        }
    }
    rs_snap_leftovers(z, &left, &nleft);
    for (i = 0; i < nleft; i++)
    {
        tell(o, LOG_WARNING, "%s is a snapshot an earlier capture left behind; %s removes it",
             left[i].name, left[i].remove);
    }
    rs_snap_leftovers_free(left, nleft);
    rs_buf_init(&shown);
    for (i = 0; i < z->nlive; i++)
    {
        const char *at = z->live[i];
        const char *tree = strcmp(root, "/") == 0 ? at
                           : at[strlen(root)] == '\0' ? "/" : at + strlen(root);

        if (matters(rules, o, tree))
        {
            rs_buf_addf(&shown, "%s%s", shown.len > 0 ? ", " : "", at);
        }
    }
    if (shown.len > 0)
    {
        tell(o, LOG_NOTICE, "read as they are, not from a snapshot: %s", shown.data);
    }
    rs_buf_free(&shown);

    hold_stops();
    ok = true;
    for (i = 0; live && ok && i < q->nwhole; i++)
    {
        ok = pause_one(actx, q->whole[i], false);
    }
    for (i = 0; live && ok && i < q->ngroups; i++)
    {
        ok = pause_one(actx, q->of[i], true);
    }
    if (!ok)
    {
        rs_buf_addstr(err, "interrupted while it paused what it captures");
    } else
    {
        ok = rs_snap_take(z, err);
    }
    /* Resumed in the order they were paused, the other way round. */
    {
        size_t paused_groups = live ? q->ngroups : 0;
        size_t paused_whole = live ? q->nwhole : 0;

        for (i = paused_groups; i-- > 0;)
        {
            if (q->paused_at[q->of[i]] != 0)
            {
                resume_one(actx, q->of[i]);
            }
        }
        for (i = paused_whole; i-- > 0;)
        {
            if (q->paused_at[q->whole[i]] != 0)
            {
                resume_one(actx, q->whole[i]);
            }
        }
    }
    if (!ok)
    {
        rs_snap_free(z);
        let_stops();
        return false;
    }
    actx->snapshot = true;
    rs_buf_init(&shown);
    rs_snap_describe(z, &shown);
    tell(o, LOG_NOTICE, "reading from the snapshot %s of %s", z->snapshot, shown.data);
    rs_buf_free(&shown);
    return true;
}

/* The snapshots snapshot_take took, removed; and a signal held meanwhile
 * let through. */
static void snapshot_release(const struct rs_options *o, struct rs_snap *z)
{
    struct rs_buf err;

    rs_buf_init(&err);
    if (!rs_snap_release(z, &err))
    {
        tell(o, LOG_ERR, "%s", err.data);
    }
    rs_buf_free(&err);
    rs_snap_free(z);
    let_stops();
}

/* The network filesystems and automounts a walk of `root` records and goes no
 * further into (mounts.h), as paths beneath it, sorted. */
struct remote {
    struct rs_mount *mounts;
    size_t           nmounts;
    const char     **paths;  /* beneath the root, into mounts[].path */
    const char     **types;
    size_t           n;
    bool            *reached;
};

/* Whether `named`, as --include-mount gives it, is the mount at `path`. */
static bool names_mount(const char *named, const char *path)
{
    size_t len = named ? strlen(named) : 0;

    while (len > 1 && named[len - 1] == '/')
    {
        len--;
    }
    return len > 0 && strncmp(named, path, len) == 0 && path[len] == '\0';
}

/* Whether --include-mount -- or, for verify and status, the capture's --
 * names the mount at `path`. */
static bool mount_included(const struct rs_options *o, const char *path)
{
    const struct rs_jval *was = o->classified && o->ninclude_mounts == 0
                                    ? rs_jobject_get(o->classified, "include_mounts")
                                    : NULL;
    size_t                n = was && was->type == RS_JARRAY ? was->n : o->ninclude_mounts;
    size_t                i;

    for (i = 0; i < n; i++)
    {
        if (names_mount(was ? was->items[i].s : o->include_mounts[i], path))
        {
            return true;
        }
    }
    return false;
}

static void remote_find(const struct rs_options *o, const char *root, struct remote *r)
{
    size_t len = strcmp(root, "/") == 0 ? 0 : strlen(root);
    size_t i;

    memset(r, 0, sizeof(*r));
    rs_mounts_remote(&r->mounts, &r->nmounts);
    r->paths = rs_xcalloc(r->nmounts + 1, sizeof(*r->paths));
    r->types = rs_xcalloc(r->nmounts + 1, sizeof(*r->types));
    r->reached = rs_xcalloc(r->nmounts + 1, sizeof(*r->reached));
    for (i = 0; i < r->nmounts; i++)
    {
        const char *p = r->mounts[i].path;

        /* Beneath the root, and not the root itself: a walk of what is all
         * on one is a walk asked for. */
        if (strncmp(p, root, len) != 0 || p[len] != '/' || p[len + 1] == '\0' ||
            mount_included(o, p))
        {
            continue;
        }
        r->paths[r->n] = p + len;
        r->types[r->n] = r->mounts[i].type;
        r->n++;
    }
    for (i = 0; i < o->ninclude_mounts; i++)
    {
        size_t k;
        bool   remote = false;

        for (k = 0; k < r->nmounts && !remote; k++)
        {
            remote = names_mount(o->include_mounts[i], r->mounts[k].path);
        }
        if (!remote)
        {
            rs_warn("--include-mount %s: no network filesystem or automount is mounted there",
                    o->include_mounts[i]);
        }
    }
}

/* The ones the walk reached, in the result and on standard error. */
static void remote_said(const struct rs_options *o, const struct remote *r)
{
    struct rs_jval *list = rs_jobj_add(rs_result(), "skipped_network_mounts");
    struct rs_buf   shown;
    size_t          n = 0;
    size_t          i;

    rs_jval_set_array(list);
    rs_buf_init(&shown);
    for (i = 0; i < r->n; i++)
    {
        struct rs_jval *one;

        if (!r->reached[i])
        {
            continue;
        }
        one = rs_jarr_add(list);
        rs_jval_set_object(one);
        rs_jobj_str(one, "path", r->paths[i]);
        rs_jobj_str(one, "type", r->types[i]);
        if (n++ > 0)
        {
            rs_buf_addstr(&shown, ", ");
        }
        rs_escape(&shown, r->paths[i]);
        rs_buf_addf(&shown, " (%s)", r->types[i]);
    }
    if (n > 0 && !o->quiet)
    {
        (void)fprintf(stderr, "restate: recorded %zu network filesystem%s and automount%s as "
                      "mount points alone, walking nothing on %s: %s (--include-mount PATH "
                      "walks one)\n", n, n == 1 ? "" : "s", n == 1 ? "" : "s",
                      n == 1 ? "it" : "them", shown.data);
    }
    rs_buf_free(&shown);
}

static void remote_free(struct remote *r)
{
    rs_mounts_free(r->mounts, r->nmounts);
    free(r->paths);
    free(r->types);
    free(r->reached);
}

/* The restate repositories a walk records and goes no further into
 * (scan.h): those it is told to walk all the same, and those it left out. */
struct repositories {
    char       **include;  /* beneath the root, each its own */
    size_t       ninclude;
    bool         walk;     /* verify or status of an index that walked them */
    char       **left;
    size_t       nleft;
};

/* `path`, as --include-repository gives it, beneath `root`. */
static const char *beneath_root(const char *root, const char *path)
{
    size_t len = strcmp(root, "/") == 0 ? 0 : strlen(root);

    while (len > 1 && root[len - 1] == '/')
    {
        len--;
    }
    if (len > 0 && root[0] == '/' && strncmp(path, root, len) == 0 && path[len] == '/')
    {
        return path + len;
    }
    return path;
}

/*
 * `path` beneath `root` as the walk names it. The root is the real one (its
 * symlinks resolved), so a path given through a symlink -- on macOS, $PWD is
 * /var/folders/..., and the real directory /private/var/folders/... -- is
 * resolved too, where it is there, and beneath that root.
 */
static char *include_beneath(const char *root, const char *path)
{
    const char *in = beneath_root(root, path);
    char       *real;
    char       *out;

    if (in != path)
    {
        return rs_xstrdup(in);
    }
    real = realpath(path, NULL); /* Flawfinder: ignore */
    in = real ? beneath_root(root, real) : NULL;
    out = rs_xstrdup(in && in != real ? in : path);
    free(real);
    return out;
}

static void repositories_find(const struct rs_options *o, const char *root,
                              struct repositories *r)
{
    const struct rs_jval *was = o->classified && o->ninclude_repositories == 0
                                    ? rs_jobject_get(o->classified, "include_repositories")
                                    : NULL;
    size_t                n = was && was->type == RS_JARRAY ? was->n : o->ninclude_repositories;
    size_t                i;

    memset(r, 0, sizeof(*r));
    r->walk = o->classified && !rs_jobject_get(o->classified, "leaves_out_repositories");
    r->include = rs_xcalloc(n + 1, sizeof(*r->include));
    for (i = 0; i < n; i++)
    {
        const char *named = was ? was->items[i].s : o->include_repositories[i];

        if (named)
        {
            r->include[r->ninclude++] = include_beneath(root, named);
        }
    }
}

static void repository_left(void *ctx, const char *path)
{
    struct repositories *r = ctx;

    r->left = rs_xreallocarray(r->left, r->nleft + 1, sizeof(*r->left));
    r->left[r->nleft++] = rs_xstrdup(path);
}

/* The ones the walk left out, in the result and on standard error. */
static void repositories_said(const struct rs_options *o, const struct repositories *r)
{
    struct rs_jval *list = rs_jobj_add(rs_result(), "skipped_repositories");
    struct rs_buf   shown;
    size_t          i;

    rs_jval_set_array(list);
    rs_buf_init(&shown);
    for (i = 0; i < r->nleft; i++)
    {
        struct rs_jval *one = rs_jarr_add(list);

        rs_jval_set_object(one);
        rs_jobj_str(one, "path", r->left[i]);
        if (i > 0)
        {
            rs_buf_addstr(&shown, ", ");
        }
        rs_escape(&shown, r->left[i]);
    }
    if (r->nleft > 0 && !o->quiet)
    {
        (void)fprintf(stderr, "restate: recorded %zu restate repositor%s as the director%s "
                      "alone, walking nothing in %s: %s (--include-repository PATH walks "
                      "one)\n", r->nleft, r->nleft == 1 ? "y" : "ies",
                      r->nleft == 1 ? "y" : "ies", r->nleft == 1 ? "it" : "them", shown.data);
    }
    rs_buf_free(&shown);
}

static void repositories_free(struct repositories *r)
{
    size_t i;

    for (i = 0; i < r->nleft; i++)
    {
        free(r->left[i]);
    }
    free(r->left);
    for (i = 0; i < r->ninclude; i++)
    {
        free(r->include[i]);
    }
    free(r->include);
}

/* Where a walk's kept content goes: an image, or a new snapshot in a
 * repository; and, for an incremental run, the index of the last one. */
struct sink {
    struct rs_image_writer *image;
    struct rs_repo_writer  *repo;
    const struct rs_index  *prev;
};

/*
 * `sink` NULL, or with neither an image nor a repository, makes an index
 * alone. `kept_from`, where given, is the inventory of an image this walk is
 * being compared with: the files it kept outside the rules (capture
 * --keep-local-packages) are walked again, so they are not reported deleted.
 */
static bool run_scan(const struct rs_options *o, const char *root, bool hash,
                     const struct sink *sink, struct rs_index *m,
                     struct rs_scan_stats *st, const struct rs_jval *kept_from)
{
    struct rs_image_writer *image = sink ? sink->image : NULL;
    struct rs_repo_writer  *repo = sink ? sink->repo : NULL;
    bool                    storing = image || repo;
    struct rs_rules         rules;
    struct rs_pkgdb         db;
    struct rs_scan_opts     so;
    struct quiesce          q;
    struct around_ctx       actx = { o, &q, false };
    struct rs_snap          snaps;
    bool                    snapped = false;
    bool                    live = false;
    struct rs_buf           err;
    const char             *os_used = NULL;
    char                  **keep = NULL;
    size_t                  nkeep = 0;
    const char            **kit = NULL;
    struct remote           remote;
    struct repositories     repos;
    enum rs_fda             fda;
    size_t                  i;
    bool                    ok;

    /* Initialized before anything can fail, because every caller frees the
     * index and the stats are read whatever happened. */
    rs_index_init(m);
    memset(st, 0, sizeof(*st));
    memset(&q, 0, sizeof(q));
    if (!load_rules(o, &rules, &os_used))
    {
        return false;
    }
    memset(&so, 0, sizeof(so));
    so.root = root;
    so.rules = &rules;
    so.hash = hash;
    so.all = o->all;
    so.one_fs = o->one_fs;
    so.verbose = o->verbose;
    fda = rs_fda_state(root);
    if (fda == RS_FDA_GRANTED || fda == RS_FDA_DENIED)
    {
        rs_jobj_bool(rs_result(), "full_disk_access", fda == RS_FDA_GRANTED);
    }
    if (fda == RS_FDA_DENIED)
    {
        rs_fda_warn();
    }
    so.eperm_protected = fda == RS_FDA_GRANTED;
    rs_pkgdb_init(&db);
    if (!o->rules_only && rs_pkgdb_load(&db, root))
    {
        so.pkgdb = &db;
    }
    if (image)
    {
        so.store = rs_image_store;
        so.store_ctx = image;
    } else if (repo)
    {
        so.store = rs_repo_store;
        so.store_ctx = repo;
        so.have = rs_repo_have;
    }
    so.store_baseline = storing && o->baseline_content;
    so.prev = sink ? sink->prev : NULL;

    /* Recorded absolute, so `verify` run from another directory -- or another
     * day -- finds the same tree. Kept as given if it cannot be resolved; the
     * scan below will then say why. */
    {
        /* With NULL, realpath allocates a buffer of the size it needs: none of
         * the PATH_MAX overflow flawfinder warns of is possible. */
        char *resolved = realpath(root, NULL); /* Flawfinder: ignore */

        m->root = resolved ? resolved : rs_xstrdup(root);
    }
    m->os = rs_xstrdup(os_used ? os_used : "unknown");
    m->host = host_name();
    m->created = created_now();
    m->hashed = hash || storing;
    m->version = rs_xstrdup(RESTATE_VERSION);
    if (is_live_root(root))
    {
        rs_machine_describe("/", root, &m->machine);
    }
    /* What is installed is in the tree's own files, wherever it is mounted. */
    rs_packages_describe(root, &m->packages);
    check_sources(o, root, &m->packages, storing);
    if (o->keep_local)
    {
        struct rs_buf missing;
        const char   *p;

        rs_buf_init(&missing);
        keep = rs_packages_keep(root, &m->packages, o->debs, o->ndebs, &nkeep, &missing);
        so.keep = (const char *const *)keep;
        so.nkeep = nkeep;
        for (p = missing.data; p && *p; )
        {
            size_t len = strcspn(p, "\n");

            rs_warn("%.*s", (int)len, p);
            p += len + (p[len] == '\n' ? 1 : 0);
        }
        rs_buf_free(&missing);
    } else if (kept_from && kept_from->type == RS_JOBJECT)
    {
        keep = rs_packages_kept(kept_from, &nkeep);
        so.keep = (const char *const *)keep;
        so.nkeep = nkeep;
    }
    if (storing && is_live_root(root))
    {
        /* The restate making the image, kept in its kit: a new system can
         * run `restate restore` before restate is installed on it. */
        char *self = self_path();

        if (self)
        {
            keep = rs_xreallocarray(keep, nkeep + 1, sizeof(*keep));
            keep[nkeep++] = self;
            so.keep = (const char *const *)keep;
            so.nkeep = nkeep;
        }
    }
    remote_find(o, m->root, &remote);
    so.remote = remote.paths;
    so.nremote = remote.n;
    so.remote_reached = remote.reached;
    /* The root as the index records it, resolved: --include-repository is
     * an absolute path. */
    repositories_find(o, m->root, &repos);
    so.walk_repositories = repos.walk;
    so.include_repositories = (const char *const *)repos.include;
    so.ninclude_repositories = repos.ninclude;
    so.repository = repository_left;
    so.repository_ctx = &repos;
    m->content = rs_xstrdup(!storing ? "none" : o->baseline_content ? "state+baseline" : "state");
    record_classification(o, &rules, &m->classification);
    /* What is running and writing to files the image keeps: named, or with
     * --quiesce left to the end and paused while it is copied. */
    if (storing && is_live_root(root))
    {
        live = true;
        if (!quiesce_plan(o, &rules, root, &q))
        {
            remote_free(&remote);
            repositories_free(&repos);
            quiesce_free(&q);
            rs_rules_free(&rules);
            rs_pkgdb_free(&db);
            for (i = 0; i < nkeep; i++)
            {
                free(keep[i]);
            }
            free(keep);
            return false;
        }
        if (q.ngroups > 0)
        {
            so.defer = q.groups;
            so.ndefer = q.ngroups;
            so.around = around;
            so.around_ctx = &actx;
        }
    }
    if (storing)
    {
        /* The kit, the part of the image a reinstall reads first: apt's
         * sources and keys, the packages no repository has, and the accounts
         * restore merges before it puts any file back. */
        static const char *const fixed[] = { "/etc/apt", "/etc/apt/", "/etc/passwd",
                                             "/etc/group", "/etc/shadow", "/etc/gshadow" };
        const size_t             nfixed = sizeof(fixed) / sizeof(fixed[0]);

        kit = rs_xreallocarray(NULL, nkeep + nfixed, sizeof(*kit));
        for (i = 0; i < nfixed; i++)
        {
            kit[i] = fixed[i];
        }
        for (i = 0; i < nkeep; i++)
        {
            kit[i + nfixed] = keep[i];
        }
        if (image)
        {
            image->kit = kit;
            image->nkit = nkeep + nfixed;
        } else
        {
            rs_repo_writer_kit(repo, kit, nkeep + nfixed);
        }
    }

    rs_buf_init(&err);
    ok = true;
    if (o->from_snapshot && storing)
    {
        ok = snapshot_take(o, &rules, m->root, &actx, live, &snaps, &err);
        snapped = ok;
        if (snapped)
        {
            so.sources = snaps.sources;
            so.nsources = snaps.nsources;
            so.stop = interrupted;
        }
    }
    if (ok)
    {
        uint64_t total = 0;

        /* A walk that reads files is counted first -- metadata only -- so its
         * progress has a total to show a percentage against. */
        if (rs_progress_enabled() && (so.hash || so.store))
        {
            struct rs_scan_opts  count = so;
            struct rs_scan_stats cst;
            struct rs_index      none;

            count.count_only = true;
            count.verbose = false;
            rs_index_init(&none);
            rs_progress_phase("counting", 0);
            if (rs_scan(&count, &none, &cst, &err))
            {
                total = cst.bytes_hashed;
            }
            rs_progress_done();
            rs_index_free(&none);
            rs_buf_reset(&err);
        }
        rs_progress_phase("walking", total);
    }
    /* What is paused for the whole walk, around all of it -- unless it was
     * paused around the snapshot instead. */
    for (i = 0; ok && live && !snapped && i < q.nwhole; i++)
    {
        ok = pause_one(&actx, q.whole[i], false) && ok;
        if (!ok)
        {
            rs_buf_addstr(&err, "interrupted while it paused what it captures");
        }
    }
    if (ok)
    {
        ok = rs_scan(&so, m, st, &err);
    }
    for (i = live && !snapped ? q.nwhole : 0; i-- > 0;)
    {
        if (q.paused_at[q.whole[i]] != 0)
        {
            resume_one(&actx, q.whole[i]);
        }
    }
    rs_progress_done();
    if (snapped)
    {
        /* The walk is done with them: destroyed before anything else. */
        so.sources = NULL;
        so.nsources = 0;
        snapshot_release(o, &snaps);
    }
    if (ok && fda == RS_FDA_DENIED)
    {
        rs_fda_summary(st->refused);
    }
    if (ok)
    {
        remote_said(o, &remote);
        repositories_said(o, &repos);
    }
    remote_free(&remote);
    repositories_free(&repos);
    if (live)
    {
        st->paused = q.paused;
        st->pause_failed = q.failed;
    }
    if (!ok)
    {
        rs_error("%s", err.data);
    }
    rs_buf_free(&err);
    if (live)
    {
        quiesce_free(&q);
    }
    rs_rules_free(&rules);
    rs_pkgdb_free(&db);
    if (image)
    {
        image->kit = NULL;
        image->nkit = 0;
    }
    free(kit);
    for (i = 0; i < nkeep; i++)
    {
        free(keep[i]);
    }
    free(keep);
    return ok;
}

int rs_cmd_scan(const struct rs_options *o)
{
    struct rs_index      m;
    struct rs_scan_stats st;
    struct output        out;
    bool                 ok;

    if (!run_scan(o, o->root ? o->root : "/", !o->no_hash, NULL, &m, &st, NULL))
    {
        rs_index_free(&m);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!output_open(o, &out))
    {
        rs_index_free(&m);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = rs_index_write(&m, out.fp);
    if (!ok)
    {
        rs_error("%s: %s", out.tmp ? out.tmp : "standard output", strerror(errno));
    }
    ok = output_close(&out, ok);
    rs_index_free(&m);
    if (!ok)
    {
        return RESTATE_EXIT_TROUBLE;
    }
    scan_summary(o, &st);
    return st.unreadable > 0 ? RESTATE_EXIT_INCOMPLETE : RESTATE_EXIT_OK;
}

/* ------------------------------------------------------------------------- */
/* Signatures                                                                */
/* ------------------------------------------------------------------------- */

/* Whether an image can be signed with `keyfile` here: gpg and gpgv there,
 * and the file readable. Says why not. Asked before a capture's walk, which
 * is a long time to wait to find out. */
static bool signing_possible(const char *keyfile)
{
    int fd;

    /* restate's own signing keys need nothing but restate. */
    if (rs_sign_file_kind(keyfile) != RS_SIGN_NOT_OURS)
    {
        struct rs_buf err;
        char          id[17];
        bool          ok;

        rs_buf_init(&err);
        ok = rs_sign_file_kind(keyfile) == RS_SIGN_SECRET && rs_sign_key_id(keyfile, id, &err);
        if (!ok)
        {
            rs_error("--sign-with %s", err.len ? err.data
                                               : "is a public key, which cannot sign: give "
                                                 "its .sec");
        }
        rs_buf_free(&err);
        return ok;
    }
    if (!rs_program_path(RS_PROG_GPG) || !rs_program_path(RS_PROG_GPGV))
    {
        rs_error("--sign-with needs gpg and gpgv, and %s is not installed (or not owned by root)",
                 !rs_program_path(RS_PROG_GPG) ? "gpg" : "gpgv");
        return false;
    }
    /* Opened, not access()ed: whether this process can read it. */
    fd = open(keyfile, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        rs_error("--sign-with %s: %s", keyfile, strerror(errno));
        return false;
    }
    (void)close(fd);
    return true;
}

/* The keys --sign-with gave, in the order they sign: `first` into index.sig
 * (an image's restate/index.sig) -- the OpenPGP key, where two are given --
 * and `second`, the post-quantum one, into index.sig.pq, or NULL. Their
 * kinds are not checked: signing_keys_usable has. */
static void signing_keys(const struct rs_options *o, const char **first, const char **second)
{
    *first = o->sign_with;
    *second = NULL;
    if (o->sign_with && o->sign_with_also)
    {
        bool pq = rs_sign_file_kind(o->sign_with) != RS_SIGN_NOT_OURS;

        *first = pq ? o->sign_with_also : o->sign_with;
        *second = pq ? o->sign_with : o->sign_with_also;
    }
}

/* Whether every key --sign-with gave can sign, and two are one of each
 * kind; said if not. */
static bool signing_keys_usable(const struct rs_options *o)
{
    bool pq;

    if (!o->sign_with)
    {
        return true;
    }
    if (!signing_possible(o->sign_with) ||
        (o->sign_with_also && !signing_possible(o->sign_with_also)))
    {
        return false;
    }
    pq = rs_sign_file_kind(o->sign_with) != RS_SIGN_NOT_OURS;
    if (o->sign_with_also && pq == (rs_sign_file_kind(o->sign_with_also) != RS_SIGN_NOT_OURS))
    {
        rs_error("--sign-with %s and %s are both %s keys: signing twice takes one OpenPGP key "
                 "and one post-quantum key (restate keygen --signing)", o->sign_with,
                 o->sign_with_also, pq ? "post-quantum" : "OpenPGP");
        return false;
    }
    return true;
}

static void say_signer(const char *what, const struct rs_pgp_signer *s)
{
    (void)fflush(stdout);
    (void)fprintf(stderr,
                  "restate: %s %s (%.4s %.4s %.4s %.4s %.4s  %.4s %.4s %.4s %.4s %.4s)%s%s\n",
                  what, s->who[0] ? s->who : "a key with no user ID", s->fpr, s->fpr + 4,
                  s->fpr + 8, s->fpr + 12, s->fpr + 16, s->fpr + 20, s->fpr + 24, s->fpr + 28,
                  s->fpr + 32, s->fpr + 36, s->when[0] ? " on " : "", s->when);
}

/* What a check of an image's signature found, for the index read after it. */
struct trust {
    bool                 checked;   /* and signed by a trusted key */
    struct rs_pgp_signer signer;
    char                 digest[RS_SHA256_HEX_SIZE];
};

/*
 * Whether the image at `path` may be used, checked before its index is even
 * read: signed by one of the --trusted-key keys, or, where `required` is
 * false, not checked at all. Returns RESTATE_EXIT_OK, or
 * RESTATE_EXIT_UNVERIFIED having said why not -- unless --allow-unverified
 * lets a restore through, with a warning.
 */
static int trust_check(const struct rs_options *o, const char *path, bool required,
                       struct trust *tr)
{
    struct rs_buf why;
    size_t        i;
    bool          good;

    memset(tr, 0, sizeof(*tr));
    if (!required)
    {
        return RESTATE_EXIT_OK;
    }
    rs_buf_init(&why);
    /* A key file that is not one is a mistake in the command, not a verdict
     * on the image. */
    for (i = 0; i < o->ntrusted; i++)
    {
        struct rs_buf key;
        char          id[17];

        rs_buf_init(&key);
        good = rs_sign_file_kind(o->trusted[i]) != RS_SIGN_NOT_OURS
                   ? rs_sign_key_id(o->trusted[i], id, &why)
                   : rs_pgp_key_bytes(o->trusted[i], &key, &why);
        rs_buf_free(&key);
        if (!good)
        {
            rs_error("--trusted-key %s", why.data);
            rs_buf_free(&why);
            return RESTATE_EXIT_TROUBLE;
        }
    }
    good = rs_image_trusted(path, o->trusted, o->ntrusted, &tr->signer, tr->digest, &why);
    if (good)
    {
        tr->checked = true;
        rs_buf_free(&why);
        return RESTATE_EXIT_OK;
    }
    if (o->allow_unverified && (o->command == CMD_RESTORE || o->command == CMD_BASELINE))
    {
        rs_warn("%s: %s; %s anyway, as --allow-unverified says", path, why.data,
                o->command == CMD_RESTORE ? "restoring it" : "fetching its packages");
        rs_buf_free(&why);
        return RESTATE_EXIT_OK;
    }
    if (o->ntrusted == 0)
    {
        rs_error("%s: %s, and no --trusted-key was given to check it against: not %s. "
                 "Give the public key of whoever signed it (capture --sign-with) with "
                 "--trusted-key KEYFILE, or %s unchecked with --allow-unverified",
                 path, why.data,
                 o->command == CMD_RESTORE ? "restoring it" : "fetching its packages",
                 o->command == CMD_RESTORE ? "restore it" : "fetch them");
    } else
    {
        rs_error("%s: %s: not %s%s", path, why.data,
                 o->command == CMD_RESTORE    ? "restoring it"
                 : o->command == CMD_BASELINE ? "fetching its packages"
                                              : "using it",
                 o->command == CMD_RESTORE || o->command == CMD_BASELINE
                     ? " (--allow-unverified would)"
                     : "");
    }
    rs_buf_free(&why);
    return RESTATE_EXIT_UNVERIFIED;
}

/*
 * The index then read, matched with what was checked: the same bytes, not
 * merely the same file, which could have been changed in between. Says who
 * signed it, and when and where it was captured.
 */
static int trust_matches(const struct rs_options *o, const char *path, const struct trust *tr,
                         const struct rs_index *ix)
{
    struct rs_buf what;

    if (!tr->checked)
    {
        return RESTATE_EXIT_OK;
    }
    if (strcmp(tr->digest, ix->part_sha256) != 0)
    {
        rs_error("%s: it changed while it was being read: not using it", path);
        return RESTATE_EXIT_UNVERIFIED;
    }
    if (!o->quiet)
    {
        rs_buf_init(&what);
        rs_buf_addf(&what, "%s is signed by", path);
        say_signer(what.data, &tr->signer);
        (void)fprintf(stderr, "restate: captured on %s at %s, by restate %s\n",
                      ix->host ? ix->host : "an unknown host",
                      ix->created ? ix->created : "an unknown time",
                      ix->version ? ix->version : "(unknown)");
        rs_buf_free(&what);
    }
    return RESTATE_EXIT_OK;
}

/* A repository named alone as its newest snapshot, REPO::NAME: what is
 * signed, and said to be, is that one, whatever a capture adds meanwhile.
 * Anything else as it is. */
static char *sign_ref(const char *ref)
{
    char           *dir;
    char           *name;
    char           *found = NULL;
    struct rs_repo *r;
    struct rs_buf   err;
    bool            busy;

    if (!rs_repo_ref(ref, &dir, &name) || name)
    {
        free(dir);
        free(name);
        return rs_xstrdup(ref);
    }
    rs_buf_init(&err);
    r = rs_repo_open(dir, RS_REPO_LOOK, &busy, &err);
    if (r)
    {
        found = rs_repo_resolve(r, NULL, &err);
        rs_repo_close(r);
    }
    rs_buf_free(&err);
    {
        char *full = found ? rs_xasprintf("%s" RS_REPO_SEP "%s", dir, found) : rs_xstrdup(ref);

        free(found);
        free(dir);
        return full;
    }
}

/* Whether `repo`, a repository's name or a reference to a snapshot in one, is
 * behind restate-proxy, where `command` is not run -- having said so, and why. */
static bool remote_refused(const char *command, const char *repo, const char *why)
{
    if (!repo || !rs_remote_is(repo))
    {
        return false;
    }
    rs_error("%s: %s %s", repo, command, why);
    return true;
}

/* Where `key` signs in rs_cmd_sign, into *second: true for the second
 * signature's file (index.sig.pq), false for index.sig. A post-quantum key
 * signs into index.sig only where it is the one signature -- as before 5.4
 * -- and an OpenPGP key always does. False, with `why` set, if that place
 * is taken. */
static bool sign_place(const char *key, bool two, const struct rs_buf *sig,
                       const struct rs_buf *sig_pq, bool *second, const char **why)
{
    bool pq = rs_sign_file_kind(key) != RS_SIGN_NOT_OURS;

    *why = NULL;
    *second = pq && (two || sig->len > 0);
    if (!*second)
    {
        *why = sig->len > 0 ? "it is signed already" : NULL;
    } else if (sig_pq->len > 0 || rs_sign_detect(sig->data, sig->len))
    {
        *why = "it is signed already with a post-quantum key";
    }
    return *why == NULL;
}

/*
 * Where sign_place found the place `key` signs taken: whether what is there
 * is a signature by `key` that no longer verifies over `index_part` -- an
 * index rewritten since, by a rekey before 5.5 -- which restate sign replaces,
 * with *second set to the file it is in. Anything else stays: why into `why`.
 */
static bool sign_replaceable(struct rs_signing *key, const struct rs_buf *index_part,
                             const struct rs_buf *sig, const struct rs_buf *sig_pq, bool *second,
                             struct rs_buf *why)
{
    const struct rs_buf *there = NULL;
    enum rs_pgp_checked  verdict = RS_PGP_CHECKED_OTHER;
    struct rs_buf        not_good;

    if (rs_signing_post_quantum(key))
    {
        *second = sig_pq->len > 0;
        there = sig_pq->len > 0 ? sig_pq : rs_sign_detect(sig->data, sig->len) ? sig : NULL;
    } else
    {
        *second = false;
        there = rs_sign_detect(sig->data, sig->len) ? NULL : sig;
    }
    rs_buf_init(&not_good);
    if (there)
    {
        verdict = rs_signing_check(key, index_part->data, index_part->len, there->data,
                                   there->len, &not_good);
    }
    rs_buf_free(&not_good);
    if (verdict == RS_PGP_CHECKED_GOOD)
    {
        rs_buf_addstr(why, ", by this key");
    } else if (verdict == RS_PGP_CHECKED_OTHER)
    {
        rs_buf_addstr(why, ", by another key");
    }
    return verdict == RS_PGP_CHECKED_BAD;
}

int rs_cmd_sign(const struct rs_options *o)
{
    char                *path;
    struct rs_buf        index_part;
    struct rs_buf        sig;
    struct rs_buf        sig_pq;
    struct rs_buf        err;
    struct rs_pgp_signer signer[2];
    struct rs_signing   *keys[2] = { NULL, NULL };
    const char          *key[2];
    bool                 second[2] = { false, false };
    bool                 replace[2] = { false, false };
    bool                 snapshot;
    struct rs_jval      *list;
    size_t               k;
    bool                 ok;

    if (remote_refused("sign", o->args[0],
                       "changes a snapshot already there, which nothing through restate-proxy "
                       "may: sign it as it is captured, with capture --sign-with, or run sign "
                       "on the storage host"))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    if (!o->sign_with)
    {
        rs_error("sign: give the secret key to sign with, --sign-with KEYFILE");
        return RESTATE_EXIT_TROUBLE;
    }
    if (!signing_keys_usable(o))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    signing_keys(o, &key[0], &key[1]);
    memset(signer, 0, sizeof(signer));
    path = sign_ref(o->args[0]);
    {
        char *dir;
        char *name;

        snapshot = rs_repo_ref(path, &dir, &name);
        if (snapshot)
        {
            free(dir);
            free(name);
        }
    }
    rs_buf_init(&index_part);
    rs_buf_init(&sig);
    rs_buf_init(&sig_pq);
    rs_buf_init(&err);
    ok = rs_image_signed_bytes(path, &index_part, &sig, &err) &&
         rs_image_signature_pq(path, &sig_pq, &err);
    for (k = 0; ok && k < 2 && key[k]; k++)
    {
        keys[k] = rs_signing_open(key[k], &err);
        if (!keys[k])
        {
            struct rs_buf why;

            rs_buf_init(&why);
            rs_buf_addf(&why, "--sign-with %s: %s", key[k], err.data ? err.data : "");
            rs_buf_reset(&err);
            rs_buf_addstr(&err, why.data);
            rs_buf_free(&why);
            ok = false;
        }
    }
    /* Every place checked before anything is signed: never half of it. A
     * place taken by this key's own signature, no longer good over the index
     * as it is now, is a snapshot's to sign again. */
    for (k = 0; ok && k < 2 && key[k]; k++)
    {
        const char *why;

        if (!sign_place(key[k], key[1] != NULL, &sig, &sig_pq, &second[k], &why))
        {
            struct rs_buf by;

            rs_buf_init(&by);
            if (snapshot && sign_replaceable(keys[k], &index_part, &sig, &sig_pq, &second[k],
                                             &by))
            {
                replace[k] = true;
            } else
            {
                rs_buf_addf(&err, "%s: %s%s", path, why, by.data ? by.data : "");
                ok = false;
            }
            rs_buf_free(&by);
        }
    }
    for (k = 0; ok && k < 2 && key[k]; k++)
    {
        ok = rs_signing_sign(keys[k], index_part.data, index_part.len, &sig, &signer[k], &err) &&
             (replace[k]  ? rs_image_replace_signature(path, second[k], sig.data, sig.len, &err)
              : second[k] ? rs_image_add_signature_pq(path, sig.data, sig.len, &err)
                          : rs_image_add_signature(path, sig.data, sig.len, &err));
    }
    rs_signing_close(keys[0]);
    rs_signing_close(keys[1]);
    rs_buf_free(&index_part);
    rs_buf_free(&sig);
    rs_buf_free(&sig_pq);
    if (!ok)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        free(path);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    rs_jobj_str(rs_result(), "signed", path);
    /* Signed twice, "signer" is the post-quantum one, as the stronger: as
     * snapshots --json says it. */
    rs_jobj_str(rs_result(), "signer", key[1] ? signer[1].fpr : signer[0].fpr);
    list = rs_jobj_add(rs_result(), "signatures");
    rs_jval_set_array(list);
    for (k = 0; k < 2 && key[k]; k++)
    {
        struct rs_jval *j = rs_jarr_add(list);

        rs_jval_set_object(j);
        rs_jobj_str(j, "file", second[k] ? RS_REPO_SIG_PQ : "index.sig");
        rs_jobj_str(j, "kind",
                    rs_sign_file_kind(key[k]) != RS_SIGN_NOT_OURS ? "post_quantum" : "openpgp");
        rs_jobj_str(j, "signer", signer[k].fpr);
        rs_jobj_str(j, "signer_name", signer[k].who[0] ? signer[k].who : NULL);
        /* 5.5: in place of this key's own, no longer good over the index. */
        rs_jobj_bool(j, "replaced", replace[k]);
        if (!o->quiet)
        {
            say_signer(replace[k] ? (k == 0 ? "signed again, in place of a bad signature, by"
                                            : "and again by")
                                  : (k == 0 ? "signed by" : "and by"),
                       &signer[k]);
        }
    }
    free(path);
    return RESTATE_EXIT_OK;
}

/* ------------------------------------------------------------------------- */
/* Running unattended                                                        */
/* ------------------------------------------------------------------------- */

/* Where --quiesce's lock is: one capture at a time on a machine, since two
 * would pause and resume the same databases under each other. */
#define QUIESCE_LOCK_DIR  "/run/restate"
#define QUIESCE_LOCK_FILE QUIESCE_LOCK_DIR "/capture.lock"

/*
 * Takes the machine's capture lock, without waiting: the descriptor, which
 * holds it until it is closed; -1 with *busy set if another capture has it;
 * -1 without, if there is nowhere to keep one (no /run, or not root), in
 * which case the capture goes ahead -- the lock guards the hooks, and they
 * need root to run anyway.
 */
static int quiesce_lock(bool *busy)
{
    int fd;

    *busy = false;
    if (mkdir(QUIESCE_LOCK_DIR, 0700) != 0 && errno != EEXIST)
    {
        return -1;
    }
    fd = open(QUIESCE_LOCK_FILE, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0)
    {
        *busy = errno == EWOULDBLOCK;
        (void)close(fd);
        return -1;
    }
    return fd;
}

static const char *status_word(int status)
{
    switch (status)
    {
    case RESTATE_EXIT_OK:
        return "ok";
    case RESTATE_EXIT_DIFFERENT:
        return "different";
    case RESTATE_EXIT_INCOMPLETE:
        return "incomplete";
    case RESTATE_EXIT_UNVERIFIED:
        return "unverified";
    case RESTATE_EXIT_BUSY:
        return "busy";
    default:
        return "failed";
    }
}

/*
 * With --syslog, how the run ended, as one line in the system log a
 * monitoring system can match on: "restate capture: status=ok exit=0 ...",
 * then `fmt`'s counts as more key=value pairs. A warning for an incomplete
 * run, an error for one that failed.
 */
static void log_outcome(const struct rs_options *o, int status, time_t began, const char *fmt,
                        ...) RESTATE_PRINTF(4, 5);

static void log_outcome(const struct rs_options *o, int status, time_t began, const char *fmt,
                        ...)
{
    va_list ap;
    char   *rest;
    int     priority = LOG_ERR;

    if (!o->log_outcome)
    {
        return;
    }
    va_start(ap, fmt);
    rest = rs_xvasprintf(fmt, ap);
    va_end(ap);
    if (status == RESTATE_EXIT_OK || status == RESTATE_EXIT_DIFFERENT)
    {
        priority = LOG_INFO;
    } else if (status == RESTATE_EXIT_INCOMPLETE || status == RESTATE_EXIT_BUSY)
    {
        priority = LOG_WARNING;
    }
    syslog(priority, "restate %s: status=%s exit=%d seconds=%lld%s%s",
           rs_command_name(o->command), status_word(status), status,
           (long long)(time(NULL) - began), rest[0] ? " " : "", rest);
    free(rest);
}

/* A size as people read it: "1.4 GiB". */
static void human_size(struct rs_buf *b, uint64_t bytes)
{
    static const char *const units[] = { "bytes", "KiB", "MiB", "GiB", "TiB", "PiB" };
    double                   v = (double)bytes;
    size_t                   u = 0;

    while (v >= 1024.0 && u + 1 < sizeof(units) / sizeof(units[0]))
    {
        v /= 1024.0;
        u++;
    }
    if (u == 0)
    {
        rs_buf_addf(b, "%" PRIu64 " bytes", bytes);
    } else
    {
        rs_buf_addf(b, "%.1f %s", v, units[u]);
    }
}

/* ------------------------------------------------------------------------- */
/* Capturing                                                                 */
/* ------------------------------------------------------------------------- */

/* A capture into an image file. */
static int capture_image(const struct rs_options *o, struct rs_scan_stats *st)
{
    struct rs_index        m;
    struct rs_image_writer image;
    struct sink            sink;
    struct rs_buf          err;
    bool                   ok;

    rs_buf_init(&err);
    if (!rs_image_begin(&image, o->output, &err))
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    image.recipients = o->recipients;
    image.nrecipients = o->nrecipients;
    signing_keys(o, &image.sign_with, &image.sign_pq);
    memset(&sink, 0, sizeof(sink));
    sink.image = &image;
    if (!run_scan(o, o->root ? o->root : "/", true, &sink, &m, st, NULL))
    {
        rs_image_abort(&image);
        rs_index_free(&m);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = rs_image_finish(&image, &m, &err);
    if (!ok)
    {
        rs_error("%s", err.data);
    } else if (o->sign_with && !o->quiet)
    {
        say_signer("signed by", &image.signer);
        if (image.sign_pq)
        {
            say_signer("and by", &image.signer_pq);
        }
    }
    rs_buf_free(&err);
    rs_index_free(&m);
    if (!ok)
    {
        return RESTATE_EXIT_TROUBLE;
    }
    scan_summary(o, st);
    return st->unreadable + st->pause_failed > 0 ? RESTATE_EXIT_INCOMPLETE : RESTATE_EXIT_OK;
}

/*
 * The newest snapshot's index, for an incremental run, if it is of the same
 * tree: a file at the same path under another root is another file, however
 * alike its size and times.
 */
static bool last_capture(const struct rs_options *o, struct rs_repo *r, const char *root,
                         struct rs_index *prev)
{
    struct rs_buf err;
    char         *last;
    char         *here = realpath(root, NULL); /* Flawfinder: ignore */
    bool          ok;

    rs_index_init(prev);
    rs_buf_init(&err);
    last = rs_repo_resolve(r, NULL, &err);
    rs_buf_reset(&err);
    ok = last && rs_repo_load_index_cached(r, last, prev, &err);
    if (last && !ok)
    {
        rs_warn("%s; every file is read again", err.data);
    }
    ok = ok && here && prev->root && strcmp(prev->root, here) == 0;
    if (ok && o->verbose)
    {
        rs_warn("files unchanged since %s" RS_REPO_SEP "%s are not read again",
                rs_repo_dir(r), last);
    }
    if (!ok)
    {
        rs_index_free(prev);
        rs_index_init(prev);
    }
    free(last);
    free(here);
    rs_buf_free(&err);
    return ok;
}

/* A capture into a repository: a new snapshot, with only what is new
 * stored, and what has not changed since the last one not read at all. */
static int capture_repo(const struct rs_options *o, struct rs_scan_stats *st, char **where,
                        uint64_t *new_bytes)
{
    const char            *root = o->root ? o->root : "/";
    struct rs_repo        *r;
    struct rs_repo_writer *w;
    struct rs_repo_written done;
    struct rs_index        m;
    struct rs_index        prev;
    struct sink            sink;
    struct rs_buf          err;
    bool                   busy;
    bool                   ok;

    rs_buf_init(&err);
    r = rs_repo_open(o->output, o->append_only ? RS_REPO_APPEND : RS_REPO_WRITE, &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        return busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE;
    }
    rs_repo_set_recipients(r, o->recipients, o->nrecipients);
    w = rs_repo_writer_begin(r, &err);
    if (!w)
    {
        rs_error("%s", err.data);
        rs_repo_close(r);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    memset(&sink, 0, sizeof(sink));
    sink.prev = last_capture(o, r, root, &prev) ? &prev : NULL;
    sink.repo = w;
    ok = run_scan(o, root, true, &sink, &m, st, NULL);
    if (!ok)
    {
        rs_repo_writer_abort(w);
    } else
    {
        const char *first;
        const char *second;

        signing_keys(o, &first, &second);
        ok = rs_repo_writer_finish(w, &m, first, second, &done, &err);
        if (!ok)
        {
            rs_error("%s", err.data);
        }
    }
    rs_index_free(&prev);
    rs_index_free(&m);
    if (ok)
    {
        *where = rs_xasprintf("%s" RS_REPO_SEP "%s", o->output, done.name);
        *new_bytes = done.bytes;
        if (!o->quiet)
        {
            struct rs_buf size;

            rs_buf_init(&size);
            human_size(&size, done.bytes);
            (void)fflush(stdout);
            (void)fprintf(stderr, "restate: snapshot %s: %s new to the repository, from %"
                          PRIu64 " files; %" PRIu64 " files unchanged since the last snapshot "
                          "were not read\n", *where, size.data, done.objects, st->reused);
            rs_buf_free(&size);
            if (o->sign_with)
            {
                say_signer("signed by", &done.signer);
            }
            if (o->sign_with_also)
            {
                say_signer("and by", &done.signer_pq);
            }
        }
        free(done.name);
    }
    rs_repo_close(r);
    rs_buf_free(&err);
    if (!ok)
    {
        return RESTATE_EXIT_TROUBLE;
    }
    scan_summary(o, st);
    return st->unreadable + st->pause_failed > 0 ? RESTATE_EXIT_INCOMPLETE : RESTATE_EXIT_OK;
}

/* The keys to encrypt to can be read, and gpg is there to use them. */
/* Whether --encrypt-to's keys are restate's post-quantum ones (keygen's .pub
 * files) rather than OpenPGP keys; recipients_usable has checked they are
 * all of one kind. */
static bool post_quantum_keys(const struct rs_options *o)
{
    return o->nrecipients > 0 && rs_seal_file_kind(o->recipients[0]) == RS_SEAL_PUBLIC;
}

/*
 * --encrypt-to's keys, each readable, and all of one kind: restate's
 * post-quantum keys (restate keygen), read and checked here, or OpenPGP keys,
 * which need gpg. Never a mix: a file sealed to an RSA key as well would be
 * no safer than RSA. A secret key given by mistake is refused, not used.
 */
static bool recipients_usable(const struct rs_options *o)
{
    size_t k;
    size_t pq = 0;

    for (k = 0; k < o->nrecipients; k++)
    {
        int               fd = open(o->recipients[k], O_RDONLY | O_CLOEXEC);
        enum rs_seal_file kind;

        if (fd < 0)
        {
            rs_error("--encrypt-to %s: %s", o->recipients[k], strerror(errno));
            return false;
        }
        (void)close(fd);
        kind = rs_seal_file_kind(o->recipients[k]);
        if (kind == RS_SEAL_SECRET)
        {
            rs_error("--encrypt-to %s: a secret key; give its public half, the .pub file",
                     o->recipients[k]);
            return false;
        }
        if (kind == RS_SEAL_PUBLIC)
        {
            struct rs_buf err;
            char          id[17];

            rs_buf_init(&err);
            if (!rs_seal_key_id(o->recipients[k], id, &err))
            {
                rs_error("--encrypt-to %s", err.data);
                rs_buf_free(&err);
                return false;
            }
            rs_buf_free(&err);
            pq++;
        }
    }
    if (pq > 0 && pq < o->nrecipients)
    {
        rs_error("--encrypt-to: some of the keys are post-quantum keys (restate keygen) and some "
                 "OpenPGP keys; a file is sealed to one kind, or the OpenPGP key would be the "
                 "way in: give one kind");
        return false;
    }
    if (pq > RS_SEAL_MAX_RECIPIENTS)
    {
        rs_error("--encrypt-to: at most %d post-quantum keys", RS_SEAL_MAX_RECIPIENTS);
        return false;
    }
    if (o->nrecipients > 0 && pq == 0 && !rs_program_path(RS_PROG_GPG))
    {
        rs_error("--encrypt-to needs gpg, which is not installed (or not owned by root)");
        return false;
    }
    return true;
}

/* Post-quantum keys seal repositories; an image is encrypted with OpenPGP's
 * keys as it always was. False, having said so, for one to an image. */
static bool image_keys_usable(const struct rs_options *o)
{
    if (post_quantum_keys(o))
    {
        rs_error("--encrypt-to: post-quantum keys (restate keygen) seal a repository's files; "
                 "an image is encrypted to OpenPGP keys. Capture into a repository, or give "
                 "an OpenPGP key");
        return false;
    }
    return true;
}

/* What a capture did, in its result. */
static void capture_result(const struct rs_options *o, const struct rs_scan_stats *st,
                           const char *where, uint64_t new_bytes, bool created)
{
    struct rs_jval *res = rs_result();
    struct rs_jval *by;
    bool            repo = o->output && rs_repo_is(o->output);

    if (!o->output)
    {
        return;
    }
    rs_jobj_str(res, repo ? "repository" : "image", o->output);
    rs_jobj_bool(res, "created_repository", created);
    rs_jobj_str(res, "snapshot", where);
    rs_jobj_u64(res, "paths", st->recorded);
    rs_jobj_u64(res, "kept", st->stored);
    rs_jobj_u64(res, "read_bytes", st->bytes_hashed);
    rs_jobj_u64(res, "reused", st->reused);
    rs_jobj_u64(res, "reused_bytes", st->bytes_reused);
    if (repo)
    {
        struct rs_repo      *r;
        struct rs_repo_usage u;
        struct rs_buf        err;
        bool                 busy;

        rs_jobj_u64(res, "new_bytes", new_bytes);
        rs_buf_init(&err);
        r = rs_repo_open(o->output, RS_REPO_LOOK, &busy, &err);
        if (r)
        {
            struct rs_jval *cache;

            rs_repo_du(r, &u);
            rs_jobj_u64(res, "repository_bytes", u.bytes);
            rs_repo_usage_free(&u);
            cache = rs_jobj_add(res, "cache");
            if (rs_repo_cache_path(r))
            {
                rs_jval_set_object(cache);
                rs_jobj_str(cache, "path", rs_repo_cache_path(r));
                rs_jobj_u64(cache, "bytes", rs_repo_cache_bytes(r));
            }
            rs_repo_close(r);
        }
        rs_buf_free(&err);
    } else
    {
        struct stat sb;

        rs_jobj_u64(res, "new_bytes", stat(o->output, &sb) == 0 ? (uint64_t)sb.st_size : 0);
    }
    by = rs_jobj_add(res, "classes");
    rs_jval_set_object(by);
    rs_jobj_u64(by, "state", st->by_class[RS_CLASS_STATE]);
    rs_jobj_u64(by, "identity", st->by_class[RS_CLASS_IDENTITY]);
    rs_jobj_u64(by, "baseline", st->by_class[RS_CLASS_BASELINE]);
    rs_jobj_u64(by, "expendable", st->by_class[RS_CLASS_EXPENDABLE]);
    rs_jobj_u64(res, "grew", st->grew);
    rs_jobj_u64(res, "paused", st->paused);
    rs_jobj_u64(res, "pause_failed", st->pause_failed);
}

int rs_cmd_capture(const struct rs_options *o)
{
    struct rs_scan_stats st;
    time_t               began = time(NULL);
    uint64_t             new_bytes = 0;
    char                *where = NULL;
    size_t               k;
    int                  lock = -1;
    int                  status;
    bool                 busy = false;
    bool                 created = false;

    memset(&st, 0, sizeof(st));
    if (!o->output || strcmp(o->output, "-") == 0)
    {
        rs_error("capture writes an image to a file, or a snapshot to a repository: give one "
                 "with -o FILE.tar or -o REPOSITORY");
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "%s", "");
        return RESTATE_EXIT_TROUBLE;
    }
    if (o->no_hash)
    {
        /* Every kept file is read to store it, so its digest costs nothing
         * more, and an image whose content cannot be checked is worse. */
        rs_warn("--no-hash is ignored by capture: kept files are always hashed");
    }
    /* Before the scan, which can take a long time to find out at the end. */
    status = RESTATE_EXIT_OK;
    if (o->create && !rs_repo_is(o->output))
    {
        struct rs_buf err;

        /* Only new files, in a directory with nothing else in it: an
         * --append-only capture can make its repository too. */
        rs_buf_init(&err);
        if (!recipients_usable(o))
        {
            status = RESTATE_EXIT_TROUBLE;
        } else if (!rs_repo_init_for(o->output, (const char *const *)o->recipients,
                                     o->nrecipients, &err))
        {
            rs_error("--create: %s", err.data);
            status = RESTATE_EXIT_TROUBLE;
        } else
        {
            created = true;
            if (!o->quiet)
            {
                (void)fprintf(stderr, "restate: made the %srepository %s\n",
                              o->nrecipients > 0 ? "encrypted " : "", o->output);
            }
        }
        rs_buf_free(&err);
    }
    if (o->nrecipients == 0 && rs_repo_is(o->output) && rs_repo_dir_encrypted(o->output))
    {
        rs_error("%s is an encrypted repository: give the public keys to encrypt to with "
                 "--encrypt-to", o->output);
        status = RESTATE_EXIT_TROUBLE;
    } else if (o->nrecipients > 0 && rs_repo_is(o->output) && !rs_repo_dir_encrypted(o->output))
    {
        rs_error("--encrypt-to: %s is a repository that is not encrypted; make an encrypted one "
                 "with restate init --encrypt-to KEYFILE DIR", o->output);
        status = RESTATE_EXIT_TROUBLE;
    } else if (status == RESTATE_EXIT_OK &&
               (!recipients_usable(o) || (!rs_repo_is(o->output) && !image_keys_usable(o))))
    {
        status = RESTATE_EXIT_TROUBLE;
    }
    if (status == RESTATE_EXIT_OK && !signing_keys_usable(o))
    {
        status = RESTATE_EXIT_TROUBLE;
    }
    for (k = 0; status == RESTATE_EXIT_OK && k < o->nrecipients; k++)
    {
        /* Opened, not access()ed: the question is whether this process can
         * read it, which only opening it answers. gpg opens it again later. */
        int fd = open(o->recipients[k], O_RDONLY | O_CLOEXEC);

        if (fd < 0)
        {
            rs_error("--encrypt-to %s: %s", o->recipients[k], strerror(errno));
            status = RESTATE_EXIT_TROUBLE;
        } else
        {
            (void)close(fd);
        }
    }
    if (status == RESTATE_EXIT_OK && (o->quiesce || o->from_snapshot))
    {
        /* One at a time on a machine: what one pauses or snapshots, another
         * must not, and a snapshot restate finds marked as its own is then
         * truly one an earlier capture left. */
        lock = quiesce_lock(&busy);
        if (busy)
        {
            rs_error("another capture with --quiesce or --from-snapshot is running on this "
                     "machine (%s); try again when it is done", QUIESCE_LOCK_FILE);
            status = RESTATE_EXIT_BUSY;
        }
    }
    if (status == RESTATE_EXIT_OK && o->append_only && !rs_repo_is(o->output))
    {
        rs_error("--append-only: %s is not a repository; an image is written whole", o->output);
        status = RESTATE_EXIT_TROUBLE;
    }
    if (status == RESTATE_EXIT_OK)
    {
        status = rs_repo_is(o->output) ? capture_repo(o, &st, &where, &new_bytes)
                                       : capture_image(o, &st);
    }
    if (lock >= 0)
    {
        (void)close(lock);
    }
    capture_result(o, &st, where, new_bytes, created);
    log_outcome(o, status, began, "output=%s paths=%" PRIu64 " kept=%" PRIu64 " read=%" PRIu64
                " reused=%" PRIu64 " unreadable=%" PRIu64 " vanished=%" PRIu64
                " cloud_only=%" PRIu64 " protected=%" PRIu64,
                where ? where : o->output, st.recorded, st.stored, st.bytes_hashed, st.reused,
                st.unreadable, st.vanished, st.skipped_cloud_only, st.skipped_protected);
    free(where);
    return status;
}

/* ------------------------------------------------------------------------- */
/* Repositories                                                              */
/* ------------------------------------------------------------------------- */

int rs_cmd_init(const struct rs_options *o)
{
    struct rs_buf err;

    if (!recipients_usable(o))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&err);
    if (!rs_repo_init_for(o->args[0], (const char *const *)o->recipients, o->nrecipients,
                          &err))
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    if (!o->quiet && o->nrecipients > 0)
    {
        (void)fprintf(stderr, "restate: made the encrypted repository %s; capture into it with "
                      "restate capture -o %s --encrypt-to KEYFILE, giving the keys each time\n",
                      o->args[0], o->args[0]);
    } else if (!o->quiet)
    {
        (void)fprintf(stderr, "restate: made the repository %s; capture into it with "
                      "restate capture -o %s\n", o->args[0], o->args[0]);
    }
    return RESTATE_EXIT_OK;
}

/*
 * A post-quantum key pair (seal.h): NAME.pub, to give --encrypt-to, and
 * NAME.sec, to give --decrypt-with and to keep somewhere safe -- it is the
 * only way back into what is sealed to it.
 */
int rs_cmd_keygen(const struct rs_options *o)
{
    struct rs_buf   err;
    char            id[17];
    char           *pub = rs_xasprintf("%s.pub", o->args[0]);
    char           *sec = rs_xasprintf("%s.sec", o->args[0]);
    int             status = RESTATE_EXIT_OK;

    rs_buf_init(&err);
    if (o->signing)
    {
        if (!rs_sign_keygen(o->args[0], id, &err))
        {
            rs_error("keygen: %s", err.data);
            status = RESTATE_EXIT_TROUBLE;
        } else
        {
            struct rs_jval *k = rs_jobj_add(rs_result(), "keygen");

            rs_jval_set_object(k);
            rs_jobj_str(k, "id", id);
            rs_jobj_str(k, "signature", RS_SIGN_ALG);
            rs_jobj_str(k, "public", pub);
            rs_jobj_str(k, "secret", sec);
            if (!o->quiet)
            {
                (void)fprintf(stderr, "restate: made the post-quantum signing key %s (%s): "
                              "sign with %s (--sign-with), and trust %s (--trusted-key) "
                              "wherever what it signs is checked; keep %s somewhere safe\n",
                              id, RS_SIGN_ALG, sec, pub, sec);
            }
        }
    } else if (!rs_seal_keygen(o->args[0], id, &err))
    {
        rs_error("keygen: %s", err.data);
        status = RESTATE_EXIT_TROUBLE;
    } else
    {
        struct rs_jval *k = rs_jobj_add(rs_result(), "keygen");

        rs_jval_set_object(k);
        rs_jobj_str(k, "id", id);
        rs_jobj_str(k, "kem", RS_SEAL_KEM);
        rs_jobj_str(k, "public", pub);
        rs_jobj_str(k, "secret", sec);
        if (!o->quiet)
        {
            (void)fprintf(stderr, "restate: made the post-quantum key %s (%s): encrypt to %s "
                          "(--encrypt-to), decrypt with %s (--decrypt-with), and keep %s "
                          "somewhere safe -- without it, nothing sealed to this key can be "
                          "read\n", id, RS_SEAL_KEM, pub, sec, sec);
        }
    }
    rs_buf_free(&err);
    free(pub);
    free(sec);
    return status;
}

OUTPUT_HELD_BEGIN
/* Who a snapshot's signature says made it, and, with --trusted-key, whether
 * it is good by one of those keys and whose. */
struct said_signer {
    char                 issuer[65];   /* "" if unsigned, or naming none */
    bool                 checked;      /* --trusted-key was given */
    bool                 trusted;
    struct rs_pgp_signer signer;       /* when trusted */
    struct rs_image_sigs sigs;         /* each signature: index.sig, index.sig.pq */
};

/* Who signed it: with two signatures, the post-quantum one says, as the
 * stronger (and what "issuer" and "signer" then describe). Judged by what
 * was read already, the index `gz` and its signature `sig`: nothing is read
 * again. False, and why in `err`, if the second signature, there, could not
 * be read: nothing is then said of it. */
static bool said_signer(const struct rs_options *o, const struct rs_repo *r, const char *name,
                        const struct rs_buf *gz, const struct rs_buf *sig,
                        struct said_signer *s, struct rs_buf *err)
{
    struct rs_buf sig_pq;
    size_t        i;

    memset(s, 0, sizeof(*s));
    rs_buf_init(&sig_pq);
    if (!rs_repo_index_sig_pq(r, name, &sig_pq, err))
    {
        rs_buf_free(&sig_pq);
        return false;
    }
    for (i = 0; i < 2; i++)
    {
        const struct rs_buf *one = i == 0 ? sig : &sig_pq;

        s->sigs.sig[i].present = one->len > 0;
        s->sigs.sig[i].post_quantum = rs_sign_detect(one->data, one->len);
        if (one->len > 0 && !rs_sign_issuer(one->data, one->len, s->sigs.sig[i].issuer))
        {
            (void)rs_pgp_sig_issuer((const unsigned char *)one->data, one->len,
                                    s->sigs.sig[i].issuer);
        }
    }
    (void)snprintf(s->issuer, sizeof(s->issuer), "%s",
                   s->sigs.sig[1].present ? s->sigs.sig[1].issuer : s->sigs.sig[0].issuer);
    if (o->ntrusted > 0)
    {
        char          digest[RS_SHA256_HEX_SIZE];
        struct rs_buf why;

        rs_buf_init(&why);
        s->checked = true;
        s->trusted = (sig->len > 0 || sig_pq.len > 0) &&
                     rs_image_trust_bytes(gz, sig, &sig_pq, o->trusted, o->ntrusted, &s->sigs,
                                          &s->signer, digest, &why);
        rs_buf_free(&why);
    }
    rs_buf_free(&sig_pq);
    return true;
}

static void signature_text(struct rs_buf *text, bool is_signed, const struct said_signer *s)
{
    if (!is_signed)
    {
        rs_buf_addstr(text, s->checked ? "; not signed" : "");
    } else if (s->trusted)
    {
        rs_buf_addf(text, "; signed by %s (%s)", s->signer.who[0] ? s->signer.who : "?",
                    s->signer.fpr);
    } else if (s->checked)
    {
        rs_buf_addf(text, "; signed%s%s, by no key trusted here", s->issuer[0] ? " by " : "",
                    s->issuer);
    } else
    {
        rs_buf_addf(text, "; signed%s%s", s->issuer[0] ? " by " : "", s->issuer);
    }
    if (is_signed && s->sigs.sig[0].present && s->sigs.sig[1].present)
    {
        rs_buf_addstr(text, " (twice: OpenPGP and post-quantum)");
    }
}

/* "issuer": the key the signature names, unchecked; with --trusted-key,
 * "trusted", and the "signer" and "signer_name" it was checked to be. */
static void signature_json(struct rs_jval *j, const struct said_signer *s)
{
    if (s->issuer[0])
    {
        rs_jobj_str(j, "issuer", s->issuer);
    }
    if (s->checked)
    {
        rs_jobj_bool(j, "trusted", s->trusted);
    }
    if (s->trusted)
    {
        rs_jobj_str(j, "signer", s->signer.fpr);
        rs_jobj_str(j, "signer_name", s->signer.who[0] ? s->signer.who : NULL);
    }
    /* Each signature found, and what was made of it (5.4). */
    if (s->sigs.sig[0].present || s->sigs.sig[1].present)
    {
        struct rs_jval *list = rs_jobj_add(j, "signatures");
        size_t          i;

        rs_jval_set_array(list);
        for (i = 0; i < 2; i++)
        {
            const struct rs_image_sig *g = &s->sigs.sig[i];
            struct rs_jval            *e;

            if (!g->present)
            {
                continue;
            }
            e = rs_jarr_add(list);
            rs_jval_set_object(e);
            rs_jobj_str(e, "file", i == 0 ? "index.sig" : RS_REPO_SIG_PQ);
            rs_jobj_str(e, "kind", g->post_quantum ? "post_quantum" : "openpgp");
            rs_jobj_str(e, "issuer", g->issuer[0] ? g->issuer : NULL);
            if (g->checked)
            {
                rs_jobj_bool(e, "trusted", g->good);
            }
            if (g->good)
            {
                rs_jobj_str(e, "signer", g->signer.fpr);
                rs_jobj_str(e, "signer_name", g->signer.who[0] ? g->signer.who : NULL);
            }
        }
    }
}

int rs_cmd_snapshots(const struct rs_options *o)
{
    struct rs_repo *r;
    struct rs_jval  list;
    struct rs_buf   err;
    struct rs_buf   text;
    struct output   out;
    char          **names;
    size_t          n;
    size_t          i;
    size_t          unreadable = 0;
    bool            busy;
    bool            ok;

    rs_buf_init(&err);
    r = rs_repo_open(o->args[0], RS_REPO_LOOK, &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    names = rs_repo_snapshots(r, &n);
    rs_buf_init(&text);
    memset(&list, 0, sizeof(list));
    rs_jval_set_array(&list);
    for (i = 0; i < n; i++)
    {
        struct rs_jval        info;
        struct rs_jval       *j = rs_jarr_add(&list);
        struct rs_buf         sig;
        struct rs_buf         gz;
        struct said_signer    said;
        struct rs_buf         unread;
        bool                  sigs_read;
        uint64_t              files = 0;
        uint64_t              bytes = 0;
        uint64_t              fresh = 0;

        rs_jval_set_object(j);
        rs_jobj_str(j, "name", names[i]);
        rs_buf_reset(&err);
        rs_buf_init(&sig);
        rs_buf_init(&gz);
        rs_buf_init(&unread);
        /* Its signatures not read -- the proxy unreachable, a file there not
         * readable -- are never said to be none: what was not read is said
         * so, and the run fails once it has listed the rest. */
        sigs_read = rs_repo_index_bytes(r, names[i], &gz, &sig, &unread) &&
               said_signer(o, r, names[i], &gz, &sig, &said, &unread);
        if (!sigs_read)
        {
            memset(&said, 0, sizeof(said));
            unreadable++;
        }
        rs_buf_reset(&err);
        if (rs_repo_info(r, names[i], &info, &err))
        {
            const struct rs_jval *v;

            (void)((v = rs_jobject_get(&info, "files")) && rs_jval_u64(v, &files));
            (void)((v = rs_jobject_get(&info, "bytes")) && rs_jval_u64(v, &bytes));
            (void)((v = rs_jobject_get(&info, "new_bytes")) && rs_jval_u64(v, &fresh));
            rs_buf_addf(&text, "%s  %s  %" PRIu64 " files, ", names[i],
                        rs_jobject_str(&info, "host") ? rs_jobject_str(&info, "host") : "?",
                        files);
            human_size(&text, bytes);
            rs_buf_addstr(&text, "; ");
            human_size(&text, fresh);
            rs_buf_addstr(&text, " new");
            if (sigs_read)
            {
                signature_text(&text, sig.len > 0, &said);
            } else
            {
                rs_buf_addf(&text, "; its signatures not read: %s",
                            unread.data ? unread.data : "?");
            }
            rs_buf_addc(&text, '\n');
            rs_jobj_str(j, "host", rs_jobject_str(&info, "host"));
            rs_jobj_str(j, "created", rs_jobject_str(&info, "created"));
            rs_jobj_u64(j, "files", files);
            rs_jobj_u64(j, "bytes", bytes);
            rs_jobj_u64(j, "new_bytes", fresh);
            rs_jval_free(&info);
        } else
        {
            rs_buf_addf(&text, "%s  (no summary: %s)\n", names[i], err.data);
            rs_jobj_str(j, "error", err.data);
        }
        if (sigs_read)
        {
            rs_jobj_bool(j, "signed", sig.len > 0);
            signature_json(j, &said);
        } else
        {
            /* Neither "signed" nor "trusted": what was not read is not
             * said to be either. */
            rs_jobj_str(j, "signature_error", unread.data ? unread.data : "?");
        }
        rs_buf_free(&unread);
        rs_buf_free(&sig);
        rs_buf_free(&gz);
    }
    rs_repo_free_names(names, n);
    rs_repo_close(r);
    rs_buf_free(&err);
    rs_jobj_str(rs_result(), "repository", o->args[0]);
    if (o->json)
    {
        struct rs_jval doc;

        memset(&doc, 0, sizeof(doc));
        rs_jval_set_object(&doc);
        rs_jobj_str(&doc, "repository", o->args[0]);
        rs_jval_copy(rs_jobj_add(&doc, "snapshots"), &list);
        rs_buf_reset(&text);
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addc(&text, '\n');
        rs_jval_free(&doc);
    }
    *rs_jobj_add(rs_result(), "snapshots") = list;
    if (!output_open(o, &out))
    {
        rs_buf_free(&text);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = text.len == 0 || fwrite(text.data, 1, text.len, out.fp) == text.len;
    if (!ok)
    {
        rs_error("%s: %s", out.tmp ? out.tmp : "standard output", strerror(errno));
    }
    ok = output_close(&out, ok);
    rs_buf_free(&text);
    if (ok && unreadable > 0)
    {
        rs_error("%s: the signatures of %zu snapshot%s could not be read (each says why); the "
                 "list is not whole",
                 o->args[0], unreadable, unreadable == 1 ? "" : "s");
        ok = false;
    }
    return ok ? RESTATE_EXIT_OK : RESTATE_EXIT_TROUBLE;
}

OUTPUT_HELD_END

/* What prune dropped and kept, in its result. */
static void prune_result(const struct rs_options *o, const struct rs_repo *r,
                         const struct rs_repo_pruned *p)
{
    struct rs_jval *res = rs_result();
    struct rs_jval *dropped;
    struct rs_jval *kept;
    char          **names;
    size_t          n;
    size_t          i;

    rs_jobj_str(res, "repository", o->args[0]);
    rs_jobj_bool(res, "dry_run", o->dry_run);
    rs_jobj_bool(res, "whole_packs", o->whole_packs);
    dropped = rs_jobj_add(res, "pruned");
    rs_jval_set_array(dropped);
    for (i = 0; i < p->ndropped; i++)
    {
        rs_jval_set_string(rs_jarr_add(dropped), p->dropped[i]);
    }
    kept = rs_jobj_add(res, "kept_snapshots");
    rs_jval_set_array(kept);
    names = rs_repo_snapshots(r, &n);
    for (i = 0; i < n; i++)
    {
        size_t k;
        bool   going = false;

        for (k = 0; o->dry_run && k < p->ndropped; k++)
        {
            going = going || strcmp(p->dropped[k], names[i]) == 0;
        }
        if (!going)
        {
            rs_jval_set_string(rs_jarr_add(kept), names[i]);
        }
    }
    /* What --keep-snapshot held, each once, as it is still there: for a
     * program that placed a hold to see it honored. */
    kept = rs_jobj_add(res, "held");
    rs_jval_set_array(kept);
    for (i = 0; i < o->nkeep_snapshots; i++)
    {
        const char *held = o->keep_snapshots[i];
        bool        there = false;
        bool        said = false;
        size_t      k;

        for (k = 0; k < n && !there; k++)
        {
            there = strcmp(names[k], held) == 0;
        }
        for (k = 0; k < p->ndropped && there; k++)
        {
            there = strcmp(p->dropped[k], held) != 0;
        }
        for (k = 0; k < i && !said; k++)
        {
            said = strcmp(o->keep_snapshots[k], held) == 0;
        }
        if (there && !said)
        {
            rs_jval_set_string(rs_jarr_add(kept), held);
        }
    }
    rs_repo_free_names(names, n);
    rs_jobj_u64(res, "packs_removed", p->packs_removed);
    rs_jobj_u64(res, "packs_rewritten", p->packs_rewritten);
    rs_jobj_u64(res, "packs_left", p->packs_left);
    rs_jobj_u64(res, "bytes_freed", p->bytes_freed);
}

int rs_cmd_prune(const struct rs_options *o)
{
    struct rs_repo_keep   keep;
    struct rs_repo_pruned pruned;
    struct rs_repo       *r;
    struct rs_buf         err;
    time_t                began = time(NULL);
    size_t                i;
    int                   status;
    bool                  busy;
    bool                  ok;

    keep.last = o->keep_last;
    keep.daily = o->keep_daily;
    keep.weekly = o->keep_weekly;
    keep.monthly = o->keep_monthly;
    keep.yearly = o->keep_yearly;
    keep.held = o->keep_snapshots;
    keep.nheld = o->nkeep_snapshots;
    /* A hold keeps what it names as well, never instead: with nothing else
     * to keep, every other snapshot would go. */
    if (keep.last + keep.daily + keep.weekly + keep.monthly + keep.yearly == 0)
    {
        rs_error("prune: say what to keep, with --keep-last, --keep-daily, --keep-weekly, "
                 "--keep-monthly or --keep-yearly%s",
                 keep.nheld > 0 ? " (--keep-snapshot keeps what it names as well as those, "
                                  "not in their place)"
                                : "");
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    if (o->nrecipients > 0 && rs_repo_is(o->args[0]) && !rs_repo_dir_encrypted(o->args[0]))
    {
        rs_error("--encrypt-to: %s is a repository that is not encrypted", o->args[0]);
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!recipients_usable(o))
    {
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&err);
    r = rs_repo_open(o->args[0], o->dry_run ? RS_REPO_LOOK : RS_REPO_PRUNE, &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        log_outcome(o, busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE, began, "repository=%s",
                    o->args[0]);
        return busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE;
    }
    /* Every hold names a snapshot that is there, or nothing is pruned: a
     * name mistyped must not let go of what it meant to keep. */
    for (i = 0; i < o->nkeep_snapshots; i++)
    {
        char *found = rs_repo_resolve(r, o->keep_snapshots[i], &err);

        if (!found)
        {
            rs_error("--keep-snapshot: %s; nothing was pruned", err.data);
            rs_buf_free(&err);
            rs_repo_close(r);
            log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
            return RESTATE_EXIT_TROUBLE;
        }
        free(found);
    }
    rs_repo_set_recipients(r, o->recipients, o->nrecipients);
    if (!o->dry_run)
    {
        hold_stops();
        rs_repo_set_stop(r, interrupted);
    }
    ok = o->whole_packs ? rs_repo_prune_whole(r, &keep, o->dry_run, &pruned, &err)
                        : rs_repo_prune(r, &keep, o->dry_run, &pruned, &err);
    /* Stopped, it still records what went, which a check would take for
     * files removed behind its back. */
    if (ok && o->record && !o->dry_run && !rs_repo_record_update(r, o->record, &err))
    {
        rs_warn("--record: %s", err.data);
        rs_buf_reset(&err);
    }
    if (ok && pruned.stopped)
    {
        rs_error("prune: stopped by %s; the record follows what was removed, and the next "
                 "prune finishes it", stop_signal());
    }
    prune_result(o, r, &pruned);
    rs_repo_close(r);
    for (i = 0; !o->quiet && i < pruned.ndropped; i++)
    {
        (void)printf("%s %s\n", o->dry_run ? "would drop" : "dropped", pruned.dropped[i]);
    }
    if (!ok)
    {
        rs_error("%s", err.data);
    } else if (!o->quiet && !o->dry_run)
    {
        struct rs_buf size;

        rs_buf_init(&size);
        human_size(&size, pruned.bytes_freed);
        (void)fflush(stdout);
        (void)fprintf(stderr, "restate: dropped %zu snapshots; removed %zu packs and rewrote %zu, "
                      "freeing %s\n", pruned.ndropped, pruned.packs_removed,
                      pruned.packs_rewritten, size.data);
        if (pruned.packs_left > 0)
        {
            (void)fprintf(stderr, "restate: %zu packs that are mostly content nothing needs were "
                          "left as they are: rewriting them needs the keys to encrypt to "
                          "(--encrypt-to)\n", pruned.packs_left);
        }
        rs_buf_free(&size);
    }
    status = !ok             ? RESTATE_EXIT_TROUBLE
             : pruned.stopped ? RESTATE_EXIT_INCOMPLETE
                              : RESTATE_EXIT_OK;
    log_outcome(o, status, began,
                "repository=%s dropped=%zu packs_removed=%zu packs_rewritten=%zu "
                "bytes_freed=%" PRIu64, o->args[0], pruned.ndropped, pruned.packs_removed,
                pruned.packs_rewritten, pruned.bytes_freed);
    rs_repo_pruned_free(&pruned);
    rs_buf_free(&err);
    return status;
}

/* What a rekey did, or would do, into `j`. */
static void rekey_json(struct rs_jval *j, const struct rs_options *o,
                       const struct rs_repo_rekeyed *k)
{
    static const unsigned from[RS_REKEY_AGES] = { 0, 30, 60, 90, 120, 150, 180 };
    struct rs_jval       *ages;
    size_t                i;

    rs_jobj_str(j, "repository", o->args[0]);
    rs_jobj_bool(j, "dry_run", o->dry_run);
    rs_jobj_u64(j, "files", k->files);
    rs_jobj_u64(j, "bytes", k->bytes);
    rs_jobj_u64(j, "already_post_quantum", k->already);
    rs_jobj_u64(j, "passphrase_only", k->left);
    rs_jobj_u64(j, "failed", k->failed);
    /* 5.5: the signed snapshots whose indexes it rewrites (or would), and
     * what became of their signatures. */
    /* Staged by restate-proxy for the storage host's root (6.0). */
    rs_jobj_u64(j, "staged", k->staged);
    rs_jobj_u64(j, "signed_snapshots", k->signed_);
    rs_jobj_u64(j, "resigned", k->resigned);
    rs_jobj_u64(j, "signatures_dropped", k->dropped);
    /* Packs' .sum files an older rekey left stale, written again. */
    rs_jobj_u64(j, "sums_rewritten", k->resummed);
    /* --rewrap: of files, those sealed to other post-quantum keys before. */
    rs_jobj_bool(j, "rewrap", o->rewrap);
    rs_jobj_u64(j, "rewrapped", k->rewrapped);
    if (o->dry_run)
    {
        rs_jobj_u64(j, "unkeyed_openpgp", k->unkeyed_openpgp);
        rs_jobj_u64(j, "unkeyed_post_quantum", k->unkeyed_post_quantum);
    }
    if (k->nfailures > 0)
    {
        struct rs_jval *f = rs_jobj_add(j, "failures");

        rs_jval_set_array(f);
        for (i = 0; i < k->nfailures; i++)
        {
            rs_jval_set_string(rs_jarr_add(f), k->failures[i]);
        }
    }
    rs_jobj_bool(j, "stopped", k->stopped);
    if (o->dry_run)
    {
        ages = rs_jobj_add(j, "ages");
        rs_jval_set_array(ages);
        for (i = 0; i < RS_REKEY_AGES; i++)
        {
            struct rs_jval *a = rs_jarr_add(ages);

            rs_jval_set_object(a);
            rs_jobj_u64(a, "min_days", from[i]);
            if (i + 1 < RS_REKEY_AGES)
            {
                rs_jobj_u64(a, "max_days", from[i + 1]);
            }
            rs_jobj_u64(a, "files", k->ages[i].files);
            rs_jobj_u64(a, "bytes", k->ages[i].bytes);
        }
        if (k->files > 0)
        {
            rs_jval_set_i64(rs_jobj_add(j, "oldest"), k->oldest);
            rs_jval_set_i64(rs_jobj_add(j, "newest"), k->newest);
        }
    }
}

/* What rekey --undo, --drop-undo or --apply did, as members of `j`. */
static void undo_json(struct rs_jval *j, const struct rs_options *o,
                      const struct rs_repo_rekeyed *k)
{
    rs_jobj_str(j, "repository", o->args[0]);
    rs_jobj_str(j, o->rekey_apply ? "apply" : "undo",
                o->rekey_apply ? o->rekey_apply : o->drop_undo ? o->drop_undo : o->undo);
    rs_jobj_u64(j, "files", k->files);
    rs_jobj_u64(j, "bytes", k->bytes);
    if (!o->drop_undo)
    {
        rs_jobj_u64(j, "already", k->already);
    }
    if (o->rekey_apply)
    {
        rs_jobj_u64(j, "resigned", k->resigned);
        rs_jobj_u64(j, "signatures_dropped", k->dropped);
    } else if (o->undo)
    {
        /* Staged by the proxy and not applied: discarded with the rest. */
        rs_jobj_u64(j, "staged_discarded", k->staged);
    }
    rs_jobj_u64(j, "pruned", k->left);
    rs_jobj_u64(j, "failed", k->failed);
    if (o->drop_undo)
    {
        rs_jobj_bool(j, "removed", k->removed);
    }
    rs_jobj_bool(j, "stopped", k->stopped);
}

/* restate rekey --undo DIR REPO: what rekeys through restate-proxy replaced,
 * put back -- or, --drop-undo DIR, what they kept let go of, the rekey done;
 * or, --apply DIR (6.0), what they staged where the proxy's account could
 * not replace a file, put in place. */
static int rekey_undo(const struct rs_options *o)
{
    struct rs_repo_rekeyed k;
    struct rs_repo        *r;
    struct rs_buf          err;
    const char            *dir = o->rekey_apply ? o->rekey_apply
                                 : o->drop_undo ? o->drop_undo
                                                : o->undo;
    const char            *verb = o->rekey_apply ? "put in place"
                                  : o->drop_undo ? "let go of"
                                                 : "put back";
    const char            *flag = o->rekey_apply ? "--apply"
                                  : o->drop_undo ? "--drop-undo"
                                                 : "--undo";
    time_t                 began = time(NULL);
    size_t                 i;
    int                    status;
    bool                   busy;
    bool                   ok;

    if ((o->drop_undo != NULL) + (o->undo != NULL) + (o->rekey_apply != NULL) > 1)
    {
        rs_error("rekey: --undo, --drop-undo and --apply each do something of their own; give "
                 "one of them");
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&err);
    r = rs_repo_open(o->args[0], RS_REPO_PRUNE, &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        log_outcome(o, busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE, began, "repository=%s",
                    o->args[0]);
        return busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE;
    }
    hold_stops();
    rs_repo_set_stop(r, interrupted);
    ok = o->rekey_apply ? rs_repo_rekey_apply(r, dir, &k, &err)
         : o->drop_undo ? rs_repo_rekey_drop_undo(r, dir, &k, &err)
                        : rs_repo_rekey_undo(r, dir, &k, &err);
    rs_repo_close(r);
    if (ok)
    {
        undo_json(rs_result(), o, &k);
    } else
    {
        rs_error("%s", err.data);
    }
    for (i = 0; ok && i < k.nfailures; i++)
    {
        rs_warn("could not %s %s",
                o->rekey_apply ? "put in place what was staged for"
                : o->drop_undo ? "let go of what was kept of"
                               : "put back",
                k.failures[i]);
    }
    if (ok && k.failed > k.nfailures)
    {
        rs_warn("and %zu more that could not be %s", k.failed - k.nfailures, verb);
    }
    if (ok && k.stopped)
    {
        rs_error("rekey %s: stopped by %s; what was %s is, and the next one goes on from there",
                 flag, stop_signal(), verb);
    }
    if (ok && o->json)
    {
        struct rs_jval doc;
        struct rs_buf  text;

        memset(&doc, 0, sizeof(doc));
        rs_jval_set_object(&doc);
        undo_json(&doc, o, &k);
        rs_buf_init(&text);
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addstr(&text, "\n");
        ok = fwrite(text.data, 1, text.len, stdout) == text.len;
        rs_buf_free(&text);
        rs_jval_free(&doc);
    } else if (ok && !o->quiet)
    {
        struct rs_buf size;

        rs_buf_init(&size);
        human_size(&size, k.bytes);
        if (o->rekey_apply)
        {
            (void)fprintf(stderr, "restate: put in place %zu staged rekeys (%s); %zu were "
                          "already, %zu were pruned since\n", k.files, size.data, k.already,
                          k.left);
            if (k.resigned + k.dropped > 0)
            {
                (void)fprintf(stderr, "restate: and %zu signatures made again, %zu removed\n",
                              k.resigned, k.dropped);
            }
        } else if (o->drop_undo)
        {
            (void)fprintf(stderr, "restate: let go of what %zu rekeyed files (%s kept) had "
                          "before their rekey, and %zu pruned since; %s\n", k.files, size.data,
                          k.left, k.removed ? "the undo journal is removed"
                                            : "the undo journal's directory is kept, as "
                                              "something is left in it");
        } else
        {
            (void)fprintf(stderr, "restate: put back %zu files (%s) as they were before their "
                          "rekey; %zu were already, %zu were pruned since\n", k.files, size.data,
                          k.already, k.left);
            if (k.staged > 0)
            {
                (void)fprintf(stderr, "restate: and discarded %zu staged and not put in place "
                              "(rekey --apply)\n", k.staged);
            }
        }
        rs_buf_free(&size);
    }
    status = !ok                         ? RESTATE_EXIT_TROUBLE
             : k.stopped || k.failed > 0 ? RESTATE_EXIT_INCOMPLETE
                                         : RESTATE_EXIT_OK;
    log_outcome(o, status, began, "repository=%s %s=%s %s=%zu failed=%zu", o->args[0],
                o->rekey_apply ? "apply" : "undo", dir, o->drop_undo ? "dropped" : "files",
                k.files, k.failed);
    rs_repo_rekeyed_free(&k);
    rs_buf_free(&err);
    return status;
}

/* The keys --sign-with gave a rekey, open, by kind, into `sg`: false, having
 * said why, if one cannot be used. */
static bool rekey_signers(const struct rs_options *o, struct rs_repo_resigning *sg)
{
    const char *key[2];
    size_t      k;

    memset(sg, 0, sizeof(*sg));
    sg->drop = o->drop_signatures;
    if (!o->sign_with)
    {
        return true;
    }
    if (o->drop_signatures)
    {
        rs_error("rekey: --sign-with signs again what --drop-signatures removes; give one of "
                 "them");
        return false;
    }
    if (!signing_keys_usable(o))
    {
        return false;
    }
    signing_keys(o, &key[0], &key[1]);
    for (k = 0; k < 2 && key[k]; k++)
    {
        struct rs_buf      err;
        struct rs_signing *s;

        rs_buf_init(&err);
        s = rs_signing_open(key[k], &err);
        if (!s)
        {
            rs_error("--sign-with %s: %s", key[k], err.data ? err.data : "it cannot sign");
            rs_buf_free(&err);
            rs_signing_close(sg->openpgp);
            rs_signing_close(sg->post_quantum);
            memset(sg, 0, sizeof(*sg));
            return false;
        }
        rs_buf_free(&err);
        if (rs_signing_post_quantum(s))
        {
            sg->post_quantum = s;
        } else
        {
            sg->openpgp = s;
        }
    }
    return true;
}

int rs_cmd_rekey(const struct rs_options *o)
{
    struct rs_repo_resigning sg;
    struct rs_repo_rekeyed   k;
    struct rs_repo          *r;
    struct rs_buf            err;
    time_t                   began = time(NULL);
    size_t                   i;
    int                      status;
    bool                     busy;
    bool                     ok;

    if (o->undo || o->drop_undo || o->rekey_apply)
    {
        return rekey_undo(o);
    }
    if (o->nrecipients == 0 || !post_quantum_keys(o))
    {
        rs_error("rekey: give the post-quantum public keys to seal to with --encrypt-to "
                 "(restate keygen's NAME.pub); a rekey moves a repository off OpenPGP's "
                 "RSA keys, onto those");
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!recipients_usable(o))
    {
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    /* --rewrap opens each header sealed to other keys with the secret key it
     * is sealed to: without one, every such file would fail. */
    if (o->rewrap && !o->dry_run && rs_seal_secret_keys() == 0)
    {
        rs_error("rekey --rewrap: give the post-quantum secret key the files are sealed to now "
                 "with --decrypt-with (its NAME.sec), to open each one's header");
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    /* A repository sealed to post-quantum keys from the start has nothing
     * for gpg: --rewrap goes on without it, and an OpenPGP file among them
     * is said as one that could not be rekeyed. */
    if (!o->dry_run && !o->rewrap && !rs_program_path(RS_PROG_GPG))
    {
        rs_error("rekey needs gpg, to take each file's session key from its OpenPGP wrapping, "
                 "which is not installed (or not owned by root)");
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!rekey_signers(o, &sg))
    {
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&err);
    /* A dry run reads the start of each file, which through restate-proxy
     * a pack's content is to a read session, not a look. */
    r = rs_repo_open(o->args[0],
                     !o->dry_run               ? RS_REPO_REKEY
                     : rs_remote_is(o->args[0]) ? RS_REPO_READ
                                                : RS_REPO_LOOK,
                     &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        rs_signing_close(sg.openpgp);
        rs_signing_close(sg.post_quantum);
        log_outcome(o, busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE, began, "repository=%s",
                    o->args[0]);
        return busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE;
    }
    if (!o->dry_run)
    {
        hold_stops();
        rs_repo_set_stop(r, interrupted);
    }
    rs_repo_set_rewrap(r, o->rewrap);
    ok = rs_repo_rekey_resigning(r, (const char *const *)o->recipients, o->nrecipients,
                                 o->dry_run, (int64_t)time(NULL), &sg, &k, &err);
    rs_repo_close(r);
    rs_signing_close(sg.openpgp);
    rs_signing_close(sg.post_quantum);
    rekey_json(rs_result(), o, &k);
    if (!ok)
    {
        rs_error("%s", err.data);
    }
    for (i = 0; ok && i < k.nfailures; i++)
    {
        rs_warn("could not rekey %s", k.failures[i]);
    }
    if (ok && k.failed > k.nfailures)
    {
        rs_warn("and %zu more that could not be rekeyed", k.failed - k.nfailures);
    }
    if (ok && k.stopped)
    {
        rs_error("rekey: stopped by %s; what was rekeyed is kept, and the next rekey goes on "
                 "from there", stop_signal());
    }
    if (ok && o->json)
    {
        struct rs_jval doc;
        struct rs_buf  text;

        memset(&doc, 0, sizeof(doc));
        rs_jval_set_object(&doc);
        rekey_json(&doc, o, &k);
        rs_buf_init(&text);
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addstr(&text, "\n");
        ok = fwrite(text.data, 1, text.len, stdout) == text.len;
        rs_buf_free(&text);
        rs_jval_free(&doc);
    } else if (ok && !o->quiet)
    {
        struct rs_buf size;

        rs_buf_init(&size);
        human_size(&size, k.bytes);
        if (o->dry_run)
        {
            static const char *const names[RS_REKEY_AGES] = {
                "under 30 days", "30 to 60 days", "60 to 90 days", "90 to 120 days",
                "120 to 150 days", "150 to 180 days", "180 days or more"
            };

            (void)printf("would rekey %zu files, %s; %zu sealed to post-quantum keys already\n",
                         k.files, size.data, k.already);
            if (k.rewrapped > 0)
            {
                (void)printf("  %zu of them sealed to other post-quantum keys now, which "
                             "--rewrap seals again to these\n", k.rewrapped);
            }
            if (k.resummed > 0)
            {
                (void)printf("  %zu packs' .sum would be written again: an older rekey left "
                             "them saying what the packs were\n", k.resummed);
            }
            if (k.signed_ > 0)
            {
                (void)printf("  %zu signed snapshot%s would be %s\n", k.signed_,
                             k.signed_ == 1 ? "" : "s",
                             o->drop_signatures ? "left unsigned" : "signed again");
            }
            for (i = 0; i < RS_REKEY_AGES; i++)
            {
                if (k.ages[i].files > 0)
                {
                    rs_buf_reset(&size);
                    human_size(&size, k.ages[i].bytes);
                    (void)printf("  written %s ago: %zu files, %s\n", names[i], k.ages[i].files,
                                 size.data);
                }
            }
        } else
        {
            (void)fprintf(stderr, "restate: rekeyed %zu files (%s) to post-quantum keys; %zu "
                          "were already\n", k.files, size.data, k.already);
            if (k.rewrapped > 0)
            {
                (void)fprintf(stderr, "restate: of them, %zu were sealed to other post-quantum "
                              "keys before (--rewrap)\n", k.rewrapped);
            }
            if (k.staged > 0)
            {
                (void)fprintf(stderr, "restate: %zu more staged by restate-proxy, whose account "
                              "cannot replace them: on the storage host, as root, restate "
                              "rekey --apply STAGING/CLIENT/" RS_REKEY_APPLY_DIR " REPO puts "
                              "them in place\n", k.staged);
            }
            if (k.resigned > 0)
            {
                (void)fprintf(stderr, "restate: signed again %zu snapshot%s, whose ind%s it "
                              "rewrote\n", k.resigned, k.resigned == 1 ? "" : "s",
                              k.resigned == 1 ? "ex" : "exes");
            }
            if (k.dropped > 0)
            {
                (void)fprintf(stderr, "restate: removed the signatures of %zu snapshot%s, whose "
                              "ind%s it rewrote (--drop-signatures)\n", k.dropped,
                              k.dropped == 1 ? "" : "s", k.dropped == 1 ? "ex" : "exes");
            }
        }
        if (k.resummed > 0 && !o->dry_run)
        {
            (void)fprintf(stderr, "restate: wrote again the .sum of %zu packs, which an older "
                          "rekey left saying what they were\n", k.resummed);
        }
        if (k.left > 0)
        {
            (void)fprintf(stderr, "restate: %zu files are encrypted to a passphrase alone, "
                          "which a rekey leaves as they are\n", k.left);
        }
        rs_buf_free(&size);
    }
    /* A dry run says what the real one would refuse, before it is run. */
    if (ok && o->dry_run && (k.unkeyed_openpgp > 0 || k.unkeyed_post_quantum > 0))
    {
        rs_warn("a rekey would refuse: it would leave bad the signatures of signed snapshots "
                "(OpenPGP: %zu, post-quantum: %zu), with no key given to sign them again "
                "(--sign-with) or --drop-signatures", k.unkeyed_openpgp, k.unkeyed_post_quantum);
    }
    status = !ok                         ? RESTATE_EXIT_TROUBLE
             : k.stopped || k.failed > 0 ? RESTATE_EXIT_INCOMPLETE
                                         : RESTATE_EXIT_OK;
    log_outcome(o, status, began,
                "repository=%s dry_run=%s files=%zu bytes=%" PRIu64 " already=%zu failed=%zu "
                "resigned=%zu rewrapped=%zu",
                o->args[0], o->dry_run ? "yes" : "no", k.files, k.bytes, k.already, k.failed,
                k.resigned, k.rewrapped);
    rs_repo_rekeyed_free(&k);
    rs_buf_free(&err);
    return status;
}

int rs_cmd_repack(const struct rs_options *o)
{
    struct rs_repo_pruned packed;
    struct rs_repo       *r;
    struct rs_buf         err;
    struct rs_jval       *res = rs_result();
    time_t                began = time(NULL);
    int                   status;
    bool                  busy;
    bool                  ok;

    rs_buf_init(&err);
    r = rs_repo_open(o->args[0], o->dry_run ? RS_REPO_LOOK : RS_REPO_PRUNE, &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        log_outcome(o, busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE, began, "repository=%s",
                    o->args[0]);
        return busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE;
    }
    if (!o->dry_run)
    {
        hold_stops();
        rs_repo_set_stop(r, interrupted);
    }
    ok = rs_repo_repack(r, o->dry_run, &packed, &err);
    if (ok && o->record && !o->dry_run && !rs_repo_record_update(r, o->record, &err))
    {
        rs_warn("--record: %s", err.data);
        rs_buf_reset(&err);
    }
    rs_repo_close(r);
    rs_jobj_str(res, "repository", o->args[0]);
    rs_jobj_bool(res, "dry_run", o->dry_run);
    rs_jobj_u64(res, "packs_removed", packed.packs_removed);
    rs_jobj_u64(res, "packs_rewritten", packed.packs_rewritten);
    rs_jobj_u64(res, "bytes_freed", packed.bytes_freed);
    if (!ok)
    {
        rs_error("%s", err.data);
    } else if (packed.stopped)
    {
        rs_error("repack: stopped by %s; the packs written so far are kept, and the next "
                 "repack goes on from there", stop_signal());
    } else if (!o->quiet && o->dry_run)
    {
        (void)printf("would write again %zu packs\n", packed.packs_rewritten);
    } else if (!o->quiet)
    {
        struct rs_buf size;

        rs_buf_init(&size);
        human_size(&size, packed.bytes_freed);
        (void)fprintf(stderr, "restate: wrote again %zu packs, and removed %zu that nothing "
                      "needed, freeing %s\n", packed.packs_rewritten, packed.packs_removed,
                      size.data);
        rs_buf_free(&size);
    }
    status = !ok             ? RESTATE_EXIT_TROUBLE
             : packed.stopped ? RESTATE_EXIT_INCOMPLETE
                              : RESTATE_EXIT_OK;
    log_outcome(o, status, began,
                "repository=%s packs_removed=%zu packs_rewritten=%zu bytes_freed=%" PRIu64,
                o->args[0], packed.packs_removed, packed.packs_rewritten, packed.bytes_freed);
    rs_repo_pruned_free(&packed);
    rs_buf_free(&err);
    return status;
}

/*
 * The group protect makes a repository's: --group, or else its directory's.
 * False, having said why, for one that is not there, and for root's: the
 * machines a share maps are never in it, and would be locked out.
 */
static bool protect_group(const struct rs_options *o, const char *dir, gid_t *gid,
                          const char **name)
{
    static char         number[32];
    struct stat         st;
    const struct group *g;

    if (o->group)
    {
        g = getgrnam(o->group);
        if (!g)
        {
            rs_error("--group %s: there is no such group here", o->group);
            return false;
        }
        *gid = g->gr_gid;
    } else if (stat(dir, &st) != 0)
    {
        rs_error("%s: %s", dir, strerror(errno));
        return false;
    } else
    {
        *gid = st.st_gid;
    }
    if (*gid == 0)
    {
        rs_error("protect %s: its group would be root's, which no machine writing to it is in; "
                 "name theirs with --group", dir);
        return false;
    }
    g = getgrgid(*gid);
    if (g && g->gr_name)
    {
        *name = g->gr_name;
    } else
    {
        (void)snprintf(number, sizeof(number), "%lu", (unsigned long)*gid);
        *name = number;
    }
    return true;
}

int rs_cmd_protect(const struct rs_options *o)
{
    struct rs_repo_protected done;
    struct rs_buf            err;
    struct rs_jval          *res = rs_result();
    const char              *dir = o->args[0];
    const char              *name = NULL;
    time_t                   began = time(NULL);
    gid_t                    gid = 0;
    size_t                   i;
    int                      status;
    bool                     ok;

    rs_jobj_str(res, "repository", dir);
    if (remote_refused("protect", dir, "is run on the storage host, not through restate-proxy"))
    {
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", dir);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!protect_group(o, dir, &gid, &name))
    {
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", dir);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&err);
    ok = rs_repo_protect(dir, geteuid(), gid, &done, &err);
    rs_jobj_str(res, "group", name);
    rs_jobj_u64(res, "files_protected", done.files);
    rs_jobj_u64(res, "snapshots_protected", done.snapshots);
    rs_jobj_u64(res, "directories_protected", done.dirs);
    rs_jobj_u64(res, "unchanged", done.unchanged);
    rs_jobj_u64(res, "not_protected", done.nfailed);
    rs_jobj_u64(res, "waited_for", done.waited_for);
    if (!ok)
    {
        rs_error("%s", err.data);
    }
    for (i = 0; i < done.nfailed; i++)
    {
        rs_error("not protected: %s", done.failed[i]);
    }
    if (ok && geteuid() != 0 && !o->quiet)
    {
        rs_warn("protect %s: run as other than root, what it protects is still yours to change: "
                "safe from the machines only if a share maps them to another user", dir);
    }
    if (ok && !o->quiet)
    {
        (void)fprintf(stderr, "restate: protected %zu files, %zu snapshots and %zu directories "
                      "for the group %s; %zu were already\n", done.files, done.snapshots,
                      done.dirs, name, done.unchanged);
        if (done.waited_for > 0)
        {
            (void)fprintf(stderr, "restate: waited for %zu the file server had lent out to the "
                          "machine that wrote them (an NFS delegation)\n", done.waited_for);
        }
    }
    status = !ok             ? RESTATE_EXIT_TROUBLE
             : done.nfailed ? RESTATE_EXIT_INCOMPLETE
                            : RESTATE_EXIT_OK;
    log_outcome(o, status, began,
                "repository=%s group=%s files_protected=%zu snapshots_protected=%zu "
                "not_protected=%zu", dir, name, done.files, done.snapshots, done.nfailed);
    rs_repo_protected_free(&done);
    rs_buf_free(&err);
    return status;
}

/*
 * check --read-all: the snapshot `ref` read in full, as restore reads it, into
 * `empty`, a directory that stays empty: every file checked against its
 * index, nothing written. Signed by a --trusted-key key too, where any are
 * given. How many files were not what the index says, or not there, into
 * *bad; false if it could not be read at all.
 */
/*
 * The contents check --read-all has read whole and found right, by digest,
 * sorted: each is read once, in the first snapshot that has it, however many
 * snapshots after it have it too. Successive snapshots share nearly all
 * their content, so the snapshots after the first read only what changed.
 */
struct known_set {
    char  (*d)[RS_SHA256_HEX_SIZE];
    size_t n;
};

static int by_digest(const void *a, const void *b)
{
    return strcmp(a, b);
}

static bool known_has(const struct known_set *k, const char *hash)
{
    return k->n > 0 && bsearch(hash, k->d, k->n, sizeof(*k->d), by_digest) != NULL;
}

/* The files of `ix` that were read whole and right, added; `known` the ones
 * that already were. */
static void known_add(struct known_set *k, const struct rs_index *ix, const bool *known)
{
    size_t i;
    size_t j;
    size_t add = 0;

    for (i = 0; i < ix->count; i++)
    {
        add += ix->entries[i].type == 'f' && ix->entries[i].stored &&
               ix->entries[i].hash_state == RS_HASH_PRESENT && !known[i];
    }
    if (add == 0)
    {
        return;
    }
    k->d = rs_xreallocarray(k->d, k->n + add, sizeof(*k->d));
    for (i = 0; i < ix->count; i++)
    {
        const struct rs_entry *e = &ix->entries[i];

        if (e->type == 'f' && e->stored && e->hash_state == RS_HASH_PRESENT && !known[i])
        {
            memcpy(k->d[k->n++], e->hash, RS_SHA256_HEX_SIZE);
        }
    }
    qsort(k->d, k->n, sizeof(*k->d), by_digest);
    for (i = 0, j = 0; i < k->n; i++)
    {
        if (j == 0 || strcmp(k->d[i], k->d[j - 1]) != 0)
        {
            memmove(k->d[j++], k->d[i], RS_SHA256_HEX_SIZE);
        }
    }
    k->n = j;
}

static bool read_snapshot(const struct rs_options *o, const char *ref, const char *empty,
                          uint64_t *files, uint64_t *bad, struct known_set *k)
{
    struct rs_index         ix;
    struct rs_restore_opts  ro;
    struct rs_restore_stats st;
    struct rs_buf           err;
    struct trust            tr;
    bool                   *known = NULL;
    bool                    ok;

    memset(&tr, 0, sizeof(tr));
    if (o->ntrusted > 0 && trust_check(o, ref, true, &tr) != RESTATE_EXIT_OK)
    {
        return false;
    }
    rs_index_init(&ix);
    rs_buf_init(&err);
    ok = rs_index_load(&ix, ref, &err) &&
         (o->ntrusted == 0 || trust_matches(o, ref, &tr, &ix) == RESTATE_EXIT_OK);
    if (ok)
    {
        size_t i;

        known = rs_xcalloc(ix.count + 1, sizeof(*known));
        for (i = 0; i < ix.count; i++)
        {
            const struct rs_entry *e = &ix.entries[i];

            known[i] = e->type == 'f' && e->stored && e->hash_state == RS_HASH_PRESENT &&
                       known_has(k, e->hash);
        }
        memset(&ro, 0, sizeof(ro));
        ro.root = empty;
        ro.dry_run = true;
        ro.quiet = true;
        ro.numeric_owner = true;
        ro.known = known;
        ok = rs_restore(ref, &ix, &ro, &st, &err);
        *files += st.files + st.known;
        *bad += st.refused + st.missing;
        /* Only from a snapshot read whole and right: one that was not is
         * read again whole by the next, and each counts what it finds. */
        if (ok && st.refused + st.missing == 0)
        {
            known_add(k, &ix, known);
        }
    }
    if (!ok && err.len > 0)
    {
        rs_warn("%s", err.data);
    }
    free(known);
    rs_index_free(&ix);
    rs_buf_free(&err);
    return ok;
}

/* What check found, in its result. */
static void check_result(const struct rs_options *o, const struct rs_repo_checked *c, size_t n,
                         uint64_t read_files, uint64_t read_bad, size_t unread, int status)
{
    struct rs_jval *res = rs_result();
    struct rs_jval *k;
    struct rs_jval *changed;
    size_t          i;

    rs_jobj_str(res, "repository", o->args[0]);
    k = rs_jobj_add(res, "check");
    rs_jval_set_object(k);
    rs_jobj_bool(k, "ok", status == RESTATE_EXIT_OK);
    rs_jobj_bool(k, "read_all", o->read_all);
    rs_jobj_bool(k, "metadata_only", o->metadata_only);
    rs_jobj_u64(k, "packs", c->packs);
    rs_jobj_u64(k, "packs_bad", c->packs_bad);
    rs_jobj_u64(k, "chunks", c->chunks);
    rs_jobj_u64(k, "bytes", c->bytes);
    rs_jobj_u64(k, "snapshots", c->snapshots);
    rs_jobj_u64(k, "snapshots_bad", c->snapshots_bad + unread);
    rs_jobj_u64(k, "files", c->files);
    rs_jobj_u64(k, "files_missing", c->missing);
    rs_jobj_u64(k, "leftovers", c->leftovers);
    rs_jobj_u64(k, "packs_without_sum", c->unsummed);
    rs_jobj_u64(k, "snapshots_without_pack_list", c->unlisted);
    if (o->read_all)
    {
        rs_jobj_u64(k, "snapshots_read", n);
        rs_jobj_u64(k, "files_read", read_files);
        rs_jobj_u64(k, "files_read_bad", read_bad);
    }
    changed = rs_jobj_add(k, "changed");
    rs_jval_set_array(changed);
    for (i = 0; i < c->nchanged; i++)
    {
        rs_jval_set_string(rs_jarr_add(changed), c->changed[i]);
    }
    rs_jobj_bool(k, "recorded", o->record != NULL);
}

int rs_cmd_check(const struct rs_options *o)
{
    struct rs_repo_check_opts copts;
    struct rs_repo_checked    c;
    struct rs_repo           *r;
    struct rs_buf             err;
    struct rs_buf             size;
    time_t                    began = time(NULL);
    uint64_t                  read_files = 0;
    uint64_t                  read_bad = 0;
    size_t                    unread = 0;
    size_t                    n = 0;
    bool                      busy;
    bool                      ok;
    int                       status;

    if (o->metadata_only && o->read_all)
    {
        rs_error("check: --metadata-only reads no index, and --read-all reads every one; give "
                 "one of them");
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&err);
    r = rs_repo_open(o->args[0], RS_REPO_READ, &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        status = busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE;
        log_outcome(o, status, began, "repository=%s", o->args[0]);
        return status;
    }
    memset(&copts, 0, sizeof(copts));
    copts.metadata_only = o->metadata_only;
    copts.record = o->record;
    rs_progress_phase("checking", 0);
    ok = rs_repo_check(r, &copts, &c, &err);
    rs_progress_done();
    if (ok && o->read_all)
    {
        /* Where the snapshots are restored to, in a dry run: an empty
         * directory only this run knows, under /tmp as restate's others are,
         * never where the environment says (rs_tmp_root). */
        char            *empty = rs_xasprintf("%s/restate-check.XXXXXX", rs_tmp_root());
        char           **names = rs_repo_snapshots(r, &n);
        struct known_set known;
        size_t           i;

        memset(&known, 0, sizeof(known));
        if (!mkdtemp(empty))
        {
            rs_error("%s: %s", empty, strerror(errno));
            ok = false;
        }
        for (i = 0; ok && i < n; i++)
        {
            char    *ref = rs_xasprintf("%s" RS_REPO_SEP "%s", o->args[0], names[i]);
            uint64_t before = read_bad;

            if (!read_snapshot(o, ref, empty, &read_files, &read_bad, &known) ||
                read_bad > before)
            {
                unread++;
            }
            free(ref);
        }
        if (ok)
        {
            (void)rmdir(empty);
        }
        free(empty);
        free(known.d);
        rs_repo_free_names(names, n);
    }
    rs_repo_close(r);
    if (!ok)
    {
        if (err.len > 0)
        {
            rs_error("%s", err.data);
        }
        rs_buf_free(&err);
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "repository=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    status = c.packs_bad + c.snapshots_bad + unread + c.nchanged > 0 ? RESTATE_EXIT_INCOMPLETE
                                                                      : RESTATE_EXIT_OK;
    check_result(o, &c, n, read_files, read_bad, unread, status);
    if (!o->quiet)
    {
        rs_buf_init(&size);
        human_size(&size, c.bytes);
        (void)fflush(stdout);
        if (o->metadata_only)
        {
            (void)fprintf(stderr, "restate: read %zu packs (%s), each against the digest written "
                          "beside it: %zu damaged; no index was read, so no chunk was checked\n",
                          c.packs, size.data, c.packs_bad);
            (void)fprintf(stderr, "restate: %zu snapshots: %zu with a pack or file missing\n",
                          c.snapshots, c.snapshots_bad);
        } else
        {
            (void)fprintf(stderr, "restate: read %zu packs (%s, %" PRIu64 " chunks checked "
                          "against their digests): %zu damaged\n", c.packs, size.data, c.chunks,
                          c.packs_bad);
            (void)fprintf(stderr, "restate: %zu snapshots, %" PRIu64 " files with content: %zu "
                          "snapshots with something missing, %" PRIu64 " files not whole\n",
                          c.snapshots, c.files, c.snapshots_bad, c.missing);
        }
        if (c.unsummed + c.unlisted > 0)
        {
            (void)fprintf(stderr, "restate: %zu packs have no digest beside them and %zu snapshots "
                          "no list of their packs: written before restate 2.0; a prune adds "
                          "them\n", c.unsummed, c.unlisted);
        }
        if (o->record)
        {
            (void)fprintf(stderr, "restate: %zu files removed or changed since the last check "
                          "(%s)\n", c.nchanged, o->record);
        }
        if (o->read_all)
        {
            (void)fprintf(stderr, "restate: read %zu snapshots in full, as restore would: %"
                          PRIu64 " files, %" PRIu64 " not as their indexes say\n", n, read_files,
                          read_bad);
        }
        if (c.leftovers > 0)
        {
            (void)fprintf(stderr, "restate: %zu packs have no index: an interrupted capture's, "
                          "which nothing refers to and prune removes\n", c.leftovers);
        }
        (void)fprintf(stderr, "restate: %s\n",
                      status != RESTATE_EXIT_OK ? "the repository is damaged; see above"
                      : o->metadata_only        ? "the repository is whole, as far as can be "
                                                  "told without reading its indexes"
                                                : "the repository is whole");
        rs_buf_free(&size);
    }
    log_outcome(o, status, began,
                "repository=%s packs=%zu packs_damaged=%zu snapshots=%zu snapshots_damaged=%zu "
                "files_missing=%" PRIu64 " read_all=%s metadata_only=%s changed=%zu",
                o->args[0], c.packs, c.packs_bad, c.snapshots, c.snapshots_bad + unread,
                c.missing, o->read_all ? "yes" : "no", o->metadata_only ? "yes" : "no",
                c.nchanged);
    rs_repo_checked_free(&c);
    return status;
}

int rs_cmd_copy(const struct rs_options *o)
{
    struct rs_repo_copied copied;
    struct rs_repo       *r;
    struct rs_buf         err;
    struct rs_jval       *res;
    time_t                began = time(NULL);
    char                 *dir = NULL;
    char                 *name = NULL;
    bool                  busy = false;
    bool                  ok;
    int                   status;

    if (!rs_repo_ref(o->args[0], &dir, &name))
    {
        rs_error("copy: %s is not a repository, or a snapshot in one (REPO::NAME)", o->args[0]);
        log_outcome(o, RESTATE_EXIT_TROUBLE, began, "snapshot=%s", o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&err);
    r = rs_repo_open(dir, RS_REPO_READ, &busy, &err);
    ok = r != NULL;
    memset(&copied, 0, sizeof(copied));
    if (ok)
    {
        rs_progress_phase("copying", 0);
        ok = rs_repo_copy(r, name, o->args[1], &copied, &busy, &err);
        rs_progress_done();
    }
    status = ok ? RESTATE_EXIT_OK : busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE;
    if (!ok)
    {
        rs_error("%s", err.data);
    } else if (!o->quiet)
    {
        struct rs_buf size;

        rs_buf_init(&size);
        human_size(&size, copied.bytes);
        (void)fflush(stdout);
        if (copied.already)
        {
            (void)fprintf(stderr, "restate: %s" RS_REPO_SEP "%s is in %s already\n", dir,
                          copied.name, o->args[1]);
        } else
        {
            (void)fprintf(stderr, "restate: copied %s" RS_REPO_SEP "%s to %s%s: %zu packs (%s); "
                          "%zu it needs were there already\n", dir, copied.name, o->args[1],
                          copied.made ? ", made for it" : "", copied.packs_copied, size.data,
                          copied.packs_there);
        }
        if (copied.rewrapped > 0)
        {
            (void)fprintf(stderr, "restate: and gave %zu files %s had already the headers %s "
                          "rekeyed them to\n", copied.rewrapped, o->args[1], dir);
        }
        if (copied.staged > 0)
        {
            (void)fprintf(stderr, "restate: and %zu more staged by %s's restate-proxy, whose "
                          "account cannot replace them: on its storage host, as root, restate "
                          "rekey --apply STAGING/CLIENT/" RS_REKEY_APPLY_DIR " REPO puts them "
                          "in place\n", copied.staged, o->args[1]);
        }
        rs_buf_free(&size);
    }
    res = rs_jobj_add(rs_result(), "copy");
    rs_jval_set_object(res);
    rs_jobj_str(res, "from", dir);
    rs_jobj_str(res, "to", o->args[1]);
    rs_jobj_str(res, "snapshot", copied.name);
    rs_jobj_bool(res, "already", copied.already);
    rs_jobj_bool(res, "made", copied.made);
    rs_jobj_u64(res, "packs_copied", copied.packs_copied);
    rs_jobj_u64(res, "packs_there", copied.packs_there);
    rs_jobj_u64(res, "bytes", copied.bytes);
    rs_jobj_u64(res, "rewrapped", copied.rewrapped);
    rs_jobj_u64(res, "staged", copied.staged);
    log_outcome(o, status, began,
                "from=%s to=%s snapshot=%s packs_copied=%zu bytes=%" PRIu64 " rewrapped=%zu",
                dir, o->args[1], copied.name ? copied.name : "-", copied.packs_copied,
                copied.bytes, copied.rewrapped);
    rs_repo_copied_free(&copied);
    rs_repo_close(r);
    rs_buf_free(&err);
    free(dir);
    free(name);
    return status;
}

/* Whether `path` names a directory: a snapshot, which ingest takes after
 * every pack, so it can need the packs given with it. */
static bool is_dir(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

int rs_cmd_ingest(const struct rs_options *o)
{
    struct rs_repo_ingested got;
    struct rs_repo         *r;
    struct rs_buf           err;
    struct rs_jval         *res;
    time_t                  began = time(NULL);
    const char             *dir = o->args[0];
    bool                    busy = false;
    bool                    ok;
    int                     status;
    int                     pass;
    size_t                  i;

    if (remote_refused("ingest", dir, "is run on the storage host; restate-proxy runs it "
                       "itself on what is uploaded to it"))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    memset(&got, 0, sizeof(got));
    rs_buf_init(&err);
    r = rs_repo_open(dir, RS_REPO_WRITE, &busy, &err);
    ok = r != NULL;
    if (ok)
    {
        rs_progress_phase("ingesting", 0);
    }
    /* The packs, then the snapshots; the first refused stops it, and what
     * went in before it stays. */
    for (pass = 0; ok && pass < 2; pass++)
    {
        for (i = 1; ok && i < o->nargs; i++)
        {
            if (is_dir(o->args[i]) == (pass == 1))
            {
                ok = rs_repo_ingest(r, o->args[i], &got, &err);
            }
        }
    }
    if (r)
    {
        rs_progress_done();
    }
    status = ok ? RESTATE_EXIT_OK : busy ? RESTATE_EXIT_BUSY : RESTATE_EXIT_TROUBLE;
    if (!ok)
    {
        rs_error("ingest: %s", err.data);
    } else if (!o->quiet)
    {
        struct rs_buf size;

        rs_buf_init(&size);
        human_size(&size, got.bytes);
        (void)fflush(stdout);
        (void)fprintf(stderr, "restate: ingested into %s: %zu packs (%s) and %zu snapshots; %zu "
                      "packs and %zu snapshots were there already\n", dir, got.packs_added,
                      size.data, got.snapshots_added, got.packs_there, got.snapshots_there);
        rs_buf_free(&size);
    }
    res = rs_jobj_add(rs_result(), "ingest");
    rs_jval_set_object(res);
    rs_jobj_str(res, "repository", dir);
    rs_jobj_u64(res, "packs_added", got.packs_added);
    rs_jobj_u64(res, "packs_there", got.packs_there);
    rs_jobj_u64(res, "snapshots_added", got.snapshots_added);
    rs_jobj_u64(res, "snapshots_there", got.snapshots_there);
    rs_jobj_u64(res, "bytes", got.bytes);
    log_outcome(o, status, began,
                "repository=%s packs_added=%zu snapshots_added=%zu bytes=%" PRIu64, dir,
                got.packs_added, got.snapshots_added, got.bytes);
    rs_repo_close(r);
    rs_buf_free(&err);
    return status;
}

/* The keys du's repository is encrypted to, and what of it each is needed
 * for: in `doc` and, a line a key, in `text`. */
static void du_keys(struct rs_jval *doc, struct rs_buf *text, const struct rs_repo_keys *keys)
{
    struct rs_jval *obj;
    size_t          i;
    size_t          k;

    /* Everything of doc's before "keys": a member added after it would
     * move it. */
    rs_jobj_u64(doc, "encrypted_files", keys->files);
    rs_jobj_u64(doc, "unreadable_files", keys->unreadable);
    /* How its files are wrapped, for a program to show: all to OpenPGP keys
     * (RSA, or whatever the keys are), all to post-quantum ones, or some of
     * each while it moves from one to the other. */
    rs_jobj_u64(doc, "post_quantum_files", keys->files_post_quantum);
    rs_jobj_u64(doc, "openpgp_files", keys->files - keys->files_post_quantum);
    rs_jobj_str(doc, "wrapping",
                keys->files == 0                         ? "none"
                : keys->files_post_quantum == 0          ? "openpgp"
                : keys->files_post_quantum == keys->files ? "post-quantum"
                                                          : "mixed");
    obj = rs_jobj_add(doc, "keys");
    rs_jval_set_object(obj);
    for (i = 0; i < keys->nkeys; i++)
    {
        const struct rs_repo_key_use *u = &keys->keys[i];
        struct rs_jval               *j = rs_jobj_add(obj, u->id);
        struct rs_jval               *snaps;
        char                          size[32];

        rs_jval_set_object(j);
        rs_jobj_u64(j, "packs", u->packs);
        rs_jobj_u64(j, "bytes", u->bytes);
        snaps = rs_jobj_add(j, "snapshots");
        rs_jval_set_array(snaps);
        for (k = 0; k < u->nsnapshots; k++)
        {
            rs_jval_set_string(rs_jarr_add(snaps), u->snapshots[k]);
        }
        rs_jobj_bool(j, "chunk_key", u->chunk_key);
        rs_jobj_str(j, "kind", u->post_quantum ? "post-quantum" : "openpgp");
        rs_human_size(u->bytes, size, sizeof(size));
        rs_buf_addf(text, "encrypted to %s%s: %zu packs %s, %zu snapshots%s\n", u->id,
                    u->post_quantum ? " (post-quantum)" : "", u->packs, size, u->nsnapshots,
                    u->chunk_key ? ", the chunking key" : "");
    }
    if (keys->files > 0)
    {
        rs_buf_addf(text, "%zu of %zu encrypted files sealed to post-quantum keys\n",
                    keys->files_post_quantum, keys->files);
    }
    if (keys->unreadable > 0)
    {
        rs_buf_addf(text, "%zu encrypted files whose keys could not be read\n", keys->unreadable);
    }
}

OUTPUT_HELD_BEGIN
int rs_cmd_du(const struct rs_options *o)
{
    struct rs_repo_usage u;
    struct rs_repo_keys  keys;
    struct rs_repo      *r;
    struct rs_jval       doc;
    struct rs_jval      *list;
    struct rs_buf        err;
    struct rs_buf        text;
    struct output        out;
    size_t               i;
    bool                 busy;
    bool                 ok;

    rs_buf_init(&err);
    r = rs_repo_open(o->args[0], RS_REPO_LOOK, &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    rs_repo_du(r, &u);
    rs_repo_keys(r, &keys);
    rs_repo_close(r);
    memset(&doc, 0, sizeof(doc));
    rs_jval_set_object(&doc);
    rs_jobj_str(&doc, "repository", o->args[0]);
    rs_jobj_u64(&doc, "bytes", u.bytes);
    rs_jobj_u64(&doc, "pack_bytes", u.pack_bytes);
    rs_jobj_u64(&doc, "packs", u.packs);
    list = rs_jobj_add(&doc, "snapshots");
    rs_jval_set_array(list);
    rs_buf_init(&text);
    rs_buf_addstr(&text, "snapshot            needs      alone      added\n");
    for (i = 0; i < u.nsnapshots; i++)
    {
        const struct rs_repo_snapshot_usage *s = &u.snapshots[i];
        struct rs_jval                      *j = rs_jarr_add(list);

        rs_jval_set_object(j);
        rs_jobj_str(j, "name", s->name);
        rs_jobj_bool(j, "listed", s->listed);
        if (s->listed)
        {
            char need[32];
            char alone[32];
            char added[32];

            rs_jobj_u64(j, "bytes", s->bytes);
            rs_jobj_u64(j, "unique_bytes", s->unique_bytes);
            rs_jobj_u64(j, "new_bytes", s->new_bytes);
            rs_human_size(s->bytes, need, sizeof(need));
            rs_human_size(s->unique_bytes, alone, sizeof(alone));
            rs_human_size(s->new_bytes, added, sizeof(added));
            rs_buf_addf(&text, "%-18s %10s %10s %10s\n", s->name, need, alone, added);
        } else
        {
            rs_buf_addf(&text, "%-18s (written before restate 2.0: no pack list)\n", s->name);
        }
    }
    {
        char total[32];
        char packs[32];

        rs_human_size(u.bytes, total, sizeof(total));
        rs_human_size(u.pack_bytes, packs, sizeof(packs));
        rs_buf_addf(&text, "total %s, of which %zu packs %s\n", total, u.packs, packs);
    }
    du_keys(&doc, &text, &keys);
    rs_repo_keys_free(&keys);
    rs_jval_copy(rs_jobj_add(rs_result(), "du"), &doc);
    if (o->json)
    {
        rs_buf_reset(&text);
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addc(&text, '\n');
    }
    rs_jval_free(&doc);
    rs_repo_usage_free(&u);
    if (!output_open(o, &out))
    {
        rs_buf_free(&text);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = fwrite(text.data, 1, text.len, out.fp) == text.len;
    rs_buf_free(&text);
    return output_close(&out, ok) ? RESTATE_EXIT_OK : RESTATE_EXIT_TROUBLE;
}

/* "20261207T025917Z", a snapshot's name, as the time it names: into `out`,
 * or "" where the name is not one restate made from a time. */
static void name_time(const char *name, char out[32])
{
    size_t i;

    out[0] = '\0';
    if (!name || strlen(name) < 16 || name[8] != 'T' || name[15] != 'Z')
    {
        return;
    }
    for (i = 0; i < 15; i++)
    {
        if (i != 8 && (name[i] < '0' || name[i] > '9'))
        {
            return;
        }
    }
    (void)snprintf(out, 32, "%.4s-%.2s-%.2sT%.2s:%.2s:%.2sZ", name, name + 4, name + 6,
                   name + 9, name + 11, name + 13);
}

static void names_array(struct rs_jval *obj, const char *key, char *const *names, size_t n)
{
    struct rs_jval *a = rs_jobj_add(obj, key);
    size_t          i;

    rs_jval_set_array(a);
    for (i = 0; i < n; i++)
    {
        rs_jval_set_string(rs_jarr_add(a), names[i]);
    }
}

/* One repository, as restate repos says it in JSON. */
static void repos_entry_json(struct rs_jval *j, const struct rs_repos_entry *e, bool grants)
{
    char when[32];

    rs_jval_set_object(j);
    rs_jobj_str(j, "path", e->path);
    rs_jobj_str(j, "id", e->id);
    rs_jobj_u64(j, "format", (uint64_t)e->version);
    rs_jobj_bool(j, "encrypted", e->encrypted);
    rs_jobj_bool(j, "post_quantum", e->post_quantum);
    rs_jobj_u64(j, "snapshots", e->snapshots);
    if (e->oldest)
    {
        rs_jobj_str(j, "oldest", e->oldest);
        name_time(e->oldest, when);
        rs_jobj_str(j, "oldest_time", when);
        rs_jobj_str(j, "newest", e->newest);
        name_time(e->newest, when);
        rs_jobj_str(j, "newest_time", when);
    } else
    {
        (void)rs_jobj_add(j, "oldest");
        (void)rs_jobj_add(j, "oldest_time");
        (void)rs_jobj_add(j, "newest");
        (void)rs_jobj_add(j, "newest_time");
    }
    /* Every file's size added up, as they are now: exact, not estimated. */
    rs_jobj_u64(j, "bytes", e->bytes);
    rs_jobj_u64(j, "files", e->files);
    rs_jobj_bool(j, "protected", e->protected_snapshots > 0 || e->append_only);
    rs_jobj_u64(j, "protected_snapshots", e->protected_snapshots);
    rs_jobj_bool(j, "append_only", e->append_only);
    /* Who writes to it: the hosts its snapshots' summaries name (none to
     * read where it is encrypted), and the clients whose grant is for it. */
    names_array(j, "hosts", e->hosts, e->nhosts);
    if (e->newest_host)
    {
        rs_jobj_str(j, "newest_host", e->newest_host);
    } else
    {
        (void)rs_jobj_add(j, "newest_host");
    }
    rs_jobj_u64(j, "summaries_unread", e->summaries_unread);
    if (grants)
    {
        names_array(j, "grants", e->grants, e->ngrants);
    } else
    {
        (void)rs_jobj_add(j, "grants");
    }
}

/* One repository, as restate repos says it to a person. */
static void repos_entry_text(struct rs_buf *text, const struct rs_repos_entry *e, bool grants)
{
    char   size[32];
    size_t k;

    rs_human_size(e->bytes, size, sizeof(size));
    rs_buf_addf(text, "%s\n  id %s%s, %zu snapshot%s", e->path, e->id[0] ? e->id : "(none)",
                e->encrypted ? ", encrypted" : "", e->snapshots, e->snapshots == 1 ? "" : "s");
    if (e->oldest)
    {
        rs_buf_addf(text, " (%s to %s)", e->oldest, e->newest);
    }
    rs_buf_addf(text, ", %s", size);
    if (e->protected_snapshots > 0 || e->append_only)
    {
        rs_buf_addstr(text, ", protected");
    }
    rs_buf_addstr(text, "\n  hosts:");
    for (k = 0; k < e->nhosts; k++)
    {
        rs_buf_addf(text, " %s", e->hosts[k]);
    }
    if (e->nhosts == 0)
    {
        rs_buf_addstr(text, e->summaries_unread > 0 ? " (its summaries are encrypted)"
                                                    : " (none recorded)");
    }
    if (grants)
    {
        rs_buf_addstr(text, "\n  restate-proxy clients:");
        for (k = 0; k < e->ngrants; k++)
        {
            rs_buf_addf(text, " %s", e->grants[k]);
        }
        if (e->ngrants == 0)
        {
            rs_buf_addstr(text, " (no grant is for it)");
        }
    }
    rs_buf_addc(text, '\n');
}

int rs_cmd_repos(const struct rs_options *o)
{
    struct rs_repos_found f;
    struct rs_buf         err;
    struct rs_buf         text;
    struct rs_jval        doc;
    struct rs_jval       *list;
    struct output         out;
    struct stat           st;
    const char           *grants = o->grants ? o->grants : "/etc/restate/proxy.d";
    size_t                i;
    bool                  whole;
    bool                  ok;

    if (o->grants && (stat(o->grants, &st) != 0 || !S_ISDIR(st.st_mode)))
    {
        rs_error("--grants: %s: not a directory", o->grants);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&err);
    if (!rs_repos_find(o->args[0], grants, &f, &err))
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    memset(&doc, 0, sizeof(doc));
    rs_jval_set_object(&doc);
    rs_jobj_str(&doc, "root", o->args[0]);
    if (f.grants_read)
    {
        rs_jobj_str(&doc, "grants", grants);
    } else
    {
        (void)rs_jobj_add(&doc, "grants");
    }
    list = rs_jobj_add(&doc, "repositories");
    rs_jval_set_array(list);
    rs_buf_init(&text);
    for (i = 0; i < f.nrepos; i++)
    {
        repos_entry_json(rs_jarr_add(list), &f.repos[i], f.grants_read);
        repos_entry_text(&text, &f.repos[i], f.grants_read);
    }
    list = rs_jobj_add(&doc, "leftovers");
    rs_jval_set_array(list);
    for (i = 0; i < f.nleftovers; i++)
    {
        struct rs_jval *j = rs_jarr_add(list);

        rs_jval_set_object(j);
        rs_jobj_str(j, "path", f.leftovers[i].path);
        rs_jobj_str(j, "id", f.leftovers[i].id);
        rs_buf_addf(&text, "%s\n  what is left of repository %s, whose removal was cut off: "
                    "restate destroy %s --confirm %s finishes it\n",
                    f.leftovers[i].path, f.leftovers[i].id, f.leftovers[i].path,
                    f.leftovers[i].id);
    }
    list = rs_jobj_add(&doc, "unreadable");
    rs_jval_set_array(list);
    for (i = 0; i < f.nunread; i++)
    {
        struct rs_jval *j = rs_jarr_add(list);

        rs_jval_set_object(j);
        rs_jobj_str(j, "path", f.unread[i].path);
        rs_jobj_str(j, "error", f.unread[i].why);
        rs_warn("%s: %s", f.unread[i].path, f.unread[i].why);
    }
    if (f.nrepos == 0 && f.nleftovers == 0)
    {
        rs_buf_addf(&text, "no repository under %s\n", o->args[0]);
    }
    rs_jval_copy(rs_jobj_add(rs_result(), "repos"), &doc);
    if (o->json)
    {
        rs_buf_reset(&text);
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addc(&text, '\n');
    }
    whole = f.nunread == 0;
    rs_jval_free(&doc);
    rs_repos_found_free(&f);
    if (!output_open(o, &out))
    {
        rs_buf_free(&text);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = fwrite(text.data, 1, text.len, out.fp) == text.len;
    rs_buf_free(&text);
    if (!output_close(&out, ok))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    /* Something under the root could not be looked at, so the list may be
     * missing a repository: said, and never folded into a clean exit. */
    if (!whole)
    {
        rs_error("%s: %zu director%s could not be looked at (each is said above); the list "
                 "may not be whole",
                 o->args[0], f.nunread, f.nunread == 1 ? "y" : "ies");
        return RESTATE_EXIT_INCOMPLETE;
    }
    return RESTATE_EXIT_OK;
}

int rs_cmd_destroy(const struct rs_options *o)
{
    struct rs_repos_destroyed d;
    struct rs_buf             err;
    struct rs_jval           *res;
    time_t                    began = time(NULL);
    char                      size[32];
    int                       status;

    rs_buf_init(&err);
    if (!o->dry_run)
    {
        hold_stops();
    }
    status = rs_repos_destroy(o->args[0], o->confirm, o->even_protected, o->dry_run, &d, &err);
    res = rs_jobj_add(rs_result(), "destroy");
    rs_jval_set_object(res);
    rs_jobj_str(res, "repository", o->args[0]);
    rs_jobj_str(res, "id", d.id);
    rs_jobj_bool(res, "dry_run", o->dry_run);
    rs_jobj_bool(res, "resumed", d.resumed);
    rs_jobj_u64(res, "snapshots", d.snapshots);
    rs_jobj_u64(res, "files", d.files);
    rs_jobj_u64(res, "bytes", d.bytes);
    rs_jobj_u64(res, "protected_snapshots", d.protected_snapshots);
    rs_jobj_bool(res, "removed", d.removed);
    if (d.staged && !d.removed)
    {
        rs_jobj_str(res, "left_at", d.staged);
    } else
    {
        (void)rs_jobj_add(res, "left_at");
    }
    rs_human_size(d.bytes, size, sizeof(size));
    if (status != RESTATE_EXIT_OK)
    {
        rs_error("%s", err.data);
    } else if (o->json)
    {
        struct rs_buf text;

        rs_buf_init(&text);
        rs_json_write(&text, res, 2, 0);
        rs_buf_addc(&text, '\n');
        (void)fputs(text.data, stdout);
        rs_buf_free(&text);
    } else if (!o->quiet)
    {
        printf("%s: %s repository %s: %zu snapshot%s, %" PRIu64 " files, %s%s\n", o->args[0],
               o->dry_run ? "would remove" : d.resumed ? "finished removing" : "removed", d.id,
               d.snapshots, d.snapshots == 1 ? "" : "s", d.files, size,
               d.protected_snapshots > 0 ? " (protected)" : "");
    }
    log_outcome(o, status, began, "repository=%s id=%s snapshots=%zu bytes=%" PRIu64 "%s",
                o->args[0], d.id, d.snapshots, d.bytes, o->dry_run ? " dry_run=1" : "");
    rs_repos_destroyed_free(&d);
    rs_buf_free(&err);
    return status;
}

OUTPUT_HELD_END

/* "/var/lib" for "/var/lib/mysql/ibdata1", "/etc" for "/etc/passwd": the
 * directory two levels down that a path is in, or the one level for a file
 * one level down. */
static char *estimate_dir(const char *path)
{
    const char *second = strchr(path + 1, '/');
    const char *third = second ? strchr(second + 1, '/') : NULL;

    if (!second)
    {
        return rs_xstrdup("/");
    }
    return rs_xstrndup(path, (size_t)((third ? third : second) - path));
}

struct dir_total {
    char    *dir;
    uint64_t bytes;
};

static int by_bytes(const void *a, const void *b)
{
    const struct dir_total *x = a;
    const struct dir_total *y = b;

    if (x->bytes != y->bytes)
    {
        return x->bytes < y->bytes ? 1 : -1;
    }
    return strcmp(x->dir, y->dir);
}

OUTPUT_HELD_BEGIN
int rs_cmd_estimate(const struct rs_options *o)
{
    struct rs_index      m;
    struct rs_scan_stats st;
    struct dir_total    *dirs = NULL;
    struct rs_jval       doc;
    struct rs_jval      *by;
    struct rs_buf        text;
    struct output        out;
    uint64_t             bytes = 0;
    uint64_t             files = 0;
    size_t               ndirs = 0;
    size_t               i;
    bool                 ok;

    if (!run_scan(o, o->root ? o->root : "/", false, NULL, &m, &st, NULL))
    {
        rs_index_free(&m);
        return RESTATE_EXIT_TROUBLE;
    }
    for (i = 0; i < m.count; i++)
    {
        const struct rs_entry *e = &m.entries[i];
        char                  *dir;
        size_t                 k;

        if (e->type != 'f' || (e->cls == RS_CLASS_BASELINE && !o->baseline_content))
        {
            continue;
        }
        files++;
        bytes += e->size;
        dir = estimate_dir(e->path);
        for (k = 0; k < ndirs && strcmp(dirs[k].dir, dir) != 0; k++)
        {
        }
        if (k == ndirs)
        {
            dirs = rs_xreallocarray(dirs, ndirs + 1, sizeof(*dirs));
            dirs[ndirs].dir = dir;
            dirs[ndirs++].bytes = 0;
        } else
        {
            free(dir);
        }
        dirs[k].bytes += e->size;
    }
    rs_index_free(&m);
    if (ndirs > 1)
    {
        qsort(dirs, ndirs, sizeof(*dirs), by_bytes);
    }
    memset(&doc, 0, sizeof(doc));
    rs_jval_set_object(&doc);
    rs_jobj_u64(&doc, "bytes", bytes);
    rs_jobj_u64(&doc, "files", files);
    by = rs_jobj_add(&doc, "by_dir");
    rs_jval_set_object(by);
    rs_buf_init(&text);
    for (i = 0; i < ndirs; i++)
    {
        char          size[32];
        char         *shown = rs_utf8_lossy(dirs[i].dir, strlen(dirs[i].dir));
        struct rs_buf b;

        rs_jobj_u64(by, shown, dirs[i].bytes);
        rs_human_size(dirs[i].bytes, size, sizeof(size));
        rs_buf_init(&b);
        rs_escape(&b, dirs[i].dir);
        rs_buf_addf(&text, "%10s  %s\n", size, b.data);
        rs_buf_free(&b);
        free(shown);
        free(dirs[i].dir);
    }
    free(dirs);
    {
        char size[32];

        rs_human_size(bytes, size, sizeof(size));
        rs_buf_addf(&text, "%10s  in all, in %" PRIu64 " files a first capture would keep the "
                    "content of\n", size, files);
    }
    rs_jval_copy(rs_jobj_add(rs_result(), "estimate"), &doc);
    if (o->json)
    {
        rs_buf_reset(&text);
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addc(&text, '\n');
    }
    rs_jval_free(&doc);
    if (!output_open(o, &out))
    {
        rs_buf_free(&text);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = fwrite(text.data, 1, text.len, out.fp) == text.len;
    rs_buf_free(&text);
    if (!output_close(&out, ok))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    return st.unreadable > 0 ? RESTATE_EXIT_INCOMPLETE : RESTATE_EXIT_OK;
}

/* What this restate can do, for a program to ask before it asks for it. */
int rs_cmd_features(const struct rs_options *o)
{
    static const enum rs_program programs[] = { RS_PROG_GZIP, RS_PROG_PIGZ, RS_PROG_GPG,
                                                RS_PROG_GPGV, RS_PROG_CURL, RS_PROG_SSH_KEYGEN,
                                                RS_PROG_ZFS,  RS_PROG_MKSNAP_FFS,
                                                RS_PROG_TMUTIL,
#ifdef _WIN32
                                                RS_PROG_POWERSHELL
#endif
    };
    static const char *const members[] = { "capture.cache",          "diff.changes",
                                           "diff.from",              "diff.packages",
                                           "full_disk_access",       "list",
                                           "protect.waited_for",     "proxy_reason",
                                           "restore.hooks",          "restore.packages",
                                           "restore.resolved",       "restore.unmatched",
                                           "skipped_network_mounts", "skipped_repositories",
                                           "snapshot",               "status.capture_rules",
                                           "vanished",               "verify.capture_rules" };
    struct rs_jval     doc;
    struct rs_jval    *list;
    struct rs_buf      text;
    struct output      out;
    const char *const *keys;
    const char        *name;
    char             **hooks;
    size_t             nkeys;
    size_t             nhooks;
    size_t             i;
    bool               ok;

    memset(&doc, 0, sizeof(doc));
    rs_jval_set_object(&doc);
    rs_jobj_str(&doc, "version", RESTATE_VERSION);
    rs_jobj_u64(&doc, "job_schema", RS_JOB_SCHEMA);
    rs_jobj_u64(&doc, "result_schema", RS_RESULT_SCHEMA);
    /* From 5.6.0.15, the line marking a repository as holding post-quantum
     * sealed files is added to its marker in place, never by a rename, so a
     * repository whose directory is only added to (chattr +a, a deny-delete
     * ACL) takes them too: what a program asks before giving one a
     * post-quantum key, of restate here and of restate-proxy. */
    rs_jobj_bool(&doc, "post_quantum_marker", true);
    /* From 6.0, `machine --target vm` describes the virtual machine a
     * machine is rebuilt as ("vm": vmspec.h), and --name, --memory, --cpus,
     * --network and --mac say what it is to be. */
    rs_jobj_bool(&doc, "vm_spec", true);
    /* From 6.0, a rekey through restate-proxy of a repository its account
     * only adds to, or that protect guards, is staged for the storage host's
     * root, and rekey --apply puts it in place. */
    rs_jobj_bool(&doc, "rekey_protected", true);
    /* After 6.0.0.1, rekey --apply and --undo lift the flags of the
     * directory a file is in (protect's on a snapshot's) as well as its
     * own, and read what the proxy staged never through a link or a FIFO. */
    rs_jobj_bool(&doc, "rekey_apply_dirs", true);
    /* After 6.0.0.9, a rekey writes a pack's .sum again with its content
     * (one an older rekey left stale, a rekey on the storage host writes
     * again: sums_rewritten), and copy from a rekeyed repository gives the
     * copy's files it had already the source's headers (rewrapped). */
    rs_jobj_bool(&doc, "rekey_sums", true);
    rs_jobj_bool(&doc, "copy_rewrap", true);
    /* After 6.0.0.12, rekey --rewrap moves a repository from one
     * post-quantum key to another, here or through a restate-proxy whose
     * --features says rekey_rewrap; copy gives a copy sealed to other keys
     * the source's headers too. */
    rs_jobj_bool(&doc, "rekey_rewrap", true);
    /* After 6.0.0.2, autoinstall for FreeBSD and OpenBSD takes --image-from,
     * --image-at and --first-boot: the restore runs at the new system's first
     * boot (bsdrebuild.h); --site-set writes OpenBSD's site set for it, and
     * --sets-url says where the installer gets its sets. */
    rs_jobj_bool(&doc, "bsd_unattended", true);
    /* The system it runs on, as --os names it, or null where it has no
     * rules of its own. */
    {
        const char *os = rs_rules_host_os();

        if (os)
        {
            rs_jobj_str(&doc, "system", os);
        } else
        {
            (void)rs_jobj_add(&doc, "system"); /* null */
        }
    }
#ifdef _WIN32
    /* What a Windows capture can do here: read from a shadow copy (an
     * administrator, with PowerShell), read every file whatever its ACL (the
     * backup privilege), and keep what NTFS keeps of a file. */
    {
        struct rs_jval *w = rs_jobj_add(&doc, "windows");

        rs_jval_set_object(w);
        rs_jobj_bool(w, "vss", geteuid() == 0 && rs_program_path(RS_PROG_POWERSHELL) != NULL);
        rs_jobj_bool(w, "backup_privilege", rs_win_privileges());
        rs_jobj_bool(w, "ntfs_metadata", true);
        rs_jobj_bool(w, "registry_hives", true);
    }
#endif
    /* How a repository can be encrypted: to OpenPGP keys, through gpg where
     * it is here; and, from 5.1, sealed to restate's own post-quantum keys
     * (restate keygen), which needs nothing but restate. A program deciding
     * whether to give a repository a post-quantum key asks this, of every
     * restate and restate-proxy that writes to it. */
    {
        struct rs_jval *e = rs_jobj_add(&doc, "encryption");

        rs_jval_set_object(e);
        rs_jobj_bool(e, "openpgp", rs_program_path(RS_PROG_GPG) != NULL);
        rs_jobj_str(e, "post_quantum", RS_SEAL_KEM);
        /* rekey: a local repository's OpenPGP files moved onto post-quantum
         * keys, and rekeyed files read back (seal.h's RS_SEAL_OPENPGP). */
        rs_jobj_bool(e, "rekey", true);
        /* From 5.5, a rekey signs again (--sign-with) each signed snapshot
         * whose index it rewrites, or removes its signatures
         * (--drop-signatures), and refuses rather than leave one bad. */
        rs_jobj_bool(e, "rekey_resign", true);
        rs_jobj_str(e, "library", rs_crypto_library());
    }
    /* How a snapshot or image can be signed: with an OpenPGP key, through
     * gpg and gpgv; and, from 5.2, with restate's own post-quantum signing
     * keys (restate keygen --signing), which need nothing but restate; and,
     * from 5.4, with one of each at once ("dual": --sign-with twice), the
     * post-quantum signature in index.sig.pq beside the OpenPGP one. */
    {
        struct rs_jval *s = rs_jobj_add(&doc, "signatures");

        rs_jval_set_object(s);
        rs_jobj_bool(s, "openpgp",
                     rs_program_path(RS_PROG_GPG) != NULL && rs_program_path(RS_PROG_GPGV) != NULL);
        rs_jobj_str(s, "post_quantum", RS_SIGN_ALG);
        rs_jobj_bool(s, "dual", true);
    }
    /* How restate reaches a repository behind restate-proxy: from 5.3, with
     * its own HTTPS client, whose key exchange offers the hybrid
     * post-quantum X25519MLKEM768 first on every platform -- so that a
     * proxy that requires one (--post-quantum-tls require) can be asked
     * for by a program that checks its clients first. */
    {
        struct rs_jval *p = rs_jobj_add(&doc, "proxy_client");

        rs_jval_set_object(p);
        rs_jobj_str(p, "tls", rs_crypto_library());
        rs_jobj_str(p, "post_quantum_tls", "X25519MLKEM768");
        /* From 5.5, a session that lapsed -- its lease run out while the
         * machine slept -- is told from a file not there: a run that reads
         * opens another and goes on, and any other ends saying so (exit 5,
         * proxy_reason session-expired), never calling a file missing. */
        rs_jobj_bool(p, "session_recovery", true);
    }
    list = rs_jobj_add(&doc, "commands");
    rs_jval_set_array(list);
    for (i = 0; (name = rs_command_name_at(i)) != NULL; i++)
    {
        rs_jval_set_string(rs_jarr_add(list), name);
    }
    list = rs_jobj_add(&doc, "options");
    rs_jval_set_array(list);
    for (i = 0; (name = rs_option_name(i)) != NULL; i++)
    {
        char  *under = rs_xstrdup(name);
        size_t k;

        /* As a job's keys are spelled. */
        for (k = 0; under[k]; k++)
        {
            if (under[k] == '-')
            {
                under[k] = '_';
            }
        }
        rs_jval_set_string(rs_jarr_add(list), under);
        free(under);
    }
    list = rs_jobj_add(&doc, "job_keys");
    rs_jval_set_array(list);
    keys = rs_job_keys(&nkeys);
    for (i = 0; i < nkeys; i++)
    {
        rs_jval_set_string(rs_jarr_add(list), keys[i]);
    }
    list = rs_jobj_add(&doc, "grant_keys");
    rs_jval_set_array(list);
    keys = rs_grant_keys(&nkeys);
    for (i = 0; i < nkeys; i++)
    {
        rs_jval_set_string(rs_jarr_add(list), keys[i]);
    }
    list = rs_jobj_add(&doc, "job_commands");
    rs_jval_set_array(list);
    keys = rs_job_commands(&nkeys);
    for (i = 0; i < nkeys; i++)
    {
        rs_jval_set_string(rs_jarr_add(list), keys[i]);
    }
    /* Which of those keys each command takes: a key sent to a job only
     * when its command is listed with it. */
    list = rs_jobj_add(&doc, "job_command_keys");
    rs_jval_set_object(list);
    {
        const char *const *cmds = rs_job_commands(&nkeys);
        size_t             c;

        for (c = 0; c < nkeys; c++)
        {
            struct rs_jval    *of = rs_jobj_add(list, cmds[c]);
            size_t             nof;
            const char *const *ks = rs_job_command_keys(c, &nof);

            rs_jval_set_array(of);
            for (i = 0; i < nof; i++)
            {
                rs_jval_set_string(rs_jarr_add(of), ks[i]);
            }
        }
    }
    /* What results have gained since schema 1 began, for a program to ask
     * of a restate before it reads them. */
    list = rs_jobj_add(&doc, "result_members");
    rs_jval_set_array(list);
    for (i = 0; i < sizeof(members) / sizeof(members[0]); i++)
    {
        rs_jval_set_string(rs_jarr_add(list), members[i]);
    }
    list = rs_jobj_add(&doc, "hooks");
    rs_jval_set_array(list);
    hooks = rs_hooks_list(&nhooks);
    for (i = 0; i < nhooks; i++)
    {
        rs_jval_set_string(rs_jarr_add(list), hooks[i]);
    }
    /* Whether protect makes what is finished immutable and the repository
     * append-only (chattr +i and +a) in place of a sticky bit: Linux's. */
    rs_jobj_bool(&doc, "protect_flags", rs_fsflags_supported());
    rs_jobj_bool(&doc, "du_keys", true);
    /* From 5.6, on the storage host: repos lists the repositories under a
     * directory, and destroy removes one whole, once told its identity. */
    rs_jobj_bool(&doc, "repos", true);
    rs_jobj_bool(&doc, "destroy", true);
    rs_jobj_bool(&doc, "chunk_key_reseal", true);
    rs_jobj_bool(&doc, "keep_yearly", true);
    /* prune --keep-snapshot, and the "held" it says it kept. */
    rs_jobj_bool(&doc, "keep_snapshot", true);
    /* Jobs of machine, buildsheet and autoinstall, and restore's as,
     * target, arch, firmware and exact_versions keys; machine IMAGE. */
    rs_jobj_bool(&doc, "rebuild_jobs", true);
    rs_jobj_bool(&doc, "machine_of_image", true);
    /* autoinstall --first-boot, and the job's first_boot. */
    rs_jobj_bool(&doc, "first_boot", true);
    /* autoinstall --image-from: the installer reads a snapshot through
     * restate-proxy with a grant for one restore (grant_keys: snapshot,
     * once). */
    rs_jobj_bool(&doc, "image_from", true);
    /* --arch, and what it rebuilds for: this restate's own processor, and
     * that an image records the processor of each program it keeps. */
    rs_jobj_bool(&doc, "rebuild_arch", true);
    rs_jobj_str(&doc, "arch", rs_arch_built() ? rs_arch_built()->name : NULL);
    rs_jobj_bool(&doc, "program_arch", true);
    /* snapshots names each signature's issuer, and with --trusted-key its
     * checked signer; a job can be a sign. */
    rs_jobj_bool(&doc, "snapshot_signer", true);
    /* protect waits for files an NFS server has lent out to the machine that
     * wrote them, up to 180 seconds; capture --create finishes a create that
     * failed partway, and makes files a Linux client refuses in a sticky
     * directory. */
    rs_jobj_bool(&doc, "protect_waits", true);
    /* A job can be a diff, with from, to, packages and output; a restore
     * job's packages, whose result says what became of each. */
    rs_jobj_bool(&doc, "diff_job", true);
    rs_jobj_bool(&doc, "restore_packages_report", true);
    /* The managers whose packages restore --packages installs again; any
     * other's are inventory, put back by hand (the build sheet's commands). */
    list = rs_jobj_add(&doc, "restore_package_managers");
    rs_jval_set_array(list);
    keys = rs_reinstall_managers(&nkeys);
    for (i = 0; i < nkeys; i++)
    {
        rs_jval_set_string(rs_jarr_add(list), keys[i]);
    }
    rs_jobj_bool(&doc, "create_resumes", true);
    /* restore's --include goes through the snapshot's own symlinks, and its
     * result names what it went through, and each include that matched
     * nothing -- which leaves the restore incomplete. */
    rs_jobj_bool(&doc, "restore_resolves_links", true);
    rs_jobj_bool(&doc, "restore_unmatched", true);
    /* A restore asks the hook of each dump directory it put back to put right
     * what pausing it left; the result's restore.hooks says how each went. */
    rs_jobj_bool(&doc, "restore_hooks", true);
    /* Every walk records a network filesystem's or an automount's mount
     * point and goes no further into it, unless --include-mount names it;
     * the result's skipped_network_mounts says which. */
    rs_jobj_bool(&doc, "skips_network_mounts", true);
    /* And every walk records a restate repository's directory and goes no
     * further into it, unless --include-repository names it; the result's
     * skipped_repositories says which. */
    rs_jobj_bool(&doc, "skips_repositories", true);
    /* A repository behind restate-proxy, https://HOST[:PORT]/v1/CLIENT, for
     * what reads one: snapshots, list, diff, status, du, check, copy out of
     * it and restore. */
    rs_jobj_bool(&doc, "remote_repository", true);
    /* And capture into one, and copy into one: as --append-only does, with
     * the proxy's append lock. */
    rs_jobj_bool(&doc, "remote_capture", true);
    list = rs_jobj_add(&doc, "programs");
    rs_jval_set_object(list);
    for (i = 0; i < sizeof(programs) / sizeof(programs[0]); i++)
    {
        rs_jobj_bool(list, rs_program_name(programs[i]), rs_program_path(programs[i]) != NULL);
    }
    rs_buf_init(&text);
    if (o->json)
    {
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addc(&text, '\n');
    } else
    {
        rs_buf_addf(&text, "restate %s (job schema %d, result schema %d)\n", RESTATE_VERSION,
                    RS_JOB_SCHEMA, RS_RESULT_SCHEMA);
        rs_buf_addstr(&text, "hooks:");
        for (i = 0; i < nhooks; i++)
        {
            rs_buf_addf(&text, " %s", hooks[i]);
        }
        rs_buf_addstr(&text, nhooks ? "\n" : " none\n");
        rs_buf_addstr(&text, "programs:");
        for (i = 0; i < sizeof(programs) / sizeof(programs[0]); i++)
        {
            rs_buf_addf(&text, " %s%s", rs_program_name(programs[i]),
                        rs_program_path(programs[i]) ? "" : " (not installed)");
        }
        rs_buf_addc(&text, '\n');
    }
    for (i = 0; i < nhooks; i++)
    {
        free(hooks[i]);
    }
    free(hooks);
    rs_jval_free(&doc);
    if (!output_open(o, &out))
    {
        rs_buf_free(&text);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = fwrite(text.data, 1, text.len, out.fp) == text.len;
    rs_buf_free(&text);
    return output_close(&out, ok) ? RESTATE_EXIT_OK : RESTATE_EXIT_TROUBLE;
}

OUTPUT_HELD_END

/* ------------------------------------------------------------------------- */
/* Comparing                                                                 */
/* ------------------------------------------------------------------------- */

static void diff_summary(const struct rs_options *o, const struct rs_diff_stats *d)
{
    if (o->quiet)
    {
        return;
    }
    (void)fflush(stdout);
    if (o->packages && o->command == CMD_DIFF)
    {
        (void)fprintf(stderr, "restate: %zu packages changed, accounting for %zu files; "
                      "otherwise ", d->packages, d->explained);
    } else
    {
        (void)fprintf(stderr, "restate: ");
    }
    (void)fprintf(stderr, "%zu added, %zu deleted, %zu modified\n", d->added, d->deleted,
                  d->modified);
}

/* How many changes of each kind -- added, deleted, modified -- a result
 * names, of all a diff, verify or status finds. */
#define RESULT_CHANGES 1000

static char *pinned(const char *path);

/*
 * The snapshot before the one `to` (REPO::NAME) names, as REPO::NAME: what a
 * diff job with no `from` compares it with. NULL, having said why, where there
 * is none.
 */
static char *snapshot_before(const char *to)
{
    struct rs_repo *r;
    struct rs_buf   err;
    char           *dir;
    char           *name;
    char          **names;
    char           *out = NULL;
    size_t          n = 0;
    bool            busy;

    if (!rs_repo_ref(to, &dir, &name) || !name)
    {
        rs_error("diff: %s: a diff with no `from` compares a repository's snapshot with the "
                 "one before it, and this is not a repository's snapshot", to);
        free(dir);
        free(name);
        return NULL;
    }
    rs_buf_init(&err);
    r = rs_repo_open(dir, RS_REPO_LOOK, &busy, &err);
    if (!r)
    {
        rs_error("%s", err.data);
    } else
    {
        size_t i;

        names = rs_repo_snapshots(r, &n);
        for (i = 1; i < n && !out; i++)
        {
            if (strcmp(names[i], name) == 0)
            {
                out = rs_xasprintf("%s" RS_REPO_SEP "%s", dir, names[i - 1]);
            }
        }
        if (!out)
        {
            rs_error("diff: %s: there is no snapshot before %s to compare it with", dir, name);
        }
        rs_repo_free_names(names, n);
        rs_repo_close(r);
    }
    rs_buf_free(&err);
    free(dir);
    free(name);
    return out;
}

static int write_diff(const struct rs_options *o, const struct rs_index *a,
                      const struct rs_index *b, struct rs_diff_stats *d)
{
    struct output   out;
    struct rs_jval  changes;
    struct rs_jval  packages;
    struct rs_jval  listed;
    struct rs_jval  first;
    struct rs_jval *res;
    bool            by_package = o->packages && o->command == CMD_DIFF;
    bool            truncated;
    bool            ok;

    if (!output_open(o, &out))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    memset(&changes, 0, sizeof(changes));
    memset(&packages, 0, sizeof(packages));
    memset(&listed, 0, sizeof(listed));
    if (o->json)
    {
        rs_diff_json(&changes, &packages);
    }
    if (by_package)
    {
        rs_diff_collect_packages(&listed);
    }
    (void)rs_diff_collect(&first, RESULT_CHANGES);
    ok = by_package ? rs_diff_write_packages(a, b, out.fp, d) : rs_diff_write(a, b, out.fp, d);
    truncated = rs_diff_collect(NULL, 0);
    rs_diff_collect_packages(NULL);
    if (o->json)
    {
        struct rs_jval doc;
        struct rs_buf  text;

        rs_diff_json(NULL, NULL);
        memset(&doc, 0, sizeof(doc));
        rs_jval_set_object(&doc);
        rs_jobj_u64(&doc, "added", d->added);
        rs_jobj_u64(&doc, "deleted", d->deleted);
        rs_jobj_u64(&doc, "modified", d->modified);
        if (by_package)
        {
            rs_jobj_u64(&doc, "packages_changed", d->packages);
            rs_jobj_u64(&doc, "explained", d->explained);
            *rs_jobj_add(&doc, "packages") = packages;
            memset(&packages, 0, sizeof(packages));
        }
        *rs_jobj_add(&doc, "changes") = changes;
        memset(&changes, 0, sizeof(changes));
        rs_buf_init(&text);
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addc(&text, '\n');
        ok = ok && fwrite(text.data, 1, text.len, out.fp) == text.len;
        rs_buf_free(&text);
        rs_jval_free(&doc);
    }
    rs_jval_free(&changes);
    rs_jval_free(&packages);
    if (!ok)
    {
        rs_error("%s: %s", out.tmp ? out.tmp : "standard output", strerror(errno));
    }
    if (!output_close(&out, ok))
    {
        rs_jval_free(&first);
        rs_jval_free(&listed);
        return RESTATE_EXIT_TROUBLE;
    }
    res = rs_jobj_add(rs_result(), "diff");
    rs_jval_set_object(res);
    rs_jobj_u64(res, "added", d->added);
    rs_jobj_u64(res, "deleted", d->deleted);
    rs_jobj_u64(res, "modified", d->modified);
    if (by_package)
    {
        rs_jobj_u64(res, "packages_changed", d->packages);
        rs_jobj_u64(res, "explained", d->explained);
    }
    *rs_jobj_add(res, "changes") = first;
    rs_jobj_bool(res, "truncated", truncated);
    if (by_package)
    {
        /* The first of them, as the changes are: -o has them all. */
        bool more = listed.n > RESULT_CHANGES;

        while (listed.n > RESULT_CHANGES)
        {
            rs_jval_free(&listed.items[--listed.n]);
        }
        *rs_jobj_add(res, "packages") = listed;
        memset(&listed, 0, sizeof(listed));
        rs_jobj_bool(res, "packages_truncated", more);
    }
    if (o->output && strcmp(o->output, "-") != 0)
    {
        rs_jobj_str(res, "output", o->output);
    }
    rs_jval_free(&listed);
    diff_summary(o, d);
    return (d->added || d->deleted || d->modified || d->packages) ? RESTATE_EXIT_DIFFERENT
                                                   : RESTATE_EXIT_OK;
}

int rs_cmd_diff(const struct rs_options *o)
{
    struct rs_index      a;
    struct rs_index      b;
    struct rs_diff_stats d;
    struct rs_buf        err;
    struct trust         ta;
    struct trust         tb;
    char                *from;
    char                *to;
    int                  status;

    if (o->args[0] && strcmp(o->args[0], "-") == 0 && strcmp(o->args[1], "-") == 0)
    {
        rs_error("diff: only one of the two can be standard input");
        return RESTATE_EXIT_TROUBLE;
    }
    /* Each pinned, so the result names what was read; a job with no `from`
     * compares `to` with the snapshot before it. */
    to = pinned(o->args[1]);
    from = o->args[0] ? pinned(o->args[0]) : snapshot_before(to);
    if (!from)
    {
        free(to);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_jobj_str(rs_result(), "from", from);
    rs_jobj_str(rs_result(), "to", to);
    status = trust_check(o, from, o->ntrusted > 0, &ta);
    if (status == RESTATE_EXIT_OK)
    {
        status = trust_check(o, to, o->ntrusted > 0, &tb);
    }
    if (status != RESTATE_EXIT_OK)
    {
        free(from);
        free(to);
        return status;
    }
    rs_index_init(&a);
    rs_index_init(&b);
    rs_buf_init(&err);
    if (!rs_index_load(&a, from, &err) || !rs_index_load(&b, to, &err))
    {
        rs_error("%s", err.data);
        status = RESTATE_EXIT_TROUBLE;
    } else
    {
        status = trust_matches(o, from, &ta, &a);
        if (status == RESTATE_EXIT_OK)
        {
            status = trust_matches(o, to, &tb, &b);
        }
        if (status == RESTATE_EXIT_OK)
        {
            status = write_diff(o, &a, &b, &d);
        }
    }
    rs_buf_free(&err);
    rs_index_free(&a);
    rs_index_free(&b);
    free(from);
    free(to);
    return status;
}

/* `path` as what it names now: a repository's newest snapshot as REPO::NAME,
 * so that what is read and what the result names are the same snapshot,
 * however many are added meanwhile. Anything else as it is, and so is a
 * reference that does not resolve, for what reads it to say why. */
static char *pinned(const char *path)
{
    struct rs_repo *r;
    struct rs_buf   err;
    char           *dir;
    char           *name;
    char           *found = NULL;
    char           *out;
    bool            busy;

    if (!rs_repo_ref(path, &dir, &name))
    {
        return rs_xstrdup(path);
    }
    rs_buf_init(&err);
    r = rs_repo_open(dir, RS_REPO_LOOK, &busy, &err);
    if (r)
    {
        found = rs_repo_resolve(r, name, &err);
        rs_repo_close(r);
    }
    out = found ? rs_xasprintf("%s::%s", dir, found) : rs_xstrdup(path);
    free(found);
    free(dir);
    free(name);
    rs_buf_free(&err);
    return out;
}

/* Names what was read in the result: a snapshot, or an image or index. */
static void result_source(const char *ref)
{
    char *dir;
    char *name;

    if (rs_repo_ref(ref, &dir, &name))
    {
        rs_jobj_str(rs_result(), "snapshot", ref);
        free(dir);
        free(name);
    } else
    {
        rs_jobj_str(rs_result(), "image", ref);
    }
}

/*
 * The index of the image or snapshot `path` names, pinned (see pinned) and
 * named in the result, and checked against --trusted-key if any is given:
 * RESTATE_EXIT_OK with it in `ix`, which the caller frees, or what went wrong,
 * said, with nothing to free.
 */
static int load_trusted(const struct rs_options *o, const char *path, struct rs_index *ix)
{
    struct rs_buf err;
    struct trust  tr;
    char         *ref = pinned(path);
    int           status;

    rs_index_init(ix);
    result_source(ref);
    status = trust_check(o, ref, o->ntrusted > 0, &tr);
    if (status == RESTATE_EXIT_OK)
    {
        rs_buf_init(&err);
        if (!rs_index_load(ix, ref, &err))
        {
            rs_error("%s", err.data);
            status = RESTATE_EXIT_TROUBLE;
        } else
        {
            status = trust_matches(o, ref, &tr, ix);
        }
        rs_buf_free(&err);
    }
    if (status != RESTATE_EXIT_OK)
    {
        rs_index_free(ix);
    }
    free(ref);
    return status;
}

/* Whether the object `obj` has `key` true. */
static bool true_in(const struct rs_jval *obj, const char *key)
{
    const struct rs_jval *v = rs_jobject_get(obj, key);

    return v && v->type == RS_JBOOL && v->b;
}

/*
 * verify and status: an image or snapshot compared against the tree as it is
 * now. `incremental` is status's walk: a file whose size, times and inode are
 * what the capture recorded is taken to be unchanged and not read, so it
 * takes as long as reading what did change.
 */
static int compare_live(const struct rs_options *o, bool incremental)
{
    struct rs_index      recorded;
    struct rs_index      live;
    struct rs_scan_stats st;
    struct rs_diff_stats d;
    struct sink          sink;
    struct rs_options    by;
    const char          *root;
    int                  status = load_trusted(o, o->args[0], &recorded);

    if (status != RESTATE_EXIT_OK)
    {
        return status;
    }
    /* Classified by the rules the capture was, unless given others:
     * otherwise everything they left out would be "added". --all,
     * --one-file-system and --rules-only add to what it recorded. */
    by = *o;
    if (recorded.classification.type == RS_JOBJECT && !o->nrules_files &&
        !o->no_default_rules && !o->os)
    {
        const struct rs_jval *cl = &recorded.classification;

        by.classified = cl;
        by.all = o->all || true_in(cl, "all");
        by.one_fs = o->one_fs || true_in(cl, "one_file_system");
        by.rules_only = o->rules_only || true_in(cl, "rules_only");
        o = &by;
    }
    rs_jobj_bool(rs_result(), "capture_rules", o->classified != NULL);
    /* The root the index was taken from, unless told otherwise: verifying an
     * index of /mnt/old against / would report every file as changed. */
    root = o->root ? o->root : (recorded.root ? recorded.root : "/");
    memset(&sink, 0, sizeof(sink));
    sink.prev = &recorded;
    if (!run_scan(o, root, recorded.hashed && !o->no_hash, incremental ? &sink : NULL, &live,
                  &st, &recorded.packages))
    {
        rs_index_free(&live);
        rs_index_free(&recorded);
        return RESTATE_EXIT_TROUBLE;
    }
    status = write_diff(o, &recorded, &live, &d);
    if (status == RESTATE_EXIT_OK && st.unreadable > 0)
    {
        status = RESTATE_EXIT_INCOMPLETE;
    }
    rs_index_free(&live);
    rs_index_free(&recorded);
    return status;
}

int rs_cmd_verify(const struct rs_options *o)
{
    return compare_live(o, false);
}

/* What has changed since a capture, quickly: the walk verify makes, but
 * incremental (see compare_live). */
int rs_cmd_status(const struct rs_options *o)
{
    return compare_live(o, true);
}

/* How many of a directory's names a list's result gives; its output gives
 * them all. */
#define LIST_RESULT_MAX 5000

/* `value` as the index writes a name: as it is, if it is UTF-8; otherwise
 * made so, and exactly as it is, base64, in KEY_base64. */
static void json_bytes(struct rs_jval *obj, const char *key, const char *value)
{
    size_t len = strlen(value);

    if (rs_utf8_valid(value, len))
    {
        rs_jobj_str(obj, key, value);
    } else
    {
        char         *lossy = rs_utf8_lossy(value, len);
        char         *key64 = rs_xasprintf("%s_base64", key);
        struct rs_buf b64;

        rs_buf_init(&b64);
        rs_base64_encode(&b64, value, len);
        rs_jobj_str(obj, key, lossy);
        rs_jobj_str(obj, key64, b64.data);
        rs_buf_free(&b64);
        free(key64);
        free(lossy);
    }
}

/* A directory's names into `doc`, at most `max` of them, as list's output and
 * result give them. */
static void list_json(struct rs_jval *doc, const char *dir, const struct rs_child *kids, size_t n,
                      size_t max)
{
    struct rs_jval *list;
    size_t          i;

    memset(doc, 0, sizeof(*doc));
    rs_jval_set_object(doc);
    json_bytes(doc, "path", dir);
    list = rs_jobj_add(doc, "entries");
    rs_jval_set_array(list);
    for (i = 0; i < n && i < max; i++)
    {
        const struct rs_entry *e = kids[i].entry;
        struct rs_jval        *j = rs_jarr_add(list);
        char                   t = 'd';

        if (e)
        {
            t = e->type;
        }
        rs_jval_set_object(j);
        json_bytes(j, "name", kids[i].name);
        rs_jobj_str(j, "type", t == 'f' ? "file" : t == 'd' ? "dir" : t == 'l' ? "link" : "other");
        if (e)
        {
            char mode[8];
            char when[RS_TIME_STR_MAX];

            (void)snprintf(mode, sizeof(mode), "%04o", (unsigned)e->mode);
            rs_time_format(&e->mtime, when);
            rs_jobj_u64(j, "size", e->size);
            rs_jobj_str(j, "mode", mode);
            rs_jobj_str(j, "mtime", when);
            rs_jobj_str(j, "user", e->user);
            rs_jobj_str(j, "group", e->group);
            if (e->target)
            {
                json_bytes(j, "target", e->target);
            }
        }
    }
    rs_jobj_bool(doc, "truncated", n > max);
}

/* A directory's names as lines, much as ls -l writes them. */
static void list_text(struct rs_buf *text, const struct rs_child *kids, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        const struct rs_entry *e = kids[i].entry;

        if (e)
        {
            char when[RS_TIME_STR_MAX];
            char uid[24];
            char gid[24];

            rs_time_format(&e->mtime, when);
            (void)snprintf(uid, sizeof(uid), "%" PRIu64, e->uid); /* Flawfinder: ignore */
            (void)snprintf(gid, sizeof(gid), "%" PRIu64, e->gid); /* Flawfinder: ignore */
            rs_buf_addf(text, "%c %04o %-8s %-8s %12" PRIu64 " %s  ", e->type, (unsigned)e->mode,
                        e->user ? e->user : uid, e->group ? e->group : gid, e->size, when);
        } else
        {
            /* Paths beneath it, but no entry of its own: rules left it out. */
            rs_buf_addf(text, "d %4s %-8s %-8s %12s %s  ", "-", "-", "-", "-", "-");
        }
        rs_escape(text, kids[i].name);
        if (e && e->target)
        {
            rs_buf_addstr(text, " -> ");
            rs_escape(text, e->target);
        }
        rs_buf_addc(text, '\n');
    }
}

/* What is in one directory of an image or snapshot, from its index alone:
 * no pack, and no content, is read. */
int rs_cmd_list(const struct rs_options *o)
{
    const struct rs_entry *self;
    struct rs_child       *kids = NULL;
    struct rs_index        ix;
    struct rs_jval         doc;
    struct rs_buf          text;
    struct output          out;
    char                  *dir = rs_xstrdup(o->nargs > 1 ? o->args[1] : "/");
    size_t                 len = strlen(dir);
    size_t                 n = 0;
    int                    status;

    while (len > 1 && dir[len - 1] == '/')
    {
        dir[--len] = '\0';
    }
    if (!rs_path_is_clean(dir))
    {
        rs_error("list: %s is not an absolute path with no \".\" or \"..\" in it", dir);
        free(dir);
        return RESTATE_EXIT_TROUBLE;
    }
    status = load_trusted(o, o->args[0], &ix);
    if (status != RESTATE_EXIT_OK)
    {
        free(dir);
        return status;
    }
    self = rs_index_find(&ix, dir);
    kids = rs_index_children(&ix, dir, &n);
    if (self && self->type != 'd')
    {
        rs_error("list: %s is a %s in %s, not a directory", dir, rs_type_name(self->type),
                 o->args[0]);
        status = RESTATE_EXIT_TROUBLE;
    } else if (!self && n == 0 && strcmp(dir, "/") != 0)
    {
        rs_error("list: %s has no %s", o->args[0], dir);
        status = RESTATE_EXIT_TROUBLE;
    }
    if (status == RESTATE_EXIT_OK)
    {
        bool ok;

        list_json(&doc, dir, kids, n, LIST_RESULT_MAX);
        *rs_jobj_add(rs_result(), "list") = doc;
        rs_buf_init(&text);
        if (o->json)
        {
            list_json(&doc, dir, kids, n, SIZE_MAX);
            rs_json_write(&text, &doc, 2, 0);
            rs_buf_addc(&text, '\n');
            rs_jval_free(&doc);
        } else
        {
            list_text(&text, kids, n);
        }
        ok = output_open(o, &out);
        if (ok)
        {
            ok = text.len == 0 || fwrite(text.data, 1, text.len, out.fp) == text.len;
            if (!ok)
            {
                rs_error("%s: %s", out.tmp ? out.tmp : "standard output", strerror(errno));
            }
            ok = output_close(&out, ok);
        }
        rs_buf_free(&text);
        status = ok ? RESTATE_EXIT_OK : RESTATE_EXIT_TROUBLE;
    }
    rs_index_children_free(kids, n);
    rs_index_free(&ix);
    free(dir);
    return status;
}

int rs_cmd_export(const struct rs_options *o)
{
    struct rs_index        ix;
    struct rs_image_writer iw;
    struct rs_buf          err;
    struct trust           tr;
    size_t                 k;
    int                    status;
    bool                   ok;

    if (!o->output || strcmp(o->output, "-") == 0)
    {
        rs_error("export writes an image to a file: give one with -o FILE.tar");
        return RESTATE_EXIT_TROUBLE;
    }
    if (!recipients_usable(o) || !image_keys_usable(o) || !signing_keys_usable(o))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    for (k = 0; k < o->nrecipients; k++)
    {
        int fd = open(o->recipients[k], O_RDONLY | O_CLOEXEC);

        if (fd < 0)
        {
            rs_error("--encrypt-to %s: %s", o->recipients[k], strerror(errno));
            return RESTATE_EXIT_TROUBLE;
        }
        (void)close(fd);
    }
    status = trust_check(o, o->args[0], o->ntrusted > 0, &tr);
    if (status != RESTATE_EXIT_OK)
    {
        return status;
    }
    rs_index_init(&ix);
    rs_buf_init(&err);
    ok = rs_index_load(&ix, o->args[0], &err);
    if (!ok)
    {
        rs_error("%s", err.data);
        status = RESTATE_EXIT_TROUBLE;
    } else
    {
        status = trust_matches(o, o->args[0], &tr, &ix);
    }
    if (status == RESTATE_EXIT_OK)
    {
        rs_buf_reset(&err);
        ok = rs_image_begin(&iw, o->output, &err);
        if (ok)
        {
            iw.recipients = o->recipients;
            iw.nrecipients = o->nrecipients;
            signing_keys(o, &iw.sign_with, &iw.sign_pq);
            ok = rs_image_export(o->args[0], &ix, &iw, &err);
        }
        if (!ok)
        {
            rs_error("%s", err.data);
            status = RESTATE_EXIT_TROUBLE;
        } else if (o->sign_with && !o->quiet)
        {
            say_signer("signed by", &iw.signer);
            if (iw.sign_pq)
            {
                say_signer("and by", &iw.signer_pq);
            }
        }
    }
    rs_buf_free(&err);
    rs_index_free(&ix);
    return status;
}

/*
 * The baseline cache restore --packages installs from: the one given, or the
 * default, if it is there -- and only if it is root's and no one else can
 * write it, since what is in it is installed as root.
 */
static const char *baseline_cache(const struct rs_options *o)
{
    const char *cache = o->cache ? o->cache : rs_baseline_default_cache();
    struct stat st;

    if (stat(cache, &st) != 0 || !S_ISDIR(st.st_mode))
    {
        if (o->cache)
        {
            rs_warn("--cache %s: not a directory; the packages are fetched instead", cache);
        }
        return NULL;
    }
    if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0)
    {
        rs_warn("%s: not root's alone, so nothing is installed from it; the packages are "
                "fetched instead", cache);
        return NULL;
    }
    return cache;
}

/* The member `key` of the object `obj`, an array or an object, made if it is
 * not there. Good until the next member is added to `obj`. */
static struct rs_jval *member_of(struct rs_jval *obj, const char *key, bool array)
{
    struct rs_jval *v;
    size_t          i;

    for (i = 0; i < obj->n; i++)
    {
        if (strcmp(obj->keys[i], key) == 0)
        {
            return &obj->items[i];
        }
    }
    v = rs_jobj_add(obj, key);
    if (array)
    {
        rs_jval_set_array(v);
    } else
    {
        rs_jval_set_object(v);
    }
    return v;
}

/* Runs the package script `script`, from a file only root can reach, with
 * what it reports (reinstall.c's note) into `report`. */
static int run_script(const char *script, struct rs_buf *report)
{
    char          dir[] = "/tmp/restate.XXXXXX";
    char         *path;
    char         *said;
    struct rs_buf err;
    int           fd;
    int           code = -1;
    bool          ok;

    if (!mkdtemp(dir))
    {
        rs_error("%s: %s", dir, strerror(errno));
        return RESTATE_EXIT_TROUBLE;
    }
    path = rs_xasprintf("%s/packages.sh", dir);
    said = rs_xasprintf("%s/report", dir);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0700);
    ok = fd >= 0 && write(fd, script, strlen(script)) == (ssize_t)strlen(script);
    ok = fd >= 0 && close(fd) == 0 && ok;
    rs_buf_init(&err);
    if (ok)
    {
        char  a0[] = "sh";
        char *argv[4];

        argv[0] = a0;
        argv[1] = path;
        argv[2] = said;
        argv[3] = NULL;
        ok = rs_run(RS_PROG_SH, argv, NULL, NULL, &code, &err);
        if (!ok)
        {
            rs_error("the package script could not be run: %s", err.data);
        }
    } else
    {
        rs_error("%s: %s", path, strerror(errno));
    }
    if (ok)
    {
        rs_buf_reset(&err);
        if (!rs_read_beneath(dir, "/report", RS_REINSTALL_REPORT_MAX, report))
        {
            rs_buf_free(report);
            rs_buf_init(report);
        }
    }
    (void)unlink(said);
    (void)unlink(path);
    (void)rmdir(dir);
    free(said);
    free(path);
    rs_buf_free(&err);
    if (!ok)
    {
        return RESTATE_EXIT_TROUBLE;
    }
    if (code != 0)
    {
        rs_warn("the package script ended with status %d; restoring the files anyway", code);
        return RESTATE_EXIT_INCOMPLETE;
    }
    return RESTATE_EXIT_OK;
}

/*
 * restore --packages --offline: what there is to install from, said, or why
 * there is nothing -- the baseline cache is everything apt will be given.
 */
static bool offline_ready(const struct rs_options *o, const struct rs_index *ix,
                          const char *cache)
{
    struct rs_baseline_stats st;
    struct rs_buf            list;

    if (!cache)
    {
        rs_error("--offline installs from the baseline cache, and there is none at %s: run "
                 "restate baseline fetch on the image while there is a network",
                 o->cache ? o->cache : rs_baseline_default_cache());
        return false;
    }
    rs_buf_init(&list);
    rs_baseline_list(&ix->packages, cache, &list, &st);
    rs_buf_free(&list);
    if (!o->quiet)
    {
        (void)fprintf(stderr, "restate: offline: %zu of the image's %zu packages from "
                      "repositories are in %s; the %zu installed from .deb files come from the "
                      "image where it keeps them%s\n", st.cached, st.wanted, cache, st.local,
                      st.cached < st.wanted ? "; apt cannot install the rest, or what needs them"
                                            : "");
    }
    return true;
}

/*
 * restore --packages, before the files: the kit -- /etc/apt and the kept
 * packages -- then the script that installs the packages (reinstall.h).
 * Dry, the script is written out instead, for reading.
 */
static int restore_packages(const struct rs_options *o, const struct rs_index *ix,
                            struct rs_restore_opts *ro)
{
    struct rs_reinstall_opts io;
    struct rs_restore_stats  st;
    struct rs_buf            script;
    struct rs_buf            report;
    struct rs_buf            err;
    struct rs_jval          *pk;
    char                    *snapshot;
    int                      status;

    if (ix->packages.type != RS_JOBJECT)
    {
        rs_error("%s has no package inventory: it was made by a restate older than 1.1",
                 o->args[0]);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!o->dry_run && strcmp(ro->root, "/") != 0)
    {
        rs_error("--packages installs onto the running system, and --root is %s: restore the "
                 "packages there from a shell inside it (chroot), or leave --packages out",
                 ro->root);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!o->dry_run && geteuid() != 0)
    {
        rs_error("--packages installs packages, which needs root");
        return RESTATE_EXIT_TROUBLE;
    }
    snapshot = o->exact_versions ? rs_repo_snapshot_name(ix->created) : NULL;
    memset(&io, 0, sizeof(io));
    io.snapshot = snapshot;
    io.cache = baseline_cache(o);
    io.offline = o->offline;
    if (o->offline && !offline_ready(o, ix, io.cache))
    {
        free(snapshot);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&script);
    rs_reinstall_script(&ix->packages, &io, &script);
    free(snapshot);
    pk = rs_jobj_add(rs_result(), "packages");
    rs_jval_set_object(pk);
    rs_reinstall_others(&ix->packages, pk);
    if (o->dry_run)
    {
        /* What would be run, to read: on standard output, or -o; and in
         * the result, for a program. */
        rs_jobj_str(pk, "script", script.data ? script.data : "");
        return emit(o, &script);
    }
    rs_buf_init(&err);
    ro->kit = true;
    ro->dry_run = false;
    if (!rs_restore(o->args[0], ix, ro, &st, &err))
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        rs_buf_free(&script);
        return RESTATE_EXIT_TROUBLE;
    }
    ro->kit = false;
    rs_buf_free(&err);
    if (!o->quiet)
    {
        (void)fprintf(stderr, "restate: put back the image's apt configuration and kept "
                      "packages (%" PRIu64 " files); now its packages\n", st.files);
    }
    rs_buf_init(&report);
    status = run_script(script.data ? script.data : "", &report);
    /* The result's "packages" again: rs_restore may have added members to
     * the result since. */
    pk = member_of(rs_result(), "packages", false);
    rs_jobj_bool(pk, "script_ran", status != RESTATE_EXIT_TROUBLE);
    rs_reinstall_report(report.data ? report.data : "", pk);
    rs_buf_free(&report);
    rs_buf_free(&script);
    return status;
}

/*
 * Whether to leave the image's /etc/fstab and /etc/crypttab out, and keep
 * the root's own: when the image's name disks this machine does not have,
 * and the root has its own to keep (see fstab.h). Says which, either way.
 */
static bool keep_own_fstab(const struct rs_options *o, const struct rs_index *ix,
                           const char *root)
{
    static const char *const files[] = { "etc/fstab", "etc/crypttab" };
    struct rs_buf            why;
    bool                     own = false;
    bool                     keep = false;
    size_t                   i;

    if (ix->machine.type != RS_JOBJECT)
    {
        return false;
    }
    rs_buf_init(&why);
    if (!rs_fstab_foreign(&ix->machine, "/dev", &why))
    {
        rs_buf_free(&why);
        return false;
    }
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
    {
        char       *p = rs_xasprintf("%s/%s", strcmp(root, "/") == 0 ? "" : root, files[i]);
        struct stat st;

        own = own || lstat(p, &st) == 0;
        free(p);
    }
    if (o->image_fstab)
    {
        rs_warn("the image's /etc/fstab and /etc/crypttab name disks this machine does not "
                "have: %s; put back all the same, as --image-fstab says: correct them before "
                "it next boots", why.data);
    } else if (own)
    {
        keep = true;
        if (!o->quiet)
        {
            (void)fprintf(stderr, "restate: %s %s's own /etc/fstab and /etc/crypttab, not the "
                          "image's, which name disks this machine does not have: %s "
                          "(--image-fstab puts the image's back all the same)\n",
                          o->dry_run ? "would keep" : "keeping", root, why.data);
        }
    }
    rs_buf_free(&why);
    return keep;
}

/*
 * restore --as: which of the image's entries are its identity, by what the
 * index records and by the rules for the system it was taken from, so an
 * image from before the class is read as the class would have it. NULL,
 * with the error said, if the rules cannot be read.
 */
static bool *identity_of(const struct rs_options *o, const struct rs_index *ix)
{
    struct rs_options with = *o;
    struct rs_rules   rules;
    const char       *os_used;
    bool             *leave;

    if (!with.os && ix->os && rs_rules_known_os(ix->os))
    {
        with.os = ix->os;
    }
    if (!load_rules(&with, &rules, &os_used))
    {
        return NULL;
    }
    leave = rs_xcalloc(ix->count + 1, sizeof(*leave));
    (void)rs_identity_mark(ix, &rules, leave);
    rs_rules_free(&rules);
    return leave;
}

/* The host name the image's machine had, which its /etc/hosts gives: as
 * its description records it, or, for a capture of the running system, as
 * the capture found it. NULL for a tree captured from elsewhere. */
static const char *image_host(const struct rs_index *ix)
{
    const char *name = rs_jobject_str(rs_jobject_get(&ix->machine, "system"), "hostname");

    if (!name && ix->root && strcmp(ix->root, "/") == 0)
    {
        name = ix->host;
    }
    return name;
}

/* What restore --as did, after the files. Exit status as restore's. */
/*
 * The PostgreSQL clusters the image keeps: each data directory, by the
 * global/pg_control in it, that a restore would put back. A cluster's
 * system identifier is in that file, set by initdb and by nothing after:
 * every copy restored from the image has the original's, and replication
 * takes two clusters with one identifier for one -- a standby of the other,
 * or the same primary twice. restate cannot give a copy its own; it says so.
 */
static char **pg_clusters(const struct rs_index *ix, size_t *n)
{
    static const char tail[] = "/global/pg_control";
    char            **dirs = NULL;
    size_t            i;

    *n = 0;
    for (i = 0; i < ix->count; i++)
    {
        const struct rs_entry *e = &ix->entries[i];
        size_t                 len = e->path ? strlen(e->path) : 0;

        if (e->type == 'f' && (e->cls == RS_CLASS_STATE || e->cls == RS_CLASS_IDENTITY) &&
            len > sizeof(tail) - 1 && strcmp(e->path + len - (sizeof(tail) - 1), tail) == 0)
        {
            dirs = rs_xreallocarray(dirs, *n + 1, sizeof(*dirs));
            dirs[(*n)++] = rs_xstrndup(e->path, len - (sizeof(tail) - 1));
        }
    }
    return dirs;
}

/* Says, for a copy made with --as, that each cluster is the original's. */
static void pg_same_cluster(const struct rs_options *o, const struct rs_index *ix)
{
    size_t n;
    char **dirs = pg_clusters(ix, &n);
    size_t i;

    for (i = 0; i < n; i++)
    {
        struct rs_buf b;

        rs_buf_init(&b);
        rs_escape(&b, dirs[i]);
        if (!o->quiet)
        {
            (void)fprintf(stderr, "restate: as %s: the PostgreSQL cluster in %s keeps the "
                          "image's system identifier, which only initdb sets: to replication "
                          "it is the original's cluster. A copy that is to replicate is made a "
                          "standby with pg_basebackup from its primary, not restored from an "
                          "image\n", o->as, b.data ? b.data : "");
        }
        rs_buf_free(&b);
        free(dirs[i]);
    }
    free(dirs);
}

static int renew_identity(const struct rs_options *o, const struct rs_index *ix, const bool *leave,
                          const char *root, uint64_t left)
{
    struct rs_identity_stats is;
    struct rs_buf            err;

    rs_buf_init(&err);
    if (!rs_identity_renew(root, ix, leave, o->as, image_host(ix), o->dry_run, o->verbose, &is,
                           &err))
    {
        rs_error("--as: %s", err.data);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    {
        struct rs_jval *as = rs_jobj_add(rs_result(), "as");

        rs_jval_set_object(as);
        rs_jobj_str(as, "name", o->as);
        rs_jobj_u64(as, "left_out", left);
        rs_jobj_u64(as, "kept", is.kept);
        rs_jobj_u64(as, "made", is.made);
        rs_jobj_u64(as, "removed", is.removed);
        rs_jobj_u64(as, "failed", is.failed);
        rs_jobj_bool(as, "host_keys", is.host_keys);
        rs_jobj_u64(as, "hosts", is.hosts);
    }
    if (!o->quiet)
    {
        (void)fprintf(stderr, "restate: as %s: %s the image's identity (%" PRIu64 " paths); %"
                      PRIu64 " of this machine's own kept, %" PRIu64 " made new%s, %" PRIu64
                      " of the image's own removed for their services to make anew\n",
                      o->as, o->dry_run ? "would leave out" : "left out", left, is.kept, is.made,
                      is.host_keys ? " and new SSH host keys" : "", is.removed);
        (void)fprintf(stderr, "restate: as %s: the host name %s %s%s\n", o->as,
                      o->dry_run ? "would be" : "is now", o->as,
                      is.hosts > 0 ? ", in /etc/hosts too" : "");
        if (!o->dry_run && strcmp(root, "/") == 0)
        {
            (void)fprintf(stderr, "restate: as %s: reboot, for every service to take up the "
                          "new identity\n", o->as);
        }
    }
    pg_same_cluster(o, ix);
    return is.failed > 0 ? RESTATE_EXIT_INCOMPLETE : RESTATE_EXIT_OK;
}

/* restore's --include as the snapshot reaches it: through the symlinks its
 * index holds (rs_restore_follow), and which of them reach nothing at all. */
struct reached {
    const char   **include;   /* the patterns restore is given */
    size_t         n;
    char         **owned;     /* those of them made here */
    size_t         nowned;
    struct rs_jval resolved;  /* [{include, path, through}] */
    struct rs_jval unmatched; /* the includes, as given, that cover nothing */
    size_t         nunmatched;
};

static void reached_add(struct reached *r, char *pattern)
{
    r->owned = rs_xreallocarray(r->owned, r->nowned + 1, sizeof(*r->owned));
    r->owned[r->nowned++] = pattern;
    r->include[r->n++] = pattern;
}

static void reach(const struct rs_options *o, const struct rs_index *ix, struct reached *r)
{
    size_t room = o->nincludes;
    size_t i;

    memset(r, 0, sizeof(*r));
    rs_jval_set_array(&r->resolved);
    rs_jval_set_array(&r->unmatched);
    r->include = rs_xcalloc(room + 1, sizeof(*r->include));
    for (i = 0; i < o->nincludes; i++)
    {
        struct rs_restore_followed f;
        const char                *as = o->includes[i];
        struct rs_buf              b;

        rs_buf_init(&b);
        if (rs_restore_follow(ix, as, &f))
        {
            struct rs_jval *one = rs_jarr_add(&r->resolved);
            struct rs_jval *through;
            size_t          k;

            rs_jval_set_object(one);
            rs_jobj_str(one, "include", as);
            rs_jobj_str(one, "path", f.pattern);
            through = rs_jobj_add(one, "through");
            rs_jval_set_array(through);
            room += f.nthrough;
            r->include = rs_xreallocarray(r->include, room + 1, sizeof(*r->include));
            for (k = 0; k < f.nthrough; k++)
            {
                rs_jval_set_string(rs_jarr_add(through), f.through[k]);
                /* The symlinks too: the path as it was asked for works on the
                 * machine restored onto, as it did on the one captured. */
                reached_add(r, rs_restore_literal(f.through[k]));
            }
            if (!o->quiet)
            {
                rs_escape(&b, as);
                (void)fprintf(stderr, "restate: --include %s goes through %zu symlink%s in the "
                              "snapshot: ", b.data, f.nthrough, f.nthrough == 1 ? "" : "s");
                rs_buf_reset(&b);
                rs_escape(&b, f.pattern);
                (void)fprintf(stderr, "%s\n", b.data);
                rs_buf_reset(&b);
            }
            {
                char *to = f.pattern;

                f.pattern = NULL;
                reached_add(r, to);
                as = to;
            }
            rs_restore_followed_free(&f);
        } else
        {
            r->include[r->n++] = as;
        }
        if (!rs_restore_matches(ix, as))
        {
            rs_jval_set_string(rs_jarr_add(&r->unmatched), o->includes[i]);
            r->nunmatched++;
            rs_escape(&b, o->includes[i]);
            rs_warn("--include %s matches nothing in the snapshot", b.data);
        }
        rs_buf_free(&b);
    }
}

static void reached_free(struct reached *r)
{
    size_t i;

    for (i = 0; i < r->nowned; i++)
    {
        free(r->owned[i]);
    }
    free(r->owned);
    free(r->include);
    rs_jval_free(&r->resolved);
    rs_jval_free(&r->unmatched);
}

/* The hooks of the dump directories a restore put back, asked "restored"
 * (hooks.h), or -- dry -- named as they would be; each in `done`. False if
 * one failed. */
static bool restored_hooks(const struct rs_options *o, const struct rs_jval *markers,
                           const char *root, struct rs_jval *done)
{
    size_t i;
    bool   ok = true;

    rs_jval_set_array(done);
    for (i = 0; i < markers->n; i++)
    {
        const char     *marker = markers->items[i].s;
        struct rs_jval *one = rs_jarr_add(done);
        struct rs_buf   text;
        struct rs_buf   err;
        char           *kind = NULL;
        char           *name = NULL;
        char           *dump = rs_xstrndup(marker, (size_t)(strrchr(marker, '/') - marker));
        char           *at = strcmp(root, "/") == 0 ? rs_xstrdup(dump)
                                                    : rs_xasprintf("%s%s", root, dump);
        char           *hook = NULL;
        const char     *status;
        int             code = -1;

        rs_buf_init(&err);
        rs_jval_set_object(one);
        rs_jobj_str(one, "dump_dir", dump);
        if (o->dry_run)
        {
            /* Nothing is put back to read it from: the index says only
             * that it would be. */
            status = "would_run";
        } else if (!rs_read_beneath(root, marker, RS_HOOKS_MARKER_WORD * 2 + 2, &text) ||
                   !rs_hook_marker_parse(text.data, text.len, &kind, &name))
        {
            rs_buf_free(&text);
            rs_warn("%s%s: not a hook's marker; no hook is asked to put right what it paused",
                    strcmp(root, "/") == 0 ? "" : root, marker);
            status = "unreadable";
        } else
        {
            rs_buf_free(&text);
            rs_jobj_str(one, "kind", kind);
            rs_jobj_str(one, "name", name);
            hook = rs_hook_find(kind);
            if (!hook)
            {
                hook = rs_hook_for_program(kind);
            }
            if (!hook)
            {
                rs_warn("%s %s: there is no %s hook here to put right what pausing it left "
                        "(%s/%s)", kind, name, kind, RS_HOOKS_SITE_DIR, kind);
                status = "no_hook";
            } else if (!rs_hook_restored(hook, kind, name, root, at, &code, &err) ||
                       (code != 0 && code != 2))
            {
                rs_warn("%s restored %s: %s", hook, name,
                        err.len > 0 ? err.data : "it failed");
                status = "failed";
                ok = false;
            } else
            {
                status = code == 0 ? "ran" : "unknown";
            }
        }
        rs_jobj_str(one, "status", status);
        if (!o->quiet && strcmp(status, "ran") == 0)
        {
            (void)fprintf(stderr, "restate: %s %s: its hook put right what pausing it left\n",
                          kind, name);
        }
        free(hook);
        free(kind);
        free(name);
        free(at);
        free(dump);
        rs_buf_free(&err);
    }
    return ok;
}

/* What restore put back, or would, in its result: the counts, and the
 * first paths, which a dry run shows before anything is written. */
static void restore_result(const struct rs_options *o, const struct rs_restore_stats *st,
                           struct rs_jval *plan, struct reached *r, struct rs_jval *hooks,
                           const char *root)
{
    struct rs_jval *res = rs_jobj_add(rs_result(), "restore");

    rs_jval_set_object(res);
    rs_jobj_str(res, "from", o->args[0]);
    rs_jobj_str(res, "root", root);
    rs_jobj_bool(res, "dry_run", o->dry_run);
    /* False for a plan: the files were counted from the index, and none was
     * read to see that it is what the index says. */
    rs_jobj_bool(res, "content_read", !o->plan_only);
    rs_jobj_u64(res, "files", st->files);
    rs_jobj_u64(res, "bytes", st->bytes);
    rs_jobj_u64(res, "directories", st->directories);
    rs_jobj_u64(res, "symlinks", st->symlinks);
    rs_jobj_u64(res, "unchanged", st->unchanged);
    rs_jobj_u64(res, "excluded", st->excluded);
    rs_jobj_u64(res, "identity", st->identity);
    rs_jobj_u64(res, "refused", st->refused);
    rs_jobj_u64(res, "failed", st->failed);
    rs_jobj_u64(res, "missing", st->missing);
    rs_jobj_u64(res, "cloud_only", st->cloud_only);
    rs_jobj_u64(res, "plan_count", st->planned);
    rs_jobj_u64(res, "other_arch", st->other_arch);
    rs_jobj_u64(res, "other_arch_left", st->other_arch_left);
    *rs_jobj_add(res, "plan") = *plan;
    memset(plan, 0, sizeof(*plan));
    *rs_jobj_add(res, "resolved") = r->resolved;
    memset(&r->resolved, 0, sizeof(r->resolved));
    *rs_jobj_add(res, "unmatched") = r->unmatched;
    memset(&r->unmatched, 0, sizeof(r->unmatched));
    *rs_jobj_add(res, "hooks") = *hooks;
    memset(hooks, 0, sizeof(*hooks));
}

/* What restore --keep-network leaves out of the image, so that the machine's
 * own stays: each system's network configuration, as files. On Linux,
 * netplan, NetworkManager's connections, systemd-networkd's, ifupdown's
 * (Debian, Alpine), and /etc/sysconfig's (Red Hat's network-scripts, SUSE's
 * network); on macOS, SystemConfiguration's interfaces and network
 * services. Each is excluded whatever the image's system: a path a system
 * does not have is not in its image. */
static const char *const network_paths[] = {
    "/etc/netplan",
    "/etc/NetworkManager/system-connections",
    "/etc/systemd/network",
    "/etc/network/interfaces",
    "/etc/network/interfaces.d",
    "/etc/sysconfig/network-scripts",
    "/etc/sysconfig/network",
    "/Library/Preferences/SystemConfiguration/preferences.plist",
    "/Library/Preferences/SystemConfiguration/NetworkInterfaces.plist",
};
#define NETWORK_PATHS (sizeof(network_paths) / sizeof(network_paths[0]))

static int restore_cmd(const struct rs_options *o)
{
    struct rs_jval          plan;
    struct rs_index         ix;
    struct rs_restore_opts  ro;
    struct rs_restore_stats st;
    struct rs_buf           err;
    struct trust            tr;
    struct reached          wanted;
    struct rs_jval          markers;
    struct rs_jval          hooks;
    size_t                  unmatched;
    int                     status;
    int                     packages = RESTATE_EXIT_OK;
    int                     renewed = RESTATE_EXIT_OK;
    const char            **excludes = NULL;
    const char             *left_out = "--exclude";
    char                    left_text[256];
    bool                   *leave = NULL;
    bool                    keep_fstab;
    bool                    hooks_failed = false;
    bool                    ok;

    if (o->offline && !o->packages)
    {
        rs_error("--offline is how restore --packages installs them: give --packages too");
        return RESTATE_EXIT_TROUBLE;
    }
    if (o->plan_only && o->check_first)
    {
        rs_error("--plan reads only the index, and --check-first reads the image: give "
                 "--dry-run instead");
        return RESTATE_EXIT_TROUBLE;
    }
    if (o->offline && o->exact_versions)
    {
        rs_error("--offline and --exact-versions: the archive's snapshot is on the network, and "
                 "offline every package is already at the version the baseline fetched");
        return RESTATE_EXIT_TROUBLE;
    }
    /* Before anything is written -- before the index is even read: whose
     * image it is. */
    status = trust_check(o, o->args[0], true, &tr);
    if (status != RESTATE_EXIT_OK)
    {
        return status;
    }
    rs_index_init(&ix);
    rs_buf_init(&err);
    if (!rs_index_load(&ix, o->args[0], &err))
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        rs_index_free(&ix);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_reset(&err);
    status = trust_matches(o, o->args[0], &tr, &ix);
    if (status != RESTATE_EXIT_OK)
    {
        rs_buf_free(&err);
        rs_index_free(&ix);
        return status;
    }
    memset(&ro, 0, sizeof(ro));
    ro.root = o->root ? o->root : "/";
    ro.exclude = o->excludes;
    ro.nexclude = o->nexcludes;
    reach(o, &ix, &wanted);
    ro.include = wanted.include;
    ro.ninclude = wanted.n;
    ro.verbose = o->verbose;
    ro.numeric_owner = o->numeric_owner;
    if (o->as)
    {
        leave = identity_of(o, &ix);
        if (!leave)
        {
            rs_buf_free(&err);
            reached_free(&wanted);
            rs_index_free(&ix);
            return RESTATE_EXIT_TROUBLE;
        }
    }
    ro.leave = leave;
    keep_fstab = keep_own_fstab(o, &ix, ro.root);
    if (o->check_first && !o->dry_run)
    {
        /* Read through once, checking everything and writing nothing, so a
         * damaged image is refused whole rather than put back as far as it
         * is whole. */
        ro.dry_run = true;
        ro.quiet = true;
        ok = rs_restore(o->args[0], &ix, &ro, &st, &err);
        if (ok && st.refused + st.missing > 0)
        {
            rs_buf_addf(&err, "%s: %" PRIu64 " files are not what its index says and %" PRIu64
                        " are missing from it", o->args[0], st.refused, st.missing);
            ok = false;
        }
        if (!ok)
        {
            rs_error("%s; nothing was written (--check-first)", err.data);
            rs_buf_free(&err);
            reached_free(&wanted);
            rs_index_free(&ix);
            free(leave);
            return RESTATE_EXIT_TROUBLE;
        }
        if (!o->quiet)
        {
            (void)fprintf(stderr, "restate: %s checked: every file is what its index says; "
                          "putting it back\n", o->args[0]);
        }
        ro.quiet = false;
    }
    if (o->packages)
    {
        packages = restore_packages(o, &ix, &ro);
        if (packages != RESTATE_EXIT_OK && packages != RESTATE_EXIT_INCOMPLETE)
        {
            rs_buf_free(&err);
            reached_free(&wanted);
            rs_index_free(&ix);
            free(leave);
            return packages;
        }
    }
    ro.dry_run = o->dry_run;
    ro.index_only = o->plan_only;
    ro.kit = false;
    if (o->packages || keep_fstab || o->keep_network)
    {
        size_t n = o->nexcludes;

        excludes = rs_xcalloc(o->nexcludes + 3 + NETWORK_PATHS, sizeof(*excludes));
        if (o->nexcludes > 0)
        {
            memcpy(excludes, o->excludes, o->nexcludes * sizeof(*excludes));
        }
        /* Which packages were installed by hand: the script has just made
         * that what the old machine had, for the packages there are now. */
        if (o->packages)
        {
            excludes[n++] = "/var/lib/apt/extended_states";
            left_out = "--exclude, and apt's record of what was installed by hand, which "
                       "--packages set";
        }
        if (keep_fstab)
        {
            excludes[n++] = "/etc/fstab";
            excludes[n++] = "/etc/crypttab";
            left_out = o->packages ? "--exclude, apt's record of what was installed by hand, "
                                     "which --packages set, and the image's fstab and crypttab"
                                   : "--exclude, and the image's fstab and crypttab";
        }
        if (o->keep_network)
        {
            size_t i;

            for (i = 0; i < NETWORK_PATHS; i++)
            {
                excludes[n++] = network_paths[i];
            }
            (void)snprintf(left_text, sizeof(left_text), "%s%s the image's network configuration, "
                           "which --keep-network keeps the machine's own of",
                           strcmp(left_out, "--exclude") == 0 ? "--exclude, and" : left_out,
                           strcmp(left_out, "--exclude") == 0 ? "" : ", and");
            left_out = left_text;
        }
        ro.exclude = excludes;
        ro.nexclude = n;
    }
    memset(&plan, 0, sizeof(plan));
    rs_jval_set_array(&plan);
    ro.plan = &plan;
    ro.plan_max = RESTORE_PLAN_MAX;
    {
        struct utsname        u;
        const struct rs_arch *a = o->arch ? rs_arch_find(o->arch)
                                          : rs_arch_here(uname(&u) == 0 ? u.machine : NULL);

        ro.arch = a ? a->name : NULL;
    }
    memset(&markers, 0, sizeof(markers));
    rs_jval_set_array(&markers);
    ro.hooks = &markers;
    ok = rs_restore(o->args[0], &ix, &ro, &st, &err);
    free(excludes);
    memset(&hooks, 0, sizeof(hooks));
    rs_jval_set_array(&hooks);
    if (ok && !restored_hooks(o, &markers, ro.root, &hooks))
    {
        hooks_failed = true;
    }
    rs_jval_free(&markers);
    restore_result(o, &st, &plan, &wanted, &hooks, ro.root);
    if (!ok)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        reached_free(&wanted);
        rs_index_free(&ix);
        free(leave);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    if (!o->quiet)
    {
        (void)fprintf(stderr, "restate: %s %" PRIu64 " files (%" PRIu64 " bytes), %" PRIu64
                      " directories, %" PRIu64 " symlinks, %" PRIu64 " hard links, %" PRIu64
                      " others under %s\n", o->dry_run ? "would put back" : "put back",
                      st.files, st.bytes, st.directories, st.symlinks, st.links, st.other,
                      ro.root);
        if (o->plan_only)
        {
            (void)fprintf(stderr, "restate: planned from the index alone: no file's content was "
                          "read or checked (--dry-run checks it)\n");
        }
        if (st.unchanged > 0)
        {
            (void)fprintf(stderr, "restate: %" PRIu64 " of those files were in place already, "
                          "as the image has them: left as they were, but for their owners, "
                          "modes and times\n", st.unchanged);
        }
        if (st.merged)
        {
            (void)fprintf(stderr, "restate: owners mapped by name, through the image's accounts "
                          "merged with %s's own\n", ro.root);
        }
        if (st.excluded > 0)
        {
            (void)fprintf(stderr, "restate: left out %" PRIu64 " paths (%s)\n", st.excluded,
                          left_out);
        }
        if (st.cloud_only > 0)
        {
            (void)fprintf(stderr, "restate: %" PRIu64 " files were only in the cloud when "
                          "captured (OneDrive, iCloud Drive and the like): their provider puts "
                          "them back once it is signed in again\n", st.cloud_only);
        }
        if (st.owners > 0)
        {
            (void)fprintf(stderr, "restate: %" PRIu64 " owners could not be set: %s\n",
                          st.owners, geteuid() == 0 ? "the system refused them"
                                                   : "restoring owners needs root");
        }
        if (st.xattrs > 0)
        {
            (void)fprintf(stderr, "restate: %" PRIu64 " extended attributes could not be set: "
                          "some need root, and some filesystems have none\n", st.xattrs);
        }
        if (st.flags > 0)
        {
            (void)fprintf(stderr, "restate: %" PRIu64 " file%s flags (schg, uchg, nodump ...) "
                          "could not be set: %s\n", st.flags, st.flags == 1 ? "'s" : "s'",
                          st.flags_none ? "this system has none"
                                        : "the system ones need root, at a securelevel below 1, "
                                          "and a symlink's are not set");
        }
        if (st.acls > 0)
        {
            (void)fprintf(stderr, "restate: %" PRIu64 " file%s ACL%s could not be set: %s\n",
                          st.acls, st.acls == 1 ? "'s" : "s'", st.acls == 1 ? "" : "s",
                          st.acls_none ? "this system has none of their kind"
                                       : "some need root or a filesystem that holds them, and an "
                                         "ACL from another kind of system may say what this one "
                                         "cannot (-v names each)");
        }
        if (st.other_arch_left > 0)
        {
            (void)fprintf(stderr, "restate: %" PRIu64 " program%s a package installed %s the "
                          "image's for another processor: left as this %s machine's package "
                          "has %s\n", st.other_arch_left, st.other_arch_left == 1 ? "" : "s",
                          st.other_arch_left == 1 ? "is" : "are", ro.arch,
                          st.other_arch_left == 1 ? "it" : "them");
        }
        if (st.other_arch > 0)
        {
            (void)fprintf(stderr, "restate: warning: %" PRIu64 " program%s put back, which no "
                          "package installed, %s built for another processor and will not run "
                          "on this %s machine: build %s again (restate buildsheet --arch "
                          "names %s)\n", st.other_arch, st.other_arch == 1 ? "" : "s",
                          st.other_arch == 1 ? "is" : "are", ro.arch,
                          st.other_arch == 1 ? "it" : "them", st.other_arch == 1 ? "it" : "them");
        }
    }
    if (leave)
    {
        renewed = renew_identity(o, &ix, leave, ro.root, st.identity);
        free(leave);
    }
    unmatched = wanted.nunmatched;
    reached_free(&wanted);
    rs_index_free(&ix);
    if (renewed == RESTATE_EXIT_TROUBLE)
    {
        return renewed;
    }
    if (st.refused + st.failed + st.missing > 0)
    {
        (void)fprintf(stderr, "restate: %" PRIu64 " refused, %" PRIu64 " not written, %" PRIu64
                      " missing from the image; the restore is incomplete\n",
                      st.refused, st.failed, st.missing);
        return RESTATE_EXIT_INCOMPLETE;
    }
    if (hooks_failed)
    {
        (void)fprintf(stderr, "restate: a hook could not put right what pausing it left (see "
                      "above); the restore is incomplete\n");
        return RESTATE_EXIT_INCOMPLETE;
    }
    if (unmatched > 0)
    {
        (void)fprintf(stderr, "restate: %zu of the --include patterns matched nothing in the "
                      "snapshot; the restore is incomplete\n", unmatched);
        return RESTATE_EXIT_INCOMPLETE;
    }
    return packages != RESTATE_EXIT_OK ? packages : renewed;
}

/* A restore opens its repository again and again -- for its index, for the
 * accounts, and for the files, twice with --check-first -- which, behind
 * restate-proxy, is one session kept for all of them, and each file fetched
 * once. */
int rs_cmd_restore(const struct rs_options *o)
{
    int status;

    /* --plan reads only indexes: a look, which leaves a once grant its one
     * read, for the restore the plan is for. */
    rs_repo_keep_remote_look(o->plan_only);
    rs_repo_keep_remote(true);
    status = restore_cmd(o);
    rs_repo_keep_remote(false);
    rs_repo_keep_remote_look(false);
    return status;
}

/* ------------------------------------------------------------------------- */
/* Explaining                                                                */
/* ------------------------------------------------------------------------- */

OUTPUT_HELD_BEGIN
static bool load_machine(const char *path, struct rs_jval *machine, struct rs_jval *packages,
                         bool *old_image, bool *knows_trust, char **created);
static bool firmware_ok(const struct rs_options *o);
static bool retarget(const struct rs_options *o, struct rs_jval *machine, const char **firmware);
static void vm_opts_of(const struct rs_options *o, const char *firmware,
                       const struct rs_clones *clones, struct rs_vm_opts *vo);

/* machine --target vm: the description, retargeted as --arch says, given
 * the virtual machine it is rebuilt as, "vm" (vmspec.h). */
static bool add_vm(const struct rs_options *o, struct rs_jval *machine)
{
    struct rs_clones  clones;
    struct rs_vm_opts vo;
    struct rs_jval    vm;
    struct rs_buf     err;
    const char       *firmware = NULL;
    bool              ok;

    rs_clones_init(&clones);
    rs_buf_init(&err);
    memset(&vm, 0, sizeof(vm));
    ok = retarget(o, machine, &firmware);
    if (ok && o->clones && !rs_clones_load_file(&clones, o->clones, &err))
    {
        rs_error("--clones: %s", err.data);
        ok = false;
    }
    if (ok)
    {
        vm_opts_of(o, firmware, o->clones ? &clones : NULL, &vo);
        rs_buf_reset(&err);
        ok = rs_vm_spec(machine, &vo, &vm, &err);
        if (!ok)
        {
            rs_error("%s", err.data);
        } else
        {
            *rs_jobj_add(machine, "vm") = vm;
        }
    }
    rs_clones_free(&clones);
    rs_buf_free(&err);
    return ok;
}

int rs_cmd_machine(const struct rs_options *o)
{
    struct rs_jval machine;
    struct rs_buf  text;
    struct output  out;
    bool           ok;

    memset(&machine, 0, sizeof(machine));
    if (o->target && strcmp(o->target, "vm") != 0)
    {
        rs_error("machine --target: only vm, which adds the virtual machine it is rebuilt as");
        return RESTATE_EXIT_TROUBLE;
    }
    if (!firmware_ok(o))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    /* The machine an image or snapshot was taken from, as it recorded it,
     * with what the capture kept on each mount: read where it is, nothing
     * restored. */
    if (o->nargs > 0)
    {
        if (!load_machine(o->args[0], &machine, NULL, NULL, NULL, NULL))
        {
            rs_jval_free(&machine);
            return RESTATE_EXIT_TROUBLE;
        }
    } else
    {
        rs_machine_describe("/", o->root ? o->root : "/", &machine);
    }
    if (o->target && !add_vm(o, &machine))
    {
        rs_jval_free(&machine);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&text);
    rs_json_write(&text, &machine, 2, 0);
    rs_buf_addc(&text, '\n');
    rs_jval_free(&machine);
    if (!output_open(o, &out))
    {
        rs_buf_free(&text);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = fwrite(text.data, 1, text.len, out.fp) == text.len;
    rs_buf_free(&text);
    return output_close(&out, ok) ? RESTATE_EXIT_OK : RESTATE_EXIT_TROUBLE;
}

OUTPUT_HELD_END

/*
 * What the index records on each mounted filesystem: the bytes of every file
 * under its mount point (and under no deeper one), as "captured" on the
 * description's mounts. A rebuilt machine holds that much -- the files the
 * image keeps and the system files a reinstall puts back -- not the old
 * disk's whole use, which counted downloads and caches the image left out.
 */
static void note_captured(const struct rs_index *ix, struct rs_jval *machine)
{
    struct rs_jval *mounts = NULL;
    uint64_t       *sums;
    size_t          i;
    size_t          k;

    for (i = 0; machine->type == RS_JOBJECT && i < machine->n; i++)
    {
        if (strcmp(machine->keys[i], "mounts") == 0 && machine->items[i].type == RS_JARRAY)
        {
            mounts = &machine->items[i];
        }
    }
    if (!mounts || mounts->n == 0)
    {
        return;
    }
    sums = rs_xcalloc(mounts->n, sizeof(*sums));
    for (i = 0; i < ix->count; i++)
    {
        const struct rs_entry *e = &ix->entries[i];
        size_t                 best = SIZE_MAX;
        size_t                 best_len = 0;

        if (e->type != 'f' || !e->path)
        {
            continue;
        }
        for (k = 0; k < mounts->n; k++)
        {
            const char *mp = rs_jobject_str(&mounts->items[k], "mountpoint");
            size_t      len = mp ? strlen(mp) : 0;
            bool        under;

            if (!mp)
            {
                continue;
            }
            under = strcmp(mp, "/") == 0 ||
                    (strncmp(e->path, mp, len) == 0 &&
                     (e->path[len] == '/' || e->path[len] == '\0'));
            if (under && (best == SIZE_MAX || len > best_len))
            {
                best = k;
                best_len = len;
            }
        }
        if (best != SIZE_MAX)
        {
            sums[best] += e->size;
        }
    }
    for (k = 0; k < mounts->n; k++)
    {
        if (mounts->items[k].type == RS_JOBJECT && !rs_jobject_get(&mounts->items[k], "captured"))
        {
            rs_jobj_u64(&mounts->items[k], "captured", sums[k]);
        }
    }
    free(sums);
}

/* The programs the image keeps -- ELF files it would put back, not those a
 * package reinstalls -- into the description's "programs", for a rebuild on
 * another processor to say which of them will not run there. */
#define PROGRAMS_MAX 1000
static void note_programs(const struct rs_index *ix, struct rs_jval *machine)
{
    struct rs_jval *list = NULL;
    size_t          i;

    for (i = 0; i < ix->count; i++)
    {
        const struct rs_entry *e = &ix->entries[i];
        struct rs_jval        *p;

        if (e->type != 'f' || !e->arch ||
            (e->cls != RS_CLASS_STATE && e->cls != RS_CLASS_IDENTITY))
        {
            continue;
        }
        if (!list)
        {
            list = rs_jobj_add(machine, "programs");
            rs_jval_set_array(list);
        }
        if (list->n == PROGRAMS_MAX)
        {
            break;
        }
        p = rs_jarr_add(list);
        rs_jval_set_object(p);
        rs_jobj_str(p, "path", e->path);
        rs_jobj_str(p, "arch", e->arch);
        rs_jobj_str(p, "package", e->package);
    }
}

/* The PostgreSQL clusters the image keeps, into the description's
 * "postgresql_clusters": for an autoinstall file of copies to say that each
 * copy's is the original's (pg_clusters). */
static void note_clusters(const struct rs_index *ix, struct rs_jval *machine)
{
    size_t          n;
    char          **dirs = pg_clusters(ix, &n);
    struct rs_jval *list;
    size_t          i;

    if (n == 0)
    {
        return;
    }
    list = rs_jobj_add(machine, "postgresql_clusters");
    rs_jval_set_array(list);
    for (i = 0; i < n; i++)
    {
        rs_jval_set_string(rs_jarr_add(list), dirs[i]);
        free(dirs[i]);
    }
    free(dirs);
}

/* Sets `key` in `obj` to `value`, in place of what it was. */
static void set_str(struct rs_jval *obj, const char *key, const char *value)
{
    size_t i;

    for (i = 0; obj->type == RS_JOBJECT && i < obj->n; i++)
    {
        if (strcmp(obj->keys[i], key) == 0)
        {
            rs_jval_free(&obj->items[i]);
            rs_jval_set_string(&obj->items[i], value);
            return;
        }
    }
    rs_jobj_str(obj, key, value);
}

/* The mutable member `key` of `obj`, or NULL. */
static struct rs_jval *member(struct rs_jval *obj, const char *key)
{
    size_t i;

    for (i = 0; obj->type == RS_JOBJECT && i < obj->n; i++)
    {
        if (strcmp(obj->keys[i], key) == 0)
        {
            return &obj->items[i];
        }
    }
    return NULL;
}

/* How a machine of `a` boots, rebuilt as one: ARM and RISC-V by UEFI, as
 * Ubuntu's installers for them do; POWER from a PReP partition, as a virtual
 * machine under KVM or PowerVM does; IBM Z by its IPL, of what zipl writes.
 * NULL for x86, which boots either way: as the old machine did, if that
 * was one of the two. */
static const char *arch_firmware(const struct rs_arch *a, const char *was)
{
    if (strcmp(a->name, "s390x") == 0)
    {
        return "zipl";
    }
    if (strncmp(a->name, "ppc64", 5) == 0)
    {
        return "ieee1275";
    }
    if (strcmp(a->name, "x86_64") == 0 || strcmp(a->name, "i686") == 0)
    {
        return was && (strcmp(was, "uefi") == 0 || strcmp(was, "bios") == 0) ? NULL : "uefi";
    }
    return "uefi";
}

/*
 * --arch: the machine rebuilt for another processor. Its description then
 * says the new one -- "arch" and "architecture" -- and "rebuilt_from" the
 * old; and *firmware, unless --firmware chose, how the new one boots. A
 * --firmware the new one cannot boot by is refused.
 */
static bool retarget(const struct rs_options *o, struct rs_jval *machine, const char **firmware)
{
    const struct rs_arch *to = o->arch ? rs_arch_find(o->arch) : NULL;
    const struct rs_arch *from = rs_arch_of_machine(machine);
    struct rs_jval       *sys = member(machine, "system");
    const char           *was = rs_jobject_str(rs_jobject_get(machine, "firmware"), "mode");
    bool                  x86;

    *firmware = o->firmware;
    if (!to || !sys || to == from)
    {
        return true;
    }
    x86 = strcmp(to->name, "x86_64") == 0 || strcmp(to->name, "i686") == 0;
    if (o->firmware && !x86 && strcmp(o->firmware, arch_firmware(to, NULL)) != 0)
    {
        rs_error("--firmware %s: %s machines boot only by %s", o->firmware, to->name,
                 arch_firmware(to, NULL));
        return false;
    }
    if (!o->firmware)
    {
        *firmware = arch_firmware(to, was);
    }
    rs_jobj_str(sys, "rebuilt_from", from ? from->name : rs_jobject_str(sys, "architecture"));
    set_str(sys, "arch", to->name);
    set_str(sys, "architecture", to->name);
    return true;
}

/*
 * The machine description in `path`: an image or index with a "machine"
 * section, or what `restate machine -o` writes.
 */
static bool load_machine(const char *path, struct rs_jval *machine, struct rs_jval *packages,
                         bool *old_image, bool *knows_trust, char **created)
{
    struct rs_index ix;
    struct rs_buf   err;
    bool            ok = false;

    rs_index_init(&ix);
    rs_buf_init(&err);
    if (rs_index_load(&ix, path, &err))
    {
        if (ix.machine.type == RS_JOBJECT)
        {
            rs_jval_copy(machine, &ix.machine);
            note_captured(&ix, machine);
            note_programs(&ix, machine);
            note_clusters(&ix, machine);
            if (packages && ix.packages.type == RS_JOBJECT)
            {
                rs_jval_copy(packages, &ix.packages);
            }
            if (old_image)
            {
                *old_image = !ix.in_parts;
            }
            if (created && ix.created)
            {
                *created = rs_xstrdup(ix.created);
            }
            if (knows_trust)
            {
                *knows_trust = rs_image_knows_trust(ix.version);
            }
            ok = true;
        } else
        {
            rs_error("%s has no machine description: only a capture or scan of a machine's "
                     "own root has one", path);
        }
    } else
    {
        /* Not an index: perhaps a description on its own. */
        int           fd = open(path, O_RDONLY | O_CLOEXEC);
        struct rs_buf text;
        char          chunk[8192];
        ssize_t       n = 0;

        rs_buf_init(&text);
        rs_buf_add(&text, "", 0);
        /* A description is a few kilobytes; a file far bigger is not one. */
        while (fd >= 0 && text.len < MACHINE_MAX && (n = read(fd, chunk, sizeof(chunk))) > 0)
        {
            rs_buf_add(&text, chunk, (size_t)n);
        }
        if (fd >= 0)
        {
            (void)close(fd);
        }
        if (fd >= 0 && n >= 0 && text.len < MACHINE_MAX)
        {
            struct rs_json_parser jp;
            struct rs_buf         jerr;

            rs_buf_init(&jerr);
            rs_json_init(&jp, text.data, text.len, &jerr);
            ok = rs_json_value(&jp, machine) && rs_json_at_end(&jp) &&
                 machine->type == RS_JOBJECT && rs_jobject_get(machine, "system");
            rs_buf_free(&jerr);
        }
        if (!ok)
        {
            rs_error("%s", err.data);
        }
        rs_buf_free(&text);
    }
    rs_buf_free(&err);
    rs_index_free(&ix);
    return ok;
}

/* "843938DF228D..." as "8439 38DF 228D ..." -- the way fingerprints are read. */
static void print_fingerprint(FILE *fp, const char *fpr)
{
    size_t i;

    for (i = 0; fpr[i] != '\0'; i++)
    {
        if (i > 0 && i % 4 == 0)
        {
            (void)fputc(' ', fp);
        }
        if (i == 20)
        {
            (void)fputc(' ', fp);
        }
        (void)fputc(fpr[i], fp);
    }
}

int rs_cmd_installer(const struct rs_options *o)
{
    bool                fetch = o->nargs > 0 && strcmp(o->args[0], "fetch") == 0;
    const char         *image = o->nargs > (fetch ? 1u : 0u) ? o->args[fetch ? 1 : 0] : NULL;
    struct rs_jval      machine;
    struct rs_installer in;
    struct rs_buf       err;
    const char         *host;
    int                 status = RESTATE_EXIT_OK;

    if (o->nargs == 2 && !fetch)
    {
        rs_error("usage: restate installer [fetch] [IMAGE]");
        return RESTATE_EXIT_TROUBLE;
    }
    memset(&machine, 0, sizeof(machine));
    if (image)
    {
        if (!load_machine(image, &machine, NULL, NULL, NULL, NULL))
        {
            rs_jval_free(&machine);
            return RESTATE_EXIT_TROUBLE;
        }
    } else
    {
        rs_machine_describe("/", o->root ? o->root : "/", &machine);
    }
    {
        const char *firmware;

        if (!retarget(o, &machine, &firmware))
        {
            rs_jval_free(&machine);
            return RESTATE_EXIT_TROUBLE;
        }
    }
    rs_buf_init(&err);
    if (!rs_installer_resolve(&machine, &in, &err))
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        rs_jval_free(&machine);
        return RESTATE_EXIT_TROUBLE;
    }
    host = rs_jobject_str(rs_jobject_get(&machine, "system"), "hostname");
    if (!fetch)
    {
        (void)printf("installer   %s\n", in.description);
        (void)printf("for         %s (%s)\n", host ? host : "this machine",
                     rs_jobject_str(rs_jobject_get(&machine, "system"), "pretty_name")
                         ? rs_jobject_str(rs_jobject_get(&machine, "system"), "pretty_name")
                         : in.release);
        (void)printf("because     %s\n", in.reason);
        (void)printf("from        %s\n", in.url);
        if (in.fallback_url)
        {
            (void)printf("            or, after end of life, %s\n", in.fallback_url);
        }
        (void)printf("file        %s -- %s, or the newest listed\n", in.pattern,
                     in.point ? in.point : "the release");
        (void)printf("checked by  SHA256SUMS, signed by %s\n", in.key ? in.key->name : "(no key)");
        if (in.key)
        {
            (void)printf("            ");
            print_fingerprint(stdout, in.key->fingerprint);
            (void)printf("\n");
        }
        (void)printf("fetch it    restate installer fetch%s%s\n", image ? " " : "",
                     image ? image : "");
    } else
    {
        struct rs_fetch_opts fo;
        char                *path = NULL;

        memset(&fo, 0, sizeof(fo));
        fo.cache = o->cache;
        fo.mirror = o->mirror;
        fo.quiet = o->quiet;
        fo.progress = o->progress;
        if (rs_installer_fetch(&in, &fo, &path, &err))
        {
            (void)printf("%s\n", path);
            if (!o->quiet)
            {
                (void)fflush(stdout);
                (void)fprintf(stderr, "restate: %s is verified. To write it to a USB stick -- "
                                      "which erases the stick --\n", in.description);
#if defined(__APPLE__)
                (void)fprintf(stderr, "restate: find the stick with `diskutil list`, then\n"
                                      "restate:   diskutil unmountDisk /dev/diskN\n"
                                      "restate:   sudo dd if=%s of=/dev/rdiskN bs=4m\n", path);
#else
                (void)fprintf(stderr, "restate: find the stick with `lsblk`, then\n"
                                      "restate:   sudo dd if=%s of=/dev/sdX bs=4M "
                                      "status=progress conv=fsync\n", path);
#endif
            }
            free(path);
        } else
        {
            rs_error("%s", err.data);
            status = RESTATE_EXIT_TROUBLE;
        }
    }
    rs_installer_free(&in);
    rs_buf_free(&err);
    rs_jval_free(&machine);
    return status;
}

/*
 * The package baseline: what `baseline fetch` would fetch, or fetching it.
 * From an image, its inventory -- whose packages and keys restore installs as
 * root, so it is held to restore's rule: signed by a --trusted-key, or
 * --allow-unverified -- and otherwise this system's own.
 */
int rs_cmd_baseline(const struct rs_options *o)
{
    bool                     fetch = o->nargs > 0 && strcmp(o->args[0], "fetch") == 0;
    const char              *image = o->nargs > (fetch ? 1u : 0u) ? o->args[fetch ? 1 : 0] : NULL;
    struct rs_jval           packages;
    struct rs_baseline_stats st;
    struct rs_baseline_opts  bo;
    struct rs_buf            err;
    struct trust             tr;
    char                    *snapshot;
    int                      status;

    if (o->nargs == 2 && !fetch)
    {
        rs_error("usage: restate baseline [fetch] [IMAGE]");
        return RESTATE_EXIT_TROUBLE;
    }
    memset(&packages, 0, sizeof(packages));
    rs_buf_init(&err);
    if (image)
    {
        struct rs_index ix;

        status = trust_check(o, image, fetch || o->ntrusted > 0, &tr);
        if (status != RESTATE_EXIT_OK)
        {
            rs_buf_free(&err);
            return status;
        }
        rs_index_init(&ix);
        if (!rs_index_load(&ix, image, &err))
        {
            rs_error("%s", err.data);
            rs_buf_free(&err);
            rs_index_free(&ix);
            return RESTATE_EXIT_TROUBLE;
        }
        status = trust_matches(o, image, &tr, &ix);
        if (status == RESTATE_EXIT_OK && ix.packages.type != RS_JOBJECT)
        {
            rs_error("%s has no package inventory: it was made by a restate older than 1.1",
                     image);
            status = RESTATE_EXIT_TROUBLE;
        }
        if (status != RESTATE_EXIT_OK)
        {
            rs_buf_free(&err);
            rs_index_free(&ix);
            return status;
        }
        rs_jval_copy(&packages, &ix.packages);
        snapshot = rs_repo_snapshot_name(ix.created);
        rs_index_free(&ix);
    } else
    {
        rs_packages_describe(o->root ? o->root : "/", &packages);
        snapshot = rs_repo_snapshot_name(NULL);
    }
    if (!rs_jobject_get(&packages, "apt"))
    {
        rs_error("%s has no apt packages to fetch", image ? image : "this system");
        rs_jval_free(&packages);
        rs_buf_free(&err);
        free(snapshot);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!fetch)
    {
        struct rs_buf text;

        rs_buf_init(&text);
        rs_baseline_list(&packages, o->cache, &text, &st);
        rs_jval_free(&packages);
        rs_buf_free(&err);
        free(snapshot);
        status = emit(o, &text);
        if (status == RESTATE_EXIT_OK && !o->quiet)
        {
            (void)fprintf(stderr, "restate: %zu packages in the baseline, %zu of them cached in "
                          "%s; %zu installed from .deb files no repository has\n", st.wanted,
                          st.cached, o->cache ? o->cache : rs_baseline_default_cache(), st.local);
        }
        return status;
    }
    memset(&bo, 0, sizeof(bo));
    bo.cache = o->cache;
    bo.snapshot = snapshot;
    bo.quiet = o->quiet;
    bo.arch = o->arch ? rs_arch_find(o->arch)->debian : NULL;
    if (!rs_baseline_fetch(&packages, &bo, &st, &err))
    {
        rs_error("%s", err.data);
        status = RESTATE_EXIT_TROUBLE;
    } else
    {
        if (!o->quiet)
        {
            (void)fprintf(stderr, "restate: %zu packages in the baseline: %zu fetched (%" PRIu64
                          " bytes, %zu of them from an archive's snapshot), %zu already in %s; %zu "
                          "could not be had\n", st.wanted, st.fetched, st.bytes, st.snapshot,
                          st.cached, o->cache ? o->cache : rs_baseline_default_cache(),
                          st.missing);
            if (st.local > 0)
            {
                (void)fprintf(stderr, "restate: %zu were installed from .deb files no repository "
                              "has: only an image can keep those (capture "
                              "--keep-local-packages)\n", st.local);
            }
            if (st.foreign > 0)
            {
                (void)fprintf(stderr, "restate: %zu of a third processor's, as multiarch "
                              "installed them, left out: they have no place on a %s machine\n",
                              st.foreign, bo.arch);
            }
        }
        status = st.missing > 0 ? RESTATE_EXIT_INCOMPLETE : RESTATE_EXIT_OK;
    }
    rs_jval_free(&packages);
    rs_buf_free(&err);
    free(snapshot);
    return status;
}

/*
 * Whether an autoinstall file can be made from `image`: not from a snapshot
 * in a repository, which is no file its unattended commands could unpack --
 * it is exported as an image first, and the file made from that. (A build
 * sheet says how to export it, and is made from the snapshot.)
 */
static bool from_a_file(const char *image)
{
    char *dir;
    char *name;

    if (!image || !rs_repo_ref(image, &dir, &name))
    {
        return true;
    }
    rs_error("%s is a snapshot in a repository, and the commands an autoinstall file writes "
             "unpack an image's file: export it first (restate export %s -o FILE.tar), and "
             "make it from that", image, image);
    free(dir);
    free(name);
    return false;
}

/*
 * A build sheet's snapshot, named exactly -- a repository alone means its
 * newest, which is resolved now, so that the image exported for the sheet is
 * the snapshot it describes: "REPO::NAME" into *exact, and the image's file,
 * "NAME.tar", into *file, both the caller's to free, and whether the
 * repository is encrypted into *sealed. Not a snapshot: true,
 * both NULL. No such snapshot: false, having said why.
 */
static bool snapshot_exact(const char *image, char **exact, char **file, bool *sealed)
{
    char           *dir;
    char           *name;
    char           *found = NULL;
    struct rs_repo *r;
    struct rs_buf   err;
    bool            busy;

    *exact = NULL;
    *file = NULL;
    *sealed = false;
    if (!image || !rs_repo_ref(image, &dir, &name))
    {
        return true;
    }
    *sealed = rs_repo_dir_encrypted(dir);
    rs_buf_init(&err);
    r = rs_repo_open(dir, RS_REPO_LOOK, &busy, &err);
    if (r)
    {
        found = rs_repo_resolve(r, name, &err);
    }
    if (found)
    {
        *exact = rs_xasprintf("%s::%s", dir, found);
        *file = rs_xasprintf("%s.tar", found);
    } else
    {
        rs_error("%s", err.data ? err.data : image);
    }
    rs_repo_close(r);
    rs_buf_free(&err);
    free(found);
    free(dir);
    free(name);
    return *exact != NULL;
}

/* The --target option as the layout spells it. */
static enum rs_target target_of(const struct rs_options *o)
{
    if (o->target && strcmp(o->target, "vm") == 0)
    {
        return RS_TARGET_VM;
    }
    if (o->target && strcmp(o->target, "metal") == 0)
    {
        return RS_TARGET_METAL;
    }
    return RS_TARGET_SAME;
}

/* The machine to describe: the one in IMAGE, or this one -- and, with
 * `packages`, what is installed on it, which an image may not record. */
static bool machine_for(const struct rs_options *o, const char *image, struct rs_jval *machine,
                        struct rs_jval *packages, bool *old_image, bool *knows_trust,
                        char **created)
{
    *old_image = false;
    /* This machine's restate, which the restore would be: it knows. */
    *knows_trust = true;
    memset(machine, 0, sizeof(*machine));
    if (packages)
    {
        memset(packages, 0, sizeof(*packages));
    }
    if (image)
    {
        return load_machine(image, machine, packages, old_image, knows_trust, created);
    }
    rs_machine_describe("/", o->root ? o->root : "/", machine);
    if (packages)
    {
        rs_packages_describe(o->root ? o->root : "/", packages);
    }
    return true;
}

/*
 * What is installed: in this tree, or in the one IMAGE was taken from. An
 * image made before the inventory has none, and says so.
 */
int rs_cmd_packages(const struct rs_options *o)
{
    struct rs_jval packages;
    struct rs_buf  text;

    memset(&packages, 0, sizeof(packages));
    if (o->nargs > 0)
    {
        struct rs_index ix;
        struct rs_buf   err;

        rs_index_init(&ix);
        rs_buf_init(&err);
        if (!rs_index_load(&ix, o->args[0], &err))
        {
            rs_error("%s", err.data);
            rs_buf_free(&err);
            rs_index_free(&ix);
            return RESTATE_EXIT_TROUBLE;
        }
        rs_buf_free(&err);
        if (ix.packages.type != RS_JOBJECT)
        {
            rs_error("%s has no package inventory: it was made by a restate older than 1.1",
                     o->args[0]);
            rs_index_free(&ix);
            return RESTATE_EXIT_TROUBLE;
        }
        rs_jval_copy(&packages, &ix.packages);
        rs_index_free(&ix);
    } else
    {
        rs_packages_describe(o->root ? o->root : "/", &packages);
        check_sources(o, o->root ? o->root : "/", &packages, false);
    }
    rs_buf_init(&text);
    rs_json_write(&text, &packages, 2, 0);
    rs_buf_addc(&text, '\n');
    rs_jval_free(&packages);
    return emit(o, &text);
}

/*
 * What a build sheet or autoinstall file has restore told about whom to
 * trust: nothing, for an image whose own restate is too old to know; with
 * --trusted-key, those keys -- for an installer, put in the file itself, in
 * `keyring`, base64, since the key files are not there -- and otherwise
 * --allow-unverified, which the file then says.
 */
static bool trust_for(const struct rs_options *o, bool knows, bool installer, char **trust,
                      char **keyring)
{
    struct rs_buf b;
    size_t        i;

    *trust = NULL;
    *keyring = NULL;
    if (!knows)
    {
        return true;
    }
    if (o->ntrusted == 0)
    {
        *trust = rs_xstrdup("--allow-unverified");
        return true;
    }
    rs_buf_init(&b);
    if (installer)
    {
        struct rs_buf keys;
        struct rs_buf err;

        rs_buf_init(&keys);
        rs_buf_init(&err);
        for (i = 0; i < o->ntrusted; i++)
        {
            if (rs_sign_file_kind(o->trusted[i]) != RS_SIGN_NOT_OURS)
            {
                rs_error("--trusted-key %s: the installer's restore takes OpenPGP keys only, "
                         "which it is given as one keyring; sign what it restores with an "
                         "OpenPGP key, or give the installer no --trusted-key and check the "
                         "snapshot with restate verify first",
                         o->trusted[i]);
                rs_buf_free(&err);
                rs_buf_free(&keys);
                return false;
            }
            if (!rs_pgp_key_bytes(o->trusted[i], &keys, &err))
            {
                rs_error("--trusted-key %s", err.data);
                rs_buf_free(&err);
                rs_buf_free(&keys);
                return false;
            }
        }
        rs_base64_encode(&b, keys.data, keys.len);
        *keyring = rs_buf_detach(&b);
        *trust = rs_xstrdup("--trusted-key " RS_AUTO_TRUSTED_KEYRING);
        rs_buf_free(&err);
        rs_buf_free(&keys);
        return true;
    }
    for (i = 0; i < o->ntrusted; i++)
    {
        rs_buf_addf(&b, "%s--trusted-key ", i ? " " : "");
        rs_shell_word(&b, o->trusted[i]);
    }
    *trust = rs_buf_detach(&b);
    return true;
}

/* --firmware changes the partitions, which only a rebuild elsewhere renumbers;
 * and a machine of another processor is other hardware. */
static bool firmware_ok(const struct rs_options *o)
{
    if (o->firmware && !o->target)
    {
        rs_error("--firmware needs --target vm or --target metal: rebuilt as the same "
                 "machine, it boots as that machine did");
        return false;
    }
    if (o->arch && !o->target)
    {
        rs_error("--arch needs --target vm or --target metal: a machine of another "
                 "processor is other hardware");
        return false;
    }
    /* What the virtual machine is to be (6.0): only for one. */
    if ((o->vm_name || o->vm_memory_mib || o->vm_cpus || o->nvm_networks || o->vm_mac) &&
        !(o->target && strcmp(o->target, "vm") == 0))
    {
        rs_error("--%s needs --target vm: it says what the virtual machine is to be",
                 o->vm_name ? "name" : o->vm_memory_mib ? "memory" : o->vm_cpus ? "cpus"
                 : o->nvm_networks ? "network" : "mac");
        return false;
    }
    if (o->nvm_networks > RS_VM_MAX_NETWORKS)
    {
        rs_error("--network: at most %d", RS_VM_MAX_NETWORKS);
        return false;
    }
    if (o->vm_mac && strcmp(o->vm_mac, "keep") == 0 && o->clones)
    {
        rs_error("--mac keep with --clones: each copy needs a MAC of its own, which the "
                 "original's is not; give the copies theirs in the CSV");
        return false;
    }
    return true;
}

/* --target vm's machine, as the options say: borrowing from `o`. */
static void vm_opts_of(const struct rs_options *o, const char *firmware,
                       const struct rs_clones *clones, struct rs_vm_opts *vo)
{
    memset(vo, 0, sizeof(*vo));
    vo->name = o->vm_name;
    vo->memory_mib = o->vm_memory_mib;
    vo->cpus = o->vm_cpus;
    vo->networks = o->vm_networks;
    vo->nnetworks = o->nvm_networks;
    vo->keep_macs = o->vm_mac && strcmp(o->vm_mac, "keep") == 0;
    vo->as = o->as;
    vo->clones = clones;
    vo->firmware = firmware;
}

int rs_cmd_buildsheet(const struct rs_options *o)
{
    const char          *image = o->nargs > 0 ? o->args[0] : NULL;
    struct rs_jval       machine;
    struct rs_buf        text;
    struct rs_buf        err;
    struct rs_sheet_opts so;
    struct rs_vm_opts    vo;
    struct rs_jval       packages;
    const char          *firmware = NULL;
    bool                 old_image;
    bool                 knows;
    char                *trust = NULL;
    char                *keyring = NULL;
    char                *created = NULL;
    char                *snapshot;
    char                *exact;
    char                *file;
    bool                 sealed;
    bool                 ok;

    /* A snapshot in a repository is read where it is; the sheet says how to
     * export it as the image its commands unpack. */
    if (!firmware_ok(o) || !snapshot_exact(image, &exact, &file, &sealed))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    if (!machine_for(o, exact ? exact : image, &machine, &packages, &old_image, &knows,
                     &created) ||
        !retarget(o, &machine, &firmware) || !trust_for(o, knows, false, &trust, &keyring))
    {
        rs_jval_free(&machine);
        rs_jval_free(&packages);
        free(created);
        free(exact);
        free(file);
        return RESTATE_EXIT_TROUBLE;
    }
    snapshot = o->exact_versions ? rs_repo_snapshot_name(created) : NULL;
    memset(&so, 0, sizeof(so));
    so.snapshot = snapshot;
    so.trust = trust;
    so.old_image = old_image;
    so.target = target_of(o);
    so.firmware = firmware;
    so.image = file ? file : image;
    so.export_from = exact;
    so.export_sealed = sealed;
    so.version = RESTATE_VERSION;
    so.packages = packages.type == RS_JOBJECT ? &packages : NULL;
    vm_opts_of(o, firmware, NULL, &vo);
    so.vm = &vo;
    rs_buf_init(&text);
    rs_buf_init(&err);
    ok = rs_buildsheet(&machine, &so, &text, &err);
    rs_jval_free(&machine);
    rs_jval_free(&packages);
    free(trust);
    free(keyring);
    free(created);
    free(snapshot);
    free(exact);
    free(file);
    if (!ok)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        rs_buf_free(&text);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    return emit(o, &text);
}

/* What --image-from carries, owned: freed by from_free. */
struct from_owned {
    struct rs_auto_from f;
    char               *ref;
    char               *restate;
    char               *token;
    char               *ca;
    char               *key;
};

static void from_free(struct from_owned *fo)
{
    free(fo->ref);
    free(fo->restate);
    free(fo->token);
    free(fo->ca);
    free(fo->key);
    memset(fo, 0, sizeof(*fo));
}

/* The most a file --image-from carries may be: a key, a token, a list of
 * certificate authorities. */
#define FROM_FILE_MAX ((size_t)1024 * 1024)

/* The most the kit's restate may be, uncompressed. */
#define KIT_RESTATE_MAX ((size_t)64 * 1024 * 1024)

/* `path`, a regular file of at most `max` bytes, into `out`: false, having
 * said why with `what`, if it is not one. */
static bool read_whole(const char *what, const char *path, size_t max, struct rs_buf *out)
{
    int         fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    struct stat st;
    char        chunk[8192];
    ssize_t     n = 0;
    const char *why = NULL;

    if (fd < 0)
    {
        rs_error("%s %s: %s", what, path, strerror(errno));
        return false;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        why = "not a regular file";
    }
    while (!why && (n = read(fd, chunk, sizeof(chunk))) > 0)
    {
        rs_buf_add(out, chunk, (size_t)n);
        why = out->len > max ? "larger than such a file is" : NULL;
    }
    (void)close(fd);
    if (!why && n < 0)
    {
        why = strerror(errno);
    }
    if (!why && out->len == 0)
    {
        why = "empty";
    }
    if (why)
    {
        rs_error("%s %s: %s", what, path, why);
        return false;
    }
    return true;
}

static ssize_t read_kit(void *ctx, void *data, size_t n)
{
    return rs_image_read_files(ctx, data, n);
}

/*
 * The restate in the snapshot `ref`'s kit -- the one that made the capture,
 * on the machine, so of its release and its processor -- checked against its
 * digest in the index, as restore checks a file, into `out`: from where
 * restore looks for it first, in that order, then from wherever else it ran.
 * False, having said why, if the kit has none.
 */
static bool kit_restate(const char *ref, struct rs_buf *out)
{
    static const char *const dirs[] = { "/usr/local/sbin", "/usr/local/bin", "/usr/pkg/sbin",
                                        "/usr/sbin", "/usr/bin" };
    enum { NDIRS = sizeof(dirs) / sizeof(dirs[0]) };
    struct rs_index          ix;
    struct rs_image_stream   s;
    struct rs_tar_reader     r;
    struct rs_tar_entry      m;
    struct rs_buf            err;
    struct rs_buf            found[NDIRS + 1];
    size_t                   k;
    bool                     ok = false;

    rs_index_init(&ix);
    rs_buf_init(&err);
    for (k = 0; k <= NDIRS; k++)
    {
        rs_buf_init(&found[k]);
    }
    if (!rs_index_load(&ix, ref, &err) || !rs_image_open_kit(ref, &ix, &s, &err))
    {
        rs_error("--image-from: %s: %s", ref, err.data ? err.data : "its kit cannot be read");
        rs_buf_free(&err);
        rs_index_free(&ix);
        return false;
    }
    rs_tar_reader_init(&r, read_kit, &s);
    rs_tar_entry_init(&m);
    while (rs_tar_next(&r, &m, &err) == 1)
    {
        const char *in = m.name.data;
        const char *base = strrchr(in, '/');

        if (!rs_starts_with(in, RS_IMAGE_FILES_DIR "/") || !base || strcmp(base, "/restate") != 0)
        {
            continue;
        }
        in += strlen(RS_IMAGE_FILES_DIR);
        for (k = 0; k <= NDIRS; k++)
        {
            char                  *path = k < NDIRS ? rs_xasprintf("%s/restate", dirs[k])
                                                : rs_xstrdup(in);
            const struct rs_entry *e = rs_index_find(&ix, path);

            /* Each place once: the first of the others it ran from. */
            if (strcmp(in, path) == 0 && (k < NDIRS || found[NDIRS].len == 0) &&
                m.typeflag == '0' && e && e->hash_state == RS_HASH_PRESENT &&
                m.size <= KIT_RESTATE_MAX)
            {
                unsigned char    chunk[8192];
                struct rs_sha256 sha;
                char             hex[RS_SHA256_HEX_SIZE];
                ssize_t          n;

                rs_sha256_init(&sha);
                rs_buf_reset(&found[k]);
                while ((n = rs_tar_read(&r, chunk, sizeof(chunk), &err)) > 0)
                {
                    rs_sha256_update(&sha, chunk, (size_t)n);
                    rs_buf_add(&found[k], chunk, (size_t)n);
                }
                rs_sha256_final(&sha, hex);
                if (n < 0 || strcmp(hex, e->hash) != 0)
                {
                    rs_buf_free(&found[k]);
                    rs_buf_init(&found[k]);
                }
                free(path);
                break;
            }
            free(path);
        }
    }
    rs_tar_entry_free(&m);
    (void)rs_image_close_files(&s, true, &err);
    for (k = 0; k <= NDIRS; k++)
    {
        if (!ok && found[k].len > 0)
        {
            rs_buf_add(out, found[k].data, found[k].len);
            ok = true;
        }
        rs_buf_free(&found[k]);
    }
    if (!ok)
    {
        rs_error("--image-from: %s has no restate in its kit, as it is, for the installer to "
                 "read it with", ref);
    }
    rs_buf_free(&err);
    rs_index_free(&ix);
    return ok;
}

/* `data` gzip-compressed, into `out`: through gzip, into a file of its own
 * that is gone as soon as it is made (rs_tmpfile, so --tmpdir holds it). */
static bool gzip_bytes(const void *data, size_t len, struct rs_buf *out)
{
    FILE          *fp = rs_tmpfile();
    int            fd;
    struct rs_gzip gz;
    struct rs_buf  err;
    bool           ok;

    if (!fp)
    {
        rs_error("a temporary file for the kit's restate: %s", strerror(errno));
        return false;
    }
    fd = fileno(fp);
    rs_buf_init(&err);
    ok = rs_gzip_compress(fd, &gz, &err);
    if (ok)
    {
        const unsigned char *p = data;
        size_t               left = len;

        ok = rs_write_all(gz.fd, p, left);
        ok = rs_gzip_finish(&gz, !ok, &err) && ok;
    }
    if (ok)
    {
        char    chunk[65536];
        ssize_t n;
        off_t   at = 0;

        while ((n = pread(fd, chunk, sizeof(chunk), at)) > 0)
        {
            rs_buf_add(out, chunk, (size_t)n);
            at += n;
        }
        ok = n == 0;
    }
    if (!ok)
    {
        rs_error("compressing the kit's restate: %s", err.data ? err.data : strerror(errno));
    }
    (void)fclose(fp);
    rs_buf_free(&err);
    return ok;
}

/*
 * What --image-from carries, read and checked (docs/rebuild-from-proxy.md):
 * the kit's restate of the snapshot `exact`, the token, the certificate
 * authorities and the key, each in base64. False, having said why.
 */
/* Whether the machine description `m` is of a Windows machine. */
static bool from_prepare(const struct rs_options *o, const char *exact, bool sealed, bool knows,
                         const char *kernel, struct from_owned *fo)
{
    bool          windows = kernel && strcmp(kernel, "Windows") == 0;
    bool          bsd = kernel && (strcmp(kernel, "FreeBSD") == 0 ||
                                   strcmp(kernel, "OpenBSD") == 0);
    const char   *name = strstr(rs_remote_sep_from(exact), "::");
    struct rs_buf bytes;
    struct rs_buf gz;
    struct rs_buf b64;
    bool          ok = false;

    memset(fo, 0, sizeof(*fo));
    if (o->image_at)
    {
        rs_error("--image-from and --image-at: the installer reads the snapshot from one of "
                 "them; give one");
        return false;
    }
    if (!o->image_token_file)
    {
        rs_error("--image-from needs --image-token-file: the rebuild's token "
                 "(restate-proxy --restore-grant makes one)");
        return false;
    }
    if (sealed && !o->image_decrypt_with)
    {
        rs_error("--image-from: the repository is encrypted, and the installer has to decrypt "
                 "the snapshot: give it the key with --image-decrypt-with");
        return false;
    }
    if (!knows)
    {
        rs_error("--image-from: the restate in the snapshot's kit is too old to check whom an "
                 "image was signed by, which the installer's export needs");
        return false;
    }
    rs_buf_init(&bytes);
    rs_buf_init(&gz);
    rs_buf_init(&b64);
    fo->ref = rs_xasprintf("%s%s", o->image_from, name ? name : "");
    if (windows)
    {
        /* Windows installs restate from its own package (winauto.c), not
         * from the kit, which is the program alone. */
        ok = true;
    } else if (kit_restate(exact, &bytes))
    {
        const struct rs_arch *built = rs_arch_of_elf((const unsigned char *)bytes.data, bytes.len);
        const struct rs_arch *want = o->arch ? rs_arch_find(o->arch) : NULL;

        const char *os = rs_bsd_elf_os((const unsigned char *)bytes.data, bytes.len);

        if (want && built && want != built)
        {
            rs_error("--image-from with --arch %s: the restate in the snapshot's kit, which the "
                     "installer reads it with, is %s's", o->arch, built->name);
        } else if (bsd && (!os || strcmp(os, kernel) != 0))
        {
            /* The first boot runs it on the new system itself. */
            rs_error("--image-from: the restate in the snapshot's kit, which the new system "
                     "reads it with at its first boot, is %s, not %s's",
                     os ? (strcmp(os, "GNU") == 0 ? "Linux's" : os) : "not a program this can "
                                                                       "tell the system of",
                     kernel);
        } else if (gzip_bytes(bytes.data, bytes.len, &gz))
        {
            ok = true;
        }
    }
    if (ok && !windows)
    {
        rs_base64_encode(&b64, gz.data, gz.len);
        fo->restate = rs_buf_detach(&b64);
    }
    if (ok)
    {
        rs_buf_reset(&bytes);
        ok = read_whole("--image-token-file", o->image_token_file, FROM_FILE_MAX, &bytes);
        if (ok && !rs_token_valid(bytes.data, strcspn(bytes.data, "\r\n")))
        {
            rs_error("--image-token-file %s: its first line is not a token restate-proxy made",
                     o->image_token_file);
            ok = false;
        }
    }
    if (ok)
    {
        rs_base64_encode(&b64, bytes.data, bytes.len);
        fo->token = rs_buf_detach(&b64);
        rs_buf_reset(&bytes);
        if (o->image_ca_file)
        {
            ok = read_whole("--image-ca-file", o->image_ca_file, FROM_FILE_MAX, &bytes);
            if (ok)
            {
                rs_base64_encode(&b64, bytes.data, bytes.len);
                fo->ca = rs_buf_detach(&b64);
                rs_buf_reset(&bytes);
            }
        }
    }
    if (ok && o->image_decrypt_with)
    {
        ok = read_whole("--image-decrypt-with", o->image_decrypt_with, FROM_FILE_MAX, &bytes);
        if (ok)
        {
            rs_base64_encode(&b64, bytes.data, bytes.len);
            fo->key = rs_buf_detach(&b64);
        }
    }
    rs_buf_free(&bytes);
    rs_buf_free(&gz);
    rs_buf_free(&b64);
    if (!ok)
    {
        from_free(fo);
        return false;
    }
    fo->f.ref = fo->ref;
    fo->f.restate = fo->restate;
    fo->f.token = fo->token;
    fo->f.ca = fo->ca;
    fo->f.pins = o->image_pins;
    fo->f.npins = o->nimage_pins;
    fo->f.key = fo->key;
    return true;
}

/* The largest --first-boot file: a script, which is carried in base64 in
 * the autoinstall file the installer fetches. */
#define FIRST_BOOT_MAX ((size_t)1024 * 1024)

/* The --first-boot files, read into *out (the caller frees them with
 * first_boot_free): each a regular file of text -- no NUL in it -- of at
 * most FIRST_BOOT_MAX bytes. False, having said why, if one is not. */
static bool first_boot_read(const struct rs_options *o, struct rs_first_boot **out)
{
    size_t i;

    *out = rs_xcalloc(o->nfirst_boot + 1, sizeof(**out));
    for (i = 0; i < o->nfirst_boot; i++)
    {
        const char   *path = o->first_boot[i];
        int           fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        struct stat   st;
        struct rs_buf text;
        char          chunk[8192];
        ssize_t       n = 0;
        const char   *why = NULL;

        (*out)[i].name = path;
        if (fd < 0)
        {
            rs_error("--first-boot %s: %s", path, strerror(errno));
            return false;
        }
        rs_buf_init(&text);
        rs_buf_add(&text, "", 0);
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        {
            why = "not a regular file";
        }
        while (!why && (n = read(fd, chunk, sizeof(chunk))) > 0)
        {
            rs_buf_add(&text, chunk, (size_t)n);
            why = text.len > FIRST_BOOT_MAX ? "larger than a mebibyte" : NULL;
        }
        (void)close(fd);
        if (!why && n < 0)
        {
            why = strerror(errno);
        }
        if (!why && memchr(text.data, '\0', text.len))
        {
            why = "not text: a NUL is in it (a program to run is installed by a script, "
                  "not carried whole)";
        }
        if (why)
        {
            rs_error("--first-boot %s: %s", path, why);
            rs_buf_free(&text);
            return false;
        }
        (*out)[i].text = rs_buf_detach(&text);
    }
    return true;
}

static void first_boot_free(struct rs_first_boot *fb, size_t n)
{
    size_t i;

    for (i = 0; fb && i < n; i++)
    {
        free(fb[i].text);
    }
    free(fb);
}

/*
 * OpenBSD's site set, `tar`, gzipped, written to --site-set as -o's file is
 * (readable by --report-group alone); what it is, in the result and, with
 * --json, on standard output: its name, which it is served as, and its
 * SHA-256, which whoever serves it can check it by.
 */
static int site_set_write(const struct rs_options *o, const struct rs_buf *tar, const char *name)
{
    struct rs_options so = *o;
    struct output     out;
    struct rs_buf     gz;
    struct rs_jval   *r = rs_result();
    struct rs_jval   *s;
    char              hex[RS_SHA256_HEX_SIZE];
    uint64_t          bytes;
    bool              ok;

    if (!o->site_set)
    {
        (void)rs_jobj_add(r, "site_set");
        if (o->json)
        {
            return fputs("{\n  \"site_set\": null\n}\n", stdout) == EOF ? RESTATE_EXIT_TROUBLE
                                                                         : RESTATE_EXIT_OK;
        }
        return RESTATE_EXIT_OK;
    }
    rs_buf_init(&gz);
    if (!gzip_bytes(tar->data, tar->len, &gz))
    {
        rs_buf_free(&gz);
        return RESTATE_EXIT_TROUBLE;
    }
    so.output = o->site_set;
    if (!output_open(&so, &out))
    {
        rs_buf_free(&gz);
        return RESTATE_EXIT_TROUBLE;
    }
    ok = fwrite(gz.data, 1, gz.len, out.fp) == gz.len;
    if (!output_close(&out, ok))
    {
        rs_buf_free(&gz);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_sha256_hex(gz.data, gz.len, hex);
    bytes = gz.len;
    s = rs_jobj_add(r, "site_set");
    rs_jval_set_object(s);
    rs_jobj_str(s, "name", name);
    rs_jobj_str(s, "file", o->site_set);
    rs_jobj_str(s, "sha256", hex);
    rs_jobj_u64(s, "bytes", bytes);
    rs_buf_free(&gz);
    if (o->json)
    {
        struct rs_jval  doc;
        struct rs_jval *d;
        struct rs_buf   text;

        memset(&doc, 0, sizeof(doc));
        rs_jval_set_object(&doc);
        d = rs_jobj_add(&doc, "site_set");
        rs_jval_set_object(d);
        rs_jobj_str(d, "name", name);
        rs_jobj_str(d, "file", o->site_set);
        rs_jobj_str(d, "sha256", hex);
        rs_jobj_u64(d, "bytes", bytes);
        rs_buf_init(&text);
        rs_json_write(&text, &doc, 2, 0);
        rs_buf_addstr(&text, "\n");
        ok = fwrite(text.data, 1, text.len, stdout) == text.len;
        rs_buf_free(&text);
        rs_jval_free(&doc);
    }
    return ok ? RESTATE_EXIT_OK : RESTATE_EXIT_TROUBLE;
}

int rs_cmd_autoinstall(const struct rs_options *o)
{
    const char           *image = o->nargs > 0 ? o->args[0] : NULL;
    struct rs_jval        machine;
    struct rs_buf         text;
    struct rs_buf         err;
    struct rs_auto_opts   ao;
    struct rs_jval        packages;
    const char           *firmware = NULL;
    bool                  old_image;
    bool                  knows;
    char                 *trust = NULL;
    char                 *keyring = NULL;
    char                 *created = NULL;
    char                 *snapshot;
    struct rs_clones      clones;
    struct rs_buf         from;
    struct rs_first_boot *fb = NULL;
    struct from_owned     fo;
    char                 *exact = NULL;
    struct rs_buf         site;
    struct rs_buf         site_name;
    int                   rc;
    bool                  ok;

    memset(&fo, 0, sizeof(fo));
    if (o->site_set && strcmp(o->site_set, "-") == 0)
    {
        rs_error("--site-set: a file to write, not standard output (the autoinstall file's)");
        return RESTATE_EXIT_TROUBLE;
    }
    if (o->json && (!o->output || strcmp(o->output, "-") == 0))
    {
        rs_error("--json: give -o FILE for the autoinstall file, so that standard output "
                 "is the JSON's alone");
        return RESTATE_EXIT_TROUBLE;
    }
    /* --image-from: a snapshot, named exactly, which the installer reads
     * from the repository; otherwise an image's file. */
    if (o->image_from)
    {
        char *file = NULL;
        bool  sealed = false;

        if (!image || !snapshot_exact(image, &exact, &file, &sealed) || !exact)
        {
            if (image && !exact)
            {
                rs_error("--image-from: %s is not a snapshot in a repository, which the "
                         "installer is to read: name one, REPO::NAME", image);
            } else if (!image)
            {
                rs_error("--image-from: name the snapshot the installer is to read, "
                         "REPO::NAME");
            }
            free(file);
            return RESTATE_EXIT_TROUBLE;
        }
        free(file);
        image = exact;
        /* Whether the kit's restate can check signatures is the snapshot's
         * to say; read once more below, with the rest. */
        {
            struct rs_jval m;
            bool           oi;
            bool           kn;

            if (!machine_for(o, image, &m, NULL, &oi, &kn, NULL) ||
                !from_prepare(o, exact, sealed, kn,
                              rs_jobject_str(rs_jobject_get(&m, "system"), "kernel_name"), &fo))
            {
                rs_jval_free(&m);
                free(exact);
                return RESTATE_EXIT_TROUBLE;
            }
            rs_jval_free(&m);
        }
    } else if (!from_a_file(image))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    if (!firmware_ok(o) || !first_boot_read(o, &fb))
    {
        first_boot_free(fb, o->nfirst_boot);
        from_free(&fo);
        free(exact);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_clones_init(&clones);
    rs_buf_init(&from);
    if (o->clones)
    {
        rs_buf_init(&err);
        if (!rs_clones_load_file(&clones, o->clones, &err))
        {
            rs_error("--clones: %s", err.data);
            rs_buf_free(&err);
            first_boot_free(fb, o->nfirst_boot);
            from_free(&fo);
            free(exact);
            return RESTATE_EXIT_TROUBLE;
        }
        rs_buf_free(&err);
        rs_escape(&from, o->clones);
    }
    if (!machine_for(o, image, &machine, &packages, &old_image, &knows, &created) ||
        !retarget(o, &machine, &firmware) || !trust_for(o, knows, true, &trust, &keyring))
    {
        rs_jval_free(&machine);
        rs_jval_free(&packages);
        free(created);
        rs_clones_free(&clones);
        rs_buf_free(&from);
        first_boot_free(fb, o->nfirst_boot);
        from_free(&fo);
        free(exact);
        return RESTATE_EXIT_TROUBLE;
    }
    snapshot = o->exact_versions ? rs_repo_snapshot_name(created) : NULL;
    memset(&ao, 0, sizeof(ao));
    ao.snapshot = snapshot;
    ao.trust = trust;
    ao.trust_keyring = keyring;
    ao.old_image = old_image;
    ao.target = target_of(o);
    ao.firmware = firmware;
    ao.keep_macs = o->vm_mac && strcmp(o->vm_mac, "keep") == 0;
    ao.image = image;
    ao.version = RESTATE_VERSION;
    ao.packages = packages.type == RS_JOBJECT ? &packages : NULL;
    ao.image_at = o->image_at;
    ao.clones = o->clones ? &clones : NULL;
    ao.clones_from = from.data;
    ao.first_boot = fb;
    ao.nfirst_boot = o->nfirst_boot;
    ao.from = o->image_from ? &fo.f : NULL;
    /* gpg, on a new BSD system, is a package to install first: wanted
     * where what the image is read with is OpenPGP's. */
    ao.gpg_needed = keyring != NULL ||
                    (o->image_decrypt_with &&
                     rs_seal_file_kind(o->image_decrypt_with) != RS_SEAL_SECRET);
    ao.sets_url = o->sets_url;
    rs_buf_init(&site);
    rs_buf_init(&site_name);
    ao.site_set = o->site_set ? &site : NULL;
    ao.site_name = &site_name;
    rs_buf_init(&text);
    rs_buf_init(&err);
    ok = rs_autoinstall(&machine, &ao, &text, &err);
    first_boot_free(fb, o->nfirst_boot);
    from_free(&fo);
    free(exact);
    rs_clones_free(&clones);
    rs_buf_free(&from);
    rs_jval_free(&machine);
    rs_jval_free(&packages);
    free(trust);
    free(keyring);
    free(created);
    free(snapshot);
    if (ok && o->site_set && site.len == 0)
    {
        rs_buf_addstr(&err, "--site-set is for OpenBSD's install.conf, with --image-from, "
                            "--image-at or --first-boot");
        ok = false;
    }
    if (!ok)
    {
        rs_error("%s", err.data);
        rs_buf_free(&err);
        rs_buf_free(&text);
        rs_buf_free(&site);
        rs_buf_free(&site_name);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    rc = site_set_write(o, &site, site_name.data);
    rs_buf_free(&site);
    rs_buf_free(&site_name);
    return rc == RESTATE_EXIT_OK ? emit(o, &text) : (rs_buf_free(&text), rc);
}

OUTPUT_HELD_BEGIN
int rs_cmd_classify(const struct rs_options *o)
{
    struct rs_rules rules;
    struct output   out;
    struct rs_buf   shown;
    const char     *os_used;
    size_t          i;
    int             status = RESTATE_EXIT_OK;

    if (!load_rules(o, &rules, &os_used))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    if (!output_open(o, &out))
    {
        rs_rules_free(&rules);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_init(&shown);
    for (i = 0; i < o->nargs; i++)
    {
        const char   *path = o->args[i];
        long          which;
        enum rs_class cls;

        rs_buf_reset(&shown);
        rs_escape(&shown, path);
        if (!rs_path_is_clean(path))
        {
            rs_error("%s: not a clean absolute path (no \".\", \"..\" or \"//\")",
                     shown.data);
            status = RESTATE_EXIT_TROUBLE;
            continue;
        }
        cls = rs_rules_classify(&rules, path, &which);
        if (which < 0)
        {
            (void)fprintf(out.fp, "%s\t%s\t(no rule matched; state by default)\n",
                          rs_class_name(cls), shown.data);
        } else
        {
            const struct rs_rule *r = &rules.rules[which];

            (void)fprintf(out.fp, "%s\t%s\t%s %s (%s)\n", rs_class_name(cls),
                          shown.data, rs_class_name(r->cls), r->pattern, r->source);
        }
    }
    rs_buf_free(&shown);
    rs_rules_free(&rules);
    if (!output_close(&out, true))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    return status;
}

OUTPUT_HELD_END

int rs_cmd_rules(const struct rs_options *o)
{
    struct rs_rules rules;
    struct output   out;
    const char     *os_used;
    bool            ok;

    if (!load_rules(o, &rules, &os_used))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    if (!output_open(o, &out))
    {
        rs_rules_free(&rules);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_rules_write(&rules, out.fp);
    ok = output_close(&out, !ferror(out.fp));
    rs_rules_free(&rules);
    return ok ? RESTATE_EXIT_OK : RESTATE_EXIT_TROUBLE;
}

/* The command `o` names, run. */
static int dispatch(const struct rs_options *o)
{
    switch (o->command)
    {
    case CMD_CAPTURE:
        return rs_cmd_capture(o);
    case CMD_SCAN:
        return rs_cmd_scan(o);
    case CMD_DIFF:
        return rs_cmd_diff(o);
    case CMD_VERIFY:
        return rs_cmd_verify(o);
    case CMD_SIGN:
        return rs_cmd_sign(o);
    case CMD_RESTORE:
        return rs_cmd_restore(o);
    case CMD_MACHINE:
        return rs_cmd_machine(o);
    case CMD_PACKAGES:
        return rs_cmd_packages(o);
    case CMD_INSTALLER:
        return rs_cmd_installer(o);
    case CMD_BASELINE:
        return rs_cmd_baseline(o);
    case CMD_BUILDSHEET:
        return rs_cmd_buildsheet(o);
    case CMD_AUTOINSTALL:
        return rs_cmd_autoinstall(o);
    case CMD_CLASSIFY:
        return rs_cmd_classify(o);
    case CMD_RULES:
        return rs_cmd_rules(o);
    case CMD_INIT:
        return rs_cmd_init(o);
    case CMD_KEYGEN:
        return rs_cmd_keygen(o);
    case CMD_SNAPSHOTS:
        return rs_cmd_snapshots(o);
    case CMD_PRUNE:
        return rs_cmd_prune(o);
    case CMD_REPACK:
        return rs_cmd_repack(o);
    case CMD_REKEY:
        return rs_cmd_rekey(o);
    case CMD_PROTECT:
        return rs_cmd_protect(o);
    case CMD_CHECK:
        return rs_cmd_check(o);
    case CMD_EXPORT:
        return rs_cmd_export(o);
    case CMD_STATUS:
        return rs_cmd_status(o);
    case CMD_LIST:
        return rs_cmd_list(o);
    case CMD_COPY:
        return rs_cmd_copy(o);
    case CMD_INGEST:
        return rs_cmd_ingest(o);
    case CMD_DU:
        return rs_cmd_du(o);
    case CMD_REPOS:
        return rs_cmd_repos(o);
    case CMD_DESTROY:
        return rs_cmd_destroy(o);
    case CMD_ESTIMATE:
        return rs_cmd_estimate(o);
    case CMD_FEATURES:
        return rs_cmd_features(o);
    case CMD_RUN:
        rs_error("run: a job cannot run another job");
        return RESTATE_EXIT_TROUBLE;
    case CMD_NONE:
    case CMD_COUNT:
    default:
        rs_error("no command given");
        return RESTATE_EXIT_TROUBLE;
    }
}

/* The passphrase, read once from `fd` -- to its end, or its first line --
 * and held for every gpg the run starts; `from` says where, in a message. */
static bool read_passphrase(int fd, const char *from)
{
    char    buf[1024];
    size_t  len = 0;
    ssize_t n;

    while (len < sizeof(buf) - 1 && (n = read(fd, buf + len, sizeof(buf) - 1 - len)) != 0)
    {
        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        if (n < 0)
        {
            rs_error("%s: %s", from, strerror(errno));
            return false;
        }
        len += (size_t)n;
        if (memchr(buf, '\n', len))
        {
            break;
        }
    }
    buf[len] = '\0';
    buf[strcspn(buf, "\r\n")] = '\0';
    rs_pgp_set_passphrase(buf);
    {
        volatile char *v = buf;
        size_t         i;

        for (i = 0; i < sizeof(buf); i++)
        {
            v[i] = '\0';
        }
    }
    return true;
}

/*
 * The secrets the run is given, taken before it starts: the passphrase, from
 * --passphrase-fd or a job's passphrase_file, and the key --decrypt-with
 * names, imported. False, having said why, if one cannot be.
 */
static bool take_secrets(const struct rs_options *o)
{
    struct rs_buf err;
    bool          ok = true;

    if (o->passphrase_given)
    {
        char *from = rs_xasprintf("--passphrase-fd %d", o->passphrase_fd);

        ok = read_passphrase(o->passphrase_fd, from);
        free(from);
    } else if (o->passphrase_file)
    {
        int fd = open(o->passphrase_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

        if (fd < 0)
        {
            rs_error("passphrase_file %s: %s", o->passphrase_file, strerror(errno));
            return false;
        }
        ok = read_passphrase(fd, o->passphrase_file);
        (void)close(fd);
    }
    if (ok && o->ndecrypt_with > 0)
    {
        /* Each to its own: restate's post-quantum secret keys (keygen's .sec
         * files) held here, OpenPGP's imported for gpg. Both may be given,
         * for a repository sealed both ways over its life. */
        const char **pq = rs_xcalloc(o->ndecrypt_with, sizeof(*pq));
        const char **pgp = rs_xcalloc(o->ndecrypt_with, sizeof(*pgp));
        size_t       npq = 0;
        size_t       npgp = 0;
        size_t       k;

        for (k = 0; k < o->ndecrypt_with; k++)
        {
            enum rs_seal_file kind = rs_seal_file_kind(o->decrypt_with[k]);

            if (kind == RS_SEAL_PUBLIC)
            {
                rs_error("--decrypt-with %s: a public key; give its secret half, the .sec file",
                         o->decrypt_with[k]);
                ok = false;
            } else if (kind == RS_SEAL_SECRET)
            {
                pq[npq++] = o->decrypt_with[k];
            } else
            {
                pgp[npgp++] = o->decrypt_with[k];
            }
        }
        rs_buf_init(&err);
        if (ok && npq > 0 && !rs_seal_use_secret_keys(pq, npq, &err))
        {
            rs_error("--decrypt-with %s", err.data);
            ok = false;
        }
        if (ok && npgp > 0 && !rs_pgp_use_secret_key(pgp, npgp, &err))
        {
            rs_error("--decrypt-with: %s", err.data);
            ok = false;
        }
        rs_buf_free(&err);
        free(pq);
        free(pgp);
    }
    return ok;
}

/*
 * Opens --progress-file: made at once, with nothing in it, and readable as
 * --result is; NULL, having said why, if it cannot be.
 */
static FILE *progress_open(const struct rs_options *o)
{
    char *tmp = NULL;
    int   fd = rs_result_open(o->progress_file, o->report_group, &tmp);
    FILE *fp = NULL;

    if (fd < 0)
    {
        return NULL;
    }
    if (rename(tmp, o->progress_file) == 0)
    {
        fp = fdopen(fd, "w");
    }
    if (!fp)
    {
        rs_error("%s: %s", o->progress_file, strerror(errno));
        (void)unlink(tmp);
        (void)close(fd);
    }
    free(tmp);
    return fp;
}

int rs_cmd_run(const struct rs_options *given)
{
    struct rs_job            job;
    const struct rs_options *o = given;
    FILE                    *progress = NULL;
    int                      status;

    rs_job_init(&job);
    if (given->command == CMD_RUN)
    {
        status = rs_job_load(given, &job);
        if (status != RESTATE_EXIT_OK)
        {
            rs_job_free(&job);
            return status;
        }
        o = &job.opts;
    }
    rs_image_set_stage_dir(o->tmpdir);
    rs_repo_set_no_lock(o->no_lock);
    rs_remote_configure(o->repository_token_file, o->repository_ca_file, o->repository_pins,
                        o->nrepository_pins);
    rs_result_begin(rs_command_name(o->command));
    rs_progress_enable(o->progress);
    if (o->progress_file)
    {
        progress = progress_open(o);
        if (!progress)
        {
            rs_result_end();
            rs_job_free(&job);
            return RESTATE_EXIT_TROUBLE;
        }
        rs_progress_json(progress);
    } else if (o->progress_json)
    {
        rs_progress_json(stderr);
    }
    if (given->command == CMD_RUN)
    {
        rs_jobj_str(rs_result(), "job", given->args[0]);
    }
    /* Taken once the result is begun, so that whoever reads it learns why
     * the run did not start. */
    status = take_secrets(o) ? dispatch(o) : RESTATE_EXIT_TROUBLE;
    /* A proxy that would open no session -- busy with a capture or a prune,
     * or at its limit of sessions -- failed the run wherever it was asked,
     * and that is the busy a job tries again after, as on a share. */
    if (status == RESTATE_EXIT_TROUBLE && rs_remote_busy())
    {
        status = RESTATE_EXIT_BUSY;
    }
    rs_progress_finish();
    rs_progress_json(NULL);
    if (progress && fclose(progress) != 0)
    {
        rs_warn("%s: %s", o->progress_file, strerror(errno));
    }
    if (!rs_result_write(status, o->result, o->report_group) && status == RESTATE_EXIT_OK)
    {
        status = RESTATE_EXIT_TROUBLE;
    }
    /* The key goes before a held signal ends restate, which would leave it. */
    rs_pgp_forget_secret_key();
    rs_seal_forget_secret_keys();
    let_stops();
    rs_pgp_set_passphrase(NULL);
    rs_image_set_stage_dir(NULL);
    rs_job_free(&job);
    return status;
}
