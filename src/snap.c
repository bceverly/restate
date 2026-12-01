/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "snap.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "run.h"

#ifdef __FreeBSD__
#define RS_SNAP_UFS_HERE true
#else
#define RS_SNAP_UFS_HERE false
#endif

#ifdef _WIN32
#define RS_SNAP_VSS_HERE true
#else
#define RS_SNAP_VSS_HERE false
#endif
#ifdef __APPLE__
#define RS_SNAP_APFS_HERE true
#include "fda.h"
#else
#define RS_SNAP_APFS_HERE false
#endif

/* macOS's Data volume, where what changes is, and the firmlinks that reach
 * it from the system volume. */
#define DATA_VOLUME "/System/Volumes/Data"
#define FIRMLINKS   "/usr/share/firmlinks"

/* What tmutil names the snapshot it makes on each volume. */
#define TM_PREFIX "com.apple.TimeMachine."
#define TM_SUFFIX ".local"

/* tmutil's date, YYYY-MM-DD-HHMMSS. */
#define TM_DATE_LEN 17

/* What removing a snapshot, or unmounting one, is tried, a second apart:
 * Linux unmounts the one the walk had mounted first, and may find it busy a
 * moment longer; so may FreeBSD a UFS snapshot's mount. */
#define TRIES 3

/* Where UFS snapshots are mounted, a directory to each capture. */
#define UFS_MOUNTS "/var/run"

static char *pretend_base;
static bool  pretend_devices;
static char *pretend_firmlinks;

void rs_snap_pretend(const char *base)
{
    free(pretend_base);
    pretend_base = base ? rs_xstrdup(base) : NULL;
    pretend_devices = false;
    free(pretend_firmlinks);
    pretend_firmlinks = NULL;
}

void rs_snap_pretend_firmlinks(const char *path)
{
    free(pretend_firmlinks);
    pretend_firmlinks = path ? rs_xstrdup(path) : NULL;
}

void rs_snap_pretend_devices(bool on)
{
    pretend_devices = on;
}

char *rs_snap_name(time_t when, pid_t pid)
{
    struct tm tm;
    char      stamp[32];

    if (!gmtime_r(&when, &tm) || strftime(stamp, sizeof(stamp), "%Y%m%dT%H%M%SZ", &tm) == 0)
    {
        (void)snprintf(stamp, sizeof(stamp), "%lld", (long long)when);
    }
    return rs_xasprintf("restate-%s-%ld", stamp, (long)pid);
}

/* Whether `path` is `dir` or beneath it, by whole components. */
static bool beneath(const char *dir, const char *path)
{
    size_t len = strlen(dir);

    if (strcmp(dir, "/") == 0)
    {
        return path[0] == '/';
    }
    return strncmp(dir, path, len) == 0 && (path[len] == '\0' || path[len] == '/');
}

/* `path` (beneath `root`) as the walk names it: "/" for the root. */
static char *tree_of(const char *root, const char *path)
{
    if (strcmp(root, "/") == 0)
    {
        return rs_xstrdup(path);
    }
    return rs_xstrdup(path[strlen(root)] == '\0' ? "/" : path + strlen(root));
}

/* `dir` + "/" + `name`, with no "//" where `dir` is "/". */
static char *join(const char *dir, const char *name)
{
    return rs_xasprintf("%s%s%s", dir, strcmp(dir, "/") == 0 ? "" : "/", name);
}

/* A dataset's name as restate will pass it to zfs: the letters ZFS allows,
 * and nothing zfs could take for an option or a snapshot's. */
static bool dataset_name_ok(const char *name)
{
    size_t i;

    if (name[0] == '\0' || name[0] == '-' || name[0] == '/' ||
        name[strlen(name) - 1] == '/' || strstr(name, "//"))
    {
        return false;
    }
    for (i = 0; name[i]; i++)
    {
        char c = name[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '-' || c == '.' || c == ':' || c == '/'))
        {
            return false;
        }
    }
    return true;
}

/* A dataset's own mount: ZFS, of the dataset's root, not of a snapshot. */
static bool is_dataset(const struct rs_mount *m)
{
    return strcmp(m->type, "zfs") == 0 && !m->part && !strchr(m->source, '@');
}

/* A UFS filesystem's own mount, on FreeBSD, where mksnap_ffs is. */
static bool is_ufs(const struct rs_mount *m)
{
    return strcmp(m->type, "ufs") == 0 && !m->part && (RS_SNAP_UFS_HERE || pretend_base);
}

/* An APFS volume's own mount, on macOS, where tmutil is. */
static bool is_apfs(const struct rs_mount *m)
{
    return strcmp(m->type, "apfs") == 0 && !m->part && (RS_SNAP_APFS_HERE || pretend_base);
}

/* macOS's Data volume, or NULL where there is none: an older macOS, or not
 * macOS. */
/* Windows: another drive than the root's, "/D:" when the root is "/" (the
 * system drive) -- not beneath it, as its path makes it look. */
static bool other_drive(const char *root, const char *path)
{
    bool drive = path[0] == '/' && path[1] != '\0' && path[2] == ':' &&
                 (path[3] == '\0' || path[3] == '/');

    return RS_SNAP_VSS_HERE && drive && strncmp(root, path, 3) != 0;
}

/* An NTFS or ReFS volume, which Windows makes shadow copies of. */
static bool is_vss(const struct rs_mount *m)
{
    return (strcmp(m->type, "ntfs") == 0 || strcmp(m->type, "refs") == 0) && !m->part &&
           (RS_SNAP_VSS_HERE || pretend_base);
}

static const struct rs_mount *data_volume(const struct rs_mount *m, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        if (strcmp(m[i].path, DATA_VOLUME) == 0 && is_apfs(&m[i]))
        {
            return &m[i];
        }
    }
    return NULL;
}

/* The filesystem `name` of `kind` in z, added if it is not there, with its
 * snapshot read through `mountpoint`. Its index. */
static size_t filesystem(struct rs_snap *z, enum rs_snap_kind kind, const char *name,
                         const char *mountpoint)
{
    struct rs_snap_fs *f;
    size_t             i;

    for (i = 0; i < z->nfs; i++)
    {
        if (z->fs[i].kind == kind && strcmp(z->fs[i].name, name) == 0)
        {
            return i;
        }
    }
    z->fs = rs_xreallocarray(z->fs, z->nfs + 1, sizeof(*z->fs));
    f = &z->fs[i];
    memset(f, 0, sizeof(*f));
    f->kind = kind;
    f->name = rs_xstrdup(name);
    f->fd = -1;
    if (pretend_base)
    {
        char *flat = rs_xstrdup(name);
        char *p;

        for (p = flat; *p; p++)
        {
            if (*p == '/')
            {
                *p = '_';
            }
        }
        f->snapdir = rs_xasprintf("%s/%s", pretend_base, flat);
        free(flat);
    } else if (kind == RS_SNAP_ZFS)
    {
        char *dot = join(mountpoint, ".zfs/snapshot");

        f->snapdir = join(dot, z->snapshot);
        free(dot);
    } else
    {
        f->snapdir = rs_xasprintf("%s/%zu", z->mounts, i);
    }
    if (kind == RS_SNAP_UFS)
    {
        char *dir = join(mountpoint, ".snap");

        f->file = join(dir, z->snapshot);
        free(dir);
    }
    z->nfs++;
    return i;
}

/* A directory the walk reads in place of `tree`: `dir`, or filesystem
 * `of`'s snapshot where `of` is not SIZE_MAX. Both z's from now on. */
static void source(struct rs_snap *z, char *tree, char *dir, size_t of)
{
    z->owned = rs_xreallocarray(z->owned, z->nowned + 2, sizeof(*z->owned));
    z->owned[z->nowned++] = tree;
    z->owned[z->nowned++] = dir;
    z->sources = rs_xreallocarray(z->sources, z->nsources + 1, sizeof(*z->sources));
    z->of = rs_xreallocarray(z->of, z->nsources + 1, sizeof(*z->of));
    z->sources[z->nsources].tree = tree;
    z->sources[z->nsources].dir = dir;
    z->sources[z->nsources].fd = -1;
    z->of[z->nsources] = of;
    z->nsources++;
}

/* A firmlink's two halves, as /usr/share/firmlinks gives them: the path on
 * the system volume, absolute, and where it leads on the Data volume,
 * relative -- "/Users" and "Users". */
static bool firmlink_ok(const char *at, const char *to)
{
    return at[0] == '/' && at[1] != '\0' && to[0] != '\0' && to[0] != '/' &&
           strstr(at, "..") == NULL && strstr(to, "..") == NULL;
}

/* What the walk of `root` reaches through macOS's firmlinks, read from the
 * snapshot of the Data volume `data`: a firmlink under the root, or the
 * root itself where it is under one (`on_system`: the root is on the
 * system volume). With `one_fs`, none under the root: they lead to
 * another volume, which the walk does not go into. */
static void firmlinks(struct rs_snap *z, const char *root, bool one_fs, bool on_system,
                      const struct rs_mount *data)
{
    FILE  *f = fopen(pretend_firmlinks ? pretend_firmlinks : FIRMLINKS, "re");
    char  *line = NULL;
    size_t cap = 0;

    while (f && getline(&line, &cap, f) > 0)
    {
        char  *tab = strchr(line, '\t');
        char  *to = tab ? tab + 1 : NULL;
        char  *end;
        size_t d;

        if (!to)
        {
            continue;
        }
        *tab = '\0';
        for (end = to; *end != '\0' && *end != '\r' && *end != '\n'; end++)
        {
        }
        *end = '\0';
        if (!firmlink_ok(line, to))
        {
            continue;
        }
        if (on_system && beneath(line, root))
        {
            d = filesystem(z, RS_SNAP_APFS, data->path, data->path);
            source(z, rs_xstrdup("/"),
                   rs_xasprintf("%s/%s%s", z->fs[d].snapdir, to, root + strlen(line)), SIZE_MAX);
        } else if (!one_fs && beneath(root, line) && strcmp(line, root) != 0)
        {
            d = filesystem(z, RS_SNAP_APFS, data->path, data->path);
            source(z, tree_of(root, line), rs_xasprintf("%s/%s", z->fs[d].snapdir, to), SIZE_MAX);
        }
    }
    free(line);
    if (f)
    {
        (void)fclose(f);
    }
}

static int by_tree(const void *a, const void *b)
{
    return strcmp(((const struct rs_scan_source *)a)->tree,
                  ((const struct rs_scan_source *)b)->tree);
}

/* Sorted for the walk's search, with each one's filesystem moved too. */
static void sort_sources(struct rs_snap *z)
{
    struct rs_scan_source *sorted = rs_xreallocarray(NULL, z->nsources, sizeof(*sorted));
    size_t                *of = rs_xreallocarray(NULL, z->nsources, sizeof(*of));
    size_t                 k;

    memcpy(sorted, z->sources, z->nsources * sizeof(*sorted));
    qsort(sorted, z->nsources, sizeof(*sorted), by_tree);
    for (k = 0; k < z->nsources; k++)
    {
        size_t j;

        for (j = 0; j < z->nsources; j++)
        {
            if (z->sources[j].tree == sorted[k].tree)
            {
                of[k] = z->of[j];
            }
        }
    }
    free(z->sources);
    free(z->of);
    z->sources = sorted;
    z->of = of;
}

bool rs_snap_plan(const char *root, const struct rs_mount *m, size_t n, bool one_fs,
                  const char *snapshot, struct rs_snap *z, struct rs_buf *err)
{
    const struct rs_mount *cover = NULL;
    const struct rs_mount *data = data_volume(m, n);
    bool                   on_system = false;
    size_t                 i;

    memset(z, 0, sizeof(*z));
    z->snapshot = rs_xstrdup(snapshot);
    z->mounts = join(UFS_MOUNTS, snapshot);
    /* The mount the root itself is on: the longest at or above it. */
    for (i = 0; i < n; i++)
    {
        if (beneath(m[i].path, root) && (!cover || strlen(m[i].path) > strlen(cover->path)))
        {
            cover = &m[i];
        }
    }
    for (i = 0; i < n; i++)
    {
        const struct rs_mount *at = &m[i];
        bool                   is_root = at == cover;
        size_t                 d;

        if (!is_root && (one_fs || !beneath(root, at->path) || strcmp(at->path, root) == 0 ||
                         rs_mount_remote_type(at->type) || other_drive(root, at->path)))
        {
            continue;
        }
        /* macOS's system volume: sealed, a snapshot already, and read as it
         * is; what of it changes is through the firmlinks, below. */
        if (data && is_apfs(at) && strcmp(at->path, "/") == 0)
        {
            on_system = on_system || is_root;
            continue;
        }
        if (is_dataset(at) && !dataset_name_ok(at->source))
        {
            rs_buf_addf(err, "--from-snapshot: %s is mounted from \"%s\", which is not a ZFS "
                             "dataset's name restate will pass to zfs", at->path, at->source);
            rs_snap_free(z);
            return false;
        }
        if (!is_dataset(at) && !is_ufs(at) && !is_apfs(at) && !is_vss(at))
        {
            z->live = rs_xreallocarray(z->live, z->nlive + 1, sizeof(*z->live));
            z->live[z->nlive++] = rs_xstrdup(is_root ? root : at->path);
            if (!is_root)
            {
                source(z, tree_of(root, at->path), rs_xstrdup(at->path), SIZE_MAX);
            }
            continue;
        }
        d = is_dataset(at) ? filesystem(z, RS_SNAP_ZFS, at->source, at->path)
            : is_ufs(at)   ? filesystem(z, RS_SNAP_UFS, at->path, at->path)
            : is_vss(at)   ? filesystem(z, RS_SNAP_VSS, at->path, at->path)
                           : filesystem(z, RS_SNAP_APFS, at->path, at->path);
        if (is_root)
        {
            /* The root may be a directory inside the filesystem. */
            const char *rest = strcmp(at->path, "/") == 0 ? root : root + strlen(at->path);
            bool        whole = rest[0] == '\0' || strcmp(rest, "/") == 0;

            source(z, rs_xstrdup("/"),
                   rs_xasprintf("%s%s", z->fs[d].snapdir, whole ? "" : rest),
                   whole ? d : SIZE_MAX);
        } else
        {
            source(z, tree_of(root, at->path), rs_xstrdup(z->fs[d].snapdir), d);
        }
    }
    if (data)
    {
        firmlinks(z, root, one_fs, on_system, data);
    }
    if (z->nfs == 0)
    {
        rs_buf_addf(err, "--from-snapshot: nothing at or under %s is on ZFS%s%s", root,
                    RS_SNAP_UFS_HERE    ? " or UFS"
                    : RS_SNAP_APFS_HERE ? " or APFS"
                    : RS_SNAP_VSS_HERE  ? ", NTFS or ReFS"
                                        : "",
                    one_fs ? " (--one-file-system: only its own filesystem)" : "");
        rs_snap_free(z);
        return false;
    }
    sort_sources(z);
    return true;
}

/* Whether source `k` reads filesystem `i`'s snapshot: all of it, or a
 * directory in it. */
static bool reads(const struct rs_snap *z, size_t k, size_t i)
{
    return z->of[k] == i || beneath(z->fs[i].snapdir, z->sources[k].dir);
}

bool rs_snap_keep(struct rs_snap *z, bool (*wanted)(const char *tree, const void *ctx),
                  const void *ctx, struct rs_buf *err)
{
    size_t *now = rs_xreallocarray(NULL, z->nfs ? z->nfs : 1, sizeof(*now));
    size_t  kept = 0;
    size_t  i;
    size_t  k;

    /* The sources first: their strings stay in owned, freed with z. */
    for (k = 0; k < z->nsources; k++)
    {
        if (strcmp(z->sources[k].tree, "/") == 0 || wanted(z->sources[k].tree, ctx))
        {
            z->sources[kept] = z->sources[k];
            z->of[kept++] = z->of[k];
        }
    }
    z->nsources = kept;
    /* Then the filesystems, renumbered. */
    kept = 0;
    for (i = 0; i < z->nfs; i++)
    {
        bool used = false;

        for (k = 0; k < z->nsources && !used; k++)
        {
            used = reads(z, k, i);
        }
        if (used)
        {
            now[i] = kept;
            z->fs[kept++] = z->fs[i];
        } else
        {
            now[i] = SIZE_MAX;
            free(z->fs[i].name);
            free(z->fs[i].snapdir);
            free(z->fs[i].file);
            free(z->fs[i].md);
        }
    }
    for (k = 0; k < z->nsources; k++)
    {
        z->of[k] = z->of[k] == SIZE_MAX ? SIZE_MAX : now[z->of[k]];
    }
    z->nfs = kept;
    free(now);
    if (kept == 0)
    {
        rs_buf_addstr(err, "--from-snapshot: nothing the rules leave in is on a filesystem "
                           "restate can snapshot");
        return false;
    }
    return true;
}

void rs_snap_describe(const struct rs_snap *z, struct rs_buf *out)
{
    /* By rs_snap_kind. */
    static const char *const one[] = { "ZFS dataset", "UFS filesystem", "APFS volume",
                                       "NTFS or ReFS volume" };
    size_t                   count[sizeof(one) / sizeof(one[0])] = { 0 };
    size_t                   kinds = 0;
    size_t                   said = 0;
    size_t                   i;

    for (i = 0; i < z->nfs; i++)
    {
        if ((size_t)z->fs[i].kind < sizeof(count) / sizeof(count[0]))
        {
            kinds += count[z->fs[i].kind]++ == 0 ? 1 : 0;
        }
    }
    for (i = 0; i < sizeof(count) / sizeof(count[0]); i++)
    {
        if (count[i] > 0)
        {
            said++;
            rs_buf_addf(out, "%s%zu %s%s",
                        said == 1      ? ""
                        : said == kinds ? " and "
                                        : ", ",
                        count[i], one[i], count[i] == 1 ? "" : "s");
        }
    }
}

/* Program `p`, with `argv`; its standard output in `out` if that is not
 * NULL, and where it fails, its standard error (or its exit status) in
 * `why`. */
static bool tool(enum rs_program p, char *const argv[], struct rs_buf *out, struct rs_buf *why)
{
    struct rs_buf errtext;
    int           code = 0;
    bool          ok;

    rs_buf_init(&errtext);
    ok = rs_run(p, argv, out, &errtext, &code, why);
    if (ok && code != 0)
    {
        size_t len = errtext.len;

        while (len > 0 && (errtext.data[len - 1] == '\n' || errtext.data[len - 1] == ' '))
        {
            len--;
        }
        if (len > 0)
        {
            rs_buf_add(why, errtext.data, len);
        } else
        {
            rs_buf_addf(why, "exit status %d", code);
        }
        ok = false;
    }
    rs_buf_free(&errtext);
    return ok;
}

/* Whether restate has program `p` to run; says where it looked if not. */
static bool have(enum rs_program p, const char *where, struct rs_buf *err)
{
    if (rs_program_path(p))
    {
        return true;
    }
    rs_buf_addf(err, "--from-snapshot: there is no %s that restate would run (%s: root's, and "
                     "writable by no one else)", rs_program_name(p), where);
    return false;
}

/* The pool a dataset is in: its name up to the first '/'. */
static size_t pool_len(const char *name)
{
    return strcspn(name, "/");
}

static bool same_pool(const char *a, const char *b)
{
    return pool_len(a) == pool_len(b) && strncmp(a, b, pool_len(a)) == 0;
}

/* The strings of a NULL-terminated `argv`, not argv itself. */
static void free_args(char **argv)
{
    size_t i;

    for (i = 0; argv[i]; i++)
    {
        free(argv[i]);
    }
}

static void free_argv(char **argv)
{
    free_args(argv);
    free(argv);
}

/* One zfs snapshot for each pool, atomic across its datasets. */
static bool zfs_take(struct rs_snap *z, struct rs_buf *err)
{
    size_t i;
    size_t k;

    for (i = 0; i < z->nfs; i++)
    {
        const char   *pool = z->fs[i].name;
        size_t        argc = 0;
        char        **argv;
        struct rs_buf why;
        bool          ok;

        if (z->fs[i].kind != RS_SNAP_ZFS || z->fs[i].taken)
        {
            continue;
        }
        argv = rs_xreallocarray(NULL, z->nfs + 6, sizeof(*argv));
        argv[argc++] = rs_xstrdup("zfs");
        argv[argc++] = rs_xstrdup("snapshot");
        argv[argc++] = rs_xstrdup("-o");
        argv[argc++] = rs_xasprintf("restate:capture=%s", z->snapshot);
        for (k = i; k < z->nfs; k++)
        {
            if (z->fs[k].kind == RS_SNAP_ZFS && same_pool(z->fs[k].name, pool))
            {
                argv[argc++] = rs_xasprintf("%s@%s", z->fs[k].name, z->snapshot);
            }
        }
        argv[argc] = NULL;
        rs_buf_init(&why);
        ok = tool(RS_PROG_ZFS, argv, NULL, &why);
        free_argv(argv);
        if (!ok)
        {
            rs_buf_addf(err, "zfs snapshot of %.*s: %s", (int)pool_len(pool), pool,
                        why.data ? why.data : "");
            rs_buf_free(&why);
            return false;
        }
        rs_buf_free(&why);
        for (k = i; k < z->nfs; k++)
        {
            if (z->fs[k].kind == RS_SNAP_ZFS && same_pool(z->fs[k].name, pool))
            {
                z->fs[k].taken = true;
            }
        }
    }
    return true;
}

/* A filesystem's .snap, where mksnap_ffs puts a snapshot: made as newfs
 * makes it -- root's, group operator, 0775 -- where it is not there. One
 * there already has to be a directory of restate's own user, which is
 * root. Reached from the filesystem's root, a mount point, and never
 * through a symlink; what is made is changed through a descriptor on it,
 * so nothing put in its place meanwhile is. */
static bool snap_dir(const struct rs_snap_fs *f, struct rs_buf *err)
{
    char       *dir = join(f->name, ".snap");
    int         top = open(f->name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int         fd = -1;
    bool        made = false;
    bool        ok = false;
    struct stat st;

    if (top < 0)
    {
        rs_buf_addf(err, "%s: %s", f->name, strerror(errno));
        free(dir);
        return false;
    }
    if (mkdirat(top, ".snap", 0775) == 0)
    {
        made = true;
    } else if (errno != EEXIST)
    {
        rs_buf_addf(err, "%s: %s", dir, strerror(errno));
        (void)close(top);
        free(dir);
        return false;
    }
    fd = openat(top, ".snap", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st) != 0 || st.st_uid != geteuid())
    {
        rs_buf_addf(err, "%s: not root's directory, where UFS keeps its snapshots", dir);
    } else if (made && geteuid() == 0)
    {
        const struct group *g = getgrnam("operator");

        ok = fchown(fd, 0, g ? g->gr_gid : 0) == 0 && (g || fchmod(fd, 0700) == 0);
        if (!ok)
        {
            rs_buf_addf(err, "%s: %s", dir, strerror(errno));
        }
    } else
    {
        ok = true;
    }
    if (fd >= 0)
    {
        (void)close(fd);
    }
    (void)close(top);
    free(dir);
    return ok;
}

/* Whether `s` is a memory disk's name, as mdconfig prints it: "md" and its
 * unit. */
static bool md_name(const char *s)
{
    size_t i;

    if (strncmp(s, "md", 2) != 0 || s[2] == '\0')
    {
        return false;
    }
    for (i = 2; s[i]; i++)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            return false;
        }
    }
    return true;
}

/* One UFS filesystem's snapshot: made with mksnap_ffs, attached read-only
 * and mounted read-only, for the walk -- or, pretending, made alone. */
static bool ufs_take(struct rs_snap_fs *f, struct rs_buf *err)
{
    char         *argv[10];
    struct rs_buf why;
    struct rs_buf out;
    bool          ok;

    if (!snap_dir(f, err))
    {
        return false;
    }
    rs_buf_init(&why);
    argv[0] = rs_xstrdup("mksnap_ffs");
    argv[1] = rs_xstrdup(f->file);
    argv[2] = NULL;
    ok = tool(RS_PROG_MKSNAP_FFS, argv, NULL, &why);
    free(argv[0]);
    free(argv[1]);
    if (!ok)
    {
        rs_buf_addf(err, "mksnap_ffs %s: %s", f->file, why.data ? why.data : "");
        rs_buf_free(&why);
        return false;
    }
    f->taken = true;
    if (pretend_base && !pretend_devices)
    {
        rs_buf_free(&why);
        return true;
    }
    /* Attached read-only, so nothing can write to it. */
    rs_buf_init(&out);
    argv[0] = rs_xstrdup("mdconfig");
    argv[1] = rs_xstrdup("-a");
    argv[2] = rs_xstrdup("-t");
    argv[3] = rs_xstrdup("vnode");
    argv[4] = rs_xstrdup("-o");
    argv[5] = rs_xstrdup("readonly");
    argv[6] = rs_xstrdup("-f");
    argv[7] = rs_xstrdup(f->file);
    argv[8] = NULL;
    ok = tool(RS_PROG_MDCONFIG, argv, &out, &why);
    free_args(argv);
    if (ok)
    {
        size_t len = out.len;

        while (len > 0 && (out.data[len - 1] == '\n' || out.data[len - 1] == ' '))
        {
            len--;
        }
        f->md = rs_xstrndup(out.data ? out.data : "", len);
        if (!md_name(f->md))
        {
            rs_buf_addf(&why, "it said \"%s\", not a memory disk's name", f->md);
            free(f->md);
            f->md = NULL;
            ok = false;
        }
    }
    rs_buf_free(&out);
    if (!ok)
    {
        rs_buf_addf(err, "mdconfig -a -f %s: %s", f->file, why.data ? why.data : "");
        rs_buf_free(&why);
        return false;
    }
    if (mkdir(f->snapdir, 0700) != 0)
    {
        rs_buf_addf(err, "%s: %s", f->snapdir, strerror(errno));
        rs_buf_free(&why);
        return false;
    }
    argv[0] = rs_xstrdup("mount");
    argv[1] = rs_xstrdup("-t");
    argv[2] = rs_xstrdup("ufs");
    argv[3] = rs_xstrdup("-o");
    argv[4] = rs_xstrdup("ro");
    argv[5] = rs_xasprintf("/dev/%s", f->md);
    argv[6] = rs_xstrdup(f->snapdir);
    argv[7] = NULL;
    rs_buf_reset(&why);
    ok = tool(RS_PROG_MOUNT, argv, NULL, &why);
    free_args(argv);
    if (!ok)
    {
        rs_buf_addf(err, "mount /dev/%s %s: %s", f->md, f->snapdir, why.data ? why.data : "");
        rs_buf_free(&why);
        return false;
    }
    f->mounted = true;
    rs_buf_free(&why);
    return true;
}

char *rs_snap_parse_tmutil_date(const char *text)
{
    const char *p;

    for (p = text ? strstr(text, "date: ") : NULL; p; p = strstr(p + 1, "date: "))
    {
        const char *d = p + 6;
        size_t      i;
        bool        ok = strlen(d) >= TM_DATE_LEN;

        /* YYYY-MM-DD-HHMMSS: digits, with dashes at 4, 7 and 10. */
        for (i = 0; ok && i < TM_DATE_LEN; i++)
        {
            ok = (i == 4 || i == 7 || i == 10) ? d[i] == '-' : d[i] >= '0' && d[i] <= '9';
        }
        if (ok && (d[TM_DATE_LEN] == '\0' || d[TM_DATE_LEN] == '\n' || d[TM_DATE_LEN] == ' ' ||
                   d[TM_DATE_LEN] == '\r'))
        {
            return rs_xstrndup(d, TM_DATE_LEN);
        }
    }
    return NULL;
}

/* The snapshot tmutil made of each volume, by the name it gave them. */
static char *tm_name(const struct rs_snap *z)
{
    return rs_xasprintf("%s%s%s", TM_PREFIX, z->apfs, TM_SUFFIX);
}

/* One tmutil localsnapshot, of every volume Time Machine includes at one
 * moment, each of z's then mounted for the walk -- or, pretending, taken
 * alone. */
static bool apfs_take(struct rs_snap *z, struct rs_buf *err)
{
    char         *argv[8];
    char         *name;
    struct rs_buf why;
    struct rs_buf out;
    size_t        i;
    bool          ok;

    rs_buf_init(&why);
    rs_buf_init(&out);
    argv[0] = rs_xstrdup("tmutil");
    argv[1] = rs_xstrdup("localsnapshot");
    argv[2] = NULL;
    ok = tool(RS_PROG_TMUTIL, argv, &out, &why);
    free_args(argv);
    if (!ok)
    {
        rs_buf_addf(err, "tmutil localsnapshot: %s (macOS took no snapshot; `sudo tmutil "
                         "localsnapshot` run by hand fails the same way where this Mac takes "
                         "none at all)", why.data ? why.data : "");
        rs_buf_free(&why);
        rs_buf_free(&out);
        return false;
    }
    z->apfs = rs_snap_parse_tmutil_date(out.data);
    if (!z->apfs && pretend_base)
    {
        z->apfs = rs_xstrdup("2026-01-01-000000");
    }
    if (!z->apfs)
    {
        rs_buf_addf(err, "tmutil localsnapshot said \"%s\", not the date of the snapshot it "
                         "made", out.data ? out.data : "");
        rs_buf_free(&why);
        rs_buf_free(&out);
        return false;
    }
    rs_buf_free(&out);
    for (i = 0; i < z->nfs; i++)
    {
        z->fs[i].taken = z->fs[i].taken || z->fs[i].kind == RS_SNAP_APFS;
    }
    if (pretend_base && !pretend_devices)
    {
        rs_buf_free(&why);
        return true;
    }
    name = tm_name(z);
    for (i = 0; ok && i < z->nfs; i++)
    {
        struct rs_snap_fs *f = &z->fs[i];

        if (f->kind != RS_SNAP_APFS)
        {
            continue;
        }
        if (mkdir(f->snapdir, 0700) != 0)
        {
            rs_buf_addf(err, "%s: %s", f->snapdir, strerror(errno));
            ok = false;
            break;
        }
        /* Read-only, as every snapshot is; and not shown in the Finder. */
        argv[0] = rs_xstrdup("mount_apfs");
        argv[1] = rs_xstrdup("-s");
        argv[2] = rs_xstrdup(name);
        argv[3] = rs_xstrdup("-o");
        argv[4] = rs_xstrdup("nobrowse");
        argv[5] = rs_xstrdup(f->name);
        argv[6] = rs_xstrdup(f->snapdir);
        argv[7] = NULL;
        rs_buf_reset(&why);
        ok = tool(RS_PROG_MOUNT_APFS, argv, NULL, &why);
        free_args(argv);
        if (ok)
        {
            f->mounted = true;
        } else
        {
            rs_buf_addf(err, "mount_apfs -s %s %s: %s (tmutil snapshots only the volumes Time "
                             "Machine includes; leave %s out with --exclude)",
                        name, f->name, why.data ? why.data : "", f->name);
        }
    }
    free(name);
    rs_buf_free(&why);
    return ok;
}

/* ---- Windows' volume shadow copies -------------------------------------- */

static bool tries(enum rs_program p, char *const argv[], struct rs_buf *why);
static void undone(struct rs_buf *err, const char *what, const struct rs_buf *why,
                   const char *command);
static void leftover(struct rs_snap_leftover **out, size_t *n, char *name, char *remove);

/* Where each shadow copy restate takes is written down until it is deleted,
 * so that one a capture left behind (it was killed) is found and said. */
#define VSS_RECORDS "/var/lib/restate/vss"

static bool guid_ok(const char *s)
{
    size_t i;

    if (strlen(s) != 38 || s[0] != '{' || s[37] != '}')
    {
        return false;
    }
    for (i = 1; i < 37; i++)
    {
        bool dash = i == 9 || i == 14 || i == 19 || i == 24;
        char c = s[i];

        if (dash ? c != '-'
                 : !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
        {
            return false;
        }
    }
    return true;
}

bool rs_snap_parse_vss(const char *text, char **id, char **device)
{
    static const char prefix[] = "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy";
    const char       *sp;
    const char       *dev;
    size_t            n;
    size_t            i;
    struct rs_buf     b;

    *id = NULL;
    *device = NULL;
    if (!text)
    {
        return false;
    }
    while (*text == ' ' || *text == '\r' || *text == '\n')
    {
        text++;
    }
    sp = strchr(text, ' ');
    if (!sp || sp - text != 38)
    {
        return false;
    }
    *id = rs_xstrndup(text, 38);
    dev = sp + 1;
    n = strcspn(dev, "\r\n");
    if (!guid_ok(*id) || n <= sizeof(prefix) - 1 || strncmp(dev, prefix, sizeof(prefix) - 1) != 0)
    {
        free(*id);
        *id = NULL;
        return false;
    }
    for (i = sizeof(prefix) - 1; i < n; i++)
    {
        if (dev[i] < '0' || dev[i] > '9')
        {
            free(*id);
            *id = NULL;
            return false;
        }
    }
    rs_buf_init(&b);
    for (i = 0; i < n; i++)
    {
        if (dev[i] == '\\')
        {
            rs_buf_addc(&b, '/');
        } else
        {
            rs_buf_addc(&b, dev[i]);
        }
    }
    *device = rs_buf_detach(&b);
    return true;
}

/* The volume a VSS filesystem is, as Win32_ShadowCopy.Create is given it:
 * "C:\" for "/" (the system drive), "D:\" for "/D:". */
static char *vss_volume(const char *name)
{
#ifdef _WIN32
    if (strcmp(name, "/") == 0)
    {
        return rs_xasprintf("%c:\\", rs_win_system_drive()[1]);
    }
#endif
    if (name[0] == '/' && name[1] != '\0' && name[2] == ':')
    {
        return rs_xasprintf("%c:\\", name[1]);
    }
    return rs_xstrdup(name);
}

static char *vss_record(const struct rs_snap *z, size_t i)
{
    return rs_xasprintf("%s/%s.%zu", VSS_RECORDS, z->snapshot, i);
}

/* Source `k` read from what filesystem `i`'s snapshot is now: its device,
 * known only once it is taken. */
static void vss_moved(struct rs_snap *z, const char *was, const char *now)
{
    size_t k;
    size_t n = strlen(was);

    for (k = 0; k < z->nsources; k++)
    {
        const char *dir = z->sources[k].dir;
        size_t      j;

        if (strncmp(dir, was, n) != 0 || (dir[n] != '\0' && dir[n] != '/'))
        {
            continue;
        }
        for (j = 0; j < z->nowned; j++)
        {
            if (z->owned[j] == dir)
            {
                char *old = z->owned[j];

                z->owned[j] = rs_xasprintf("%s%s", now, old + n);
                z->sources[k].dir = z->owned[j];
                free(old);
                break;
            }
        }
    }
}

/* One shadow copy of each volume, by PowerShell's CIM (Windows has no
 * vssadmin create but on its servers) -- each volume's at its own moment,
 * a second or so apart, which VSS's writers make each consistent in. */
static bool vss_take(struct rs_snap *z, struct rs_buf *err)
{
    size_t i;

    if (!pretend_base)
    {
        (void)mkdir("/var/lib/restate", 0700);
        (void)mkdir(VSS_RECORDS, 0700);
    }
    for (i = 0; i < z->nfs; i++)
    {
        struct rs_snap_fs *f = &z->fs[i];
        char              *vol;
        char              *script;
        char              *argv[8];
        char              *id = NULL;
        char              *device = NULL;
        struct rs_buf      out;
        struct rs_buf      why;
        bool               ok;

        if (f->kind != RS_SNAP_VSS)
        {
            continue;
        }
        if (pretend_base && !pretend_devices)
        {
            f->taken = true;
            continue;
        }
        vol = vss_volume(f->name);
        script = rs_xasprintf(
            "$ErrorActionPreference = 'Stop'; "
            "$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create "
            "-Arguments @{Volume = '%s'; Context = 'ClientAccessible'}; "
            "if ($r.ReturnValue -ne 0) { [Console]::Error.WriteLine("
            "'Win32_ShadowCopy.Create returned ' + $r.ReturnValue); exit 1 }; "
            "$s = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }; "
            "[Console]::Out.WriteLine($r.ShadowID + ' ' + $s.DeviceObject)",
            vol);
        argv[0] = rs_xstrdup("powershell");
        argv[1] = rs_xstrdup("-NoProfile");
        argv[2] = rs_xstrdup("-NonInteractive");
        argv[3] = rs_xstrdup("-ExecutionPolicy");
        argv[4] = rs_xstrdup("Bypass");
        argv[5] = rs_xstrdup("-Command");
        argv[6] = script;
        argv[7] = NULL;
        rs_buf_init(&out);
        rs_buf_init(&why);
        ok = tool(RS_PROG_POWERSHELL, argv, &out, &why);
        free_args(argv);
        if (!ok || !rs_snap_parse_vss(out.data, &id, &device))
        {
            rs_buf_addf(err, "no shadow copy of %s: %s", vol,
                        !ok ? (why.data ? why.data : "") : (out.data ? out.data : "nothing said"));
            free(vol);
            rs_buf_free(&out);
            rs_buf_free(&why);
            return false;
        }
        rs_buf_free(&out);
        rs_buf_free(&why);
        f->file = id;
        f->taken = true;
        {
            /* root's alone, as everything restate keeps of a run is: what
             * names a shadow copy is not anyone else's to rewrite. */
            char *record = vss_record(z, i);
            int   fd = open(record, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            FILE *fp = fd >= 0 ? fdopen(fd, "w") : NULL;

            if (fp)
            {
                (void)fprintf(fp, "%s %s\n", id, vol);
                (void)fclose(fp);
            } else if (fd >= 0)
            {
                (void)close(fd);
            }
            free(record);
        }
        free(vol);
        vss_moved(z, f->snapdir, device);
        free(f->snapdir);
        f->snapdir = device;
    }
    return true;
}

static char *vss_remove_command(const char *id)
{
    return rs_xasprintf("vssadmin delete shadows /shadow=%s /quiet", id);
}

static bool vss_release(struct rs_snap *z, size_t i, struct rs_buf *err)
{
    struct rs_snap_fs *f = &z->fs[i];
    char              *argv[8];
    struct rs_buf      why;
    bool               ok;

    if (!f->taken || !f->file)
    {
        f->taken = false;
        return true;
    }
    argv[0] = rs_xstrdup("powershell");
    argv[1] = rs_xstrdup("-NoProfile");
    argv[2] = rs_xstrdup("-NonInteractive");
    argv[3] = rs_xstrdup("-ExecutionPolicy");
    argv[4] = rs_xstrdup("Bypass");
    argv[5] = rs_xstrdup("-Command");
    argv[6] = rs_xasprintf("$ErrorActionPreference = 'Stop'; Get-CimInstance Win32_ShadowCopy | "
                           "Where-Object { $_.ID -eq '%s' } | Remove-CimInstance",
                           f->file);
    argv[7] = NULL;
    rs_buf_init(&why);
    ok = tries(RS_PROG_POWERSHELL, argv, &why);
    free_args(argv);
    if (!ok)
    {
        char *cmd = vss_remove_command(f->file);

        undone(err, "a shadow copy was left", &why, cmd);
        free(cmd);
    } else
    {
        char *record = vss_record(z, i);

        (void)unlink(record);
        free(record);
        f->taken = false;
    }
    rs_buf_free(&why);
    return ok;
}

/* The shadow copies an earlier capture wrote down and did not delete. */
static void vss_leftovers(const struct rs_snap *z, struct rs_snap_leftover **out, size_t *n)
{
    DIR                 *d = opendir(VSS_RECORDS);
    const struct dirent *e;
    size_t               mine = strlen(z->snapshot);

    while (d && (e = readdir(d)) != NULL)
    {
        char  *path;
        FILE  *fp;
        char   line[128];

        if (strncmp(e->d_name, "restate-", 8) != 0 ||
            (strncmp(e->d_name, z->snapshot, mine) == 0 && e->d_name[mine] == '.'))
        {
            continue;
        }
        path = join(VSS_RECORDS, e->d_name);
        fp = fopen(path, "r");
        if (fp && fgets(line, sizeof(line), fp))
        {
            /* The GUID: the line up to its first blank or line end, if
             * it has one; fgets ended it within the buffer either way. */
            char *stop = strpbrk(line, " \r\n");

            if (stop)
            {
                *stop = '\0';
            }
            if (guid_ok(line))
            {
                char *cmd = vss_remove_command(line);

                leftover(out, n, rs_xasprintf("the shadow copy %s", line),
                         rs_xasprintf("%s (then remove %s)", cmd, path));
                free(cmd);
            }
        }
        if (fp)
        {
            (void)fclose(fp);
        }
        free(path);
    }
    if (d)
    {
        (void)closedir(d);
    }
}

bool rs_snap_take(struct rs_snap *z, struct rs_buf *err)
{
    bool   zfs = false;
    bool   ufs = false;
    bool   apfs = false;
    bool   vss = false;
    bool   devices = !pretend_base || pretend_devices;
    size_t i;

    for (i = 0; i < z->nfs; i++)
    {
        zfs = zfs || z->fs[i].kind == RS_SNAP_ZFS;
        ufs = ufs || z->fs[i].kind == RS_SNAP_UFS;
        apfs = apfs || z->fs[i].kind == RS_SNAP_APFS;
        vss = vss || z->fs[i].kind == RS_SNAP_VSS;
    }
    if ((vss && !pretend_base &&
         !have(RS_PROG_POWERSHELL, "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0", err)) ||
        (zfs && !have(RS_PROG_ZFS, "/sbin/zfs, /usr/sbin/zfs, /usr/local/sbin/zfs", err)) ||
        (ufs && !have(RS_PROG_MKSNAP_FFS, "/sbin/mksnap_ffs", err)) ||
        (ufs && devices &&
         (!have(RS_PROG_MDCONFIG, "/sbin/mdconfig", err) ||
          !have(RS_PROG_MOUNT, "/sbin/mount", err) ||
          !have(RS_PROG_UMOUNT, "/sbin/umount", err))) ||
        (apfs && !have(RS_PROG_TMUTIL, "/usr/bin/tmutil", err)) ||
        (apfs && devices &&
         (!have(RS_PROG_MOUNT_APFS, "/sbin/mount_apfs", err) ||
          !have(RS_PROG_UMOUNT, "/sbin/umount", err))))
    {
        return false;
    }
#ifdef __APPLE__
    if (apfs && !pretend_base && rs_fda_state("/") == RS_FDA_DENIED)
    {
        rs_buf_addstr(err, "--from-snapshot: macOS mounts a snapshot only for a program with Full "
                           "Disk Access; grant it in System Settings, Privacy & Security, Full "
                           "Disk Access, to the app restate is run from (Terminal, iTerm) or, "
                           "where launchd runs it, to restate itself");
        return false;
    }
#endif
    if ((ufs || apfs) && !pretend_base && mkdir(z->mounts, 0700) != 0)
    {
        rs_buf_addf(err, "%s: %s", z->mounts, strerror(errno));
        return false;
    }
    if (!zfs_take(z, err) || (apfs && !apfs_take(z, err)) || (vss && !vss_take(z, err)))
    {
        (void)rs_snap_release(z, err);
        return false;
    }
    for (i = 0; i < z->nfs; i++)
    {
        if (z->fs[i].kind == RS_SNAP_UFS && !ufs_take(&z->fs[i], err))
        {
            (void)rs_snap_release(z, err);
            return false;
        }
    }
    /* Each opened now, which on Linux mounts a ZFS snapshot, and held open
     * until the walk is done, so that it stays mounted. */
    for (i = 0; i < z->nfs; i++)
    {
        z->fs[i].fd = open(z->fs[i].snapdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (z->fs[i].fd < 0)
        {
            rs_buf_addf(err, "%s: %s", z->fs[i].snapdir, strerror(errno));
            (void)rs_snap_release(z, err);
            return false;
        }
    }
    for (i = 0; i < z->nsources; i++)
    {
        if (z->of[i] != SIZE_MAX)
        {
            z->sources[i].fd = z->fs[z->of[i]].fd;
        }
    }
    return true;
}

/* Runs `argv` up to TRIES times, a second apart, until it works. */
static bool tries(enum rs_program p, char *const argv[], struct rs_buf *why)
{
    int  n;
    bool ok = false;

    for (n = 0; n < TRIES && !ok; n++)
    {
        if (n > 0)
        {
            (void)sleep(1);
        }
        rs_buf_reset(why);
        ok = tool(p, argv, NULL, why);
    }
    return ok;
}

/* A thing release could not undo, said with the command that would. */
static void undone(struct rs_buf *err, const char *what, const struct rs_buf *why,
                   const char *command)
{
    if (err->len > 0)
    {
        rs_buf_addstr(err, "; ");
    }
    rs_buf_addf(err, "%s (%s): %s", what, why->data ? why->data : "", command);
}

static bool zfs_release(struct rs_snap *z, struct rs_snap_fs *f, struct rs_buf *err)
{
    static char   cmd[] = "zfs";
    static char   destroy[] = "destroy";
    char         *name = rs_xasprintf("%s@%s", f->name, z->snapshot);
    char         *argv[4];
    struct rs_buf why;
    bool          ok;

    /* This capture's own, by its whole name, and nothing else. */
    argv[0] = cmd;
    argv[1] = destroy;
    argv[2] = name;
    argv[3] = NULL;
    rs_buf_init(&why);
    ok = tries(RS_PROG_ZFS, argv, &why);
    if (ok)
    {
        f->taken = false;
    } else
    {
        char *what = rs_xasprintf("the snapshot %s was not destroyed", name);
        char *command = rs_xasprintf("zfs destroy %s removes it", name);

        undone(err, what, &why, command);
        free(what);
        free(command);
    }
    rs_buf_free(&why);
    free(name);
    return ok;
}

/* Unmounted, detached and removed, in that order: each only once what it
 * stands on is undone. */
static bool ufs_release(struct rs_snap_fs *f, struct rs_buf *err)
{
    struct rs_buf why;
    char         *argv[6];
    bool          ok = true;

    rs_buf_init(&why);
    if (f->mounted)
    {
        argv[0] = rs_xstrdup("umount");
        argv[1] = rs_xstrdup(f->snapdir);
        argv[2] = NULL;
        if (tries(RS_PROG_UMOUNT, argv, &why))
        {
            f->mounted = false;
            (void)rmdir(f->snapdir);
        } else
        {
            char *what = rs_xasprintf("the snapshot of %s mounted on %s was not unmounted",
                                      f->name, f->snapdir);
            char *command = rs_xasprintf("umount %s, then mdconfig -d -u %s and rm %s remove it",
                                         f->snapdir, f->md ? f->md + 2 : "?", f->file);

            undone(err, what, &why, command);
            free(what);
            free(command);
            ok = false;
        }
        free(argv[0]);
        free(argv[1]);
    } else if (!pretend_base)
    {
        /* Made for a mount that did not happen, or never made. */
        (void)rmdir(f->snapdir);
    }
    if (ok && f->md)
    {
        argv[0] = rs_xstrdup("mdconfig");
        argv[1] = rs_xstrdup("-d");
        argv[2] = rs_xstrdup("-u");
        argv[3] = rs_xstrdup(f->md + 2);
        argv[4] = NULL;
        if (tries(RS_PROG_MDCONFIG, argv, &why))
        {
            free(f->md);
            f->md = NULL;
        } else
        {
            char *what = rs_xasprintf("%s, the snapshot of %s, was not detached", f->md,
                                      f->name);
            char *command = rs_xasprintf("mdconfig -d -u %s, then rm %s remove it", f->md + 2,
                                         f->file);

            undone(err, what, &why, command);
            free(what);
            free(command);
            ok = false;
        }
        free_args(argv);
    }
    if (ok && f->taken)
    {
        if (unlink(f->file) == 0 || errno == ENOENT)
        {
            f->taken = false;
        } else
        {
            char *what = rs_xasprintf("the snapshot %s was not removed", f->file);
            char *command = rs_xasprintf("rm %s removes it", f->file);

            rs_buf_reset(&why);
            rs_buf_addstr(&why, strerror(errno));
            undone(err, what, &why, command);
            free(what);
            free(command);
            ok = false;
        }
    }
    rs_buf_free(&why);
    return ok;
}

/* An APFS volume's snapshot, unmounted where restate mounted it. */
static bool apfs_unmount(struct rs_snap_fs *f, struct rs_buf *err)
{
    struct rs_buf why;
    char         *argv[3];
    bool          ok = true;

    if (!f->mounted)
    {
        /* Made for a mount that did not happen; pretending alone, the
         * tests'. */
        if (!pretend_base || pretend_devices)
        {
            (void)rmdir(f->snapdir);
        }
        return true;
    }
    rs_buf_init(&why);
    argv[0] = rs_xstrdup("umount");
    argv[1] = rs_xstrdup(f->snapdir);
    argv[2] = NULL;
    if (tries(RS_PROG_UMOUNT, argv, &why))
    {
        f->mounted = false;
        (void)rmdir(f->snapdir);
    } else
    {
        char *what = rs_xasprintf("the snapshot of %s mounted on %s was not unmounted", f->name,
                                  f->snapdir);
        char *command = rs_xasprintf("umount %s unmounts it", f->snapdir);

        undone(err, what, &why, command);
        free(what);
        free(command);
        ok = false;
    }
    free_args(argv);
    rs_buf_free(&why);
    return ok;
}

/* tmutil's snapshots of this capture's date, on every volume, once none
 * is mounted. */
static bool apfs_delete(struct rs_snap *z, bool unmounted, struct rs_buf *err)
{
    struct rs_buf why;
    char         *argv[4];
    bool          ok;

    rs_buf_init(&why);
    argv[0] = rs_xstrdup("tmutil");
    argv[1] = rs_xstrdup("deletelocalsnapshots");
    argv[2] = rs_xstrdup(z->apfs);
    argv[3] = NULL;
    ok = unmounted && tries(RS_PROG_TMUTIL, argv, &why);
    if (ok)
    {
        size_t i;

        for (i = 0; i < z->nfs; i++)
        {
            z->fs[i].taken = z->fs[i].kind == RS_SNAP_APFS ? false : z->fs[i].taken;
        }
        free(z->apfs);
        z->apfs = NULL;
    } else
    {
        char *name = tm_name(z);
        char *what = rs_xasprintf("the snapshot %s was not removed", name);
        char *command = rs_xasprintf("tmutil deletelocalsnapshots %s removes it", z->apfs);

        if (!unmounted)
        {
            rs_buf_addstr(&why, "still mounted");
        }
        undone(err, what, &why, command);
        free(name);
        free(what);
        free(command);
    }
    free_args(argv);
    rs_buf_free(&why);
    return ok;
}

bool rs_snap_release(struct rs_snap *z, struct rs_buf *err)
{
    bool   ok = true;
    bool   unmounted = true;
    size_t i;

    for (i = 0; i < z->nsources; i++)
    {
        z->sources[i].fd = -1;
    }
    for (i = 0; i < z->nfs; i++)
    {
        if (z->fs[i].fd >= 0)
        {
            (void)close(z->fs[i].fd);
            z->fs[i].fd = -1;
        }
    }
    for (i = 0; i < z->nfs; i++)
    {
        if (z->fs[i].kind == RS_SNAP_ZFS && z->fs[i].taken)
        {
            ok = zfs_release(z, &z->fs[i], err) && ok;
        } else if (z->fs[i].kind == RS_SNAP_UFS)
        {
            ok = ufs_release(&z->fs[i], err) && ok;
        } else if (z->fs[i].kind == RS_SNAP_APFS)
        {
            unmounted = apfs_unmount(&z->fs[i], err) && unmounted;
        } else if (z->fs[i].kind == RS_SNAP_VSS)
        {
            ok = vss_release(z, i, err) && ok;
        }
    }
    ok = ok && unmounted;
    if (z->apfs)
    {
        ok = apfs_delete(z, unmounted, err) && ok;
    }
    if (!pretend_base && z->mounts)
    {
        (void)rmdir(z->mounts);
    }
    return ok;
}

void rs_snap_parse_zfs_leftovers(const char *text, const char *snapshot, char ***out,
                                 size_t *n)
{
    const char *p;

    *out = NULL;
    *n = 0;
    for (p = text; p && *p;)
    {
        size_t      len = strcspn(p, "\n");
        const char *tab = memchr(p, '\t', len);

        /* NAME TAB VALUE, "-" where the property is not set. */
        if (tab && tab + 1 < p + len && !(tab + 2 == p + len && tab[1] == '-'))
        {
            char       *name = rs_xstrndup(p, (size_t)(tab - p));
            const char *at = strchr(name, '@');

            if (at && strcmp(at + 1, snapshot) != 0)
            {
                *out = rs_xreallocarray(*out, *n + 1, sizeof(**out));
                (*out)[(*n)++] = name;
            } else
            {
                free(name);
            }
        }
        p += len + (p[len] == '\n' ? 1 : 0);
    }
}

static void leftover(struct rs_snap_leftover **out, size_t *n, char *name, char *remove)
{
    *out = rs_xreallocarray(*out, *n + 1, sizeof(**out));
    (*out)[*n].name = name;
    (*out)[*n].remove = remove;
    (*n)++;
}

static void zfs_leftovers(const struct rs_snap *z, struct rs_snap_leftover **out, size_t *n)
{
    char        **argv;
    char        **names;
    size_t        nnames;
    size_t        argc = 0;
    size_t        i;
    struct rs_buf text;
    struct rs_buf why;

    if (!rs_program_path(RS_PROG_ZFS))
    {
        return;
    }
    argv = rs_xreallocarray(NULL, z->nfs + 12, sizeof(*argv));
    argv[argc++] = rs_xstrdup("zfs");
    argv[argc++] = rs_xstrdup("list");
    argv[argc++] = rs_xstrdup("-H");
    argv[argc++] = rs_xstrdup("-t");
    argv[argc++] = rs_xstrdup("snapshot");
    argv[argc++] = rs_xstrdup("-o");
    argv[argc++] = rs_xstrdup("name,restate:capture");
    argv[argc++] = rs_xstrdup("-d");
    argv[argc++] = rs_xstrdup("1");
    for (i = 0; i < z->nfs; i++)
    {
        if (z->fs[i].kind == RS_SNAP_ZFS)
        {
            argv[argc++] = rs_xstrdup(z->fs[i].name);
        }
    }
    argv[argc] = NULL;
    rs_buf_init(&text);
    rs_buf_init(&why);
    if (argc > 9 && tool(RS_PROG_ZFS, argv, &text, &why))
    {
        rs_snap_parse_zfs_leftovers(text.data, z->snapshot, &names, &nnames);
        for (i = 0; i < nnames; i++)
        {
            leftover(out, n, names[i], rs_xasprintf("zfs destroy %s", names[i]));
        }
        free(names);
    }
    rs_buf_free(&text);
    rs_buf_free(&why);
    free_argv(argv);
}

/* What is in a UFS filesystem's .snap by restate's name and is not this
 * capture's. */
static void ufs_leftovers(const struct rs_snap *z, const struct rs_snap_fs *f,
                          struct rs_snap_leftover **out, size_t *n)
{
    char                *dir = join(f->name, ".snap");
    DIR                 *d = opendir(dir);
    const struct dirent *e;

    while (d && (e = readdir(d)) != NULL)
    {
        if (strncmp(e->d_name, "restate-", 8) == 0 && strcmp(e->d_name, z->snapshot) != 0)
        {
            char *path = join(dir, e->d_name);

            leftover(out, n, path,
                     rs_xasprintf("rm %s (after mdconfig -d of any memory disk mdconfig -l -v "
                                  "shows it attached as)", path));
        }
    }
    if (d)
    {
        (void)closedir(d);
    }
    free(dir);
}

void rs_snap_leftovers(const struct rs_snap *z, struct rs_snap_leftover **out, size_t *n)
{
    size_t i;

    *out = NULL;
    *n = 0;
    zfs_leftovers(z, out, n);
    for (i = 0; i < z->nfs && RS_SNAP_VSS_HERE; i++)
    {
        if (z->fs[i].kind == RS_SNAP_VSS)
        {
            vss_leftovers(z, out, n);
            break;
        }
    }
    for (i = 0; i < z->nfs; i++)
    {
        if (z->fs[i].kind == RS_SNAP_UFS)
        {
            ufs_leftovers(z, &z->fs[i], out, n);
        }
    }
}

void rs_snap_leftovers_free(struct rs_snap_leftover *l, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        free(l[i].name);
        free(l[i].remove);
    }
    free(l);
}

void rs_snap_free(struct rs_snap *z)
{
    size_t i;

    for (i = 0; i < z->nfs; i++)
    {
        if (z->fs[i].fd >= 0)
        {
            (void)close(z->fs[i].fd);
        }
        free(z->fs[i].name);
        free(z->fs[i].snapdir);
        free(z->fs[i].file);
        free(z->fs[i].md);
    }
    for (i = 0; i < z->nowned; i++)
    {
        free(z->owned[i]);
    }
    free(z->owned);
    for (i = 0; i < z->nlive; i++)
    {
        free(z->live[i]);
    }
    free(z->fs);
    free(z->sources);
    free(z->of);
    free(z->live);
    free(z->snapshot);
    free(z->mounts);
    free(z->apfs);
    memset(z, 0, sizeof(*z));
}
