/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "repos.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "restate.h"

#include "fsflags.h"
#include "json.h"
#include "remote.h"
#include "store.h"

/* How deep under the root a repository is looked for: a storage root holds
 * them a level or two down (ROOT/HOST, ROOT/SITE/HOST), never ten. */
#define FIND_DEPTH 8
/* A marker, a snapshot's summary or a grant: small files, read whole. */
#define SMALL_FILE ((size_t)64 * 1024)

/* A directory under `dfd`, opened without following a symlink: -1 if it is
 * not one. */
static int open_dir(int dfd, const char *name)
{
    if (dfd < 0)
    {
        errno = EBADF;
        return -1;
    }
    return openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/* The regular file `name` under `dfd`, at most `max` bytes of it, into `out`
 * with a NUL after: false, with errno, if it cannot be read or is not one. */
static bool read_small(int dfd, const char *name, size_t max, struct rs_buf *out)
{
    struct stat st;
    char        chunk[4096];
    int         fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    bool        ok = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode);

    rs_buf_init(out);
    while (ok)
    {
        ssize_t n = read(fd, chunk, sizeof(chunk));

        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        if (n <= 0)
        {
            ok = n == 0;
            break;
        }
        if (out->len + (size_t)n > max)
        {
            errno = EFBIG;
            ok = false;
            break;
        }
        rs_buf_add(out, chunk, (size_t)n);
    }
    if (fd >= 0)
    {
        int saved = errno;

        (void)close(fd);
        errno = saved;
    }
    if (ok)
    {
        rs_buf_add(out, "", 1);
        out->len--;
    }
    return ok;
}

static int by_string(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void add_name(char ***names, size_t *n, const char *name)
{
    size_t i;

    for (i = 0; i < *n; i++)
    {
        if (strcmp((*names)[i], name) == 0)
        {
            return;
        }
    }
    *names = rs_xreallocarray(*names, *n + 1, sizeof(**names));
    (*names)[(*n)++] = rs_xstrdup(name);
}

static void free_names(char **names, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        free(names[i]);
    }
    free(names);
}

/* Every file under the directory `dfd`, which it closes: their count and the
 * bytes their sizes say. A symlink counts as a file, and is not followed. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static void usage(int dfd, uint64_t *bytes, uint64_t *files)
{
    DIR                 *d = dfd >= 0 ? fdopendir(dfd) : NULL;
    const struct dirent *de;

    if (!d)
    {
        if (dfd >= 0)
        {
            (void)close(dfd);
        }
        return;
    }
    while ((de = readdir(d)) != NULL)
    {
        struct stat st;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
        {
            continue;
        }
        if (S_ISDIR(st.st_mode))
        {
            int sub = open_dir(dfd, de->d_name);

            if (sub >= 0)
            {
                usage(sub, bytes, files);
            }
            continue;
        }
        *bytes += (uint64_t)st.st_size;
        (*files)++;
    }
    (void)closedir(d);
}

/* Whether the directory `fd`, which `st` describes, is as protect leaves a
 * finished snapshot: read-only to everyone (0550), or immutable on Linux. */
static bool protected_dir(int fd, const struct stat *st)
{
    unsigned flags = 0;

    if ((st->st_mode & 07777) == 0550)
    {
        return true;
    }
    return rs_fsflags_supported() && rs_fsflags_get(fd, &flags) == 0 &&
           (flags & RS_FSFLAGS_IMMUTABLE) != 0;
}

/* The host a snapshot's summary names: it is JSON where the repository is
 * not encrypted, and sealed where it is. NULL if it cannot be read. */
static char *summary_host(int sfd)
{
    struct rs_buf         text;
    struct rs_buf         err;
    struct rs_json_parser jp;
    struct rs_jval        v;
    char                 *host = NULL;

    if (!read_small(sfd, "info", SMALL_FILE, &text))
    {
        rs_buf_free(&text);
        return NULL;
    }
    rs_buf_init(&err);
    memset(&v, 0, sizeof(v));
    rs_json_init(&jp, text.data, text.len, &err);
    if (text.len > 0 && text.data[0] == '{' && rs_json_value(&jp, &v))
    {
        const char *h = rs_jobject_str(&v, "host");

        host = h ? rs_xstrdup(h) : rs_xstrdup("");
    }
    rs_jval_free(&v);
    rs_buf_free(&err);
    rs_buf_free(&text);
    return host;
}

/* The snapshots of the repository `top`: how many, the oldest and newest,
 * which protect has made read-only, and who their summaries say made them. */
static void survey_snapshots(int top, struct rs_repos_entry *e)
{
    int                  sd = open_dir(top, "snapshots");
    DIR                 *d = sd >= 0 ? fdopendir(sd) : NULL;
    const struct dirent *de;
    char               **names = NULL;
    size_t               n = 0;
    size_t               i;

    if (!d)
    {
        if (sd >= 0)
        {
            (void)close(sd);
        }
        return;
    }
    while ((de = readdir(d)) != NULL)
    {
        struct stat st;

        /* Finished snapshots alone: a capture renames one into place last. */
        if (rs_repo_name_valid(de->d_name) &&
            fstatat(sd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode))
        {
            int         fd = open_dir(sd, de->d_name);
            struct stat ix;

            if (fd < 0)
            {
                continue;
            }
            if (fstatat(fd, "index.json.gz", &ix, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(ix.st_mode))
            {
                char *host = summary_host(fd);

                names = rs_xreallocarray(names, n + 1, sizeof(*names));
                names[n++] = rs_xstrdup(de->d_name);
                if (protected_dir(fd, &st))
                {
                    e->protected_snapshots++;
                }
                if (host && host[0])
                {
                    add_name(&e->hosts, &e->nhosts, host);
                } else if (!host)
                {
                    e->summaries_unread++;
                }
                free(host);
            }
            (void)close(fd);
        }
    }
    (void)closedir(d);
    if (n > 0)
    {
        int nd;

        qsort(names, n, sizeof(*names), by_string);
        e->oldest = rs_xstrdup(names[0]);
        e->newest = rs_xstrdup(names[n - 1]);
        nd = open_dir(top, "snapshots");
        if (nd >= 0)
        {
            int fd = open_dir(nd, e->newest);

            if (fd >= 0)
            {
                char *host = summary_host(fd);

                if (host && host[0])
                {
                    e->newest_host = host;
                } else
                {
                    free(host);
                }
                (void)close(fd);
            }
            (void)close(nd);
        }
    }
    if (e->nhosts > 1)
    {
        qsort(e->hosts, e->nhosts, sizeof(*e->hosts), by_string);
    }
    e->snapshots = n;
    for (i = 0; i < n; i++)
    {
        free(names[i]);
    }
    free(names);
}

/* The grants in `grants_dir` whose repository is `real`, the repository's
 * own path with every symlink resolved: each by its client's name. */
static void survey_grants(const char *grants_dir, const char *real, struct rs_repos_entry *e)
{
    int                  gd = open(grants_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR                 *d = gd >= 0 ? fdopendir(gd) : NULL;
    const struct dirent *de;

    if (!d)
    {
        if (gd >= 0)
        {
            (void)close(gd);
        }
        return;
    }
    while ((de = readdir(d)) != NULL)
    {
        size_t        len = strlen(de->d_name);
        struct rs_buf text;
        const char   *p;

        if (de->d_name[0] == '.' || len <= 5 || strcmp(de->d_name + len - 5, ".conf") != 0)
        {
            continue;
        }
        if (!read_small(gd, de->d_name, SMALL_FILE, &text))
        {
            rs_buf_free(&text);
            continue;
        }
        /* restate-proxy's key = value form: "repository = PATH". */
        for (p = text.data; p && *p; )
        {
            const char *end = strchr(p, '\n');
            size_t      l = end ? (size_t)(end - p) : strlen(p);
            char       *line = rs_xstrndup(p, l);
            char       *k = line + strspn(line, " \t");

            if (strncmp(k, "repository", 10) == 0)
            {
                char *v = k + 10 + strspn(k + 10, " \t");

                if (*v == '=')
                {
                    char *value = v + 1 + strspn(v + 1, " \t");
                    char *tail = value + strlen(value);
                    char *resolved;

                    while (tail > value && (tail[-1] == ' ' || tail[-1] == '\t' ||
                                            tail[-1] == '\r'))
                    {
                        *--tail = '\0';
                    }
                    resolved = realpath(value, NULL); /* Flawfinder: ignore */
                    if (resolved && strcmp(resolved, real) == 0)
                    {
                        char *client = rs_xstrndup(de->d_name, len - 5);

                        add_name(&e->grants, &e->ngrants, client);
                        free(client);
                    }
                    free(resolved);
                }
            }
            free(line);
            p = end ? end + 1 : NULL;
        }
        rs_buf_free(&text);
    }
    (void)closedir(d);
    if (e->ngrants > 1)
    {
        qsort(e->grants, e->ngrants, sizeof(*e->grants), by_string);
    }
}

bool rs_repos_survey(const char *path, const char *grants_dir, struct rs_repos_entry *e,
                     struct rs_buf *err)
{
    int           top;
    struct rs_buf marker;
    unsigned      flags = 0;
    bool          ok;

    memset(e, 0, sizeof(*e));
    e->path = rs_xstrdup(path);
    top = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (top < 0)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        return false;
    }
    ok = read_small(top, RS_REPO_MARKER, SMALL_FILE, &marker);
    if (!ok)
    {
        rs_buf_addf(err, "%s: not a repository (its %s: %s)", path, RS_REPO_MARKER,
                    strerror(errno));
    } else if (!rs_repo_parse_marker_id(marker.data, &e->version, &e->encrypted,
                                        &e->post_quantum, e->id))
    {
        rs_buf_addf(err, "%s: its %s is not one this restate reads", path, RS_REPO_MARKER);
        ok = false;
    }
    rs_buf_free(&marker);
    if (!ok)
    {
        (void)close(top);
        return false;
    }
    e->append_only = rs_fsflags_supported() && rs_fsflags_get(top, &flags) == 0 &&
                     (flags & RS_FSFLAGS_APPEND) != 0;
    survey_snapshots(top, e);
    usage(dup(top), &e->bytes, &e->files);
    (void)close(top);
    if (grants_dir)
    {
        char *real = realpath(path, NULL); /* Flawfinder: ignore */

        if (real)
        {
            survey_grants(grants_dir, real, e);
        }
        free(real);
    }
    return true;
}

void rs_repos_entry_free(struct rs_repos_entry *e)
{
    free(e->path);
    free(e->oldest);
    free(e->newest);
    free(e->newest_host);
    free_names(e->hosts, e->nhosts);
    free_names(e->grants, e->ngrants);
    memset(e, 0, sizeof(*e));
}

static void unread(struct rs_repos_found *out, const char *path, const char *why)
{
    out->unread = rs_xreallocarray(out->unread, out->nunread + 1, sizeof(*out->unread));
    out->unread[out->nunread].path = rs_xstrdup(path);
    out->unread[out->nunread].why = rs_xstrdup(why);
    out->nunread++;
}

/* Whether the directory `dfd` is a repository: its marker is a file there. */
static bool has_marker(int dfd)
{
    struct stat st;

    return fstatat(dfd, RS_REPO_MARKER, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode);
}

static void found_repo(struct rs_repos_found *out, const char *path, const char *grants_dir)
{
    struct rs_repos_entry e;
    struct rs_buf         err;

    rs_buf_init(&err);
    if (rs_repos_survey(path, grants_dir, &e, &err))
    {
        out->repos = rs_xreallocarray(out->repos, out->nrepos + 1, sizeof(*out->repos));
        out->repos[out->nrepos++] = e;
    } else
    {
        unread(out, path, err.data);
        rs_repos_entry_free(&e);
    }
    rs_buf_free(&err);
}

/* The directory `dfd`, `path`, `depth` below the root, which it closes. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static void walk(int dfd, const char *path, int depth, const char *grants_dir,
                 struct rs_repos_found *out)
{
    DIR                 *d = fdopendir(dfd);
    const struct dirent *de;
    char               **subs = NULL;
    size_t               nsubs = 0;
    size_t               i;

    if (!d)
    {
        unread(out, path, strerror(errno));
        (void)close(dfd);
        return;
    }
    while ((de = readdir(d)) != NULL)
    {
        struct stat st;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode))
        {
            continue;
        }
        if (de->d_name[0] == '.')
        {
            /* A removal cut off part way is listed, to be finished; every
             * other hidden directory is someone else's (.zfs above all,
             * whose snapshots hold copies of every repository). */
            if (rs_starts_with(de->d_name, RS_REPOS_STAGING))
            {
                const char *id = de->d_name + strlen(RS_REPOS_STAGING);

                out->leftovers = rs_xreallocarray(out->leftovers, out->nleftovers + 1,
                                                  sizeof(*out->leftovers));
                out->leftovers[out->nleftovers].path = rs_xasprintf("%s/%s", path, de->d_name);
                (void)snprintf(out->leftovers[out->nleftovers].id,
                               sizeof(out->leftovers[out->nleftovers].id), "%s", id);
                out->nleftovers++;
            }
            continue;
        }
        subs = rs_xreallocarray(subs, nsubs + 1, sizeof(*subs));
        subs[nsubs++] = rs_xstrdup(de->d_name);
    }
    if (nsubs > 1)
    {
        qsort(subs, nsubs, sizeof(*subs), by_string);
    }
    for (i = 0; i < nsubs; i++)
    {
        char *sub = strcmp(path, "/") == 0 ? rs_xasprintf("/%s", subs[i])
                                            : rs_xasprintf("%s/%s", path, subs[i]);
        int   fd = open_dir(dfd, subs[i]);

        if (fd < 0)
        {
            unread(out, sub, strerror(errno));
        } else if (has_marker(fd))
        {
            (void)close(fd);
            found_repo(out, sub, grants_dir);
        } else if (depth + 1 < FIND_DEPTH)
        {
            walk(fd, sub, depth + 1, grants_dir, out);
        } else
        {
            (void)close(fd);
        }
        free(sub);
    }
    free_names(subs, nsubs);
    (void)closedir(d);
}

bool rs_repos_find(const char *root, const char *grants_dir, struct rs_repos_found *out,
                   struct rs_buf *err)
{
    int         fd;
    struct stat st;

    memset(out, 0, sizeof(*out));
    if (rs_remote_is(root))
    {
        rs_buf_addf(err, "%s: repos looks under a directory on the storage host itself, not "
                    "through restate-proxy", root);
        return false;
    }
    if (lstat(root, &st) == 0 && S_ISLNK(st.st_mode))
    {
        rs_buf_addf(err, "%s: a symbolic link, which repos never follows; give the directory "
                    "it points to", root);
        return false;
    }
    fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", root, strerror(errno));
        return false;
    }
    out->grants_read = grants_dir && stat(grants_dir, &st) == 0 && S_ISDIR(st.st_mode);
    if (has_marker(fd))
    {
        (void)close(fd);
        found_repo(out, root, out->grants_read ? grants_dir : NULL);
        return true;
    }
    walk(fd, root, 0, out->grants_read ? grants_dir : NULL, out);
    return true;
}

void rs_repos_found_free(struct rs_repos_found *f)
{
    size_t i;

    for (i = 0; i < f->nrepos; i++)
    {
        rs_repos_entry_free(&f->repos[i]);
    }
    for (i = 0; i < f->nleftovers; i++)
    {
        free(f->leftovers[i].path);
    }
    for (i = 0; i < f->nunread; i++)
    {
        free(f->unread[i].path);
        free(f->unread[i].why);
    }
    free(f->repos);
    free(f->leftovers);
    free(f->unread);
    memset(f, 0, sizeof(*f));
}

/* ------------------------------------------------------------------------- */
/* Removing one                                                              */
/* ------------------------------------------------------------------------- */

/* Clears protect's flags of `fd`, where it has them: on Linux, an immutable
 * file or snapshot, or the repository's append-only directory, which nothing
 * is removed from, root included, until they are. */
static void thaw(int fd)
{
    unsigned flags = 0;

    if (rs_fsflags_supported() && rs_fsflags_get(fd, &flags) == 0 && flags != 0)
    {
        (void)rs_fsflags_set(fd, 0);
    }
}

/* Removes `name` from the directory `dfd`, a file or a symlink, clearing its
 * flags if they are what refuse it: 0, or -1 with errno. */
static int remove_file(int dfd, const char *name)
{
    int fd;

    if (unlinkat(dfd, name, 0) == 0 || errno == ENOENT)
    {
        return 0;
    }
    if (errno != EPERM)
    {
        return -1;
    }
    fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0)
    {
        thaw(fd);
        (void)close(fd);
    }
    errno = EPERM;
    return unlinkat(dfd, name, 0) == 0 || errno == ENOENT ? 0 : -1;
}

/* Everything in the directory `dfd`, which it closes, removed: 0, or -1 with
 * the first thing that would not go said in `err`. */
/* NOLINTNEXTLINE(misc-no-recursion) */
static int remove_tree(int dfd, const char *path, struct rs_buf *err)
{
    DIR                 *d;
    const struct dirent *de;
    struct stat          self;
    int                  rc = 0;

    /* A snapshot protect made read-only (0550): nothing in it goes, its
     * owner's files included, until its owner may write to it again. */
    thaw(dfd);
    if (fstat(dfd, &self) == 0 && (self.st_mode & 0700) != 0700)
    {
        (void)fchmod(dfd, (self.st_mode & 07777) | 0700);
    }
    d = fdopendir(dfd);
    if (!d)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        (void)close(dfd);
        return -1;
    }
    while ((de = readdir(d)) != NULL)
    {
        struct stat st;
        char       *sub;

        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
            fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
        {
            continue;
        }
        sub = rs_xasprintf("%s/%s", path, de->d_name);
        if (S_ISDIR(st.st_mode))
        {
            int fd = open_dir(dfd, de->d_name);

            if (fd < 0 || remove_tree(fd, sub, err) != 0)
            {
                if (fd < 0 && err->len == 0)
                {
                    rs_buf_addf(err, "%s: %s", sub, strerror(errno));
                }
                rc = -1;
            } else if (unlinkat(dfd, de->d_name, AT_REMOVEDIR) != 0 && errno != ENOENT)
            {
                rs_buf_addf(err, "%s: %s", sub, strerror(errno));
                rc = -1;
            }
        } else if (remove_file(dfd, de->d_name) != 0)
        {
            rs_buf_addf(err, "%s: %s", sub, strerror(errno));
            rc = -1;
        }
        free(sub);
        if (rc != 0)
        {
            break;
        }
    }
    (void)closedir(d);
    return rc;
}

/* `path`'s directory and last name, the caller's to free. */
static void split_path(const char *path, char **dir, char **base)
{
    size_t      len = strlen(path);
    const char *slash;

    while (len > 1 && path[len - 1] == '/')
    {
        len--;
    }
    *dir = rs_xstrndup(path, len);
    slash = strrchr(*dir, '/');
    if (!slash)
    {
        *base = *dir;
        *dir = rs_xstrdup(".");
    } else
    {
        *base = rs_xstrdup(slash + 1);
        (*dir)[slash == *dir ? 1 : (size_t)(slash - *dir)] = '\0';
    }
}

/* Removes the hidden directory `name` under `parent`, which `dfd` is: OK, or
 * TROUBLE saying why. */
static int finish(int pfd, const char *parent, const char *name, struct rs_repos_destroyed *out,
                  struct rs_buf *err)
{
    char *path = rs_xasprintf("%s/%s", parent, name);
    int   fd = open_dir(pfd, name);

    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        free(path);
        return RESTATE_EXIT_TROUBLE;
    }
    /* The marker first: from here on nothing takes what is left for a
     * repository, wherever the removal stops. */
    thaw(fd);
    if (remove_file(fd, RS_REPO_MARKER) != 0 || remove_tree(fd, path, err) != 0)
    {
        if (err->len == 0)
        {
            rs_buf_addf(err, "%s: %s", path, strerror(errno));
        }
        free(path);
        return RESTATE_EXIT_TROUBLE;
    }
    if (unlinkat(pfd, name, AT_REMOVEDIR) != 0)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        free(path);
        return RESTATE_EXIT_TROUBLE;
    }
    out->removed = true;
    free(path);
    return RESTATE_EXIT_OK;
}

int rs_repos_destroy(const char *path, const char *confirm, bool even_protected, bool dry_run,
                     struct rs_repos_destroyed *out, struct rs_buf *err)
{
    struct rs_repos_entry e;
    struct rs_store      *st = NULL;
    struct stat           sb;
    char                 *parent = NULL;
    char                 *base = NULL;
    char                 *staged = NULL;
    int                   pfd = -1;
    int                   lock = -1;
    int                   readers = -1;
    int                   status = RESTATE_EXIT_TROUBLE;
    bool                  busy = false;
    bool                  refused = false;

    memset(out, 0, sizeof(*out));
    memset(&e, 0, sizeof(e));
    if (rs_remote_is(path))
    {
        rs_buf_addf(err, "%s: destroy runs on the storage host, against the repository's own "
                    "directory: restate-proxy lets no client remove anything", path);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!confirm || !confirm[0])
    {
        rs_buf_addf(err, "%s: say which repository, with --confirm and its identity (restate "
                    "repos says it); nothing was removed", path);
        return RESTATE_EXIT_TROUBLE;
    }
    if (lstat(path, &sb) != 0)
    {
        rs_buf_addf(err, "%s: %s; nothing was removed", path, strerror(errno));
        return RESTATE_EXIT_TROUBLE;
    }
    if (!S_ISDIR(sb.st_mode))
    {
        rs_buf_addf(err, "%s: not a directory (a symbolic link is never followed); nothing was "
                    "removed", path);
        return RESTATE_EXIT_TROUBLE;
    }
    split_path(path, &parent, &base);
    pfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pfd < 0)
    {
        rs_buf_addf(err, "%s: %s", parent, strerror(errno));
        goto done;
    }

    /* A removal cut off before: its marker may be gone already, and nothing
     * can hold its lock, since nothing finds it by its name. */
    if (rs_starts_with(base, RS_REPOS_STAGING))
    {
        int fd;

        (void)snprintf(out->id, sizeof(out->id), "%s", base + strlen(RS_REPOS_STAGING));
        if (strcmp(out->id, confirm) != 0)
        {
            rs_buf_addf(err, "%s: what is left of repository %s, not %s; nothing was removed",
                        path, out->id, confirm);
            goto done;
        }
        out->resumed = true;
        out->staged = rs_xstrdup(path);
        fd = open_dir(pfd, base);
        if (fd >= 0)
        {
            usage(fd, &out->bytes, &out->files);
        }
        status = dry_run ? RESTATE_EXIT_OK : finish(pfd, parent, base, out, err);
        goto done;
    }

    if (!rs_repos_survey(path, NULL, &e, err))
    {
        rs_buf_addstr(err, "; nothing was removed");
        goto done;
    }
    (void)snprintf(out->id, sizeof(out->id), "%s", e.id);
    if (!e.id[0])
    {
        rs_buf_addf(err, "%s: a repository of format %d records no identity to confirm; any "
                    "capture or prune into it makes it one that does. Nothing was removed",
                    path, e.version);
        goto done;
    }
    if (strcmp(e.id, confirm) != 0)
    {
        rs_buf_addf(err, "%s: repository %s, not %s; nothing was removed", path, e.id, confirm);
        goto done;
    }

    /* The lock a prune takes, both of them: nothing writes, reads or prunes
     * while it goes. */
    st = rs_store_at(path);
    lock = rs_store_lock(st, "lock", false, &busy, &refused, err);
    if (lock >= 0)
    {
        readers = rs_store_lock(st, "readers", false, &busy, &refused, err);
    }
    if (lock < 0 || readers < 0)
    {
        if (busy)
        {
            rs_buf_addf(err, "%s: a capture, a restore, a prune or a session of restate-proxy "
                        "holds its lock; nothing was removed", path);
            status = RESTATE_EXIT_BUSY;
        } else if (err->len == 0)
        {
            rs_buf_addf(err, "%s: its lock could not be taken; nothing was removed", path);
        }
        goto done;
    }
    /* Counted again, under the lock: a capture may have finished since. */
    rs_repos_entry_free(&e);
    if (!rs_repos_survey(path, NULL, &e, err))
    {
        goto done;
    }
    out->snapshots = e.snapshots;
    out->bytes = e.bytes;
    out->files = e.files;
    out->protected_snapshots = e.protected_snapshots;
    if ((e.protected_snapshots > 0 || e.append_only) && !even_protected)
    {
        rs_buf_addf(err, "%s: protect has made %zu of its %zu snapshots read-only%s, so that "
                    "nothing that writes to it can remove them; destroy removes such a "
                    "repository only with --even-protected. Nothing was removed",
                    path, e.protected_snapshots, e.snapshots,
                    e.append_only ? ", and the repository append-only" : "");
        goto done;
    }
    if (dry_run)
    {
        status = RESTATE_EXIT_OK;
        goto done;
    }

    /* Out of the way at once, under a name nothing takes for a repository. */
    staged = rs_xasprintf("%s%s", RS_REPOS_STAGING, e.id);
    if (fstatat(pfd, staged, &sb, AT_SYMLINK_NOFOLLOW) == 0)
    {
        rs_buf_addf(err, "%s/%s: there already, from a removal of the same repository cut off "
                    "before; finish that first (restate destroy %s/%s --confirm %s). Nothing "
                    "was removed",
                    parent, staged, parent, staged, e.id);
        goto done;
    }
    if (renameat(pfd, base, pfd, staged) != 0)
    {
        int fd = errno == EPERM ? open_dir(pfd, base) : -1;

        if (fd >= 0)
        {
            thaw(fd);
            (void)close(fd);
        }
        if (fd < 0 || renameat(pfd, base, pfd, staged) != 0)
        {
            rs_buf_addf(err, "%s: %s; nothing was removed", path, strerror(errno));
            goto done;
        }
    }
    out->staged = rs_xasprintf("%s/%s", strcmp(parent, "/") == 0 ? "" : parent, staged);
    status = finish(pfd, parent, staged, out, err);
    if (status != RESTATE_EXIT_OK)
    {
        rs_buf_addf(err, " -- what is left is %s, which restate repos lists; run restate "
                    "destroy %s --confirm %s to finish",
                    out->staged, out->staged, e.id);
    }

done:
    if (readers >= 0)
    {
        rs_store_unlock(st, readers);
    }
    if (lock >= 0)
    {
        rs_store_unlock(st, lock);
    }
    rs_store_free(st);
    if (pfd >= 0)
    {
        (void)close(pfd);
    }
    rs_repos_entry_free(&e);
    free(staged);
    free(parent);
    free(base);
    return status;
}

void rs_repos_destroyed_free(struct rs_repos_destroyed *d)
{
    free(d->staged);
    memset(d, 0, sizeof(*d));
}
