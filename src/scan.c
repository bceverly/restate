/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "scan.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/resource.h>
#endif

#include "acl.h"
#include "blake2b.h"
#include "chflags.h"
#include "image.h"
#include "md5.h"
#include "meta.h"
#include "progress.h"
#include "repo.h"
#include "result.h"
#include "sha1.h"

/* O_DIRECTORY and O_NOFOLLOW are POSIX.1-2008, but be tolerant of a libc that
 * only exposes them under a feature macro this build did not ask for. */
/* Linux's: a stat that mounts nothing an automount stands for (which stat
 * does not since 4.11 anyway). Elsewhere there is no such flag to give. */
#ifndef AT_NO_AUTOMOUNT
#define AT_NO_AUTOMOUNT 0
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
/* Linux only. Elsewhere reading a file may move its atime, which the index
 * records before reading it, so the index is right either way. Reading a
 * symlink's target moves the link's atime on Linux whatever is done here --
 * readlink has no O_NOATIME -- so a second scan can see that one change. */
#ifndef O_NOATIME
#define O_NOATIME 0
#endif

/* What says a file's content is only in the cloud (scan.h): macOS's
 * SF_DATALESS; Windows' FILE_ATTRIBUTE_RECALL_ON_OPEN and
 * FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, which st_flags holds there
 * (src/win/compat.h). Nothing elsewhere. */
#if defined(_WIN32)
#define RS_CLOUD_ONLY_FLAGS 0x00440000UL
#elif defined(__APPLE__)
#ifndef SF_DATALESS
#define SF_DATALESS 0x40000000UL
#endif
#define RS_CLOUD_ONLY_FLAGS ((unsigned long)SF_DATALESS)
#else
#define RS_CLOUD_ONLY_FLAGS 0UL
#endif

static char *pretend_cloud;

void rs_scan_pretend_cloud(const char *name)
{
    free(pretend_cloud);
    pretend_cloud = name ? rs_xstrdup(name) : NULL;
}

/* Whether `name`, which `st` describes, is only in the cloud. */
static bool cloud_only_stat(const struct stat *st, const char *name)
{
    if (pretend_cloud && strcmp(name, pretend_cloud) == 0)
    {
        return true;
    }
#if defined(_WIN32) || defined(__APPLE__)
    return ((unsigned long)st->st_flags & RS_CLOUD_ONLY_FLAGS) != 0;
#else
    (void)st;
    return false;
#endif
}

struct walk {
    const struct rs_scan_opts *opts;
    struct rs_index           *out;
    struct rs_scan_stats      *stats;
    struct rs_buf             *err;
    dev_t                      root_dev;
    unsigned                   max_depth;
    bool                       failed;    /* the store callback gave up */
    bool                       forced;    /* visiting a kept path: state, whatever the rules */
    const char *const         *kept;      /* opts->keep, sorted */
    bool                       deferring; /* visiting a deferred group, at the end */
    bool                       gone;      /* what visit is recording was removed under it */
};

/* Whether `path` is a network filesystem's or an automount's mount point,
 * which the walk records and goes no further into; noted as reached. */
static bool remote_at(const struct walk *w, const char *path)
{
    size_t lo = 0;
    size_t hi = w->opts->nremote;

    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        int    c = strcmp(w->opts->remote[mid], path);

        if (c == 0)
        {
            if (w->opts->remote_reached)
            {
                w->opts->remote_reached[mid] = true;
            }
            return true;
        }
        if (c < 0)
        {
            lo = mid + 1;
        } else
        {
            hi = mid;
        }
    }
    return false;
}

/* Whether `path` is one the walk leaves to the end. */
static bool deferred(const struct walk *w, const char *path)
{
    size_t g;
    size_t i;

    if (w->deferring || w->opts->count_only)
    {
        return false;
    }
    for (g = 0; g < w->opts->ndefer; g++)
    {
        for (i = 0; i < w->opts->defer[g].npaths; i++)
        {
            if (strcmp(w->opts->defer[g].paths[i], path) == 0)
            {
                return true;
            }
        }
    }
    return false;
}

static char type_of(mode_t mode)
{
    if (S_ISREG(mode))
    {
        return 'f';
    }
    if (S_ISDIR(mode))
    {
        return 'd';
    }
    if (S_ISLNK(mode))
    {
        return 'l';
    }
    if (S_ISCHR(mode))
    {
        return 'c';
    }
    if (S_ISBLK(mode))
    {
        return 'b';
    }
    if (S_ISFIFO(mode))
    {
        return 'p';
    }
    return 's';   /* a socket, or something stranger; never recorded */
}

/*
 * openat with O_NOATIME, falling back without it: Linux refuses the flag with
 * EPERM to anyone but the file's owner or root, and an unprivileged scan of
 * somebody else's readable file should still read it.
 */
static int open_at(int dirfd, const char *name, int flags)
{
    int fd = openat(dirfd, name, flags | O_NOATIME);

    if (fd < 0 && errno == EPERM && O_NOATIME != 0)
    {
        fd = openat(dirfd, name, flags);
    }
    return fd;
}

int rs_open_regular_at(int dirfd, const char *name, const struct stat *expect)
{
    struct stat st;
    /* O_NONBLOCK so that if a FIFO is swapped in after the fstatat, the open
     * returns rather than waiting for a writer forever. The fstat below then
     * rejects it. */
    int         fd = open_at(dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);

    if (fd < 0)
    {
        return -1;
    }
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
        (expect && (st.st_dev != expect->st_dev || st.st_ino != expect->st_ino)))
    {
        (void)close(fd);
        errno = ESTALE;
        return -1;
    }
    return fd;
}

bool rs_hash_fd(int fd, char hex[RS_SHA256_HEX_SIZE], uint64_t *bytes)
{
    struct rs_sha256 ctx;
    unsigned char    chunk[65536];

    rs_sha256_init(&ctx);
    for (;;)
    {
        ssize_t n = read(fd, chunk, sizeof(chunk));

        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return false;
        }
        if (n == 0)
        {
            break;
        }
        rs_sha256_update(&ctx, chunk, (size_t)n);
        rs_progress_bytes((uint64_t)n);
        if (bytes)
        {
            *bytes += (uint64_t)n;
        }
    }
    rs_sha256_final(&ctx, hex);
    return true;
}

bool rs_hash_file_at(int dirfd, const char *name, const struct stat *expect,
                     char hex[RS_SHA256_HEX_SIZE], uint64_t *bytes)
{
    int  fd = rs_open_regular_at(dirfd, name, expect);
    bool ok;
    int  saved;

    if (fd < 0)
    {
        return false;
    }
    ok = rs_hash_fd(fd, hex, bytes);
    saved = errno;
    (void)close(fd);
    errno = saved;
    return ok;
}

/* The tree path of `name` inside `parent`: "/" + "etc" is "/etc". */
static char *child_path(const char *parent, const char *name)
{
    if (parent[0] == '/' && parent[1] == '\0')
    {
        return rs_xasprintf("/%s", name);
    }
    return rs_xasprintf("%s/%s", parent, name);
}

static void unreadable_because(struct walk *w, const char *path, const char *why)
{
    struct rs_buf shown;

    if (w->opts->count_only)
    {
        return;
    }
    w->stats->unreadable++;
    rs_result_unreadable(path, why);
    rs_buf_init(&shown);
    rs_escape(&shown, path);
    rs_warn("%s: %s", shown.data, why);
    rs_buf_free(&shown);
}

static void verbose_skip(const struct walk *w, const char *path, const char *why);

/*
 * A path that could not be read for `err`. ENOENT is not that: the walk
 * listed it, and it was removed before it was looked at or opened -- a
 * database's rollback journal, a lock, a temporary file, there only while
 * something is busy. Nothing that was there when it was read is missing, so
 * it is left out of the index and counted apart, as tar and rsync say a file
 * "vanished", and the capture is not the less complete for it. A file's
 * entry is dropped (w->gone); a directory, recorded before it is opened,
 * stays, as it was then, with nothing in it.
 */
static void unreadable(struct walk *w, const char *path, int err)
{
    struct rs_buf shown;

    if (err == ENOENT)
    {
        w->gone = true;
    }
    /* A counting pass says nothing: the walk after it will, once. */
    if (w->opts->count_only)
    {
        return;
    }
    if (err == ENOENT)
    {
        w->stats->vanished++;
        rs_result_vanished(path);
        verbose_skip(w, path, "removed while the capture ran");
        return;
    }
    if (err == EPERM && w->opts->eperm_protected)
    {
        /* With Full Disk Access, what macOS still refuses it refuses every
         * program: no capture can have it, and a reinstall makes it again. */
        w->stats->skipped_protected++;
        rs_result_protected(path, strerror(err));
        verbose_skip(w, path, "kept by macOS from every program");
        return;
    }
    w->stats->unreadable++;
    if (err == EPERM)
    {
        w->stats->refused++;
    }
    rs_result_unreadable(path, strerror(err));
    rs_buf_init(&shown);
    rs_escape(&shown, path);
    rs_warn("%s: %s", shown.data, strerror(err));
    rs_buf_free(&shown);
}

/* A file written to while it was copied: kept as it was when the copy began,
 * which for a log -- the usual case -- is all of it but the last few lines. */
static void grew(struct walk *w, const char *path)
{
    struct rs_buf shown;

    w->stats->grew++;
    rs_buf_init(&shown);
    rs_escape(&shown, path);
    rs_warn("%s: written to while it was being copied; kept as it was when the copy began",
            shown.data);
    rs_buf_free(&shown);
}

/* Whether the directory open at `fd` is a restate repository: its marker a
 * regular file, and saying it is one, of any version. */
static bool is_repository(int fd)
{
    static const char marker[] = RS_REPO_MARKER;
    char              buf[sizeof(marker)];
    ssize_t           n;
    int               mfd = rs_open_regular_at(fd, RS_REPO_MARKER, NULL);

    if (mfd < 0)
    {
        return false;
    }
    do
    {
        n = read(mfd, buf, sizeof(buf));
    } while (n < 0 && errno == EINTR);
    (void)close(mfd);
    return n == (ssize_t)sizeof(buf) && memcmp(buf, marker, sizeof(marker) - 1) == 0 &&
           (buf[sizeof(marker) - 1] == ' ' || buf[sizeof(marker) - 1] == '\n');
}

/* Whether include_repositories names `path`; a trailing slash is let be. */
static bool repository_included(const struct walk *w, const char *path)
{
    size_t i;

    for (i = 0; i < w->opts->ninclude_repositories; i++)
    {
        const char *named = w->opts->include_repositories[i];
        size_t      len = strlen(named);

        while (len > 1 && named[len - 1] == '/')
        {
            len--;
        }
        if (strncmp(named, path, len) == 0 && path[len] == '\0')
        {
            return true;
        }
    }
    return false;
}

/* Whether the directory `path`, open at `fd`, is a repository the walk
 * leaves out: counted, and said, if it is. */
static bool repository_left_out(struct walk *w, int fd, const char *path)
{
    if (w->opts->walk_repositories || w->forced || !is_repository(fd) ||
        repository_included(w, path))
    {
        return false;
    }
    w->stats->skipped_repositories++;
    verbose_skip(w, path, "a restate repository");
    if (w->opts->repository && !w->opts->count_only)
    {
        w->opts->repository(w->opts->repository_ctx, path);
    }
    return true;
}

static void verbose_skip(const struct walk *w, const char *path, const char *why)
{
    if (w->opts->verbose)
    {
        struct rs_buf shown;

        rs_buf_init(&shown);
        rs_escape(&shown, path);
        rs_warn("skipped %s (%s)", shown.data, why);
        rs_buf_free(&shown);
    }
}

/*
 * The folder a path only in the cloud is kept in, for the result: the
 * provider's own under ~/Library/CloudStorage or ~/Library/Mobile Documents
 * (macOS's File Provider and iCloud Drive), else the folder in a home
 * directory it is in (C:/Users/NAME/OneDrive), else its parent. The
 * caller's to free.
 */
char *rs_scan_cloud_provider(const char *path)
{
    static const char *const under[] = { "/Library/CloudStorage/",
                                         "/Library/Mobile Documents/" };
    const char              *end = NULL;
    const char              *p;
    size_t                   i;

    for (i = 0; i < sizeof(under) / sizeof(under[0]) && !end; i++)
    {
        p = strstr(path, under[i]);
        if (p)
        {
            p += strlen(under[i]);
            end = p + strcspn(p, "/");
        }
    }
    p = end ? NULL : strstr(path, "/Users/");
    if (p)
    {
        p += strlen("/Users/");
        p += strcspn(p, "/");
        if (*p == '/' && p[1] != '\0')
        {
            p++;
            end = p + strcspn(p, "/");
            /* The file itself, straight in the home directory: none. */
            end = *end == '/' ? end : NULL;
        }
    }
    if (!end)
    {
        end = strrchr(path, '/');
        if (end == path)
        {
            end++;
        }
    }
    return rs_xstrndup(path, end ? (size_t)(end - path) : strlen(path));
}

/* A file or directory only in the cloud: recorded, not read or entered. */
static void cloud_only(struct walk *w, const char *path)
{
    char *provider;

    /* A counting pass says nothing: the walk after it will, once. */
    if (w->opts->count_only)
    {
        return;
    }
    w->stats->skipped_cloud_only++;
    provider = rs_scan_cloud_provider(path);
    rs_result_cloud_only(path, provider);
    free(provider);
    verbose_skip(w, path, "only in the cloud");
}

static char *read_link_at(int dirfd, const char *name)
{
    size_t size = 256;

    for (;;)
    {
        char   *buf = rs_xmalloc(size);
        ssize_t n = readlinkat(dirfd, name, buf, size);

        if (n < 0)
        {
            free(buf);
            return NULL;
        }
        if ((size_t)n < size)
        {
            /* readlinkat does not terminate what it writes; copy exactly the
             * n bytes it reported rather than writing past them. */
            char *target = rs_xstrndup(buf, (size_t)n);

            free(buf);
            return target;
        }
        free(buf);
        if (size > (size_t)1024 * 1024)
        {
            errno = ENAMETOOLONG;
            return NULL;
        }
        size *= 2;
    }
}

/* Everything the stat says, plus the birth time and the owner's names. */
static void fill_entry(struct rs_entry *e, int dirfd, const char *name,
                       const struct stat *st, char type, enum rs_class cls)
{
    const char *user = rs_user_name((uint64_t)st->st_uid);
    const char *group = rs_group_name((uint64_t)st->st_gid);

    memset(e, 0, sizeof(*e));
    e->type = type;
    e->mode = (uint32_t)(st->st_mode & 07777);
    e->uid = (uint64_t)st->st_uid;
    e->gid = (uint64_t)st->st_gid;
    e->user = user ? rs_xstrdup(user) : NULL;
    e->group = group ? rs_xstrdup(group) : NULL;
    /* Size is meaningful for files and symlinks. A directory's size is a
     * property of the filesystem that holds it, and would make every restore
     * onto a different filesystem look like a change. */
    e->size = (type == 'f' || type == 'l') ? (uint64_t)st->st_size : 0;
    e->nlink = (uint64_t)st->st_nlink;
    e->dev = (uint64_t)st->st_dev;
    e->ino = (uint64_t)st->st_ino;
    e->rdev = (type == 'c' || type == 'b') ? (uint64_t)st->st_rdev : 0;
    rs_stat_times(st, &e->atime, &e->mtime, &e->ctime);
    rs_birth_time_at(dirfd, name, st, &e->btime);
    e->flags = rs_chflags_of(st);
    e->cls = cls;
    e->hash_state = RS_HASH_NONE;
}

/* A file's or directory's extended attributes and ACL, read through a
 * descriptor of its own, which must be the one fstatat described. One that
 * cannot be opened has none recorded; reading its content says why, if it
 * is read. */
static void read_xattrs(int dirfd, const char *name, const struct stat *st,
                        struct rs_entry *e)
{
    struct stat check;
    int         fd;

    if (e->type == 'f')
    {
        fd = rs_open_regular_at(dirfd, name, st);
    } else
    {
        fd = open_at(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0 && (fstat(fd, &check) != 0 || check.st_dev != st->st_dev ||
                        check.st_ino != st->st_ino))
        {
            (void)close(fd);
            fd = -1;
        }
    }
    if (fd < 0)
    {
        return;
    }
    (void)rs_xattr_read(fd, &e->xattrs, &e->nxattrs);
    (void)rs_acl_read(fd, &e->acl);
    (void)close(fd);
}

/* Hands the entry, and the strings in it, to the index. */
static void record(struct walk *w, const struct rs_entry *e)
{
    rs_index_add(w->out, e);
    rs_progress_path(e->path);
    w->stats->recorded++;
    if ((size_t)e->cls < sizeof(w->stats->by_class) / sizeof(w->stats->by_class[0]))
    {
        w->stats->by_class[e->cls]++;
    }
}

/* Whether this entry's content goes into the image. */
static bool storing(const struct walk *w, const struct rs_entry *e)
{
    if (!w->opts->store)
    {
        return false;
    }
    return e->cls != RS_CLASS_BASELINE || w->opts->store_baseline;
}

/* Reads every name in the directory, then closes the stream; the caller keeps
 * only the descriptor while it recurses, so a deep tree costs one descriptor
 * per level rather than one stream per level. */
static char **list_names(int dirfd, size_t *count, int *err)
{
    int                  fd = dup(dirfd);
    DIR                 *d;
    const struct dirent *de;
    char               **names = NULL;
    size_t               n = 0;
    size_t               cap = 0;

    *count = 0;
    if (fd < 0)
    {
        *err = errno;
        return NULL;
    }
    d = fdopendir(fd);
    if (!d)
    {
        *err = errno;
        (void)close(fd);
        return NULL;
    }
    errno = 0;
    while ((de = readdir(d)) != NULL)
    {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
        {
            continue;
        }
        if (n == cap)
        {
            cap = cap ? cap * 2 : 32;
            names = rs_xreallocarray(names, cap, sizeof(*names));
        }
        names[n++] = rs_xstrdup(de->d_name);
    }
    *err = errno;
    (void)closedir(d);
    *count = n;
    return names;
}

/* An open regular file handed to the store, and what the copy found said.
 * False only when the store failed and the scan must stop. */
static bool keep_from(struct walk *w, int fd, const struct stat *st, struct rs_entry *e)
{
    if (!w->opts->store(w->opts->store_ctx, e, fd, st, w->err))
    {
        return false;
    }
    w->stats->stored++;
    if (e->hash_state == RS_HASH_PRESENT)
    {
        w->stats->bytes_hashed += e->size;
        if (e->copy == RS_COPY_GREW)
        {
            grew(w, e->path);
        }
    } else if (e->copy == RS_COPY_SHRANK)
    {
        /* Truncated while read: ESTALE's "stale file" is the nearest
         * the system's own messages come, so say it plainly instead. */
        unreadable_because(w, e->path, "cut short while it was being copied");
    } else
    {
        unreadable(w, e->path, e->copy_errno ? e->copy_errno : EIO);
    }
    return true;
}

/* A regular file's content: hashed, and handed to the store if it is kept.
 * Returns false only when the store failed and the scan must stop. */
static bool file_content(struct walk *w, int dirfd, const char *name,
                         const struct stat *st, struct rs_entry *e)
{
    bool keep = storing(w, e);
    int  fd;

    if (!keep && !w->opts->hash)
    {
        return true;
    }
    fd = rs_open_regular_at(dirfd, name, st);
    if (fd < 0)
    {
        unreadable(w, e->path, errno);
        e->hash_state = RS_HASH_UNREADABLE;
        return true;
    }
    if (keep)
    {
        bool ok = keep_from(w, fd, st, e);

        (void)close(fd);
        return ok;
    }
    if (rs_hash_fd(fd, e->hash, &w->stats->bytes_hashed))
    {
        e->hash_state = RS_HASH_PRESENT;
    } else
    {
        unreadable(w, e->path, errno);
        e->hash_state = RS_HASH_UNREADABLE;
    }
    (void)close(fd);
    return true;
}

/* Whether rs_scan_opts' check against the packages applies to this one. */
static bool package_checked(const struct walk *w, char type, enum rs_class cls)
{
    return w->opts->pkgdb && !w->forced && type == 'f' &&
           (cls == RS_CLASS_BASELINE || cls == RS_CLASS_STATE);
}

/* The first of the `n` packaged files at one path with a digest, or NULL. */
static const struct rs_pkgfile *with_digest(const struct rs_pkgfile *f, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        if (f[i].digest_kind != RS_PKGDIGEST_NONE)
        {
            return &f[i];
        }
    }
    return NULL;
}

static void name_package(const struct walk *w, struct rs_entry *e, const struct rs_pkgfile *f)
{
    size_t      len;
    const char *pkg = rs_pkgdb_package(w->opts->pkgdb, f, &len);

    e->package = rs_xstrndup(pkg, len);
}

/* The digests the packages at one path recorded -- MD5 (dpkg, pkgsrc, an
 * old rpm), SHA-256 (OpenBSD, rpm, FreeBSD's pkg), BLAKE2b (FreeBSD's pkg
 * 2.8), SHA-1 (apk) -- of what is read, and how much of it there was. */
struct pkg_digests {
    bool              want_md5;
    bool              want_sha256;
    bool              want_blake2b;
    bool              want_sha1;
    struct rs_md5     md5;
    struct rs_sha256  sha256;
    struct rs_blake2b blake2b;
    struct rs_sha1    sha1;
    unsigned char     md5_out[RS_MD5_SIZE];
    unsigned char     sha256_out[RS_SHA256_SIZE];
    unsigned char     blake2b_out[RS_BLAKE2B_SIZE];
    unsigned char     sha1_out[RS_SHA1_SIZE];
    uint64_t          bytes;
};

static void digests_start(struct pkg_digests *d)
{
    d->bytes = 0;
    rs_md5_init(&d->md5);
    rs_sha256_init(&d->sha256);
    rs_blake2b_init(&d->blake2b);
    rs_sha1_init(&d->sha1);
}

static void digests_init(struct pkg_digests *d, const struct rs_pkgfile *f, size_t n)
{
    size_t i;

    memset(d, 0, sizeof(*d));
    for (i = 0; i < n; i++)
    {
        d->want_md5 = d->want_md5 || f[i].digest_kind == RS_PKGDIGEST_MD5;
        d->want_sha256 = d->want_sha256 || f[i].digest_kind == RS_PKGDIGEST_SHA256;
        d->want_blake2b = d->want_blake2b || f[i].digest_kind == RS_PKGDIGEST_BLAKE2B;
        d->want_sha1 = d->want_sha1 || f[i].digest_kind == RS_PKGDIGEST_SHA1;
    }
    digests_start(d);
}

static void digests_update(struct pkg_digests *d, const void *data, size_t n)
{
    if (d->want_md5)
    {
        rs_md5_update(&d->md5, data, n);
    }
    if (d->want_sha256)
    {
        rs_sha256_update(&d->sha256, data, n);
    }
    if (d->want_blake2b)
    {
        rs_blake2b_update(&d->blake2b, data, n);
    }
    if (d->want_sha1)
    {
        rs_sha1_update(&d->sha1, data, n);
    }
    d->bytes += n;
}

static void digests_final(struct pkg_digests *d)
{
    if (d->want_md5)
    {
        rs_md5_final(&d->md5, d->md5_out);
    }
    if (d->want_sha256)
    {
        rs_sha256_final_raw(&d->sha256, d->sha256_out);
    }
    if (d->want_blake2b)
    {
        rs_blake2b_final(&d->blake2b, d->blake2b_out);
    }
    if (d->want_sha1)
    {
        rs_sha1_final(&d->sha1, d->sha1_out);
    }
}

/* Whether what was read is what `f`'s package installed. */
static bool digests_match(const struct pkg_digests *d, const struct rs_pkgfile *f)
{
    switch (f->digest_kind)
    {
    case RS_PKGDIGEST_MD5:
        return d->want_md5 && memcmp(f->digest, d->md5_out, RS_MD5_SIZE) == 0;
    case RS_PKGDIGEST_SHA256:
        return d->want_sha256 && memcmp(f->digest, d->sha256_out, RS_SHA256_SIZE) == 0;
    case RS_PKGDIGEST_BLAKE2B:
        return d->want_blake2b && memcmp(f->digest, d->blake2b_out, RS_SHA256_SIZE) == 0;
    case RS_PKGDIGEST_SHA1:
        return d->want_sha1 && memcmp(f->digest, d->sha1_out, RS_SHA1_SIZE) == 0;
    default:
        return false;
    }
}

static void digests_tap(void *ctx, const void *data, size_t n)
{
    digests_update(ctx, data, n);
}

/* The digests of the open file `fd`, read again from its start. */
static bool digests_again(int fd, struct pkg_digests *d)
{
    unsigned char chunk[65536];
    ssize_t       n;

    if (lseek(fd, 0, SEEK_SET) != 0)
    {
        return false;
    }
    digests_start(d);
    while ((n = read(fd, chunk, sizeof(chunk))) != 0)
    {
        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        if (n < 0)
        {
            return false;
        }
        digests_update(d, chunk, (size_t)n);
        rs_progress_bytes((uint64_t)n);
    }
    digests_final(d);
    return true;
}

/* A file whose content has the digests `d`, classified by the `n` packaged
 * files at its path: baseline if it is what one of them installed, else
 * state. */
static void classify_by(struct walk *w, struct rs_entry *e, const struct rs_pkgfile *f,
                        size_t n, const struct pkg_digests *d)
{
    const struct rs_pkgfile *match = NULL;
    size_t                   i;

    for (i = 0; i < n && !match; i++)
    {
        if (digests_match(d, &f[i]))
        {
            match = &f[i];
        }
    }
    name_package(w, e, match ? match : with_digest(f, n));
    if (match)
    {
        e->cls = RS_CLASS_BASELINE;
        w->stats->pkg_unmodified++;
    } else
    {
        e->cls = RS_CLASS_STATE;
        e->modified = true;
        w->stats->pkg_modified++;
    }
}

/* SHA-256's 32 bytes as the index writes them. */
static void sha256_hex(const unsigned char raw[RS_SHA256_SIZE], char hex[RS_SHA256_HEX_SIZE])
{
    static const char digits[] = "0123456789abcdef";
    size_t            i;

    for (i = 0; i < RS_SHA256_SIZE; i++)
    {
        hex[i * 2] = digits[raw[i] >> 4];
        hex[i * 2 + 1] = digits[raw[i] & 0x0fu];
    }
    hex[RS_SHA256_HEX_LEN] = '\0';
}

/*
 * A regular file checked against the package that installed it, and
 * classified as rs_scan_opts says -- in one read of it, where it is kept,
 * whatever it turns out to be. True if its content has been dealt with here
 * -- read, its digest set where the scan hashes, and kept where it is to be
 * -- so file_content need not read it again; false if file_content still
 * has it to do, because it was not read here. A store that fails sets
 * w->failed.
 */
static bool check_package(struct walk *w, int dirfd, const char *name,
                          const struct stat *st, struct rs_entry *e)
{
    const struct rs_pkgfile *f;
    const struct rs_pkgfile *first;
    size_t                   n = rs_pkgdb_lookup(w->opts->pkgdb, e->path, &f);
    struct pkg_digests       d;
    struct rs_sha256         sha;
    unsigned char            chunk[65536];
    int                      fd;

    if (n == 0)
    {
        if (e->cls == RS_CLASS_BASELINE && rs_pkgdb_scoped(w->opts->pkgdb, e->path))
        {
            e->cls = RS_CLASS_STATE;
            w->stats->unpackaged++;
        }
        return false;
    }
    first = with_digest(f, n);
    if (!first)
    {
        /* Owned, but with nothing to compare: as the rules say. */
        name_package(w, e, f);
        return false;
    }
    fd = rs_open_regular_at(dirfd, name, st);
    if (fd < 0)
    {
        unreadable(w, e->path, errno);
        e->hash_state = RS_HASH_UNREADABLE;
        return true;
    }
    if (w->opts->store && w->opts->store_baseline)
    {
        /* Kept whatever it is: compared in the same read that keeps it --
         * or, from a store that does not copy through rs_image_copy_file,
         * read again to compare. */
        bool ok;

        digests_init(&d, f, n);
        rs_image_copy_tap(digests_tap, &d);
        ok = keep_from(w, fd, st, e);
        rs_image_copy_tap(NULL, NULL);
        if (!ok)
        {
            w->failed = true;
        } else if (e->hash_state == RS_HASH_PRESENT)
        {
            if (d.bytes == (uint64_t)st->st_size)
            {
                digests_final(&d);
                classify_by(w, e, f, n, &d);
            } else if (digests_again(fd, &d))
            {
                classify_by(w, e, f, n, &d);
            } else
            {
                unreadable(w, e->path, errno);
                e->hash_state = RS_HASH_UNREADABLE;
            }
        }
        (void)close(fd);
        return true;
    }
    digests_init(&d, f, n);
    rs_sha256_init(&sha);
    for (;;)
    {
        ssize_t got_n = read(fd, chunk, sizeof(chunk));

        if (got_n < 0 && errno == EINTR)
        {
            continue;
        }
        if (got_n < 0)
        {
            unreadable(w, e->path, errno);
            e->hash_state = RS_HASH_UNREADABLE;
            (void)close(fd);
            return true;
        }
        if (got_n == 0)
        {
            break;
        }
        digests_update(&d, chunk, (size_t)got_n);
        /* The index's SHA-256 is the package's too, where it recorded one. */
        if (w->opts->hash && !d.want_sha256)
        {
            rs_sha256_update(&sha, chunk, (size_t)got_n);
        }
        rs_progress_bytes((uint64_t)got_n);
    }
    digests_final(&d);
    classify_by(w, e, f, n, &d);
    if (storing(w, e))
    {
        /* Changed from its package, so kept: copied from the descriptor
         * already open, which the system has just read into its cache,
         * rather than opened and looked up again. */
        bool ok = lseek(fd, 0, SEEK_SET) == 0;

        ok = ok && keep_from(w, fd, st, e);
        (void)close(fd);
        if (!ok)
        {
            w->failed = true;
        }
        return true;
    }
    if (w->opts->hash)
    {
        if (d.want_sha256)
        {
            sha256_hex(d.sha256_out, e->hash);
        } else
        {
            rs_sha256_final(&sha, e->hash);
        }
        e->hash_state = RS_HASH_PRESENT;
        w->stats->bytes_hashed += d.bytes;
    }
    (void)close(fd);
    return true;
}

/* The last capture's entry for this regular file, if it is unchanged since:
 * the same size, inode, mtime and ctime, and a digest recorded. */
static const struct rs_entry *unchanged(const struct walk *w, const char *path,
                                        const struct stat *st)
{
    const struct rs_entry *was;
    struct rs_time         a;
    struct rs_time         m;
    struct rs_time         c;

    if (!w->opts->prev || !S_ISREG(st->st_mode))
    {
        return NULL;
    }
    was = rs_index_find(w->opts->prev, path);
    if (!was || was->type != 'f' || was->hash_state != RS_HASH_PRESENT ||
        was->size != (uint64_t)st->st_size || was->ino != (uint64_t)st->st_ino)
    {
        return NULL;
    }
    rs_stat_times(st, &a, &m, &c);
    return rs_time_equal(&was->mtime, &m) && rs_time_equal(&was->ctime, &c) ? was : NULL;
}

/* Whether the store holds the content `was` recorded. */
static bool held(const struct walk *w, const struct rs_entry *was)
{
    return w->opts->have && w->opts->have(w->opts->store_ctx, was->hash);
}

/*
 * A file unchanged since the last capture, `was`: classified and given its
 * digest from there, without reading it. False, with nothing changed, if it
 * has to be read after all -- its content is kept and the store does not
 * have it, or its package has to be checked afresh. *failed if the store
 * gave up.
 */
static bool reuse(struct walk *w, struct rs_entry *e, const struct rs_entry *was,
                  const struct stat *st, bool *failed)
{
    enum rs_class            cls = e->cls;
    const struct rs_pkgfile *owner = NULL;
    bool                     unpackaged = false;
    bool                     as_was = false;
    bool                     keep;

    if (package_checked(w, 'f', cls))
    {
        const struct rs_pkgfile *f;
        size_t                   n = rs_pkgdb_lookup(w->opts->pkgdb, e->path, &f);

        if (n == 0)
        {
            unpackaged = cls == RS_CLASS_BASELINE && rs_pkgdb_scoped(w->opts->pkgdb, e->path);
            cls = unpackaged ? RS_CLASS_STATE : cls;
        } else if (!with_digest(f, n))
        {
            owner = f;
        } else if (!was->package)
        {
            return false;
        } else
        {
            cls = was->modified ? RS_CLASS_STATE : RS_CLASS_BASELINE;
            as_was = true;
        }
    }
    keep = w->opts->store && (cls != RS_CLASS_BASELINE || w->opts->store_baseline);
    if (keep && !held(w, was))
    {
        return false;
    }
    e->cls = cls;
    if (unpackaged)
    {
        w->stats->unpackaged++;
    } else if (owner)
    {
        name_package(w, e, owner);
    } else if (as_was)
    {
        e->package = rs_xstrdup(was->package);
        e->modified = was->modified;
        if (e->modified)
        {
            w->stats->pkg_modified++;
        } else
        {
            w->stats->pkg_unmodified++;
        }
    }
    memcpy(e->hash, was->hash, sizeof(e->hash));
    e->hash_state = RS_HASH_PRESENT;
    e->arch = was->arch;
    if (keep)
    {
        if (!w->opts->store(w->opts->store_ctx, e, -1, st, w->err))
        {
            *failed = true;
            return true;
        }
        w->stats->stored++;
    }
    w->stats->reused++;
    w->stats->bytes_reused += e->size;
    return true;
}

static void walk_dir(struct walk *w, int dirfd, const char *tree_path, unsigned depth);

/*
 * Whether the walk records `path`, of class `cls` by rule `which`: unless it
 * is ephemeral or, without --all, expendable -- or a directory a later rule
 * keeps something below, which is recorded, its class and all, as the way
 * to it, the rest of it left out as before.
 */
static bool entered(const struct walk *w, enum rs_class cls, const char *path, long which,
                    const struct stat *st)
{
    if (cls != RS_CLASS_EPHEMERAL && (cls != RS_CLASS_EXPENDABLE || w->opts->all))
    {
        return true;
    }
    return (st == NULL || S_ISDIR(st->st_mode)) &&
           rs_rules_below(w->opts->rules, path, which, w->opts->all);
}

/*
 * visit and walk_dir recurse into each other once per directory level. The
 * recursion is bounded: past max_depth a directory is recorded but not
 * entered, and counted as unreadable so the scan exits "incomplete" rather
 * than pretending. Without the bound, anyone who can create directories --
 * every user, in their home -- could nest a million of them and crash a scan
 * running as root by exhausting its stack.
 */
static void visit_at(struct walk *w, int dirfd, /* NOLINT(misc-no-recursion) */
                     const char *name, const char *tree_path, unsigned depth)
{
    struct stat     st;
    struct rs_entry e;
    enum rs_class   cls;
    long            which = -1;
    char            type;

    if (deferred(w, tree_path))
    {
        return;
    }
    w->gone = false;
    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT) < 0)
    {
        unreadable(w, tree_path, errno);
        return;
    }
    cls = w->forced ? RS_CLASS_STATE : rs_rules_classify(w->opts->rules, tree_path, &which);
    if (!entered(w, cls, tree_path, which, &st))
    {
        if (cls == RS_CLASS_EPHEMERAL)
        {
            w->stats->skipped_ephemeral++;
        } else
        {
            w->stats->skipped_expendable++;
        }
        verbose_skip(w, tree_path, rs_class_name(cls));
        return;
    }
    type = type_of(st.st_mode);
    if (type == 's')
    {
        w->stats->skipped_sockets++;
        verbose_skip(w, tree_path, "a socket");
        return;
    }
    if (w->opts->count_only)
    {
        /* What the real walk will read: every regular file it hashes, or,
         * without hashing, every one it keeps. */
        bool kept = w->opts->store && (cls != RS_CLASS_BASELINE || w->opts->store_baseline);

        if (type == 'f' && !w->opts->hash && !kept && package_checked(w, type, cls))
        {
            const struct rs_pkgfile *f;
            size_t                   n = rs_pkgdb_lookup(w->opts->pkgdb, tree_path, &f);

            /* Read to compare with its package, though not hashed or kept. */
            kept = n > 0 && with_digest(f, n) != NULL;
        }
        if (type == 'f' && (w->opts->hash || kept) && !cloud_only_stat(&st, name))
        {
            const struct rs_entry *was = unchanged(w, tree_path, &st);

            /* What an incremental run will not read is not in the total. */
            if (!was || (kept && !held(w, was)))
            {
                w->stats->bytes_hashed += (uint64_t)st.st_size;
                rs_progress_found((uint64_t)st.st_size);
            }
        }
        w->stats->recorded++;
        rs_progress_path(tree_path);
    } else
    {
        fill_entry(&e, dirfd, name, &st, type, cls);
        e.path = rs_xstrdup(tree_path);
        /* Not opened when only in the cloud: Windows downloads a file
         * marked recall-on-open for the opening. */
        if ((type == 'f' || type == 'd') && !cloud_only_stat(&st, name))
        {
            read_xattrs(dirfd, name, &st, &e);
        }

        if (type == 'l')
        {
            e.target = read_link_at(dirfd, name);
            if (!e.target)
            {
                unreadable(w, tree_path, errno);
                rs_entry_free(&e);
                return;
            }
        }
        if (type == 'f')
        {
            const struct rs_entry *was = unchanged(w, tree_path, &st);
            bool                   failed = false;
            /* Unchanged since the last capture; or read and classified
             * against its package; or else read here. */
            bool                   checked = was && reuse(w, &e, was, &st, &failed);

            if (failed)
            {
                w->failed = true;
                rs_entry_free(&e);
                return;
            }
            if (!checked && cloud_only_stat(&st, name))
            {
                /* Unless the last capture had it and the store holds it
                 * (reuse), there is nothing here to keep but what it is. */
                cloud_only(w, tree_path);
                e.hash_state = RS_HASH_CLOUD;
                checked = true;
            }
            checked = checked ||
                      (package_checked(w, type, cls) && check_package(w, dirfd, name, &st, &e));
            if (w->failed || (!checked && !file_content(w, dirfd, name, &st, &e)))
            {
                w->failed = true;
                rs_entry_free(&e);
                return;
            }
            if (w->gone)
            {
                /* Removed between its stat and its open: nothing of it was
                 * read or kept, and it is not recorded. */
                rs_entry_free(&e);
                return;
            }
        } else if (storing(w, &e))
        {
            if (!w->opts->store(w->opts->store_ctx, &e, -1, &st, w->err))
            {
                w->failed = true;
                rs_entry_free(&e);
                return;
            }
            w->stats->stored++;
        }
        record(w, &e);
    }

    if (type != 'd')
    {
        return;
    }
    if (depth >= w->max_depth)
    {
        unreadable(w, tree_path, ELOOP);
        return;
    }
    if (cloud_only_stat(&st, name))
    {
        /* Listing it would download what is in it. */
        cloud_only(w, tree_path);
        return;
    }
    if (remote_at(w, tree_path))
    {
        w->stats->skipped_remote++;
        verbose_skip(w, tree_path, "a network filesystem or an automount");
        return;
    }
    if (w->opts->one_fs && st.st_dev != w->root_dev)
    {
        w->stats->skipped_mounts++;
        verbose_skip(w, tree_path, "another filesystem");
        return;
    }
    {
        struct stat check;
        int         fd = open_at(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

        if (fd < 0)
        {
            unreadable(w, tree_path, errno);
            return;
        }
        if (fstat(fd, &check) < 0 || check.st_dev != st.st_dev ||
            check.st_ino != st.st_ino)
        {
            /* It changed between the stat and the open. Recording what is
             * there now under the old metadata would be wrong either way. */
            (void)close(fd);
            unreadable(w, tree_path, ESTALE);
            return;
        }
        if (repository_left_out(w, fd, tree_path))
        {
            (void)close(fd);
            return;
        }
        walk_dir(w, fd, tree_path, depth + 1);
        (void)close(fd);
    }
}

/* What is read in place of `tree_path`, or NULL for what is there. */
static const struct rs_scan_source *source_of(const struct rs_scan_opts *o,
                                              const char *tree_path)
{
    size_t lo = 0;
    size_t hi = o->nsources;

    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        int    c = strcmp(o->sources[mid].tree, tree_path);

        if (c == 0)
        {
            return &o->sources[mid];
        }
        if (c < 0)
        {
            lo = mid + 1;
        } else
        {
            hi = mid;
        }
    }
    return NULL;
}

/* A new descriptor on `s`'s directory. */
static int source_open(const struct rs_scan_source *s)
{
    if (s->fd >= 0)
    {
        return openat(s->fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    return open_at(AT_FDCWD, s->dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/* visit_at, but for a path read from elsewhere (opts->sources): there, as
 * "." of a descriptor on it, in place of `name` in `dirfd`. */
static void visit(struct walk *w, int dirfd, const char *name, /* NOLINT(misc-no-recursion) */
                  const char *tree_path, unsigned depth)
{
    const struct rs_scan_source *src = source_of(w->opts, tree_path);
    long                         which = -1;
    int                          fd;

    /* What the walk leaves out is not opened to be left out: visit_at finds
     * the directory there and goes no further. */
    if (src && !w->forced &&
        !entered(w, rs_rules_classify(w->opts->rules, tree_path, &which), tree_path, which,
                 NULL))
    {
        src = NULL;
    }
    if (!src)
    {
        visit_at(w, dirfd, name, tree_path, depth);
        return;
    }
    if (deferred(w, tree_path))
    {
        return;
    }
    fd = source_open(src);
    if (fd < 0)
    {
        unreadable(w, tree_path, errno);
        return;
    }
    visit_at(w, fd, ".", tree_path, depth);
    (void)close(fd);
}

static int compare_paths(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Whether `path` is one of opts->keep. */
static bool kept_at(const struct walk *w, const char *path)
{
    return w->opts->nkeep > 0 &&
           bsearch(&path, w->kept, w->opts->nkeep, sizeof(*w->kept), compare_paths) != NULL;
}

static void walk_dir(struct walk *w, int dirfd, /* NOLINT(misc-no-recursion) */
                     const char *tree_path, unsigned depth)
{
    size_t count;
    size_t i;
    int    err = 0;
    char **names;

    if (w->opts->stop && !w->failed && w->opts->stop())
    {
        w->failed = true;
        rs_buf_addstr(w->err, "interrupted");
    }
    if (w->failed)
    {
        return;
    }
    names = list_names(dirfd, &count, &err);
    if (err != 0)
    {
        unreadable(w, tree_path, err);
    }
    for (i = 0; i < count; i++)
    {
        if (!w->failed)
        {
            char *path = child_path(tree_path, names[i]);

            /* A kept path the walk reaches is kept as visit_kept would
             * keep it -- its content, even where its package has it as it
             * is -- since visit_kept goes by what is recorded already. */
            bool was = w->forced;

            w->forced = was || kept_at(w, path);
            visit(w, dirfd, names[i], path, depth);
            w->forced = was;
            free(path);
        }
        free(names[i]);
    }
    free(names);
}

/* Whether the walk recorded `path` already: a rule may keep it anyway. */
static bool recorded(const struct rs_index *ix, const char *path)
{
    size_t i;

    for (i = 0; i < ix->count; i++)
    {
        if (strcmp(ix->entries[i].path, path) == 0)
        {
            return true;
        }
    }
    return false;
}

/* Whether the walk would have gone into the ancestor of `path` that is its
 * first `len` characters: neither ephemeral nor, without --all, expendable. */
static bool reachable(const struct walk *w, const char *path, size_t len)
{
    char         *dir = rs_xstrndup(path, len);
    long          which = -1;
    enum rs_class cls = rs_rules_classify(w->opts->rules, dir, &which);
    bool          in = entered(w, cls, dir, which, NULL);

    free(dir);
    return in;
}

/* Whether the first `len` bytes of `path` are a remote mount point: never
 * opened on the way to anything, forced or not. */
static bool remote_beneath(const struct walk *w, const char *path, size_t len)
{
    char *dir = rs_xstrndup(path, len);
    bool  is = remote_at(w, dir);

    free(dir);
    return is;
}

/*
 * Visits `path`, reached from the root one directory at a time and never
 * through a symlink. One that is not there is not recorded, and the caller,
 * which knows what it was, says so. Unless `forced`, nothing is visited
 * beneath a directory the rules leave out, or on another filesystem under
 * --one-file-system: what the walk itself would not have reached.
 */
static void visit_path(struct walk *w, int rootfd, const char *path, bool forced)
{
    struct stat st;
    char       *copy;
    char       *p;
    char       *slash;
    int         dirfd;
    unsigned    depth = 0;
    bool        reached = true;

    if (!rs_path_is_clean(path) || strcmp(path, "/") == 0 ||
        (!w->opts->count_only && recorded(w->out, path)))
    {
        return;
    }
    dirfd = dup(rootfd);
    copy = rs_xstrdup(path + 1);
    p = copy;
    while (dirfd >= 0 && (slash = strchr(p, '/')) != NULL)
    {
        int next;

        *slash = '\0';
        if ((!forced && !reachable(w, path, (size_t)(slash - copy) + 1)) ||
            remote_beneath(w, path, (size_t)(slash - copy) + 1))
        {
            reached = false;
            break;
        }
        {
            char                        *dir = rs_xstrndup(path, (size_t)(slash - copy) + 1);
            const struct rs_scan_source *src = source_of(w->opts, dir);

            next = src ? source_open(src)
                       : open_at(dirfd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            free(dir);
        }
        (void)close(dirfd);
        dirfd = next;
        p = slash + 1;
        depth++;
    }
    if (reached && dirfd >= 0 && !forced && w->opts->one_fs)
    {
        struct stat dir;

        reached = fstat(dirfd, &dir) == 0 && dir.st_dev == w->root_dev;
    }
    if (reached && dirfd >= 0 &&
        fstatat(dirfd, p, &st, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT) == 0)
    {
        w->forced = forced;
        visit(w, dirfd, p, path, depth);
        w->forced = false;
    }
    if (dirfd >= 0)
    {
        (void)close(dirfd);
    }
    free(copy);
}

/* The paths in opts->keep, visited as state. */
static void visit_kept(struct walk *w, int rootfd)
{
    size_t k;

    for (k = 0; k < w->opts->nkeep; k++)
    {
        visit_path(w, rootfd, w->opts->keep[k], true);
    }
}

/* Each deferred group, between its two calls of opts->around, but for one
 * the first call says to leave out. False if it said to stop. */
static bool visit_deferred(struct walk *w, int rootfd)
{
    size_t g;

    for (g = 0; g < w->opts->ndefer && !w->failed; g++)
    {
        const struct rs_scan_group *grp = &w->opts->defer[g];
        enum rs_around              said = w->opts->around(w->opts->around_ctx, g, true);
        size_t                      i;

        w->deferring = true;
        for (i = 0; said != RS_AROUND_STOP && i < grp->npaths && !w->failed; i++)
        {
            if (said == RS_AROUND_WALK || i + grp->always >= grp->npaths)
            {
                visit_path(w, rootfd, grp->paths[i], false);
            }
        }
        w->deferring = false;
        (void)w->opts->around(w->opts->around_ctx, g, false);
        if (said == RS_AROUND_STOP)
        {
            return false;
        }
    }
    return true;
}

static bool scan(const struct rs_scan_opts *opts, const char *const *kept,
                 struct rs_index *out, struct rs_scan_stats *stats, struct rs_buf *err)
{
    struct walk                  w;
    struct stat                  st;
    struct rs_entry              e;
    struct rs_buf                dup;
    const struct rs_scan_source *root;
    int                          fd;
    bool                         ok;

    memset(stats, 0, sizeof(*stats));
#if defined(__APPLE__) && defined(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES)
    /* Nothing the walk touches is downloaded: a file evicted to the cloud
     * after its stat says so when it is read, instead of fetching it. */
    (void)setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_PROCESS,
                         IOPOL_MATERIALIZE_DATALESS_FILES_OFF);
#endif
    root = source_of(opts, "/");
    if (root)
    {
        fd = source_open(root);
    } else
    {
        /* The root itself may be reached through a symlink -- "/mnt/old" may
         * well be one -- so this is the one open that follows. */
        fd = open(opts->root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOATIME);
        if (fd < 0 && errno == EPERM && O_NOATIME != 0)
        {
            fd = open(opts->root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        }
    }
    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", opts->root, strerror(errno));
        return false;
    }
    if (fstat(fd, &st) < 0 || !S_ISDIR(st.st_mode))
    {
        rs_buf_addf(err, "%s: not a directory", opts->root);
        (void)close(fd);
        return false;
    }
    memset(&w, 0, sizeof(w));
    w.opts = opts;
    w.kept = kept;
    out->records_flags = rs_chflags_supported();
    out->records_acls = rs_acl_supported();
    w.out = out;
    w.stats = stats;
    w.err = err;
    w.root_dev = st.st_dev;
    w.max_depth = opts->max_depth ? opts->max_depth : RS_SCAN_MAX_DEPTH;

    if (opts->count_only)
    {
        stats->recorded = 1;
        walk_dir(&w, fd, "/", 0);
        visit_kept(&w, fd);
        (void)close(fd);
        return true;
    }
    fill_entry(&e, fd, ".", &st, 'd', rs_rules_classify(opts->rules, "/", NULL));
    e.path = rs_xstrdup("/");
    (void)rs_xattr_read(fd, &e.xattrs, &e.nxattrs);
    (void)rs_acl_read(fd, &e.acl);
    if (storing(&w, &e))
    {
        if (!opts->store(opts->store_ctx, &e, -1, &st, err))
        {
            rs_entry_free(&e);
            (void)close(fd);
            return false;
        }
        stats->stored++;
    }
    record(&w, &e);
    walk_dir(&w, fd, "/", 0);
    if (!w.failed)
    {
        visit_kept(&w, fd);
    }
    if (!w.failed && opts->ndefer > 0 && !visit_deferred(&w, fd))
    {
        (void)close(fd);
        rs_buf_addstr(err, "interrupted");
        return false;
    }
    (void)close(fd);
    if (w.failed)
    {
        return false;
    }

    rs_buf_init(&dup);
    ok = rs_index_sort(out, &dup);
    if (!ok)
    {
        rs_buf_addf(err, "internal error: %s", dup.data);
    }
    rs_buf_free(&dup);
    return ok;
}

bool rs_scan(const struct rs_scan_opts *opts, struct rs_index *out,
             struct rs_scan_stats *stats, struct rs_buf *err)
{
    const char **kept = NULL;
    bool         ok;

    if (opts->nkeep > 0)
    {
        kept = rs_xreallocarray(NULL, opts->nkeep, sizeof(*kept));
        memcpy(kept, opts->keep, opts->nkeep * sizeof(*kept));
        qsort(kept, opts->nkeep, sizeof(*kept), compare_paths);
    }
    ok = scan(opts, (const char *const *)kept, out, stats, err);
    free(kept);
    return ok;
}
