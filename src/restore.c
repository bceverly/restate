/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "restore.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "accounts.h"
#include "acl.h"
#include "arch.h"
#include "chflags.h"
#include "glob.h"
#include "hooks.h"
#include "image.h"
#include "meta.h"
#include "progress.h"
#include "sha256.h"

/* An index entry with other names: which file it is, and which entry. */
struct link {
    uint64_t dev;
    uint64_t ino;
    size_t   i;
};

struct ctx {
    const struct rs_index        *ix;
    const struct rs_restore_opts *o;
    struct rs_restore_stats      *st;
    int                           root;
    bool                         *done;      /* per index entry: put back */
    bool                         *seen;      /* per index entry: in the image */
    bool                         *wanted;    /* per index entry, with --include */
    struct link                  *linked;    /* the files with other names, by
                                              * inode, then index order */
    size_t                        nlinked;
    unsigned long                 counter;   /* for temporary names */
    struct rs_accounts            accounts;  /* merged, when c->st->merged */
};

/* The account files, merged rather than laid down as the image has them. */
static const char *const account_files[] = { "/etc/passwd", "/etc/group", "/etc/shadow",
                                             "/etc/gshadow" };

static ssize_t read_stream(void *ctx, void *data, size_t n)
{
    return rs_image_read_files(ctx, data, n);
}

static bool as_identity(const struct ctx *c, const struct rs_entry *e)
{
    return c->o->leave && c->o->leave[e - c->ix->entries];
}

/* A file read whole already, in an earlier snapshot of the same check. */
static bool is_known(const struct ctx *c, const struct rs_entry *e)
{
    return e->type == 'f' && c->o->known && c->o->known[e - c->ix->entries];
}

/* Left out, by --exclude or as identity, or known. */
static bool excluded(const struct ctx *c, const struct rs_entry *e)
{
    size_t i;

    if (as_identity(c, e) || is_known(c, e))
    {
        return true;
    }
    if (c->wanted && !c->wanted[e - c->ix->entries])
    {
        return true;
    }
    for (i = 0; i < c->o->nexclude; i++)
    {
        if (rs_glob_covers(c->o->exclude[i], e->path))
        {
            return true;
        }
    }
    return false;
}

static void said(const struct ctx *c, const char *what, const char *path)
{
    if (!c->o->quiet && (c->o->verbose || c->o->dry_run))
    {
        struct rs_buf b;

        rs_buf_init(&b);
        rs_escape(&b, path);
        (void)printf("%s%s %s\n", c->o->dry_run ? "would " : "", what, b.data ? b.data : "");
        rs_buf_free(&b);
    }
}

static void failed(struct ctx *c, const char *path, const char *why)
{
    struct rs_buf b;

    rs_buf_init(&b);
    rs_escape(&b, path);
    rs_warn("%s: %s", b.data ? b.data : "", why);
    rs_buf_free(&b);
    c->st->failed++;
}

/*
 * The directory that holds `path`, opened beneath the root one component at
 * a time, never through a symlink: what is missing on the way is made (0700,
 * until its own entry sets it), and anything that is not a directory where
 * one has to be -- a symlink above all -- is replaced, not followed. `*name`
 * points into `path` at its last component. -1 on failure, with errno set;
 * in a dry run, -2 where the way does not exist yet (it would be made).
 */
static int open_parent(struct ctx *c, const char *path, const char **name)
{
    const char *p = path + 1;
    const char *slash;
    int         fd = dup(c->root);

    while (fd >= 0 && (slash = strchr(p, '/')) != NULL)
    {
        char *comp = rs_xstrndup(p, (size_t)(slash - p));
        int   next = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

        if (next < 0 && (errno == ENOENT || errno == ENOTDIR || errno == ELOOP))
        {
            if (c->o->dry_run)
            {
                free(comp);
                (void)close(fd);
                return -2;
            }
            if (errno != ENOENT)
            {
                (void)unlinkat(fd, comp, 0);
            }
            if (mkdirat(fd, comp, 0700) == 0 || errno == EEXIST ||
                (errno == EPERM && rs_chflags_thaw(fd) &&
                 (mkdirat(fd, comp, 0700) == 0 || errno == EEXIST)))
            {
                next = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
        }
        free(comp);
        (void)close(fd);
        fd = next;
        p = slash + 1;
    }
    *name = p;
    return fd;
}

/* A name to create beside the destination, then rename over it. */
static char *temp_name(struct ctx *c)
{
    return rs_xasprintf(".restate-%ld-%lu", (long)getpid(), ++c->counter);
}

static struct timespec ts_of(const struct rs_time *t)
{
    struct timespec ts;

    ts.tv_sec = (time_t)t->sec;
    ts.tv_nsec = t->set ? (long)t->nsec : UTIME_OMIT;
    if (!t->set)
    {
        ts.tv_sec = 0;
    }
    return ts;
}

/* Whether `err` says the system cannot do this at all. */
static bool unsupported(int err)
{
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
    if (err == EOPNOTSUPP)
    {
        return true;
    }
#endif
    return err == ENOTSUP || err == ENOSYS || err == EINVAL;
}

/* The name the image's accounts gave an id, as the index records it beside
 * the files that id owned; NULL if no file it recorded had that owner. */
static const char *old_name(const struct ctx *c, unsigned long id, bool group)
{
    size_t i;

    for (i = 0; i < c->ix->count; i++)
    {
        const struct rs_entry *e = &c->ix->entries[i];

        if (!group && e->user && e->uid == id)
        {
            return e->user;
        }
        if (group && e->group && e->gid == id)
        {
            return e->group;
        }
    }
    return NULL;
}

static unsigned long acl_uid(const void *ctx, unsigned long id)
{
    const struct ctx *c = ctx;
    const char       *name = old_name(c, id, false);
    uint64_t          now;

    return name && rs_accounts_uid(&c->accounts, name, &now) ? (unsigned long)now : id;
}

static unsigned long acl_gid(const void *ctx, unsigned long id)
{
    const struct ctx *c = ctx;
    const char       *name = old_name(c, id, true);
    uint64_t          now;

    return name && rs_accounts_gid(&c->accounts, name, &now) ? (unsigned long)now : id;
}

/* The entry's extended attributes on the open `fd`, after its owner. An
 * ACL's users and groups are mapped by name, as owners are. */
static void set_xattrs(struct ctx *c, int fd, const struct rs_entry *e)
{
    size_t i;

    for (i = 0; i < e->nxattrs; i++)
    {
        struct rs_xattr one = e->xattrs[i];

        one.value = rs_xmalloc(one.len ? one.len : 1);
        if (one.len)
        {
            memcpy(one.value, e->xattrs[i].value, one.len);
        }
        if (c->st->merged && rs_xattr_is_acl(one.name))
        {
            (void)rs_xattr_map_acl(one.value, one.len, acl_uid, acl_gid, c);
        }
        c->st->xattrs += rs_xattr_write(fd, &one, 1);
        free(one.value);
    }
}

/* An NFSv4 or macOS ACL's user or group (acl.h): by name, through the
 * merged accounts, as owners are; by number where it has no name. */
static void acl_map(const void *ctx, bool group, const char *name, uint64_t *id)
{
    const struct ctx *c = ctx;

    if (c->st->merged && name != NULL)
    {
        (void)(group ? rs_accounts_gid(&c->accounts, name, id)
                     : rs_accounts_uid(&c->accounts, name, id));
    }
}

/*
 * The entry's NFSv4 or macOS ACL (acl.h) on the open `fd`, after its mode:
 * a mode set on a file with an NFSv4 ACL rewrites the ACL to match, or
 * drops it. Where the index records ACLs and this file had none, any it has
 * now -- one its directory passed on as it was made -- is taken off. One
 * that cannot be set is counted, and said once.
 */
static void set_acl(struct ctx *c, int fd, const struct rs_entry *e)
{
    if (!c->ix->records_acls)
    {
        return;   /* nothing known of them: what the file has is left */
    }
    if (!rs_acl_supported())
    {
        if (e->acl)
        {
            c->st->acls++;
            c->st->acls_none = true;
        }
        return;
    }
    if (rs_acl_set(fd, e->acl, acl_map, c) != 0)
    {
        c->st->acls++;
        if (c->o->verbose && !c->o->quiet)
        {
            struct rs_buf b;

            rs_buf_init(&b);
            rs_escape(&b, e->path);
            (void)fprintf(stderr, "restate: %s: its ACL could not be set: %s\n",
                          b.data ? b.data : "", strerror(errno));
            rs_buf_free(&b);
        }
    }
}

/* The owner `e` is to have: by name, through the merged accounts, where the
 * index has a name. */
static void owner_of(const struct ctx *c, const struct rs_entry *e, uint64_t *uid,
                     uint64_t *gid)
{
    *uid = e->uid;
    *gid = e->gid;
    if (c->st->merged)
    {
        (void)rs_accounts_uid(&c->accounts, e->user, uid);
        (void)rs_accounts_gid(&c->accounts, e->group, gid);
    }
}

static bool thaw_one(int dir, const char *name);

/* Owner, extended attributes, mode, ACL and times on `name` in `dir` (a
 * temporary, not yet renamed); the attributes and ACL through `xfd`, open
 * on it, or none if it is -1. Owner first: chown clears set-id bits and
 * capabilities, which the attributes and chmod then put back; mode after
 * the attributes, since setting a POSIX ACL sets the group bits from it;
 * an NFSv4 or macOS ACL after the mode, which would rewrite it. */
static bool set_meta(struct ctx *c, int dir, const char *name, const struct rs_entry *e,
                     bool symlink, int xfd)
{
    struct timespec ts[2];
    int             flags = symlink ? AT_SYMLINK_NOFOLLOW : 0;
    uint64_t        uid;
    uint64_t        gid;

    owner_of(c, e, &uid, &gid);
    /* EPERM, as root, is an immutable flag (FreeBSD's base has some), which
     * set_flags puts back at the end if the index has it. */
    if (fchownat(dir, name, (uid_t)uid, (gid_t)gid, AT_SYMLINK_NOFOLLOW) != 0)
    {
        int err = errno;

        if (err == EPERM && thaw_one(dir, name))
        {
            err = fchownat(dir, name, (uid_t)uid, (gid_t)gid, AT_SYMLINK_NOFOLLOW) == 0 ? 0
                                                                                      : errno;
        }
        if (err != 0 && err != EPERM)
        {
            errno = err;
            return false;
        }
        c->st->owners += err != 0;
    }
    if (xfd >= 0)
    {
        set_xattrs(c, xfd, e);
    }
    if (!symlink && fchmodat(dir, name, (mode_t)e->mode, 0) != 0)
    {
        return false;
    }
    if (xfd >= 0)
    {
        set_acl(c, xfd, e);
    }
    /* A symlink's own mode: real on macOS and the BSDs, where a link takes
     * its mode from the umask it was made under (restate's is tight); on
     * Linux always 0777, and not to be changed, so "not supported" is fine. */
    if (symlink && fchmodat(dir, name, (mode_t)e->mode, AT_SYMLINK_NOFOLLOW) != 0 &&
        !unsupported(errno))
    {
        return false;
    }
    ts[0] = ts_of(&e->atime);
    ts[1] = ts_of(&e->mtime);
    return utimensat(dir, name, ts, flags) == 0;
}

/* Owner, extended attributes, mode, ACL and times, as set_meta sets them, on a
 * file already in place: through `fd`, open on it, so they land on the file
 * that was checked and not on whatever its name has since become. */
static bool set_meta_fd(struct ctx *c, int fd, const struct rs_entry *e)
{
    struct timespec ts[2];
    uint64_t        uid;
    uint64_t        gid;

    owner_of(c, e, &uid, &gid);
    if (fchown(fd, (uid_t)uid, (gid_t)gid) != 0)
    {
        int err = errno;

        /* As set_meta's: an immutable flag, put back by set_flags. */
        if (err == EPERM && rs_chflags_thaw(fd))
        {
            err = fchown(fd, (uid_t)uid, (gid_t)gid) == 0 ? 0 : errno;
        }
        if (err != 0 && err != EPERM)
        {
            errno = err;
            return false;
        }
        c->st->owners += err != 0;
    }
    set_xattrs(c, fd, e);
    if (fchmod(fd, (mode_t)e->mode) != 0)
    {
        return false;
    }
    set_acl(c, fd, e);
    ts[0] = ts_of(&e->atime);
    ts[1] = ts_of(&e->mtime);
    return futimens(fd, ts) == 0;
}

/* Whether what `fd` reads hashes to `hash`. */
static bool hashes_to(int fd, const char *hash)
{
    unsigned char    chunk[65536];
    struct rs_sha256 sha;
    char             hex[RS_SHA256_HEX_SIZE];
    ssize_t          n;

    rs_sha256_init(&sha);
    while ((n = read(fd, chunk, sizeof(chunk))) > 0)
    {
        rs_sha256_update(&sha, chunk, (size_t)n);
    }
    rs_sha256_final(&sha, hex);
    return n == 0 && strcmp(hex, hash) == 0;
}

static int by_inode(const void *pa, const void *pb)
{
    const struct link *a = pa;
    const struct link *b = pb;

    if (a->dev != b->dev)
    {
        return a->dev < b->dev ? -1 : 1;
    }
    if (a->ino != b->ino)
    {
        return a->ino < b->ino ? -1 : 1;
    }
    return a->i < b->i ? -1 : a->i > b->i;
}

/* The files the index records with other names, grouped by inode. */
static void group_links(struct ctx *c)
{
    size_t i;

    c->linked = rs_xcalloc(c->ix->count + 1, sizeof(*c->linked));
    for (i = 0; i < c->ix->count; i++)
    {
        const struct rs_entry *e = &c->ix->entries[i];

        if (e->type == 'f' && e->nlink >= 2)
        {
            c->linked[c->nlinked].dev = e->dev;
            c->linked[c->nlinked].ino = e->ino;
            c->linked[c->nlinked++].i = i;
        }
    }
    qsort(c->linked, c->nlinked, sizeof(*c->linked), by_inode);
}

/* One past the last of the group of names that begins at `from`. */
static size_t group_end(const struct ctx *c, size_t from)
{
    size_t to = from + 1;

    while (to < c->nlinked && c->linked[to].dev == c->linked[from].dev &&
           c->linked[to].ino == c->linked[from].ino)
    {
        to++;
    }
    return to;
}

/* Where the group of names `e` is one of begins. */
static size_t group_start(const struct ctx *c, const struct rs_entry *e)
{
    size_t lo = 0;
    size_t hi = c->nlinked;

    while (lo < hi)
    {
        size_t             mid = lo + (hi - lo) / 2;
        const struct link *m = &c->linked[mid];

        if (m->dev < e->dev || (m->dev == e->dev && m->ino < e->ino))
        {
            lo = mid + 1;
        } else
        {
            hi = mid;
        }
    }
    return lo;
}

/* What is at `path` beneath the root, found without making anything on the
 * way or following a symlink. */
static bool stat_beneath(const struct ctx *c, const char *path, struct stat *st)
{
    const char *p = path + 1;
    const char *slash;
    int         fd = dup(c->root);
    bool        found;

    while (fd >= 0 && (slash = strchr(p, '/')) != NULL)
    {
        char *comp = rs_xstrndup(p, (size_t)(slash - p));
        int   next = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

        free(comp);
        (void)close(fd);
        fd = next;
        p = slash + 1;
    }
    if (fd < 0)
    {
        return false;
    }
    found = fstatat(fd, p, st, AT_SYMLINK_NOFOLLOW) == 0;
    (void)close(fd);
    return found;
}

/*
 * Whether the file `st` describes has exactly the names the index gives `e`
 * and the files linked to it -- those not left out -- and no others: then it
 * can be left as it is, and each of its names with it. A file with no other
 * name in the index has to have none here.
 */
static bool names_as_indexed(const struct ctx *c, const struct rs_entry *e, const struct stat *st)
{
    size_t from;
    size_t to;
    size_t k;
    size_t names = 0;

    if (e->nlink < 2)
    {
        return st->st_nlink == 1;
    }
    from = group_start(c, e);
    to = from < c->nlinked ? group_end(c, from) : from;
    for (k = from; k < to; k++)
    {
        const struct rs_entry *b = &c->ix->entries[c->linked[k].i];
        struct stat            other;

        if (excluded(c, b))
        {
            continue;
        }
        names++;
        if (b != e && (!stat_beneath(c, b->path, &other) || other.st_dev != st->st_dev ||
                       other.st_ino != st->st_ino))
        {
            return false;
        }
    }
    return (uint64_t)st->st_nlink == names;
}

/*
 * The file already at `name` in `dir`, open, if it is the one the index
 * records: a regular file of the index's size and modification time, whose
 * content hashes to the index's digest, and with the index's names for it
 * and no others. Else -1. Writing it again would take as much space again
 * as it does, beside it, until the rename -- more than a full disk has, for
 * a large one -- and the time to write it, for nothing.
 */
static int in_place(const struct ctx *c, int dir, const char *name, const struct rs_entry *e)
{
    struct stat    st;
    struct rs_time atime;
    struct rs_time mtime;
    struct rs_time ctime;
    int            fd;

    if (e->hash_state != RS_HASH_PRESENT)
    {
        return -1;
    }
    /* Non-blocking: a FIFO in its place is not waited on. */
    fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
    {
        return -1;
    }
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (uint64_t)st.st_size == e->size)
    {
        rs_stat_times(&st, &atime, &mtime, &ctime);
        if (rs_time_equal(&mtime, &e->mtime) && names_as_indexed(c, e, &st) &&
            hashes_to(fd, e->hash))
        {
            return fd;
        }
    }
    (void)close(fd);
    return -1;
}

/*
 * Clears the file flags that refuse a change (chflags.h) from `name` in
 * `dir` -- a file, a directory or a FIFO, never followed -- (thaw_one) and,
 * thaw_at, from `dir` itself: true if any were cleared, so that what they
 * refused is worth trying again. The last pass (set_flags) puts back the
 * ones the index has.
 */
static bool thaw_one(int dir, const char *name)
{
    struct stat st;
    bool        any = false;

    if (name && fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
        (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISFIFO(st.st_mode)))
    {
        int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);

        if (fd >= 0)
        {
            any = rs_chflags_thaw(fd);
            (void)close(fd);
        }
    }
    return any;
}

static bool thaw_at(int dir, const char *name)
{
    bool any = rs_chflags_thaw(dir);

    return thaw_one(dir, name) || any;
}

/* Renames `tmp` over `name`; a directory in the way is not replaced. */
static bool put_in_place(struct ctx *c, int dir, const char *tmp, const char *name,
                         const char *path)
{
    if (renameat(dir, tmp, dir, name) == 0 ||
        (errno == EPERM && thaw_at(dir, name) && renameat(dir, tmp, dir, name) == 0))
    {
        return true;
    }
    {
        bool in_way = errno == EISDIR || errno == ENOTEMPTY || errno == EEXIST;

        failed(c, path, in_way ? "a directory is in the way; left as it is" : strerror(errno));
    }
    (void)unlinkat(dir, tmp, 0);
    return false;
}

/* The merged text for `path`, if it is an account file and the accounts
 * were merged; else NULL. */
static const char *merged_text(const struct ctx *c, const char *path)
{
    if (!c->st->merged)
    {
        return NULL;
    }
    if (strcmp(path, account_files[0]) == 0)
    {
        return c->accounts.passwd;
    }
    if (strcmp(path, account_files[1]) == 0)
    {
        return c->accounts.group;
    }
    if (strcmp(path, account_files[2]) == 0)
    {
        return c->accounts.shadow;
    }
    if (strcmp(path, account_files[3]) == 0)
    {
        return c->accounts.gshadow;
    }
    return NULL;
}

static bool write_text(int fd, const char *text)
{
    size_t left = strlen(text);

    while (left > 0)
    {
        ssize_t w = write(fd, text, left);

        if (w < 0 && errno == EINTR)
        {
            continue;
        }
        if (w <= 0)
        {
            return false;
        }
        text += w;
        left -= (size_t)w;
    }
    return true;
}

/* A regular file: written beside its place, hashed as it is written, and
 * put in place only if the digest is the index's. */
static bool restore_file(struct ctx *c, struct rs_tar_reader *r, const struct rs_entry *e,
                         struct rs_buf *err)
{
    unsigned char    chunk[65536];
    struct rs_sha256 sha;
    char             hex[RS_SHA256_HEX_SIZE];
    const char      *name;
    const char      *merged = merged_text(c, e->path);
    int              dir = open_parent(c, e->path, &name);
    char            *tmp = NULL;
    int              out = -1;
    int              kept = -1;
    bool             ok = true;
    bool             wrote = true;
    ssize_t          n;

    /* Already there, as the image has it: read past, and checked, but not
     * written again. */
    if (dir >= 0 && !c->o->dry_run && !merged)
    {
        kept = in_place(c, dir, name, e);
    }
    if (dir == -1)
    {
        failed(c, e->path, strerror(errno));
        wrote = false;
    } else if (dir >= 0 && !c->o->dry_run && kept < 0)
    {
        tmp = temp_name(c);
        out = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (out < 0 && errno == EPERM && thaw_at(dir, NULL))
        {
            out = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        }
        if (out < 0)
        {
            failed(c, e->path, strerror(errno));
            wrote = false;
        }
    }
    rs_sha256_init(&sha);
    while ((n = rs_tar_read(r, chunk, sizeof(chunk), err)) > 0)
    {
        rs_sha256_update(&sha, chunk, (size_t)n);
        rs_progress_bytes((uint64_t)n);
        c->st->bytes += (uint64_t)n;
        if (out >= 0 && !merged)
        {
            const unsigned char *p = chunk;
            size_t               left = (size_t)n;

            while (left > 0 && wrote)
            {
                ssize_t w = write(out, p, left);

                if (w < 0 && errno == EINTR)
                {
                    continue;
                }
                if (w <= 0)
                {
                    failed(c, e->path, strerror(errno));
                    wrote = false;
                    break;
                }
                p += w;
                left -= (size_t)w;
            }
        }
    }
    if (n < 0)
    {
        ok = false;   /* the stream itself: nothing more can be read */
    }
    rs_sha256_final(&sha, hex);
    /* An account file: the image's copy checked, as every file is, and the
     * merged one written in its place. */
    if (merged && out >= 0 && ok && !write_text(out, merged))
    {
        failed(c, e->path, strerror(errno));
        wrote = false;
    }
    if (ok && (e->hash_state != RS_HASH_PRESENT || strcmp(hex, e->hash) != 0))
    {
        struct rs_buf b;

        rs_buf_init(&b);
        rs_escape(&b, e->path);
        rs_warn("%s: %s; not put back", b.data ? b.data : "",
                e->hash_state == RS_HASH_PRESENT
                    ? "its content is not what the index says it is"
                    : "it could not be read when it was captured");
        rs_buf_free(&b);
        c->st->refused++;
        wrote = false;
    }
    if (kept >= 0)
    {
        if (wrote && ok && !set_meta_fd(c, kept, e) &&
            !(errno == EPERM && rs_chflags_thaw(kept) && set_meta_fd(c, kept, e)))
        {
            failed(c, e->path, strerror(errno));
            wrote = false;
        }
        (void)close(kept);
        if (wrote && ok)
        {
            c->st->unchanged++;
        }
    }
    if (out >= 0)
    {
        if (wrote && ok && !set_meta(c, dir, tmp, e, false, out))
        {
            failed(c, e->path, strerror(errno));
            wrote = false;
        }
        (void)close(out);
        if (wrote && ok)
        {
            wrote = put_in_place(c, dir, tmp, name, e->path);
        } else
        {
            (void)unlinkat(dir, tmp, 0);
        }
    }
    if (ok && wrote)
    {
        c->st->files++;
        c->done[e - c->ix->entries] = true;
        said(c, kept >= 0 ? "leave as it is" : "restore", e->path);
    }
    free(tmp);
    if (dir >= 0)
    {
        (void)close(dir);
    }
    return ok;
}

static int make_special(int dir, const char *tmp, const struct rs_entry *e)
{
    switch (e->type)
    {
    case 'l':
        return symlinkat(e->target, dir, tmp);
    case 'p':
        return mkfifoat(dir, tmp, 0600);
    default:
        return mknodat(dir, tmp, (mode_t)((e->type == 'c' ? S_IFCHR : S_IFBLK) | 0600),
                       (dev_t)e->rdev);
    }
}

/* A symlink, a FIFO or a device node: made beside its place, then renamed. */
static void restore_special(struct ctx *c, const struct rs_entry *e)
{
    const char *name;
    int         dir = open_parent(c, e->path, &name);
    char       *tmp;
    int         made;

    if (dir == -2)
    {
        said(c, "restore", e->path);
        return;
    }
    if (dir < 0)
    {
        failed(c, e->path, strerror(errno));
        return;
    }
    if (c->o->dry_run)
    {
        said(c, "restore", e->path);
        (void)close(dir);
        return;
    }
    tmp = temp_name(c);
    made = make_special(dir, tmp, e);
    if (made != 0 && errno == EPERM && thaw_at(dir, NULL))
    {
        made = make_special(dir, tmp, e);
    }
    if (made != 0)
    {
        failed(c, e->path, strerror(errno));
    } else if (!set_meta(c, dir, tmp, e, e->type == 'l', -1))
    {
        failed(c, e->path, strerror(errno));
        (void)unlinkat(dir, tmp, 0);
    } else if (put_in_place(c, dir, tmp, name, e->path))
    {
        if (e->type == 'l')
        {
            c->st->symlinks++;
        } else
        {
            c->st->other++;
        }
        c->done[e - c->ix->entries] = true;
        said(c, "restore", e->path);
    }
    free(tmp);
    (void)close(dir);
}

/* A directory: there, and a directory, now; its owner, mode and times once
 * everything in it is in (finish_dirs). */
static void restore_dir(struct ctx *c, const struct rs_entry *e)
{
    const char *name;
    int         dir = open_parent(c, e->path, &name);
    struct stat st;

    if (dir == -2 || (dir >= 0 && c->o->dry_run))
    {
        c->done[e - c->ix->entries] = true;
        if (dir >= 0)
        {
            (void)close(dir);
        }
        return;
    }
    if (dir < 0)
    {
        failed(c, e->path, strerror(errno));
        return;
    }
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISDIR(st.st_mode))
    {
        /* A file or a symlink where the image has a directory: the image's. */
        (void)unlinkat(dir, name, 0);
    }
    if (mkdirat(dir, name, 0700) != 0 && errno != EEXIST)
    {
        failed(c, e->path, strerror(errno));
    } else
    {
        c->done[e - c->ix->entries] = true;
    }
    (void)close(dir);
}

/* Each directory's owner, mode and times, deepest first. */
static void finish_dirs(struct ctx *c)
{
    size_t i = c->ix->count;

    while (i > 0)
    {
        const struct rs_entry *e = &c->ix->entries[--i];
        const char            *name;
        int                    dir;
        int                    fd;

        if (e->type != 'd' || !c->done[i] || strcmp(e->path, "/") == 0)
        {
            continue;
        }
        c->st->directories++;
        said(c, "restore", e->path);
        if (c->o->dry_run)
        {
            continue;
        }
        dir = open_parent(c, e->path, &name);
        fd = dir >= 0 ? openat(dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
        if (fd < 0 || (!set_meta(c, fd, ".", e, false, fd) &&
                       !(errno == EPERM && rs_chflags_thaw(fd) &&
                         set_meta(c, fd, ".", e, false, fd))))
        {
            failed(c, e->path, strerror(errno));
        }
        if (fd >= 0)
        {
            (void)close(fd);
        }
        if (dir >= 0)
        {
            (void)close(dir);
        }
    }
}

/*
 * The file flags (chflags.h), last of all: an immutable or append-only one
 * set any earlier refuses the rest -- a file's times, a directory's next
 * entry. On a system without them, they are counted, and said once.
 */
static void set_flags(struct ctx *c)
{
    size_t i;

    for (i = 0; i < c->ix->count; i++)
    {
        const struct rs_entry *e = &c->ix->entries[i];
        const char            *name;
        struct stat            st;
        int                    dir;
        int                    fd = -1;

        if (!e->flags || !c->done[i] || c->o->dry_run)
        {
            continue;
        }
        if (!rs_chflags_supported() || (e->flags & rs_chflags_settable()) != e->flags)
        {
            c->st->flags++;
            c->st->flags_none = c->st->flags_none || !rs_chflags_supported();
            if (!rs_chflags_supported())
            {
                continue;
            }
        }
        if (e->type != 'f' && e->type != 'd' && e->type != 'p')
        {
            c->st->flags++;   /* a symlink's, a device's: not opened to set them */
            continue;
        }
        dir = open_parent(c, e->path, &name);
        if (dir >= 0)
        {
            fd = strcmp(e->path, "/") == 0
                     ? openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                     : openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            (void)close(dir);
        }
        if (fd < 0 || fstat(fd, &st) != 0 ||
            (e->type == 'd') != S_ISDIR(st.st_mode) || rs_chflags_set(fd, e->flags) != 0)
        {
            c->st->flags++;
        }
        if (fd >= 0)
        {
            (void)close(fd);
        }
    }
}

/*
 * Hard links: every path of one file, made a link to the first put back. A
 * name that is a link to it already is left as it is.
 */
static void link_files(struct ctx *c)
{
    size_t from = 0;

    while (from < c->nlinked)
    {
        size_t to = group_end(c, from);
        size_t i = from;
        size_t j;

        while (i < to && !c->done[c->linked[i].i])
        {
            i++;
        }
        for (j = i + 1; j < to; j++)
        {
            const struct rs_entry *a = &c->ix->entries[c->linked[i].i];
            const struct rs_entry *b = &c->ix->entries[c->linked[j].i];
            const char            *an;
            const char            *bn;
            int                    ad;
            int                    bd;
            struct stat            as;
            struct stat            bs;

            if (excluded(c, b))
            {
                continue;
            }
            /* Linked to this one, whether it was put back on its own or not. */
            c->done[c->linked[j].i] = false;
            c->st->links++;
            if (c->o->dry_run)
            {
                said(c, "link", b->path);
                continue;
            }
            ad = open_parent(c, a->path, &an);
            bd = open_parent(c, b->path, &bn);
            if (ad >= 0 && bd >= 0 && fstatat(ad, an, &as, AT_SYMLINK_NOFOLLOW) == 0 &&
                fstatat(bd, bn, &bs, AT_SYMLINK_NOFOLLOW) == 0 && as.st_dev == bs.st_dev &&
                as.st_ino == bs.st_ino)
            {
                said(c, "leave as it is", b->path);
            } else
            {
                char *tmp = temp_name(c);

                said(c, "link", b->path);
                if (ad < 0 || bd < 0 || linkat(ad, an, bd, tmp, 0) != 0)
                {
                    failed(c, b->path, strerror(errno));
                } else
                {
                    (void)put_in_place(c, bd, tmp, bn, b->path);
                }
                free(tmp);
            }
            if (ad >= 0)
            {
                (void)close(ad);
            }
            if (bd >= 0)
            {
                (void)close(bd);
            }
        }
        from = to;
    }
}

static bool account_file(const char *path)
{
    size_t i;

    for (i = 0; i < sizeof(account_files) / sizeof(account_files[0]); i++)
    {
        if (strcmp(path, account_files[i]) == 0)
        {
            return true;
        }
    }
    return false;
}

/* A file as a plan sees it, from the index alone: put back unless the
 * capture could not read it, its content taken on trust. */
static void plan_file(struct ctx *c, const struct rs_entry *e)
{
    if (e->hash_state != RS_HASH_PRESENT)
    {
        struct rs_buf b;

        rs_buf_init(&b);
        rs_escape(&b, e->path);
        rs_warn("%s: it could not be read when it was captured; not put back",
                b.data ? b.data : "");
        rs_buf_free(&b);
        c->st->refused++;
        return;
    }
    c->st->files++;
    c->st->bytes += e->size;
    c->done[e - c->ix->entries] = true;
    said(c, "restore", e->path);
}

/* What the image holds for `e`, a member of type `want` -- read from `r`, or
 * with no `r`, planned from the index -- put back, or left out. */
static bool put_back(struct ctx *c, struct rs_tar_reader *r, const struct rs_entry *e, char want,
                     struct rs_buf *err)
{
    c->seen[e - c->ix->entries] = true;
    if (c->o->kit && account_file(e->path))
    {
        return true;
    }
    if (as_identity(c, e))
    {
        c->st->identity++;
        return true;
    }
    if (is_known(c, e))
    {
        c->st->known++;
        return true;
    }
    if (excluded(c, e))
    {
        c->st->excluded++;
        return true;
    }
    if (want == 'f' && c->o->arch && e->arch && !rs_arch_same(e->arch, c->o->arch))
    {
        if (e->package)
        {
            c->st->other_arch_left++;
            said(c, "leave as this processor's package has it", e->path);
            return true;
        }
        c->st->other_arch++;
    }
    c->st->planned++;
    if (c->o->plan && c->o->plan->n < c->o->plan_max)
    {
        char *shown = rs_utf8_lossy(e->path, strlen(e->path));

        rs_jval_set_string(rs_jarr_add(c->o->plan), shown);
        free(shown);
    }
    if (want == 'f' && c->o->hooks && rs_hook_is_marker(e->path))
    {
        rs_jval_set_string(rs_jarr_add(c->o->hooks), e->path);
    }
    switch (want)
    {
    case 'f':
        if (!r)
        {
            plan_file(c, e);
            return true;
        }
        return restore_file(c, r, e, err);
    case 'd':
        restore_dir(c, e);
        return true;
    default:
        restore_special(c, e);
        return true;
    }
}

/* One member of the image: it has to be an entry the index lists, and the
 * thing the index says. */
static bool member(struct ctx *c, struct rs_tar_reader *r, struct rs_tar_entry *m,
                   struct rs_buf *err)
{
    static const char      prefix[] = RS_IMAGE_FILES_DIR "/";
    const char            *path;
    const struct rs_entry *e;
    char                   want;

    /* A directory's name may end in a slash, as other tars write it. */
    while (m->name.len > 1 && m->name.data[m->name.len - 1] == '/')
    {
        m->name.data[--m->name.len] = '\0';
    }
    rs_progress_path(m->name.data);
    if (strcmp(m->name.data, RS_IMAGE_INDEX_NAME) == 0 ||
        strcmp(m->name.data, RS_IMAGE_FILES_DIR) == 0)
    {
        return true;   /* the index of an image from before 1.1; the root */
    }
    if (strncmp(m->name.data, prefix, sizeof(prefix) - 1) != 0)
    {
        c->st->refused++;
        rs_warn("%s: not part of an image's files; refused", m->name.data);
        return true;
    }
    path = m->name.data + sizeof(prefix) - 2;   /* from its leading slash */
    e = rs_path_is_clean(path) ? rs_index_find(c->ix, path) : NULL;
    switch (m->typeflag)
    {
    case '0':
        want = 'f';
        break;
    case '5':
        want = 'd';
        break;
    case '2':
        want = 'l';
        break;
    case '6':
        want = 'p';
        break;
    default:
        want = '?';
        break;
    }
    if (!e || e->type != want || !e->stored || strcmp(e->stored, m->name.data) != 0 ||
        (want == 'l' && (!e->target || strcmp(e->target, m->linkname.data) != 0)) ||
        (want == 'f' && e->size != m->size))
    {
        struct rs_buf b;

        rs_buf_init(&b);
        rs_escape(&b, path);
        rs_warn("%s: in the image, but not as the index records it; refused",
                b.data ? b.data : "");
        rs_buf_free(&b);
        c->st->refused++;
        return true;
    }
    return put_back(c, r, e, want, err);
}

/* A small file beneath the root, read without making anything on the way
 * or following a symlink; NULL if it is not there. */
static char *read_beneath(const struct ctx *c, const char *path)
{
    const char   *p = path + 1;
    const char   *slash;
    int           fd = dup(c->root);
    struct rs_buf text;
    char          chunk[8192];
    ssize_t       n;

    while (fd >= 0 && (slash = strchr(p, '/')) != NULL)
    {
        char *comp = rs_xstrndup(p, (size_t)(slash - p));
        int   next = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);

        free(comp);
        (void)close(fd);
        fd = next;
        p = slash + 1;
    }
    if (fd >= 0)
    {
        int file = openat(fd, p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);

        (void)close(fd);
        fd = file;
    }
    if (fd < 0)
    {
        return NULL;
    }
    rs_buf_init(&text);
    rs_buf_add(&text, "", 0);
    while ((n = read(fd, chunk, sizeof(chunk))) > 0 && text.len < (size_t)16 * 1024 * 1024)
    {
        rs_buf_add(&text, chunk, (size_t)n);
    }
    (void)close(fd);
    return rs_buf_detach(&text);
}

/*
 * The image's account files, from its kit -- each checked against its
 * digest in the index, as any file is -- merged with the system's own. False
 * if they cannot be: an image from before 1.1, with no kit, or a kit
 * without them; owners are then restored by number.
 */
static bool merge_accounts(struct ctx *c, const char *path)
{
    struct rs_image_stream  s;
    struct rs_tar_reader    r;
    struct rs_tar_entry     m;
    struct rs_buf           err;
    struct rs_buf           texts[4];
    struct rs_account_files now;
    struct rs_account_files old;
    char                   *mine[4];
    size_t                  k;
    bool                    ok;

    rs_buf_init(&err);
    for (k = 0; k < 4; k++)
    {
        rs_buf_init(&texts[k]);
        mine[k] = NULL;
    }
    if (!rs_image_open_kit(path, c->ix, &s, &err))
    {
        rs_buf_free(&err);
        return false;
    }
    rs_tar_reader_init(&r, read_stream, &s);
    rs_tar_entry_init(&m);
    while (rs_tar_next(&r, &m, &err) == 1)
    {
        for (k = 0; k < 4; k++)
        {
            char                  *want = rs_xasprintf(RS_IMAGE_FILES_DIR "%s", account_files[k]);
            const struct rs_entry *e = rs_index_find(c->ix, account_files[k]);

            if (strcmp(m.name.data, want) == 0 && e && e->hash_state == RS_HASH_PRESENT &&
                m.typeflag == '0')
            {
                unsigned char    chunk[8192];
                struct rs_sha256 sha;
                char             hex[RS_SHA256_HEX_SIZE];
                ssize_t          n;

                rs_sha256_init(&sha);
                rs_buf_reset(&texts[k]);
                while ((n = rs_tar_read(&r, chunk, sizeof(chunk), &err)) > 0)
                {
                    rs_sha256_update(&sha, chunk, (size_t)n);
                    rs_buf_add(&texts[k], chunk, (size_t)n);
                }
                rs_buf_add(&texts[k], "", 0);
                rs_sha256_final(&sha, hex);
                if (strcmp(hex, e->hash) != 0)
                {
                    rs_warn("%s: its content is not what the index says it is; the accounts are "
                            "not merged", account_files[k]);
                    rs_buf_free(&texts[k]);
                    rs_buf_init(&texts[k]);
                }
            }
            free(want);
        }
    }
    rs_tar_entry_free(&m);
    (void)rs_image_close_files(&s, true, &err);
    rs_buf_reset(&err);

    old.passwd = texts[0].data;
    old.group = texts[1].data;
    old.shadow = texts[2].data;
    old.gshadow = texts[3].data;
    for (k = 0; k < 4; k++)
    {
        mine[k] = read_beneath(c, account_files[k]);
    }
    now.passwd = mine[0];
    now.group = mine[1];
    now.shadow = mine[2];
    now.gshadow = mine[3];
    ok = rs_accounts_merge(&now, &old, &c->accounts, &err);
    for (k = 0; k < 4; k++)
    {
        free(mine[k]);
        rs_buf_free(&texts[k]);
    }
    rs_buf_free(&err);
    return ok;
}

/* With --include: what it covers, and every directory that is in the way
 * to it, so those are made as the image has them. */
static bool *wanted_entries(const struct rs_index *ix, const char *const *include, size_t n)
{
    bool  *wanted = rs_xcalloc(ix->count + 1, sizeof(*wanted));
    size_t i;
    size_t k;

    for (i = 0; i < ix->count; i++)
    {
        const char *p = ix->entries[i].path;
        char       *up;
        char       *slash;
        bool        in = false;

        for (k = 0; k < n && !in; k++)
        {
            in = rs_glob_covers(include[k], p);
        }
        if (!in || wanted[i])
        {
            continue;
        }
        wanted[i] = true;
        up = rs_xstrdup(p);
        while ((slash = strrchr(up, '/')) != NULL)
        {
            const struct rs_entry *d;

            *(slash == up ? slash + 1 : slash) = '\0';
            d = rs_index_find(ix, up);
            if (d)
            {
                wanted[d - ix->entries] = true;
            }
            if (slash == up)
            {
                break;
            }
        }
        free(up);
    }
    return wanted;
}

bool rs_restore(const char *path, const struct rs_index *ix, const struct rs_restore_opts *o,
                struct rs_restore_stats *st, struct rs_buf *err)
{
    struct rs_image_stream s;
    struct rs_tar_reader   r;
    struct rs_tar_entry    m;
    struct ctx             c;
    struct sigaction       ignore;
    struct sigaction       saved;
    uint64_t               total = 0;
    size_t                 i;
    int                    more;
    bool                   ok;

    memset(st, 0, sizeof(*st));
    memset(&c, 0, sizeof(c));
    c.ix = ix;
    c.o = o;
    c.st = st;
    c.root = open(o->root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (c.root < 0)
    {
        rs_buf_addf(err, "%s: %s", o->root, strerror(errno));
        return false;
    }
    /* gzip or gpg giving up would otherwise kill restate with SIGPIPE on the
     * next write into it, before it could say why. */
    memset(&ignore, 0, sizeof(ignore));
    ignore.sa_handler = SIG_IGN;
    (void)sigaction(SIGPIPE, &ignore, &saved);
    /* The accounts first: every owner is mapped through them -- but a plan
     * reads nothing beyond the index, and names no owner. */
    if (!o->numeric_owner && !o->index_only)
    {
        st->merged = merge_accounts(&c, path);
    }
    if (!o->index_only &&
        (o->kit ? !rs_image_open_kit(path, ix, &s, err)
                : !rs_image_open_files_matching(path, ix, o->include, o->ninclude, o->known, &s,
                                                err)))
    {
        (void)sigaction(SIGPIPE, &saved, NULL);
        rs_accounts_free(&c.accounts);
        (void)close(c.root);
        return false;
    }
    c.done = rs_xcalloc(ix->count + 1, sizeof(*c.done));
    c.seen = rs_xcalloc(ix->count + 1, sizeof(*c.seen));
    if (o->ninclude > 0)
    {
        c.wanted = wanted_entries(ix, o->include, o->ninclude);
    }
    group_links(&c);
    for (i = 0; i < ix->count; i++)
    {
        if (ix->entries[i].type == 'f' && ix->entries[i].stored && !o->kit)
        {
            total += ix->entries[i].size;
        }
    }
    rs_progress_phase("restoring", total);
    if (o->index_only)
    {
        /* What the stream would hold, in the index's order, read from it. */
        for (i = 0; i < ix->count; i++)
        {
            const struct rs_entry *e = &ix->entries[i];

            if (e->stored && strcmp(e->path, "/") != 0 &&
                (e->type == 'f' || e->type == 'd' || e->type == 'l' || e->type == 'p'))
            {
                (void)put_back(&c, NULL, e, e->type, err);
            }
        }
        more = 0;
    } else
    {
        rs_tar_reader_init(&r, read_stream, &s);
        rs_tar_entry_init(&m);
        while ((more = rs_tar_next(&r, &m, err)) == 1)
        {
            if (!member(&c, &r, &m, err))
            {
                more = -1;
                break;
            }
        }
        rs_tar_entry_free(&m);
    }
    rs_progress_done();
    ok = more == 0;
    if (!ok && err->len == 0)
    {
        rs_buf_addstr(err, "the image ends early");
    }
    if (!o->index_only && !rs_image_close_files(&s, !ok, err))
    {
        ok = false;
    }
    (void)sigaction(SIGPIPE, &saved, NULL);
    if (ok && !o->kit)
    {
        /* What the archive does not carry: device nodes, from the index. */
        for (i = 0; i < ix->count; i++)
        {
            const struct rs_entry *e = &ix->entries[i];

            if ((e->type == 'c' || e->type == 'b') && !excluded(&c, e))
            {
                restore_special(&c, e);
            } else if (e->type == 'f' && e->hash_state == RS_HASH_CLOUD && !excluded(&c, e))
            {
                /* Only in the cloud when captured: no content, kept nowhere. */
                c.st->cloud_only++;
            } else if (!c.seen[i] && is_known(&c, e))
            {
                /* Left out of a snapshot's stream: read whole already. */
                c.st->known++;
            } else if (e->stored && !c.seen[i] && strcmp(e->path, "/") != 0 &&
                       !excluded(&c, e))
            {
                struct rs_buf b;

                rs_buf_init(&b);
                rs_escape(&b, e->path);
                rs_warn("%s: the index says the image holds it, and it does not", b.data);
                rs_buf_free(&b);
                c.st->missing++;
            }
        }
    }
    if (ok)
    {
        /* Hard links reach beyond the kit; the files' own restore makes them. */
        if (!o->kit)
        {
            link_files(&c);
        }
        finish_dirs(&c);
        if (!o->kit)
        {
            set_flags(&c);
        }
    }
    free(c.done);
    free(c.seen);
    free(c.wanted);
    free(c.linked);
    rs_accounts_free(&c.accounts);
    (void)close(c.root);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* What an --include reaches                                                 */
/* ------------------------------------------------------------------------- */

/* A pattern's characters that are not themselves (glob.h). */
static bool special(char ch)
{
    return ch == '*' || ch == '?' || ch == '\\';
}

static void add_literal(struct rs_buf *b, const char *s)
{
    for (; *s != '\0'; s++)
    {
        if (special(*s))
        {
            rs_buf_addc(b, '\\');
        }
        rs_buf_addc(b, *s);
    }
}

char *rs_restore_literal(const char *path)
{
    struct rs_buf b;

    rs_buf_init(&b);
    add_literal(&b, path);
    return rs_buf_detach(&b);
}

/* Where `pattern` stops being a path: the start of its first component with
 * something special in it, or its end. */
static size_t literal_part(const char *pattern)
{
    size_t start = 0;
    size_t i;

    for (i = 0; pattern[i] != '\0'; i++)
    {
        if (pattern[i] == '/')
        {
            start = i + 1;
        } else if (special(pattern[i]))
        {
            return start;
        }
    }
    return i;
}

/* The next component of `*todo`, which it is moved past; false at the end. */
static bool next_component(const char **todo, const char **name, size_t *len)
{
    const char *p = *todo;

    while (*p == '/')
    {
        p++;
    }
    if (*p == '\0')
    {
        *todo = p;
        return false;
    }
    *name = p;
    while (*p != '\0' && *p != '/')
    {
        p++;
    }
    *len = (size_t)(p - *name);
    *todo = p;
    return true;
}

static bool more_components(const char *todo)
{
    while (*todo == '/')
    {
        todo++;
    }
    return *todo != '\0';
}

static bool went_through(const struct rs_restore_followed *f, const char *link)
{
    size_t i;

    for (i = 0; i < f->nthrough; i++)
    {
        if (strcmp(f->through[i], link) == 0)
        {
            return true;
        }
    }
    return false;
}

bool rs_restore_follow(const struct rs_index *ix, const char *pattern,
                       struct rs_restore_followed *f)
{
    size_t        lit = literal_part(pattern);
    const char   *rest = pattern + lit;
    char         *path;
    const char   *todo;
    struct rs_buf done;
    struct rs_buf b;
    const char   *name;
    size_t        len;
    unsigned      hops = 0;

    memset(f, 0, sizeof(*f));
    if (pattern[0] != '/')
    {
        return false;
    }
    path = rs_xstrndup(pattern, lit);
    todo = path;
    rs_buf_init(&done);
    rs_buf_init(&b);
    while (next_component(&todo, &name, &len))
    {
        const struct rs_entry *e;
        size_t                 was = done.len;

        if (len == 1 && name[0] == '.')
        {
            continue;
        }
        if (len == 2 && name[0] == '.' && name[1] == '.')
        {
            while (done.len > 0 && done.data[done.len - 1] != '/')
            {
                done.len--;
            }
            if (done.len > 0)
            {
                done.data[--done.len] = '\0';
            }
            continue;
        }
        rs_buf_addc(&done, '/');
        rs_buf_add(&done, name, len);
        /* The last thing the pattern names is what it asks for, symlink or
         * not; only one with more beyond it is gone through. */
        if (!more_components(todo) && *rest == '\0')
        {
            break;
        }
        e = rs_index_find(ix, done.data);
        if (!e || e->type != 'l' || !e->target || e->target[0] == '\0')
        {
            continue;
        }
        if (++hops > RS_RESTORE_HOPS)
        {
            break;
        }
        if (!went_through(f, done.data))
        {
            f->through = rs_xreallocarray(f->through, f->nthrough + 1, sizeof(*f->through));
            f->through[f->nthrough++] = rs_xstrdup(done.data);
        }
        done.len = e->target[0] == '/' ? 0 : was;
        done.data[done.len] = '\0';
        rs_buf_reset(&b);
        rs_buf_addstr(&b, e->target);
        rs_buf_addc(&b, '/');
        rs_buf_addstr(&b, todo);
        free(path);
        path = rs_buf_detach(&b);
        todo = path;
    }
    free(path);
    rs_buf_free(&b);
    if (hops == 0 || hops > RS_RESTORE_HOPS)
    {
        rs_buf_free(&done);
        rs_restore_followed_free(f);
        return false;
    }
    rs_buf_init(&b);
    if (done.len == 0)
    {
        rs_buf_addc(&b, '/');
    } else
    {
        add_literal(&b, done.data);
    }
    if (*rest != '\0')
    {
        if (b.data[b.len - 1] != '/')
        {
            rs_buf_addc(&b, '/');
        }
        rs_buf_addstr(&b, rest);
    }
    f->pattern = rs_buf_detach(&b);
    rs_buf_free(&done);
    return true;
}

void rs_restore_followed_free(struct rs_restore_followed *f)
{
    size_t i;

    for (i = 0; i < f->nthrough; i++)
    {
        free(f->through[i]);
    }
    free(f->through);
    free(f->pattern);
    memset(f, 0, sizeof(*f));
}

bool rs_restore_matches(const struct rs_index *ix, const char *pattern)
{
    size_t i;

    for (i = 0; i < ix->count; i++)
    {
        if (rs_glob_covers(pattern, ix->entries[i].path))
        {
            return true;
        }
    }
    return false;
}
