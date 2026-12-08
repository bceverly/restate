/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "sessions.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "crypto.h"
#include "repo.h"
#include "store.h"
#include "util.h"

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

struct session {
    char               id[RS_SESSION_LEN + 1];
    char              *client;
    char              *repository;
    enum rs_proxy_kind kind;
    struct rs_repo    *repo;        /* open, and so holding its locks */
    int64_t            opened;
    int64_t            idle_since;
    unsigned           busy;        /* requests in it, being answered */
    uint64_t           bytes_out;
    uint64_t           bytes_in;
    char             **packs;       /* the packs its commits put there */
    size_t             npacks;
    char              *snapshot;    /* the snapshot one committed, or NULL */
    bool               recorded;    /* an append session kept in STAGING/.sessions */
};

struct rs_sessions {
    struct session *s;
    size_t          n;
    size_t          max;
    unsigned        lease;
    char           *staging;
    void            (*log)(void *ctx, const char *line);
    void           *log_ctx;
};

static const char *random_path;

void rs_sessions_set_random(const char *path)
{
    random_path = path;
}

struct rs_sessions *rs_sessions_new(unsigned max, unsigned lease, const char *staging,
                                    void (*log)(void *ctx, const char *line), void *log_ctx)
{
    struct rs_sessions *s = rs_xcalloc(1, sizeof(*s));

    s->max = max ? max : RS_PROXY_MAX_SESSIONS;
    s->lease = lease ? lease : RS_PROXY_LEASE;
    s->staging = staging ? rs_xstrdup(staging) : NULL;
    s->s = rs_xcalloc(s->max, sizeof(*s->s));
    s->log = log;
    s->log_ctx = log_ctx;
    return s;
}

unsigned rs_sessions_lease(const struct rs_sessions *s)
{
    return s->lease;
}

size_t rs_sessions_count(const struct rs_sessions *s)
{
    return s->n;
}

static struct session *by_id(struct rs_sessions *s, const char *id)
{
    size_t i;

    for (i = 0; i < s->n; i++)
    {
        if (strcmp(s->s[i].id, id) == 0)
        {
            return &s->s[i];
        }
    }
    return NULL;
}

/* A new session id: 16 bytes of the random source, in hex. */
static bool new_id(char id[RS_SESSION_LEN + 1])
{
    static const char hex[] = "0123456789abcdef";
    unsigned char     bytes[RS_SESSION_LEN / 2];
    size_t            i;

    if (!rs_crypto_random(bytes, sizeof(bytes), random_path))
    {
        return false;
    }
    for (i = 0; i < sizeof(bytes); i++)
    {
        id[2 * i] = hex[bytes[i] >> 4];
        id[2 * i + 1] = hex[bytes[i] & 15];
    }
    id[RS_SESSION_LEN] = '\0';
    return true;
}

/* A name found beneath what remove_tree removes: whether it is a
 * directory, and how many levels below it are still to be looked in. */
struct found {
    char *name;
    bool  dir;
    int   depth;
};

/*
 * Removes `name` of `st` and whatever is beneath it, to `depth` levels:
 * false if something there could not be. Everything is found first, a
 * level at a time, and then removed last first -- what is in a directory
 * before the directory.
 */
static bool remove_tree(const struct rs_store *st, const char *name, int depth)
{
    struct rs_store_stat is;
    struct found        *f;
    size_t               nf = 1;
    size_t               next = 0;
    bool                 ok = true;

    if (rs_store_stat(st, name, &is) != 0)
    {
        return errno == ENOENT;
    }
    f = rs_xmalloc(sizeof(*f));
    f[0].name = rs_xstrdup(name);
    f[0].dir = is.kind == RS_STORE_DIR;
    f[0].depth = depth;
    for (next = 0; next < nf; next++)
    {
        size_t n = 0;
        size_t i;
        char **names = f[next].dir && f[next].depth > 0
                           ? rs_store_list(st, f[next].name, rs_store_keep_all, NULL, &n)
                           : NULL;

        for (i = 0; i < n; i++)
        {
            char *full = *f[next].name ? rs_xasprintf("%s/%s", f[next].name, names[i])
                                       : rs_xstrdup(names[i]);

            f = rs_xreallocarray(f, nf + 1, sizeof(*f));
            f[nf].name = full;
            f[nf].dir = rs_store_stat(st, full, &is) == 0 && is.kind == RS_STORE_DIR;
            f[nf].depth = f[next].depth - 1;
            nf++;
            free(names[i]);
        }
        free(names);
    }
    while (nf > 0)
    {
        nf--;
        if ((f[nf].dir ? rs_store_remove_dir(st, f[nf].name, false)
                       : rs_store_remove(st, f[nf].name, false)) != 0 &&
            errno != ENOENT)
        {
            ok = false;
        }
        free(f[nf].name);
    }
    free(f);
    return ok;
}

/* Where session `e` has its uploads, or NULL where there is no staging. */
static char *staging_of(const struct rs_sessions *s, const struct session *e)
{
    return s->staging ? rs_xasprintf("%s/%s/%s", s->staging, e->client, e->id) : NULL;
}

/*
 * An append session's record, STAGING/.sessions/ID: what a proxy started
 * again needs to take it up where it was -- whose it is, the repository, and
 * the packs its commits have put there, a line each as each is committed:
 *
 *   restate-proxy-session 1
 *   client web01
 *   repository /srv/restate/web01
 *   pack 20261020T030000Z-4012-0001
 *
 * Written as the session opens, and removed as it ends; left where the
 * proxy stops (or is stopped short) with the session's packs and staging.
 */
#define RECORD_HEADER "restate-proxy-session 1\n"
#define RECORD_MAX    (64u << 20)

static char *record_dir(const struct rs_sessions *s)
{
    return rs_xasprintf("%s/.sessions", s->staging);
}

static char *record_of(const struct rs_sessions *s, const char *id)
{
    return rs_xasprintf("%s/.sessions/%s", s->staging, id);
}

/* Says in the log that `e`'s record could not be kept: a proxy stopped
 * while it is open ends it, as one before this did. */
static void record_failed(const struct rs_sessions *s, const struct session *e, const char *what)
{
    if (s->log)
    {
        char *line = rs_xasprintf("session-record client=%s error=\"%s: %s\"", e->client, what,
                                  strerror(errno));

        s->log(s->log_ctx, line);
        free(line);
    }
}

/* Appends `text` to `path` and syncs it: false, errno set, if it could not. */
static bool record_append(const char *path, const char *text, int flags)
{
    size_t len = strlen(text);
    int    fd = open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | flags, 0600);
    bool   ok = fd >= 0 && write(fd, text, len) == (ssize_t)len && fsync(fd) == 0;
    int    err = errno;

    if (fd >= 0 && close(fd) != 0 && ok)
    {
        return false;
    }
    errno = err;
    return ok;
}

/* `e`'s record, new: false if it could not be written. */
static bool record_write(const struct rs_sessions *s, struct session *e)
{
    char *dir = record_dir(s);
    char *path = record_of(s, e->id);
    char *text = rs_xasprintf(RECORD_HEADER "client %s\nrepository %s\n", e->client,
                              e->repository);
    bool  ok = (mkdir(dir, 0700) == 0 || errno == EEXIST) &&
               record_append(path, text, O_CREAT | O_EXCL);

    if (!ok)
    {
        record_failed(s, e, path);
        (void)unlink(path);
    }
    e->recorded = ok;
    free(text);
    free(path);
    free(dir);
    return ok;
}

/* `name`, committed in `e`, added to its record. */
static void record_pack(const struct rs_sessions *s, struct session *e, const char *name)
{
    char *path;
    char *line;

    if (!e->recorded)
    {
        return;
    }
    path = record_of(s, e->id);
    line = rs_xasprintf("pack %s\n", name);
    if (!record_append(path, line, O_APPEND))
    {
        record_failed(s, e, path);
        (void)unlink(path);
        e->recorded = false;
    }
    free(line);
    free(path);
}

static void record_remove(const struct rs_sessions *s, struct session *e)
{
    if (e->recorded)
    {
        char *path = record_of(s, e->id);

        (void)unlink(path);
        free(path);
        e->recorded = false;
    }
}

static void session_free(struct session *e)
{
    rs_repo_close(e->repo);
    rs_repo_free_names(e->packs, e->npacks);
    free(e->snapshot);
    free(e->client);
    free(e->repository);
}

/*
 * Ends session `i`, as `result` says, and says so in the log. As a run ends:
 * its staging removed, and, with `take_out`, for an append session that
 * committed packs and no snapshot, those packs taken out again -- a capture
 * that failed or was stopped leaves nothing behind, as one on the storage
 * host does not. Without it, as a session whose client vanished expires,
 * they are left: whole packs, in the repository, which the client's next
 * capture finds and stores nothing in again that they hold, and which a
 * prune removes once nothing needs them. A capture of days, cut off by its
 * machine hanging, would otherwise lose them all.
 */
static void end_at(struct rs_sessions *s, size_t i, int64_t now, const char *result,
                   bool take_out)
{
    struct session *e = &s->s[i];
    char           *staging = staging_of(s, e);
    struct rs_buf   why;

    rs_buf_init(&why);
    record_remove(s, e);
    if (take_out && e->kind == RS_PROXY_APPEND && !e->snapshot)
    {
        size_t k;

        for (k = 0; k < e->npacks; k++)
        {
            if (!rs_repo_remove_pack(e->repo, e->packs[k], &why))
            {
                result = "failed";
            }
        }
    }
    if (staging)
    {
        struct rs_store *st = rs_store_local(staging);

        if (!remove_tree(st, "", 3))
        {
            rs_buf_addf(&why, "%s%s: could not all be removed", why.len ? "; " : "", staging);
            result = "failed";
        }
        rs_store_free(st);
        free(staging);
    }
    if (s->log)
    {
        struct rs_buf line;

        rs_buf_init(&line);
        rs_buf_addf(&line, "session-end client=%s kind=%s seconds=%" PRId64 " bytes_in=%" PRIu64
                    " bytes_out=%" PRIu64 " packs=%zu", e->client, rs_proxy_kind_name(e->kind),
                    now > e->opened ? now - e->opened : 0, e->bytes_in, e->bytes_out,
                    e->npacks);
        if (e->snapshot)
        {
            rs_buf_addf(&line, " snapshot=%s", e->snapshot);
        }
        if (!take_out && e->kind == RS_PROXY_APPEND && !e->snapshot && e->npacks > 0)
        {
            rs_buf_addstr(&line, " packs_left=yes");
        }
        rs_buf_addf(&line, " result=%s", result);
        if (why.len)
        {
            rs_buf_addf(&line, " error=\"%s\"", why.data);
        }
        s->log(s->log_ctx, line.data);
        rs_buf_free(&line);
    }
    rs_buf_free(&why);
    session_free(e);
    s->s[i] = s->s[--s->n];
    memset(&s->s[s->n], 0, sizeof(s->s[s->n]));
}

/* How a session ends when its client ends it, or the proxy stops: an
 * append session that committed no snapshot has "ended", not finished. */
static const char *ended_as(const struct session *e)
{
    return e->kind == RS_PROXY_APPEND && !e->snapshot ? "ended" : "ok";
}

/*
 * Leaves session `i` as the proxy stops, for the proxy started again to take
 * up (rs_sessions_restore): its record, staging and packs as they are, its
 * locks let go. Said in the log as an end, "kept".
 */
static void keep_at(struct rs_sessions *s, size_t i, int64_t now)
{
    struct session *e = &s->s[i];

    if (s->log)
    {
        char *line = rs_xasprintf("session-end client=%s kind=%s seconds=%" PRId64
                                  " bytes_in=%" PRIu64 " bytes_out=%" PRIu64
                                  " packs=%zu result=kept", e->client,
                                  rs_proxy_kind_name(e->kind),
                                  now > e->opened ? now - e->opened : 0, e->bytes_in,
                                  e->bytes_out, e->npacks);

        s->log(s->log_ctx, line);
        free(line);
    }
    session_free(e);
    s->s[i] = s->s[--s->n];
    memset(&s->s[s->n], 0, sizeof(s->s[s->n]));
}

void rs_sessions_free(struct rs_sessions *s, int64_t now)
{
    if (!s)
    {
        return;
    }
    while (s->n > 0)
    {
        const struct session *e = &s->s[s->n - 1];

        /* A capture under way is not undone by the proxy's restart. */
        if (e->kind == RS_PROXY_APPEND && !e->snapshot && e->recorded)
        {
            keep_at(s, s->n - 1, now);
        } else
        {
            end_at(s, s->n - 1, now, ended_as(e), true);
        }
    }
    free(s->staging);
    free(s->s);
    free(s);
}

void rs_sessions_forget(struct rs_sessions *s)
{
    size_t i;

    if (!s)
    {
        return;
    }
    for (i = 0; i < s->n; i++)
    {
        session_free(&s->s[i]);
    }
    free(s->staging);
    free(s->s);
    free(s);
}

/* Whether grant `g` allows a session of `kind`: look with any operation,
 * read with read, append with append, rekey with rekey. */
static bool allowed(const struct rs_grant *g, enum rs_proxy_kind kind)
{
    switch (kind)
    {
    case RS_PROXY_READ:
        return (g->operations & RS_GRANT_READ) != 0;
    case RS_PROXY_APPEND:
        return (g->operations & RS_GRANT_APPEND) != 0;
    case RS_PROXY_REKEY:
        return (g->operations & RS_GRANT_REKEY) != 0;
    case RS_PROXY_LOOK:
    default:
        return (g->operations & (RS_GRANT_READ | RS_GRANT_APPEND | RS_GRANT_REKEY)) != 0;
    }
}

/*
 * A once grant's use, kept where a proxy started again still finds it: a
 * file for each of its tokens, STAGING/.spent/TOKEN_SHA256 -- never a
 * client's name, so nothing cleaning the staging removes it. A grant written
 * again with a new token is a new grant.
 */
static char *spent_file(const struct rs_sessions *s, const unsigned char d[RS_SHA256_SIZE])
{
    static const char digits[] = "0123456789abcdef";
    char              hex[RS_SHA256_HEX_SIZE];
    size_t            i;

    for (i = 0; i < RS_SHA256_SIZE; i++)
    {
        hex[2 * i] = digits[d[i] >> 4];
        hex[2 * i + 1] = digits[d[i] & 0x0f];
    }
    hex[RS_SHA256_HEX_SIZE - 1] = '\0';
    return rs_xasprintf("%s/.spent/%s", s->staging, hex);
}

/* Whether a once grant `g` has had its read session. */
static bool spent(const struct rs_sessions *s, const struct rs_grant *g)
{
    size_t i;
    bool   yes = false;

    for (i = 0; i < g->ntokens && i < RS_GRANT_TOKENS && !yes; i++)
    {
        char       *f = spent_file(s, g->tokens[i]);
        struct stat st;

        yes = lstat(f, &st) == 0;
        free(f);
    }
    return yes;
}

/* Keeps that a once grant `g` has had its read session: false, and why,
 * if it could not be kept, when the session is not to open. */
static bool spend(const struct rs_sessions *s, const struct rs_grant *g, int64_t now,
                  struct rs_buf *why)
{
    char  *dir = rs_xasprintf("%s/.spent", s->staging);
    size_t i;
    bool   ok = mkdir(dir, 0700) == 0 || errno == EEXIST;

    if (!ok)
    {
        rs_buf_addf(why, "%s: %s", dir, strerror(errno));
    }
    for (i = 0; ok && i < g->ntokens && i < RS_GRANT_TOKENS; i++)
    {
        char  *f = spent_file(s, g->tokens[i]);
        int    fd = open(f, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        char  *line = rs_xasprintf("client=%s at=%" PRId64 "\n", g->client, now);
        size_t len = strlen(line);

        ok = fd >= 0 && write(fd, line, len) == (ssize_t)len && fsync(fd) == 0;
        if (!ok)
        {
            rs_buf_addf(why, "%s: %s", f, strerror(errno));
        }
        if (fd >= 0 && close(fd) != 0 && ok)
        {
            rs_buf_addf(why, "%s: %s", f, strerror(errno));
            ok = false;
        }
        free(line);
        free(f);
    }
    free(dir);
    return ok;
}

/* Whether client `client` has a read session open. */
static bool reading(const struct rs_sessions *s, const char *client)
{
    size_t i;

    for (i = 0; i < s->n; i++)
    {
        if (s->s[i].kind == RS_PROXY_READ && strcmp(s->s[i].client, client) == 0)
        {
            return true;
        }
    }
    return false;
}

/* Session `e`'s staging made, STAGING/CLIENT/ID, each only its owner's. */
static bool make_staging(const struct rs_sessions *s, const struct session *e, struct rs_buf *why)
{
    struct rs_store *st = rs_store_local(s->staging);
    char            *id = rs_xasprintf("%s/%s", e->client, e->id);
    bool             ok = rs_store_make_dir(st, e->client, 0700, true) == 0 &&
                          rs_store_make_dir(st, id, 0700, false) == 0;

    if (!ok)
    {
        rs_buf_addf(why, "%s/%s: %s", s->staging, e->client, strerror(errno));
    }
    free(id);
    rs_store_free(st);
    return ok;
}

int rs_sessions_open(struct rs_sessions *s, const struct rs_grant *g, enum rs_proxy_kind kind,
                     int64_t now, char id[RS_SESSION_LEN + 1], struct rs_buf *why)
{
    /* A rekey takes the lock a capture does: no capture or prune while it
     * runs, and a restore, which reads each file through one descriptor, is
     * not kept out by its renames. */
    static const enum rs_repo_lock locks[] = { RS_REPO_LOOK, RS_REPO_READ, RS_REPO_APPEND,
                                               RS_REPO_APPEND };
    struct rs_store *st;
    struct rs_buf    marker;
    struct rs_buf    err;
    struct session  *e;
    struct rs_repo  *repo;
    bool             encrypted = false;
    bool             newer = false;
    bool             busy = false;
    int              version = 0;

    if (!allowed(g, kind))
    {
        return 403;
    }
    /* A once grant: one read session, and look sessions only while it is
     * open -- a run reads indexes as it goes. Kept in the staging, without
     * which it cannot be kept, and so is not had at all. */
    if (g->once)
    {
        if (!s->staging)
        {
            rs_buf_addf(why, "client %s: a once grant needs --staging, where its use is "
                        "kept", g->client);
            return 500;
        }
        if (spent(s, g) && (kind == RS_PROXY_READ || !reading(s, g->client)))
        {
            return RS_PROXY_SPENT;
        }
    }
    if (g->max_sessions > 0)
    {
        unsigned open = 0;
        size_t   i;

        for (i = 0; i < s->n; i++)
        {
            open += strcmp(s->s[i].client, g->client) == 0 ? 1u : 0u;
        }
        if (open >= g->max_sessions)
        {
            return RS_PROXY_CLIENT_FULL;
        }
    }
    if (s->n >= s->max)
    {
        return 503;
    }
    /* The marker first, for what only it says: a version 1 repository is
     * one an append session would have to change, which nothing through the
     * proxy may. */
    st = rs_store_local(g->repository);
    rs_buf_init(&err);
    if (!rs_store_read(st, RS_REPO_MARKER, 4096, &marker, &err) ||
        !rs_repo_parse_marker(marker.data, &version, &encrypted, &newer))
    {
        rs_buf_addf(why, "%s: %s", g->repository,
                    err.len ? err.data : newer ? "made by a newer restate" : "not a repository");
        rs_buf_free(&marker);
        rs_buf_free(&err);
        rs_store_free(st);
        return 500;
    }
    rs_buf_free(&marker);
    rs_store_free(st);
    if ((kind == RS_PROXY_APPEND || kind == RS_PROXY_REKEY) && version == 1)
    {
        rs_buf_free(&err);
        return 409;
    }
    repo = rs_repo_open(g->repository, locks[kind], &busy, &err);
    if (!repo)
    {
        if (!busy)
        {
            rs_buf_addstr(why, err.data ? err.data : g->repository);
        }
        rs_buf_free(&err);
        return busy ? 423 : 500;
    }
    rs_buf_free(&err);
    e = &s->s[s->n];
    memset(e, 0, sizeof(*e));
    if (!new_id(e->id))
    {
        rs_buf_addstr(why, "the system's random source could not be read");
        rs_repo_close(repo);
        return 500;
    }
    /* Unique, as 128 random bits are; checked all the same. */
    if (by_id(s, e->id))
    {
        rs_buf_addstr(why, "a session id came out twice");
        rs_repo_close(repo);
        return 500;
    }
    /* Kept before the session is answered: a proxy that stops now has had
     * the grant's restore all the same. */
    if (g->once && kind == RS_PROXY_READ && !spend(s, g, now, why))
    {
        rs_repo_close(repo);
        return 500;
    }
    e->client = rs_xstrdup(g->client);
    if ((kind == RS_PROXY_APPEND || kind == RS_PROXY_REKEY) && s->staging &&
        !make_staging(s, e, why))
    {
        free(e->client);
        e->client = NULL;
        rs_repo_close(repo);
        return 500;
    }
    e->repository = rs_xstrdup(g->repository);
    e->kind = kind;
    e->repo = repo;
    e->opened = now;
    e->idle_since = now;
    if (kind == RS_PROXY_APPEND && s->staging)
    {
        /* Without it the session is had all the same, as before there
         * were records: only a restart of the proxy ends it. */
        (void)record_write(s, e);
    }
    s->n++;
    memcpy(id, e->id, sizeof(e->id));
    if (s->log)
    {
        char *line = rs_xasprintf("session-open client=%s kind=%s", e->client,
                                  rs_proxy_kind_name(kind));

        s->log(s->log_ctx, line);
        free(line);
    }
    return 201;
}

enum rs_proxy_found rs_sessions_find(struct rs_sessions *s, const char *client, const char *id,
                                     struct rs_proxy_session *out)
{
    struct session *e = by_id(s, id);

    if (!e)
    {
        return RS_PROXY_NO_SESSION;
    }
    if (strcmp(e->client, client) != 0)
    {
        return RS_PROXY_NOT_YOURS;
    }
    e->busy++;
    out->kind = e->kind;
    out->repository = e->repository;
    return RS_PROXY_FOUND;
}

void rs_sessions_release(struct rs_sessions *s, const char *id, uint64_t bytes_out,
                         uint64_t bytes_in, int64_t now)
{
    struct session *e = by_id(s, id);

    if (e && e->busy > 0)
    {
        e->busy--;
        e->bytes_out += bytes_out;
        e->bytes_in += bytes_in;
        e->idle_since = now;
    }
}

unsigned rs_sessions_busy(const struct rs_sessions *s, const char *client)
{
    unsigned busy = 0;
    size_t   i;

    for (i = 0; i < s->n; i++)
    {
        busy += strcmp(s->s[i].client, client) == 0 ? s->s[i].busy : 0u;
    }
    return busy;
}

bool rs_sessions_appending(struct rs_sessions *s, const char *client, const char *id)
{
    const struct session *e = by_id(s, id);

    return e && e->kind == RS_PROXY_APPEND && strcmp(e->client, client) == 0;
}

bool rs_sessions_rekeying(struct rs_sessions *s, const char *client, const char *id)
{
    const struct session *e = by_id(s, id);

    return e && e->kind == RS_PROXY_REKEY && strcmp(e->client, client) == 0;
}

void rs_sessions_committed(struct rs_sessions *s, const char *id, const char *name)
{
    struct session *e = by_id(s, id);

    if (!e || e->kind != RS_PROXY_APPEND)
    {
        return;
    }
    if (strncmp(name, "packs/", 6) == 0 && rs_repo_name_valid(name + 6))
    {
        e->packs = rs_xreallocarray(e->packs, e->npacks + 1, sizeof(*e->packs));
        e->packs[e->npacks++] = rs_xstrdup(name + 6);
        record_pack(s, e, name + 6);
    } else if (strncmp(name, "snapshots/", 10) == 0 && rs_repo_name_valid(name + 10))
    {
        free(e->snapshot);
        e->snapshot = rs_xstrdup(name + 10);
        /* Its packs are the snapshot's now: nothing of it to take up. */
        record_remove(s, e);
    }
}

/* Whether `name` is a session id: 32 hex digits. */
static bool is_id(const char *name)
{
    return strlen(name) == RS_SESSION_LEN && strspn(name, "0123456789abcdef") == RS_SESSION_LEN;
}

size_t rs_sessions_clean_staging(const char *staging, struct rs_sessions *keep,
                                 struct rs_buf *why)
{
    struct rs_store *st = rs_store_local(staging);
    size_t           n = 0;
    size_t           i;
    size_t           removed = 0;
    char           **clients = rs_store_list(st, "", rs_store_keep_all, NULL, &n);

    for (i = 0; i < n; i++)
    {
        size_t m = 0;
        size_t j;
        char **ids = rs_grant_client_valid(clients[i])
                         ? rs_store_list(st, clients[i], rs_store_keep_all, NULL, &m)
                         : NULL;

        for (j = 0; j < m; j++)
        {
            char *full = rs_xasprintf("%s/%s", clients[i], ids[j]);

            /* Only what a session's staging is: nothing else there is
             * this proxy's to remove; and not a session taken up again. */
            if (is_id(ids[j]) && !(keep && by_id(keep, ids[j])))
            {
                if (remove_tree(st, full, 3))
                {
                    removed++;
                } else
                {
                    rs_buf_addf(why, "%s%s/%s: could not all be removed", why->len ? "; " : "",
                                staging, full);
                }
            }
            free(full);
            free(ids[j]);
        }
        free(ids);
        free(clients[i]);
    }
    free(clients);
    rs_store_free(st);
    return removed;
}

/* What a record says, read from `text`: false if it is not one. */
static bool record_parse(char *text, struct session *e)
{
    char *line = text;

    if (strncmp(text, RECORD_HEADER, strlen(RECORD_HEADER)) != 0)
    {
        return false;
    }
    line += strlen(RECORD_HEADER);
    while (*line)
    {
        char *end = strchr(line, '\n');

        if (!end)
        {
            /* A pack's line cut short as the proxy stopped: that commit
             * was not answered, and the client makes it again. */
            break;
        }
        *end = '\0';
        if (strncmp(line, "client ", 7) == 0 && !e->client && rs_grant_client_valid(line + 7))
        {
            e->client = rs_xstrdup(line + 7);
        } else if (strncmp(line, "repository ", 11) == 0 && !e->repository && line[11] == '/')
        {
            e->repository = rs_xstrdup(line + 11);
        } else if (strncmp(line, "pack ", 5) == 0 && rs_repo_name_valid(line + 5))
        {
            e->packs = rs_xreallocarray(e->packs, e->npacks + 1, sizeof(*e->packs));
            e->packs[e->npacks++] = rs_xstrdup(line + 5);
        } else
        {
            return false;
        }
        line = end + 1;
    }
    return e->client && e->repository;
}

/*
 * Takes up the session record `id` names, into the table's next place,
 * which there must be: true if it is a session again. One whose client's
 * grant no longer gives it append in that repository is ended, its packs
 * taken out; one whose repository cannot be opened is dropped, its packs
 * left, with why.
 */
static bool restore_one(struct rs_sessions *s, const struct rs_grant *grants, size_t ngrants,
                        const char *id, int64_t now)
{
    struct rs_store       *st = rs_store_local(s->staging);
    char                  *name = rs_xasprintf(".sessions/%s", id);
    struct session        *e = &s->s[s->n];
    struct rs_buf          text;
    struct rs_buf          err;
    const struct rs_grant *g;
    bool                   busy = false;
    bool                   ok;

    memset(e, 0, sizeof(*e));
    memcpy(e->id, id, sizeof(e->id));
    rs_buf_init(&err);
    ok = rs_store_read(st, name, RECORD_MAX, &text, &err) && text.data &&
         record_parse(text.data, e);
    rs_buf_free(&text);
    rs_store_free(st);
    e->recorded = true;   /* so that ending it removes it */
    e->kind = RS_PROXY_APPEND;
    e->opened = now;
    e->idle_since = now;
    if (ok)
    {
        e->repo = rs_repo_open(e->repository, RS_REPO_APPEND, &busy, &err);
        ok = e->repo != NULL;
    }
    if (!ok)
    {
        if (s->log)
        {
            char *line = rs_xasprintf("session-end client=%s kind=append seconds=0 bytes_in=0 "
                                      "bytes_out=0 packs=%zu result=failed error=\"%s: %s\"",
                                      e->client ? e->client : "-", e->npacks, name,
                                      busy ? "its repository is busy; its packs are left"
                                      : err.len ? err.data : "not a session's record");

            s->log(s->log_ctx, line);
            free(line);
        }
        record_remove(s, e);
        session_free(e);
        memset(e, 0, sizeof(*e));
        rs_buf_free(&err);
        free(name);
        return false;
    }
    rs_buf_free(&err);
    free(name);
    s->n++;
    g = rs_grants_find(grants, ngrants, e->client);
    if (!g || strcmp(g->repository, e->repository) != 0 ||
        (g->operations & RS_GRANT_APPEND) == 0)
    {
        end_at(s, s->n - 1, now, "ended", true);
        return false;
    }
    if (s->log)
    {
        char *line = rs_xasprintf("session-open client=%s kind=append restored=yes packs=%zu",
                                  e->client, e->npacks);

        s->log(s->log_ctx, line);
        free(line);
    }
    return true;
}

size_t rs_sessions_restore(struct rs_sessions *s, const struct rs_grant *grants, size_t ngrants,
                           int64_t now)
{
    char                *dir;
    DIR                 *d;
    const struct dirent *de;
    char               **ids = NULL;
    size_t               nids = 0;
    size_t               restored = 0;
    size_t               i;

    if (!s->staging)
    {
        return 0;
    }
    dir = record_dir(s);
    d = opendir(dir);
    while (d && (de = readdir(d)) != NULL)
    {
        if (is_id(de->d_name))
        {
            ids = rs_xreallocarray(ids, nids + 1, sizeof(*ids));
            ids[nids++] = rs_xstrdup(de->d_name);
        }
    }
    if (d)
    {
        (void)closedir(d);
    }
    for (i = 0; i < nids; i++)
    {
        if (s->n < s->max)
        {
            restored += restore_one(s, grants, ngrants, ids[i], now) ? 1u : 0u;
        } else
        {
            /* A table with no room left drops the rest, as one full
             * refuses a session: their packs are left, for prune. */
            char *path = record_of(s, ids[i]);

            if (s->log)
            {
                char *line = rs_xasprintf("session-end client=- kind=append seconds=0 "
                                          "bytes_in=0 bytes_out=0 packs=0 result=failed "
                                          "error=\"%s: the proxy has no room for it; its packs "
                                          "are left\"", path);

                s->log(s->log_ctx, line);
                free(line);
            }
            (void)unlink(path);
            free(path);
        }
        free(ids[i]);
    }
    free(ids);
    free(dir);
    return restored;
}

int rs_sessions_renew(struct rs_sessions *s, const char *client, const char *id, int64_t now)
{
    struct session *e = by_id(s, id);

    if (!e)
    {
        return 404;
    }
    if (strcmp(e->client, client) != 0)
    {
        return 401;
    }
    e->idle_since = now;
    return 204;
}

int rs_sessions_end(struct rs_sessions *s, const char *client, const char *id, int64_t now)
{
    const struct session *e = by_id(s, id);

    if (!e)
    {
        return 404;
    }
    if (strcmp(e->client, client) != 0)
    {
        return 401;
    }
    end_at(s, (size_t)(e - s->s), now, ended_as(e), true);
    return 204;
}

size_t rs_sessions_expire(struct rs_sessions *s, int64_t now)
{
    size_t ended = 0;
    size_t i = 0;

    while (i < s->n)
    {
        const struct session *e = &s->s[i];

        if (e->busy == 0 && now - e->idle_since >= (int64_t)s->lease)
        {
            end_at(s, i, now, "expired", false);
            ended++;
            continue;   /* the last one is in its place now */
        }
        i++;
    }
    return ended;
}
