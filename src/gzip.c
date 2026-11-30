/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "gzip.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "run.h"

#ifdef _WIN32
#include "deflate.h"
#endif

#ifdef _WIN32
const char *rs_gzip_path(void)
{
    return "restate's own";
}
#else
const char *rs_gzip_path(void)
{
    return rs_program_path(RS_PROG_GZIP);
}
#endif

void rs_gzip_set_paths(const char *const *list, size_t n)
{
    /* Both: whichever compresses, it is the one the tests mean. */
    rs_program_set_paths(RS_PROG_GZIP, list, n);
    rs_program_set_paths(RS_PROG_PIGZ, list, n);
}

static void cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD);

    if (flags >= 0)
    {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

/* A pipe whose ends do not leak into gzip or anything else restate starts. */
static bool make_pipe(int p[2], struct rs_buf *err)
{
    if (pipe(p) < 0)
    {
        rs_buf_addf(err, "pipe: %s", strerror(errno));
        return false;
    }
    cloexec(p[0]);
    cloexec(p[1]);
    return true;
}

#ifdef _WIN32
/* ---- Windows: restate's own gzip, on a thread ----------------------------- */

struct gzip_job {
    int  in;         /* read from */
    int  out;        /* written to */
    bool compress;
    bool ok;
    char why[256];
};

static bool write_all(void *ctx, const void *data, size_t n)
{
    const struct gzip_job *j = ctx;
    const char            *p = data;

    while (n > 0)
    {
        int put = _write(j->out, p, n > 65536 ? 65536U : (unsigned)n);

        if (put <= 0)
        {
            return false;
        }
        p += put;
        n -= (size_t)put;
    }
    return true;
}

static void gzip_thread(void *arg)
{
    struct gzip_job   *j = arg;
    struct rs_deflate *d = j->compress ? rs_deflate_new(6, write_all, j) : NULL;
    struct rs_inflate *i = j->compress ? NULL : rs_inflate_new(write_all, j);
    struct rs_buf      err;
    char              *chunk = rs_xmalloc(65536);
    bool               ok = true;
    int                n;

    rs_buf_init(&err);
    while (ok && (n = _read(j->in, chunk, 65536)) > 0)
    {
        ok = j->compress ? rs_deflate_write(d, chunk, (size_t)n)
                         : rs_inflate_write(i, chunk, (size_t)n, &err) >= 0;
    }
    if (ok && n < 0)
    {
        (void)snprintf(j->why, sizeof(j->why), "reading: %s", strerror(errno));
        ok = false;
    }
    if (ok)
    {
        ok = j->compress ? rs_deflate_finish(d) : rs_inflate_finish(i, &err);
    }
    if (!ok && j->why[0] == '\0')
    {
        (void)snprintf(j->why, sizeof(j->why), "%s",
                       err.data ? err.data : "the output could not be written");
    }
    rs_buf_free(&err);
    free(chunk);
    if (d)
    {
        rs_deflate_free(d);
    }
    if (i)
    {
        rs_inflate_free(i);
    }
    /* Both its own: the other side sees the end. */
    (void)close(j->in);
    (void)close(j->out);
    j->ok = ok;
}

static bool gzip_start(bool compress, int fd, struct rs_gzip *gz, struct rs_buf *err)
{
    struct gzip_job *j = rs_xcalloc(1, sizeof(*j));
    int              p[2];

    if (!make_pipe(p, err))
    {
        free(j);
        return false;
    }
    /* The descriptor it is given, a copy of its own: its caller closes
     * its, as it would once a gzip process had been given it. */
    j->compress = compress;
    j->in = compress ? p[0] : dup(fd);
    j->out = compress ? dup(fd) : p[1];
    if (j->in < 0 || j->out < 0)
    {
        rs_buf_addf(err, "gzip: %s", strerror(errno));
        (void)close(p[0]);
        (void)close(p[1]);
        if (compress && j->out >= 0)
        {
            (void)close(j->out);
        }
        if (!compress && j->in >= 0)
        {
            (void)close(j->in);
        }
        free(j);
        return false;
    }
    gz->pid = rs_win_thread(gzip_thread, j);
    if (gz->pid < 0)
    {
        rs_buf_addstr(err, "gzip: no thread could be started");
        (void)close(p[0]);
        (void)close(p[1]);
        free(j);
        return false;
    }
    gz->fd = compress ? p[1] : p[0];
    gz->job = j;
    return true;
}

bool rs_gzip_parallel(void)
{
    return false;
}

bool rs_gzip_compress(int out_fd, struct rs_gzip *gz, struct rs_buf *err)
{
    return gzip_start(true, out_fd, gz, err);
}

bool rs_gzip_decompress(int in_fd, struct rs_gzip *gz, struct rs_buf *err)
{
    return gzip_start(false, in_fd, gz, err);
}

bool rs_gzip_finish(struct rs_gzip *gz, bool abandon, struct rs_buf *err)
{
    struct gzip_job *j = gz->job;
    int              status;
    bool             ok;

    /* Closing ours ends the thread: the end of what it compresses, or, for
     * a reader stopped early, a pipe it can no longer write to. */
    if (gz->fd >= 0)
    {
        (void)close(gz->fd);
        gz->fd = -1;
    }
    while (waitpid(gz->pid, &status, 0) < 0 && errno == EINTR)
    {
    }
    ok = j && j->ok;
    if (!ok && !abandon)
    {
        rs_buf_addf(err, "gzip: %s", j && j->why[0] ? j->why : "failed");
    }
    free(j);
    gz->job = NULL;
    return ok || abandon;
}
#else
bool rs_gzip_parallel(void)
{
    return rs_program_path(RS_PROG_PIGZ) != NULL;
}

bool rs_gzip_compress(int out_fd, struct rs_gzip *gz, struct rs_buf *err)
{
    /* -n leaves out the name and timestamp gzip would otherwise record; pigz
     * takes the same options and writes the same format. */
    static char     a1[] = "-c";
    static char     a2[] = "-n";
    static char     a3[] = "-6";
    enum rs_program prog = rs_gzip_parallel() ? RS_PROG_PIGZ : RS_PROG_GZIP;
    const char     *path = rs_program_path(prog);
    const char     *base = path ? strrchr(path, '/') : NULL;
    /* Started as the file it is: some gzips (OpenBSD's) are several programs
     * in one and choose by name. */
    char           *name = rs_xstrdup(base ? base + 1 : rs_program_name(prog));
    char           *argv[] = { name, a1, a2, a3, NULL };
    int             p[2];
    bool            ok;

    if (!make_pipe(p, err))
    {
        free(name);
        return false;
    }
    ok = rs_spawn(prog, argv, p[0], out_fd, -1, &gz->pid, err);
    free(name);
    if (!ok)
    {
        (void)close(p[0]);
        (void)close(p[1]);
        return false;
    }
    (void)close(p[0]);
    gz->fd = p[1];
    gz->job = NULL;
    return true;
}

bool rs_gzip_decompress(int in_fd, struct rs_gzip *gz, struct rs_buf *err)
{
    static char a0[] = "gzip";
    static char a1[] = "-d";
    static char a2[] = "-c";
    char       *argv[] = { a0, a1, a2, NULL };
    int         p[2];

    if (!make_pipe(p, err))
    {
        return false;
    }
    if (!rs_spawn(RS_PROG_GZIP, argv, in_fd, p[1], -1, &gz->pid, err))
    {
        (void)close(p[0]);
        (void)close(p[1]);
        return false;
    }
    (void)close(p[1]);
    gz->fd = p[0];
    gz->job = NULL;
    return true;
}

/*
 * Stops gzip `pid` and reaps it. SIGTERM is sent again until it is gone, not
 * once: NetBSD 10 drops a signal that reaches a child posix_spawn has not yet
 * finished starting, and gzip, never told, would wait for its input forever,
 * and its caller for it. After a few seconds of that, SIGKILL.
 */
static bool stop(pid_t pid, struct rs_buf *err)
{
    int tries;

    for (tries = 0;; tries++)
    {
        int   status;
        pid_t r;

        (void)kill(pid, tries < 100 ? SIGTERM : SIGKILL);
        r = waitpid(pid, &status, WNOHANG);
        if (r == pid)
        {
            return true;
        }
        if (r < 0 && errno != EINTR)
        {
            rs_buf_addf(err, "waiting for gzip: %s", strerror(errno));
            return false;
        }
        (void)poll(NULL, 0, 20);
    }
}

bool rs_gzip_finish(struct rs_gzip *gz, bool abandon, struct rs_buf *err)
{
    int status = 0;

    if (gz->fd >= 0)
    {
        (void)close(gz->fd);
        gz->fd = -1;
    }
    if (abandon)
    {
        return stop(gz->pid, err);
    }
    while (waitpid(gz->pid, &status, 0) < 0)
    {
        if (errno != EINTR)
        {
            rs_buf_addf(err, "waiting for gzip: %s", strerror(errno));
            return false;
        }
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
    {
        return true;
    }
    if (WIFEXITED(status))
    {
        rs_buf_addf(err, "gzip failed (exit %d)", WEXITSTATUS(status));
    } else
    {
        rs_buf_addstr(err, "gzip was killed by a signal");
    }
    return false;
}
#endif /* _WIN32 */
