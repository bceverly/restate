/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

bool rs_quiet = false;

RESTATE_NORETURN static void out_of_memory(size_t n)
{
    (void)fprintf(stderr, "restate: out of memory allocating %zu bytes\n", n);
    exit(RESTATE_EXIT_TROUBLE);
}

void *rs_xmalloc(size_t n)
{
    /* malloc(0) may legitimately return NULL; asking for one byte means a
     * NULL here always means the allocation failed. */
    void *p = malloc(n ? n : 1);

    if (!p)
    {
        out_of_memory(n);
    }
    return p;
}

void *rs_xcalloc(size_t count, size_t size)
{
    void *p;

    if (size != 0 && count > SIZE_MAX / size)
    {
        out_of_memory(SIZE_MAX);
    }
    p = calloc(count ? count : 1, size ? size : 1);
    if (!p)
    {
        out_of_memory(count * size);
    }
    return p;
}

void *rs_xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);

    if (!q)
    {
        out_of_memory(n);
    }
    return q;
}

void *rs_xreallocarray(void *p, size_t count, size_t size)
{
    if (size != 0 && count > SIZE_MAX / size)
    {
        out_of_memory(SIZE_MAX);
    }
    return rs_xrealloc(p, count * size);
}

char *rs_xstrdup(const char *s)
{
    return rs_xstrndup(s, strlen(s));
}

char *rs_xstrndup(const char *s, size_t n)
{
    /* Not strndup: s need not be terminated within n (readlink's buffer is
     * not), and sanitizers' strndup reads one byte past it. */
    const char *end = memchr(s, '\0', n);
    size_t      len = end ? (size_t)(end - s) : n;
    char       *p;

    /* No object is that large; saying so lets gcc 12's fortified memcpy
     * rule out a length it would otherwise warn of (-Wstringop-overflow). */
    if (len >= PTRDIFF_MAX)
    {
        out_of_memory(len);
    }
    p = rs_xmalloc(len + 1);
    memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

char *rs_xvasprintf(const char *fmt, va_list ap)
{
    va_list copy;
    int     need;
    char   *p;

    va_copy(copy, ap);
    /* `fmt` is always a caller's literal: RESTATE_PRINTF on every entry
     * point makes the compiler check it, and -Wformat-nonliteral proves it. */
    need = vsnprintf(NULL, 0, fmt, copy); /* Flawfinder: ignore */
    va_end(copy);
    if (need < 0)
    {
        /* Only an encoding error gets here; an empty string is a safer
         * answer than a crash. */
        return rs_xstrdup("");
    }
    p = rs_xmalloc((size_t)need + 1);
    (void)vsnprintf(p, (size_t)need + 1, fmt, ap); /* Flawfinder: ignore */
    return p;
}

char *rs_xasprintf(const char *fmt, ...)
{
    va_list ap;
    char   *p;

    va_start(ap, fmt);
    p = rs_xvasprintf(fmt, ap);
    va_end(ap);
    return p;
}

/* ------------------------------------------------------------------------- */

void rs_buf_init(struct rs_buf *b)
{
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void rs_buf_free(struct rs_buf *b)
{
    free(b->data);
    rs_buf_init(b);
}

void rs_buf_reset(struct rs_buf *b)
{
    b->len = 0;
    if (b->data)
    {
        b->data[0] = '\0';
    }
}

static void buf_reserve(struct rs_buf *b, size_t extra)
{
    size_t want;

    if (extra > SIZE_MAX - b->len - 1)
    {
        out_of_memory(SIZE_MAX);
    }
    want = b->len + extra + 1;
    if (want <= b->cap)
    {
        return;
    }
    if (b->cap == 0)
    {
        b->cap = 64;
    }
    while (b->cap < want)
    {
        b->cap = b->cap > SIZE_MAX / 2 ? want : b->cap * 2;
    }
    b->data = rs_xrealloc(b->data, b->cap);
}

void rs_buf_add(struct rs_buf *b, const void *data, size_t n)
{
    buf_reserve(b, n);
    if (n > 0)
    {
        memcpy(b->data + b->len, data, n);
    }
    b->len += n;
    b->data[b->len] = '\0';
}

void rs_buf_addc(struct rs_buf *b, char c)
{
    rs_buf_add(b, &c, 1);
}

void rs_buf_addstr(struct rs_buf *b, const char *s)
{
    rs_buf_add(b, s, strlen(s));
}

void rs_buf_addf(struct rs_buf *b, const char *fmt, ...)
{
    va_list ap;
    char   *s;

    va_start(ap, fmt);
    s = rs_xvasprintf(fmt, ap);
    va_end(ap);
    rs_buf_addstr(b, s);
    free(s);
}

char *rs_buf_detach(struct rs_buf *b)
{
    char *p;

    if (!b->data)
    {
        return rs_xstrdup("");
    }
    p = b->data;
    rs_buf_init(b);
    return p;
}

/* ------------------------------------------------------------------------- */

static void vreport(const char *kind, const char *fmt, va_list ap) RESTATE_PRINTF(2, 0);

static void vreport(const char *kind, const char *fmt, va_list ap)
{
    /* Flushed first so a diagnostic lands after the output that preceded it
     * when both go to the same terminal or log. */
    (void)fflush(stdout);
    (void)fprintf(stderr, "restate: %s", kind);
    (void)vfprintf(stderr, fmt, ap); /* Flawfinder: ignore -- checked, as above */
    (void)fputc('\n', stderr);
}

void (*rs_warn_hook)(const char *msg);

void rs_warn(const char *fmt, ...)
{
    va_list ap;

    if (rs_warn_hook)
    {
        char *msg;

        va_start(ap, fmt);
        msg = rs_xvasprintf(fmt, ap);
        va_end(ap);
        rs_warn_hook(msg);
        free(msg);
    }
    if (rs_quiet)
    {
        return;
    }
    va_start(ap, fmt);
    vreport("warning: ", fmt, ap);
    va_end(ap);
}

void (*rs_error_hook)(const char *msg);

void rs_error(const char *fmt, ...)
{
    va_list ap;

    if (rs_error_hook)
    {
        char *msg;

        va_start(ap, fmt);
        msg = rs_xvasprintf(fmt, ap);
        va_end(ap);
        rs_error_hook(msg);
        free(msg);
    }
    va_start(ap, fmt);
    vreport("", fmt, ap);
    va_end(ap);
}

bool rs_starts_with(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

/*
 * `word` as one shell word. The inventory is read from the captured tree, and
 * a version or a path in it is whatever that tree said: anything outside the
 * characters package names, versions and paths are made of is quoted, so a
 * line copied from the sheet runs only the command it shows.
 */
void rs_shell_word(struct rs_buf *b, const char *word)
{
    static const char safe[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                               "._+:=@/,-";
    const char       *p;

    if (word[0] != '\0' && word[0] != '-' && strspn(word, safe) == strlen(word))
    {
        rs_buf_addstr(b, word);
        return;
    }
    rs_buf_addc(b, '\'');
    for (p = word; *p; p++)
    {
        if (*p == '\'')
        {
            rs_buf_addstr(b, "'\\''");
        } else
        {
            rs_buf_addc(b, *p);
        }
    }
    rs_buf_addc(b, '\'');
}

static const char *tmpfile_dir;

void rs_set_tmpfile_dir(const char *dir)
{
    tmpfile_dir = dir;
}

FILE *rs_tmpfile(void)
{
    char *path;
    int   fd;
    FILE *fp;

    if (!tmpfile_dir)
    {
        return tmpfile();
    }
    path = rs_xasprintf("%s/.restate-tmp.XXXXXX", tmpfile_dir);
    fd = mkstemp(path);
    if (fd < 0)
    {
        int saved = errno;

        free(path);
        errno = saved;
        return NULL;
    }
    (void)unlink(path);
    free(path);
    fp = fdopen(fd, "w+b");
    if (!fp)
    {
        int saved = errno;

        (void)close(fd);
        errno = saved;
    }
    return fp;
}

bool rs_write_all(int fd, const void *data, size_t n)
{
    const char *p = data;

    while (n > 0)
    {
        ssize_t w = write(fd, p, n > RS_WRITE_MAX ? RS_WRITE_MAX : n);

        if (w < 0 && errno == EINTR)
        {
            continue;
        }
        if (w <= 0)
        {
            if (w == 0)
            {
                errno = EIO;
            }
            return false;
        }
        p += w;
        n -= (size_t)w;
    }
    return true;
}

const char *rs_tmp_root(void)
{
#ifdef _WIN32
    return rs_win_temp_root();
#else
    return "/tmp";
#endif
}

int rs_lstat_secure(const char *path, struct stat *st)
{
#ifdef _WIN32
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int r;

    if (fd < 0)
    {
        return -1;
    }
    r = fstat(fd, st);
    (void)close(fd);
    return r;
#else
    return lstat(path, st);
#endif
}
