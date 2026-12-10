/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "conf.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const keys[] = { "post_quantum_tls" };

const char *const *rs_proxy_conf_keys(size_t *n)
{
    *n = sizeof(keys) / sizeof(keys[0]);
    return keys;
}

static bool is(const char *s, size_t len, const char *word)
{
    return len == strlen(word) && memcmp(s, word, len) == 0;
}

bool rs_proxy_conf_parse(const char *text, size_t len, struct rs_proxy_conf *out,
                         struct rs_buf *err)
{
    struct rs_proxy_conf c;
    const char          *p = text;
    const char          *end = text + len;
    unsigned             line = 0;

    memset(&c, 0, sizeof(c));
    if (memchr(text, '\0', len))
    {
        rs_buf_addstr(err, "it has a NUL byte in it; it is text");
        return false;
    }
    while (p < end)
    {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *ks = p;
        const char *ve = nl ? nl : end;
        const char *eq;
        const char *ke;
        const char *vs;

        line++;
        p = nl ? nl + 1 : end;
        while (ks < ve && (*ks == ' ' || *ks == '\t'))
        {
            ks++;
        }
        while (ve > ks && (ve[-1] == ' ' || ve[-1] == '\t' || ve[-1] == '\r'))
        {
            ve--;
        }
        if (ks == ve || *ks == '#')
        {
            continue;
        }
        eq = memchr(ks, '=', (size_t)(ve - ks));
        if (!eq)
        {
            rs_buf_addf(err, "line %u: not \"key = value\"", line);
            return false;
        }
        ke = eq;
        while (ke > ks && (ke[-1] == ' ' || ke[-1] == '\t'))
        {
            ke--;
        }
        vs = eq + 1;
        while (vs < ve && (*vs == ' ' || *vs == '\t'))
        {
            vs++;
        }
        if (!is(ks, (size_t)(ke - ks), "post_quantum_tls"))
        {
            rs_buf_addf(err, "line %u: \"%.*s\" is not a key it has (post_quantum_tls)", line,
                        (int)(ke - ks), ks);
            return false;
        }
        if (c.post_quantum_tls_set)
        {
            rs_buf_addf(err, "line %u: post_quantum_tls is given twice", line);
            return false;
        }
        if (!is(vs, (size_t)(ve - vs), "prefer") && !is(vs, (size_t)(ve - vs), "require"))
        {
            rs_buf_addf(err, "line %u: post_quantum_tls is \"%.*s\", not prefer or require",
                        line, (int)(ve - vs), vs);
            return false;
        }
        c.post_quantum_tls_set = true;
        c.post_quantum_tls = is(vs, (size_t)(ve - vs), "require");
    }
    *out = c;
    return true;
}

bool rs_proxy_conf_read(const char *path, struct rs_proxy_conf *out, struct rs_buf *err)
{
    struct rs_buf text;
    struct rs_buf why;
    struct stat   st;
    char          chunk[4096];
    ssize_t       n;
    int           fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    bool          ok;

    if (fd < 0 && errno == ENOENT)
    {
        memset(out, 0, sizeof(*out));
        return true;
    }
    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", path,
                    lstat(path, &st) == 0 && S_ISLNK(st.st_mode)
                        ? "a symlink; it has to be the file itself"
                        : strerror(errno));
        return false;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_uid != 0 && st.st_uid != geteuid()) || (st.st_mode & 022) != 0)
    {
        rs_buf_addf(err, "%s: not read: it has to be a regular file, root's (or the proxy's "
                    "user's), and writable by no one else", path);
        (void)close(fd);
        return false;
    }
    rs_buf_init(&text);
    rs_buf_add(&text, "", 0);
    while ((n = read(fd, chunk, sizeof(chunk))) != 0)
    {
        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        if (n < 0 || text.len + (size_t)n > RS_PROXY_CONF_MAX)
        {
            break;
        }
        rs_buf_add(&text, chunk, (size_t)n);
    }
    (void)close(fd);
    if (n != 0)
    {
        rs_buf_addf(err, "%s: %s", path, n < 0 ? strerror(errno) : "larger than 64 KiB");
        rs_buf_free(&text);
        return false;
    }
    rs_buf_init(&why);
    ok = rs_proxy_conf_parse(text.data, text.len, out, &why);
    if (!ok)
    {
        rs_buf_addf(err, "%s: %s", path, why.data ? why.data : "");
    }
    rs_buf_free(&why);
    rs_buf_free(&text);
    return ok;
}
