/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "tlsseen.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "json.h"

/* The most the file is read of: a line for each of a great many clients. */
#define SEEN_FILE_MAX ((size_t)4 * 1024 * 1024)

bool rs_tls_seen_post_quantum(const char *group)
{
    return group && strstr(group, "MLKEM") != NULL;
}

/* Whether `s` can be a word of a line: 1 to size-1 printable characters,
 * none of them blank. */
static bool word_ok(const char *s, size_t size)
{
    size_t len = s ? strlen(s) : 0;
    size_t i;

    if (len == 0 || len >= size)
    {
        return false;
    }
    for (i = 0; i < len; i++)
    {
        if ((unsigned char)s[i] <= ' ' || (unsigned char)s[i] >= 0x7f)
        {
            return false;
        }
    }
    return true;
}

bool rs_tls_seen_note(struct rs_tls_seen **s, size_t *n, const char *client, int64_t when,
                      const char *version, const char *group, const char *peer)
{
    struct rs_tls_seen *e = NULL;
    size_t              i;

    if (!rs_grant_client_valid(client) || !word_ok(version, sizeof(e->version)) ||
        !word_ok(group, sizeof(e->group)) || !word_ok(peer, sizeof(e->peer)))
    {
        return false;
    }
    for (i = 0; i < *n && !e; i++)
    {
        if (strcmp((*s)[i].client, client) == 0)
        {
            e = &(*s)[i];
        }
    }
    if (!e)
    {
        *s = rs_xreallocarray(*s, *n + 1, sizeof(**s));
        e = &(*s)[(*n)++];
        memset(e, 0, sizeof(*e));
        (void)snprintf(e->client, sizeof(e->client), "%s", client);
    }
    e->when = when;
    (void)snprintf(e->version, sizeof(e->version), "%s", version);
    (void)snprintf(e->group, sizeof(e->group), "%s", group);
    (void)snprintf(e->peer, sizeof(e->peer), "%s", peer);
    return true;
}

/* One line, `len` bytes without its newline, noted into *s: false if it is
 * not one. */
static bool take_line(const char *line, size_t len, struct rs_tls_seen **s, size_t *n)
{
    char      copy[256];
    char     *word[5];
    char     *at = copy;
    char     *end = NULL;
    long long when;
    size_t    k;

    if (len >= sizeof(copy))
    {
        return false;
    }
    memcpy(copy, line, len);
    copy[len] = '\0';
    for (k = 0; k < 5; k++)
    {
        word[k] = at;
        at = strchr(at, ' ');
        if (k < 4 && !at)
        {
            return false;
        }
        if (at)
        {
            *at++ = '\0';
        }
    }
    if (at)
    {
        return false;
    }
    errno = 0;
    when = strtoll(word[1], &end, 10);
    if (errno != 0 || end == word[1] || *end != '\0' || when < 0)
    {
        return false;
    }
    return rs_tls_seen_note(s, n, word[0], (int64_t)when, word[2], word[3], word[4]);
}

bool rs_tls_seen_load(const char *staging, struct rs_tls_seen **out, size_t *n,
                      struct rs_buf *err)
{
    char         *path = rs_xasprintf("%s/%s", staging, RS_TLS_SEEN_FILE);
    int           fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct rs_buf text;
    struct stat   st;
    char          chunk[4096];
    ssize_t       got = 0;
    const char   *p;
    const char   *end;

    *out = NULL;
    *n = 0;
    if (fd < 0 && errno == ENOENT)
    {
        free(path);
        return true;
    }
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        rs_buf_addf(err, "%s: %s", path, fd < 0 ? strerror(errno) : "not a regular file");
        if (fd >= 0)
        {
            (void)close(fd);
        }
        free(path);
        return false;
    }
    rs_buf_init(&text);
    rs_buf_add(&text, "", 0);
    while ((got = read(fd, chunk, sizeof(chunk))) != 0)
    {
        if (got < 0 && errno == EINTR)
        {
            continue;
        }
        if (got < 0 || text.len + (size_t)got > SEEN_FILE_MAX)
        {
            break;
        }
        rs_buf_add(&text, chunk, (size_t)got);
    }
    (void)close(fd);
    if (got != 0)
    {
        rs_buf_addf(err, "%s: %s", path, got < 0 ? strerror(errno) : "larger than 4 MiB");
        rs_buf_free(&text);
        free(path);
        return false;
    }
    free(path);
    p = text.data;
    end = text.data + text.len;
    while (p < end)
    {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t      len = (size_t)((nl ? nl : end) - p);

        (void)take_line(p, len, out, n);
        p = nl ? nl + 1 : end;
    }
    rs_buf_free(&text);
    return true;
}

bool rs_tls_seen_save(const char *staging, const struct rs_tls_seen *s, size_t n,
                      struct rs_buf *err)
{
    char         *path = rs_xasprintf("%s/%s", staging, RS_TLS_SEEN_FILE);
    char         *tmp = rs_xasprintf("%s/%s.new", staging, RS_TLS_SEEN_FILE);
    struct rs_buf text;
    int           fd;
    bool          ok;
    size_t        i;

    rs_buf_init(&text);
    rs_buf_add(&text, "", 0);
    for (i = 0; i < n; i++)
    {
        rs_buf_addf(&text, "%s %lld %s %s %s\n", s[i].client, (long long)s[i].when,
                    s[i].version, s[i].group, s[i].peer);
    }
    (void)unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    ok = fd >= 0 && write(fd, text.data, text.len) == (ssize_t)text.len;
    if (fd >= 0 && close(fd) != 0)
    {
        ok = false;
    }
    ok = ok && rename(tmp, path) == 0;
    if (!ok)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        (void)unlink(tmp);
    }
    rs_buf_free(&text);
    free(tmp);
    free(path);
    return ok;
}

/* `when` as "2026-12-10T12:00:00Z" into `out`, 32 bytes. */
static void utc(int64_t when, char *out)
{
    time_t    t = (time_t)when;
    struct tm tm;

    if (!gmtime_r(&t, &tm) || strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
    {
        (void)snprintf(out, 32, "%lld", (long long)when);
    }
}

void rs_tls_seen_report(const struct rs_tls_seen *s, size_t n, bool json, struct rs_buf *out)
{
    size_t i;

    if (json)
    {
        struct rs_jval  doc;
        struct rs_jval *list;

        memset(&doc, 0, sizeof(doc));
        rs_jval_set_object(&doc);
        rs_jobj_u64(&doc, "schema", 1);
        list = rs_jobj_add(&doc, "clients");
        rs_jval_set_array(list);
        for (i = 0; i < n; i++)
        {
            struct rs_jval *e = rs_jarr_add(list);
            char            when[32];

            utc(s[i].when, when);
            rs_jval_set_object(e);
            rs_jobj_str(e, "client", s[i].client);
            rs_jobj_str(e, "group", s[i].group);
            rs_jobj_bool(e, "post_quantum", rs_tls_seen_post_quantum(s[i].group));
            rs_jobj_str(e, "tls_version", s[i].version);
            rs_jobj_str(e, "last_seen", when);
            rs_jobj_str(e, "peer", s[i].peer);
        }
        rs_json_write(out, &doc, 2, 0);
        rs_buf_addc(out, '\n');
        rs_jval_free(&doc);
        return;
    }
    for (i = 0; i < n; i++)
    {
        char when[32];

        utc(s[i].when, when);
        rs_buf_addf(out, "%s: %s (%s, %s), last seen %s from %s\n", s[i].client, s[i].group,
                    rs_tls_seen_post_quantum(s[i].group) ? "post-quantum" : "classical",
                    s[i].version, when, s[i].peer);
    }
}
