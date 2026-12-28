/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "remote.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "https.h"
#include "run.h"
#include "util.h"

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

/* The most one curl is asked for at once, so a config file stays small. */
#define BATCH_MAX     512u
/* The most of a token file read: a token is 47 bytes and a newline. */
#define TOKEN_FILE_MAX 4096
/* The most of an error's body shown. */
#define SAID_MAX      200
/* The most of a directory's listing read: a line is under 100 bytes, and a
 * repository has few more than a hundred thousand packs. */
#define LIST_MAX      ((size_t)64 * 1024 * 1024)
/* How long curl waits for a connection to the proxy, in seconds. */
#define CONNECT_TIMEOUT "30"
#define CONNECT_SECONDS 30u
/* How long a read or a write to the proxy may wait, in seconds: what curl
 * never limited, long enough for any commit the proxy makes, and short of
 * a connection hung for good. */
#define IO_TIMEOUT 600u

/* One directory's entries, as the proxy listed them: or, with `gone`, a
 * directory that is not there. */
struct listing {
    char                   *dir;
    struct rs_remote_entry *entries;
    size_t                  n;
    bool                    gone;
};

/* A file fetched already, by rs_remote_prefetch: its name, and where it is. */
struct fetched {
    char *name;
    char *path;
};

/* A file fetched once and kept for the session, so that what one run reads
 * twice -- a restore's --check-first pass and then its putting back, or a
 * snapshot's index for its signature and then for its files -- crosses the
 * network once: `name` from `offset` to its end, in `path`. What a
 * repository holds is never changed in place, so a copy is good for as long
 * as the session lasts. */
struct kept {
    char    *name;
    char    *path;
    uint64_t offset;
    uint64_t bytes;
    unsigned used; /* rm->seq when it was last used, for the oldest to go first */
};

struct rs_remote {
    char                *url;       /* https://HOST[:PORT]/v1/CLIENT, no '/' after */
    char                *tmp;       /* this process's directory for curl, or NULL */
    char                 token[48]; /* read from the token file once it is needed */
    char                 session[33];
    enum rs_remote_kind  kind;
    pid_t                renewer;   /* the child renewing the lease, or 0 */
    int                  renew_fd;  /* the pipe whose closing tells it to end, or -1 */
    unsigned             lease;
    bool                 takes_signatures; /* the rekey session's proxy: 5.5 on */
    bool                 takes_rewrap;     /* and a sealed file's header made again */
    time_t               alive_at;  /* when the session was last known to be held */
    bool                 lapsed;    /* gone, with what it held: nothing more is sent */
    unsigned             seq;
    struct listing     **lists;     /* each its own, so one stays put as more are added */
    size_t               nlists;
    struct fetched      *got;
    size_t               ngot;
    struct kept         *kept;
    size_t               nkept;
    uint64_t             kept_bytes;
    struct rs_store     *stage;     /* an append session's writes, here, until sent */
    struct rs_buf        said;      /* why the last write sent on failed */
};

/* One request in a batch, and what came of it. */
struct req {
    const char             *method;   /* NULL for GET, else "POST" */
    char                   *target;   /* after the client's URL: "/f/packs/NAME.idx" */
    const char             *data;     /* a POST's body */
    char                   *upload;   /* a PUT's: the file sent */
    const char             *name;     /* what it is, for a message */
    uint64_t                first;
    uint64_t                last;     /* UINT64_MAX for to the end */
    char                   *hdr;      /* where curl writes the headers */
    char                   *out;      /* and the body */
    struct rs_remote_answer ans;
    bool                    session;  /* sent in the session */
    bool                    ranged;
    bool                    answered; /* a status line came back */
};

static const char         *token_file;
static const char         *ca_file;
static const char *const  *pins;
static size_t              npins;
static rs_remote_transport transport;
static void               *transport_ctx;
static char                last_reason[64];
static bool                was_busy;
/* The first error of the last run, as one line, and its status (curl's):
 * restate's own client's, or a test's transport's. */
static struct rs_buf       curl_said;
static int                 said_code;
static void              (*pause_for)(unsigned seconds);
static time_t            (*clock_for)(void);

/* ------------------------------------------------------------------------- */
/* Names                                                                     */
/* ------------------------------------------------------------------------- */

bool rs_remote_is(const char *where)
{
    return where && rs_starts_with(where, "https://");
}

static bool client_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '.' || c == '_' || c == '-';
}

static bool host_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '.' || c == '-';
}

static bool v6_char(char c)
{
    return (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || (c >= '0' && c <= '9') ||
           c == ':' || c == '.';
}

bool rs_remote_url_ok(const char *url, struct rs_buf *err)
{
    const char *p;
    const char *start;
    unsigned    port = 0;
    size_t      len;

    if (!rs_remote_is(url))
    {
        rs_buf_addf(err, "%s: a repository behind restate-proxy is https://HOST[:PORT]/v1/CLIENT",
                    url);
        return false;
    }
    p = url + strlen("https://");
    start = p;
    if (*p == '[')
    {
        for (p++; v6_char(*p); p++)
        {
        }
        if (*p != ']' || p == start + 1)
        {
            goto bad;
        }
        p++;
    } else
    {
        for (; host_char(*p); p++)
        {
        }
        if (p == start)
        {
            goto bad;
        }
    }
    if (*p == ':')
    {
        const char *digits = ++p;

        for (; *p >= '0' && *p <= '9' && port <= 65535; p++)
        {
            port = port * 10 + (unsigned)(*p - '0');
        }
        if (p == digits || port == 0 || port > 65535)
        {
            goto bad;
        }
    }
    if (strncmp(p, "/v1/", 4) != 0)
    {
        goto bad;
    }
    p += 4;
    start = p;
    for (; client_char(*p); p++)
    {
    }
    len = (size_t)(p - start);
    if (len == 0 || len > 64 || *start == '.' || *start == '-')
    {
        goto bad;
    }
    if (*p == '/')
    {
        p++;
    }
    if (*p == '\0')
    {
        return true;
    }
bad:
    rs_buf_addf(err, "%s: not a repository behind restate-proxy, which is "
                "https://HOST[:PORT]/v1/CLIENT and nothing more", url);
    return false;
}

const char *rs_remote_sep_from(const char *ref)
{
    const char *close;

    if (!rs_remote_is(ref) || ref[strlen("https://")] != '[')
    {
        return ref;
    }
    close = strchr(ref, ']');
    return close ? close : ref + strlen(ref);
}

bool rs_remote_pin_ok(const char *pin)
{
    size_t i;

    if (!pin || strlen(pin) != 44 || pin[43] != '=')
    {
        return false;
    }
    for (i = 0; i < 43; i++)
    {
        char c = pin[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '+' || c == '/'))
        {
            return false;
        }
    }
    return true;
}

void rs_remote_configure(const char *token, const char *ca, const char *const *keys, size_t nkeys)
{
    token_file = token;
    ca_file = ca;
    pins = keys;
    npins = nkeys;
    /* What a run learns is its own. */
    was_busy = false;
    last_reason[0] = '\0';
}

/* The status in a line as curl says one, "curl: (N) ...": 0 if none. */
static int code_in(const char *line)
{
    const char *at = line ? strstr(line, "curl: (") : NULL;
    long        v = at ? strtol(at + 7, NULL, 10) : 0;

    return v > 0 && v < 1000 ? (int)v : 0;
}

void rs_remote_transport_said(const char *line)
{
    rs_buf_reset(&curl_said);
    rs_buf_addstr(&curl_said, line);
    said_code = code_in(line);
}

void rs_remote_set_pause(void (*fn)(unsigned seconds))
{
    pause_for = fn;
}

void rs_remote_set_clock(time_t (*fn)(void))
{
    clock_for = fn;
}

/* The wall clock, which goes on while the machine sleeps, as a lease does. */
static time_t now_s(void)
{
    return clock_for ? clock_for() : time(NULL);
}

void rs_remote_set_transport(rs_remote_transport fn, void *ctx)
{
    transport = fn;
    transport_ctx = ctx;
}

bool rs_remote_busy(void)
{
    return was_busy;
}

const char *rs_remote_reason(void)
{
    return last_reason[0] ? last_reason : NULL;
}

/* ------------------------------------------------------------------------- */
/* What comes back                                                           */
/* ------------------------------------------------------------------------- */

/* Whether the header line `line`, `len` long, is `name`; its value, trimmed,
 * into *value and *vlen if it is. */
static bool header_is(const char *line, size_t len, const char *name, const char **value,
                      size_t *vlen)
{
    size_t n = strlen(name);

    if (len <= n || line[n] != ':' || strncasecmp(line, name, n) != 0)
    {
        return false;
    }
    *value = line + n + 1;
    *vlen = len - n - 1;
    while (*vlen > 0 && (**value == ' ' || **value == '\t'))
    {
        (*value)++;
        (*vlen)--;
    }
    while (*vlen > 0 && ((*value)[*vlen - 1] == ' ' || (*value)[*vlen - 1] == '\t'))
    {
        (*vlen)--;
    }
    return true;
}

static bool token_like(const char *v, size_t len, size_t max, bool hex)
{
    size_t i;

    if (len == 0 || len > max)
    {
        return false;
    }
    for (i = 0; i < len; i++)
    {
        char c = v[i];

        if (hex ? !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))
                : !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
        {
            return false;
        }
    }
    return true;
}

/* A 404 that says only that the file or directory is not there (not that
 * the client has no repository on the storage host, say). */
static bool not_there(const struct rs_remote_answer *ans)
{
    return ans->status == 404 && (!ans->reason[0] || strcmp(ans->reason, "not-found") == 0);
}

bool rs_remote_parse_headers(const char *text, size_t len, struct rs_remote_answer *out)
{
    const char *p = text;
    const char *end = text + len;
    bool        seen = false;

    memset(out, 0, sizeof(*out));
    while (p < end)
    {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *eol = nl ? nl : end;
        const char *v;
        size_t      vlen;
        size_t      n;

        if (eol > p && eol[-1] == '\r')
        {
            eol--;
        }
        n = (size_t)(eol - p);
        if (n > 9 && strncmp(p, "HTTP/", 5) == 0)
        {
            const char *sp = memchr(p, ' ', n);

            memset(out, 0, sizeof(*out));
            if (sp && (size_t)(sp - p) + 4 <= n && sp[1] >= '1' && sp[1] <= '5' &&
                sp[2] >= '0' && sp[2] <= '9' && sp[3] >= '0' && sp[3] <= '9')
            {
                out->status = (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0');
                seen = true;
            }
        } else if (header_is(p, n, "Restate-Reason", &v, &vlen))
        {
            if (vlen < sizeof(out->reason) && token_like(v, vlen, sizeof(out->reason) - 1, false))
            {
                memcpy(out->reason, v, vlen);
                out->reason[vlen] = '\0';
            }
        } else if (header_is(p, n, "Restate-Session", &v, &vlen))
        {
            if (vlen == 32 && token_like(v, vlen, 32, true))
            {
                memcpy(out->session, v, vlen);
                out->session[vlen] = '\0';
            }
        } else if (header_is(p, n, "Restate-Takes", &v, &vlen))
        {
            /* A list of words, each a thing more this proxy takes. */
            size_t i = 0;

            while (i < vlen)
            {
                size_t w;

                while (i < vlen && (v[i] == ' ' || v[i] == ','))
                {
                    i++;
                }
                w = i;
                while (w < vlen && v[w] != ' ' && v[w] != ',')
                {
                    w++;
                }
                if (w - i == 10 && strncmp(v + i, "signatures", 10) == 0)
                {
                    out->takes_signatures = true;
                } else if (w - i == 6 && strncmp(v + i, "rewrap", 6) == 0)
                {
                    out->takes_rewrap = true;
                }
                i = w;
            }
        } else if (header_is(p, n, "Restate-Lease", &v, &vlen))
        {
            unsigned lease = 0;
            size_t   i;

            for (i = 0; i < vlen && i < 7 && v[i] >= '0' && v[i] <= '9'; i++)
            {
                lease = lease * 10 + (unsigned)(v[i] - '0');
            }
            out->lease = i == vlen ? lease : 0;
        }
        p = nl ? nl + 1 : end;
    }
    return seen && out->status > 0;
}

static bool digits(const char **p, uint64_t *out)
{
    const char *s = *p;
    uint64_t    v = 0;

    if (*s < '0' || *s > '9')
    {
        return false;
    }
    for (; *s >= '0' && *s <= '9'; s++)
    {
        if (v > (UINT64_MAX - 9) / 10)
        {
            return false;
        }
        v = v * 10 + (uint64_t)(*s - '0');
    }
    *p = s;
    *out = v;
    return true;
}

void rs_remote_entries_free(struct rs_remote_entry *e, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        free(e[i].name);
    }
    free(e);
}

bool rs_remote_parse_list(const char *text, size_t len, struct rs_remote_entry **out, size_t *n)
{
    static const char       head[] = "restate-list 1\n";
    char                   *copy;
    char                   *line;
    char                   *next;
    struct rs_remote_entry *e = NULL;
    size_t                  count = 0;
    bool                    ok = true;

    *out = NULL;
    *n = 0;
    if (len < sizeof(head) - 1 || memcmp(text, head, sizeof(head) - 1) != 0 ||
        memchr(text, '\0', len))
    {
        return false;
    }
    copy = rs_xstrndup(text + sizeof(head) - 1, len - (sizeof(head) - 1));
    for (line = copy; ok && *line; line = next)
    {
        const char *p = line;
        uint64_t    size;
        uint64_t    mtime;
        char       *nl = strchr(line, '\n');

        next = nl ? nl + 1 : line + strlen(line);
        if (nl)
        {
            *nl = '\0';
        }
        ok = (p[0] == 'f' || p[0] == 'd' || p[0] == 'o') && p[1] == ' ';
        if (ok)
        {
            p += 2;
            ok = digits(&p, &size) && *p == ' ';
        }
        if (ok)
        {
            p++;
            ok = digits(&p, &mtime) && *p == ' ' && mtime <= INT64_MAX;
        }
        if (ok)
        {
            p++;
            ok = *p != '\0' && !strchr(p, '/');
        }
        if (ok)
        {
            e = rs_xreallocarray(e, count + 1, sizeof(*e));
            e[count].name = rs_xstrdup(p);
            e[count].st.kind = line[0] == 'f' ? RS_STORE_FILE : line[0] == 'd' ? RS_STORE_DIR
                                                                                : RS_STORE_OTHER;
            e[count].st.size = size;
            e[count].st.mtime = (int64_t)mtime;
            count++;
        }
    }
    free(copy);
    if (!ok)
    {
        rs_remote_entries_free(e, count);
        return false;
    }
    *out = e;
    *n = count;
    return true;
}

/* ------------------------------------------------------------------------- */
/* Running curl                                                              */
/* ------------------------------------------------------------------------- */

struct rs_remote *rs_remote_new(const char *url)
{
    struct rs_remote *rm = rs_xcalloc(1, sizeof(*rm));
    size_t            len = strlen(url);

    while (len > 0 && url[len - 1] == '/')
    {
        len--;
    }
    rm->url = rs_xstrndup(url, len);
    rm->renew_fd = -1;
    rs_buf_init(&rm->said);
    return rm;
}

/* The token, from the token file: a regular file, the user's or root's, that
 * no one else can read or write. */
static bool read_token(struct rs_remote *rm, struct rs_buf *err)
{
    char        buf[TOKEN_FILE_MAX];
    struct stat st;
    ssize_t     got;
    size_t      len;
    size_t      i;
    int         fd;

    if (!token_file)
    {
        rs_buf_addf(err, "%s: a repository behind restate-proxy needs its token: "
                    "--repository-token-file FILE (repository_token_file, in a job)", rm->url);
        return false;
    }
    fd = open(token_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", token_file, strerror(errno));
        return false;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 077) != 0 ||
        (st.st_uid != geteuid() && st.st_uid != 0))
    {
        (void)close(fd);
        rs_buf_addf(err, "%s: a token file has to be a regular file, root's (or yours), that "
                    "no one else can read or write", token_file);
        return false;
    }
    got = read(fd, buf, sizeof(buf) - 1);
    (void)close(fd);
    len = got > 0 ? (size_t)got : 0;
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' || buf[len - 1] == ' '))
    {
        len--;
    }
    buf[len] = '\0';
    if (len != 47 || strncmp(buf, "rsp_", 4) != 0)
    {
        len = 0;
    }
    for (i = 4; len && i < 47; i++)
    {
        char c = buf[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
        {
            len = 0;
        }
    }
    if (!len)
    {
        rs_buf_addf(err, "%s: not a restate-proxy token (rsp_ and 43 characters more)",
                    token_file);
        return false;
    }
    memcpy(rm->token, buf, 48);
    return true;
}

/* The token, and the directory curl's files go in, once. */
static bool ready(struct rs_remote *rm, struct rs_buf *err)
{
    const char *dir = getenv("TMPDIR"); /* Flawfinder: ignore -- only where a file is made */
    char       *tmp;

    if (rm->tmp)
    {
        return true;
    }
    if (!rs_remote_url_ok(rm->url, err) || !read_token(rm, err))
    {
        return false;
    }
    tmp = rs_xasprintf("%s/restate-remote.XXXXXX", dir && dir[0] == '/' ? dir : rs_tmp_root());
    if (!mkdtemp(tmp))
    {
        rs_buf_addf(err, "%s: %s", tmp, strerror(errno));
        free(tmp);
        return false;
    }
    rm->tmp = tmp;
    return true;
}

/* `key = "value"` into a curl config, the value quoted as curl reads it. */
static void conf(struct rs_buf *b, const char *key, const char *value)
{
    const char *p;
#ifdef _WIN32
    /* A path, as curl.exe reads one: Windows' own (src/win/compat.h). */
    char *native = value[0] == '/' ? rs_win_to_display(value) : NULL;

    value = native ? native : value;
#endif

    rs_buf_addf(b, "%s = \"", key);
    for (p = value; *p; p++)
    {
        if (*p == '"' || *p == '\\')
        {
            rs_buf_addc(b, '\\');
        }
        rs_buf_addc(b, *p);
    }
    rs_buf_addstr(b, "\"\n");
#ifdef _WIN32
    free(native);
#endif
}

/* `len` bytes as the new file `path`, 0600. */
static bool write_private(const char *path, const char *data, size_t len)
{
    int  fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    bool ok = fd >= 0;

    while (ok && len > 0)
    {
        ssize_t n = write(fd, data, len);

        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        ok = n > 0;
        data += ok ? (size_t)n : 0;
        len -= ok ? (size_t)n : 0;
    }
    if (fd >= 0 && close(fd) != 0)
    {
        ok = false;
    }
    return ok;
}

/* The whole of the file `path`, up to `max` bytes (false past it); always
 * initialized and NUL-terminated. */
static bool slurp(const char *path, size_t max, struct rs_buf *out)
{
    int  fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    char chunk[65536];
    bool ok = fd >= 0;

    rs_buf_init(out);
    rs_buf_add(out, "", 0);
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
    return ok;
}

/* The requests, as restate's own HTTPS client asks them (src/https.c): its
 * key exchange is the hybrid post-quantum one, which the system's curl may
 * not offer. curl's exit status, as the batch's; the first failure said in
 * curl_said and said_code. */
static int run_native(const struct rs_remote *rm, const struct req *q, size_t n)
{
    struct rs_https_request *hq = rs_xcalloc(n, sizeof(*hq));
    char                   **urls = rs_xcalloc(n, sizeof(*urls));
    char                   **heads = rs_xcalloc(2 * n, sizeof(*heads));
    struct rs_https_options  o;
    struct rs_buf            said;
    int                      first = 0;
    int                      code;
    size_t                   i;

    memset(&o, 0, sizeof(o));
    o.ca_file = ca_file;
    o.pins = pins;
    o.npins = npins;
    o.connect_timeout = CONNECT_SECONDS;
    o.io_timeout = IO_TIMEOUT;
    for (i = 0; i < n; i++)
    {
        urls[i] = rs_xasprintf("%s%s", rm->url, q[i].target);
        heads[2 * i] = rs_xasprintf("Authorization: Bearer %s", rm->token);
        hq[i].url = urls[i];
        hq[i].headers = (const char *const *)&heads[2 * i];
        hq[i].nheaders = 1;
        if (q[i].session && rm->session[0])
        {
            heads[2 * i + 1] = rs_xasprintf("Restate-Session: %s", rm->session);
            hq[i].nheaders = 2;
        }
        hq[i].method = q[i].method;
        hq[i].data = q[i].method ? (q[i].data ? q[i].data : "") : NULL;
        hq[i].upload = q[i].method ? NULL : q[i].upload;
        hq[i].ranged = q[i].ranged;
        hq[i].first = q[i].first;
        hq[i].last = q[i].last;
        hq[i].header_file = q[i].hdr;
        hq[i].output_file = q[i].out;
    }
    rs_buf_init(&said);
    rs_buf_reset(&curl_said);
    said_code = 0;
    code = rs_https_run(hq, n, &o, &first, &said);
    if (first != 0 && said.data)
    {
        /* "(N) what": the line, without the status, which said_code has. */
        const char *line = strstr(said.data, ") ");

        rs_buf_addstr(&curl_said, line ? line + 2 : said.data);
        said_code = first;
    }
    rs_buf_free(&said);
    for (i = 0; i < 2 * n; i++)
    {
        /* The token was in them. */
        if (heads[i])
        {
            memset(heads[i], 0, strlen(heads[i]));
        }
        free(heads[i]);
    }
    for (i = 0; i < n; i++)
    {
        free(urls[i]);
    }
    free(heads);
    free(urls);
    free(hq);
    return code;
}

/* A request for `target`, with its files' names, in rm's directory. */
static void req_init(struct rs_remote *rm, struct req *q, const char *target)
{
    memset(q, 0, sizeof(*q));
    q->target = rs_xstrdup(target);
    q->session = true;
    q->last = UINT64_MAX;
    rm->seq++;
    q->hdr = rs_xasprintf("%s/%ld-%u.h", rm->tmp, (long)getpid(), rm->seq);
    q->out = rs_xasprintf("%s/%ld-%u.o", rm->tmp, (long)getpid(), rm->seq);
}

/* Done with: its files removed, unless *keep_out, which keeps the body. */
static void req_free(struct req *q, bool keep_out)
{
    (void)unlink(q->hdr);
    if (!keep_out)
    {
        (void)unlink(q->out);
    }
    free(q->hdr);
    free(q->out);
    free(q->target);
    free(q->upload);
}

static bool read_answers(struct req *q, size_t n);

/* The requests asked in one run, over one connection, and each one's answer
 * read back; the run's status, curl's, in *code. Asked by restate's own
 * HTTPS client, or by a test's transport, which is given them as a curl
 * config file. False only if they could not be asked at all. */
static bool batch_once(struct rs_remote *rm, struct req *q, size_t n, int *code,
                       struct rs_buf *err)
{
    struct rs_buf b;
    char         *path;
    size_t        i;

    for (i = 0; i < n; i++)
    {
        /* Nothing of a try before this one is read as this one's answer. */
        (void)unlink(q[i].hdr);
        (void)unlink(q[i].out);
        q[i].answered = false;
    }
    if (!transport)
    {
        *code = run_native(rm, q, n);
        return read_answers(q, n);
    }
    rs_buf_init(&b);
    for (i = 0; i < n; i++)
    {
        char *url;
        char *h;

        url = rs_xasprintf("%s%s", rm->url, q[i].target);
        if (i > 0)
        {
            rs_buf_addstr(&b, "next\n");
        }
        conf(&b, "url", url);
        free(url);
        h = rs_xasprintf("Authorization: Bearer %s", rm->token);
        conf(&b, "header", h);
        free(h);
        if (q[i].session && rm->session[0])
        {
            h = rs_xasprintf("Restate-Session: %s", rm->session);
            conf(&b, "header", h);
            free(h);
        }
        conf(&b, "dump-header", q[i].hdr);
        conf(&b, "output", q[i].out);
        rs_buf_addstr(&b, "proto = \"=https\"\nproto-redir = \"=https\"\ntlsv1.2\nhttp1.1\n"
                          "silent\nshow-error\nconnect-timeout = " CONNECT_TIMEOUT "\n");
#ifdef _WIN32
        /* Windows' curl (Schannel) asks whether the proxy's certificate was
         * revoked, and fails where no answer can be had: a private CA's
         * certificates often name no CRL or OCSP server to ask. One known
         * to be revoked is refused all the same. */
        rs_buf_addstr(&b, "ssl-revoke-best-effort\n");
#endif
        if (ca_file)
        {
            conf(&b, "cacert", ca_file);
        }
        if (npins > 0)
        {
            struct rs_buf pin;
            size_t        k;

            rs_buf_init(&pin);
            for (k = 0; k < npins; k++)
            {
                rs_buf_addf(&pin, "%ssha256//%s", k ? ";" : "", pins[k]);
            }
            conf(&b, "pinnedpubkey", pin.data);
            rs_buf_free(&pin);
        }
        if (q[i].ranged)
        {
            char *range = q[i].last == UINT64_MAX
                              ? rs_xasprintf("%llu-", (unsigned long long)q[i].first)
                              : rs_xasprintf("%llu-%llu", (unsigned long long)q[i].first,
                                             (unsigned long long)q[i].last);

            conf(&b, "range", range);
            free(range);
        }
        if (q[i].method)
        {
            conf(&b, "request", q[i].method);
            conf(&b, "data-binary", q[i].data ? q[i].data : "");
        } else if (q[i].upload)
        {
            conf(&b, "upload-file", q[i].upload);
        }
    }
    rm->seq++;
    path = rs_xasprintf("%s/%ld-%u.conf", rm->tmp, (long)getpid(), rm->seq);
    if (!write_private(path, b.data ? b.data : "", b.len))
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        (void)unlink(path);
        free(path);
        rs_buf_free(&b);
        return false;
    }
    /* The token was in it. */
    if (b.data)
    {
        memset(b.data, 0, b.len);
    }
    rs_buf_free(&b);
    rs_buf_reset(&curl_said);
    said_code = 0;
    *code = transport(path, transport_ctx);
    (void)unlink(path);
    free(path);
    if (*code < 0)
    {
        rs_buf_addf(err, "%s: %s", rm->url, curl_said.len ? curl_said.data : "it failed");
        return false;
    }
    return read_answers(q, n);
}

/* Each request's answer read back from its files: true. */
static bool read_answers(struct req *q, size_t n)
{
    size_t i;
    bool   refused = false;

    for (i = 0; i < n; i++)
    {
        struct rs_buf text;

        /* An interim answer alone (100 Continue, before an upload's body)
         * is none: the connection broke before the proxy said anything of
         * the request itself. */
        q[i].answered = slurp(q[i].hdr, 65536, &text) &&
                        rs_remote_parse_headers(text.data, text.len, &q[i].ans) &&
                        q[i].ans.status >= 200;
        rs_buf_free(&text);
        /* Not what a run asks of a file that may not be there, or past a
         * file's end, which are no refusal: what is left is what a failed
         * run's result gives as its proxy_reason. The first refusal in the
         * batch, which is what failed it: curl goes on to the rest, and a
         * pack's commit after its uploads were refused is refused too, for
         * a reason that is only that. */
        if (q[i].answered && q[i].ans.status >= 300 && q[i].ans.status != 416 &&
            !not_there(&q[i].ans) && q[i].ans.reason[0] && !refused)
        {
            memcpy(last_reason, q[i].ans.reason, sizeof(last_reason));
            refused = true;
        }
    }
    return true;
}

/* How long to wait before each new try of requests curl could not connect
 * for: a minute in all, which outlasts a lease, a router's moment, or an ARP
 * entry a busy Wi-Fi link let lapse (FreeBSD then fails every connect for 20
 * seconds), and is far short of a session's lease. A capture's uploads are
 * asked again for longer (RETRY_CAPTURE_FOR), the last wait repeated. */
static const unsigned retry_waits[] = { 1, 2, 4, 8, 15, 30 };

/* What a run that lost its session says of everything it then asks. */
#define LAPSED                                                                               \
    "the session with the proxy lapsed -- its lease ran out while nothing could renew it, " \
    "as when this machine sleeps -- and what it held is gone; run it again"

/* The renewer's tick, in seconds, at most: how soon after a wake it renews. */
#define RENEW_TICK 15u

/* What the renewer is sent to go quietly (stop_renewer). */
#define RENEW_QUIET 'q'

/* How long a capture's uploads and commits are asked again for, the last
 * wait repeated: half an hour, which outlasts the proxy's restart -- an
 * upgrade, the storage host's reboot -- that its session is kept through
 * (proxy/sessions.h), rather than losing hours of a capture to minutes of
 * the proxy's absence. */
#define RETRY_CAPTURE_FOR 1800u

/* Whether the proxy could not be reached for some request of the run: the
 * name not resolved or no connection made (curl's 6, 7). A run goes on to
 * the rest of a batch, and ends with the last one's status, so its first
 * failure is looked at too: a pack's upload that could not connect, then
 * its commit refused for the upload missing, ends 0. */
static bool not_reached(int code)
{
    return code == 6 || code == 7 || said_code == 6 || said_code == 7;
}

/* Whether the connection broke in the middle of some request of the run:
 * timed out (28), closed with no answer (52), or failed sending or receiving
 * (55, 56) -- a Wi-Fi link gone quiet for longer than the proxy waits for an
 * upload's body, say, which the proxy then gives up on. */
static bool cut_off(int code)
{
    static const int codes[] = { 28, 52, 55, 56 };
    size_t           i;

    for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++)
    {
        if (code == codes[i] || said_code == codes[i])
        {
            return true;
        }
    }
    return false;
}

/* The requests asked of curl in one run, over one connection; each one's
 * answer read back. A run in which curl could not reach the proxy for one
 * of them is asked again whole, after a pause, for a minute -- with
 * `resend` in an append session, a capture's, for RETRY_CAPTURE_FOR: what
 * it asks
 * is the same asked twice (an upload is put again, a commit already made is
 * answered 200, a read is read again), and a commit refused for an upload
 * that never arrived is so asked again after it. With `resend`, so is one
 * whose connection broke in the middle of a request, which the proxy may
 * have acted on: uploads and their commit, which are the same done twice.
 * False only if curl could not be run at all. Whether the session is still
 * held is not asked here (run_batch_again asks that): this is what asks it. */
static bool retry_batch(struct rs_remote *rm, struct req *q, size_t n, bool resend,
                        struct rs_buf *err)
{
    char     reason[sizeof(last_reason)];
    size_t   try = 0;
    unsigned waited = 0;
    int      code = 0;
    bool     capture = resend && rm->kind == RS_REMOTE_APPEND && rm->session[0];

    memcpy(reason, last_reason, sizeof(reason));
    for (;;)
    {
        bool   unanswered = false;
        size_t i;

        if (!batch_once(rm, q, n, &code, err))
        {
            return false;
        }
        for (i = 0; i < n; i++)
        {
            /* An upload the proxy gave up on as its body stopped coming is
             * answered 400, if curl heard that much before the connection
             * closed: none either, where the connection broke. */
            unanswered = unanswered || !q[i].answered ||
                         (resend && q[i].upload && q[i].ans.status == 400 && cut_off(code));
        }
        size_t   nwaits = sizeof(retry_waits) / sizeof(retry_waits[0]);
        unsigned wait = try < nwaits ? retry_waits[try] : retry_waits[nwaits - 1];

        if (!unanswered || !(not_reached(code) || (resend && cut_off(code))) ||
            (capture ? waited >= RETRY_CAPTURE_FOR : try >= nwaits))
        {
            return true;
        }
        rs_warn("%s: %s; trying again in %u s", rm->url,
                curl_said.len ? curl_said.data : "the proxy could not be reached", wait);
        if (pause_for)
        {
            pause_for(wait);
        } else
        {
            (void)sleep(wait);
        }
        waited += wait;
        try++;
        /* A refusal in the try given up on is none of the run's. */
        memcpy(last_reason, reason, sizeof(last_reason));
    }
}

static bool session_lost(struct rs_remote *rm, const struct req *q, size_t n);
static bool reopen(struct rs_remote *rm, struct rs_buf *err);
static void lapse(struct rs_remote *rm);

/* As retry_batch, and then a 404 for a session that is gone, not for a file:
 * a session that only reads is opened again and asked again, and anything
 * else ends, saying so, rather than call what is there missing. Nothing is
 * sent in a session that lapsed. */
static bool run_batch_again(struct rs_remote *rm, struct req *q, size_t n, bool resend,
                            struct rs_buf *err)
{
    size_t reopened = 0;

    if (rm->lapsed)
    {
        rs_buf_addf(err, "%s: " LAPSED, rm->url);
        errno = EIO;
        return false;
    }
    for (;;)
    {
        if (!retry_batch(rm, q, n, resend, err))
        {
            return false;
        }
        if (!session_lost(rm, q, n))
        {
            return true;
        }
        if ((rm->kind == RS_REMOTE_READ || rm->kind == RS_REMOTE_LOOK) && reopened < 3 &&
            reopen(rm, err))
        {
            reopened++;
            continue;
        }
        lapse(rm);
        return true;
    }
}

/* As run_batch_again, not asked again for a connection broken in a request:
 * opening a session, or anything else the proxy may already have done. */
static bool run_batch(struct rs_remote *rm, struct req *q, size_t n, struct rs_buf *err)
{
    return run_batch_again(rm, q, n, false, err);
}

static int         ask_session(struct rs_remote *rm, const char *what);
static void        start_renewer(struct rs_remote *rm);
static const char *kind_name(enum rs_remote_kind kind);
static void        say_failed(const struct rs_remote *rm, const struct req *q, const char *what,
                              struct rs_buf *err);

/*
 * Whether the session is gone, from a batch's answers: one said so (a proxy
 * of 5.5 on: 404, session-expired), or a file was not found -- 404,
 * not-found, which a proxy before 5.5 answers for a session it has no more,
 * too -- and a renew is answered 404 as well. Not asked while the session
 * was known held within half its lease, which it cannot have outlasted
 * since: a file not there is then not there. Anything the proxy answered in
 * the session, it held it for (its lease starts again from each answer), so
 * that is when it was last known held.
 */
static bool session_lost(struct rs_remote *rm, const struct req *q, size_t n)
{
    bool   missing = false;
    bool   held = false;
    size_t i;
    time_t now;
    int    status;

    if (!rm->session[0])
    {
        return false;
    }
    for (i = 0; i < n; i++)
    {
        if (q[i].answered && q[i].ans.status >= 200 && q[i].ans.status < 300)
        {
            held = true;
        }
        if (!q[i].answered || q[i].ans.status != 404)
        {
            continue;
        }
        if (strcmp(q[i].ans.reason, "session-expired") == 0)
        {
            return true;
        }
        missing = missing || not_there(&q[i].ans);
    }
    now = now_s();
    if (held)
    {
        rm->alive_at = now;
    }
    if (!missing || held ||
        (now >= rm->alive_at && now - rm->alive_at < (time_t)(rm->lease / 2)))
    {
        return false;
    }
    status = ask_session(rm, "renew");
    if (status == 204)
    {
        rm->alive_at = now_s();
    }
    /* Anything else -- no answer -- says nothing either way: the answers
     * stand as they are. */
    return status == 404;
}

/* The renewer let go of without ending the session or clearing up after it:
 * one that lapsed, whose files this run still uses. */
static void stop_renewer(struct rs_remote *rm)
{
    if (rm->renewer > 0)
    {
        char quiet = RENEW_QUIET;
        int  status;

        (void)rs_write_all(rm->renew_fd, &quiet, 1);
        (void)close(rm->renew_fd);
        while (waitpid(rm->renewer, &status, 0) < 0 && errno == EINTR)
        {
        }
        rm->renewer = 0;
        rm->renew_fd = -1;
    }
}

/* A session of the same kind in place of one that lapsed, said: false, with
 * why, if the proxy will not open one. */
static bool reopen(struct rs_remote *rm, struct rs_buf *err)
{
    struct req q[1];
    bool       ok;

    rs_warn("%s: the session with the proxy lapsed -- its lease ran out while nothing could "
            "renew it, as when this machine sleeps -- so another is opened and what was "
            "asked is asked again", rm->url);
    stop_renewer(rm);
    req_init(rm, q, "/sessions");
    q->method = "POST";
    q->data = kind_name(rm->kind);
    q->session = false;
    ok = retry_batch(rm, q, 1, false, err) && q->answered && q->ans.status == 201 &&
         q->ans.session[0];
    if (ok)
    {
        memcpy(rm->session, q->ans.session, sizeof(rm->session));
        rm->lease = q->ans.lease ? q->ans.lease : 300;
        rm->alive_at = now_s();
        start_renewer(rm);
    } else
    {
        char *what = rs_xasprintf("%s: a %s session, in place of the one that lapsed", rm->url,
                                  kind_name(rm->kind));

        was_busy = was_busy || (q->answered && (q->ans.status == 423 || q->ans.status == 503));
        say_failed(rm, q, what, err);
        free(what);
    }
    req_free(q, false);
    return ok;
}

/* The session gone, with what it held -- a capture's uploads, a rekey's
 * lock -- and nothing more sent in it: the run ends, saying so, for a job to
 * run again as it would after a busy proxy. */
static void lapse(struct rs_remote *rm)
{
    rm->lapsed = true;
    was_busy = true;
    (void)snprintf(last_reason, sizeof(last_reason), "%s", "session-expired");
    stop_renewer(rm);
}

bool rs_remote_lapsed(const struct rs_remote *rm)
{
    return rm && rm->lapsed;
}

/* Why `q` failed, for a message about `what`: the proxy's own words, or
 * curl's; errno set to match. */
static void say_failed(const struct rs_remote *rm, const struct req *q, const char *what,
                       struct rs_buf *err)
{
    struct rs_buf body;

    if (!q->answered)
    {
        rs_buf_addf(err, "%s: the proxy did not answer (%s)", what,
                    curl_said.len ? curl_said.data : "no answer");
        /* The handshake (35): a proxy run with --post-quantum-tls require
         * refuses a client that cannot agree on ML-KEM, which TLS says only
         * as a failed handshake. restate's own client offers it always; one
         * through a proxy's tunnel, or a test's, may not. */
        if (said_code == 35)
        {
            rs_buf_addstr(err, "; the TLS handshake failed, which it does if the proxy "
                               "requires a post-quantum key exchange (X25519MLKEM768) and "
                               "this connection could not make one");
        }
        errno = EIO;
        return;
    }
    errno = q->ans.status == 404 ? ENOENT : q->ans.status == 401 || q->ans.status == 403
                                               ? EACCES : EIO;
    if (q->ans.status == 404 &&
        (rm->lapsed || strcmp(q->ans.reason, "session-expired") == 0))
    {
        errno = EIO;
        rs_buf_addf(err, "%s: " LAPSED, what);
        return;
    }
    if (not_there(&q->ans))
    {
        rs_buf_addf(err, "%s: %s", what, strerror(ENOENT));
        return;
    }
    (void)slurp(q->out, 4096, &body);
    while (body.len > 0 && (body.data[body.len - 1] == '\n' || body.data[body.len - 1] == '\r'))
    {
        body.data[--body.len] = '\0';
    }
    if (body.len > SAID_MAX || memchr(body.data, '\n', body.len))
    {
        body.len = 0;
    }
    rs_buf_addf(err, "%s: %s (%d%s%s)", what,
                body.len ? body.data : "the proxy refused it", q->ans.status,
                q->ans.reason[0] ? " " : "", q->ans.reason);
    rs_buf_free(&body);
}

/* ------------------------------------------------------------------------- */
/* The session                                                               */
/* ------------------------------------------------------------------------- */

static const char *kind_name(enum rs_remote_kind kind)
{
    return kind == RS_REMOTE_APPEND  ? "append"
         : kind == RS_REMOTE_REKEY ? "rekey"
         : kind == RS_REMOTE_READ  ? "read"
                                   : "look";
}

/* A request in the session, alone: the status it was answered, or -1 for
 * none. Never asks whether the session is held (session_lost): this is how
 * that is asked. */
static int ask_session(struct rs_remote *rm, const char *what)
{
    struct req    q[1];
    struct rs_buf err;
    char         *target;
    int           status = -1;

    if (rm->lapsed)
    {
        return -1;
    }
    target = rs_xasprintf("/sessions/%s/%s", rm->session, what);
    rs_buf_init(&err);
    req_init(rm, q, target);
    q->method = "POST";
    q->session = false;
    if (retry_batch(rm, q, 1, false, &err) && q->answered)
    {
        status = q->ans.status;
    }
    if (status == 204 && q->ans.lease > 0)
    {
        rm->lease = q->ans.lease;
    }
    req_free(q, false);
    rs_buf_free(&err);
    free(target);
    return status;
}

bool rs_remote_renew(struct rs_remote *rm)
{
    return rm->session[0] && ask_session(rm, "renew") == 204;
}

void rs_remote_end(struct rs_remote *rm)
{
    if (rm->session[0])
    {
        (void)ask_session(rm, "end");
        memset(rm->session, 0, sizeof(rm->session));
    }
}

/* What is in the open directory `fd` removed -- its files, and the
 * directories in it that are empty -- by name relative to it, never by a
 * path: nothing is asked of a name before it is acted on, so there is
 * nothing for a swap between the two to exploit. An empty directory is
 * removed, and failing that the name is unlinked, which never follows a
 * link and removes no directory. `fd` is closed. */
static void empty_dir_fd(int fd)
{
    DIR                 *d;
    const struct dirent *de;

    if (fd < 0)
    {
        return;
    }
    d = fdopendir(fd);
    if (!d)
    {
        (void)close(fd);
        return;
    }
    /* The directory stream reads `fd` itself, which stays open until
     * closedir(): the names are acted on relative to it. */
    while ((de = readdir(d)) != NULL)
    {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0 &&
            unlinkat(fd, de->d_name, AT_REMOVEDIR) != 0)
        {
            (void)unlinkat(fd, de->d_name, 0);
        }
    }
    (void)closedir(d);
}

/* The directory `path` emptied as empty_dir_fd() does, and then removed if
 * it is empty now. A link at `path` is never followed. */
static void empty_out(const char *path)
{
    empty_dir_fd(open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    (void)rmdir(path);
}

/* Its directory and what is in it removed: the files curl wrote, and the
 * stage's. */
static void remove_tmp(const struct rs_remote *rm)
{
    static const char *const stage_dirs[] = { "stage/packs", "stage/snapshots", "stage" };
    char                    *snaps;
    DIR                     *d = NULL;
    const struct dirent     *de;
    size_t                   i;
    int                      sfd;
    int                      saved = errno;

    if (!rm->tmp)
    {
        return;
    }
    /* From the bottom up, as the stage is laid out: a snapshot's directory
     * being made, then the stage's own, then this one. */
    snaps = rs_xasprintf("%s/stage/snapshots", rm->tmp);
    sfd = open(snaps, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd >= 0)
    {
        d = fdopendir(sfd);
        if (!d)
        {
            (void)close(sfd);
        }
    }
    while (d && (de = readdir(d)) != NULL)
    {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
        {
            /* Each opened as a directory, not through a link, or not at all. */
            empty_dir_fd(openat(sfd, de->d_name,
                                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            (void)unlinkat(sfd, de->d_name, AT_REMOVEDIR);
        }
    }
    if (d)
    {
        (void)closedir(d);
    }
    free(snaps);
    for (i = 0; i < sizeof(stage_dirs) / sizeof(stage_dirs[0]); i++)
    {
        char *path = rs_xasprintf("%s/%s", rm->tmp, stage_dirs[i]);

        empty_out(path);
        free(path);
    }
    empty_out(rm->tmp);
    /* What failed before it was cleared up is what is said of it. */
    errno = saved;
}

/*
 * The child that keeps the session: it renews the lease while this process
 * holds the pipe's other end open, and when it is closed -- by
 * rs_remote_free, or by this process ending, however it ends -- ends the
 * session and removes the directory. It outlives a Ctrl-C to the process
 * group, which it ignores, so as to end the session after it.
 */
/* Renews the session every fifth of its lease until `fd` says the capture
 * is done -- its other end closed, or written to -- then ends it. */
static void renew_until_done(struct rs_remote *rm, int fd)
{
    unsigned every = rm->lease / 5 > 5 ? rm->lease / 5 : 5;
    /* Woken often, and renewing by the wall clock: a timer stops while the
     * machine sleeps, and the proxy's lease does not, so a wake renews at
     * once -- within a tick -- rather than a whole interval later. */
    unsigned tick = every < RENEW_TICK ? every : RENEW_TICK;
    time_t   last = time(NULL);
    bool     gone = false;
    bool     quiet = false;

    for (;;)
    {
        struct pollfd p = { fd, POLLIN, 0 };
        int           r = poll(&p, 1, (int)tick * 1000);
        char          c;

        if (r < 0 && errno == EINTR)
        {
            continue;
        }
        if (r == 0)
        {
            time_t now = time(NULL);

            if (!gone && (now - last >= (time_t)every || now < last))
            {
                int status = ask_session(rm, "renew");

                /* Gone -- its lease ran out while nothing could renew it --
                 * and asked no more: the run finds that out for itself
                 * (session_lost). Anything else unanswered is asked again
                 * next tick, as a network waking up after the machine does. */
                gone = status == 404;
                if (status == 204)
                {
                    last = time(NULL);
                }
            }
            continue;
        }
        if (r > 0 && read(fd, &c, 1) > 0)
        {
            /* Told to go without ending the session or clearing up: one
             * that lapsed, replaced, whose files the run still uses. */
            if (c == RENEW_QUIET)
            {
                quiet = true;
                break;
            }
            continue;
        }
        break;
    }
    if (!quiet)
    {
        rs_remote_end(rm);
        remove_tmp(rm);
    }
}

#ifdef _WIN32
/* Windows has no fork: the renewer is a thread, with a copy of the session
 * of its own, which this process does not change while it runs -- it is
 * waited for (stop_session) before the session is let go. */
struct renewing {
    struct rs_remote rm;
    int              fd;
};

static void renewer_thread(void *arg)
{
    struct renewing *r = arg;

    renew_until_done(&r->rm, r->fd);
    (void)close(r->fd);
    free(r);
}
#else
static void renewer(struct rs_remote *rm, int fd)
{
    static const int sigs[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGPIPE };
    long             max = sysconf(_SC_OPEN_MAX);
    int              k;
    size_t           i;

    for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
    {
        (void)signal(sigs[i], SIG_IGN);
    }
    /* Nothing of its parent's but the pipe: held open here, another child's
     * pipe would never see its end. */
    for (k = 3; k < (max > 0 && max < 65536 ? (int)max : 65536); k++)
    {
        if (k != fd)
        {
            (void)close(k);
        }
    }
    renew_until_done(rm, fd);
    _exit(0);
}
#endif

static void start_renewer(struct rs_remote *rm)
{
    int   p[2];
    pid_t pid;

    if (transport || pipe(p) != 0)
    {
        return;
    }
#ifdef _WIN32
    {
        struct renewing *r = rs_xcalloc(1, sizeof(*r));

        r->rm = *rm;
        r->fd = p[0];
        pid = rs_win_thread(renewer_thread, r);
        if (pid < 0)
        {
            (void)close(p[0]);
            free(r);
        }
    }
#else
    pid = fork();
    if (pid == 0)
    {
        (void)close(p[1]);
        renewer(rm, p[0]);
    }
    (void)close(p[0]);
#endif
    if (pid < 0)
    {
        (void)close(p[1]);
        return;
    }
    (void)fcntl(p[1], F_SETFD, FD_CLOEXEC);
    rm->renewer = pid;
    rm->renew_fd = p[1];
}

/* The files rs_remote_prefetch fetched, and those kept, forgotten -- and
 * removed, if they are still there. */
static void forget_fetched(struct rs_remote *rm)
{
    size_t i;

    for (i = 0; i < rm->ngot; i++)
    {
        (void)unlink(rm->got[i].path);
        free(rm->got[i].path);
        free(rm->got[i].name);
    }
    free(rm->got);
    rm->got = NULL;
    rm->ngot = 0;
    for (i = 0; i < rm->nkept; i++)
    {
        (void)unlink(rm->kept[i].path);
        free(rm->kept[i].path);
        free(rm->kept[i].name);
    }
    free(rm->kept);
    rm->kept = NULL;
    rm->nkept = 0;
    rm->kept_bytes = 0;
}

/* The child gone, having ended the session and removed the directory, or
 * the session ended here; either way, the directory is made again when it is
 * next needed. */
static void stop_session(struct rs_remote *rm)
{
    forget_fetched(rm);
    rs_store_free(rm->stage);
    rm->stage = NULL;
    if (rm->renewer > 0)
    {
        int status;

        (void)close(rm->renew_fd);
        while (waitpid(rm->renewer, &status, 0) < 0 && errno == EINTR)
        {
        }
        rm->renewer = 0;
        rm->renew_fd = -1;
        memset(rm->session, 0, sizeof(rm->session));
    } else
    {
        rs_remote_end(rm);
    }
    remove_tmp(rm);
    free(rm->tmp);
    rm->tmp = NULL;
}

/* An append session's stage: where what a capture writes is made, laid out
 * as the repository is, until it is sent. */
static bool make_stage(struct rs_remote *rm, struct rs_buf *err)
{
    static const char *const dirs[] = { "", "/packs", "/snapshots" };
    char                    *stage = rs_xasprintf("%s/stage", rm->tmp);
    size_t                   i;

    for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
    {
        char *path = rs_xasprintf("%s%s", stage, dirs[i]);

        if (mkdir(path, 0700) != 0)
        {
            rs_buf_addf(err, "%s: %s", path, strerror(errno));
            free(path);
            free(stage);
            return false;
        }
        free(path);
    }
    rm->stage = rs_store_local(stage);
    free(stage);
    return true;
}

bool rs_remote_begin(struct rs_remote *rm, enum rs_remote_kind kind, bool *busy,
                     struct rs_buf *err)
{
    struct req q[1];
    bool       ok;

    *busy = false;
    if (rm->session[0] && rm->kind == kind)
    {
        return true;
    }
    if (!ready(rm, err))
    {
        return false;
    }
    if (rm->session[0])
    {
        stop_session(rm);
        if (!ready(rm, err))
        {
            return false;
        }
    }
    req_init(rm, q, "/sessions");
    q->method = "POST";
    q->data = kind_name(kind);
    q->session = false;
    if (!run_batch(rm, q, 1, err))
    {
        req_free(q, false);
        return false;
    }
    ok = q->answered && q->ans.status == 201 && q->ans.session[0];
    if (ok)
    {
        memcpy(rm->session, q->ans.session, sizeof(rm->session));
        rm->kind = kind;
        rm->lease = q->ans.lease ? q->ans.lease : 300;
        rm->takes_signatures = q->ans.takes_signatures;
        rm->takes_rewrap = q->ans.takes_rewrap;
        rm->alive_at = now_s();
        rm->lapsed = false;
        start_renewer(rm);
        if (kind == RS_REMOTE_APPEND && !make_stage(rm, err))
        {
            req_free(q, false);
            stop_session(rm);
            return false;
        }
    } else
    {
        char *what;

        *busy = q->answered && (q->ans.status == 423 || q->ans.status == 503);
        was_busy = was_busy || *busy;
        what = rs_xasprintf("%s: %s %s session", rm->url, kind == RS_REMOTE_APPEND ? "an" : "a",
                            kind_name(kind));
        say_failed(rm, q, what, err);
        free(what);
    }
    req_free(q, false);
    if (!ok)
    {
        /* Nothing open, so nothing to keep it for: gone now, not only when
         * the store is freed, which a caller ending at once may never do. */
        remove_tmp(rm);
        free(rm->tmp);
        rm->tmp = NULL;
    }
    return ok;
}

/* A `look` session, if none is open. */
static bool session(struct rs_remote *rm, struct rs_buf *err)
{
    bool busy;

    return rm->session[0] || rs_remote_begin(rm, RS_REMOTE_LOOK, &busy, err);
}

void rs_remote_free(struct rs_remote *rm)
{
    size_t i;

    if (!rm)
    {
        return;
    }
    stop_session(rm);
    for (i = 0; i < rm->nlists; i++)
    {
        rs_remote_entries_free(rm->lists[i]->entries, rm->lists[i]->n);
        free(rm->lists[i]->dir);
        free(rm->lists[i]);
    }
    free(rm->lists);
    rs_buf_free(&rm->said);
    /* What curl last said was said of this remote, and nothing reads it
     * after: the next run's first request resets it. */
    rs_buf_free(&curl_said);
    memset(rm->token, 0, sizeof(rm->token));
    free(rm->url);
    free(rm);
}

int rs_remote_lock(struct rs_remote *rm, const char *name, bool shared, bool *busy,
                   struct rs_buf *err)
{
    *busy = false;
    if ((strcmp(name, "lock") == 0 && !shared &&
         (rm->kind == RS_REMOTE_APPEND || rm->kind == RS_REMOTE_REKEY)) ||
        (strcmp(name, "readers") == 0 && shared && rm->kind == RS_REMOTE_READ))
    {
        return rm->session[0] ? 1 : -1;
    }
    rs_buf_addf(err, "%s: what would take %s%s here is run on the storage host, not through "
                "restate-proxy", rm->url, shared ? "a shared " : "", name);
    return -1;
}

/* ------------------------------------------------------------------------- */
/* Reading                                                                   */
/* ------------------------------------------------------------------------- */

/* The listing of `dir`, fetched once; NULL with errno if it could not be. */
static const struct listing *listing_of(struct rs_remote *rm, const char *dir)
{
    struct listing *l;
    struct req      q[1];
    struct rs_buf   err;
    struct rs_buf   text;
    char           *target;
    size_t          i;

    for (i = 0; i < rm->nlists; i++)
    {
        if (strcmp(rm->lists[i]->dir, dir) == 0)
        {
            errno = ENOENT;
            return rm->lists[i]->gone ? NULL : rm->lists[i];
        }
    }
    rs_buf_init(&err);
    if (!session(rm, &err))
    {
        rs_buf_free(&err);
        errno = EIO;
        return NULL;
    }
    target = *dir ? rs_xasprintf("/list/%s/", dir) : rs_xstrdup("/list/");
    req_init(rm, q, target);
    free(target);
    if (!run_batch(rm, q, 1, &err) || !q->answered ||
        (q->ans.status != 200 && !not_there(&q->ans)))
    {
        int saved = EIO;

        if (q->answered || err.len == 0)
        {
            say_failed(rm, q, rm->url, &err);
            saved = errno;
        }
        rs_warn("%s", err.data);
        rs_buf_free(&err);
        req_free(q, false);
        errno = saved;
        return NULL;
    }
    rm->lists = rs_xreallocarray(rm->lists, rm->nlists + 1, sizeof(*rm->lists));
    l = rs_xcalloc(1, sizeof(*l));
    rm->lists[rm->nlists++] = l;
    l->dir = rs_xstrdup(dir);
    l->gone = not_there(&q->ans);
    if (!l->gone)
    {
        bool read = slurp(q->out, LIST_MAX, &text);

        if (!read || !rs_remote_parse_list(text.data, text.len, &l->entries, &l->n))
        {
            rs_warn("%s/%s: not a listing restate-proxy wrote", rm->url, dir);
            l->gone = true;
        }
        rs_buf_free(&text);
    }
    req_free(q, false);
    rs_buf_free(&err);
    errno = l->gone ? ENOENT : 0;
    return l->gone ? NULL : l;
}

int rs_remote_stat(struct rs_remote *rm, const char *name, struct rs_store_stat *out)
{
    const char           *slash = strrchr(name, '/');
    char                 *dir;
    const struct listing *l;
    size_t                i;

    if (!*name)
    {
        out->kind = RS_STORE_DIR;
        out->size = 0;
        out->mtime = 0;
        return 0;
    }
    dir = slash ? rs_xstrndup(name, (size_t)(slash - name)) : rs_xstrdup("");
    l = listing_of(rm, dir);
    free(dir);
    if (!l)
    {
        return -1;
    }
    for (i = 0; i < l->n; i++)
    {
        if (strcmp(l->entries[i].name, slash ? slash + 1 : name) == 0)
        {
            *out = l->entries[i].st;
            return 0;
        }
    }
    errno = ENOENT;
    return -1;
}

static int by_name(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

char **rs_remote_list(struct rs_remote *rm, const struct rs_store *st, const char *name,
                      rs_store_keep keep, void *ctx, size_t *n)
{
    const struct listing *l = listing_of(rm, name);
    char                **names = NULL;
    size_t                i;

    *n = 0;
    if (!l)
    {
        return NULL;
    }
    for (i = 0; i < l->n; i++)
    {
        char *out = NULL;

        if (keep(st, name, l->entries[i].name, ctx, &out))
        {
            names = rs_xreallocarray(names, *n + 1, sizeof(*names));
            names[(*n)++] = out;
        }
    }
    if (names && *n > 1)
    {
        qsort(names, *n, sizeof(*names), by_name);
    }
    errno = 0;
    return names;
}

/* Where a fetch of `name` already put it, taken from the list; NULL if none. */
static char *take_fetched(struct rs_remote *rm, const char *name)
{
    size_t i;

    for (i = 0; i < rm->ngot; i++)
    {
        if (strcmp(rm->got[i].name, name) == 0)
        {
            char *path = rm->got[i].path;

            free(rm->got[i].name);
            rm->got[i] = rm->got[--rm->ngot];
            return path;
        }
    }
    return NULL;
}

/* How much of what is fetched is kept: 512 MiB, or a quarter of what is free
 * where it is kept, if that is less; 0 for none. */
static uint64_t kept_budget = (uint64_t)512 * 1024 * 1024;

void rs_remote_set_kept_bytes(uint64_t bytes)
{
    kept_budget = bytes;
}

static uint64_t kept_room(const struct rs_remote *rm)
{
    struct statvfs sv;
    uint64_t       max = kept_budget;

    if (max > 0 && rm->tmp && statvfs(rm->tmp, &sv) == 0 && sv.f_frsize > 0 &&
        (uint64_t)sv.f_bavail / 4 < max / sv.f_frsize)
    {
        max = (uint64_t)sv.f_bavail / 4 * sv.f_frsize;
    }
    return max;
}

/* A new name in this process's directory for the kept copy of `name` from
 * `offset`, linked to it -- the caller's to remove, as a fetch's is -- or
 * NULL if none is kept. */
static char *from_kept(struct rs_remote *rm, const char *name, uint64_t offset)
{
    size_t i;

    for (i = 0; i < rm->nkept; i++)
    {
        if (rm->kept[i].offset == offset && strcmp(rm->kept[i].name, name) == 0)
        {
            char *path = rs_xasprintf("%s/%ld-%u.kept", rm->tmp, (long)getpid(), ++rm->seq);

            if (link(rm->kept[i].path, path) != 0)
            {
                free(path);
                return NULL;
            }
            rm->kept[i].used = rm->seq;
            return path;
        }
    }
    return NULL;
}

/* The file at `path`, just fetched -- `name` from `offset` on -- kept under a
 * name of its own beside it, with the oldest let go to make room. */
static void keep_copy(struct rs_remote *rm, const char *name, uint64_t offset, const char *path)
{
    struct stat st;
    uint64_t    room = kept_room(rm);
    char       *copy;

    if (room == 0 || stat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
        (uint64_t)st.st_size > room)
    {
        return;
    }
    while (rm->nkept > 0 && rm->kept_bytes + (uint64_t)st.st_size > room)
    {
        size_t old = 0;
        size_t i;

        for (i = 1; i < rm->nkept; i++)
        {
            if (rm->kept[i].used < rm->kept[old].used)
            {
                old = i;
            }
        }
        (void)unlink(rm->kept[old].path);
        free(rm->kept[old].path);
        free(rm->kept[old].name);
        rm->kept_bytes -= rm->kept[old].bytes;
        rm->kept[old] = rm->kept[--rm->nkept];
    }
    copy = rs_xasprintf("%s/%ld-%u.keep", rm->tmp, (long)getpid(), ++rm->seq);
    if (link(path, copy) != 0)
    {
        free(copy);
        return;
    }
    rm->kept = rs_xreallocarray(rm->kept, rm->nkept + 1, sizeof(*rm->kept));
    rm->kept[rm->nkept].name = rs_xstrdup(name);
    rm->kept[rm->nkept].path = copy;
    rm->kept[rm->nkept].offset = offset;
    rm->kept[rm->nkept].bytes = (uint64_t)st.st_size;
    rm->kept[rm->nkept].used = rm->seq;
    rm->kept_bytes += (uint64_t)st.st_size;
    rm->nkept++;
}

/*
 * `name` fetched -- from `first` on, to `last`, if `ranged` -- into a file of
 * its own: its path, the caller's to remove and free, and the answer's
 * status into *status (200, 206, or 416 for a range past the end). NULL, with
 * `err` and errno saying why, if it is not there or could not be fetched.
 */
static char *fetch(struct rs_remote *rm, const char *name, bool ranged, uint64_t first,
                   uint64_t last, int *status, struct rs_buf *err)
{
    struct req q[1];
    char      *target;
    char      *what;
    char      *path;

    /* What runs to the file's end can be kept, and had again; a part of it
     * that stops short is not. */
    bool to_end = !ranged || last == UINT64_MAX;

    *status = 0;
    path = to_end && rm->tmp ? from_kept(rm, name, ranged ? first : 0) : NULL;
    if (path)
    {
        *status = ranged ? 206 : 200;
        return path;
    }
    path = ranged ? NULL : take_fetched(rm, name);
    if (path)
    {
        *status = 200;
        keep_copy(rm, name, 0, path);
        return path;
    }
    if (!session(rm, err))
    {
        errno = EIO;
        return NULL;
    }
    target = rs_xasprintf("/f/%s", name);
    req_init(rm, q, target);
    free(target);
    q->ranged = ranged;
    q->first = first;
    q->last = last;
    if (run_batch(rm, q, 1, err) && q->answered &&
        (q->ans.status == 200 || q->ans.status == 206 || (ranged && q->ans.status == 416)))
    {
        *status = q->ans.status;
        path = rs_xstrdup(q->out);
        req_free(q, true);
        if (to_end && *status != 416)
        {
            keep_copy(rm, name, ranged ? first : 0, path);
        }
        return path;
    }
    what = rs_xasprintf("%s/%s", rm->url, name);
    if (q->answered || err->len == 0)
    {
        say_failed(rm, q, what, err);
    }
    free(what);
    req_free(q, false);
    return NULL;
}

/* An empty file, already removed, open for reading: what reading past a
 * file's end gives. */
static int empty_fd(struct rs_remote *rm)
{
    char *path = rs_xasprintf("%s/%ld-%u.empty", rm->tmp, (long)getpid(), ++rm->seq);
    int   fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);

    (void)unlink(path);
    free(path);
    return fd;
}

int rs_remote_open_at(struct rs_remote *rm, const char *name, uint64_t offset)
{
    struct rs_buf err;
    int           status;
    int           fd = -1;
    int           saved;
    char         *path;

    /* Part of a file whose whole is kept: read from there, where it is. */
    path = offset > 0 && rm->tmp ? from_kept(rm, name, 0) : NULL;
    if (path)
    {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        saved = errno;
        (void)unlink(path);
        free(path);
        if (fd >= 0 && lseek(fd, (off_t)offset, SEEK_SET) < 0)
        {
            saved = errno;
            (void)close(fd);
            fd = -1;
        }
        errno = saved;
        return fd;
    }
    rs_buf_init(&err);
    path = fetch(rm, name, offset > 0, offset, UINT64_MAX, &status, &err);
    saved = errno;
    if (path)
    {
        fd = status == 416 ? empty_fd(rm) : open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        saved = errno;
        (void)unlink(path);
        free(path);
    } else if (saved != ENOENT)
    {
        rs_warn("%s", err.data);
    }
    rs_buf_free(&err);
    errno = saved;
    return fd;
}

ssize_t rs_remote_peek(struct rs_remote *rm, const char *name, void *buf, size_t max)
{
    struct rs_buf err;
    struct rs_buf text;
    int           status;
    ssize_t       got = -1;
    int           saved;
    char         *path;

    if (max == 0)
    {
        return 0;
    }
    rs_buf_init(&err);
    path = fetch(rm, name, true, 0, (uint64_t)max - 1, &status, &err);
    saved = errno;
    if (path && status == 416)
    {
        got = 0;
    } else if (path)
    {
        bool ok = slurp(path, max, &text);

        saved = errno;
        if (ok)
        {
            memcpy(buf, text.data, text.len);
            got = (ssize_t)text.len;
        }
        rs_buf_free(&text);
    }
    if (path)
    {
        (void)unlink(path);
        free(path);
    }
    rs_buf_free(&err);
    errno = saved;
    return got;
}

bool rs_remote_read(struct rs_remote *rm, const char *name, size_t max, struct rs_buf *out,
                    struct rs_buf *err)
{
    int   status;
    char *path = fetch(rm, name, false, 0, UINT64_MAX, &status, err);
    bool  ok;

    if (!path)
    {
        int saved = errno;

        rs_buf_init(out);
        rs_buf_add(out, "", 0);
        errno = saved;
        return false;
    }
    ok = slurp(path, max, out);
    if (!ok)
    {
        int saved = errno;

        rs_buf_addf(err, "%s/%s: %s", rm->url, name, strerror(saved));
        errno = saved;
    }
    (void)unlink(path);
    free(path);
    return ok;
}

void rs_remote_prefetch(struct rs_remote *rm, const char *const *names, size_t n)
{
    struct rs_buf err;
    size_t        done = 0;

    rs_buf_init(&err);
    if (n == 0 || !session(rm, &err))
    {
        rs_buf_free(&err);
        return;
    }
    while (done < n)
    {
        size_t      count = n - done < BATCH_MAX ? n - done : BATCH_MAX;
        struct req *q = rs_xcalloc(count, sizeof(*q));
        bool        ran;
        size_t      i;

        for (i = 0; i < count; i++)
        {
            char *target = rs_xasprintf("/f/%s", names[done + i]);

            req_init(rm, &q[i], target);
            free(target);
        }
        ran = run_batch(rm, q, count, &err);
        for (i = 0; i < count; i++)
        {
            bool keep = ran && q[i].answered && q[i].ans.status == 200;

            if (keep)
            {
                rm->got = rs_xreallocarray(rm->got, rm->ngot + 1, sizeof(*rm->got));
                rm->got[rm->ngot].name = rs_xstrdup(names[done + i]);
                rm->got[rm->ngot].path = rs_xstrdup(q[i].out);
                rm->ngot++;
            }
            req_free(&q[i], keep);
        }
        free(q);
        done += count;
    }
    rs_buf_free(&err);
}

/* ------------------------------------------------------------------------- */
/* Writing                                                                   */
/* ------------------------------------------------------------------------- */

struct rs_store *rs_remote_stage(const struct rs_remote *rm)
{
    return rm->stage;
}

const char *rs_remote_said(const struct rs_remote *rm)
{
    return rm->said.len ? rm->said.data : NULL;
}

void rs_remote_unsay(struct rs_remote *rm)
{
    rs_buf_reset(&rm->said);
}

/* Why a write of `name` was not sent on, into rm->said; errno set to `e`. */
static void say_refused(struct rs_remote *rm, int e, const char *name, const char *why)
{
    rs_buf_reset(&rm->said);
    rs_buf_addf(&rm->said, "%s/%s: %s", rm->url, name, why);
    errno = e;
}

static bool ends_with(const char *s, const char *tail)
{
    size_t a = strlen(s);
    size_t b = strlen(tail);

    return a > b && strcmp(s + a - b, tail) == 0;
}

/* Whether `name` is one being made, not one put in place: a component of it
 * begins with '.', as everything restate writes beside its name does. */
static bool being_made(const char *name)
{
    return name[0] == '.' || strstr(name, "/.") != NULL;
}

/* `name` in the cached listing of `dir`, as a commit has just put it there,
 * so that what is asked of the repository next sees it: nothing, where `dir`
 * has not been listed, since its listing will be fetched with it in. */
static void add_entry(struct rs_remote *rm, const char *dir, const char *name,
                      enum rs_store_kind kind, uint64_t size)
{
    struct listing *l = NULL;
    size_t          i;

    for (i = 0; !l && i < rm->nlists; i++)
    {
        if (strcmp(rm->lists[i]->dir, dir) == 0)
        {
            l = rm->lists[i];
        }
    }
    if (!l)
    {
        return;
    }
    l->gone = false;
    for (i = 0; i < l->n; i++)
    {
        if (strcmp(l->entries[i].name, name) == 0)
        {
            break;
        }
    }
    if (i == l->n)
    {
        l->entries = rs_xreallocarray(l->entries, l->n + 1, sizeof(*l->entries));
        l->entries[l->n].name = rs_xstrdup(name);
        l->n++;
    }
    l->entries[i].st.kind = kind;
    l->entries[i].st.size = size;
    l->entries[i].st.mtime = (int64_t)time(NULL);
}

/* The stage's file `name` removed. */
static int unlink_staged(const struct rs_remote *rm, const char *name)
{
    char *path = rs_store_path(rm->stage, name);
    int   rc = unlink(path);

    free(path);
    return rc;
}

/* Whether `name` is one a file in the stage can have, and so one that may be
 * sent: relative, and every part of it a name -- none empty, "." or "..".
 * Whatever is uploaded is read from the stage by this name, and a name that
 * climbed out of it would send a file of this machine's that is not the
 * repository's, wherever the name came from. */
static bool sendable(const char *name)
{
    const char *p = name;

    if (!*name || *name == '/')
    {
        return false;
    }
    while (*p)
    {
        size_t len = strcspn(p, "/");

        if (len == 0 || (len == 1 && p[0] == '.') || (len == 2 && p[0] == '.' && p[1] == '.'))
        {
            return false;
        }
        p += len;
        if (*p == '/')
        {
            p++;
            if (!*p)
            {
                return false;
            }
        }
    }
    return true;
}

/* The size of `name` in the stage, or -1 if it is not there as a file, or is
 * not a name that may be sent. */
static int64_t staged_size(const struct rs_remote *rm, const char *name)
{
    struct rs_store_stat st;

    if (!sendable(name))
    {
        return -1;
    }
    return rs_store_stat(rm->stage, name, &st) == 0 && st.kind == RS_STORE_FILE
               ? (int64_t)st.size : -1;
}

/* A request to upload the stage's `from` as `name`. */
static void req_upload(struct rs_remote *rm, struct req *q, const char *from, const char *name)
{
    char *target = rs_xasprintf("/sessions/%s/files/%s", rm->session, name);

    req_init(rm, q, target);
    free(target);
    q->upload = rs_store_path(rm->stage, from);
    q->name = name;
    q->session = false;
}

/* What is fetched and kept of `name` let go of: a rekey has changed it in
 * place, which nothing else does, and reading it again reads it anew. */
static void forget_one(struct rs_remote *rm, const char *name)
{
    char  *path = take_fetched(rm, name);
    size_t i = 0;

    if (path)
    {
        (void)unlink(path);
        free(path);
    }
    while (i < rm->nkept)
    {
        if (strcmp(rm->kept[i].name, name) == 0)
        {
            (void)unlink(rm->kept[i].path);
            free(rm->kept[i].path);
            free(rm->kept[i].name);
            rm->kept_bytes -= rm->kept[i].bytes;
            rm->kept[i] = rm->kept[--rm->nkept];
        } else
        {
            i++;
        }
    }
}

int rs_remote_rekey_put(struct rs_remote *rm, const char *name, const void *header, size_t len,
                        struct rs_buf *err)
{
    struct req q[1];
    char      *target;
    char      *path;
    int        fd;
    int        status = -1;

    if (rm->kind != RS_REMOTE_REKEY || !rm->session[0] || !rm->tmp)
    {
        rs_buf_addf(err, "%s: not in a rekey session", rm->url);
        return -1;
    }
    path = rs_xasprintf("%s/%ld-%u.k", rm->tmp, (long)getpid(), rm->seq);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || !rs_write_all(fd, header, len) || close(fd) != 0)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        if (fd >= 0)
        {
            (void)close(fd);
        }
        (void)unlink(path);
        free(path);
        return -1;
    }
    target = rs_xasprintf("/sessions/%s/rekey/%s", rm->session, name);
    req_init(rm, q, target);
    free(target);
    q->upload = path;
    q->name = name;
    q->session = false;
    if (run_batch(rm, q, 1, err) && q->answered)
    {
        status = q->ans.status;
        if (status != 200 && status != 201 && status != 202)
        {
            char *what = rs_xasprintf("%s/%s", rm->url, name);

            say_failed(rm, q, what, err);
            free(what);
        }
    }
    forget_one(rm, name);
    if (rm->lapsed)
    {
        /* Not this file's failure: the run's. */
        status = -1;
    }
    (void)unlink(q->upload);
    req_free(q, false);
    return status;
}

bool rs_remote_takes_signatures(const struct rs_remote *rm)
{
    return rm->kind == RS_REMOTE_REKEY && rm->takes_signatures;
}

bool rs_remote_takes_rewrap(const struct rs_remote *rm)
{
    return rm->kind == RS_REMOTE_REKEY && rm->takes_rewrap;
}

/* A request to commit `name`. */
static void req_commit(struct rs_remote *rm, struct req *q, const char *name)
{
    char *target = rs_xasprintf("/sessions/%s/commit/%s", rm->session, name);

    req_init(rm, q, target);
    free(target);
    q->method = "POST";
    q->name = name;
    q->session = false;
}

/*
 * The uploads q[0..n-2] and then the commit q[n-1], in one curl: the
 * commit's status -- 200 or 201, or 409 for a name taken, where `taken_ok` --
 * or -1, with rm->said saying what failed first and errno set. Every request
 * is freed.
 */
static int send_batch(struct rs_remote *rm, struct req *q, size_t n, bool taken_ok)
{
    struct rs_buf err;
    int           status = -1;
    size_t        i;

    rs_buf_init(&err);
    rs_buf_reset(&rm->said);
    if (!run_batch_again(rm, q, n, true, &err))
    {
        errno = EIO;
    } else
    {
        for (i = 0; i + 1 < n && q[i].answered && q[i].ans.status == 201; i++)
        {
        }
        if (i + 1 == n && q[i].answered &&
            (q[i].ans.status == 200 || q[i].ans.status == 201 ||
             (taken_ok && q[i].ans.status == 409 &&
              strcmp(q[i].ans.reason, "name-taken") == 0)))
        {
            status = q[i].ans.status;
        } else
        {
            char *what = rs_xasprintf("%s/%s", rm->url, q[i].name);

            say_failed(rm, &q[i], what, &err);
            free(what);
            /* A snapshot's second signature, which a proxy before 5.4 has no
             * route for: say what to do, not only that it was not found. */
            if (q[i].answered && q[i].ans.status == 404 && ends_with(q[i].name, "/index.sig.pq"))
            {
                rs_buf_addstr(&err, "; that is the snapshot's post-quantum signature, which a "
                                    "restate-proxy before 5.4 does not take: upgrade the proxy "
                                    "(restate-proxy --features says dual_signatures), or sign "
                                    "with one key");
            }
            if (q[i].answered && (q[i].ans.status == 423 || q[i].ans.status == 503))
            {
                was_busy = true;
            }
        }
    }
    if (status < 0)
    {
        int saved = errno;

        rs_buf_addstr(&rm->said, err.data ? err.data : "");
        errno = saved;
    }
    for (i = 0; i < n; i++)
    {
        req_free(&q[i], false);
    }
    rs_buf_free(&err);
    return status;
}

/* Pack `stem`, its .idx just put in place in the stage: its files sent, then
 * committed, and taken out of the stage. */
static int send_pack(struct rs_remote *rm, const char *stem)
{
    static const char *const ext[] = { "tar.gz", "sum", "seek", "idx" };
    char                    *names[4];
    int64_t                  sizes[4];
    struct req               q[5];
    char                    *pack = rs_xasprintf("packs/%s", stem);
    size_t                   n = 0;
    size_t                   i;
    int                      status;

    for (i = 0; i < 4; i++)
    {
        names[i] = rs_xasprintf("packs/%s.%s", stem, ext[i]);
        sizes[i] = staged_size(rm, names[i]);
    }
    for (i = 0; i < 4; i++)
    {
        if (sizes[i] < 0 && i != 2)
        {
            say_refused(rm, ENOENT, names[i], "not made here, so not sent");
            break;
        }
    }
    status = i < 4 ? -1 : 0;
    for (i = 0; status == 0 && i < 4; i++)
    {
        if (sizes[i] >= 0)
        {
            req_upload(rm, &q[n++], names[i], names[i]);
        }
    }
    if (status == 0)
    {
        req_commit(rm, &q[n++], pack);
        status = send_batch(rm, q, n, false);
    }
    for (i = 0; i < 4; i++)
    {
        if (status > 0 && sizes[i] >= 0)
        {
            add_entry(rm, "packs", names[i] + 6, RS_STORE_FILE, (uint64_t)sizes[i]);
            (void)unlink_staged(rm, names[i]);
        }
        free(names[i]);
    }
    free(pack);
    return status > 0 ? 0 : -1;
}

/* The files a snapshot's directory has, in the order they are sent. */
static const char *const snapshot_files[] = { "index.json.gz", "index.sig", "kit", "info",
                                              "packs", "index.sig.pq" };
#define NSNAPSHOT_FILES (sizeof(snapshot_files) / sizeof(snapshot_files[0]))

/* The stage's directory `dir`, and the files a snapshot's has in it, gone. */
static void unstage_snapshot(const struct rs_remote *rm, const char *dir)
{
    size_t i;

    for (i = 0; i < NSNAPSHOT_FILES; i++)
    {
        char *file = rs_xasprintf("%s/%s", dir, snapshot_files[i]);

        (void)unlink_staged(rm, file);
        free(file);
    }
    {
        char *path = rs_store_path(rm->stage, dir);

        (void)rmdir(path);
        free(path);
    }
}

/* Snapshot `name`, its directory just put in place in the stage: its files
 * sent, then committed. A name another snapshot has is EEXIST -- and noted
 * as taken, so that the next one tried is another. Either way, its directory
 * is taken out of the stage, which nothing else would now. */
static int send_snapshot(struct rs_remote *rm, const char *name)
{
    char       *dir = rs_xasprintf("snapshots/%s", name);
    char       *files[NSNAPSHOT_FILES];
    struct req  q[NSNAPSHOT_FILES + 1];
    size_t      n = 0;
    size_t      i;
    int         status;

    for (i = 0; i < NSNAPSHOT_FILES; i++)
    {
        files[i] = rs_xasprintf("%s/%s", dir, snapshot_files[i]);
        if (staged_size(rm, files[i]) >= 0)
        {
            req_upload(rm, &q[n++], files[i], files[i]);
        }
    }
    req_commit(rm, &q[n++], dir);
    status = send_batch(rm, q, n, true);
    if (status == 200 || status == 201 || status == 409)
    {
        add_entry(rm, "snapshots", name, RS_STORE_DIR, 0);
    }
    if (status == 409)
    {
        say_refused(rm, EEXIST, dir, "another snapshot has that name");
    }
    {
        int saved = errno;

        unstage_snapshot(rm, dir);
        errno = saved;
    }
    for (i = 0; i < NSNAPSHOT_FILES; i++)
    {
        free(files[i]);
    }
    free(dir);
    return status == 200 || status == 201 ? 0 : -1;
}

static bool is_chunk_key(const char *name)
{
    return strcmp(name, "chunk-key") == 0 ||
           (strncmp(name, "chunk-key.", 10) == 0 && name[10] && !strchr(name, '/'));
}

/* The stage's `from` sent as the chunk key `to`, and committed: 1 if it was
 * put there, 0 if something was there already, which is kept; -1 if it could
 * not be. */
static int send_key(struct rs_remote *rm, const char *from, const char *to)
{
    struct req q[2];
    int64_t    size = staged_size(rm, from);
    int        status;

    if (size < 0)
    {
        say_refused(rm, ENOENT, from, "not made here, so not sent");
        return -1;
    }
    req_upload(rm, &q[0], from, to);
    req_commit(rm, &q[1], to);
    status = send_batch(rm, q, 2, false);
    if (status > 0)
    {
        add_entry(rm, "", to, RS_STORE_FILE, (uint64_t)size);
    }
    return status == 201 ? 1 : status == 200 ? 0 : -1;
}

int rs_remote_placed(struct rs_remote *rm, const char *name)
{
    rs_buf_reset(&rm->said);
    if (!rm->stage)
    {
        say_refused(rm, EROFS, name, "written only in an append session");
        return -1;
    }
    if (being_made(name))
    {
        return 0;
    }
    if (strncmp(name, "packs/", 6) == 0 && !strchr(name + 6, '/'))
    {
        if (ends_with(name, ".idx"))
        {
            char *stem = rs_xstrndup(name + 6, strlen(name + 6) - 4);
            int   rc = send_pack(rm, stem);

            free(stem);
            return rc;
        }
        if (ends_with(name, ".tar.gz") || ends_with(name, ".sum") || ends_with(name, ".seek"))
        {
            /* Sent with its .idx, which is what makes it count. */
            return 0;
        }
    }
    if (strncmp(name, "snapshots/", 10) == 0 && name[10] && !strchr(name + 10, '/'))
    {
        return send_snapshot(rm, name + 10);
    }
    if (is_chunk_key(name))
    {
        int rc = send_key(rm, name, name);

        (void)unlink_staged(rm, name);
        return rc < 0 ? -1 : 0;
    }
    say_refused(rm, EROFS, name, "not something restate puts in a repository through "
                "restate-proxy");
    return -1;
}

int rs_remote_place_new(struct rs_remote *rm, const char *from, const char *to)
{
    rs_buf_reset(&rm->said);
    if (!rm->stage || !is_chunk_key(to))
    {
        say_refused(rm, EROFS, to, "not something restate puts in a repository through "
                    "restate-proxy");
        return -1;
    }
    return send_key(rm, from, to);
}
