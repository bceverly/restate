/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * src/https.c, restate's own HTTPS client, against a server of the test's
 * own on 127.0.0.1: an HTTP/1.1 server made of restate-proxy's TLS
 * (proxy/tlsconn.c), in a process of its own, which answers each path as
 * the test needs -- and which, asked CONNECT in the clear first, is the
 * HTTP proxy whose tunnel leads to itself.
 */
#include "test.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "https.h"
#include "json.h"
#include "tlsconn.h"
#include "util.h"

/* ------------------------------------------------------------------------- */
/* The server                                                                */
/* ------------------------------------------------------------------------- */

struct reader {
    struct rs_tls *t;
    char           buf[65536];
    size_t         have;
};

/* A request's head, through its blank line, into `head`: false at the end. */
static bool read_head(struct reader *r, char *head, size_t size)
{
    for (;;)
    {
        char  *end = NULL;
        long   n;
        size_t i;

        for (i = 0; i + 3 < r->have; i++)
        {
            if (memcmp(r->buf + i, "\r\n\r\n", 4) == 0)
            {
                end = r->buf + i + 4;
                break;
            }
        }
        if (end)
        {
            size_t len = (size_t)(end - r->buf);

            if (len >= size)
            {
                return false;
            }
            memcpy(head, r->buf, len);
            head[len] = '\0';
            memmove(r->buf, end, r->have - len);
            r->have -= len;
            return true;
        }
        if (r->have == sizeof(r->buf))
        {
            return false;
        }
        n = rs_tls_read(r->t, r->buf + r->have, sizeof(r->buf) - r->have);
        if (n <= 0)
        {
            return false;
        }
        r->have += (size_t)n;
    }
}

/* `len` bytes of a body, thrown away but counted: how many came. */
static size_t read_body(struct reader *r, size_t len, char *keep, size_t ksize)
{
    size_t got = 0;

    while (got < len)
    {
        size_t take;

        if (r->have == 0)
        {
            long n = rs_tls_read(r->t, r->buf, sizeof(r->buf));

            if (n <= 0)
            {
                break;
            }
            r->have = (size_t)n;
        }
        take = r->have < len - got ? r->have : len - got;
        if (keep && got < ksize - 1)
        {
            size_t k = take < ksize - 1 - got ? take : ksize - 1 - got;

            memcpy(keep + got, r->buf, k);
            keep[got + k] = '\0';
        }
        memmove(r->buf, r->buf + take, r->have - take);
        r->have -= take;
        got += take;
    }
    return got;
}

/* A header's value in `head`, into `out`: "" if it has none. */
static void header(const char *head, const char *name, char *out, size_t size)
{
    const char *p = head;
    size_t      n = strlen(name);

    out[0] = '\0';
    while ((p = strstr(p, "\r\n")) != NULL)
    {
        p += 2;
        if (strncasecmp(p, name, n) == 0 && p[n] == ':')
        {
            const char *v = p + n + 1;
            size_t      len = strcspn(v, "\r");

            while (*v == ' ')
            {
                v++;
                len--;
            }
            (void)snprintf(out, size, "%.*s", (int)len, v);
            return;
        }
    }
}

static bool answer(struct rs_tls *t, int status, const char *extra, const char *body)
{
    char *a = rs_xasprintf("HTTP/1.1 %d X\r\nContent-Length: %zu\r\n%s\r\n%s", status,
                           strlen(body), extra, body);
    bool  ok = rs_tls_write(t, a, strlen(a));

    free(a);
    return ok;
}

/* One connection's requests answered: false if it asked the server to end. */
static bool serve_one(struct rs_tls *t, unsigned conn)
{
    struct reader *r = rs_xcalloc(1, sizeof(*r));
    char           head[8192];
    bool           go_on = true;

    r->t = t;
    while (read_head(r, head, sizeof(head)))
    {
        char   method[16] = "";
        char   path[256] = "";
        char   v[512];
        size_t len;

        (void)sscanf(head, "%15s %255s", method, path);
        header(head, "Content-Length", v, sizeof(v));
        len = (size_t)strtoul(v, NULL, 10);
        if (strcmp(path, "/hello") == 0)
        {
            (void)answer(t, 200, "", "hello");
        } else if (strcmp(path, "/conn") == 0)
        {
            char body[16];

            (void)snprintf(body, sizeof(body), "%u", conn);
            (void)answer(t, 200, "", body);
        } else if (strcmp(path, "/group") == 0)
        {
            (void)answer(t, 200, "", rs_tls_group(t));
        } else if (strcmp(path, "/echo") == 0)
        {
            char  data[256] = "";
            char  auth[256];
            char  type[128];
            char *body;

            (void)read_body(r, len, data, sizeof(data));
            header(head, "Authorization", auth, sizeof(auth));
            header(head, "Content-Type", type, sizeof(type));
            body = rs_xasprintf("%s|%s|%s|%s", method, data, auth, type);
            (void)answer(t, 200, "", body);
            free(body);
        } else if (strcmp(path, "/up") == 0)
        {
            char body[32];

            header(head, "Expect", v, sizeof(v));
            if (strcmp(v, "100-continue") == 0)
            {
                (void)rs_tls_write(t, "HTTP/1.1 100 Continue\r\n\r\n", 25);
            }
            (void)snprintf(body, sizeof(body), "%zu", read_body(r, len, NULL, 0));
            (void)answer(t, 201, "", body);
        } else if (strcmp(path, "/refuse") == 0)
        {
            (void)answer(t, 403, "Connection: close\r\n", "no");
            break;
        } else if (strcmp(path, "/slow") == 0)
        {
            /* An answer a while coming: the client's wait for it is
             * interrupted by a signal meanwhile. */
            (void)sleep(2);
            (void)answer(t, 200, "", "late");
        } else if (strcmp(path, "/range") == 0)
        {
            header(head, "Range", v, sizeof(v));
            (void)answer(t, 206, "", v);
        } else if (strcmp(path, "/close") == 0)
        {
            (void)answer(t, 200, "Connection: close\r\n", "bye");
            break;
        } else if (strcmp(path, "/short") == 0)
        {
            (void)rs_tls_write(t, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", 41);
            break;
        } else if (strcmp(path, "/empty") == 0)
        {
            break;
        } else if (strcmp(path, "/nolen") == 0)
        {
            static const char a[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nto the end";

            (void)rs_tls_write(t, a, sizeof(a) - 1);
            break;
        } else if (strcmp(path, "/nobody") == 0)
        {
            (void)rs_tls_write(t, "HTTP/1.1 204 No Content\r\n\r\n", 27);
        } else if (strcmp(path, "/chunked") == 0)
        {
            static const char a[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                                    "3\r\nabc\r\n0\r\n\r\n";

            (void)rs_tls_write(t, a, sizeof(a) - 1);
        } else if (strcmp(path, "/quit") == 0)
        {
            (void)answer(t, 200, "Connection: close\r\n", "");
            go_on = false;
            break;
        } else
        {
            (void)read_body(r, len, NULL, 0);
            (void)answer(t, 404, "", "not here");
        }
    }
    free(r);
    return go_on;
}

/* A CONNECT in the clear, as an HTTP proxy is asked for a tunnel, answered:
 * 200 and the tunnel's TLS on this same socket, or 403 to one for port 1.
 * False if the connection is to end. */
static bool tunnel(int fd)
{
    char   head[2048];
    size_t got = 0;
    char   peek[8];

    if (recv(fd, peek, sizeof(peek), MSG_PEEK) != (ssize_t)sizeof(peek) ||
        memcmp(peek, "CONNECT ", 8) != 0)
    {
        return true;
    }
    while (got + 1 < sizeof(head) && read(fd, head + got, 1) == 1)
    {
        got++;
        if (got >= 4 && memcmp(head + got - 4, "\r\n\r\n", 4) == 0)
        {
            break;
        }
    }
    head[got] = '\0';
    if (strstr(head, ":1 HTTP/1.1"))
    {
        (void)!write(fd, "HTTP/1.1 403 Forbidden\r\n\r\n", 26);
        return false;
    }
    if (!strstr(head, "Proxy-Authorization: Basic dXNlcjpzZWNyZXQ="))
    {
        (void)!write(fd, "HTTP/1.1 407 Who\r\n\r\n", 20);
        return false;
    }
    return write(fd, "HTTP/1.1 200 Connection established\r\n\r\n", 39) == 39;
}

/*
 * Listening on 127.0.0.1 and, where there is one, ::1, on one port:
 * "localhost" is either, and ::1 first on some systems (NetBSD), where a port
 * free on 127.0.0.1 can be another program's on ::1 -- which would answer
 * the client. A port taken on ::1 is given up for another. lfd[1] is -1
 * without IPv6. False if not even 127.0.0.1 could be had.
 */
static bool listen_both(int lfd[2], unsigned *port)
{
    int tries;

    for (tries = 0; tries < 100; tries++)
    {
        struct sockaddr_in  sa;
        struct sockaddr_in6 sa6;
        socklen_t           len = sizeof(sa);
        int                 e;

        lfd[0] = socket(AF_INET, SOCK_STREAM, 0);
        lfd[1] = -1;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (lfd[0] < 0 || bind(lfd[0], (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
            listen(lfd[0], 8) != 0 || getsockname(lfd[0], (struct sockaddr *)&sa, &len) != 0)
        {
            if (lfd[0] >= 0)
            {
                (void)close(lfd[0]);
            }
            return false;
        }
        *port = ntohs(sa.sin_port);
        lfd[1] = socket(AF_INET6, SOCK_STREAM, 0);
        if (lfd[1] < 0)
        {
            return true;
        }
        memset(&sa6, 0, sizeof(sa6));
        sa6.sin6_family = AF_INET6;
        sa6.sin6_addr = in6addr_loopback;
        sa6.sin6_port = sa.sin_port;
        if (bind(lfd[1], (struct sockaddr *)&sa6, sizeof(sa6)) == 0 && listen(lfd[1], 8) == 0)
        {
            return true;
        }
        e = errno;
        (void)close(lfd[1]);
        lfd[1] = -1;
        if (e != EADDRINUSE)
        {
            return true; /* no ::1 here: 127.0.0.1 alone */
        }
        (void)close(lfd[0]);
    }
    return false;
}

/*
 * The server, as `unittests --https-serve FD CERT KEY HOW`: listening on
 * localhost (listen_both), its port written to FD, and each connection served in turn
 * until one asks /quit. HOW is "plain" or "pq", which requires a
 * post-quantum key exchange. 0 if it ended as asked.
 */
int test_https_serve(char **args)
{
    struct rs_tls_config *cfg;
    struct rs_buf         err;
    int                   report = atoi(args[0]);
    int                   lfd[2] = {-1, -1};
    unsigned              lport = 0;
    unsigned              conn = 0;
    bool                  go_on = true;
    char                  port[16];

    (void)signal(SIGPIPE, SIG_IGN);
    rs_buf_init(&err);
    cfg = rs_tls_server_config(args[1], args[2], &err);
    if (cfg && strcmp(args[3], "pq") == 0 && !rs_tls_require_post_quantum(cfg, &err))
    {
        rs_tls_config_free(cfg);
        cfg = NULL;
    }
    if (!cfg || !listen_both(lfd, &lport))
    {
        rs_buf_free(&err);
        rs_tls_config_free(cfg);
        return 1;
    }
    (void)snprintf(port, sizeof(port), "%u\n", lport);
    (void)!write(report, port, strlen(port));
    (void)close(report);
    while (go_on)
    {
        struct pollfd  p[2];
        nfds_t         np = lfd[1] >= 0 ? 2 : 1;
        int            fd = -1;
        struct rs_tls *t;

        p[0].fd = lfd[0];
        p[1].fd = lfd[1];
        p[0].events = p[1].events = POLLIN;
        p[0].revents = p[1].revents = 0;
        if (poll(p, np, -1) > 0)
        {
            fd = accept((p[0].revents & POLLIN) ? lfd[0] : lfd[1], NULL, NULL);
        }
        if (fd < 0)
        {
            continue;
        }
        conn++;
        t = tunnel(fd) ? rs_tls_accept(cfg, fd, &err) : NULL;
        rs_buf_reset(&err);
        if (t)
        {
            go_on = serve_one(t, conn);
            rs_tls_close(t);
        }
        (void)close(fd);
    }
    (void)close(lfd[0]);
    if (lfd[1] >= 0)
    {
        (void)close(lfd[1]);
    }
    rs_buf_free(&err);
    rs_tls_config_free(cfg);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* The client's tests                                                        */
/* ------------------------------------------------------------------------- */

/* The whole of the file `path`, or NULL. */
static char *read_file(const char *path)
{
    struct rs_buf b;
    char          chunk[4096];
    ssize_t       n;
    int           fd = open(path, O_RDONLY);

    if (fd < 0)
    {
        return NULL;
    }
    rs_buf_init(&b);
    rs_buf_add(&b, "", 0);
    while ((n = read(fd, chunk, sizeof(chunk))) > 0)
    {
        rs_buf_add(&b, chunk, (size_t)n);
    }
    (void)close(fd);
    return b.data;
}

/* `len` bytes as DIR/NAME. */
static void write_n(const char *dir, const char *name, const char *data, size_t len,
                    unsigned mode)
{
    char *path = rs_xasprintf("%s/%s", dir, name);
    int   fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)mode);

    if (fd >= 0)
    {
        (void)!write(fd, data, len);
        (void)close(fd);
    }
    free(path);
}

/* The process `pid` waited for: its exit status, or -1. */
static int reap(pid_t pid)
{
    int status;

    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
    {
        return -1;
    }
    return WEXITSTATUS(status);
}

/* The server started, as test_https_serve in a process of its own: its
 * port, or 0. */
static unsigned start(const char *crt, const char *key, const char *how, pid_t *pid)
{
    int  p[2];
    char got[16] = "";

    if (pipe(p) != 0)
    {
        return 0;
    }
    (void)fflush(NULL);
    *pid = fork();
    if (*pid == 0)
    {
        char  number[16];
        char *args[] = {(char *)rs_test_argv0, "--https-serve", number, (char *)crt,
                        (char *)key, (char *)how, NULL};

        (void)close(p[0]);
        (void)snprintf(number, sizeof number, "%d", p[1]);
        execv(rs_test_argv0, args);
        _exit(127);
    }
    (void)close(p[1]);
    (void)!read(p[0], got, sizeof(got) - 1);
    (void)close(p[0]);
    return (unsigned)strtoul(got, NULL, 10);
}

struct run {
    struct rs_https_options o;
    struct rs_buf           said;
    int                     first;
    char                   *dir;
    unsigned                port;
};

/* One GET of `path` from host `host`: curl's status; its head and body in
 * DIR/h and DIR/o. */
static int get(struct run *r, const char *host, const char *path)
{
    struct rs_https_request q;
    char                   *url = rs_xasprintf("https://%s:%u%s", host, r->port, path);
    char                   *h = rs_xasprintf("%s/h", r->dir);
    char                   *o = rs_xasprintf("%s/o", r->dir);
    int                     code;

    (void)unlink(h);
    (void)unlink(o);
    memset(&q, 0, sizeof(q));
    q.url = url;
    q.header_file = h;
    q.output_file = o;
    r->first = 0;
    rs_buf_reset(&r->said);
    code = rs_https_run(&q, 1, &r->o, &r->first, &r->said);
    free(url);
    free(h);
    free(o);
    return code;
}

/* A signal's handler that does nothing: a system call it interrupts fails,
 * EINTR, as it is not restarted. */
static void interrupt(int sig)
{
    (void)sig;
}

static char *body(const struct run *r, const char *name)
{
    char  *path = rs_xasprintf("%s/%s", r->dir, name);
    char  *text = read_file(path);

    free(path);
    return text ? text : rs_xstrdup("(none)");
}

/* The pin of `crt`'s public key: base64 of the SHA-256 of its SPKI. */
static char *pin_of(const char *crt)
{
    FILE          *f = fopen(crt, "r");
    X509          *x = f ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
    unsigned char *der = NULL;
    unsigned char  md[EVP_MAX_MD_SIZE];
    unsigned int   mdlen = 0;
    int            len = x ? i2d_X509_PUBKEY(X509_get_X509_PUBKEY(x), &der) : -1;
    struct rs_buf  b;
    char          *pin;

    if (f)
    {
        (void)fclose(f);
    }
    X509_free(x);
    rs_buf_init(&b);
    if (len > 0 && EVP_Digest(der, (size_t)len, md, &mdlen, EVP_sha256(), NULL))
    {
        rs_base64_encode(&b, md, mdlen);
    }
    OPENSSL_free(der);
    pin = rs_xstrdup(b.data ? b.data : "");
    rs_buf_free(&b);
    return pin;
}

static void against(const char *dir, const char *crt, const char *key, const char *other)
{
    struct run r;
    pid_t      pid = -1;
    char      *text;

    memset(&r, 0, sizeof(r));
    rs_buf_init(&r.said);
    r.dir = rs_xstrdup(dir);
    r.o.ca_file = crt;
    /* Generous: none of these tests is of a timeout, and a VM just started
     * (CI's) can be slow to its first handshake. */
    r.o.connect_timeout = 120;
    r.o.io_timeout = 120;
    r.port = start(crt, key, "plain", &pid);
    CHECK(r.port > 0);
    if (r.port == 0)
    {
        goto out;
    }

    TEST_CASE("https: a GET, its head and body each in its file");
    CHECK_INT(get(&r, "localhost", "/hello"), 0);
    /* What the client said, if anything: the reason when it fails. */
    CHECK_STR(r.said.data ? r.said.data : "", "");
    CHECK_INT(r.first, 0);
    text = body(&r, "o");
    CHECK_STR(text, "hello");
    free(text);
    text = body(&r, "h");
    CHECK(rs_starts_with(text, "HTTP/1.1 200 X\r\n"));
    free(text);

    TEST_CASE("https: the key exchange is the hybrid post-quantum one");
    CHECK_STR(rs_https_last_group(), "X25519MLKEM768");
    CHECK_INT(get(&r, "localhost", "/group"), 0);
    text = body(&r, "o");
    CHECK_STR(text, "X25519MLKEM768");
    free(text);

    TEST_CASE("https: a batch over one connection, a POST, an upload, a range");
    {
        struct rs_https_request q[6];
        const char *const       auth[] = { "Authorization: Bearer rsp_x" };
        char                   *urls[6];
        char                   *hs[6];
        char                   *os[6];
        char                   *up = rs_xasprintf("%s/up", dir);
        char                   *big = rs_xmalloc(300000);
        size_t                  i;
        static const char *const paths[] = { "/conn", "/echo", "/up", "/range", "/conn",
                                             "/nobody" };

        memset(big, 'x', 300000);
        write_n(dir, "up", big, 300000, 0600);
        free(big);
        memset(q, 0, sizeof(q));
        for (i = 0; i < 6; i++)
        {
            urls[i] = rs_xasprintf("https://localhost:%u%s", r.port, paths[i]);
            hs[i] = rs_xasprintf("%s/h%zu", dir, i);
            os[i] = rs_xasprintf("%s/o%zu", dir, i);
            q[i].url = urls[i];
            q[i].header_file = hs[i];
            q[i].output_file = os[i];
        }
        q[1].method = "POST";
        q[1].data = "look";
        q[1].headers = auth;
        q[1].nheaders = 1;
        q[2].upload = up;
        q[3].ranged = true;
        q[3].first = 5;
        q[3].last = UINT64_MAX;
        r.first = 0;
        CHECK_INT(rs_https_run(q, 6, &r.o, &r.first, &r.said), 0);
        CHECK_INT(r.first, 0);
        {
            char *c0 = body(&r, "o0");
            char *c4 = body(&r, "o4");

            CHECK_STR(c0, c4);
            free(c0);
            free(c4);
        }
        text = body(&r, "o1");
        CHECK_STR(text, "POST|look|Bearer rsp_x|application/x-www-form-urlencoded");
        free(text);
        text = body(&r, "o2");
        CHECK_STR(text, "300000");
        free(text);
        text = body(&r, "h2");
        CHECK(rs_starts_with(text, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201"));
        free(text);
        text = body(&r, "o3");
        CHECK_STR(text, "bytes=5-");
        free(text);
        text = body(&r, "h5");
        CHECK(rs_starts_with(text, "HTTP/1.1 204"));
        free(text);

        TEST_CASE("https: an upload refused before it is sent, and what follows it");
        free(urls[2]);
        urls[2] = rs_xasprintf("https://localhost:%u/refuse", r.port);
        q[2].url = urls[2];
        q[3].last = 9;
        r.first = 0;
        CHECK_INT(rs_https_run(q + 2, 2, &r.o, &r.first, &r.said), 0);
        text = body(&r, "h2");
        CHECK(rs_starts_with(text, "HTTP/1.1 403"));
        free(text);
        text = body(&r, "o3");
        CHECK_STR(text, "bytes=5-9");
        free(text);

        TEST_CASE("https: a file to upload that is not there");
        q[2].upload = "/nonexistent/up";
        r.first = 0;
        CHECK_INT(rs_https_run(q + 2, 1, &r.o, &r.first, &r.said), RS_HTTPS_READ_FAILED);
        CHECK_CONTAINS(r.said.data, "/nonexistent/up");
        for (i = 0; i < 6; i++)
        {
            free(urls[i]);
            free(hs[i]);
            free(os[i]);
        }
        free(up);
    }

    TEST_CASE("https: a wait for an answer interrupted by a signal, as by a stop and continue");
    {
        struct sigaction sa;
        struct sigaction was;

        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = interrupt;
        (void)sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        (void)sigaction(SIGALRM, &sa, &was);
        (void)alarm(1);
        /* Waited for still, not taken for a timeout (before 5.5, a run
         * stopped and continued failed so, at once). */
        CHECK_INT(get(&r, "localhost", "/slow"), 0);
        (void)alarm(0);
        (void)sigaction(SIGALRM, &was, NULL);
        text = body(&r, "o");
        CHECK_STR(text, "late");
        free(text);
    }

    TEST_CASE("https: an answer that ends short, none at all, or with no length");
    CHECK_INT(get(&r, "localhost", "/short"), RS_HTTPS_PARTIAL);
    CHECK_INT(r.first, RS_HTTPS_PARTIAL);
    CHECK_CONTAINS(r.said.data, "ended short");
    CHECK_INT(get(&r, "localhost", "/empty"), RS_HTTPS_NOTHING);
    CHECK_CONTAINS(r.said.data, "empty reply");
    CHECK_INT(get(&r, "localhost", "/nolen"), 0);
    text = body(&r, "o");
    CHECK_STR(text, "to the end");
    free(text);
    CHECK_INT(get(&r, "localhost", "/close"), 0);
    CHECK_INT(get(&r, "localhost", "/chunked"), RS_HTTPS_RECV_FAILED);

    TEST_CASE("https: a certificate for another name, or that no CA trusted signed");
    CHECK_INT(get(&r, "127.0.0.1", "/hello"), RS_HTTPS_CERTIFICATE);
    CHECK_CONTAINS(r.said.data, "is not trusted");
    r.o.ca_file = other;
    CHECK_INT(get(&r, "localhost", "/hello"), RS_HTTPS_CERTIFICATE);
    r.o.ca_file = "/nonexistent/ca.pem";
    CHECK_INT(get(&r, "localhost", "/hello"), RS_HTTPS_CA_FILE);
    CHECK_CONTAINS(r.said.data, "/nonexistent/ca.pem");
    r.o.ca_file = crt;

    TEST_CASE("https: a pinned public key, and one that is not the server's");
    {
        char             *pin = pin_of(crt);
        char             *wrong = pin_of(other);
        const char *const good[] = { wrong, pin };
        const char *const bad[] = { wrong };

        r.o.pins = good;
        r.o.npins = 2;
        CHECK_INT(get(&r, "localhost", "/hello"), 0);
        r.o.pins = bad;
        r.o.npins = 1;
        CHECK_INT(get(&r, "localhost", "/hello"), RS_HTTPS_PINNED);
        CHECK_CONTAINS(r.said.data, "not one pinned");
        r.o.pins = NULL;
        r.o.npins = 0;
        free(pin);
        free(wrong);
    }

    TEST_CASE("https: through an HTTP proxy's tunnel, and one refused");
    {
        char *proxy = rs_xasprintf("http://user:secret@127.0.0.1:%u", r.port);
        char *bare = rs_xasprintf("127.0.0.1:%u", r.port);

        (void)setenv("https_proxy", proxy, 1);
        (void)unsetenv("no_proxy");
        (void)unsetenv("NO_PROXY");
        CHECK_INT(get(&r, "localhost", "/hello"), 0);
        text = body(&r, "o");
        CHECK_STR(text, "hello");
        free(text);
        (void)setenv("https_proxy", bare, 1);
        CHECK_INT(get(&r, "localhost", "/hello"), RS_HTTPS_RECV_FAILED);
        CHECK_CONTAINS(r.said.data, "response 407");
        (void)setenv("no_proxy", "localhost", 1);
        CHECK_INT(get(&r, "localhost", "/hello"), 0);
        (void)unsetenv("no_proxy");
        (void)setenv("https_proxy", "socks5://127.0.0.1:1", 1);
        CHECK_INT(get(&r, "localhost", "/hello"), RS_HTTPS_NO_PROXY_HOST);
        (void)unsetenv("https_proxy");
        free(proxy);
        free(bare);
    }

    TEST_CASE("https: a URL that is not one, a name that is not there, a port shut");
    CHECK_INT(get(&r, "local host", "/hello"), RS_HTTPS_BAD_URL);
    CHECK_INT(get(&r, "restate-test.invalid", "/hello"), RS_HTTPS_NO_HOST);
    CHECK_CONTAINS(r.said.data, "could not resolve host restate-test.invalid");
    {
        unsigned was = r.port;

        r.port = 1;
        CHECK_INT(get(&r, "127.0.0.1", "/hello"), RS_HTTPS_NO_CONNECT);
        CHECK_CONTAINS(r.said.data, "could not connect to 127.0.0.1 port 1");
        r.port = was;
    }

    (void)get(&r, "localhost", "/quit");
    CHECK_INT(reap(pid), 0);
    pid = -1;

    TEST_CASE("https: a server that requires a post-quantum key exchange");
    r.port = start(crt, key, "pq", &pid);
    CHECK(r.port > 0);
    if (r.port > 0)
    {
        CHECK_INT(get(&r, "localhost", "/group"), 0);
        text = body(&r, "o");
        CHECK_STR(text, "X25519MLKEM768");
        free(text);
        (void)get(&r, "localhost", "/quit");
        CHECK_INT(reap(pid), 0);
        pid = -1;
    }

out:
    if (pid > 0)
    {
        (void)kill(pid, SIGTERM);
        (void)reap(pid);
    }
    rs_buf_free(&r.said);
    free(r.dir);
}

void test_https(void)
{
    char *dir = rs_test_tmpdir();
    char *crt = rs_xasprintf("%s/server.crt", dir);
    char *key = rs_xasprintf("%s/server.key", dir);
    char *other = rs_xasprintf("%s/other.crt", dir);
    void (*was)(int) = signal(SIGPIPE, SIG_IGN);

    if (!rs_test_argv0)
    {
        (void)printf("  - https: this program cannot be found to run again; not run\n");
    } else if (rs_test_make_cert(dir, "server", "localhost") &&
               rs_test_make_cert(dir, "other", "localhost"))
    {
        against(dir, crt, key, other);
    } else
    {
        (void)printf("  - https: openssl(1) could not make a certificate; not run\n");
    }
    (void)signal(SIGPIPE, was);
    rs_test_rmtree(dir);
    free(crt);
    free(key);
    free(other);
    free(dir);
}
