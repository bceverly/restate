/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "https.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef _WIN32
/* Windows' headers, winsock2.h first: windows.h would bring the old
 * winsock.h. compat.h, included before everything, has a gethostname() and
 * a struct pollfd of its own, which winsock2.h declares too: its are kept
 * out of the way, as this file uses neither. */
#undef gethostname
#define pollfd rs_winsock_pollfd
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>

#include <windows.h>

#include <wincrypt.h>
#include <ws2tcpip.h>
#undef pollfd
#else
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "json.h"
#include "restate.h"

/* The most a response's head may be, as curl's own limit is near. */
#define HEAD_MAX 65536

/* ------------------------------------------------------------------------- */
/* Sockets                                                                   */
/* ------------------------------------------------------------------------- */

#ifdef _WIN32
typedef SOCKET sock_t;
#define BAD_SOCK INVALID_SOCKET

static int sock_error(void)
{
    return WSAGetLastError();
}

static bool timed_out(int e)
{
    return e == WSAETIMEDOUT || e == WSAEWOULDBLOCK;
}

static bool interrupted(int e)
{
    return e == WSAEINTR;
}

static const char *sock_text(int e)
{
    static _Thread_local char text[48];

    switch (e)
    {
    case WSAECONNREFUSED:
        return "Connection refused";
    case WSAETIMEDOUT:
        return "Connection timed out";
    case WSAENETUNREACH:
        return "Network is unreachable";
    case WSAEHOSTUNREACH:
        return "No route to host";
    case WSAECONNRESET:
        return "Connection reset by peer";
    case WSAECONNABORTED:
        return "Connection aborted";
    default:
        (void)snprintf(text, sizeof(text), "Windows socket error %d", e);
        return text;
    }
}

static void sock_close(sock_t s)
{
    (void)closesocket(s);
}

static void set_blocking(sock_t s, bool on)
{
    u_long nb = on ? 0 : 1;

    (void)ioctlsocket(s, (long)FIONBIO, &nb);
}

static void set_timeouts(sock_t s, unsigned seconds)
{
    DWORD ms = (DWORD)seconds * 1000;

    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ms, sizeof(ms));
}

/* Whether the connect begun on `s` finished in `seconds`: 0, or the error. */
static int connect_wait(sock_t s, unsigned seconds)
{
    fd_set         w;
    fd_set         x;
    struct timeval tv;
    int            e = 0;
    int            len = sizeof(e);
    int            ready;

    FD_ZERO(&w);
    FD_ZERO(&x);
    FD_SET(s, &w);
    FD_SET(s, &x);
    tv.tv_sec = (long)seconds;
    tv.tv_usec = 0;
    ready = select(0, NULL, &w, &x, &tv);
    if (ready == 0)
    {
        return WSAETIMEDOUT;
    }
    if (ready < 0)
    {
        return sock_error();
    }
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &len) != 0)
    {
        return sock_error();
    }
    return e;
}

static bool connect_pending(int e)
{
    return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS;
}

static bool net_start(void)
{
    WSADATA data;

    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
}

static void net_end(void)
{
    (void)WSACleanup();
}
#else
typedef int sock_t;
#define BAD_SOCK (-1)

static int sock_error(void)
{
    return errno;
}

static bool timed_out(int e)
{
    return e == EAGAIN || e == EWOULDBLOCK || e == ETIMEDOUT;
}

static bool interrupted(int e)
{
    return e == EINTR;
}

static const char *sock_text(int e)
{
    return strerror(e);
}

static void sock_close(sock_t s)
{
    (void)close(s);
}

static void set_blocking(sock_t s, bool on)
{
    int flags = fcntl(s, F_GETFL);

    if (flags >= 0)
    {
        (void)fcntl(s, F_SETFL, on ? flags & ~O_NONBLOCK : flags | O_NONBLOCK);
    }
}

static void set_timeouts(sock_t s, unsigned seconds)
{
    struct timeval tv;

    tv.tv_sec = (time_t)seconds;
    tv.tv_usec = 0;
    (void)setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int connect_wait(sock_t s, unsigned seconds)
{
    struct pollfd p;
    int           e = 0;
    socklen_t     len = sizeof(e);
    int           ready;

    p.fd = s;
    p.events = POLLOUT;
    p.revents = 0;
    do
    {
        ready = poll(&p, 1, (int)(seconds * 1000));
    } while (ready < 0 && errno == EINTR);
    if (ready == 0)
    {
        return ETIMEDOUT;
    }
    if (ready < 0)
    {
        return errno;
    }
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &len) != 0)
    {
        return errno;
    }
    return e;
}

static bool connect_pending(int e)
{
    return e == EINPROGRESS || e == EINTR;
}

static void net_end(void)
{
}
#endif

/* ------------------------------------------------------------------------- */
/* A run: the first failure, and the code of each                           */
/* ------------------------------------------------------------------------- */

struct run {
    const struct rs_https_options *o;
    SSL_CTX                       *ctx;
    int                           *first_code;
    struct rs_buf                 *said;
    bool                           failed;
};

static void fail(struct run *r, int code, const char *fmt, ...) RESTATE_PRINTF(3, 4);

static void fail(struct run *r, int code, const char *fmt, ...)
{
    va_list ap;
    char   *line;

    if (r->failed)
    {
        return;
    }
    va_start(ap, fmt);
    line = rs_xvasprintf(fmt, ap);
    va_end(ap);
    r->failed = true;
    *r->first_code = code;
    rs_buf_reset(r->said);
    rs_buf_addf(r->said, "(%d) %s", code, line);
    free(line);
}

/* OpenSSL's reason for what just failed, or `otherwise`. */
static const char *ssl_reason(const char *otherwise)
{
    unsigned long e = ERR_peek_last_error();
    const char   *why = e ? ERR_reason_error_string(e) : NULL;

    return why ? why : otherwise;
}

/* ------------------------------------------------------------------------- */
/* URLs and proxies                                                          */
/* ------------------------------------------------------------------------- */

struct target {
    char        host[256];      /* without an IPv6 address's brackets */
    char        port[8];
    char        authority[272]; /* as the Host header has it: [v6]:port, name:port */
    bool        ip;             /* the host is an address, not a name */
    const char *path;           /* in the URL: "/v1/..." */
};

static bool parse_hostport(const char *s, size_t len, struct target *t, const char *dflt)
{
    const char *colon;
    size_t      hlen;

    if (len == 0)
    {
        return false;
    }
    if (s[0] == '[')
    {
        const char *close_bracket = memchr(s, ']', len);

        if (!close_bracket)
        {
            return false;
        }
        hlen = (size_t)(close_bracket - s - 1);
        if (hlen == 0 || hlen >= sizeof(t->host))
        {
            return false;
        }
        memcpy(t->host, s + 1, hlen);
        t->host[hlen] = '\0';
        if (strspn(t->host, "0123456789abcdefABCDEF:.") != hlen)
        {
            return false;
        }
        colon = close_bracket + 1 < s + len && close_bracket[1] == ':' ? close_bracket + 1
                                                                       : NULL;
        if (!colon && close_bracket + 1 != s + len)
        {
            return false;
        }
        t->ip = true;
    } else
    {
        colon = memchr(s, ':', len);
        hlen = colon ? (size_t)(colon - s) : len;
        if (hlen == 0 || hlen >= sizeof(t->host))
        {
            return false;
        }
        memcpy(t->host, s, hlen);
        t->host[hlen] = '\0';
        if (strspn(t->host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                            "0123456789.-_") != hlen)
        {
            return false;
        }
        t->ip = strspn(t->host, "0123456789.") == hlen;
    }
    if (colon)
    {
        size_t plen = (size_t)(s + len - colon - 1);

        if (plen == 0 || plen >= sizeof(t->port) || strspn(colon + 1, "0123456789") < plen)
        {
            return false;
        }
        memcpy(t->port, colon + 1, plen);
        t->port[plen] = '\0';
    } else
    {
        (void)snprintf(t->port, sizeof(t->port), "%s", dflt);
    }
    (void)snprintf(t->authority, sizeof(t->authority), "%s%s%s:%s", t->ip && strchr(t->host, ':')
                   ? "[" : "", t->host, t->ip && strchr(t->host, ':') ? "]" : "", t->port);
    return true;
}

static bool parse_url(const char *url, struct target *t)
{
    const char *rest;
    const char *slash;

    memset(t, 0, sizeof(*t));
    if (strncmp(url, "https://", 8) != 0)
    {
        return false;
    }
    rest = url + 8;
    slash = strchr(rest, '/');
    t->path = slash ? slash : "/";
    return !memchr(rest, '@', (size_t)(slash ? slash - rest : (ptrdiff_t)strlen(rest))) &&
           parse_hostport(rest, slash ? (size_t)(slash - rest) : strlen(rest), t, "443");
}

bool rs_https_proxy_parse(const char *url, char *host, size_t hsize, char *port, size_t psize,
                          char *auth, size_t asize)
{
    struct target t;
    const char   *rest = url;
    const char   *at;
    const char   *end;

    /* A scheme, if it names one, as RFC 3986 has them: in any case, and
     * only plain HTTP, the one way to reach a proxy this client speaks. */
    {
        const char *sep = strstr(rest, "://");

        if (sep)
        {
            if (sep - rest != 4 || strncasecmp(rest, "http", 4) != 0)
            {
                return false;
            }
            rest = sep + 3;
        }
    }
    end = rest + strcspn(rest, "/");
    at = memchr(rest, '@', (size_t)(end - rest));
    auth[0] = '\0';
    if (at)
    {
        if ((size_t)(at - rest) >= asize)
        {
            return false;
        }
        memcpy(auth, rest, (size_t)(at - rest));
        auth[at - rest] = '\0';
        rest = at + 1;
    }
    memset(&t, 0, sizeof(t));
    if (!parse_hostport(rest, (size_t)(end - rest), &t, "1080") || strlen(t.host) >= hsize ||
        strlen(t.port) >= psize)
    {
        return false;
    }
    (void)snprintf(host, hsize, "%s", t.host);
    (void)snprintf(port, psize, "%s", t.port);
    return true;
}

/* Whether one entry of no_proxy, `word`, covers `host`: "*", the host
 * itself, or a domain it is in (with or without its leading dot). */
static bool no_proxy_word(const char *word, const char *host)
{
    size_t      w;
    size_t      h = strlen(host);
    const char *tail;

    if (strcmp(word, "*") == 0)
    {
        return true;
    }
    if (word[0] == '.')
    {
        word++;
    }
    w = strlen(word);
    if (w == 0 || w > h)
    {
        return false;
    }
    tail = host + (h - w);
    return strcasecmp(tail, word) == 0 && (tail == host || tail[-1] == '.');
}

bool rs_https_no_proxy(const char *no_proxy, const char *host)
{
    char       *copy = no_proxy ? rs_xstrdup(no_proxy) : NULL;
    char       *save = NULL;
    const char *word;
    bool        covered = false;

    for (word = copy ? strtok_r(copy, ", ", &save) : NULL; word && !covered;
         word = strtok_r(NULL, ", ", &save))
    {
        covered = no_proxy_word(word, host);
    }
    free(copy);
    return covered;
}

/* The proxy to go through for `host`, from the environment: false if none. */
static bool proxy_for(const char *host, char *phost, size_t hsize, char *pport, size_t psize,
                      char *auth, size_t asize, bool *bad)
{
    static const char *const names[] = { "https_proxy", "HTTPS_PROXY", "all_proxy",
                                         "ALL_PROXY" };
    const char              *url = NULL;
    const char              *no = getenv("no_proxy"); /* Flawfinder: ignore */
    size_t                   i;

    *bad = false;
    if (!no)
    {
        no = getenv("NO_PROXY"); /* Flawfinder: ignore */
    }
    for (i = 0; i < sizeof(names) / sizeof(names[0]) && !url; i++)
    {
        const char *v = getenv(names[i]); /* Flawfinder: ignore */

        url = v && v[0] ? v : NULL;
    }
    if (!url || rs_https_no_proxy(no, host))
    {
        return false;
    }
    if (!rs_https_proxy_parse(url, phost, hsize, pport, psize, auth, asize))
    {
        *bad = true;
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Connections                                                               */
/* ------------------------------------------------------------------------- */

struct conn {
    sock_t        fd;
    SSL          *ssl;
    char          authority[272];   /* whose: the target's */
    bool          reused;           /* a request has been answered on it */
    unsigned char buf[16384];
    size_t        have;
    size_t        at;
};

/* How many times in a row a handshake, a read or a write is asked again for
 * having only been interrupted, at most. */
#define INTERRUPTS_MAX 64

/*
 * Whether a failed SSL_connect, SSL_read or SSL_write was only interrupted,
 * and is to be asked again: as a socket with a timeout's is, on Linux, when
 * the process is stopped and continued (signal(7)) -- a job paused, the
 * machine suspended -- which is no timeout, and no reason to give up on the
 * request.
 */
static bool io_interrupted(const struct conn *c, int rc, unsigned *times)
{
    int  e = sock_error();
    int  err = SSL_get_error(c->ssl, rc);
    bool again = (err == SSL_ERROR_SYSCALL || err == SSL_ERROR_WANT_READ ||
                  err == SSL_ERROR_WANT_WRITE) &&
                 interrupted(e) && ERR_peek_error() == 0 && *times < INTERRUPTS_MAX;

    *times = again ? *times + 1 : 0;
    return again;
}

static _Thread_local char last_group[64];

const char *rs_https_last_group(void)
{
    return last_group;
}

static void conn_close(struct conn *c)
{
    if (c->ssl)
    {
        (void)SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->fd != BAD_SOCK)
    {
        sock_close(c->fd);
        c->fd = BAD_SOCK;
    }
    c->authority[0] = '\0';
    c->reused = false;
    c->have = c->at = 0;
    ERR_clear_error();
}

/* A TCP connection to `host` `port`: 0, or curl's status with why said. */
static int tcp_connect(struct run *r, const char *host, const char *port, bool proxy,
                       sock_t *out)
{
    struct addrinfo  hints;
    struct addrinfo *res = NULL;
    struct addrinfo *a;
    int              rc;
    int              e = 0;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0 || !res)
    {
        fail(r, proxy ? RS_HTTPS_NO_PROXY_HOST : RS_HTTPS_NO_HOST, "could not resolve %s%s",
             proxy ? "proxy " : "host ", host);
        return proxy ? RS_HTTPS_NO_PROXY_HOST : RS_HTTPS_NO_HOST;
    }
    for (a = res; a; a = a->ai_next)
    {
        sock_t s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);

        if (s == BAD_SOCK)
        {
            e = sock_error();
            continue;
        }
        set_blocking(s, false);
#ifdef _WIN32
        rc = connect(s, a->ai_addr, (int)a->ai_addrlen);
#else
        rc = connect(s, a->ai_addr, a->ai_addrlen);
#endif
        if (rc != 0)
        {
            e = sock_error();
            e = connect_pending(e) ? connect_wait(s, r->o->connect_timeout) : e;
        } else
        {
            e = 0;
        }
        if (e == 0)
        {
            set_blocking(s, true);
            set_timeouts(s, r->o->io_timeout);
#ifdef SO_NOSIGPIPE
            {
                int one = 1;

                (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
            }
#endif
            freeaddrinfo(res);
            *out = s;
            return 0;
        }
        sock_close(s);
    }
    freeaddrinfo(res);
    if (timed_out(e))
    {
        fail(r, RS_HTTPS_TIMED_OUT, "connection to %s port %s timed out after %u s", host, port,
             r->o->connect_timeout);
        return RS_HTTPS_TIMED_OUT;
    }
    fail(r, RS_HTTPS_NO_CONNECT, "could not connect to %s%s port %s: %s", proxy ? "proxy " : "",
         host, port, sock_text(e));
    return RS_HTTPS_NO_CONNECT;
}

/* "HTTP/1.N SSS ...": its minor version, if `minor`, and its status. */
static bool status_line(const char *line, int *minor, int *status)
{
    char *end = NULL;
    long  v;

    if (strncmp(line, "HTTP/1.", 7) != 0 || line[7] < '0' || line[7] > '9' || line[8] != ' ')
    {
        return false;
    }
    errno = 0;
    v = strtol(line + 9, &end, 10);
    if (errno != 0 || end != line + 12 || v < 100 || v > 999 || (*end != ' ' && *end != '\r'))
    {
        return false;
    }
    if (minor)
    {
        *minor = line[7] - '0';
    }
    *status = (int)v;
    return true;
}

/* Writes all `len` bytes on the raw socket (before TLS): for a CONNECT. */
static bool raw_send(sock_t s, const char *p, size_t len)
{
    while (len > 0)
    {
#ifdef _WIN32
        int n = send(s, p, len > INT_MAX ? INT_MAX : (int)len, 0);
#else
        ssize_t n = send(s, p, len, 0);
#endif

        if (n <= 0)
        {
            return false;
        }
        p += n;
        len -= (size_t)n;
    }
    return true;
}

/* The tunnel through an HTTP proxy to `t`, on `s`: 0, or curl's status. */
static int tunnel(struct run *r, sock_t s, const struct target *t, const char *auth,
                  const char *phost)
{
    struct rs_buf req;
    char          head[8192];
    size_t        got = 0;
    int           status = 0;
    bool          ok;

    rs_buf_init(&req);
    rs_buf_addf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: restate/%s\r\n",
                t->authority, t->authority, RESTATE_VERSION);
    if (auth[0])
    {
        struct rs_buf b64;

        rs_buf_init(&b64);
        rs_base64_encode(&b64, auth, strlen(auth));
        rs_buf_addf(&req, "Proxy-Authorization: Basic %s\r\n", b64.data ? b64.data : "");
        rs_buf_free(&b64);
    }
    rs_buf_addstr(&req, "\r\n");
    ok = raw_send(s, req.data, req.len);
    rs_buf_free(&req);
    /* Its head, a byte at a time: nothing of what follows is read. */
    while (ok && got + 1 < sizeof(head))
    {
#ifdef _WIN32
        int n = recv(s, head + got, 1, 0);
#else
        ssize_t n = recv(s, head + got, 1, 0);
#endif

        if (n <= 0)
        {
            ok = false;
            break;
        }
        got++;
        if (got >= 4 && memcmp(head + got - 4, "\r\n\r\n", 4) == 0)
        {
            break;
        }
    }
    head[got] = '\0';
    if (ok && status_line(head, NULL, &status) && status == 200)
    {
        return 0;
    }
    if (!ok)
    {
        fail(r, RS_HTTPS_RECV_FAILED, "the proxy %s did not answer the CONNECT to %s", phost,
             t->authority);
    } else
    {
        fail(r, RS_HTTPS_RECV_FAILED, "CONNECT tunnel failed, response %d from proxy %s",
             status, phost);
    }
    return RS_HTTPS_RECV_FAILED;
}

/* Whether the server's public key is one of the pins: SHA-256 of its
 * SubjectPublicKeyInfo, in base64, as curl's --pinnedpubkey sha256//. */
static bool pinned(SSL *ssl, const struct rs_https_options *o)
{
    X509          *cert = SSL_get1_peer_certificate(ssl);
    unsigned char *der = NULL;
    unsigned char  md[EVP_MAX_MD_SIZE];
    unsigned int   mdlen = 0;
    struct rs_buf  b64;
    int            len;
    bool           ok = false;
    size_t         i;

    if (!cert)
    {
        return false;
    }
    len = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
    X509_free(cert);
    if (len <= 0 || !EVP_Digest(der, (size_t)len, md, &mdlen, EVP_sha256(), NULL))
    {
        OPENSSL_free(der);
        return false;
    }
    OPENSSL_free(der);
    rs_buf_init(&b64);
    rs_base64_encode(&b64, md, mdlen);
    for (i = 0; i < o->npins && !ok; i++)
    {
        ok = b64.data && strcmp(o->pins[i], b64.data) == 0;
    }
    rs_buf_free(&b64);
    return ok;
}

/* A connection to `t`, TLS made: 0, or curl's status with why said. */
static int conn_open(struct run *r, struct conn *c, const struct target *t)
{
    char  phost[256];
    char  pport[8];
    char  auth[512];
    bool  bad;
    bool  via = proxy_for(t->host, phost, sizeof(phost), pport, sizeof(pport), auth,
                          sizeof(auth), &bad);
    int   code;

    conn_close(c);
    if (bad)
    {
        fail(r, RS_HTTPS_NO_PROXY_HOST, "https_proxy is not an http:// proxy's URL");
        return RS_HTTPS_NO_PROXY_HOST;
    }
    code = via ? tcp_connect(r, phost, pport, true, &c->fd)
               : tcp_connect(r, t->host, t->port, false, &c->fd);
    if (code == 0 && via)
    {
        code = tunnel(r, c->fd, t, auth, phost);
    }
    if (code != 0)
    {
        conn_close(c);
        return code;
    }
    ERR_clear_error();
    c->ssl = SSL_new(r->ctx);
    if (!c->ssl || SSL_set_fd(c->ssl, (int)c->fd) != 1)
    {
        fail(r, RS_HTTPS_HANDSHAKE, "TLS: %s", ssl_reason("out of memory"));
        conn_close(c);
        return RS_HTTPS_HANDSHAKE;
    }
    if (t->ip)
    {
        (void)X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl), t->host);
    } else
    {
        char name[sizeof(t->host)];

        /* A copy: OpenSSL's macro casts its argument to void *, which
         * -Wcast-qual refuses for a const one. */
        (void)snprintf(name, sizeof(name), "%s", t->host);
        (void)SSL_set_tlsext_host_name(c->ssl, name);
        (void)SSL_set1_host(c->ssl, t->host);
    }
    {
        unsigned times = 0;
        int      rc;

        do
        {
            rc = SSL_connect(c->ssl);
        } while (rc != 1 && io_interrupted(c, rc, &times));
        code = rc == 1 ? 0 : -1;
    }
    if (code != 0)
    {
        long verify = SSL_get_verify_result(c->ssl);

        if (verify != X509_V_OK)
        {
            fail(r, RS_HTTPS_CERTIFICATE, "the certificate of %s is not trusted: %s",
                 t->authority, X509_verify_cert_error_string(verify));
            code = RS_HTTPS_CERTIFICATE;
        } else
        {
            fail(r, RS_HTTPS_HANDSHAKE, "TLS handshake with %s: %s", t->authority,
                 ssl_reason(timed_out(sock_error()) ? "timed out" : "the connection closed"));
            code = RS_HTTPS_HANDSHAKE;
        }
        conn_close(c);
        return code;
    }
    if (r->o->npins > 0 && !pinned(c->ssl, r->o))
    {
        fail(r, RS_HTTPS_PINNED, "the public key of %s is not one pinned "
             "(--repository-pin)", t->authority);
        conn_close(c);
        return RS_HTTPS_PINNED;
    }
    {
        const char *g = SSL_get0_group_name(c->ssl);

        (void)snprintf(last_group, sizeof(last_group), "%s", g ? g : "");
    }
    (void)snprintf(c->authority, sizeof(c->authority), "%s", t->authority);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Reading and writing over TLS                                              */
/* ------------------------------------------------------------------------- */

/* What a failed SSL_read or SSL_write was: curl's status. */
static int io_failure(struct conn *c, int rc, bool writing)
{
    int err = SSL_get_error(c->ssl, rc);
    int e = sock_error();

    if (err == SSL_ERROR_ZERO_RETURN)
    {
        return RS_HTTPS_NOTHING;
    }
    if (err == SSL_ERROR_SYSCALL && timed_out(e))
    {
        return RS_HTTPS_TIMED_OUT;
    }
    if ((err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE))
    {
        return RS_HTTPS_TIMED_OUT;
    }
    return writing ? RS_HTTPS_SEND_FAILED : RS_HTTPS_RECV_FAILED;
}

static int send_all(struct conn *c, const void *data, size_t len)
{
    const unsigned char *p = data;
    unsigned             times = 0;

    while (len > 0)
    {
        int n = SSL_write(c->ssl, p, len > INT_MAX ? INT_MAX : (int)len);

        if (n <= 0 && io_interrupted(c, n, &times))
        {
            continue;
        }
        if (n <= 0)
        {
            return io_failure(c, n, true);
        }
        times = 0;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/* More into the buffer: 0, or curl's status (RS_HTTPS_NOTHING at its end). */
static int fill(struct conn *c)
{
    unsigned times = 0;
    int      n;

    if (c->at > 0)
    {
        memmove(c->buf, c->buf + c->at, c->have - c->at);
        c->have -= c->at;
        c->at = 0;
    }
    do
    {
        n = SSL_read(c->ssl, c->buf + c->have, (int)(sizeof(c->buf) - c->have));
    } while (n <= 0 && io_interrupted(c, n, &times));
    if (n <= 0)
    {
        int code = io_failure(c, n, false);

        /* The peer's close without a close_notify is an end all the same. */
        return code == RS_HTTPS_RECV_FAILED && SSL_get_error(c->ssl, n) == SSL_ERROR_SYSCALL &&
                       ERR_peek_error() == 0
                   ? RS_HTTPS_NOTHING
                   : code;
    }
    c->have += (size_t)n;
    return 0;
}

/* A response's head, through its blank line, into `head`: 0, or curl's
 * status. */
static int read_head(struct conn *c, struct rs_buf *head)
{
    rs_buf_reset(head);
    for (;;)
    {
        while (c->at < c->have)
        {
            rs_buf_addc(head, (char)c->buf[c->at++]);
            if (head->len >= 4 && memcmp(head->data + head->len - 4, "\r\n\r\n", 4) == 0)
            {
                return 0;
            }
            if (head->len >= 2 && head->len <= 2 && memcmp(head->data, "\r\n", 2) == 0)
            {
                rs_buf_reset(head);
            }
            if (head->len > HEAD_MAX)
            {
                return RS_HTTPS_RECV_FAILED;
            }
        }
        {
            int code = fill(c);

            if (code != 0)
            {
                return code;
            }
        }
    }
}

/* What a head says: its status, its Content-Length (-1: none), and
 * whether the connection ends after it. */
struct head {
    int       status;
    long long length;
    bool      close;
    bool      chunked;
};

static bool header_is(const char *line, size_t len, const char *name, const char **value)
{
    size_t n = strlen(name);

    if (len <= n || strncasecmp(line, name, n) != 0 || line[n] != ':')
    {
        return false;
    }
    *value = line + n + 1;
    while (**value == ' ' || **value == '\t')
    {
        (*value)++;
    }
    return true;
}

static bool parse_head(const char *text, struct head *h)
{
    const char *p = text;
    int         minor = 0;

    memset(h, 0, sizeof(*h));
    h->length = -1;
    if (!status_line(p, &minor, &h->status))
    {
        return false;
    }
    h->close = minor == 0;
    for (p = strstr(p, "\r\n"); p && p[2] != '\r'; p = strstr(p + 2, "\r\n"))
    {
        const char *line = p + 2;
        const char *end = strstr(line, "\r\n");
        size_t      len = end ? (size_t)(end - line) : strlen(line);
        const char *v;

        if (header_is(line, len, "Content-Length", &v))
        {
            char *stop = NULL;

            h->length = strtoll(v, &stop, 10);
            if (stop == v || h->length < 0)
            {
                return false;
            }
        } else if (header_is(line, len, "Connection", &v))
        {
            h->close = strncasecmp(v, "close", 5) == 0;
        } else if (header_is(line, len, "Transfer-Encoding", &v))
        {
            h->chunked = strncasecmp(v, "identity", 8) != 0;
        }
    }
    return true;
}

/* `len` bytes appended to the file `fd`: false if they could not be. */
static bool put(int fd, const void *data, size_t len)
{
    const char *p = data;

    while (len > 0)
    {
        ssize_t n = write(fd, p, len);

        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        if (n <= 0)
        {
            return false;
        }
        p += n;
        len -= (size_t)n;
    }
    return true;
}

/* A body of `length` bytes (-1: to the connection's end) into `fd`: 0, or
 * curl's status. */
static int read_body(struct conn *c, long long length, int fd)
{
    long long left = length;

    for (;;)
    {
        size_t avail = c->have - c->at;
        size_t take = length < 0 || (unsigned long long)left > avail ? avail : (size_t)left;
        int    code;

        if (take > 0)
        {
            if (fd >= 0 && !put(fd, c->buf + c->at, take))
            {
                return RS_HTTPS_WRITE_FAILED;
            }
            c->at += take;
            left -= (long long)take;
        }
        if (length >= 0 && left == 0)
        {
            return 0;
        }
        code = fill(c);
        if (code == RS_HTTPS_NOTHING)
        {
            return length < 0 ? 0 : RS_HTTPS_PARTIAL;
        }
        if (code != 0)
        {
            return code;
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Requests                                                                  */
/* ------------------------------------------------------------------------- */

static int open_out(const char *path)
{
    return open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
}

/* What `code` is said as, for the request to `t`. */
static void say_code(struct run *r, int code, const struct target *t, const char *what)
{
    switch (code)
    {
    case RS_HTTPS_TIMED_OUT:
        fail(r, code, "%s %s timed out after %u s", what, t->authority, r->o->io_timeout);
        break;
    case RS_HTTPS_NOTHING:
        fail(r, code, "empty reply from %s", t->authority);
        break;
    case RS_HTTPS_SEND_FAILED:
        fail(r, code, "failed sending to %s: %s", t->authority, ssl_reason("connection closed"));
        break;
    case RS_HTTPS_PARTIAL:
        fail(r, code, "the answer from %s ended short of its length", t->authority);
        break;
    case RS_HTTPS_WRITE_FAILED:
        fail(r, code, "failure writing what %s sent: %s", t->authority, strerror(errno));
        break;
    default:
        fail(r, code, "failure receiving from %s: %s", t->authority,
             ssl_reason("connection closed"));
        break;
    }
}

/* The request `q` on `c`, which is connected to `t` already: 0, or curl's
 * status. *retry if it failed before the server said anything, on a
 * connection used before -- which the server may have closed meanwhile. */
static int one(struct run *r, struct conn *c, const struct rs_https_request *q,
               const struct target *t, bool *retry)
{
    struct rs_buf req;
    struct rs_buf head;
    struct head   h;
    int           up = -1;
    int           hdr = -1;
    int           out = -1;
    long long     up_len = 0;
    bool          expect = false;
    bool          sent_body = false;
    bool          heard = false;
    int           code = 0;
    size_t        i;

    *retry = false;
    if (q->upload)
    {
        struct stat st;

        /* restate's own file, made for this: never through a symlink. */
        up = open(q->upload, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (up < 0 || fstat(up, &st) != 0 || !S_ISREG(st.st_mode))
        {
            fail(r, RS_HTTPS_READ_FAILED, "%s: %s", q->upload,
                 up < 0 ? strerror(errno) : "not a regular file");
            if (up >= 0)
            {
                (void)close(up);
            }
            return RS_HTTPS_READ_FAILED;
        }
        up_len = (long long)st.st_size;
    }
    rs_buf_init(&req);
    rs_buf_addf(&req, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: restate/%s\r\nAccept: */*\r\n",
                q->method ? q->method : q->upload ? "PUT" : "GET", t->path, t->authority,
                RESTATE_VERSION);
    for (i = 0; i < q->nheaders; i++)
    {
        rs_buf_addf(&req, "%s\r\n", q->headers[i]);
    }
    if (q->ranged)
    {
        if (q->last == UINT64_MAX)
        {
            rs_buf_addf(&req, "Range: bytes=%llu-\r\n", (unsigned long long)q->first);
        } else
        {
            rs_buf_addf(&req, "Range: bytes=%llu-%llu\r\n", (unsigned long long)q->first,
                        (unsigned long long)q->last);
        }
    }
    if (q->upload)
    {
        /* Asked first, as curl does: a refusal costs no upload. */
        rs_buf_addf(&req, "Content-Length: %lld\r\n", up_len);
        expect = up_len > 0;
        if (expect)
        {
            rs_buf_addstr(&req, "Expect: 100-continue\r\n");
        }
    } else if (q->method)
    {
        size_t len = q->data ? strlen(q->data) : 0;

        rs_buf_addf(&req, "Content-Type: application/x-www-form-urlencoded\r\n"
                    "Content-Length: %zu\r\n", len);
    }
    rs_buf_addstr(&req, "\r\n");
    if (q->method && !q->upload && q->data)
    {
        rs_buf_addstr(&req, q->data);
    }
    code = send_all(c, req.data, req.len);
    rs_buf_free(&req);
    if (code == 0 && q->upload && !expect)
    {
        sent_body = true;
    }
    rs_buf_init(&head);
    while (code == 0)
    {
        code = read_head(c, &head);
        if (code != 0)
        {
            break;
        }
        heard = true;
        if (q->header_file && hdr < 0)
        {
            hdr = open_out(q->header_file);
        }
        if (hdr >= 0 && !put(hdr, head.data, head.len))
        {
            code = RS_HTTPS_WRITE_FAILED;
            break;
        }
        if (!parse_head(head.data, &h) || h.chunked)
        {
            code = RS_HTTPS_RECV_FAILED;
            break;
        }
        if (h.status >= 200)
        {
            break;
        }
        /* An interim answer: 100 Continue, and then the upload. */
        if (h.status == 100 && expect && !sent_body)
        {
            char    chunk[65536];
            ssize_t n;

            sent_body = true;
            while (code == 0 && (n = read(up, chunk, sizeof(chunk))) != 0)
            {
                if (n < 0 && errno == EINTR)
                {
                    continue;
                }
                if (n < 0)
                {
                    code = RS_HTTPS_READ_FAILED;
                    break;
                }
                code = send_all(c, chunk, (size_t)n);
            }
        }
    }
    if (code == 0)
    {
        if (q->output_file)
        {
            out = open_out(q->output_file);
            if (out < 0)
            {
                code = RS_HTTPS_WRITE_FAILED;
            }
        }
        /* A body after a 204 or a 304, never; after anything else, as
         * long as it says, or to the end. */
        if (code == 0 && h.status != 204 && h.status != 304)
        {
            code = read_body(c, h.length, out);
        }
        /* Answered before its upload was asked for: the connection holds
         * an upload never sent, and ends. */
        if (expect && !sent_body)
        {
            h.close = true;
        }
    }
    if (out >= 0 && close(out) != 0 && code == 0)
    {
        code = RS_HTTPS_WRITE_FAILED;
    }
    if (hdr >= 0)
    {
        (void)close(hdr);
    }
    if (up >= 0)
    {
        (void)close(up);
    }
    rs_buf_free(&head);
    if (code != 0)
    {
        *retry = !heard && c->reused &&
                 (code == RS_HTTPS_NOTHING || code == RS_HTTPS_SEND_FAILED ||
                  code == RS_HTTPS_RECV_FAILED);
        if (!*retry)
        {
            say_code(r, code, t, "waiting for");
        }
        conn_close(c);
        return code;
    }
    if (h.close || h.length < 0)
    {
        conn_close(c);
    } else
    {
        c->reused = true;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* The trusted certificates                                                  */
/* ------------------------------------------------------------------------- */

#ifdef _WIN32
/* Windows' own: its ROOT store, as Schannel trusts it. */
static bool system_cas(SSL_CTX *ctx)
{
    HCERTSTORE     store = CertOpenSystemStoreW(0, L"ROOT");
    PCCERT_CONTEXT cert = NULL;
    X509_STORE    *xs = SSL_CTX_get_cert_store(ctx);
    size_t         n = 0;

    if (!store)
    {
        return false;
    }
    while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL)
    {
        const unsigned char *der = cert->pbCertEncoded;
        X509                *x = d2i_X509(NULL, &der, (long)cert->cbCertEncoded);

        if (x)
        {
            if (X509_STORE_add_cert(xs, x) == 1)
            {
                n++;
            }
            X509_free(x);
        }
    }
    (void)CertCloseStore(store, 0);
    ERR_clear_error();
    return n > 0;
}
#else
/* The system's bundle, where each family keeps it: this OpenSSL is restate's
 * own, built with no idea of where that is. */
static bool system_cas(SSL_CTX *ctx)
{
    static const char *const files[] = {
        "/etc/ssl/certs/ca-certificates.crt",                /* Debian, Ubuntu, Alpine, Arch */
        "/etc/pki/tls/certs/ca-bundle.crt",                  /* Fedora, EL */
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", /* Fedora, EL */
        "/etc/ssl/ca-bundle.pem",                            /* openSUSE, SLE */
        "/etc/ssl/cert.pem",                                 /* macOS, OpenBSD, Alpine */
        "/usr/local/share/certs/ca-root-nss.crt",            /* FreeBSD */
        "/usr/local/etc/ssl/cert.pem",                       /* FreeBSD */
        "/etc/openssl/certs/ca-certificates.crt",            /* NetBSD */
        "/usr/pkg/share/mozilla-rootcerts/cacert.pem",       /* NetBSD pkgsrc */
    };
    const char              *file = getenv("SSL_CERT_FILE"); /* Flawfinder: ignore */
    const char              *dir = getenv("SSL_CERT_DIR");   /* Flawfinder: ignore */
    size_t                   i;

    if ((file && file[0]) || (dir && dir[0]))
    {
        return SSL_CTX_load_verify_locations(ctx, file && file[0] ? file : NULL,
                                             dir && dir[0] ? dir : NULL) == 1;
    }
    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
    {
        /* Each tried, not first looked for: one that is not there fails,
         * and what it left in OpenSSL's errors is not the handshake's. */
        if (SSL_CTX_load_verify_locations(ctx, files[i], NULL) == 1)
        {
            return true;
        }
        ERR_clear_error();
    }
    ERR_clear_error();
    return SSL_CTX_load_verify_locations(ctx, NULL, "/etc/ssl/certs") == 1;
}
#endif

static SSL_CTX *make_ctx(struct run *r)
{
    static const unsigned char alpn[] = "\x08http/1.1";
    SSL_CTX                   *ctx = SSL_CTX_new(TLS_client_method());
    bool                       ok = ctx != NULL;

    ok = ok && SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1;
    if (!ok)
    {
        fail(r, RS_HTTPS_HANDSHAKE, "TLS: %s", ssl_reason("could not be set up"));
        SSL_CTX_free(ctx);
        return NULL;
    }
    /* The library's own groups, hybrid ML-KEM first (X25519MLKEM768): not
     * set here, so that it stays what OpenSSL 3.5 and later offer. */
    (void)SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    (void)SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn) - 1);
    /* Verification on: the peer's chain, against the CAs loaded below, and
     * its name (SSL_set1_host, in conn_open). semgrep's
     * openssl-disabled-cert-validation takes any call to SSL_CTX_set_verify
     * for turning it off, VERIFY_PEER included: this line alone is exempt. */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL); /* nosemgrep */
    if (r->o->ca_file)
    {
#ifdef _WIN32
        char *native = rs_win_to_display(r->o->ca_file);
        bool  loaded = SSL_CTX_load_verify_locations(ctx, native, NULL) == 1;

        free(native);
#else
        bool loaded = SSL_CTX_load_verify_locations(ctx, r->o->ca_file, NULL) == 1;
#endif
        if (!loaded)
        {
            fail(r, RS_HTTPS_CA_FILE, "%s: %s", r->o->ca_file,
                 ssl_reason("not a file of PEM certificates"));
            SSL_CTX_free(ctx);
            return NULL;
        }
    } else if (!system_cas(ctx))
    {
        ERR_clear_error();
    }
    return ctx;
}

/* ------------------------------------------------------------------------- */
/* The run                                                                   */
/* ------------------------------------------------------------------------- */

int rs_https_run(const struct rs_https_request *q, size_t n, const struct rs_https_options *o,
                 int *first_code, struct rs_buf *said)
{
    struct run    r;
    struct conn  *c = rs_xcalloc(1, sizeof(*c));
    int           last = 0;
    int           gone = 0;     /* the target could not be reached at all: its status */
    char          gone_to[272] = "";
    size_t        i;
#ifndef _WIN32
    struct sigaction ignore;
    struct sigaction saved;

    /* A write to a connection the server closed is an error, not SIGPIPE. */
    memset(&ignore, 0, sizeof(ignore));
    ignore.sa_handler = SIG_IGN;
    (void)sigemptyset(&ignore.sa_mask);
    (void)sigaction(SIGPIPE, &ignore, &saved);
#endif
    memset(&r, 0, sizeof(r));
    r.o = o;
    r.first_code = first_code;
    r.said = said;
    c->fd = BAD_SOCK;
#ifdef _WIN32
    if (!net_start())
    {
        fail(&r, RS_HTTPS_NO_CONNECT, "the network could not be started");
        free(c);
        return RS_HTTPS_NO_CONNECT;
    }
#endif
    r.ctx = make_ctx(&r);
    for (i = 0; i < n; i++)
    {
        struct target t;
        bool          retry = false;
        int           tries;

        if (!r.ctx)
        {
            last = *first_code;
            continue;
        }
        if (!parse_url(q[i].url, &t))
        {
            fail(&r, RS_HTTPS_BAD_URL, "%s: not an https:// URL", q[i].url);
            last = RS_HTTPS_BAD_URL;
            continue;
        }
        /* One that could not be reached is not tried again in this run:
         * curl would, and wait as long again for each. */
        if (gone && strcmp(gone_to, t.authority) == 0)
        {
            last = gone;
            continue;
        }
        for (tries = 0; tries < 2; tries++)
        {
            if (strcmp(c->authority, t.authority) != 0)
            {
                last = conn_open(&r, c, &t);
                if (last != 0)
                {
                    if (last != RS_HTTPS_CERTIFICATE && last != RS_HTTPS_PINNED &&
                        last != RS_HTTPS_HANDSHAKE)
                    {
                        gone = last;
                        (void)snprintf(gone_to, sizeof(gone_to), "%s", t.authority);
                    }
                    break;
                }
            }
            last = one(&r, c, &q[i], &t, &retry);
            if (!retry)
            {
                break;
            }
        }
    }
    conn_close(c);
    free(c);
    SSL_CTX_free(r.ctx);
    net_end();
#ifndef _WIN32
    (void)sigaction(SIGPIPE, &saved, NULL);
#endif
    return last;
}
