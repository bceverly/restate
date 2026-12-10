/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * restate's own HTTPS client, for restate-proxy: HTTP/1.1 over the OpenSSL
 * restate links, which offers the hybrid post-quantum key exchange
 * X25519MLKEM768 first on every platform -- where the system's curl may not
 * (Windows' Schannel, macOS' LibreSSL, an older distribution's OpenSSL), and
 * a proxy that requires one (restate-proxy --post-quantum-tls require) would
 * refuse it.
 *
 * It asks what src/remote.c asked of curl, and answers as curl did: a batch
 * of requests over one connection, each one's response headers and body
 * written to files of their own, curl's exit status for each, and the first
 * error as one line. An HTTP proxy named by https_proxy (or HTTPS_PROXY, or
 * all_proxy), and not passed over by no_proxy, is asked for a tunnel
 * (CONNECT), as curl does.
 */
#ifndef RESTATE_HTTPS_H
#define RESTATE_HTTPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util.h"

/* curl's exit statuses, which src/remote.c acts on. */
#define RS_HTTPS_OK            0
#define RS_HTTPS_BAD_URL       3
#define RS_HTTPS_NO_PROXY_HOST 5
#define RS_HTTPS_NO_HOST       6
#define RS_HTTPS_NO_CONNECT    7
#define RS_HTTPS_PARTIAL       18
#define RS_HTTPS_WRITE_FAILED  23
#define RS_HTTPS_READ_FAILED   26
#define RS_HTTPS_TIMED_OUT     28
#define RS_HTTPS_HANDSHAKE     35
#define RS_HTTPS_NOTHING       52
#define RS_HTTPS_SEND_FAILED   55
#define RS_HTTPS_RECV_FAILED   56
#define RS_HTTPS_CERTIFICATE   60
#define RS_HTTPS_CA_FILE       77
#define RS_HTTPS_PINNED        90

struct rs_https_request {
    const char        *url;         /* https://HOST[:PORT]/PATH */
    const char *const *headers;     /* "Name: value", each */
    size_t             nheaders;
    const char        *method;      /* NULL: GET, or PUT with upload */
    const char        *data;        /* the body sent with `method`; NULL: none */
    const char        *upload;      /* PUT: the file sent */
    bool               ranged;
    uint64_t           first;
    uint64_t           last;        /* UINT64_MAX: to the end */
    const char        *header_file; /* each response's head, as it came */
    const char        *output_file; /* the final response's body */
};

struct rs_https_options {
    const char        *ca_file;     /* the CAs trusted; NULL: the system's */
    const char *const *pins;        /* base64 SHA-256 of a public key (SPKI), each */
    size_t             npins;
    unsigned           connect_timeout;  /* seconds */
    unsigned           io_timeout;       /* seconds a read or a write may wait */
};

/*
 * The `n` requests, in order, over as few connections as the server allows:
 * the status of the last, as curl's exit status is (0 if it was answered
 * at all, an HTTP error status included), and of the first that failed in
 * *first_code, with its line in `said` -- both untouched if none failed.
 * Like curl, a request that fails does not stop the ones after it.
 */
int rs_https_run(const struct rs_https_request *q, size_t n, const struct rs_https_options *o,
                 int *first_code, struct rs_buf *said);

/* The key exchange the last connection made ("X25519MLKEM768"), or "" if
 * none has been made: for the tests and for --version-style reports. */
const char *rs_https_last_group(void);

/* No proxy for `host`, as `no_proxy` ("a.example,.b.example,10.0.0.1", or
 * "*") says: exposed for the tests. */
bool rs_https_no_proxy(const char *no_proxy, const char *host);

/* An http:// proxy URL's parts: false if it is not one. `auth` is
 * "user:password", or empty. Exposed for the tests. */
bool rs_https_proxy_parse(const char *url, char *host, size_t hsize, char *port, size_t psize,
                          char *auth, size_t asize);

#endif /* RESTATE_HTTPS_H */
