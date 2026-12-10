/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * TLS for restate-proxy, from OpenSSL and never written here: the version
 * third_party/openssl.pin names, linked statically (scripts/tls.sh), as
 * restate links its libcrypto. This is the whole of what the proxy asks of
 * it, so that nothing else in it names OpenSSL.
 *
 * What is fixed rather than configured, as docs/proxy-protocol.md says: TLS
 * 1.2 or newer, and ALPN http/1.1 when the client offers it. A client that
 * offers only other protocols is answered with none, and its first request
 * line, in anything but HTTP/1.1, with 505. Renegotiation and compression
 * are off.
 *
 * Connections are on blocking sockets, the caller's: a timeout is the
 * socket's (SO_RCVTIMEO, SO_SNDTIMEO), and closing the connection leaves the
 * socket open for the caller to close. Writing to a peer that has gone
 * raises SIGPIPE, which a caller ignores.
 *
 * The client half is here for the tests and for a proxy checking itself; the
 * restate program never links this, and reaches a proxy through curl.
 */
#ifndef RESTATE_TLSCONN_H
#define RESTATE_TLSCONN_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

struct rs_tls_config;
struct rs_tls;

/* The library and its version, for --version: "OpenSSL 3.5.5 ...". */
const char *rs_tls_library(void);

/*
 * A server's configuration: the certificate chain in `cert_file` (PEM, the
 * server's own first) and its private key in `key_file`. NULL, and why in
 * `err`, if either cannot be read or they do not belong together.
 */
struct rs_tls_config *rs_tls_server_config(const char *cert_file, const char *key_file,
                                           struct rs_buf *err);

/* A client's: trusting the certificate authorities in `ca_file` (PEM), or the
 * system's own where it is NULL, and checking the name the server is at. */
struct rs_tls_config *rs_tls_client_config(const char *ca_file, struct rs_buf *err);

void rs_tls_config_free(struct rs_tls_config *cfg);

/*
 * A server's configuration made to agree on its keys only by a post-quantum
 * key exchange: TLS 1.3 alone, with ML-KEM in each group it offers
 * (RS_TLS_POST_QUANTUM_GROUPS). A client that cannot is refused in the
 * handshake. Without it the library's own preference holds: hybrid ML-KEM
 * first, a classical group for a client without it. False, why in `err`.
 */
#define RS_TLS_POST_QUANTUM_GROUPS "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768"
bool rs_tls_require_post_quantum(struct rs_tls_config *cfg, struct rs_buf *err);
/* Back to the library's own preference, as a configuration is made: TLS 1.2
 * or later, hybrid ML-KEM first and a classical group for a client without
 * it. For a configuration whose requirement is lifted while it is in use. */
bool rs_tls_prefer_post_quantum(struct rs_tls_config *cfg, struct rs_buf *err);
/* The key exchange groups `cfg` offers or takes, OpenSSL's list ("X25519"),
 * in place of the library's own: false, why in `err`, if it knows none. */
bool rs_tls_set_groups(struct rs_tls_config *cfg, const char *groups, struct rs_buf *err);

/*
 * The handshake on the connected socket `fd`, as its server or as a client
 * of the server named `name`. NULL, and why in `err`, if it fails.
 */
struct rs_tls *rs_tls_accept(struct rs_tls_config *cfg, int fd, struct rs_buf *err);
struct rs_tls *rs_tls_connect(struct rs_tls_config *cfg, int fd, const char *name,
                              struct rs_buf *err);

/* Up to `len` bytes into `buf`: how many, 0 once the peer has closed, -1 on
 * an error (a connection cut without the peer closing it among them). */
long rs_tls_read(struct rs_tls *t, void *buf, size_t len);

/* All `len` bytes of `buf`, or false. */
bool rs_tls_write(struct rs_tls *t, const void *buf, size_t len);

/* What was agreed: "TLSv1.3", and "http/1.1" or "" if the client named no
 * protocol. */
const char *rs_tls_version(const struct rs_tls *t);
const char *rs_tls_alpn(const struct rs_tls *t);
/* The key exchange agreed, "X25519MLKEM768" say, or "" if it says none; and
 * whether it is a post-quantum one. */
const char *rs_tls_group(const struct rs_tls *t);
bool        rs_tls_post_quantum(const struct rs_tls *t);

/* Says so to the peer and frees `t`; the socket is the caller's to close. */
void rs_tls_close(struct rs_tls *t);

#endif /* RESTATE_TLSCONN_H */
