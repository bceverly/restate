/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * The key exchange each client last made: what the listener records as a
 * connection is bound to its client, and keeps in STAGING/.tls-clients, so
 * that the clients still classical can be named -- restate-proxy
 * --tls-clients -- before a post-quantum key exchange is required of them.
 *
 * The file holds a line for each client, "CLIENT WHEN VERSION GROUP PEER":
 * WHEN in seconds since the epoch, GROUP OpenSSL's name for the group
 * ("X25519MLKEM768", "x25519") or "none". It is the listener's alone; a line
 * that is not one is passed over as it is read.
 */
#ifndef RESTATE_PROXY_TLSSEEN_H
#define RESTATE_PROXY_TLSSEEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "grant.h"
#include "util.h"

#define RS_TLS_SEEN_FILE ".tls-clients"

struct rs_tls_seen {
    char    client[RS_GRANT_CLIENT_MAX + 1];
    int64_t when;
    char    version[16];
    char    group[48];
    char    peer[64];
};

/* Whether `group` is a post-quantum key exchange: a hybrid with ML-KEM. */
bool rs_tls_seen_post_quantum(const char *group);

/* What STAGING/.tls-clients holds, into *out (n of them): true with none
 * if there is no such file; false, and why in `err`, if it cannot be read. */
bool rs_tls_seen_load(const char *staging, struct rs_tls_seen **out, size_t *n,
                      struct rs_buf *err);

/* All `n` written as STAGING/.tls-clients, in place of what was there:
 * false, and why in `err`, if it could not be. */
bool rs_tls_seen_save(const char *staging, const struct rs_tls_seen *s, size_t n,
                      struct rs_buf *err);

/* `client`'s entry made what its connection at `when` made it, added if it
 * has none. False, with nothing changed, if a word is not one a line can
 * hold (empty, too long, or with a blank or a control character in it). */
bool rs_tls_seen_note(struct rs_tls_seen **s, size_t *n, const char *client, int64_t when,
                      const char *version, const char *group, const char *peer);

/* What --tls-clients says of them: a line each, or JSON, schema 1. */
void rs_tls_seen_report(const struct rs_tls_seen *s, size_t n, bool json, struct rs_buf *out);

#endif /* RESTATE_PROXY_TLSSEEN_H */
