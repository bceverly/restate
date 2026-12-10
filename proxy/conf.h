/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * restate-proxy's own settings file, /etc/restate/proxy.conf: what a program
 * managing the proxy (SysManage, say) writes, rather than the service's
 * command line, which each platform keeps somewhere else. Lines of
 * "key = value", as a grant's are; '#' begins a comment. The proxy reads it
 * as it starts, again on SIGHUP, and again whenever it changes, as it does
 * its grants. An option given on the command line wins over the file.
 *
 *   post_quantum_tls = prefer | require      (--post-quantum-tls)
 *
 * The file has to be a regular file, root's (or the proxy's user's), and
 * writable by no one else: a setting that can lift the requirement of a
 * post-quantum key exchange is not one anybody may write.
 */
#ifndef RESTATE_PROXY_CONF_H
#define RESTATE_PROXY_CONF_H

#include <stdbool.h>
#include <stddef.h>

#include "util.h"

#define RS_PROXY_CONF "/etc/restate/proxy.conf"

/* The most a settings file may hold. */
#define RS_PROXY_CONF_MAX 65536

struct rs_proxy_conf {
    bool post_quantum_tls_set;  /* the file says post_quantum_tls */
    bool post_quantum_tls;      /* and it says require */
};

/* The keys the file may have, in order, for --features. */
const char *const *rs_proxy_conf_keys(size_t *n);

/* The settings in `text`, `len` bytes, into *out: false, and why -- "line N:
 * ..." -- in `err`, if they are not all good, and *out is then untouched. */
bool rs_proxy_conf_parse(const char *text, size_t len, struct rs_proxy_conf *out,
                         struct rs_buf *err);

/* The file at `path` read into *out: true with nothing set if there is no
 * such file; false, and why in `err` (naming it), if it cannot be read, is
 * not safely owned, or is not good. */
bool rs_proxy_conf_read(const char *path, struct rs_proxy_conf *out, struct rs_buf *err);

#endif /* RESTATE_PROXY_CONF_H */
