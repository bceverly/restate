/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * restate-proxy -- restate's repositories over HTTPS (docs/proxy-protocol.md).
 *
 * --serve runs the server (server.h). The rest is what an administrator
 * needs to set one up, and needs no server running: checking the grants in
 * proxy.d, making a client's token, and making a rebuild's grant for one
 * restore of one snapshot (docs/rebuild-from-proxy.md).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "conf.h"
#include "grant.h"
#include "repo.h"
#include "restate.h"
#include "server.h"
#include "sha256.h"
#include "tlsconn.h"
#include "tlsseen.h"
#include "token.h"
#include "util.h"

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define GRANTS_DIR RS_PROXY_GRANTS

static void complain(const char *fmt, ...) RESTATE_PRINTF(1, 2);

static void complain(const char *fmt, ...)
{
    va_list ap;

    (void)fflush(stdout);
    (void)fputs("restate-proxy: ", stderr);
    va_start(ap, fmt);
    (void)vfprintf(stderr, fmt, ap); /* Flawfinder: ignore -- checked by RESTATE_PRINTF */
    va_end(ap);
    (void)fputc('\n', stderr);
}

/* Cleared through a volatile pointer, so that a store never read again is
 * not optimized away. */
static void wipe(void *p, size_t n)
{
    volatile unsigned char *v = p;

    while (n-- > 0)
    {
        *v++ = 0;
    }
}

static void usage(FILE *out)
{
    (void)fprintf(out,
                  "usage: restate-proxy --serve [--listen HOST:PORT]... [--cert FILE]\n"
                  "                     [--key FILE] [--grants DIR] [--max-connections N]\n"
                  "                     [--idle-timeout SECONDS] [--max-sessions N]\n"
                  "                     [--lease SECONDS] [--staging DIR] [--max-staging MIB]\n"
                  "                     [--quota-hook PROGRAM] [--post-quantum-tls MODE]\n"
                  "                     [--config FILE]\n"
                  "       restate-proxy --check-grants [DIR] [--json]\n"
                  "       restate-proxy --tls-clients [--staging DIR] [--json]\n"
                  "       restate-proxy --new-token FILE\n"
                  "       restate-proxy --restore-grant CLIENT --repository DIR --snapshot NAME\n"
                  "                     --token-file FILE [--hours N] [--label TEXT]\n"
                  "                     [--grants DIR]\n"
                  "       restate-proxy --features | --version | --help\n"
                  "\n"
                  "  --serve               serve the repositories the grants allow over HTTPS,\n"
                  "                        until SIGTERM; SIGHUP reads the grants again\n"
                  "  --listen HOST:PORT    where: [ADDRESS]:PORT for IPv6, :PORT for every\n"
                  "                        address (:" RS_PROXY_PORT ", the default); repeatable\n"
                  "  --cert FILE           the certificate chain, PEM (" RS_PROXY_CERT ")\n"
                  "  --key FILE            its private key, PEM, unencrypted (" RS_PROXY_KEY ")\n"
                  "  --grants DIR          the grants (" GRANTS_DIR ")\n"
                  "  --max-connections N   connections served at once (64)\n"
                  "  --idle-timeout SECONDS\n"
                  "                        how long a connection may say nothing (60)\n"
                  "  --max-sessions N      sessions open at once (64)\n"
                  "  --lease SECONDS       how long a session lasts idle, unrenewed (300)\n"
                  "  --staging DIR         where uploads wait to be committed\n"
                  "                        (" RS_PROXY_STAGING ")\n"
                  "  --max-staging MIB     the most one session's staging may hold (4096)\n"
                  "  --quota-hook PROGRAM  asked before an append session and each upload\n"
                  "                        whether the client may store more: exit 0 yes, 1 no\n"
                  "  --post-quantum-tls MODE\n"
                  "                        prefer (the default): a post-quantum key exchange\n"
                  "                        (X25519MLKEM768) with a client that can, a classical\n"
                  "                        one, logged as tls-classical, with one that cannot;\n"
                  "                        require: TLS 1.3 with ML-KEM only, the rest refused;\n"
                  "                        given, it wins over the settings file's\n"
                  "  --config FILE         the settings file (" RS_PROXY_CONF "), lines of\n"
                  "                        \"key = value\": post_quantum_tls = prefer|require;\n"
                  "                        read again on SIGHUP and whenever it changes\n"
                  "  --check-grants [DIR]  read every grant in DIR (" GRANTS_DIR ")\n"
                  "                        as the proxy would, and say what is wrong\n"
                  "                        with each; exit 2 if one is not good\n"
                  "  --tls-clients         the key exchange each client last made, post-quantum\n"
                  "                        or classical, as the proxy using the staging DIR\n"
                  "                        (" RS_PROXY_STAGING ") recorded it\n"
                  "  --json                say it as JSON, schema 1\n"
                  "  --new-token FILE      write a new client token into FILE, which must\n"
                  "                        not exist, and print its token_sha256 line\n"
                  "  --restore-grant CLIENT\n"
                  "                        a grant for one restore of one snapshot, read only,\n"
                  "                        for N hours (24, at most 168): its token into\n"
                  "                        --token-file, which must not exist, and the grant\n"
                  "                        DIR/CLIENT.conf, which must not either\n"
                  "  --features            what this proxy reads and does, as JSON: the\n"
                  "                        grant keys it knows, for a program writing grants\n"
                  "  --version             print the version and the TLS library\n"
                  "  --help                print this\n");
}

static int finish(int status)
{
    if (fflush(stdout) != 0 || ferror(stdout))
    {
        complain("writing the output: %s", strerror(errno));
        return RESTATE_EXIT_TROUBLE;
    }
    return status;
}

/*
 * What this proxy reads and does, as JSON, schema 1: for a program that
 * writes grants, the keys it may write -- this proxy's, which need not be
 * those of the restate beside it (restate features), if one was upgraded
 * and not the other.
 */
static int features(void)
{
    const char *const *keys;
    size_t             n;
    size_t             i;

    (void)printf("{\"schema\": 1, \"version\": \"%s\", \"protocol\": 1, \"grant_keys\": [",
                 RESTATE_VERSION);
    keys = rs_grant_keys(&n);
    for (i = 0; i < n; i++)
    {
        (void)printf("%s\"%s\"", i > 0 ? ", " : "", keys[i]);
    }
    /* post_quantum_marker: from 5.6.0.15, the line marking a repository as
     * holding post-quantum sealed files is added to its marker in place, so
     * one whose directory the proxy only adds to (chattr +a, a deny-delete
     * ACL) takes them too. */
    /* rekey_sums: after 6.0.0.9, a rekey of a pack's content writes its
     * .sum again with it.
     * rekey_rewrap: after 6.0.0.12, a rekey session takes a header made
     * again for a file sealed already to other keys (Restate-Takes:
     * rewrap): the move from one post-quantum key to another.
     * rekey_protected: from 6.0, a rekey of a file this account cannot
     * replace -- a repository made ready for machines only to add to, or
     * protected -- is staged for the storage host's root (rekey --apply)
     * and answered 202. */
    (void)printf("], \"restore_grant\": true, \"post_quantum_marker\": true, "
                 "\"rekey_protected\": true, \"rekey_apply_dirs\": true, "
                 "\"rekey_sums\": true, \"rekey_rewrap\": true, "
                 "\"post_quantum_tls\": \"%s\", "
                 "\"config\": \"%s\", \"config_keys\": [", RS_TLS_POST_QUANTUM_GROUPS,
                 RS_PROXY_CONF);
    keys = rs_proxy_conf_keys(&n);
    for (i = 0; i < n; i++)
    {
        (void)printf("%s\"%s\"", i > 0 ? ", " : "", keys[i]);
    }
    /* From 5.4, a snapshot's second, post-quantum signature (index.sig.pq) is
     * taken with the rest of it: a restate dual-signing sends one. */
    /* From 5.5, a rekey session takes a rekeyed snapshot's signatures, made
     * again over its new index (Restate-Takes: signatures). */
    /* From 5.5, a request in a session that is gone is answered 404 with
     * the reason session-expired, not not-found. */
    (void)printf("], \"tls_clients\": true, \"dual_signatures\": true, "
                 "\"rekey_resign\": true, \"session_expired\": true}\n");
    return finish(RESTATE_EXIT_OK);
}

static int check_grants(const char *dir, bool json)
{
    struct rs_grant_checked *c = NULL;
    struct rs_buf            err;
    struct rs_buf            out;
    size_t                   n = 0;
    size_t                   i;
    int                      status = RESTATE_EXIT_OK;

    rs_buf_init(&err);
    if (!rs_grants_check(dir, &c, &n, &err))
    {
        complain("%s", err.data);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    rs_buf_init(&out);
    rs_grants_report(c, n, json, &out);
    (void)fwrite(out.data, 1, out.len, stdout);
    rs_buf_free(&out);
    for (i = 0; i < n; i++)
    {
        if (!c[i].ok)
        {
            status = RESTATE_EXIT_TROUBLE;
        }
    }
    rs_grants_checked_free(c, n);
    return finish(status);
}

/* What the proxy using `staging` recorded of each client's key exchange. */
static int tls_clients(const char *staging, bool json)
{
    struct rs_tls_seen *seen = NULL;
    struct rs_buf       err;
    struct rs_buf       out;
    size_t              n = 0;

    rs_buf_init(&err);
    if (!rs_tls_seen_load(staging, &seen, &n, &err))
    {
        complain("%s", err.data);
        rs_buf_free(&err);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_buf_free(&err);
    rs_buf_init(&out);
    rs_buf_add(&out, "", 0);
    rs_tls_seen_report(seen, n, json, &out);
    (void)fwrite(out.data, 1, out.len, stdout);
    rs_buf_free(&out);
    free(seen);
    return finish(RESTATE_EXIT_OK);
}

/*
 * A token into `file`, created for this alone and readable only by its
 * owner; on standard output, the line its grant needs. The token itself is
 * never printed, so that it is in no terminal's scrollback and no log.
 */
static int new_token(const char *file)
{
    char   token[RS_TOKEN_SIZE];
    char   hex[RS_SHA256_HEX_SIZE];
    char   line[RS_TOKEN_SIZE + 1];
    int    fd;
    size_t len;

    if (!rs_token_new(token))
    {
        complain("making a token: the system's random source could not be read");
        return RESTATE_EXIT_TROUBLE;
    }
    fd = open(file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
    {
        complain("%s: %s", file, strerror(errno));
        return RESTATE_EXIT_TROUBLE;
    }
    len = (size_t)snprintf(line, sizeof line, "%s\n", token);
    if (write(fd, line, len) != (ssize_t)len || fsync(fd) != 0)
    {
        complain("%s: %s", file, strerror(errno));
        (void)close(fd);
        (void)unlink(file);
        return RESTATE_EXIT_TROUBLE;
    }
    if (close(fd) != 0)
    {
        complain("%s: %s", file, strerror(errno));
        (void)unlink(file);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_sha256_hex(token, RS_TOKEN_LEN, hex);
    wipe(token, sizeof token);
    wipe(line, sizeof line);
    (void)printf("token_sha256 = %s\n", hex);
    return finish(RESTATE_EXIT_OK);
}

/* The most hours a rebuild's grant lasts: a week. */
#define RESTORE_HOURS_MAX 168u

struct restore_grant {
    const char *client;
    const char *repository;
    const char *snapshot;
    const char *token_file;
    const char *label;
    const char *grants;
    unsigned    hours;
};

static bool number(const char *s, unsigned max, unsigned *out);

/* Whether `dir` holds the snapshot `name` -- its index, and the pack list a
 * grant for it alone serves its packs by -- saying why not. */
static bool restorable(const char *dir, const char *name)
{
    char       *index = rs_xasprintf("%s/snapshots/%s/index.json.gz", dir, name);
    char       *packs = rs_xasprintf("%s/snapshots/%s/packs", dir, name);
    struct stat st;
    bool        ok = false;

    if (!rs_repo_is(dir))
    {
        complain("--repository %s: not a restate repository", dir);
    } else if (lstat(index, &st) != 0 || !S_ISREG(st.st_mode))
    {
        complain("--snapshot %s: %s has no such snapshot (restate snapshots %s lists them)",
                 name, dir, dir);
    } else if (lstat(packs, &st) != 0 || !S_ISREG(st.st_mode))
    {
        complain("--snapshot %s: it has no pack list -- it was written before restate 2.0 -- "
                 "so a grant for it alone could serve none of its content", name);
    } else
    {
        ok = true;
    }
    free(index);
    free(packs);
    return ok;
}

/* `text` written whole into the new file `path`, mode `mode`, and synced:
 * false, having said why, with nothing left of it. */
static bool write_new(const char *path, const char *text, mode_t mode)
{
    int    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    size_t len = strlen(text);
    bool   ok = fd >= 0 && fchmod(fd, mode) == 0 && write(fd, text, len) == (ssize_t)len &&
              fsync(fd) == 0;

    if (!ok)
    {
        complain("%s: %s", path, strerror(errno));
    }
    if (fd >= 0 && close(fd) != 0 && ok)
    {
        complain("%s: %s", path, strerror(errno));
        ok = false;
    }
    if (!ok && fd >= 0)
    {
        (void)unlink(path);
    }
    return ok;
}

/*
 * A rebuild's grant: a new token into its file, and the grant -- read only,
 * the one snapshot, once, two sessions at once at the most, and expiring
 * `hours` from now -- written beside its name and linked into place, so
 * that neither one there already nor the proxy reading half of it can be.
 * The token is never printed; the grant's file name is.
 */
static int restore_grant(const struct restore_grant *rg)
{
    char            token[RS_TOKEN_SIZE];
    char            hex[RS_SHA256_HEX_SIZE];
    char            until[32];
    char           *line;
    char           *text;
    char           *conf;
    char           *tmp;
    struct rs_grant g;
    struct rs_buf   why;
    struct tm       tm;
    struct stat     st;
    time_t          when = time(NULL) + (time_t)rg->hours * 3600;
    int             status = RESTATE_EXIT_TROUBLE;

    if (!rs_grant_client_valid(rg->client))
    {
        complain("--restore-grant: \"%s\" is not a client's name (1 to 64 of A-Z a-z 0-9 . _ "
                 "-, not beginning with . or -)", rg->client);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!rs_repo_name_valid(rg->snapshot))
    {
        complain("--snapshot: \"%s\" is not a snapshot's name", rg->snapshot);
        return RESTATE_EXIT_TROUBLE;
    }
    if (rg->repository[0] != '/')
    {
        complain("--repository: \"%s\" is not an absolute path", rg->repository);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!restorable(rg->repository, rg->snapshot))
    {
        return RESTATE_EXIT_TROUBLE;
    }
    conf = rs_xasprintf("%s/%s.conf", rg->grants, rg->client);
    tmp = rs_xasprintf("%s/.%s.conf.tmp", rg->grants, rg->client);
    if (lstat(conf, &st) == 0)
    {
        complain("%s: a grant for %s is there already; remove it first, or choose another "
                 "client's name", conf, rg->client);
        free(conf);
        free(tmp);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!gmtime_r(&when, &tm) || strftime(until, sizeof(until), "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
    {
        complain("the time %d hours from now cannot be written", (int)rg->hours);
        free(conf);
        free(tmp);
        return RESTATE_EXIT_TROUBLE;
    }
    if (!rs_token_new(token))
    {
        complain("making a token: the system's random source could not be read");
        free(conf);
        free(tmp);
        return RESTATE_EXIT_TROUBLE;
    }
    rs_sha256_hex(token, RS_TOKEN_LEN, hex);
    line = rs_xasprintf("%s\n", token);
    text = rs_xasprintf("# Written by restate-proxy --restore-grant: one restore of one snapshot.\n"
                        "repository   = %s\n"
                        "operations   = read\n"
                        "snapshot     = %s\n"
                        "once         = true\n"
                        "max_sessions = 2\n"
                        "token_sha256 = %s\n"
                        "expires      = %s\n"
                        "%s%s%s",
                        rg->repository, rg->snapshot, hex, until,
                        rg->label ? "label        = " : "", rg->label ? rg->label : "",
                        rg->label ? "\n" : "");
    rs_buf_init(&why);
    /* Read back as the proxy will read it: a label it would refuse, a
     * repository path it would, is said now. */
    if (!rs_grant_parse(rg->client, text, strlen(text), &g, &why))
    {
        complain("the grant would not be read: %s", why.data ? why.data : "");
    } else if (write_new(rg->token_file, line, 0600))
    {
        (void)unlink(tmp);
        if (write_new(tmp, text, 0644))
        {
            if (link(tmp, conf) == 0)
            {
                (void)printf("%s\n", conf);
                status = finish(RESTATE_EXIT_OK);
            } else
            {
                complain("%s: %s", conf, strerror(errno));
            }
            (void)unlink(tmp);
        }
        if (status != RESTATE_EXIT_OK)
        {
            (void)unlink(rg->token_file);
        }
    }
    rs_grant_free(&g);
    rs_buf_free(&why);
    wipe(token, sizeof token);
    wipe(line, strlen(line));
    free(line);
    free(text);
    free(conf);
    free(tmp);
    return status;
}

/* `s` as a number from 1 to `max`, or false. */
static bool number(const char *s, unsigned max, unsigned *out)
{
    unsigned long v = 0;
    size_t        i;

    if (!s[0] || strlen(s) > 9 || strspn(s, "0123456789") != strlen(s))
    {
        return false;
    }
    for (i = 0; s[i]; i++)
    {
        v = v * 10 + (unsigned long)(s[i] - '0');
    }
    if (v == 0 || v > max)
    {
        return false;
    }
    *out = (unsigned)v;
    return true;
}

/* An option's value, as "--NAME VALUE" or "--NAME=VALUE": NULL, said, if
 * argv[*i] is not --NAME or has no value. */
static const char *value_of(int argc, char **argv, int *i, const char *name, bool *matched)
{
    size_t len = strlen(name);

    *matched = false;
    if (strncmp(argv[*i], name, len) != 0)
    {
        return NULL;
    }
    if (argv[*i][len] == '=')
    {
        *matched = true;
        return argv[*i] + len + 1;
    }
    if (argv[*i][len] != '\0')
    {
        return NULL;
    }
    *matched = true;
    if (*i + 1 >= argc)
    {
        complain("%s needs a value", name);
        return NULL;
    }
    return argv[++*i];
}

static int serve(int argc, char **argv)
{
    struct rs_proxy_options o;
    const char            **listen = rs_xcalloc((size_t)argc, sizeof(*listen));
    int                     i;
    int                     status;

    memset(&o, 0, sizeof(o));
    o.cert = RS_PROXY_CERT;
    o.key = RS_PROXY_KEY;
    o.grants = GRANTS_DIR;
    o.max_connections = RS_PROXY_MAX_CONNECTIONS;
    o.idle_timeout = RS_PROXY_IDLE_TIMEOUT;
    for (i = 2; i < argc; i++)
    {
        static const char *const names[] = { "--listen",          "--cert",
                                             "--key",             "--grants",
                                             "--max-connections", "--idle-timeout",
                                             "--max-sessions",    "--lease",
                                             "--staging",         "--max-staging",
                                             "--quota-hook",      "--post-quantum-tls",
                                             "--config" };
        static const unsigned    most[] = { 0, 0, 0, 0, 100000u, 86400u, 100000u, 86400u, 0,
                                            1048576u, 0, 0, 0 };
        const char              *v = NULL;
        bool                     matched = false;
        size_t                   k;

        for (k = 0; k < sizeof(names) / sizeof(names[0]) && !matched; k++)
        {
            v = value_of(argc, argv, &i, names[k], &matched);
        }
        k--;
        if (!matched)
        {
            complain("--serve: unexpected %s", argv[i]);
            usage(stderr);
            free(listen);
            return RESTATE_EXIT_TROUBLE;
        }
        if (!v || !v[0])
        {
            complain("%s needs a value", names[k]);
            free(listen);
            return RESTATE_EXIT_TROUBLE;
        }
        if (k == 0)
        {
            listen[o.nlisten++] = v;
        } else if (k == 1)
        {
            o.cert = v;
        } else if (k == 2)
        {
            o.key = v;
        } else if (k == 3)
        {
            o.grants = v;
        } else if (k == 8)
        {
            o.staging = v;
        } else if (k == 10)
        {
            o.quota_hook = v;
        } else if (k == 11)
        {
            if (strcmp(v, "require") != 0 && strcmp(v, "prefer") != 0)
            {
                complain("%s: \"%s\" is not prefer or require", names[k], v);
                free(listen);
                return RESTATE_EXIT_TROUBLE;
            }
            o.post_quantum_tls = strcmp(v, "require") == 0;
            o.post_quantum_tls_given = true;
        } else if (k == 12)
        {
            o.config = v;
        } else if (k == 9)
        {
            unsigned mib = 0;

            if (!number(v, most[k], &mib))
            {
                complain("%s: \"%s\" is not a number from 1 to %u", names[k], v, most[k]);
                free(listen);
                return RESTATE_EXIT_TROUBLE;
            }
            o.max_staging = (uint64_t)mib * 1024 * 1024;
        } else
        {
            unsigned *into[] = { NULL, NULL, NULL, NULL, &o.max_connections, &o.idle_timeout,
                                 &o.max_sessions, &o.lease };

            if (!number(v, most[k], into[k]))
            {
                complain("%s: \"%s\" is not a number from 1 to %u", names[k], v, most[k]);
                free(listen);
                return RESTATE_EXIT_TROUBLE;
            }
        }
    }
    o.listen = listen;
    status = rs_proxy_run(&o);
    free(listen);
    return status;
}

int main(int argc, char **argv)
{
    (void)umask(077);

    if (argc == 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0))
    {
        usage(stdout);
        return finish(RESTATE_EXIT_OK);
    }
    if (argc == 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0))
    {
        (void)printf("restate-proxy %s (protocol 1, %s)\n", RESTATE_VERSION, rs_tls_library());
        return finish(RESTATE_EXIT_OK);
    }
    if (argc == 2 && strcmp(argv[1], "--features") == 0)
    {
        return features();
    }
    if (argc >= 2 && strcmp(argv[1], "--serve") == 0)
    {
        return serve(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "--check-grants") == 0)
    {
        const char *dir = NULL;
        bool        json = false;
        int         i;

        for (i = 2; i < argc; i++)
        {
            if (strcmp(argv[i], "--json") == 0 && !json)
            {
                json = true;
            } else if (argv[i][0] != '-' && !dir)
            {
                dir = argv[i];
            } else
            {
                complain("--check-grants: unexpected %s", argv[i]);
                usage(stderr);
                return RESTATE_EXIT_TROUBLE;
            }
        }
        return check_grants(dir ? dir : GRANTS_DIR, json);
    }
    if (argc >= 2 && strcmp(argv[1], "--tls-clients") == 0)
    {
        const char *staging = NULL;
        bool        json = false;
        int         i;

        for (i = 2; i < argc; i++)
        {
            if (strcmp(argv[i], "--json") == 0 && !json)
            {
                json = true;
            } else if (strcmp(argv[i], "--staging") == 0 && !staging && i + 1 < argc &&
                       argv[i + 1][0])
            {
                staging = argv[++i];
            } else
            {
                complain("--tls-clients: unexpected %s", argv[i]);
                usage(stderr);
                return RESTATE_EXIT_TROUBLE;
            }
        }
        return tls_clients(staging ? staging : RS_PROXY_STAGING, json);
    }
    if (argc == 3 && strcmp(argv[1], "--new-token") == 0 && argv[2][0] != '\0')
    {
        return new_token(argv[2]);
    }
    if (argc >= 3 && strcmp(argv[1], "--restore-grant") == 0)
    {
        struct restore_grant rg;
        int                  i;

        memset(&rg, 0, sizeof(rg));
        rg.client = argv[2];
        rg.grants = GRANTS_DIR;
        rg.hours = 24;
        /* Each option with its value: two at a time. */
        for (i = 3; i < argc; i += 2)
        {
            const char *opt = argv[i];
            const char *v = i + 1 < argc ? argv[i + 1] : NULL;
            const char **to = strcmp(opt, "--repository") == 0   ? &rg.repository
                              : strcmp(opt, "--snapshot") == 0   ? &rg.snapshot
                              : strcmp(opt, "--token-file") == 0 ? &rg.token_file
                              : strcmp(opt, "--label") == 0      ? &rg.label
                              : strcmp(opt, "--grants") == 0     ? &rg.grants
                                                                 : NULL;

            if (!v)
            {
                complain("--restore-grant: %s needs a value", opt);
                return RESTATE_EXIT_TROUBLE;
            }
            if (strcmp(opt, "--hours") == 0)
            {
                if (!number(v, RESTORE_HOURS_MAX, &rg.hours))
                {
                    complain("--hours: not a number from 1 to %u", RESTORE_HOURS_MAX);
                    return RESTATE_EXIT_TROUBLE;
                }
            } else if (to)
            {
                *to = v;
            } else
            {
                complain("--restore-grant: unexpected %s", opt);
                usage(stderr);
                return RESTATE_EXIT_TROUBLE;
            }
        }
        if (!rg.repository || !rg.snapshot || !rg.token_file)
        {
            complain("--restore-grant needs --repository, --snapshot and --token-file");
            return RESTATE_EXIT_TROUBLE;
        }
        return restore_grant(&rg);
    }
    usage(stderr);
    return RESTATE_EXIT_TROUBLE;
}
