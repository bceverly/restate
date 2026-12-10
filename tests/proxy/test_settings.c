/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * proxy/conf.c, restate-proxy's settings file, and proxy/tlsseen.c, its
 * record of each client's key exchange.
 */
#include "test.h"

#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "conf.h"
#include "tlsseen.h"
#include "util.h"

static bool parse(const char *text, struct rs_proxy_conf *c, struct rs_buf *err)
{
    rs_buf_reset(err);
    return rs_proxy_conf_parse(text, strlen(text), c, err);
}

static void conf(const char *dir)
{
    struct rs_proxy_conf c;
    struct rs_buf        err;
    size_t               n;
    char                *path = rs_xasprintf("%s/proxy.conf", dir);

    rs_buf_init(&err);

    TEST_CASE("settings: the keys it has");
    CHECK_STR(rs_proxy_conf_keys(&n)[0], "post_quantum_tls");
    CHECK_INT((int)n, 1);

    TEST_CASE("settings: post_quantum_tls, with comments and blank lines");
    CHECK(parse("# managed\n\n  post_quantum_tls = require  \r\n", &c, &err));
    CHECK(c.post_quantum_tls_set && c.post_quantum_tls);
    CHECK(parse("post_quantum_tls=prefer", &c, &err));
    CHECK(c.post_quantum_tls_set && !c.post_quantum_tls);
    CHECK(parse("", &c, &err));
    CHECK(!c.post_quantum_tls_set);

    TEST_CASE("settings: what is not good is refused, saying where");
    c.post_quantum_tls_set = true;
    CHECK(!parse("post_quantum_tls require\n", &c, &err));
    CHECK_CONTAINS(err.data, "line 1: not \"key = value\"");
    CHECK(c.post_quantum_tls_set);
    CHECK(!parse("\nlisten = :443\n", &c, &err));
    CHECK_CONTAINS(err.data, "line 2: \"listen\" is not a key it has");
    CHECK(!parse("post_quantum_tls = always\n", &c, &err));
    CHECK_CONTAINS(err.data, "is \"always\", not prefer or require");
    CHECK(!parse("post_quantum_tls = require\npost_quantum_tls = prefer\n", &c, &err));
    CHECK_CONTAINS(err.data, "line 2: post_quantum_tls is given twice");
    rs_buf_reset(&err);
    CHECK(!rs_proxy_conf_parse("post_quantum_tls = require\0", 27, &c, &err));
    CHECK_CONTAINS(err.data, "NUL");

    TEST_CASE("settings: the file, there or not, and safely owned or not");
    rs_buf_reset(&err);
    CHECK(rs_proxy_conf_read(path, &c, &err));
    CHECK(!c.post_quantum_tls_set);
    rs_test_write(dir, "proxy.conf", "post_quantum_tls = require\n", 0644);
    CHECK(rs_proxy_conf_read(path, &c, &err));
    CHECK(c.post_quantum_tls);
    (void)chmod(path, 0666);
    CHECK(!rs_proxy_conf_read(path, &c, &err));
    CHECK_CONTAINS(err.data, "writable by no one else");
    (void)chmod(path, 0644);
    rs_buf_reset(&err);
    rs_test_write(dir, "proxy.conf", "post_quantum_tls = never\n", 0644);
    CHECK(!rs_proxy_conf_read(path, &c, &err));
    CHECK_CONTAINS(err.data, path);
    (void)unlink(path);
    rs_buf_reset(&err);
    CHECK(symlink("elsewhere", path) == 0);
    CHECK(!rs_proxy_conf_read(path, &c, &err));
    CHECK_CONTAINS(err.data, "a symlink");
    (void)unlink(path);
    rs_buf_reset(&err);
    CHECK(mkdir(path, 0755) == 0);
    CHECK(!rs_proxy_conf_read(path, &c, &err));
    (void)rmdir(path);
    {
        char *big = rs_xmalloc(RS_PROXY_CONF_MAX + 2);

        memset(big, '#', RS_PROXY_CONF_MAX + 1);
        big[RS_PROXY_CONF_MAX + 1] = '\0';
        rs_test_write(dir, "proxy.conf", big, 0644);
        free(big);
        rs_buf_reset(&err);
        CHECK(!rs_proxy_conf_read(path, &c, &err));
        CHECK_CONTAINS(err.data, "larger than 64 KiB");
        (void)unlink(path);
    }

    rs_buf_free(&err);
    free(path);
}

static void seen(const char *dir)
{
    struct rs_tls_seen *s = NULL;
    struct rs_tls_seen *back = NULL;
    struct rs_buf       err;
    struct rs_buf       out;
    size_t              n = 0;
    size_t              nback = 0;
    char               *file = rs_xasprintf("%s/%s", dir, RS_TLS_SEEN_FILE);

    rs_buf_init(&err);
    rs_buf_init(&out);

    TEST_CASE("tls-clients: which groups are post-quantum");
    CHECK(rs_tls_seen_post_quantum("X25519MLKEM768"));
    CHECK(rs_tls_seen_post_quantum("SecP384r1MLKEM1024"));
    CHECK(!rs_tls_seen_post_quantum("x25519"));
    CHECK(!rs_tls_seen_post_quantum(NULL));

    TEST_CASE("tls-clients: none recorded, and each client's last kept");
    CHECK(rs_tls_seen_load(dir, &s, &n, &err));
    CHECK_INT((int)n, 0);
    CHECK(rs_tls_seen_note(&s, &n, "web01", 1765000000, "TLSv1.3", "x25519", "10.0.0.5:1"));
    CHECK(rs_tls_seen_note(&s, &n, "db01", 1765000100, "TLSv1.3", "X25519MLKEM768",
                           "[fd00::1]:2"));
    CHECK(rs_tls_seen_note(&s, &n, "web01", 1765000200, "TLSv1.3", "X25519MLKEM768",
                           "10.0.0.5:3"));
    CHECK_INT((int)n, 2);
    CHECK_STR(s[0].group, "X25519MLKEM768");
    CHECK_STR(s[0].peer, "10.0.0.5:3");

    TEST_CASE("tls-clients: what cannot be a line is not noted");
    CHECK(!rs_tls_seen_note(&s, &n, ".hidden", 1, "TLSv1.3", "x25519", "p"));
    CHECK(!rs_tls_seen_note(&s, &n, "web02", 1, "TLS v1.3", "x25519", "p"));
    CHECK(!rs_tls_seen_note(&s, &n, "web02", 1, "TLSv1.3", "", "p"));
    CHECK(!rs_tls_seen_note(&s, &n, "web02", 1, "TLSv1.3", "x25519", "a\tb"));
    CHECK_INT((int)n, 2);

    TEST_CASE("tls-clients: kept in the staging directory, and read back");
    CHECK(rs_tls_seen_save(dir, s, n, &err));
    CHECK(rs_tls_seen_load(dir, &back, &nback, &err));
    CHECK_INT((int)nback, 2);
    CHECK(nback == 2 && strcmp(back[1].client, "db01") == 0 && back[1].when == 1765000100 &&
          strcmp(back[1].peer, "[fd00::1]:2") == 0);
    free(back);
    back = NULL;

    TEST_CASE("tls-clients: lines that are not one are passed over");
    rs_test_write(dir, RS_TLS_SEEN_FILE,
                  "web01 1765000000 TLSv1.3 x25519 10.0.0.5:1\n"
                  "short line\n"
                  "web02 -5 TLSv1.3 x25519 p\n"
                  "web03 soon TLSv1.3 x25519 p\n"
                  "web04 1 TLSv1.3 x25519 p extra\n"
                  "web05 1765000300 TLSv1.2 secp256r1 10.0.0.6:4",
                  0600);
    CHECK(rs_tls_seen_load(dir, &back, &nback, &err));
    CHECK_INT((int)nback, 2);
    CHECK(nback == 2 && strcmp(back[1].client, "web05") == 0);

    TEST_CASE("tls-clients: what --tls-clients says, and its JSON");
    rs_tls_seen_report(back, nback, false, &out);
    CHECK_CONTAINS(out.data, "web01: x25519 (classical, TLSv1.3), last seen 2025-12-06T05:46:40Z "
                   "from 10.0.0.5:1");
    rs_buf_reset(&out);
    rs_tls_seen_report(s, n, true, &out);
    CHECK_CONTAINS(out.data, "\"schema\": 1");
    CHECK_CONTAINS(out.data, "{\"client\": \"web01\", \"group\": \"X25519MLKEM768\", "
                   "\"post_quantum\": true, \"tls_version\": \"TLSv1.3\", "
                   "\"last_seen\": \"2025-12-06T05:50:00Z\", \"peer\": \"10.0.0.5:3\"}");
    free(back);

    TEST_CASE("tls-clients: a record that cannot be read, or kept");
    (void)unlink(file);
    CHECK(mkdir(file, 0700) == 0);
    rs_buf_reset(&err);
    CHECK(!rs_tls_seen_load(dir, &back, &nback, &err));
    CHECK_CONTAINS(err.data, "not a regular file");
    rs_buf_reset(&err);
    CHECK(!rs_tls_seen_save(dir, s, n, &err));
    CHECK_CONTAINS(err.data, RS_TLS_SEEN_FILE);
    (void)rmdir(file);
    rs_buf_reset(&err);
    CHECK(!rs_tls_seen_save("/nonexistent", s, n, &err));
    CHECK_CONTAINS(err.data, "/nonexistent");

    free(s);
    free(file);
    rs_buf_free(&out);
    rs_buf_free(&err);
}

void test_settings(void)
{
    char *dir = rs_test_tmpdir();

    conf(dir);
    seen(dir);
    rs_test_rmtree(dir);
    free(dir);
}
