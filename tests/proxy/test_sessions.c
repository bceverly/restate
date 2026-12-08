/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * proxy/sessions.c: the table of sessions, against repositories made here,
 * at times the tests choose.
 */
#include "test.h"

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "grant.h"
#include "sessions.h"
#include "sha256.h"
#include "util.h"

#define TOKEN "rsp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

static struct rs_buf logged;

static void keep_line(void *ctx, const char *line)
{
    (void)ctx;
    rs_buf_addf(&logged, "%s\n", line);
}

/* A repository of `version` at DIR/NAME, with its lock files. */
static char *make_repo(const char *dir, const char *name, int version)
{
    char *repo = rs_xasprintf("%s/%s", dir, name);

    CHECK(mkdir(repo, 0755) == 0);
    rs_test_write(repo, "restate-repository",
                  version == 1 ? "restate-repository 1\n"
                               : "restate-repository 2\nid 0123456789abcdef0123456789abcdef\n",
                  0644);
    rs_test_write(repo, "lock", "", 0644);
    rs_test_write(repo, "readers", "", 0644);
    {
        char *packs = rs_xasprintf("%s/packs", repo);

        CHECK(mkdir(packs, 0755) == 0);
        free(packs);
    }
    return repo;
}

/* `client`'s grant of `ops` to `repo`. */
static void grant_of(const char *client, const char *repo, const char *ops, struct rs_grant *g)
{
    char          hex[RS_SHA256_HEX_SIZE];
    char         *text;
    struct rs_buf err;

    rs_sha256_hex(TOKEN, strlen(TOKEN), hex);
    text = rs_xasprintf("repository = %s\noperations = %s\ntoken_sha256 = %s\n", repo, ops, hex);
    rs_buf_init(&err);
    memset(g, 0, sizeof(*g));
    CHECK(rs_grant_parse(client, text, strlen(text), g, &err));
    rs_buf_free(&err);
    free(text);
}

void test_sessions(void)
{
    char                   *dir = rs_test_tmpdir();
    char                   *repo = make_repo(dir, "r", 2);
    char                   *old = make_repo(dir, "old", 1);
    char                   *none = rs_xasprintf("%s/none", dir);
    char                   *staging = rs_xasprintf("%s/staging", dir);
    struct rs_grant         rw;
    struct rs_grant         ro;
    struct rs_grant         other;
    struct rs_grant         v1;
    struct rs_grant         missing;
    struct rs_sessions     *s;
    struct rs_proxy_session found;
    struct rs_buf           why;
    char                    a[RS_SESSION_LEN + 1];
    char                    b[RS_SESSION_LEN + 1];
    char                    c[RS_SESSION_LEN + 1];

    grant_of("web01", repo, "read, append", &rw);
    grant_of("ro", repo, "read", &ro);
    grant_of("db01", repo, "append", &other);
    grant_of("web02", old, "read, append", &v1);
    grant_of("web03", none, "read", &missing);
    rs_buf_init(&logged);
    rs_buf_init(&why);
    CHECK(mkdir(staging, 0700) == 0);
    s = rs_sessions_new(3, 10, staging, keep_line, NULL);

    TEST_CASE("sessions: the kinds there are, by their words");
    {
        enum rs_proxy_kind k = RS_PROXY_LOOK;

        CHECK(rs_proxy_kind_of("append\n", 7, &k) && k == RS_PROXY_APPEND);
        CHECK(rs_proxy_kind_of("read", 4, &k) && k == RS_PROXY_READ);
        CHECK(rs_proxy_kind_of("look", 4, &k) && k == RS_PROXY_LOOK);
        CHECK(!rs_proxy_kind_of("write", 5, &k) && !rs_proxy_kind_of("", 0, &k));
        CHECK(!rs_proxy_kind_of("read\n\n", 6, &k));
        CHECK_STR(rs_proxy_kind_name(RS_PROXY_APPEND), "append");
    }

    TEST_CASE("sessions: opened as each grant allows, each with its locks");
    CHECK_INT(rs_sessions_open(s, &rw, RS_PROXY_APPEND, 1000, a, &why), 201);
    CHECK_INT((long long)strlen(a), RS_SESSION_LEN);
    CHECK_INT((long long)strspn(a, "0123456789abcdef"), RS_SESSION_LEN);
    CHECK_CONTAINS(logged.data, "session-open client=web01 kind=append");
    /* The lock is the repository's: a second capture is busy. */
    CHECK_INT(rs_sessions_open(s, &other, RS_PROXY_APPEND, 1000, b, &why), 423);
    CHECK_INT(rs_sessions_open(s, &ro, RS_PROXY_APPEND, 1000, b, &why), 403);
    CHECK_INT(rs_sessions_open(s, &other, RS_PROXY_READ, 1000, b, &why), 403);
    CHECK_INT(rs_sessions_open(s, &ro, RS_PROXY_READ, 1000, b, &why), 201);
    CHECK_INT(rs_sessions_open(s, &other, RS_PROXY_LOOK, 1000, c, &why), 201);
    CHECK(strcmp(a, b) != 0 && strcmp(b, c) != 0);
    CHECK_INT((long long)rs_sessions_count(s), 3);
    /* Full. */
    CHECK_INT(rs_sessions_open(s, &ro, RS_PROXY_LOOK, 1000, c, &why), 503);
    CHECK_INT(rs_sessions_end(s, "db01", c, 1001), 204);

    TEST_CASE("sessions: a version 1 repository, and one that is not there");
    CHECK_INT(rs_sessions_open(s, &v1, RS_PROXY_APPEND, 1000, c, &why), 409);
    CHECK_INT(rs_sessions_open(s, &v1, RS_PROXY_READ, 1000, c, &why), 201);
    CHECK_INT(rs_sessions_end(s, "web02", c, 1000), 204);
    rs_buf_reset(&why);
    CHECK_INT(rs_sessions_open(s, &missing, RS_PROXY_READ, 1000, c, &why), 500);
    CHECK_CONTAINS(why.data, none);
    rs_buf_reset(&why);
    rs_sessions_set_random("/nonexistent/random");
    CHECK_INT(rs_sessions_open(s, &ro, RS_PROXY_LOOK, 1000, c, &why), 500);
    CHECK_CONTAINS(why.data, "random source");
    rs_sessions_set_random(NULL);

    TEST_CASE("sessions: found by their own client, held while a request is in them");
    CHECK_INT(rs_sessions_find(s, "web01", a, &found), RS_PROXY_FOUND);
    CHECK(found.kind == RS_PROXY_APPEND);
    CHECK_STR(found.repository, repo);
    CHECK_INT(rs_sessions_find(s, "ro", a, &found), RS_PROXY_NOT_YOURS);
    CHECK_INT(rs_sessions_find(s, "web01", "dddddddddddddddddddddddddddddddd", &found),
              RS_PROXY_NO_SESSION);
    /* Held: long past the lease, it is not ended. */
    CHECK_INT((long long)rs_sessions_expire(s, 5000), 1);   /* b, the idle one */
    CHECK_CONTAINS(logged.data, "session-end client=ro kind=read seconds=4000");
    CHECK_CONTAINS(logged.data, "result=expired");
    CHECK_INT(rs_sessions_find(s, "ro", b, &found), RS_PROXY_NO_SESSION);
    rs_sessions_release(s, a, 1234, 0, 5000);
    rs_sessions_release(s, "dddddddddddddddddddddddddddddddd", 1, 0, 5000);
    /* Let go, its lease starts again from then. */
    CHECK_INT((long long)rs_sessions_expire(s, 5009), 0);
    CHECK_INT(rs_sessions_renew(s, "web01", a, 5008), 204);
    CHECK_INT((long long)rs_sessions_expire(s, 5017), 0);
    CHECK_INT(rs_sessions_renew(s, "ro", a, 5008), 401);
    CHECK_INT(rs_sessions_renew(s, "web01", b, 5008), 404);

    TEST_CASE("sessions: ended by their client, an append one as ended, not finished");
    CHECK_INT(rs_sessions_end(s, "ro", a, 5010), 401);
    CHECK_INT(rs_sessions_end(s, "web01", a, 5010), 204);
    CHECK_CONTAINS(logged.data, "session-end client=web01 kind=append seconds=4010 bytes_in=0 "
                                "bytes_out=1234 packs=0 result=ended");
    CHECK_INT(rs_sessions_end(s, "web01", a, 5010), 404);
    /* With its lock gone, the next capture is not busy. */
    CHECK_INT(rs_sessions_open(s, &other, RS_PROXY_APPEND, 6000, a, &why), 201);
    CHECK_INT(rs_sessions_open(s, &rw, RS_PROXY_READ, 6000, b, &why), 201);
    CHECK_INT(rs_sessions_end(s, "web01", b, 6001), 204);
    CHECK_CONTAINS(logged.data, "kind=read seconds=1 bytes_in=0 bytes_out=0 packs=0 result=ok");
    CHECK_INT((long long)rs_sessions_lease(s), 10);

    TEST_CASE("sessions: ended as the proxy stops, a capture kept; forgotten by a fork");
    {
        struct rs_sessions *t = rs_sessions_new(0, 0, NULL, NULL, NULL);

        CHECK_INT((long long)rs_sessions_lease(t), RS_PROXY_LEASE);
        CHECK_INT(rs_sessions_open(t, &ro, RS_PROXY_READ, 1, b, &why), 201);
        rs_sessions_forget(t);
        rs_sessions_forget(NULL);
    }
    /* db01's capture, a pack committed in it before the proxy stops. */
    rs_test_write(repo, "packs/K-1.idx", "idx", 0644);
    rs_sessions_committed(s, a, "packs/K-1");
    rs_buf_reset(&logged);
    rs_sessions_free(s, 7000);
    CHECK_CONTAINS(logged.data, "session-end client=db01 kind=append seconds=1000 bytes_in=0 "
                                "bytes_out=0 packs=1 result=kept");
    rs_sessions_free(NULL, 0);
    {
        char *rec = rs_xasprintf("%s/.sessions/%s", staging, a);
        char *text = rs_test_slurp(rec);
        char *made = rs_xasprintf("%s/db01/%s", staging, a);
        char *pack = rs_xasprintf("%s/packs/K-1.idx", repo);

        char *want = rs_xasprintf("restate-proxy-session 1\nclient db01\nrepository %s\n"
                                  "pack K-1\n", repo);

        CHECK_STR(text, want);
        CHECK(access(made, F_OK) == 0);
        CHECK(access(pack, F_OK) == 0);
        free(want);
        free(text);

        TEST_CASE("sessions: a capture kept as the proxy stopped, taken up as it starts again");
        s = rs_sessions_new(4, 10, staging, keep_line, NULL);
        rs_buf_reset(&logged);
        CHECK_INT((long long)rs_sessions_restore(s, &other, 1, 9000), 1);
        CHECK_CONTAINS(logged.data, "session-open client=db01 kind=append restored=yes packs=1");
        CHECK(rs_sessions_appending(s, "db01", a));
        /* Its lock is held again: another capture is busy. */
        CHECK_INT(rs_sessions_open(s, &rw, RS_PROXY_APPEND, 9000, b, &why), 423);
        {
            struct rs_buf left;

            /* Its staging is kept; what is no session's is not. */
            rs_buf_init(&left);
            rs_test_write(staging, "db01/0123456789abcdef0123456789abcdef", "x", 0600);
            CHECK_INT((long long)rs_sessions_clean_staging(staging, s, &left), 1);
            CHECK(access(made, F_OK) == 0);
            rs_buf_free(&left);
        }
        /* Its lease afresh from the start, and then as any session's. */
        CHECK_INT((long long)rs_sessions_expire(s, 9009), 0);
        CHECK_INT(rs_sessions_find(s, "db01", a, &found), RS_PROXY_FOUND);
        rs_sessions_committed(s, a, "packs/K-2");
        rs_sessions_release(s, a, 0, 0, 9010);
        /* Never taken up, it expires as any session does: its record and
         * staging gone, its packs left for the client's next capture. */
        CHECK_INT((long long)rs_sessions_expire(s, 9020), 1);
        CHECK_CONTAINS(logged.data, "packs=2 packs_left=yes result=expired");
        CHECK(access(pack, F_OK) == 0);
        CHECK(access(rec, F_OK) != 0);
        CHECK(access(made, F_OK) != 0);
        rs_sessions_free(s, 9021);

        TEST_CASE("sessions: one not taken up: its grant changed, its record bad, no room");
        s = rs_sessions_new(1, 10, staging, keep_line, NULL);
        CHECK_INT(rs_sessions_open(s, &other, RS_PROXY_APPEND, 100, a, &why), 201);
        rs_test_write(repo, "packs/K-3.idx", "idx", 0644);
        rs_sessions_committed(s, a, "packs/K-3");
        rs_sessions_free(s, 101);
        /* db01 now reads only: its capture is ended, its pack taken out. */
        s = rs_sessions_new(4, 10, staging, keep_line, NULL);
        rs_buf_reset(&logged);
        CHECK_INT((long long)rs_sessions_restore(s, &ro, 1, 200), 0);
        CHECK_INT((long long)rs_sessions_restore(s, &other, 1, 200), 0);
        CHECK_INT((long long)rs_sessions_count(s), 0);
        free(pack);
        pack = rs_xasprintf("%s/packs/K-3.idx", repo);
        CHECK(access(pack, F_OK) != 0);
        CHECK_CONTAINS(logged.data, "client=db01 kind=append seconds=0");
        CHECK_CONTAINS(logged.data, "result=ended");
        /* A record that is not one, and one whose repository is gone. */
        rs_test_write(staging, ".sessions/0123456789abcdef0123456789abcdef",
                      "restate-proxy-session 1\nclient db01\nsomething else\n", 0600);
        rs_test_write(staging, ".sessions/1123456789abcdef0123456789abcdef",
                      "restate-proxy-session 1\nclient db01\nrepository /nonexistent/r\n",
                      0600);
        rs_test_write(staging, ".sessions/not-an-id", "x", 0600);
        rs_buf_reset(&logged);
        CHECK_INT((long long)rs_sessions_restore(s, &other, 1, 300), 0);
        CHECK_CONTAINS(logged.data, "not a session's record");
        CHECK_CONTAINS(logged.data, "/nonexistent/r");
        free(rec);
        rec = rs_xasprintf("%s/.sessions/0123456789abcdef0123456789abcdef", staging);
        CHECK(access(rec, F_OK) != 0);
        rs_sessions_free(s, 301);
        /* More kept than there is room for: the rest dropped, said. */
        s = rs_sessions_new(2, 10, staging, keep_line, NULL);
        CHECK_INT(rs_sessions_open(s, &other, RS_PROXY_APPEND, 100, a, &why), 201);
        CHECK_INT(rs_sessions_open(s, &other, RS_PROXY_LOOK, 100, b, &why), 201);
        rs_sessions_free(s, 101);
        {
            char *second = rs_xasprintf("restate-proxy-session 1\nclient db01\nrepository %s\n",
                                        repo);

            rs_test_write(staging, ".sessions/2123456789abcdef0123456789abcdef", second, 0600);
            free(second);
        }
        s = rs_sessions_new(1, 10, staging, keep_line, NULL);
        rs_buf_reset(&logged);
        CHECK_INT((long long)rs_sessions_restore(s, &other, 1, 200), 1);
        CHECK_CONTAINS(logged.data, "the proxy has no room for it");
        rs_sessions_forget(s);
        {
            struct rs_buf left;

            rs_buf_init(&left);
            (void)rs_sessions_clean_staging(staging, NULL, &left);
            rs_buf_free(&left);
        }
        free(rec);
        rec = rs_xasprintf("%s/.sessions", staging);
        rs_test_rmtree(rec);
        free(rec);
        free(made);
        free(pack);
    }
    rs_buf_reset(&why);

    TEST_CASE("sessions: an append session's staging, made as it opens and gone as it ends");
    s = rs_sessions_new(4, 10, staging, keep_line, NULL);
    rs_buf_reset(&logged);
    CHECK_INT(rs_sessions_open(s, &rw, RS_PROXY_APPEND, 100, a, &why), 201);
    {
        char *made = rs_xasprintf("%s/web01/%s", staging, a);
        char *p;

        CHECK(access(made, F_OK) == 0);
        /* An upload, and two packs its commits put there: one taken out
         * again, as the session ends with no snapshot, and one not. */
        rs_test_write(made, "upload", "x", 0600);
        rs_test_write(repo, "packs/P-1.tar.gz", "content", 0644);
        rs_test_write(repo, "packs/P-1.sum", "sum", 0644);
        rs_test_write(repo, "packs/P-1.idx", "idx", 0644);
        rs_test_write(repo, "packs/P-2.idx", "idx", 0644);
        CHECK(rs_sessions_appending(s, "web01", a));
        CHECK(!rs_sessions_appending(s, "ro", a));
        CHECK(!rs_sessions_appending(s, "web01", "dddddddddddddddddddddddddddddddd"));
        CHECK_INT(rs_sessions_find(s, "web01", a, &found), RS_PROXY_FOUND);
        rs_sessions_committed(s, a, "packs/P-1");
        rs_sessions_committed(s, a, "packs/../x");
        rs_sessions_committed(s, "dddddddddddddddddddddddddddddddd", "packs/P-2");
        rs_sessions_release(s, a, 10, 4096, 101);
        CHECK_INT(rs_sessions_end(s, "web01", a, 102), 204);
        CHECK_CONTAINS(logged.data, "kind=append seconds=2 bytes_in=4096 bytes_out=10 packs=1 "
                                    "result=ended");
        CHECK(access(made, F_OK) != 0);
        p = rs_xasprintf("%s/packs/P-1.idx", repo);
        CHECK(access(p, F_OK) != 0);
        free(p);
        p = rs_xasprintf("%s/packs/P-1.tar.gz", repo);
        CHECK(access(p, F_OK) != 0);
        free(p);
        p = rs_xasprintf("%s/packs/P-2.idx", repo);
        CHECK(access(p, F_OK) == 0);
        free(p);
        free(made);
    }

    TEST_CASE("sessions: one that committed its snapshot keeps its packs, and ends as ok");
    rs_buf_reset(&logged);
    CHECK_INT(rs_sessions_open(s, &rw, RS_PROXY_APPEND, 200, a, &why), 201);
    CHECK_INT(rs_sessions_find(s, "web01", a, &found), RS_PROXY_FOUND);
    rs_sessions_committed(s, a, "packs/P-2");
    rs_sessions_committed(s, a, "snapshots/20261020T030000Z");
    rs_sessions_release(s, a, 0, 0, 200);
    /* A read session hears of no commits. */
    CHECK_INT(rs_sessions_open(s, &ro, RS_PROXY_READ, 200, b, &why), 201);
    rs_sessions_committed(s, b, "packs/P-2");
    CHECK_INT(rs_sessions_end(s, "ro", b, 201), 204);
    CHECK_CONTAINS(logged.data, "kind=read seconds=1 bytes_in=0 bytes_out=0 packs=0 result=ok");
    rs_sessions_free(s, 260);
    CHECK_CONTAINS(logged.data, "kind=append seconds=60 bytes_in=0 bytes_out=0 packs=1 "
                                "snapshot=20261020T030000Z result=ok");
    {
        char *p = rs_xasprintf("%s/packs/P-2.idx", repo);

        CHECK(access(p, F_OK) == 0);
        free(p);
    }

    TEST_CASE("sessions: staging that cannot be made refuses the session");
    {
        char               *file = rs_xasprintf("%s/afile", dir);
        struct rs_sessions *t;

        rs_test_write(dir, "afile", "", 0644);
        t = rs_sessions_new(2, 10, file, NULL, NULL);
        rs_buf_reset(&why);
        CHECK_INT(rs_sessions_open(t, &rw, RS_PROXY_APPEND, 1, a, &why), 500);
        CHECK_CONTAINS(why.data, "afile/web01");
        /* Its lock was let go with it. */
        CHECK_INT(rs_sessions_open(t, &other, RS_PROXY_LOOK, 1, a, &why), 201);
        rs_sessions_free(t, 2);
        free(file);
    }

    TEST_CASE("sessions: what sessions before a start left in staging, removed");
    {
        struct rs_buf left;
        char         *deep = rs_xasprintf("%s/web01/%s/snapshots/S", staging,
                                          "0123456789abcdef0123456789abcdef");
        char         *cmd = rs_xasprintf("mkdir -p '%s' '%s/web01/keep' '%s/not..a-client'", deep,
                                         staging, staging);

        CHECK_INT(system(cmd), 0);
        free(cmd);
        rs_test_write(deep, "index.json.gz", "x", 0600);
        rs_test_write(staging, "web01/0123456789abcdef0123456789abcdef/packs.up", "x", 0600);
        rs_buf_init(&left);
        CHECK_INT((long long)rs_sessions_clean_staging(staging, NULL, &left), 1);
        CHECK_STR(left.data ? left.data : "", "");
        CHECK(access(deep, F_OK) != 0);
        cmd = rs_xasprintf("%s/web01/keep", staging);
        CHECK(access(cmd, F_OK) == 0);
        free(cmd);
        CHECK_INT((long long)rs_sessions_clean_staging("/nonexistent/staging", NULL, &left), 0);
        rs_buf_free(&left);
        free(deep);
    }

    TEST_CASE("sessions: a grant's max_sessions, and the requests being answered in a client's");
    {
        struct rs_sessions     *t = rs_sessions_new(8, 10, NULL, NULL, NULL);
        struct rs_grant         one;
        struct rs_proxy_session f;
        char                    x[RS_SESSION_LEN + 1];
        char                    y[RS_SESSION_LEN + 1];

        grant_of("lim", repo, "read", &one);
        one.max_sessions = 1;
        CHECK_INT(rs_sessions_open(t, &one, RS_PROXY_LOOK, 1000, x, &why), 201);
        CHECK_INT(rs_sessions_open(t, &one, RS_PROXY_READ, 1000, y, &why), RS_PROXY_CLIENT_FULL);
        /* Another client's are its own. */
        CHECK_INT(rs_sessions_open(t, &ro, RS_PROXY_LOOK, 1000, y, &why), 201);
        CHECK_INT(rs_sessions_busy(t, "lim"), 0);
        CHECK_INT(rs_sessions_find(t, "lim", x, &f), RS_PROXY_FOUND);
        CHECK_INT(rs_sessions_find(t, "lim", x, &f), RS_PROXY_FOUND);
        CHECK_INT(rs_sessions_find(t, "ro", y, &f), RS_PROXY_FOUND);
        CHECK_INT(rs_sessions_busy(t, "lim"), 2);
        CHECK_INT(rs_sessions_busy(t, "ro"), 1);
        CHECK_INT(rs_sessions_busy(t, "nobody"), 0);
        rs_sessions_release(t, x, 0, 0, 1001);
        CHECK_INT(rs_sessions_busy(t, "lim"), 1);
        rs_sessions_release(t, x, 0, 0, 1001);
        /* Once one ends, there is room for another. */
        CHECK_INT(rs_sessions_end(t, "lim", x, 1002), 204);
        CHECK_INT(rs_sessions_open(t, &one, RS_PROXY_READ, 1002, x, &why), 201);
        rs_sessions_free(t, 1003);
        rs_grant_free(&one);
    }

    TEST_CASE("sessions: a once grant, one read session and none after it");
    {
        struct rs_grant     once;
        struct rs_sessions *t;
        struct rs_sessions *bare;
        char                x[RS_SESSION_LEN + 1];
        char                y[RS_SESSION_LEN + 1];
        char               *spent_dir = rs_xasprintf("%s/.spent", staging);

        grant_of("rb01", repo, "read", &once);
        once.once = true;
        t = rs_sessions_new(8, 10, staging, NULL, NULL);
        CHECK_INT(rs_sessions_open(t, &once, RS_PROXY_LOOK, 1000, x, &why), 201);
        CHECK_INT(rs_sessions_end(t, "rb01", x, 1000), 204);
        /* Looking spends nothing. */
        CHECK(access(spent_dir, F_OK) != 0);
        CHECK_INT(rs_sessions_open(t, &once, RS_PROXY_READ, 1001, x, &why), 201);
        CHECK(access(spent_dir, F_OK) == 0);
        /* While it is open, looking goes on; another read does not. */
        CHECK_INT(rs_sessions_open(t, &once, RS_PROXY_LOOK, 1001, y, &why), 201);
        CHECK_INT(rs_sessions_end(t, "rb01", y, 1001), 204);
        CHECK_INT(rs_sessions_open(t, &once, RS_PROXY_READ, 1001, y, &why), RS_PROXY_SPENT);
        CHECK_INT(rs_sessions_end(t, "rb01", x, 1002), 204);
        /* Once it has ended, nothing. */
        CHECK_INT(rs_sessions_open(t, &once, RS_PROXY_LOOK, 1003, y, &why), RS_PROXY_SPENT);
        rs_sessions_free(t, 1004);
        /* Kept for a proxy started again. */
        t = rs_sessions_new(8, 10, staging, NULL, NULL);
        CHECK_INT(rs_sessions_open(t, &once, RS_PROXY_READ, 1005, x, &why), RS_PROXY_SPENT);
        rs_sessions_free(t, 1006);
        /* With no staging to keep it in, a once grant reads nothing. */
        bare = rs_sessions_new(8, 10, NULL, NULL, NULL);
        rs_buf_reset(&why);
        CHECK_INT(rs_sessions_open(bare, &once, RS_PROXY_READ, 1007, x, &why), 500);
        CHECK_CONTAINS(why.data ? why.data : "", "a once grant needs --staging");
        rs_sessions_free(bare, 1008);
        rs_test_rmtree(spent_dir);
        free(spent_dir);
        rs_grant_free(&once);
    }

    rs_grant_free(&rw);
    rs_grant_free(&ro);
    rs_grant_free(&other);
    rs_grant_free(&v1);
    rs_grant_free(&missing);
    rs_buf_free(&why);
    rs_buf_free(&logged);
    rs_test_rmtree(dir);
    free(repo);
    free(old);
    free(none);
    free(staging);
    free(dir);
}
