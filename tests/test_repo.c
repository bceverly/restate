/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "fsflags.h"
#include "image.h"
#include "pgp.h"
#include "progress.h"
#include "repo.h"
#include "rules.h"
#include "run.h"
#include "scan.h"
#include "seal.h"
#include "sha256.h"
#include "sign.h"
#include "tar.h"
#include "test.h"

/* rs_test_write, making the directories on the way. */
static void put(const char *dir, const char *name, const char *text, unsigned mode)
{
    char  *path = rs_xasprintf("%s/%s", dir, name);
    char  *slash;

    for (slash = strchr(path + 1, '/'); slash; slash = strchr(slash + 1, '/'))
    {
        *slash = '\0';
        (void)mkdir(path, 0755);
        *slash = '/';
    }
    free(path);
    rs_test_write(dir, name, text, mode);
}

/* The whole of a file, into `out`. */
static bool slurp(const char *path, struct rs_buf *out)
{
    FILE  *fp = fopen(path, "rb");
    char   chunk[4096];
    size_t n;

    rs_buf_add(out, "", 0);
    if (!fp)
    {
        return false;
    }
    while ((n = fread(chunk, 1, sizeof(chunk), fp)) > 0)
    {
        rs_buf_add(out, chunk, n);
    }
    (void)fclose(fp);
    return true;
}

/* A file of `size` bytes no other file in the tests has, made from `seed`. */
static void big_file(const char *dir, const char *name, size_t size, unsigned seed)
{
    char  *path = rs_xasprintf("%s/%s", dir, name);
    FILE  *fp = fopen(path, "w");
    size_t i;

    for (i = 0; fp && i < size; i++)
    {
        seed = seed * 1103515245u + 12345u;
        (void)fputc((int)(seed >> 16 & 0xff), fp);
    }
    if (fp)
    {
        (void)fclose(fp);
    }
    free(path);
}

/* A capture of `tree` into `r`, as capture makes one, at `created`; with
 * `prev`, incremental. The snapshot's name into *name. */
static bool snap(struct rs_repo *r, const char *tree, const char *created,
                 const struct rs_index *prev, struct rs_scan_stats *st, char **name)
{
    static const char *const kit[] = { "/etc/", "/etc" };
    struct rs_rules          rules;
    struct rs_scan_opts      so;
    struct rs_index          ix;
    struct rs_repo_writer   *w;
    struct rs_repo_written   done;
    struct rs_buf            err;
    bool                     ok;

    rs_rules_init(&rules);
    memset(&so, 0, sizeof(so));
    so.root = tree;
    so.rules = &rules;
    so.hash = true;
    so.prev = prev;
    rs_index_init(&ix);
    rs_buf_init(&err);
    w = rs_repo_writer_begin(r, &err);
    rs_repo_writer_kit(w, kit, 2);
    so.store = rs_repo_store;
    so.store_ctx = w;
    so.have = rs_repo_have;
    ok = rs_scan(&so, &ix, st, &err);
    if (!ok)
    {
        rs_repo_writer_abort(w);
    } else
    {
        ix.created = rs_xstrdup(created);
        ix.root = rs_xstrdup(tree);
        ix.host = rs_xstrdup("test");
        ix.version = rs_xstrdup("x");
        ix.content = rs_xstrdup("state");
        ix.hashed = true;
        ok = rs_repo_writer_finish(w, &ix, NULL, NULL, &done, &err);
        *name = ok ? done.name : NULL;
    }
    CHECK_STR(err.data ? err.data : "", "");
    rs_buf_free(&err);
    rs_index_free(&ix);
    rs_rules_free(&rules);
    return ok;
}

static ssize_t stream_read(void *ctx, void *data, size_t n)
{
    return rs_repo_stream_read(ctx, data, n);
}

/* What a stream of a snapshot's content holds: each member's name, and a
 * file's digest, one per line, into `out`. */
static bool read_stream(struct rs_repo_stream *s, struct rs_buf *out, struct rs_buf *err)
{
    struct rs_tar_reader r;
    struct rs_tar_entry  m;
    int                  more;

    rs_tar_reader_init(&r, stream_read, s);
    rs_tar_entry_init(&m);
    while ((more = rs_tar_next(&r, &m, err)) == 1)
    {
        rs_buf_addf(out, "%s %c", m.name.data, m.typeflag);
        if (m.typeflag == '0')
        {
            struct rs_sha256 sha;
            char             hex[RS_SHA256_HEX_SIZE];
            char             chunk[4096];
            ssize_t          n;

            rs_sha256_init(&sha);
            while ((n = rs_tar_read(&r, chunk, sizeof(chunk), err)) > 0)
            {
                rs_sha256_update(&sha, chunk, (size_t)n);
            }
            rs_sha256_final(&sha, hex);
            rs_buf_addf(out, " %s", hex);
        }
        rs_buf_addc(out, '\n');
    }
    rs_tar_entry_free(&m);
    return more == 0;
}

/* How many of the index's kept files the stream `seen` holds with the
 * content the index says. */
static size_t matching(const struct rs_index *ix, const char *seen)
{
    size_t n = 0;
    size_t i;

    for (i = 0; i < ix->count; i++)
    {
        const struct rs_entry *e = &ix->entries[i];

        if (e->type == 'f' && e->stored && e->hash_state == RS_HASH_PRESENT)
        {
            char *want = rs_xasprintf("%s 0 %s\n", e->stored, e->hash);

            n += seen && strstr(seen, want) ? 1 : 0;
            free(want);
        }
    }
    return n;
}

static size_t lines(const char *text, const char *needle)
{
    size_t      n = 0;
    const char *p = text;

    while (p && (p = strstr(p, needle)) != NULL)
    {
        n++;
        p += strlen(needle);
    }
    return n;
}

static void test_pure(void)
{
    struct rs_repo_idx x;
    char              *name;
    char              *idx;
    static const char  hash[] =
        "a6328afc76e9db71da297ebff4b0d3e7a7eb3b01d917c05a6573fef121b6ecb6";
    static const char  other[] =
        "b0f66adc83641586656866813fd9dd0b8ebb63796075661ba45d1aa8089e1d44";

    TEST_CASE("repo: names, and the names snapshots are given");
    CHECK(rs_repo_name_valid("20261011T030000Z"));
    CHECK(rs_repo_name_valid("20261011T030000Z-2"));
    CHECK(rs_repo_name_valid("a_b.c"));
    CHECK(!rs_repo_name_valid(""));
    CHECK(!rs_repo_name_valid(NULL));
    CHECK(!rs_repo_name_valid(".hidden"));
    CHECK(!rs_repo_name_valid("a/b"));
    CHECK(!rs_repo_name_valid("a b"));
    CHECK(!rs_repo_name_valid("0123456789012345678901234567890123456789012345678901234567890123x"));
    name = rs_repo_snapshot_name("2026-10-11T03:04:05.123456789Z");
    CHECK_STR(name, "20261011T030405Z");
    free(name);
    name = rs_repo_snapshot_name(NULL);
    CHECK(strlen(name) == 16 && name[8] == 'T' && name[15] == 'Z');
    free(name);
    name = rs_repo_snapshot_name("not a time");
    CHECK(strlen(name) == 16);
    free(name);

    TEST_CASE("repo: a pack's index, and what is not one");
    idx = rs_xasprintf("restate-pack 1\n1 %s 5\n2 - 9\n10 %s 0\n", hash, hash);
    CHECK(rs_repo_parse_idx(idx, strlen(idx), &x));
    CHECK_INT(x.nmembers, 3);
    CHECK(x.nmembers == 3 && x.members[0].live && x.members[0].member == 1 &&
          x.members[0].size == 5);
    CHECK_STR(x.nmembers == 3 ? x.members[0].hash : "", hash);
    CHECK(x.nmembers == 3 && !x.members[1].live && x.members[1].size == 9);
    CHECK(x.nmembers == 3 && x.members[2].member == 10);
    rs_repo_idx_free(&x);
    free(idx);
    CHECK(rs_repo_parse_idx("restate-pack 1\n", 15, &x) && x.nmembers == 0);
    rs_repo_idx_free(&x);
    CHECK(rs_repo_parse_idx("restate-pack 2\n", 15, &x) && x.nmembers == 0);
    rs_repo_idx_free(&x);
    /* Version 2: a file of more than one chunk, listed. */
    idx = rs_xasprintf("restate-pack 2\n1 %s 5\n= %s 12 %s %s\n2 %s 7\n= %s 3 %s %s %s\n",
                       hash, other, hash, hash, other, other, hash, other, hash);
    CHECK(rs_repo_parse_idx(idx, strlen(idx), &x));
    CHECK_INT(x.nmembers, 2);
    CHECK_INT(x.nlists, 2);
    CHECK_INT(x.nchunks, 5);
    CHECK(x.nlists == 2 && x.lists[0].size == 12 && x.lists[0].first == 0 && x.lists[0].n == 2);
    CHECK(x.nlists == 2 && x.lists[1].first == 2 && x.lists[1].n == 3);
    CHECK_STR(x.nlists == 2 ? x.lists[0].hash : "", other);
    CHECK_STR(x.nchunks == 5 ? x.chunks[3] : "", other);
    rs_repo_idx_free(&x);
    free(idx);
    {
        char  *bad[16];
        size_t nbad = 0;
        size_t i;

        bad[nbad++] = rs_xstrdup("restate-pack 3\n");
        bad[nbad++] = rs_xstrdup("restate-pack 1\n1 - 5");                /* no newline */
        bad[nbad++] = rs_xstrdup("restate-pack 1\n2 - 5\n1 - 5\n");     /* not numbered upward */
        bad[nbad++] = rs_xstrdup("restate-pack 1\n01 - 5\n");            /* a leading zero */
        bad[nbad++] = rs_xstrdup("restate-pack 1\n-1 - 5\n");
        bad[nbad++] = rs_xstrdup("restate-pack 1\n1  - 5\n");
        bad[nbad++] = rs_xstrdup("restate-pack 1\n1 xyz 5\n");
        bad[nbad++] = rs_xstrdup("restate-pack 1\n1 - 99999999999999999999999\n");
        bad[nbad++] = rs_xstrdup("restate-pack 1\n1 - \n");
        bad[nbad++] = rs_xstrdup("restate-pack 1\n1");
        bad[nbad++] = rs_xstrdup("restate-pack 1\n4294967296 - 5\n");   /* past 32 bits */
        bad[nbad++] = rs_xstrdup("restate");
        /* Lists: only in version 2, of two chunks or more, ended by a newline. */
        bad[nbad++] = rs_xasprintf("restate-pack 1\n= %s 1 %s %s\n", hash, hash, hash);
        bad[nbad++] = rs_xasprintf("restate-pack 2\n= %s 1 %s\n", hash, hash);
        bad[nbad++] = rs_xasprintf("restate-pack 2\n= %s 1 %s %s", hash, hash, hash);
        bad[nbad++] = rs_xasprintf("restate-pack 2\n= %s 1 %s %.63sx\n", hash, hash, hash);
        for (i = 0; i < nbad; i++)
        {
            CHECK(!rs_repo_parse_idx(bad[i], strlen(bad[i]), &x));
            CHECK(x.members == NULL && x.nmembers == 0 && x.lists == NULL && x.chunks == NULL);
            free(bad[i]);
        }
        idx = rs_xasprintf("restate-pack 1\n1 %.63sG 5\n", hash);
        CHECK(!rs_repo_parse_idx(idx, strlen(idx), &x));
        free(idx);
    }

    TEST_CASE("repo: a repository's marker");
    {
        int  version;
        bool enc;
        bool newer;

        CHECK(rs_repo_parse_marker("restate-repository 1\n", &version, &enc, &newer));
        CHECK(version == 1 && !enc && !newer);
        CHECK(rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n",
                                   &version, &enc, &newer));
        CHECK(version == 2 && !enc);
        CHECK(rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n"
                                   "encrypted\n", &version, &enc, &newer));
        CHECK(version == 2 && enc);
        /* Post-quantum sealed files in it: read here, and a line an older
         * restate does not know -- which is what makes one refuse it as a
         * newer restate's. Only ever after "encrypted". */
        CHECK(rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n"
                                   "encrypted\npost-quantum\n", &version, &enc, &newer));
        CHECK(version == 2 && enc && !newer);
        CHECK(!rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n"
                                    "post-quantum\n", &version, &enc, &newer) && newer);
        /* Ending in part of a "post-quantum" line -- read while it was being
         * added, or cut short by a crash: not marked yet, and not a newer
         * restate's. Never in an unencrypted one. */
        CHECK(rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n"
                                   "encrypted\npost-qu", &version, &enc, &newer));
        CHECK(version == 2 && enc && !newer);
        CHECK(rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n"
                                   "encrypted\npost-quantum", &version, &enc, &newer));
        CHECK(!rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n"
                                    "post-qu", &version, &enc, &newer));
        CHECK(!rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n"
                                    "encrypted\npost-quantum\npost-qu", &version, &enc, &newer));
        /* No identity, a line a later restate knows, a later version. */
        CHECK(!rs_repo_parse_marker("restate-repository 2\n", &version, &enc, &newer) && !newer);
        CHECK(!rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef\n"
                                    "sharded\n", &version, &enc, &newer) && newer);
        CHECK(!rs_repo_parse_marker("restate-repository 2\nid 0123456789abcdef0123456789abcdef",
                                    &version, &enc, &newer));
        CHECK(!rs_repo_parse_marker("restate-repository 3\n", &version, &enc, &newer) && newer);
        CHECK(!rs_repo_parse_marker("restate-repository 2\nid 0123456789ABCDEF0123456789abcdef\n",
                                    &version, &enc, &newer));
        CHECK(!rs_repo_parse_marker("other\n", &version, &enc, &newer) && !newer);
        CHECK(version == 0 && !enc);
    }

    TEST_CASE("repo: chunks are cut where the content says");
    {
        size_t         size = 12 * 1024 * 1024;
        unsigned char *data = rs_xmalloc(size + 100);
        unsigned       seed = 7;
        size_t         i;
        size_t         at;
        size_t         n1 = 0;
        size_t         shared = 0;
        size_t         cuts1[64];

        for (i = 0; i < size + 100; i++)
        {
            seed = seed * 1103515245u + 12345u;
            data[i] = (unsigned char)(seed >> 16);
        }
        CHECK_INT(rs_repo_chunk_cut(data, 0), 0);
        CHECK_INT(rs_repo_chunk_cut(data, 10), 10);
        CHECK_INT(rs_repo_chunk_cut(data, RS_REPO_CHUNK_MIN), RS_REPO_CHUNK_MIN);
        /* A run of one byte value never matches: cut at the maximum. */
        {
            unsigned char *same = rs_xcalloc(RS_REPO_CHUNK_MAX + 10, 1);

            CHECK_INT(rs_repo_chunk_cut(same, RS_REPO_CHUNK_MAX + 10), RS_REPO_CHUNK_MAX);
            free(same);
        }
        /* The cuts of the data, then of the same with 100 bytes before it:
         * after the first, they fall at the same places in the content. */
        for (at = 100; at < size + 100 && n1 < 64; )
        {
            size_t cut = rs_repo_chunk_cut(data + at, size + 100 - at);

            CHECK(cut > RS_REPO_CHUNK_MIN || at + cut == size + 100);
            CHECK(cut <= RS_REPO_CHUNK_MAX);
            at += cut;
            cuts1[n1++] = at;
        }
        CHECK(n1 >= 4 && n1 <= 40);
        for (at = 0; at < size + 100; )
        {
            size_t k;

            at += rs_repo_chunk_cut(data + at, size + 100 - at);
            for (k = 0; k < n1; k++)
            {
                shared += cuts1[k] == at;
            }
        }
        CHECK(shared + 2 >= n1);

        /* With a key: cut somewhere else, the same for the same key, and
         * still where the content says. */
        {
            unsigned char key[32];
            unsigned char key2[32];
            size_t        same = 0;
            size_t        moved = 0;
            size_t        n = 0;

            memset(key, 7, sizeof(key));
            memset(key2, 8, sizeof(key2));
            for (at = 100; at < size + 100 && n < 64; n++)
            {
                size_t cut = rs_repo_chunk_cut_keyed(key, data + at, size + 100 - at);

                CHECK_INT(rs_repo_chunk_cut_keyed(key, data + at, size + 100 - at), cut);
                CHECK(cut > RS_REPO_CHUNK_MIN || at + cut == size + 100);
                same += cut == rs_repo_chunk_cut(data + at, size + 100 - at);
                moved += cut != rs_repo_chunk_cut_keyed(key2, data + at, size + 100 - at);
                at += cut;
            }
            CHECK(n >= 4 && same + 2 < n && moved + 2 >= n);
        }
        free(data);
    }

    TEST_CASE("repo: which snapshots prune keeps");
    {
        /* 2025-12-28 is a Sunday, the end of ISO week 2025-W52; 2025-12-29
         * a Monday, and already in 2026-W01, as is 2026-01-04. */
        char *names[] = { "20251228T120000Z", "20251229T010000Z", "20251229T020000Z",
                          "20260104T000000Z", "20260201T000000Z", "20260202T000000Z",
                          "odd-name" };
        bool                kept[7];
        struct rs_repo_keep k;

        memset(&k, 0, sizeof(k));
        k.daily = 2;
        rs_repo_choose(names, 7, &k, kept);
        CHECK(kept[5] && kept[4] && !kept[3] && !kept[2] && !kept[1] && !kept[0]);
        CHECK(kept[6]);
        memset(&k, 0, sizeof(k));
        k.weekly = 3;
        rs_repo_choose(names, 7, &k, kept);
        /* 2026-W06 (02-02), 2026-W05 (02-01), 2026-W01's newest (01-04). */
        CHECK(kept[5] && kept[4] && kept[3] && !kept[2] && !kept[1] && !kept[0]);
        k.weekly = 4;
        rs_repo_choose(names, 7, &k, kept);
        CHECK(kept[0] && !kept[1] && !kept[2]);
        memset(&k, 0, sizeof(k));
        k.monthly = 3;
        rs_repo_choose(names, 7, &k, kept);
        CHECK(kept[5] && !kept[4] && kept[3] && kept[2] && !kept[1] && !kept[0]);
        memset(&k, 0, sizeof(k));
        k.yearly = 1;
        rs_repo_choose(names, 7, &k, kept);
        CHECK(kept[5] && !kept[4] && !kept[3] && !kept[2] && !kept[1] && !kept[0] && kept[6]);
        /* 2026's newest, and 2025's: 12-29 is in 2026's ISO week, not its year. */
        k.yearly = 2;
        rs_repo_choose(names, 7, &k, kept);
        CHECK(kept[5] && !kept[4] && !kept[3] && kept[2] && !kept[1] && !kept[0]);
        k.yearly = 5;
        rs_repo_choose(names, 7, &k, kept);
        CHECK(kept[5] && kept[2] && !kept[1] && !kept[0]);
        memset(&k, 0, sizeof(k));
        k.last = 2;
        rs_repo_choose(names, 7, &k, kept);
        CHECK(kept[5] && kept[4] && !kept[3]);
        {
            /* Held, as well as the newest two, and counted toward neither. */
            const char *const held[] = { "20251229T010000Z", "20260202T000000Z", "nowhere" };

            k.held = held;
            k.nheld = 3;
            rs_repo_choose(names, 7, &k, kept);
            CHECK(kept[5] && kept[4] && kept[3] && !kept[2] && kept[1] && !kept[0]);
            k.last = 0;
            k.yearly = 1;
            /* 2026's newest is held, so its newest not held is the year's. */
            rs_repo_choose(names, 7, &k, kept);
            CHECK(kept[5] && kept[4] && !kept[3] && kept[1] && !kept[2] && !kept[0]);
        }
        memset(&k, 0, sizeof(k));
        rs_repo_choose(names, 7, &k, kept);
        CHECK(!kept[5] && kept[6]);
        /* A date that is not one is kept, as is anything not a time. */
        {
            char *odd[] = { "20261341T000000Z", "2026101XT000000Z", "20261011X000000Z" };
            bool  ok[3];

            rs_repo_choose(odd, 3, &k, ok);
            CHECK(ok[0] && ok[1] && ok[2]);
        }
    }
}

/* A file server that refuses with EIO, `eio_left` more times; and whether
 * the repository is on NFS, as it says. */
static int  eio_left;
static int  lock_calls;
static bool says_nfs;

/* The last warning given, for a test to read. */
static char *warned;

static void keep_warning(const char *msg)
{
    free(warned);
    warned = rs_xstrdup(msg);
}

static int refusing_lock(int fd, bool shared)
{
    (void)fd;
    (void)shared;
    lock_calls++;
    if (eio_left > 0)
    {
        eio_left--;
        errno = EIO;
        return -1;
    }
    return 0;
}

static bool saying_nfs(int fd)
{
    (void)fd;
    return says_nfs;
}

/* What an older Linux client does on a prepared share (create_new), and a
 * create that failed partway, finished by the next. */
static void test_unfinished(const char *dir)
{
    char                *refused = rs_xasprintf("%s/refused", dir);
    char                *half = rs_xasprintf("%s/half", dir);
    char                *full = rs_xasprintf("%s/half-full", dir);
    char                *odd = rs_xasprintf("%s/half-odd", dir);
    char                *tree = rs_xasprintf("%s/refused-tree", dir);
    char                *name = NULL;
    struct rs_buf        err;
    struct rs_repo      *r;
    struct rs_scan_stats st;
    bool                 busy;

    rs_buf_init(&err);
    TEST_CASE("repo: made, where each new file's open is refused once it is made");
    rs_repo_set_refusing_creates(true);
    CHECK(rs_repo_init(refused, false, &err));
    CHECK_STR(err.data ? err.data : "", "");
    CHECK(rs_repo_is(refused));
    put(tree, "etc/conf", "conf\n", 0644);
    memset(&st, 0, sizeof(st));
    r = rs_repo_open(refused, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    CHECK(r && snap(r, tree, "2026-01-01T00:00:00.000000000Z", NULL, &st, &name));
    rs_repo_close(r);
    free(name);
    rs_buf_reset(&err);
    CHECK(!rs_repo_init(refused, false, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "a repository already");
    rs_repo_set_refusing_creates(false);

    TEST_CASE("repo: a create that failed partway is finished by the next");
    rs_buf_reset(&err);
    put(half, "lock", "", 0600);
    CHECK(mkdir(half, 0755) == 0 || errno == EEXIST);
    {
        char *packs = rs_xasprintf("%s/packs", half);

        CHECK(mkdir(packs, 0700) == 0);
        free(packs);
    }
    CHECK(!rs_repo_is(half));
    CHECK(rs_repo_init(half, false, &err));
    CHECK_STR(err.data ? err.data : "", "");
    CHECK(rs_repo_is(half));

    TEST_CASE("repo: but not a directory with anything else in it");
    rs_buf_reset(&err);
    put(full, "lock", "", 0600);
    put(full, "packs/a.tar.gz", "x", 0600);
    CHECK(!rs_repo_init(full, false, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "not an empty directory");
    rs_buf_reset(&err);
    put(odd, "readers", "someone\n", 0600);
    CHECK(!rs_repo_init(odd, false, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "not an empty directory");
    rs_buf_reset(&err);
    {
        char *link = rs_xasprintf("%s/lock", odd);
        char *gone = rs_xasprintf("%s/readers", odd);

        CHECK(unlink(gone) == 0);
        CHECK(symlink("/etc/passwd", link) == 0);
        CHECK(!rs_repo_init(odd, false, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "not an empty directory");
        free(link);
        free(gone);
    }
    rs_buf_free(&err);
    free(refused);
    free(half);
    free(full);
    free(odd);
    free(tree);
}

static void test_made(const char *dir)
{
    char           *repo = rs_xasprintf("%s/repo", dir);
    char           *full = rs_xasprintf("%s/full", dir);
    char           *empty = rs_xasprintf("%s/empty", dir);
    char           *ref = rs_xasprintf("%s::x", repo);
    char           *d;
    char           *n;
    struct rs_buf   err;
    struct rs_repo *a;
    struct rs_repo *b;
    bool            busy;

    rs_buf_init(&err);
    TEST_CASE("repo: made, and found");
    CHECK(!rs_repo_is(repo));
    CHECK(rs_repo_init(repo, false, &err));
    CHECK(rs_repo_is(repo));
    CHECK(!rs_repo_init(repo, false, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "a repository already");
    rs_buf_reset(&err);
    put(full, "file", "x", 0644);
    CHECK(!rs_repo_init(full, false, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "not an empty directory");
    rs_buf_reset(&err);
    CHECK(mkdir(empty, 0755) == 0);
    CHECK(rs_repo_init(empty, false, &err));
    CHECK(!rs_repo_init("/nonexistent/restate/repo", false, &err));
    rs_buf_reset(&err);
    CHECK(rs_repo_ref(repo, &d, &n));
    CHECK_STR(d ? d : "", repo);
    CHECK(n == NULL);
    free(d);
    CHECK(rs_repo_ref(ref, &d, &n));
    CHECK_STR(n ? n : "", "x");
    free(d);
    free(n);
    CHECK(!rs_repo_ref("/nonexistent::x", &d, &n));
    CHECK(!rs_repo_ref(full, &d, &n));
    CHECK(d == NULL && n == NULL);

    TEST_CASE("repo: opened, and what is not one");
    CHECK(rs_repo_open(full, RS_REPO_LOOK, &busy, &err) == NULL);
    CHECK(!busy);
    rs_buf_reset(&err);
    put(full, RS_REPO_MARKER, "restate-repository 3\n", 0600);
    CHECK(rs_repo_open(full, RS_REPO_LOOK, &busy, &err) == NULL);
    CHECK_CONTAINS(err.data ? err.data : "", "made by a newer restate");
    rs_buf_reset(&err);
    put(full, RS_REPO_MARKER, "something else\n", 0600);
    CHECK(rs_repo_open(full, RS_REPO_LOOK, &busy, &err) == NULL);
    CHECK_CONTAINS(err.data ? err.data : "", "not a restate repository");
    rs_buf_reset(&err);

    TEST_CASE("repo: one capture or prune at a time, and no prune while it is read");
    a = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(a != NULL);
    CHECK_STR(a ? rs_repo_dir(a) : "", repo);
    b = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(b == NULL && busy);
    CHECK_CONTAINS(err.data ? err.data : "", "another capture or prune");
    rs_buf_reset(&err);
    b = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK(b != NULL);
    rs_repo_close(a);
    a = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(a == NULL && busy);
    CHECK_CONTAINS(err.data ? err.data : "", "a prune is running on it");
    rs_buf_reset(&err);
    rs_repo_close(b);
    a = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(a != NULL);
    CHECK(a && !rs_repo_encrypted(a));
    rs_repo_close(a);
    rs_repo_close(NULL);
    CHECK(!rs_repo_dir_encrypted(repo));
    CHECK(!rs_repo_dir_encrypted(full));

    TEST_CASE("repo: a lock NFS refuses with EIO is asked again, and is busy if it lasts");
    rs_repo_set_locking(refusing_lock, saying_nfs, 0);
    says_nfs = true;
    eio_left = 1;
    lock_calls = 0;
    a = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(a != NULL && !busy);
    CHECK_INT(lock_calls, 2);   /* refused once, then taken */
    rs_repo_close(a);
    eio_left = 100;
    lock_calls = 0;
    a = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(a == NULL && busy);
    CHECK_INT(lock_calls, 3);   /* asked three times, then given up */
    CHECK_CONTAINS(err.data ? err.data : "", "refused the lock on lock with an I/O error");
    CHECK_CONTAINS(err.data ? err.data : "", "the connection to the server may be failing");
    rs_buf_reset(&err);
    /* Not on NFS, EIO is the disk's, and not a lock someone holds. */
    says_nfs = false;
    eio_left = 1;
    lock_calls = 0;
    a = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(a == NULL && !busy);
    CHECK_INT(lock_calls, 1);
    CHECK_CONTAINS(err.data ? err.data : "", strerror(EIO));
    rs_buf_reset(&err);
    rs_repo_set_locking(NULL, NULL, -1);
    a = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(a != NULL);
    rs_repo_close(a);

    TEST_CASE("repo: version 1, read as it is and made version 2 by a write");
    {
        char         *marker = rs_xasprintf("%s/%s", repo, RS_REPO_MARKER);
        struct rs_buf text;

        CHECK(unlink(marker) == 0);
        put(repo, RS_REPO_MARKER, "restate-repository 1\n", 0600);
        a = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
        CHECK(a != NULL);
        rs_repo_close(a);
        rs_buf_init(&text);
        CHECK(slurp(marker, &text) && strcmp(text.data, "restate-repository 1\n") == 0);
        rs_buf_free(&text);
        a = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
        CHECK(a != NULL);
        rs_repo_close(a);
        rs_buf_init(&text);
        CHECK(slurp(marker, &text) &&
              rs_starts_with(text.data, "restate-repository 2\nid ") && text.len == 21 + 36);
        rs_buf_free(&text);
        free(marker);
    }
    {
        char *lock = rs_xasprintf("%s/readers", empty);

        CHECK(unlink(lock) == 0);
        CHECK(rs_repo_open(empty, RS_REPO_READ, &busy, &err) == NULL && !busy);
        rs_buf_reset(&err);
        /* --no-lock: read without it, warned of; but nothing that writes or
         * prunes goes without its locks. */
        rs_repo_set_no_lock(true);
        warned = NULL;
        rs_warn_hook = keep_warning;
        a = rs_repo_open(empty, RS_REPO_READ, &busy, &err);
        CHECK(a != NULL);
        rs_repo_close(a);
        CHECK_CONTAINS(warned ? warned : "", "read without its readers lock (--no-lock)");
        CHECK(rs_repo_open(empty, RS_REPO_PRUNE, &busy, &err) == NULL);
        rs_buf_reset(&err);
        rs_warn_hook = NULL;
        free(warned);
        warned = NULL;
        rs_repo_set_no_lock(false);
        free(lock);
    }

    rs_buf_free(&err);
    free(repo);
    free(full);
    free(empty);
    free(ref);
}

static void test_written(const char *dir)
{
    char                  *repo = rs_xasprintf("%s/repo2", dir);
    char                  *tree = rs_xasprintf("%s/tree", dir);
    char                  *first = NULL;
    char                  *second = NULL;
    char                  *third = NULL;
    char                  *found;
    char                 **names;
    char                 **kit;
    size_t                 n;
    struct rs_buf          err;
    struct rs_buf          gz;
    struct rs_buf          sig;
    struct rs_buf          seen;
    struct rs_repo        *r;
    struct rs_index        ix;
    struct rs_index        ix2;
    char                  *snapdir;
    struct rs_scan_stats   st;
    struct rs_jval         info;
    struct rs_repo_stream *s;
    bool                   busy;

    rs_buf_init(&err);
    rs_buf_init(&gz);
    rs_buf_init(&sig);
    rs_buf_init(&seen);
    CHECK(rs_repo_init(repo, false, &err));
    put(tree, "etc/conf", "conf\n", 0644);
    put(tree, "etc/dup1", "same\n", 0644);
    put(tree, "etc/dup2", "same\n", 0600);
    put(tree, "home/u/notes", "notes\n", 0644);
    big_file(tree, "big", 3 * 1024 * 1024, 1);
    big_file(tree, "bigdup", 3 * 1024 * 1024, 1);
    big_file(tree, "other", 2500 * 1024, 2);
    {
        char *link = rs_xasprintf("%s/etc/link", tree);
        char *fifo = rs_xasprintf("%s/fifo", tree);

        CHECK(symlink("conf", link) == 0);
        CHECK(mkfifo(fifo, 0600) == 0);
        free(link);
        free(fifo);
    }
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);

    TEST_CASE("repo: a snapshot written, its content once");
    rs_repo_set_pack_size(1024 * 1024);
    CHECK(snap(r, tree, "2026-01-01T00:00:00.000000000Z", NULL, &st, &first));
    CHECK_STR(first ? first : "", "20260101T000000Z");
    CHECK_INT(st.reused, 0);
    names = rs_repo_snapshots(r, &n);
    CHECK_INT(n, 1);
    rs_repo_free_names(names, n);
    {
        char  *packs = rs_xasprintf("%s/packs", repo);
        char  *cmd = rs_xasprintf("cat '%s'/*.idx", packs);
        FILE  *fp = popen(cmd, "r");
        char   line[256];
        size_t live = 0;
        size_t dead = 0;
        size_t heads = 0;

        while (fp && fgets(line, sizeof(line), fp))
        {
            heads += strcmp(line, "restate-pack 2\n") == 0;
            dead += strstr(line, " - ") != NULL;
            live += line[0] == '=';
        }
        if (fp)
        {
            (void)pclose(fp);
        }
        /* Lists for big and other, each more than one chunk; the second copy
         * of big costs nothing, its chunks there already; a pack for each
         * mebibyte or so. */
        CHECK_INT(live, 2);
        CHECK_INT(dead, 0);
        CHECK(heads >= 3);
        free(cmd);
        free(packs);
    }

    TEST_CASE("repo: a snapshot read back");
    rs_index_init(&ix);
    rs_index_init(&ix2);
    snapdir = rs_xasprintf("%s/snapshots/%s", repo, first ? first : "?");
    CHECK(rs_repo_load_index(r, first, &ix, &err));
    CHECK(ix.in_parts && rs_sha256_valid_hex(ix.part_sha256));
    CHECK(rs_index_find(&ix, "/etc/dup2") && rs_index_find(&ix, "/etc/dup2")->stored);
    CHECK(rs_repo_index_bytes(r, first, &gz, &sig, &err) && gz.len > 0 && sig.len == 0);
    CHECK(rs_repo_kit(r, first, &kit, &n, &err));
    CHECK_INT(n, 2);
    CHECK_STR(n == 2 ? kit[0] : "", "/etc/");
    rs_repo_free_names(kit, n);
    CHECK(rs_repo_info(r, first, &info, &err));
    CHECK_STR(rs_jobject_str(&info, "name") ? rs_jobject_str(&info, "name") : "", first);
    CHECK_STR(rs_jobject_str(&info, "host") ? rs_jobject_str(&info, "host") : "", "test");
    rs_jval_free(&info);
    CHECK(!rs_repo_load_index(r, "nope", &ix2, &err));
    CHECK(!rs_repo_index_bytes(r, "../x", &gz, &sig, &err));
    CHECK(!rs_repo_kit(r, "../x", &kit, &n, &err));
    CHECK(!rs_repo_kit(r, "nope", &kit, &n, &err));
    CHECK(!rs_repo_info(r, "../x", &info, &err));
    CHECK(!rs_repo_info(r, "nope", &info, &err));
    rs_buf_reset(&err);
    {
        char *bad = rs_xasprintf("%s/snapshots/%s/info", repo, first);

        CHECK(unlink(bad) == 0);
        put(snapdir, "info", "[1, 2]", 0600);
        CHECK(!rs_repo_info(r, first, &info, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "not a summary restate wrote");
        rs_buf_reset(&err);
        free(bad);
    }

    TEST_CASE("repo: what is unchanged is not read again");
    CHECK(snap(r, tree, "2026-01-01T00:00:00.000000000Z", &ix, &st, &second));
    CHECK_STR(second ? second : "", "20260101T000000Z-2");
    /* Every file: conf, dup1, dup2, notes, big, bigdup, other. */
    CHECK_INT(st.reused, 7);
    CHECK_INT(st.bytes_hashed, 0);
    found = rs_repo_resolve(r, NULL, &err);
    CHECK_STR(found ? found : "", second ? second : "?");
    free(found);
    CHECK(rs_repo_resolve(r, "nope", &err) == NULL);
    CHECK_CONTAINS(err.data ? err.data : "", "no snapshot \"nope\"");
    rs_buf_reset(&err);

    TEST_CASE("repo: a snapshot signed afterwards, once");
    CHECK(rs_repo_add_signature(r, first, "sig", 3, &err));
    CHECK(!rs_repo_add_signature(r, first, "sig", 3, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "signed already");
    CHECK(!rs_repo_add_signature(r, "../x", "sig", 3, &err));
    rs_buf_reset(&err);
    CHECK(rs_repo_index_bytes(r, first, &gz, &sig, &err) && sig.len == 3);

    TEST_CASE("repo: a snapshot's content, as a tar stream");
    s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
    CHECK(read_stream(s, &seen, &err));
    CHECK(rs_repo_stream_close(s, &err));
    CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc/link 2");
    CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/fifo 6");
    CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc 5");
    {
        size_t i;

        /* Every kept file, once, with the content the index says. */
        for (i = 0; i < ix.count; i++)
        {
            const struct rs_entry *e = &ix.entries[i];

            if (e->type == 'f')
            {
                char *want = rs_xasprintf("%s 0 %s\n", e->stored, e->hash);

                CHECK_INT(lines(seen.data, want), 1);
                free(want);
            }
        }
    }
    rs_buf_reset(&seen);

    TEST_CASE("repo: the kit alone, or nothing");
    {
        static const char *const etc[] = { "/etc/" };

        s = rs_repo_stream_open(r, &ix, etc, 1, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc/dup1 0");
        CHECK(strstr(seen.data ? seen.data : "", "restate/files/big") == NULL);
        rs_buf_reset(&seen);
        s = rs_repo_stream_open(r, &ix, etc, 0, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        CHECK_INT(seen.len, 0);
        CHECK(rs_repo_stream_close(NULL, &err));
    }

    TEST_CASE("repo: only the files a pattern covers read, with every directory");
    {
        static const char *const dup[] = { "/etc/dup*" };

        s = rs_repo_stream_open_matching(r, &ix, NULL, 0, dup, 1, NULL, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc/dup1 0");
        CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc/dup2 0");
        CHECK(strstr(seen.data ? seen.data : "", "restate/files/etc/conf 0") == NULL);
        CHECK(strstr(seen.data ? seen.data : "", "restate/files/big") == NULL);
        /* What costs no pack is there whatever the pattern. */
        CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc 5");
        CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc/link 2");
        rs_buf_reset(&seen);
    }

    TEST_CASE("repo: a file whose content is read already left out");
    {
        bool  *skip = rs_xcalloc(ix.count + 1, sizeof(*skip));
        size_t i;

        for (i = 0; i < ix.count; i++)
        {
            skip[i] = strcmp(ix.entries[i].path, "/etc/conf") == 0;
        }
        s = rs_repo_stream_open_matching(r, &ix, NULL, 0, NULL, 0, skip, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        CHECK(strstr(seen.data ? seen.data : "", "restate/files/etc/conf 0") == NULL);
        CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc/dup1 0");
        CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/etc 5");
        rs_buf_reset(&seen);
        free(skip);
    }

    TEST_CASE("repo: a file that could not be read is zeros, for restore to refuse");
    {
        struct rs_entry *e = (struct rs_entry *)rs_index_find(&ix, "/home/u/notes");

        e->hash_state = RS_HASH_UNREADABLE;
        s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        /* Six zero bytes. */
        CHECK_CONTAINS(seen.data ? seen.data : "", "restate/files/home/u/notes 0 "
                       "b0f66adc83641586656866813fd9dd0b8ebb63796075661ba45d1aa8089e1d44");
        e->hash_state = RS_HASH_PRESENT;
        rs_buf_reset(&seen);
    }

    TEST_CASE("repo: a pack gone, or cut short, loses only its own files");
    {
        char  *cmd = rs_xasprintf("cd '%s/packs' && ls *.tar.gz | head -1", repo);
        FILE  *fp = popen(cmd, "r");
        char   pack[256] = "";
        char  *path;
        char  *aside;
        size_t got;

        if (fp && fgets(pack, sizeof(pack), fp))
        {
            pack[strcspn(pack, "\n")] = '\0';
        }
        if (fp)
        {
            (void)pclose(fp);
        }
        path = rs_xasprintf("%s/packs/%s", repo, pack);
        aside = rs_xasprintf("%s/aside", dir);
        CHECK(rename(path, aside) == 0);
        s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        got = matching(&ix, seen.data);
        CHECK(got > 0 && got < 7);
        rs_buf_reset(&seen);
        /* Cut short: the stream fails, or leaves out what it could not read. */
        {
            char *trunc = rs_xasprintf("dd if='%s' of='%s' bs=2000 count=1 2> /dev/null", aside,
                                       path);

            CHECK(system(trunc) == 0);
            free(trunc);
        }
        s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
        (void)read_stream(s, &seen, &err);
        (void)rs_repo_stream_close(s, &err);
        CHECK(matching(&ix, seen.data) < 7);
        rs_buf_reset(&seen);
        rs_buf_reset(&err);
        CHECK(rename(aside, path) == 0);
        free(path);
        free(aside);
        free(cmd);
    }

    TEST_CASE("repo: a capture abandoned leaves nothing behind");
    {
        struct rs_repo_writer *w = rs_repo_writer_begin(r, &err);
        struct rs_entry        e;
        struct stat            sb;
        char                  *path = rs_xasprintf("%s/other", tree);
        int                    fd = open(path, O_RDONLY);
        size_t                 before;

        names = rs_repo_snapshots(r, &before);
        rs_repo_free_names(names, before);
        big_file(tree, "fresh", 1100 * 1024, 9);
        CHECK(w != NULL);
        memset(&e, 0, sizeof(e));
        e.type = 'f';
        e.path = rs_xstrdup("/other");
        CHECK(fd >= 0 && fstat(fd, &sb) == 0);
        CHECK(rs_repo_store(w, &e, fd, &sb, &err));
        (void)close(fd);
        rs_repo_writer_abort(w);
        rs_repo_writer_abort(NULL);
        rs_entry_free(&e);
        free(path);
        names = rs_repo_snapshots(r, &n);
        CHECK_INT(n, before);
        rs_repo_free_names(names, n);
    }

    TEST_CASE("repo: a third snapshot, of what changed");
    put(tree, "etc/conf", "changed\n", 0644);
    big_file(tree, "other", 2500 * 1024, 3);
    rs_index_free(&ix);
    rs_index_init(&ix);
    CHECK(rs_repo_load_index(r, second, &ix, &err));
    CHECK(snap(r, tree, "2026-02-01T00:00:00.000000000Z", &ix, &st, &third));
    /* The two changed, and the one new since: fresh. */
    CHECK_INT(st.reused, 5);
    rs_index_free(&ix);
    rs_repo_close(r);

    TEST_CASE("repo: prune drops what is not kept, and the content only it had");
    {
        struct rs_repo_keep   keep;
        struct rs_repo_pruned pr;

        r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
        memset(&keep, 0, sizeof(keep));
        keep.last = 1;
        CHECK(rs_repo_prune(r, &keep, true, &pr, &err));
        CHECK_INT(pr.ndropped, 2);
        rs_repo_pruned_free(&pr);
        names = rs_repo_snapshots(r, &n);
        CHECK_INT(n, 3);
        rs_repo_free_names(names, n);
        /* What an interrupted capture leaves, which prune clears. */
        put(repo, "packs/.20260101T000000Z-1-0001.tar.gz.tmp", "x", 0600);
        put(repo, "packs/orphan.tar.gz", "x", 0600);
        put(repo, "snapshots/.20260301T000000Z.abc/index.json.gz", "x", 0600);
        CHECK(rs_repo_prune(r, &keep, false, &pr, &err));
        CHECK_STR(err.data ? err.data : "", "");
        CHECK_INT(pr.ndropped, 2);
        CHECK(pr.packs_removed + pr.packs_rewritten > 0);
        CHECK(pr.bytes_freed > 0);
        rs_repo_pruned_free(&pr);
        names = rs_repo_snapshots(r, &n);
        CHECK_INT(n, 1);
        CHECK_STR(n == 1 ? names[0] : "", third ? third : "?");
        rs_repo_free_names(names, n);
        {
            struct stat sb;
            char       *p = rs_xasprintf("%s/packs/orphan.tar.gz", repo);
            char       *q = rs_xasprintf("%s/snapshots/.20260301T000000Z.abc", repo);

            CHECK(lstat(p, &sb) != 0);
            CHECK(lstat(q, &sb) != 0);
            free(p);
            free(q);
        }
        /* What is left is whole. */
        rs_index_init(&ix);
        CHECK(rs_repo_load_index(r, third, &ix, &err));
        s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        CHECK_INT(lines(seen.data, " 0 "), 8);
        CHECK_INT(matching(&ix, seen.data), 8);
        rs_buf_reset(&seen);
        /* A snapshot that cannot be read stops prune before any content goes. */
        {
            char *index = rs_xasprintf("%s/snapshots/%s/index.json.gz", repo, third);
            char *where = rs_xasprintf("%s/snapshots/%s", repo, third);

            CHECK(unlink(index) == 0);
            put(where, "index.json.gz", "not gzip", 0600);
            free(where);
            CHECK(!rs_repo_prune(r, &keep, false, &pr, &err));
            CHECK(err.len > 0);
            rs_repo_pruned_free(&pr);
            rs_buf_reset(&err);
            free(index);
        }
        rs_index_free(&ix);
        rs_repo_close(r);
    }
    rs_repo_set_pack_size(0);

    rs_index_free(&ix2);
    free(snapdir);
    free(first);
    free(second);
    free(third);
    rs_buf_free(&err);
    rs_buf_free(&gz);
    rs_buf_free(&sig);
    rs_buf_free(&seen);
    free(repo);
    free(tree);
}

/* A file like big_file's, with `insert` put in at `at`. */
static void big_file_with(const char *dir, const char *name, size_t size, unsigned seed,
                          size_t at, const char *insert)
{
    char  *path = rs_xasprintf("%s/%s", dir, name);
    FILE  *fp = fopen(path, "w");
    size_t i;

    for (i = 0; fp && i < size; i++)
    {
        if (i == at)
        {
            (void)fputs(insert, fp);
        }
        seed = seed * 1103515245u + 12345u;
        (void)fputc((int)(seed >> 16 & 0xff), fp);
    }
    if (fp)
    {
        (void)fclose(fp);
    }
    free(path);
}

/* What a snapshot's summary says was new. */
static uint64_t new_bytes(const struct rs_repo *r, const char *name)
{
    struct rs_jval info;
    struct rs_buf  err;
    uint64_t       n = 0;

    rs_buf_init(&err);
    if (rs_repo_info(r, name, &info, &err))
    {
        const struct rs_jval *v = rs_jobject_get(&info, "new_bytes");

        (void)(v && rs_jval_u64(v, &n));
        rs_jval_free(&info);
    }
    rs_buf_free(&err);
    return n;
}

static void test_chunks(const char *dir)
{
    char                  *repo = rs_xasprintf("%s/repo3", dir);
    char                  *tree = rs_xasprintf("%s/tree3", dir);
    size_t                 size = 16 * 1024 * 1024;
    char                  *a = NULL;
    char                  *b = NULL;
    struct rs_buf          err;
    struct rs_buf          seen;
    struct rs_index        ix;
    struct rs_scan_stats   st;
    struct rs_repo        *r;
    struct rs_repo_stream *s;
    bool                   busy;

    rs_buf_init(&err);
    rs_buf_init(&seen);
    CHECK(rs_repo_init(repo, false, &err));
    CHECK(mkdir(tree, 0755) == 0);
    big_file(tree, "disk", size, 5);
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    rs_repo_set_pack_size(4 * 1024 * 1024);

    TEST_CASE("repo: a big file changed in the middle costs the chunks around the change");
    CHECK(snap(r, tree, "2026-03-01T00:00:00.000000000Z", NULL, &st, &a));
    CHECK(new_bytes(r, a) >= size);
    big_file_with(tree, "disk", size, 5, size / 2, "a hundred bytes or so, put in the middle");
    rs_index_init(&ix);
    CHECK(rs_repo_load_index(r, a, &ix, &err));
    CHECK(snap(r, tree, "2026-03-02T00:00:00.000000000Z", &ix, &st, &b));
    CHECK(new_bytes(r, b) > 0 && new_bytes(r, b) < size / 2);
    rs_index_free(&ix);

    TEST_CASE("repo: a file put together from chunks in old packs and new");
    rs_index_init(&ix);
    CHECK(rs_repo_load_index(r, b, &ix, &err));
    s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
    CHECK(read_stream(s, &seen, &err));
    CHECK(rs_repo_stream_close(s, &err));
    CHECK_INT(matching(&ix, seen.data), 1);
    rs_buf_reset(&seen);
    rs_index_free(&ix);
    rs_repo_close(r);

    TEST_CASE("repo: prune keeps the chunks a file still needs");
    {
        struct rs_repo_keep   keep;
        struct rs_repo_pruned pr;

        r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
        memset(&keep, 0, sizeof(keep));
        keep.last = 1;
        CHECK(rs_repo_prune(r, &keep, false, &pr, &err));
        CHECK_STR(err.data ? err.data : "", "");
        CHECK_INT(pr.ndropped, 1);
        CHECK(pr.packs_removed + pr.packs_rewritten > 0);
        rs_repo_pruned_free(&pr);
        rs_index_init(&ix);
        CHECK(rs_repo_load_index(r, b, &ix, &err));
        s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        CHECK_INT(matching(&ix, seen.data), 1);
        rs_buf_reset(&seen);
        rs_index_free(&ix);
        rs_repo_close(r);
    }
    rs_repo_set_pack_size(0);
    free(a);
    free(b);
    rs_buf_free(&err);
    rs_buf_free(&seen);
    free(repo);
    free(tree);
}

static int quiet_system(const char *cmd)
{
    char *q = rs_xasprintf("%s > /dev/null 2>&1", cmd);
    int   rc = system(q);

    free(q);
    return rc;
}

/* What is in `dirs`, to stderr: what a failure on a machine nobody can log
 * into had to work with. */
static void show(const char *dirs)
{
    char *cmd = rs_xasprintf("ls -la %s >&2", dirs);

    (void)fprintf(stderr, "    what was there:\n");
    (void)fflush(stderr);
    if (system(cmd) != 0)
    {
        (void)fprintf(stderr, "    (and ls said something was not)\n");
    }
    free(cmd);
}

/* Whether the first bytes of every file `pattern` matches are an OpenPGP
 * message's; and that there is at least one. */
static bool all_sealed(const char *pattern)
{
    char  *cmd = rs_xasprintf("ls %s 2> /dev/null", pattern);
    FILE  *fp = popen(cmd, "r");
    char   line[1024];
    size_t n = 0;
    bool   ok = true;

    while (fp && fgets(line, sizeof(line), fp))
    {
        int           fd;
        unsigned char head[16];
        ssize_t       got;

        line[strcspn(line, "\n")] = '\0';
        fd = open(line, O_RDONLY);
        got = fd >= 0 ? read(fd, head, sizeof(head)) : -1;
        ok = ok && got > 0 && (rs_pgp_detect(head, (size_t)got) ||
                               rs_seal_detect(head, (size_t)got));
        if (fd >= 0)
        {
            (void)close(fd);
        }
        n++;
    }
    if (fp)
    {
        (void)pclose(fp);
    }
    free(cmd);
    return ok && n > 0;
}

static size_t count(const char *pattern)
{
    char  *cmd = rs_xasprintf("ls %s 2> /dev/null | wc -l", pattern);
    FILE  *fp = popen(cmd, "r");
    size_t n = 0;

    if (fp)
    {
        if (fscanf(fp, "%zu", &n) != 1)
        {
            n = 0;
        }
        (void)pclose(fp);
    }
    free(cmd);
    return n;
}

/* How many entries directly in `dir` match the find(1) pattern `name`. */
static size_t entries(const char *dir, const char *name)
{
    char  *cmd = rs_xasprintf("find '%s' -mindepth 1 -maxdepth 1 -name '%s' 2> /dev/null | wc -l",
                              dir, name);
    FILE  *fp = popen(cmd, "r");
    size_t n = 0;

    if (fp)
    {
        if (fscanf(fp, "%zu", &n) != 1)
        {
            n = 0;
        }
        (void)pclose(fp);
    }
    free(cmd);
    return n;
}

/* The `k`th pack in `repo`, by name, without .tar.gz; NULL if there are fewer. */
static char *nth_pack(const char *repo, size_t k)
{
    char  *cmd = rs_xasprintf("cd '%s/packs' && ls *.tar.gz 2> /dev/null", repo);
    FILE  *fp = popen(cmd, "r");
    char   line[512];
    char  *name = NULL;
    size_t i = 0;

    while (fp && fgets(line, sizeof(line), fp))
    {
        line[strcspn(line, "\n")] = '\0';
        if (i++ == k && strlen(line) > 7)
        {
            name = rs_xstrndup(line, strlen(line) - 7);
        }
    }
    if (fp)
    {
        (void)pclose(fp);
    }
    free(cmd);
    return name;
}

/* rs_repo_ingest into `repo`, opened for it, of `path`: whether it went in,
 * and what was said if it did not into *why. */
static bool ingest_one(const char *repo, const char *path, struct rs_repo_ingested *got,
                       char **why)
{
    struct rs_repo *r;
    struct rs_buf   err;
    bool            busy = false;
    bool            ok;

    rs_buf_init(&err);
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    ok = r && rs_repo_ingest(r, path, got, &err);
    free(*why);
    *why = rs_xstrdup(err.data ? err.data : "");
    rs_repo_close(r);
    rs_buf_free(&err);
    return ok;
}

/* `cmd` run as one command, its output thrown away: grouped, so the last
 * redirection in it is still its own. */
static int shell_quietly(const char *cmd)
{
    char *group = rs_xasprintf("{ %s; }", cmd);
    int   rc = quiet_system(group);

    free(group);
    return rc;
}

/* The chunking key this machine's cache holds for the one repository in it. */
static char *cached_key(const char *cache)
{
    char  *cmd = rs_xasprintf("cat '%s'/*/keys/chunks 2> /dev/null", cache);
    FILE  *fp = popen(cmd, "r");
    char   line[128];
    char  *key = NULL;

    if (fp && fgets(line, sizeof(line), fp))
    {
        line[strcspn(line, "\n")] = '\0';
        key = rs_xstrdup(line);
    }
    if (fp)
    {
        (void)pclose(fp);
    }
    free(cmd);
    return key;
}

/* The first line of `cmd`'s output, or "". */
static char *first_line(const char *cmd)
{
    FILE *fp = popen(cmd, "r");
    char  line[512] = "";

    if (fp && fgets(line, sizeof(line), fp))
    {
        line[strcspn(line, "\n")] = '\0';
    }
    if (fp)
    {
        (void)pclose(fp);
    }
    return rs_xstrdup(line);
}

/* The whole snapshot `name` streamed: how many of its files were whole. */
static size_t whole_files(struct rs_repo *r, const char *name)
{
    struct rs_index        ix;
    struct rs_buf          seen;
    struct rs_buf          err;
    struct rs_repo_stream *s;
    size_t                 n;

    rs_index_init(&ix);
    rs_buf_init(&seen);
    rs_buf_init(&err);
    CHECK(rs_repo_load_index(r, name, &ix, &err));
    s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
    (void)read_stream(s, &seen, &err);
    (void)rs_repo_stream_close(s, &err);
    n = matching(&ix, seen.data);
    rs_index_free(&ix);
    rs_buf_free(&seen);
    rs_buf_free(&err);
    return n;
}

static void test_seek(const char *dir)
{
    char                 *repo = rs_xasprintf("%s/repo5", dir);
    char                 *tree = rs_xasprintf("%s/tree5", dir);
    char                 *name = NULL;
    char                 *pattern = rs_xasprintf("%s/packs/*.seek", repo);
    char                 *idxs = rs_xasprintf("%s/packs/*.idx", repo);
    char                 *cmd;
    char                 *pack;
    char                 *path;
    struct rs_buf         err;
    struct rs_buf         text;
    struct rs_scan_stats  st;
    struct rs_repo       *r;
    struct rs_repo_pruned pr;
    struct rs_repo_keep   keep;
    struct rs_repo_seek  *at = NULL;
    size_t                n = 0;
    size_t                files = 200;
    size_t                i;
    bool                  busy;

    rs_buf_init(&err);
    rs_buf_init(&text);
    CHECK(rs_repo_init(repo, false, &err));
    CHECK(mkdir(tree, 0755) == 0);
    for (i = 0; i < files; i++)
    {
        char *f = rs_xasprintf("f%03zu", i);

        big_file(tree, f, 8192, (unsigned)(1000 + i));
        free(f);
    }
    rs_repo_set_pack_size(1024 * 1024);
    rs_repo_set_segment_size(64 * 1024);
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(snap(r, tree, "2026-04-01T00:00:00.000000000Z", NULL, &st, &name));
    rs_repo_close(r);

    TEST_CASE("repo: a pack in segments, each where its .seek says");
    CHECK(count(idxs) >= 2);
    CHECK_INT(count(pattern), count(idxs));
    cmd = rs_xasprintf("cd '%s/packs' && ls *.seek | head -1", repo);
    pack = first_line(cmd);
    free(cmd);
    path = rs_xasprintf("%s/packs/%s", repo, pack);
    CHECK(slurp(path, &text));
    CHECK(rs_repo_parse_seek(text.data, text.len, &at, &n));
    CHECK(n > 4);
    free(at);
    /* Read from the start, the segments are one gzip stream. */
    cmd = rs_xasprintf("gzip -dc '%s/packs/%.*s.tar.gz' | tar tf - | wc -l", repo,
                       (int)(strlen(pack) - 5), pack);
    free(pack);
    pack = first_line(cmd);
    CHECK(atoi(pack) > 100);
    free(pack);
    free(cmd);

    TEST_CASE("repo: a snapshot in segmented packs, read whole");
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK_INT(whole_files(r, name), files);
    rs_repo_close(r);

    TEST_CASE("repo: a .seek that is wrong costs a read from the start, not a file");
    {
        char *saved = rs_xasprintf("%s.keep", path);

        CHECK(rename(path, saved) == 0);
        rs_test_write(repo, path + strlen(repo) + 1, "restate-seek 1\n1 0\n2 7\n", 0644);
        r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
        CHECK_INT(whole_files(r, name), files);
        rs_repo_close(r);
        rs_test_write(repo, path + strlen(repo) + 1, "not one\n", 0644);
        r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
        CHECK_INT(whole_files(r, name), files);
        rs_repo_close(r);
        CHECK(rename(saved, path) == 0);
        free(saved);
    }

    TEST_CASE("repo: a .seek with no pack is cleared away, and goes with its pack");
    rs_test_write(repo, "packs/20260101T000000Z-1-0001.seek", "restate-seek 1\n1 0\n", 0644);
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    memset(&keep, 0, sizeof(keep));
    keep.last = 5;
    CHECK(rs_repo_prune(r, &keep, false, &pr, &err));
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);
    CHECK_INT(count(pattern), count(idxs));

    TEST_CASE("repo: repack makes packs written before segments readable from the middle");
    rs_repo_set_segment_size(UINT64_MAX);
    for (i = 0; i < files; i += 2)
    {
        char *f = rs_xasprintf("f%03zu", i);

        big_file(tree, f, 8192, (unsigned)(5000 + i));
        free(f);
    }
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    {
        struct rs_index prev;
        char           *second = NULL;

        rs_index_init(&prev);
        CHECK(rs_repo_load_index(r, name, &prev, &err));
        CHECK(snap(r, tree, "2026-04-02T00:00:00.000000000Z", &prev, &st, &second));
        rs_index_free(&prev);
        free(name);
        name = second;
    }
    rs_repo_close(r);
    cmd = rs_xasprintf("rm -f '%s/packs/'*.seek", repo);
    CHECK(system(cmd) == 0);
    free(cmd);
    rs_repo_set_segment_size(64 * 1024);
    r = rs_repo_open(repo, RS_REPO_LOOK, &busy, &err);
    CHECK(rs_repo_repack(r, true, &pr, &err));
    CHECK_INT(pr.packs_rewritten, count(idxs));
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);
    CHECK_INT(count(pattern), 0);
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(rs_repo_repack(r, false, &pr, &err));
    CHECK_STR(err.data ? err.data : "", "");
    CHECK(pr.packs_rewritten > 0);
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);
    CHECK_INT(count(pattern), count(idxs));
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK_INT(whole_files(r, name), files);
    rs_repo_close(r);
    /* Both snapshots still name the packs their content is in now. */
    {
        char **snaps;
        size_t nsnaps;
        char **list;
        size_t nlist;

        r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
        snaps = rs_repo_snapshots(r, &nsnaps);
        CHECK_INT(nsnaps, 2);
        for (i = 0; i < nsnaps; i++)
        {
            char *packs = rs_xasprintf("%s/snapshots/%s/packs", repo, snaps[i]);

            rs_buf_reset(&text);
            CHECK(slurp(packs, &text));
            CHECK(rs_repo_parse_pack_list(text.data, text.len, &list, &nlist));
            for (n = 0; n < nlist; n++)
            {
                char *idx = rs_xasprintf("%s/packs/%s.seek", repo, list[n]);

                CHECK(access(idx, F_OK) == 0);
                free(idx);
            }
            rs_repo_free_names(list, nlist);
            free(packs);
        }
        rs_repo_free_names(snaps, nsnaps);
        rs_repo_close(r);
    }
    r = rs_repo_open(repo, RS_REPO_LOOK, &busy, &err);
    CHECK(rs_repo_repack(r, true, &pr, &err));
    CHECK_INT(pr.packs_rewritten, 0);
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);

    TEST_CASE("repo: a pack read from the middle, past a segment that is damaged");
    /* The first segment of every pack spoiled: only what is in it is lost. */
    cmd = rs_xasprintf("for p in '%s/packs/'*.tar.gz; do printf 'xxxxxxxxxxxxxxxx' | "
                       "dd of=\"$p\" bs=1 seek=40 conv=notrunc 2> /dev/null; done", repo);
    CHECK(system(cmd) == 0);
    free(cmd);
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    n = whole_files(r, name);
    CHECK(n > files / 2 && n < files);
    rs_repo_close(r);

    rs_repo_set_segment_size(0);
    rs_repo_set_pack_size(0);
    free(path);
    free(name);
    free(pattern);
    free(idxs);
    free(repo);
    free(tree);
    rs_buf_free(&text);
    rs_buf_free(&err);
}

/* What restate makes in a repository, as root makes it: the directory's.
 * Shown with a group of this user's other than its own, which it may give
 * away, rather than an owner, which only root may. */
/* A file's or directory's mode, never through a symlink; 0 if it is not there. */
static unsigned mode_of(const char *dir, const char *name)
{
    char       *path = rs_xasprintf("%s/%s", dir, name);
    struct stat st;
    unsigned    mode = lstat(path, &st) == 0 ? (unsigned)(st.st_mode & 07777) : 0;

    free(path);
    return mode;
}

/* Made as root does, where the directory's owner is another and cannot be
 * given what is made -- as a share that maps root to a user -- it is left as
 * it was made: no chmod, which on ZFS would drop what its ACL gave it. */
static void test_unadoptable(void)
{
    struct stat   tmp;
    struct rs_buf err;
    char         *path;

    if (geteuid() == 0 || stat("/tmp", &tmp) != 0 || tmp.st_uid == geteuid() ||
        !(tmp.st_mode & S_IRGRP))
    {
        return;
    }
    TEST_CASE("repo: made as root, where it cannot be the directory's, its mode is left");
    rs_buf_init(&err);
    path = rs_xasprintf("/tmp/restate-unadoptable.%ld", (long)getpid());
    rs_repo_set_adopting(true);
    CHECK(rs_repo_init(path, false, &err));
    rs_repo_set_adopting(false);
    CHECK_INT(mode_of(path, "."), 0700);
    rs_test_rmtree(path);
    free(path);
    rs_buf_free(&err);
}

static void test_adopted(const char *dir)
{
    char                 *share = rs_xasprintf("%s/share", dir);
    char                 *repo = rs_xasprintf("%s/share/repo", dir);
    char                 *tree = rs_xasprintf("%s/tree6", dir);
    char                 *name = NULL;
    char                 *cmd;
    char                 *odd;
    gid_t                 groups[64];
    gid_t                 other = 0;
    int                   ngroups = getgroups(64, groups);
    int                   i;
    struct rs_buf         err;
    struct rs_scan_stats  st;
    struct rs_repo       *r;
    struct rs_repo_pruned pr;
    bool                  busy;

    for (i = 0; i < ngroups && other == 0; i++)
    {
        other = groups[i] != getegid() ? groups[i] : 0;
    }
    if (other == 0)
    {
        (void)printf("  (ownership tests skipped: they need a second group)\n");
        free(share);
        free(repo);
        free(tree);
        return;
    }
    rs_buf_init(&err);
    CHECK(mkdir(share, 0770) == 0 && chown(share, (uid_t)-1, other) == 0);
    CHECK(mkdir(tree, 0755) == 0);
    for (i = 0; i < 20; i++)
    {
        char *f = rs_xasprintf("f%02d", i);

        big_file(tree, f, 8192, (unsigned)(9000 + i));
        free(f);
    }
    rs_repo_set_adopting(true);
    rs_repo_set_pack_size(64 * 1024);

    TEST_CASE("repo: made as root makes it, everything is the share's");
    CHECK(rs_repo_init(repo, false, &err));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(snap(r, tree, "2026-05-01T00:00:00.000000000Z", NULL, &st, &name));
    rs_repo_close(r);
    odd = rs_xasprintf("find '%s' ! -group %u | wc -l | tr -d ' '", repo, (unsigned)other);
    cmd = first_line(odd);
    CHECK_STR(cmd, "0");
    free(cmd);

    TEST_CASE("repo: a repack, as root runs it on the storage, leaves it the share's");
    cmd = rs_xasprintf("rm -f '%s/packs/'*.seek && chmod 0750 '%s/packs'", repo, repo);
    CHECK(system(cmd) == 0);
    free(cmd);
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(rs_repo_repack(r, false, &pr, &err));
    CHECK(pr.packs_rewritten > 0);
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);
    cmd = first_line(odd);
    CHECK_STR(cmd, "0");
    free(cmd);
    /* Written where the group reads, the group reads it. */
    cmd = rs_xasprintf("find '%s/packs' -type f ! -perm -0040 | wc -l | tr -d ' '", repo);
    free(odd);
    odd = cmd;
    cmd = first_line(odd);
    CHECK_STR(cmd, "0");
    free(cmd);

    /* Its mode, not its group: on a BSD, what is made takes its directory's
     * group whoever makes it. */
    TEST_CASE("repo: not root, what it makes is its own");
    rs_repo_set_adopting(false);
    cmd = rs_xasprintf("rm -f '%s/packs/'*.seek", repo);
    CHECK(system(cmd) == 0);
    free(cmd);
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(rs_repo_repack(r, false, &pr, &err));
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);
    cmd = first_line(odd);
    CHECK(geteuid() == 0 || strcmp(cmd, "0") != 0);
    free(cmd);

    rs_repo_set_pack_size(0);
    free(odd);
    free(name);
    free(share);
    free(repo);
    free(tree);
    rs_buf_free(&err);
}

/* Whether the repository `repo`'s marker says it holds post-quantum sealed
 * files. */
static bool marked_post_quantum(const char *repo)
{
    char *path = rs_xasprintf("%s/" RS_REPO_MARKER, repo);
    char *text = rs_test_slurp(path);
    bool  yes = strstr(text, "\npost-quantum\n") != NULL;

    free(text);
    free(path);
    return yes;
}

/* How many of the repository's files are OpenPGP messages, and how many
 * rekeyed ones (seal.h's RS_SEAL_OPENPGP). */
static void count_kinds(const char *repo, size_t *pgp, size_t *rekeyed)
{
    char *cmd = rs_xasprintf("find '%s' -type f ! -name restate-repository ! -name lock "
                             "! -name readers 2> /dev/null", repo);
    FILE *fp = popen(cmd, "r");
    char  line[1024];

    *pgp = 0;
    *rekeyed = 0;
    while (fp && fgets(line, sizeof(line), fp))
    {
        unsigned char head[16];
        ssize_t       got;
        int           fd;

        line[strcspn(line, "\n")] = '\0';
        fd = open(line, O_RDONLY);
        got = fd >= 0 ? read(fd, head, sizeof(head)) : -1;
        if (got > 0 && rs_pgp_detect(head, (size_t)got))
        {
            (*pgp)++;
        }
        if (got > 0 && rs_seal_kind_of(head, (size_t)got) == RS_SEAL_OPENPGP)
        {
            (*rekeyed)++;
        }
        if (fd >= 0)
        {
            (void)close(fd);
        }
    }
    if (fp)
    {
        (void)pclose(fp);
    }
    free(cmd);
}

/*
 * rekey: a repository encrypted to an OpenPGP key, its files' session keys
 * sealed instead to a post-quantum key -- counted first by a dry run, which
 * needs no key -- and read back with that key alone, gpg holding none; a
 * second run finds nothing left, and a run without the old key rekeys nothing
 * and leaves the marker as it was.
 */
static int sums_match(const char *repo);
static void storage_check(const char *repo, bool meta, const char *record,
                          struct rs_repo_checked *c, char **errs);

static void copy_rekeyed(const char *dir, const char *repo, const char *orig, size_t before)
{
    char                  *replica = rs_xasprintf("%s/replica", dir);
    char                  *other = rs_xasprintf("%s/other", dir);
    char                  *cmd;
    char                  *errs = NULL;
    char                  *packs;
    DIR                   *d;
    const struct dirent   *de;
    struct rs_buf          err;
    struct rs_repo        *r;
    struct rs_repo_copied  copied;
    struct rs_repo_checked c;
    bool                   busy;

    rs_buf_init(&err);
    TEST_CASE("repo: a rekey writes each pack's .sum with it, so a keyless check holds");
    CHECK(sums_match(repo) > 0);
    storage_check(repo, true, NULL, &c, &errs);
    CHECK_INT((int)c.packs_bad, 0);
    rs_repo_checked_free(&c);
    free(errs);
    errs = NULL;

    TEST_CASE("repo: copy to a copy made before the rekey gives its files the rekey's headers");
    cmd = rs_xasprintf("rm -rf '%s' && cp -a '%s' '%s'", replica, orig, replica);
    CHECK(system(cmd) == 0);
    free(cmd);
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK(r != NULL);
    CHECK(r && rs_repo_copy(r, NULL, replica, &copied, &busy, &err));
    CHECK(copied.already);
    CHECK_INT((int)copied.rewrapped, (int)before);
    CHECK_INT((int)copied.staged, 0);
    rs_repo_copied_free(&copied);
    CHECK(marked_post_quantum(replica));
    CHECK(sums_match(replica) > 0);
    cmd = rs_xasprintf("diff -r -q '%s/packs' '%s/packs' > /dev/null && "
                       "diff -r -q '%s/snapshots' '%s/snapshots' > /dev/null",
                       repo, replica, repo, replica);
    CHECK(system(cmd) == 0);
    free(cmd);

    TEST_CASE("repo: copy again has nothing more to give");
    CHECK(r && rs_repo_copy(r, NULL, replica, &copied, &busy, &err));
    CHECK_INT((int)copied.rewrapped, 0);
    rs_repo_copied_free(&copied);

    TEST_CASE("repo: copy to one whose files are not the same data is refused");
    cmd = rs_xasprintf("rm -rf '%s' && cp -a '%s' '%s'", other, orig, other);
    CHECK(system(cmd) == 0);
    free(cmd);
    packs = rs_xasprintf("%s/packs", other);
    d = opendir(packs);
    while (d && (de = readdir(d)) != NULL)
    {
        size_t len = strlen(de->d_name);

        if (len > 4 && strcmp(de->d_name + len - 4, ".idx") == 0)
        {
            /* Its last byte changed: the same length, other data. */
            char *path = rs_xasprintf("%s/%s", packs, de->d_name);
            FILE *f = fopen(path, "r+b");

            if (f && fseek(f, -1, SEEK_END) == 0)
            {
                int ch = fgetc(f);

                (void)fseek(f, -1, SEEK_END);
                (void)fputc(ch ^ 0xff, f);
            }
            if (f)
            {
                (void)fclose(f);
            }
            free(path);
        }
    }
    if (d)
    {
        (void)closedir(d);
    }
    free(packs);
    rs_buf_reset(&err);
    CHECK(r && !rs_repo_copy(r, NULL, other, &copied, &busy, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "there already, and not the same");
    CHECK_INT((int)copied.rewrapped, 0);
    rs_repo_copied_free(&copied);
    if (r)
    {
        rs_repo_close(r);
    }

    TEST_CASE("repo: a .sum an older rekey left stale is written again by a rekey here");
    {
        char                  *sum = NULL;
        struct rs_repo_rekeyed k;
        const char            *pqs[1];
        char                  *pqpub = rs_xasprintf("%s/pq.pub", dir);

        packs = rs_xasprintf("%s/packs", repo);
        d = opendir(packs);
        while (d && (de = readdir(d)) != NULL && !sum)
        {
            size_t len = strlen(de->d_name);

            if (len > 4 && strcmp(de->d_name + len - 4, ".sum") == 0)
            {
                sum = rs_xstrdup(de->d_name);
            }
        }
        if (d)
        {
            (void)closedir(d);
        }
        CHECK(sum != NULL);
        if (sum)
        {
            put(packs, sum, "restate-sum 1\nsha256 "
                            "0000000000000000000000000000000000000000000000000000000000000000\n"
                            "size 1\n", 0644);
        }
        CHECK(sums_match(repo) < 0);
        pqs[0] = pqpub;
        r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
        CHECK(r && rs_repo_rekey(r, pqs, 1, true, (int64_t)time(NULL), &k, &err));
        CHECK_INT((int)k.resummed, 1);
        rs_repo_rekeyed_free(&k);
        CHECK(sums_match(repo) < 0);
        CHECK(r && rs_repo_rekey(r, pqs, 1, false, (int64_t)time(NULL), &k, &err));
        CHECK_INT((int)k.resummed, 1);
        CHECK_INT((int)k.files, 0);
        rs_repo_rekeyed_free(&k);
        if (r)
        {
            rs_repo_close(r);
        }
        CHECK(sums_match(repo) > 0);
        free(sum);
        free(packs);
        free(pqpub);
    }
    rs_buf_free(&err);
    free(other);
    free(replica);
}

static void test_rekey(const char *top)
{
    char                  *dir = rs_xasprintf("%s/rekey", top);
    char                  *home = rs_xasprintf("%s/gnupg", dir);
    char                  *empty = rs_xasprintf("%s/gnupg-empty", dir);
    char                  *pub = rs_xasprintf("%s/old.pub", dir);
    char                  *pqbase = rs_xasprintf("%s/pq", dir);
    char                  *pqpub = rs_xasprintf("%s/pq.pub", dir);
    char                  *pqsec = rs_xasprintf("%s/pq.sec", dir);
    char                  *repo = rs_xasprintf("%s/repo", dir);
    char                  *repo2 = rs_xasprintf("%s/repo2", dir);
    char                  *tree = rs_xasprintf("%s/tree", dir);
    char                  *cache = rs_xasprintf("%s/cache", dir);
    char                  *stale = rs_xasprintf("%s/packs/.rekey.left.1", repo);
    char                  *orig = rs_xasprintf("%s/orig", dir);
    char                  *proxied = rs_xasprintf("%s/proxied", dir);
    char                  *undo = rs_xasprintf("%s/undo", dir);
    char                  *old_home = getenv("GNUPGHOME") ? rs_xstrdup(getenv("GNUPGHOME")) : NULL;
    const char            *recips[1];
    const char            *pqs[1];
    const char            *secs[1];
    char                  *name = NULL;
    char                  *cmd;
    char                   id[17];
    struct rs_buf          err;
    struct rs_buf          seen;
    struct rs_index        ix;
    struct rs_scan_stats   st;
    struct rs_repo        *r;
    struct rs_repo_stream *s;
    struct rs_repo_rekeyed k;
    size_t                 pgp = 0;
    size_t                 rekeyed = 0;
    size_t                 before;
    bool                   busy;

    (void)mkdir(dir, 0700);
    if (!rs_program_path(RS_PROG_GPG) || !rs_test_have_gpg())
    {
        (void)printf("  (rekey tests skipped: they need gpg)\n");
        goto done;
    }
    rs_buf_init(&err);
    rs_buf_init(&seen);
    (void)mkdir(home, 0700);
    (void)mkdir(empty, 0700);
    cmd = rs_xasprintf("GNUPGHOME='%s' gpg --batch --pinentry-mode loopback --passphrase '' "
                       "--quick-gen-key 'restate rekey <rekey@example.invalid>' "
                       "rsa3072 encr never",
                       home);
    CHECK(quiet_system(cmd) == 0);
    free(cmd);
    cmd = rs_xasprintf("GNUPGHOME='%s' gpg --batch --export > '%s' 2>/dev/null", home, pub);
    CHECK(system(cmd) == 0);
    free(cmd);
    CHECK(rs_seal_keygen(pqbase, id, &err));
    (void)setenv("GNUPGHOME", home, 1);
    rs_repo_set_cache_dir(cache);
    recips[0] = pub;
    pqs[0] = pqpub;
    secs[0] = pqsec;
    put(tree, "etc/conf", "conf\n", 0644);
    big_file(tree, "big", 3 * 1024 * 1024, 31);

    CHECK(rs_repo_init(repo, true, &err));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    if (!r)
    {
        goto out;
    }
    rs_repo_set_recipients(r, recips, 1);
    rs_repo_set_pack_size(1024 * 1024);
    CHECK(snap(r, tree, "2026-04-01T00:00:00.000000000Z", NULL, &st, &name));
    rs_repo_close(r);
    count_kinds(repo, &before, &rekeyed);
    CHECK(before >= 6);
    CHECK_INT((int)rekeyed, 0);
    /* As it was, twice: to compare with, and to rekey as restate-proxy does. */
    cmd = rs_xasprintf("cp -a '%s' '%s' && cp -a '%s' '%s'", repo, orig, repo, proxied);
    CHECK(system(cmd) == 0);
    free(cmd);

    TEST_CASE("repo: rekey --dry-run counts the OpenPGP files, by age, with no key");
    (void)setenv("GNUPGHOME", empty, 1);
    r = rs_repo_open(repo, RS_REPO_LOOK, &busy, &err);
    CHECK(r != NULL);
    CHECK(r && rs_repo_rekey(r, pqs, 1, true, (int64_t)time(NULL) + 45 * 86400, &k, &err));
    CHECK_INT((int)k.files, (int)before);
    CHECK(k.bytes > 3 * 1024 * 1024);
    CHECK_INT((int)k.already, 0);
    CHECK_INT((int)k.ages[0].files, 0);
    CHECK_INT((int)k.ages[1].files, (int)before);    /* 30 to 60 days */
    CHECK(k.oldest > 0 && k.newest >= k.oldest);
    rs_repo_rekeyed_free(&k);
    rs_repo_close(r);
    count_kinds(repo, &pgp, &rekeyed);
    CHECK_INT((int)pgp, (int)before);
    CHECK(!marked_post_quantum(repo));

    TEST_CASE("repo: rekey without the old secret key rekeys nothing, and says why");
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(r != NULL);
    CHECK(r && rs_repo_rekey(r, pqs, 1, false, (int64_t)time(NULL), &k, &err));
    CHECK_INT((int)k.files, 0);
    CHECK_INT((int)k.failed, (int)before);
    CHECK(k.nfailures > 0);
    CHECK_CONTAINS(k.nfailures > 0 ? k.failures[0] : "", "secret key");
    rs_repo_rekeyed_free(&k);
    rs_repo_close(r);
    CHECK(!marked_post_quantum(repo));
    count_kinds(repo, &pgp, &rekeyed);
    CHECK_INT((int)pgp, (int)before);

    TEST_CASE("repo: rekey seals each file's session key to the post-quantum key");
    (void)setenv("GNUPGHOME", home, 1);
    put(repo, "packs/.rekey.left.1", "left by a run stopped part way\n", 0600);
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(r != NULL);
    CHECK(r && rs_repo_rekey(r, pqs, 1, false, (int64_t)time(NULL), &k, &err));
    CHECK_INT((int)k.files, (int)before);
    CHECK_INT((int)k.failed, 0);
    rs_repo_rekeyed_free(&k);
    rs_repo_close(r);
    count_kinds(repo, &pgp, &rekeyed);
    CHECK_INT((int)pgp, 0);
    CHECK_INT((int)rekeyed, (int)before);
    CHECK(marked_post_quantum(repo));
    CHECK(access(stale, F_OK) != 0);

    TEST_CASE("repo: a rekeyed repository read with the post-quantum key alone");
    (void)setenv("GNUPGHOME", empty, 1);
    rs_repo_set_cache_dir(NULL);
    CHECK(rs_seal_use_secret_keys(secs, 1, &err));
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK(r != NULL);
    if (r)
    {
        rs_index_init(&ix);
        CHECK(rs_repo_load_index(r, name, &ix, &err));
        s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        CHECK_INT(matching(&ix, seen.data), 2);
        rs_index_free(&ix);
        rs_repo_close(r);
    }
    rs_seal_forget_secret_keys();

    TEST_CASE("repo: rekey run again finds every file rekeyed already");
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(r && rs_repo_rekey(r, pqs, 1, false, (int64_t)time(NULL), &k, &err));
    CHECK_INT((int)k.files, 0);
    CHECK_INT((int)k.already, (int)before);
    rs_repo_rekeyed_free(&k);
    if (r)
    {
        rs_repo_close(r);
    }
    copy_rekeyed(dir, repo, orig, before);

    TEST_CASE("repo: restate-proxy puts a rekeyed snapshot's signature, keeping what it "
              "replaces");
    {
        char                  *sbase = rs_xasprintf("%s/sg", dir);
        char                  *ssec = rs_xasprintf("%s/sg.sec", dir);
        char                  *sundo = rs_xasprintf("%s/sigundo", dir);
        char                  *sigfile = rs_xasprintf("snapshots/%s/index.sig", name);
        char                  *pqfile = rs_xasprintf("snapshots/%s/" RS_REPO_SIG_PQ, name);
        char                  *onfile = rs_xasprintf("%s/%s", repo, sigfile);
        char                   sid[17];
        struct rs_signing     *sg;
        struct rs_buf          a;
        struct rs_buf          b;
        struct rs_buf          got;
        struct rs_buf          why;
        struct rs_pgp_signer   who;
        struct rs_repo_rekeyed u;

        rs_buf_init(&a);
        rs_buf_init(&b);
        rs_buf_init(&got);
        rs_buf_init(&why);
        CHECK(rs_sign_keygen(sbase, sid, &err));
        sg = rs_signing_open(ssec, &err);
        CHECK(sg != NULL);
        CHECK(sg && rs_signing_post_quantum(sg));
        CHECK(sg && rs_signing_sign(sg, "one", 3, &a, &who, &err));
        CHECK(sg && rs_signing_sign(sg, "two", 3, &b, &who, &err));
        CHECK(sg && rs_signing_check(sg, "one", 3, a.data, a.len, &why) == RS_PGP_CHECKED_GOOD);
        CHECK(sg && rs_signing_check(sg, "two", 3, a.data, a.len, &why) == RS_PGP_CHECKED_BAD);
        CHECK(sg && rs_signing_check(sg, "one", 3, "junk", 4, &why) == RS_PGP_CHECKED_OTHER);
        rs_signing_close(sg);
        CHECK(rs_repo_resign_name(sigfile));
        CHECK(rs_repo_resign_name(pqfile));
        CHECK(!rs_repo_resign_name("snapshots/../index.sig"));
        CHECK(!rs_repo_resign_name("packs/x/index.sig"));
        CHECK(!rs_repo_resign_name("snapshots/x/kit"));
        r = rs_repo_open(repo, RS_REPO_HELD, &busy, &err);
        CHECK(r != NULL);
        if (r)
        {
            CHECK_INT(rs_repo_resign_put(r, sigfile, b.data, b.len, sundo, NULL, &err), 404);
            put(repo, sigfile, a.data ? a.data : "", 0644);
            CHECK_INT(rs_repo_resign_put(r, sigfile, "junk", 4, sundo, NULL, &err), 422);
            CHECK_INT(rs_repo_resign_put(r, pqfile, "junk", 4, sundo, NULL, &err), 422);
            CHECK_INT(rs_repo_resign_put(r, sigfile, b.data, b.len, sundo, NULL, &err), 201);
            CHECK(slurp(onfile, &got) && got.len == b.len &&
                  memcmp(got.data, b.data, b.len) == 0);
            rs_buf_free(&got);
            CHECK_INT(rs_repo_resign_put(r, sigfile, b.data, b.len, sundo, NULL, &err), 200);
            CHECK_INT(rs_repo_resign_put(r, pqfile, "", 0, sundo, NULL, &err), 200);
            rs_repo_close(r);
        }
        r = rs_repo_open(orig, RS_REPO_HELD, &busy, &err);
        CHECK(r != NULL);
        if (r)
        {
            /* Only a rekeyed snapshot's signatures are put this way. */
            CHECK_INT(rs_repo_resign_put(r, sigfile, b.data, b.len, NULL, NULL, &err), 422);
            rs_repo_close(r);
        }
        /* Undone on the storage host: the signature as it was. */
        r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
        CHECK(r && rs_repo_rekey_undo(r, sundo, &u, &err));
        CHECK_INT((int)u.files, 1);
        rs_repo_rekeyed_free(&u);
        CHECK(slurp(onfile, &got) && got.len == a.len && memcmp(got.data, a.data, a.len) == 0);
        rs_buf_free(&got);
        if (r)
        {
            rs_repo_close(r);
        }
        /* Removed (--drop-signatures), and that undone too. */
        r = rs_repo_open(repo, RS_REPO_HELD, &busy, &err);
        CHECK(r && rs_repo_resign_put(r, sigfile, "", 0, sundo, NULL, &err) == 201);
        CHECK(access(onfile, F_OK) != 0);
        CHECK(r && rs_repo_resign_put(r, sigfile, "", 0, sundo, NULL, &err) == 200);
        if (r)
        {
            rs_repo_close(r);
        }
        r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
        CHECK(r && rs_repo_rekey_drop_undo(r, sundo, &u, &err));
        CHECK_INT((int)u.files, 1);
        rs_repo_rekeyed_free(&u);
        if (r)
        {
            rs_repo_close(r);
        }
        CHECK(access(onfile, F_OK) != 0);
        rs_buf_free(&a);
        rs_buf_free(&b);
        rs_buf_free(&why);
        free(sbase);
        free(ssec);
        free(sundo);
        free(sigfile);
        free(pqfile);
        free(onfile);
    }

    TEST_CASE("repo: restate-proxy puts a client's header in place, keeping what it replaces");
    {
        char                 ids[1][17];
        const char           other[1][17] = { "0123456789ABCDEF" };
        const char (*const   ok_ids)[17] = (const char (*)[17])ids;
        char                 files[2][320];
        DIR                 *d = NULL;
        const struct dirent *de;
        size_t               i;
        size_t               hlen = rs_seal_header_size(1);

        memcpy(ids[0], id, sizeof(id));
        (void)snprintf(files[0], sizeof(files[0]), "snapshots/%s/index.json.gz", name);
        files[1][0] = '\0';
        cmd = rs_xasprintf("%s/packs", repo);
        d = opendir(cmd);
        free(cmd);
        while (d && (de = readdir(d)) != NULL && !files[1][0])
        {
            size_t l = strlen(de->d_name);

            if (l > 7 && strcmp(de->d_name + l - 7, ".tar.gz") == 0 && de->d_name[0] != '.')
            {
                (void)snprintf(files[1], sizeof(files[1]), "packs/%s", de->d_name);
            }
        }
        if (d)
        {
            (void)closedir(d);
        }
        CHECK(files[1][0] != '\0');
        r = rs_repo_open(proxied, RS_REPO_HELD, &busy, &err);
        CHECK(r != NULL);
        for (i = 0; r && i < 2 && files[i][0]; i++)
        {
            char         *from = rs_xasprintf("%s/%s", repo, files[i]);
            char         *to = rs_xasprintf("%s/%s", proxied, files[i]);
            char         *kept = rs_xasprintf("%s/%s", undo, files[i]);
            unsigned char hdr[32768];
            FILE         *f = fopen(from, "rb");
            size_t        got = f ? fread(hdr, 1, hlen, f) : 0;

            if (f)
            {
                (void)fclose(f);
            }
            CHECK(got == hlen);
            rs_buf_reset(&err);
            CHECK_INT(rs_repo_rekey_put(r, files[i], hdr, hlen, other, 1, undo, NULL, &err), 403);
            CHECK_CONTAINS(err.data ? err.data : "", "may not rekey to");
            rs_buf_reset(&err);
            CHECK_INT(rs_repo_rekey_put(r, files[i], hdr, hlen - 1, ok_ids, 1, undo, NULL, &err),
                      422);
            CHECK(access(kept, F_OK) != 0);
            rs_buf_reset(&err);
            CHECK_INT(rs_repo_rekey_put(r, files[i], hdr, hlen, ok_ids, 1, undo, NULL, &err), 201);
            cmd = rs_xasprintf("cmp -s '%s' '%s'", from, to);
            CHECK(system(cmd) == 0);
            free(cmd);
            CHECK(access(kept, F_OK) == 0);
            CHECK_INT(rs_repo_rekey_put(r, files[i], hdr, hlen, ok_ids, 1, undo, NULL, &err), 200);
            free(from);
            free(to);
            free(kept);
        }
        if (r)
        {
            unsigned char hdr[16] = "rs-seal";

            rs_buf_reset(&err);
            CHECK_INT(rs_repo_rekey_put(r, "packs/none.tar.gz", hdr, sizeof(hdr), ok_ids, 1,
                                        undo, NULL, &err),
                      422);
            rs_repo_close(r);
        }
        CHECK(marked_post_quantum(proxied));

        TEST_CASE("repo: rekey --undo puts back what restate-proxy replaced");
        r = rs_repo_open(proxied, RS_REPO_PRUNE, &busy, &err);
        CHECK(r != NULL);
        CHECK(r && rs_repo_rekey_undo(r, undo, &k, &err));
        CHECK_INT((int)k.files, 2);
        CHECK_INT((int)k.failed, 0);
        rs_repo_rekeyed_free(&k);
        for (i = 0; i < 2; i++)
        {
            char *a = rs_xasprintf("%s/%s", orig, files[i]);
            char *b = rs_xasprintf("%s/%s", proxied, files[i]);
            char *kept = rs_xasprintf("%s/%s", undo, files[i]);

            cmd = rs_xasprintf("cmp -s '%s' '%s'", a, b);
            CHECK(system(cmd) == 0);
            free(cmd);
            CHECK(access(kept, F_OK) != 0);
            free(a);
            free(b);
            free(kept);
        }
        /* Again, it has nothing left to do. */
        CHECK(r && rs_repo_rekey_undo(r, undo, &k, &err));
        CHECK_INT((int)k.files, 0);
        rs_repo_rekeyed_free(&k);
        rs_buf_reset(&err);
        CHECK(r && !rs_repo_rekey_undo(r, "/nonexistent/undo", &k, &err));
        rs_repo_rekeyed_free(&k);

        TEST_CASE("repo: a rekey the proxy's account cannot place is staged for rekey --apply");
        {
            char *client = rs_xasprintf("%s/client", dir);
            char *cundo = rs_xasprintf("%s/client/" RS_REKEY_UNDO_DIR, dir);
            char *capply = rs_xasprintf("%s/client/" RS_REKEY_APPLY_DIR, dir);
            char *packs = rs_xasprintf("%s/packs", proxied);
            char *snapd = rs_xasprintf("%s/snapshots/%s", proxied, name);
            int   pass;

            CHECK(mkdir(client, 0700) == 0);
            /* Once applied, once staged and undone. */
            for (pass = 0; r && pass < 2; pass++)
            {
                /* Not this account's to write: as one made ready for
                 * machines only to add to is not restate-proxy's. */
                CHECK(chmod(packs, 0500) == 0 && chmod(snapd, 0500) == 0);
                for (i = 0; i < 2; i++)
                {
                    char         *from = rs_xasprintf("%s/%s", repo, files[i]);
                    char         *was = rs_xasprintf("%s/%s", orig, files[i]);
                    char         *to = rs_xasprintf("%s/%s", proxied, files[i]);
                    char         *stg = rs_xasprintf("%s/%s", capply, files[i]);
                    unsigned char hdr[32768];
                    FILE         *f = fopen(from, "rb");
                    size_t        got = f ? fread(hdr, 1, hlen, f) : 0;

                    if (f)
                    {
                        (void)fclose(f);
                    }
                    CHECK(got == hlen);
                    rs_buf_reset(&err);
                    if (geteuid() != 0)
                    {
                        CHECK_INT(rs_repo_rekey_put(r, files[i], hdr, hlen, ok_ids, 1, cundo,
                                                    capply, &err), 202);
                        cmd = rs_xasprintf("cmp -s '%s' '%s'", was, to);
                        CHECK(system(cmd) == 0);
                        free(cmd);
                        CHECK(access(stg, F_OK) == 0);
                        /* Again: staged again, as nothing is in place. */
                        CHECK_INT(rs_repo_rekey_put(r, files[i], hdr, hlen, ok_ids, 1, cundo,
                                                    capply, &err), 202);
                    }
                    free(from);
                    free(was);
                    free(to);
                    free(stg);
                }
                /* Nothing left beside the files, which it could not have
                 * removed again. */
                cmd = rs_xasprintf("ls -a '%s' '%s' | grep -q '^\\.rekey\\.'", packs, snapd);
                CHECK(system(cmd) != 0);
                free(cmd);
                CHECK(chmod(packs, 0700) == 0 && chmod(snapd, 0700) == 0);
                if (geteuid() == 0)
                {
                    break;
                }
                rs_buf_reset(&err);
                if (pass == 0)
                {
                    unsigned flags = 0;
                    int      dfd;

                    /* Protect's flags, pretended: a snapshot's directory
                     * immutable, the packs append-only; both lifted for
                     * each file, and put back. */
                    rs_fsflags_pretend(RS_FSFLAGS_PRETEND);
                    dfd = open(snapd, O_RDONLY | O_DIRECTORY);
                    CHECK(dfd >= 0 && rs_fsflags_set(dfd, RS_FSFLAGS_IMMUTABLE) == 0);
                    if (dfd >= 0)
                    {
                        (void)close(dfd);
                    }
                    dfd = open(packs, O_RDONLY | O_DIRECTORY);
                    CHECK(dfd >= 0 && rs_fsflags_set(dfd, RS_FSFLAGS_APPEND) == 0);
                    if (dfd >= 0)
                    {
                        (void)close(dfd);
                    }
                    /* As the storage host's root runs it, STAGING/CLIENT
                     * given: its rekey-apply, within it. */
                    CHECK(rs_repo_rekey_apply(r, client, &k, &err));
                    CHECK_STR(err.data ? err.data : "", "");
                    CHECK_INT((int)k.files, 2);
                    CHECK_INT((int)k.failed, 0);
                    CHECK(k.removed);
                    CHECK(access(capply, F_OK) != 0);
                    rs_repo_rekeyed_free(&k);
                    for (i = 0; i < 2; i++)
                    {
                        char *a = rs_xasprintf("%s/%s", repo, files[i]);
                        char *b = rs_xasprintf("%s/%s", proxied, files[i]);

                        cmd = rs_xasprintf("cmp -s '%s' '%s'", a, b);
                        CHECK(system(cmd) == 0);
                        free(cmd);
                        free(a);
                        free(b);
                    }
                    /* Undone, through the journal kept as it was staged. */
                    CHECK(rs_repo_rekey_undo(r, cundo, &k, &err));
                    CHECK_INT((int)k.files, 2);
                    CHECK_INT((int)k.staged, 0);
                    rs_repo_rekeyed_free(&k);
                    dfd = open(snapd, O_RDONLY | O_DIRECTORY);
                    CHECK(dfd >= 0 && rs_fsflags_get(dfd, &flags) == 0 &&
                          flags == RS_FSFLAGS_IMMUTABLE);
                    if (dfd >= 0)
                    {
                        (void)close(dfd);
                    }
                    rs_fsflags_pretend(RS_FSFLAGS_REAL);
                } else
                {
                    /* Undone before it was applied: what was staged goes. */
                    CHECK(rs_repo_rekey_undo(r, cundo, &k, &err));
                    CHECK_INT((int)k.files, 0);
                    CHECK_INT((int)k.already, 2);
                    CHECK_INT((int)k.staged, 2);
                    rs_repo_rekeyed_free(&k);
                    cmd = rs_xasprintf("%s/%s", capply, files[0]);
                    CHECK(access(cmd, F_OK) != 0);
                    free(cmd);
                }
            }
            /* What the proxy's account could put in the staging in place of
             * a file: a link, a FIFO, a link for a directory. None is
             * followed or waited on, nor anything removed through it. */
            if (r && geteuid() != 0)
            {
                char         *from = rs_xasprintf("%s/%s", repo, files[1]);
                char         *was = rs_xasprintf("%s/%s", orig, files[1]);
                char         *to = rs_xasprintf("%s/%s", proxied, files[1]);
                char         *stg = rs_xasprintf("%s/%s", capply, files[1]);
                char         *secret = rs_xasprintf("%s/secret", dir);
                char         *decoy = rs_xasprintf("%s/decoy", dir);
                unsigned char hdr[32768];
                FILE         *f = fopen(from, "rb");
                size_t        got = f ? fread(hdr, 1, hlen, f) : 0;
                int           kind;

                if (f)
                {
                    (void)fclose(f);
                }
                CHECK(got == hlen);
                cmd = rs_xasprintf("cp '%s' '%s'", from, secret);
                CHECK(system(cmd) == 0);
                free(cmd);
                for (kind = 0; kind < 2; kind++)
                {
                    CHECK(chmod(packs, 0500) == 0);
                    CHECK_INT(rs_repo_rekey_put(r, files[1], hdr, hlen, ok_ids, 1, cundo, capply,
                                                &err), 202);
                    CHECK(chmod(packs, 0700) == 0);
                    CHECK(unlink(stg) == 0);
                    CHECK(kind == 0 ? symlink(secret, stg) == 0 : mkfifo(stg, 0600) == 0);
                    rs_buf_reset(&err);
                    CHECK(rs_repo_rekey_apply(r, capply, &k, &err));
                    CHECK_INT((int)k.files, 0);
                    CHECK_INT((int)k.failed, 1);
                    rs_repo_rekeyed_free(&k);
                    cmd = rs_xasprintf("cmp -s '%s' '%s'", was, to);
                    CHECK(system(cmd) == 0);
                    free(cmd);
                    CHECK(access(secret, F_OK) == 0);
                    CHECK(unlink(stg) == 0);
                }
                /* A link for the directory a snapshot's files are staged
                 * in, to one where a file of that name is: not listed,
                 * not removed. */
                cmd = rs_xasprintf("mkdir -p '%s/%s' && cp '%s/%s' '%s/%s/' && "
                                   "rm -rf '%s/snapshots' && mkdir '%s/snapshots' && "
                                   "ln -s '%s/%s' '%s/snapshots/%s'",
                                   decoy, name, repo, files[0], decoy, name, capply, capply, decoy,
                                   name, capply, name);
                CHECK(system(cmd) == 0);
                free(cmd);
                rs_buf_reset(&err);
                CHECK(rs_repo_rekey_apply(r, capply, &k, &err));
                CHECK_INT((int)k.files, 0);
                CHECK_INT((int)k.failed, 1);
                CHECK(k.nfailures == 1 && strstr(k.failures[0], "not followed"));
                rs_repo_rekeyed_free(&k);
                cmd = rs_xasprintf("%s/%s/index.json.gz", decoy, name);
                CHECK(access(cmd, F_OK) == 0);
                free(cmd);
                /* The journal, the same: a link for the whole of it is
                 * refused. */
                cmd = rs_xasprintf("rm -rf '%s' '%s' && ln -s '%s' '%s'", cundo, capply, decoy,
                                   cundo);
                CHECK(system(cmd) == 0);
                free(cmd);
                rs_buf_reset(&err);
                CHECK(!rs_repo_rekey_undo(r, cundo, &k, &err));
                CHECK_CONTAINS(err.data ? err.data : "", "not followed");
                rs_repo_rekeyed_free(&k);
                CHECK(unlink(cundo) == 0);
                free(from);
                free(was);
                free(to);
                free(stg);
                free(secret);
                free(decoy);
            }
            /* Staged, then the file changed under it: refused, kept. */
            if (r && geteuid() != 0)
            {
                char         *from = rs_xasprintf("%s/%s", repo, files[1]);
                unsigned char hdr[32768];
                FILE         *f = fopen(from, "rb");
                size_t        got = f ? fread(hdr, 1, hlen, f) : 0;

                if (f)
                {
                    (void)fclose(f);
                }
                CHECK(got == hlen && chmod(packs, 0500) == 0);
                CHECK_INT(rs_repo_rekey_put(r, files[1], hdr, hlen, ok_ids, 1, cundo, capply,
                                            &err), 202);
                CHECK(chmod(packs, 0700) == 0);
                cmd = rs_xasprintf("printf 'junk' > '%s/%s'", cundo, files[1]);
                CHECK(system(cmd) == 0);
                free(cmd);
                rs_buf_reset(&err);
                CHECK(rs_repo_rekey_apply(r, capply, &k, &err));
                CHECK_INT((int)k.files, 0);
                CHECK_INT((int)k.failed, 1);
                CHECK(k.nfailures == 1 &&
                      strstr(k.failures[0], "not those it had when the rekey was staged"));
                CHECK(!k.removed);
                rs_repo_rekeyed_free(&k);
                /* Undone: the journal's junk is not key packets, so that
                 * one fails, and what was staged is discarded. */
                cmd = rs_xasprintf("rm -rf '%s' '%s'", cundo, capply);
                CHECK(system(cmd) == 0);
                free(cmd);
                free(from);
            }
            rs_buf_reset(&err);
            CHECK(r && !rs_repo_rekey_apply(r, "/nonexistent/rekey-apply", &k, &err));
            rs_repo_rekeyed_free(&k);
            free(client);
            free(cundo);
            free(capply);
            free(packs);
            free(snapd);
        }

        TEST_CASE("repo: rekey --drop-undo, refused until the rekey is done");
        for (i = 0; r && i < 2; i++)
        {
            char         *from = rs_xasprintf("%s/%s", repo, files[i]);
            unsigned char hdr[32768];
            FILE         *f = fopen(from, "rb");
            size_t        got = f ? fread(hdr, 1, hlen, f) : 0;

            if (f)
            {
                (void)fclose(f);
            }
            CHECK(got == hlen);
            CHECK_INT(rs_repo_rekey_put(r, files[i], hdr, hlen, ok_ids, 1, undo, NULL, &err), 201);
            free(from);
        }
        rs_buf_reset(&err);
        CHECK(r && !rs_repo_rekey_drop_undo(r, undo, &k, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "still have keys wrapped to OpenPGP");
        rs_repo_rekeyed_free(&k);
        cmd = rs_xasprintf("%s/%s", undo, files[0]);
        CHECK(access(cmd, F_OK) == 0);
        free(cmd);

        TEST_CASE("repo: rekey --drop-undo removes the journal once every file is rekeyed");
        /* The rest rekeyed as the local rekey did them, and a file kept of
         * one pruned since. */
        cmd = rs_xasprintf("cp -R '%s/packs' '%s/snapshots' '%s/' && cp '%s'/chunk-key* '%s/' "
                           "&& cp '%s/%s' '%s/packs/gone.tar.gz'",
                           repo, repo, proxied, repo, proxied, undo, files[1], undo);
        CHECK(system(cmd) == 0);
        free(cmd);
        rs_buf_reset(&err);
        CHECK(r && rs_repo_rekey_drop_undo(r, undo, &k, &err));
        CHECK_STR(err.data ? err.data : "", "");
        CHECK_INT((int)k.files, 2);
        CHECK_INT((int)k.left, 1);
        CHECK_INT((int)k.failed, 0);
        CHECK(k.bytes > 0);
        CHECK(k.removed);
        CHECK(access(undo, F_OK) != 0);
        rs_repo_rekeyed_free(&k);
        rs_buf_reset(&err);
        CHECK(r && !rs_repo_rekey_drop_undo(r, undo, &k, &err));
        rs_repo_rekeyed_free(&k);

        TEST_CASE("repo: rekey --drop-undo refuses a link in the journal, and says so");
        cmd = rs_xasprintf("mkdir -p '%s/outside/x' '%s/snapshots' && echo keep > '%s/outside/x/f' "
                           "&& ln -s '%s/outside/x/f' '%s/chunk-key.linked' && "
                           "ln -s '%s/outside/x' '%s/snapshots/linked'",
                           dir, undo, dir, dir, undo, dir, undo);
        CHECK(system(cmd) == 0);
        free(cmd);
        rs_buf_reset(&err);
        CHECK(r && rs_repo_rekey_drop_undo(r, undo, &k, &err));
        CHECK_INT((int)k.files, 0);
        CHECK_INT((int)k.failed, 2);
        CHECK(!k.removed);
        CHECK(k.nfailures == 2 && strstr(k.failures[0], "a link is not followed") &&
              strstr(k.failures[1], "a link is not followed"));
        rs_repo_rekeyed_free(&k);
        cmd = rs_xasprintf("%s/outside/x/f", dir);
        CHECK(access(cmd, F_OK) == 0);
        free(cmd);
        cmd = rs_xasprintf("%s/chunk-key.linked", undo);
        CHECK(unlink(cmd) == 0);
        free(cmd);
        cmd = rs_xasprintf("rm -rf '%s'", undo);
        CHECK(system(cmd) == 0);
        free(cmd);
        if (r)
        {
            rs_repo_close(r);
        }
    }

    TEST_CASE("repo: rekey refuses a repository that is not encrypted");
    CHECK(rs_repo_init(repo2, false, &err));
    r = rs_repo_open(repo2, RS_REPO_PRUNE, &busy, &err);
    rs_buf_reset(&err);
    CHECK(r && !rs_repo_rekey(r, pqs, 1, false, (int64_t)time(NULL), &k, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "not encrypted");
    rs_repo_rekeyed_free(&k);
    if (r)
    {
        rs_repo_close(r);
    }

out:
    rs_repo_set_cache_dir(NULL);
    rs_repo_set_pack_size(0);
    free(name);
    rs_buf_free(&err);
    rs_buf_free(&seen);
    if (old_home)
    {
        (void)setenv("GNUPGHOME", old_home, 1);
    } else
    {
        (void)unsetenv("GNUPGHOME");
    }
done:
    free(old_home);
    free(dir);
    free(home);
    free(empty);
    free(pub);
    free(pqbase);
    free(pqpub);
    free(pqsec);
    free(repo);
    free(repo2);
    free(tree);
    free(cache);
    free(stale);
    free(orig);
    free(proxied);
    free(undo);
}

/* The inode of the repository `repo`'s marker: the same while it is only
 * added to, never replaced. */
static ino_t marker_inode(const char *repo)
{
    char       *path = rs_xasprintf("%s/" RS_REPO_MARKER, repo);
    struct stat st;
    ino_t       ino = stat(path, &st) == 0 ? st.st_ino : 0;

    free(path);
    return ino;
}

/*
 * The "post-quantum" line added to the marker in place: never written anew
 * and renamed over it, which a directory made ready for a machine or the
 * proxy only to add to (chattr +a, FreeBSD's deny-delete ACL) refuses even to
 * root; written at init when the keys are post-quantum ones; and a line a
 * crash cut short, finished.
 */
/* How many of `repo`'s files are sealed, into *sealed, and of them how many
 * to the one key `id` alone: the number. */
static size_t sealed_to(const char *repo, const char *id, size_t *sealed)
{
    char  *cmd = rs_xasprintf("find '%s' -type f ! -name restate-repository ! -name lock "
                              "! -name readers 2> /dev/null", repo);
    FILE  *fp = popen(cmd, "r");
    char   line[1024];
    size_t to_it = 0;

    *sealed = 0;
    while (fp && fgets(line, sizeof(line), fp))
    {
        unsigned char head[8192];
        char          ids[RS_SEAL_MAX_RECIPIENTS][17];
        ssize_t       got;
        size_t        n;
        int           fd;

        line[strcspn(line, "\n")] = '\0';
        fd = open(line, O_RDONLY);
        got = fd >= 0 ? read(fd, head, sizeof(head)) : -1;
        n = got > 0 ? rs_seal_recipients(head, (size_t)got, ids, RS_SEAL_MAX_RECIPIENTS, NULL)
                    : 0;
        *sealed += n > 0;
        to_it += n == 1 && strcmp(ids[0], id) == 0;
        if (fd >= 0)
        {
            (void)close(fd);
        }
    }
    if (fp)
    {
        (void)pclose(fp);
    }
    free(cmd);
    return to_it;
}

/*
 * rekey --rewrap: a repository sealed to one post-quantum key from the start
 * moved to another -- counted by a dry run with no key, refused file by file
 * without the secret key it is sealed to, then each header made again, its
 * data as it was -- read with the new key alone and not the old; through
 * restate-proxy's half, kept for --undo and staged for --apply; and a copy
 * made before it brought over by copy.
 */
static void test_rewrap(const char *top)
{
    char                  *dir = rs_xasprintf("%s/rewrap", top);
    char                  *abase = rs_xasprintf("%s/a", dir);
    char                  *bbase = rs_xasprintf("%s/b", dir);
    char                  *apub = rs_xasprintf("%s/a.pub", dir);
    char                  *asec = rs_xasprintf("%s/a.sec", dir);
    char                  *bpub = rs_xasprintf("%s/b.pub", dir);
    char                  *bsec = rs_xasprintf("%s/b.sec", dir);
    char                  *repo = rs_xasprintf("%s/repo", dir);
    char                  *orig = rs_xasprintf("%s/orig", dir);
    char                  *proxied = rs_xasprintf("%s/proxied", dir);
    char                  *replica = rs_xasprintf("%s/replica", dir);
    char                  *undo = rs_xasprintf("%s/undo", dir);
    char                  *client = rs_xasprintf("%s/client", dir);
    char                  *capply = rs_xasprintf("%s/client/" RS_REKEY_APPLY_DIR, dir);
    char                  *tree = rs_xasprintf("%s/tree", dir);
    char                  *cache = rs_xasprintf("%s/cache", dir);
    const char            *apubs[1];
    const char            *bpubs[1];
    const char            *asecs[1];
    const char            *bsecs[1];
    char                  *name = NULL;
    char                  *cmd;
    char                  *errs = NULL;
    char                   ida[17];
    char                   idb[17];
    char                   file[320];
    struct rs_buf          err;
    struct rs_buf          seen;
    struct rs_index        ix;
    struct rs_scan_stats   st;
    struct rs_repo        *r;
    struct rs_repo_stream *s;
    struct rs_repo_rekeyed k;
    struct rs_repo_copied  copied;
    struct rs_repo_checked c;
    size_t                 total = 0;
    size_t                 sealed = 0;
    bool                   busy;

    rs_buf_init(&err);
    rs_buf_init(&seen);
    (void)mkdir(dir, 0700);
    CHECK(rs_seal_keygen(abase, ida, &err));
    CHECK(rs_seal_keygen(bbase, idb, &err));
    apubs[0] = apub;
    bpubs[0] = bpub;
    asecs[0] = asec;
    bsecs[0] = bsec;
    rs_repo_set_cache_dir(cache);
    put(tree, "etc/conf", "conf\n", 0644);
    big_file(tree, "big", 3 * 1024 * 1024, 41);
    CHECK(rs_repo_init(repo, true, &err));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    if (!r)
    {
        goto done;
    }
    rs_repo_set_recipients(r, apubs, 1);
    rs_repo_set_pack_size(1024 * 1024);
    CHECK(snap(r, tree, "2026-04-01T00:00:00.000000000Z", NULL, &st, &name));
    rs_repo_close(r);
    rs_repo_set_cache_dir(NULL);
    total = sealed_to(repo, ida, &sealed);
    CHECK(total >= 6);
    CHECK_INT((int)sealed, (int)total);
    cmd = rs_xasprintf("cp -a '%s' '%s' && cp -a '%s' '%s' && cp -a '%s' '%s'", repo, orig, repo,
                       proxied, repo, replica);
    CHECK(system(cmd) == 0);
    free(cmd);

    TEST_CASE("repo: rekey --rewrap --dry-run counts the files sealed to other keys, with no key");
    rs_seal_forget_secret_keys();
    r = rs_repo_open(repo, RS_REPO_LOOK, &busy, &err);
    CHECK(r != NULL);
    if (r)
    {
        rs_repo_set_rewrap(r, true);
        CHECK(rs_repo_rekey(r, bpubs, 1, true, (int64_t)time(NULL), &k, &err));
        CHECK_INT((int)k.files, (int)total);
        CHECK_INT((int)k.rewrapped, (int)total);
        CHECK_INT((int)k.already, 0);
        rs_repo_rekeyed_free(&k);
        /* Without --rewrap, a sealed file is one sealed already. */
        rs_repo_set_rewrap(r, false);
        CHECK(rs_repo_rekey(r, bpubs, 1, true, (int64_t)time(NULL), &k, &err));
        CHECK_INT((int)k.files, 0);
        CHECK_INT((int)k.already, (int)total);
        rs_repo_rekeyed_free(&k);
        rs_repo_close(r);
    }

    TEST_CASE("repo: rekey --rewrap without the secret key it is sealed to changes nothing");
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(r != NULL);
    if (r)
    {
        rs_repo_set_rewrap(r, true);
        CHECK(rs_repo_rekey(r, bpubs, 1, false, (int64_t)time(NULL), &k, &err));
        CHECK_INT((int)k.files, 0);
        CHECK_INT((int)k.failed, (int)total);
        CHECK_CONTAINS(k.nfailures > 0 ? k.failures[0] : "", ida);
        rs_repo_rekeyed_free(&k);
        rs_repo_close(r);
    }
    CHECK_INT((int)sealed_to(repo, ida, &sealed), (int)total);

    TEST_CASE("repo: rekey --rewrap seals each file again to the new key, its data as it was");
    CHECK(rs_seal_use_secret_keys(asecs, 1, &err));
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(r != NULL);
    if (r)
    {
        rs_repo_set_rewrap(r, true);
        rs_buf_reset(&err);
        CHECK(!rs_repo_rekey(r, (const char *const *)&tree, 1, false, (int64_t)time(NULL), &k,
                             &err));
        CHECK_CONTAINS(err.data ? err.data : "", tree);
        rs_repo_rekeyed_free(&k);
        CHECK(rs_repo_rekey(r, bpubs, 1, false, (int64_t)time(NULL), &k, &err));
        CHECK_INT((int)k.files, (int)total);
        CHECK_INT((int)k.rewrapped, (int)total);
        CHECK_INT((int)k.failed, 0);
        rs_repo_rekeyed_free(&k);
        rs_repo_close(r);
    }
    CHECK_INT((int)sealed_to(repo, idb, &sealed), (int)total);
    CHECK(sums_match(repo) > 0);
    storage_check(repo, true, NULL, &c, &errs);
    CHECK_INT((int)c.packs_bad, 0);
    rs_repo_checked_free(&c);
    free(errs);
    errs = NULL;

    TEST_CASE("repo: a repository rewrapped is read with the new key, and not the old");
    CHECK(rs_seal_use_secret_keys(bsecs, 1, &err));
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK(r != NULL);
    if (r)
    {
        rs_index_init(&ix);
        CHECK(rs_repo_load_index(r, name, &ix, &err));
        s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
        CHECK(read_stream(s, &seen, &err));
        CHECK(rs_repo_stream_close(s, &err));
        CHECK_INT((int)matching(&ix, seen.data), 2);
        rs_index_free(&ix);
        rs_repo_close(r);
    }
    CHECK(rs_seal_use_secret_keys(asecs, 1, &err));
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    if (r)
    {
        rs_index_init(&ix);
        rs_buf_reset(&err);
        CHECK(!rs_repo_load_index(r, name, &ix, &err));
        CHECK_CONTAINS(err.data ? err.data : "", idb);
        rs_index_free(&ix);
        rs_repo_close(r);
    }

    TEST_CASE("repo: rekey --rewrap run again finds every file sealed to the new key");
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    if (r)
    {
        rs_repo_set_rewrap(r, true);
        CHECK(rs_repo_rekey(r, bpubs, 1, false, (int64_t)time(NULL), &k, &err));
        CHECK_INT((int)k.files, 0);
        CHECK_INT((int)k.already, (int)total);
        rs_repo_rekeyed_free(&k);
        rs_repo_close(r);
    }

    TEST_CASE("repo: restate-proxy puts a header made again, keeps the old one, and --undo "
              "puts it back");
    (void)snprintf(file, sizeof(file), "snapshots/%s/index.json.gz", name);
    r = rs_repo_open(proxied, RS_REPO_HELD, &busy, &err);
    CHECK(r != NULL);
    if (r)
    {
        char           ids[1][17];
        const char     other[1][17] = { "0123456789ABCDEF" };
        char          *from = rs_xasprintf("%s/%s", proxied, file);
        char          *want = rs_xasprintf("%s/%s", orig, file);
        char          *kept = rs_xasprintf("%s/%s", undo, file);
        struct rs_buf  head;
        struct rs_buf  hdr;
        struct rs_buf  fresh;
        int            fd = open(from, O_RDONLY);
        unsigned char  buf[32768];
        ssize_t        got = fd >= 0 ? read(fd, buf, sizeof(buf)) : -1;

        if (fd >= 0)
        {
            (void)close(fd);
        }
        memcpy(ids[0], idb, sizeof(idb));
        rs_buf_init(&head);
        rs_buf_init(&hdr);
        rs_buf_init(&fresh);
        CHECK(got > 0);
        rs_buf_add(&head, buf, got > 0 ? (size_t)got : 0);
        CHECK(rs_seal_rewrap((const unsigned char *)head.data, head.len, bpubs, 1, &hdr, &err));
        rs_buf_reset(&err);
        CHECK_INT(rs_repo_rekey_put(r, file, hdr.data, hdr.len, other, 1, undo, NULL, &err),
                  403);
        /* A header sealed to the right key, but not this file's: its salt
         * is another, and its data would not open. */
        memcpy(buf, hdr.data, hdr.len);
        buf[20] ^= 1;    /* in its salt */
        rs_buf_reset(&err);
        CHECK_INT(rs_repo_rekey_put(r, file, buf, hdr.len, (const char (*)[17])ids, 1, undo,
                                    NULL, &err),
                  422);
        CHECK_CONTAINS(err.data ? err.data : "", "not a header made again for this file");
        CHECK(access(kept, F_OK) != 0);
        rs_buf_reset(&err);
        CHECK_INT(rs_repo_rekey_put(r, file, hdr.data, hdr.len, (const char (*)[17])ids, 1,
                                    undo, NULL, &err),
                  201);
        CHECK(access(kept, F_OK) == 0);
        CHECK_INT(rs_repo_rekey_put(r, file, hdr.data, hdr.len, (const char (*)[17])ids, 1,
                                    undo, NULL, &err),
                  200);
        rs_repo_close(r);
        r = rs_repo_open(proxied, RS_REPO_PRUNE, &busy, &err);
        CHECK(r && rs_repo_rekey_undo(r, undo, &k, &err));
        CHECK_INT((int)k.files, 1);
        CHECK_INT((int)k.failed, 0);
        rs_repo_rekeyed_free(&k);
        cmd = rs_xasprintf("cmp -s '%s' '%s'", from, want);
        CHECK(system(cmd) == 0);
        free(cmd);
        CHECK(r && rs_repo_rekey_undo(r, undo, &k, &err));
        CHECK_INT((int)k.files, 0);
        rs_repo_rekeyed_free(&k);
        if (r)
        {
            rs_repo_close(r);
        }

        TEST_CASE("repo: a header made again that the proxy's account cannot place is staged, "
                  "and --apply puts it in place");
        /* Root can replace any file, so nothing is staged for it. */
        if (geteuid() != 0)
        {
            char *snapd = rs_xasprintf("%s/snapshots/%s", proxied, name);
            char *cundo = rs_xasprintf("%s/client/" RS_REKEY_UNDO_DIR, dir);

            CHECK(mkdir(client, 0700) == 0);
            r = rs_repo_open(proxied, RS_REPO_HELD, &busy, &err);
            CHECK(r != NULL && chmod(snapd, 0500) == 0);
            rs_buf_reset(&err);
            CHECK(r && rs_repo_rekey_put(r, file, hdr.data, hdr.len, (const char (*)[17])ids,
                                         1, cundo, capply, &err) == 202);
            CHECK(chmod(snapd, 0700) == 0);
            if (r)
            {
                rs_repo_close(r);
            }
            r = rs_repo_open(proxied, RS_REPO_PRUNE, &busy, &err);
            CHECK(r && rs_repo_rekey_apply(r, capply, &k, &err));
            CHECK_INT((int)k.files, 1);
            CHECK_INT((int)k.failed, 0);
            rs_repo_rekeyed_free(&k);
            rs_buf_add(&fresh, hdr.data, hdr.len);
            rs_buf_add(&fresh, head.data + rs_seal_header_size(1),
                       head.len - rs_seal_header_size(1));
            {
                /* Its head, as far as was read of it: the header made again,
                 * and the data after it as it was. */
                unsigned char *now = rs_xmalloc(fresh.len);
                FILE          *f = fopen(from, "rb");
                size_t         n = f ? fread(now, 1, fresh.len, f) : 0;

                if (f)
                {
                    (void)fclose(f);
                }
                CHECK(n == fresh.len && memcmp(now, fresh.data, fresh.len) == 0);
                free(now);
            }
            /* Undone again from its journal: the old header back. */
            CHECK(r && rs_repo_rekey_undo(r, cundo, &k, &err));
            CHECK_INT((int)k.files, 1);
            rs_repo_rekeyed_free(&k);
            cmd = rs_xasprintf("cmp -s '%s' '%s'", from, want);
            CHECK(system(cmd) == 0);
            free(cmd);
            if (r)
            {
                rs_repo_close(r);
            }
            free(snapd);
            free(cundo);
        }
        rs_buf_free(&head);
        rs_buf_free(&hdr);
        rs_buf_free(&fresh);
        free(from);
        free(want);
        free(kept);
    }

    TEST_CASE("repo: copy from a repository rewrapped gives a copy made before it the new "
              "headers");
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK(r != NULL);
    CHECK(r && rs_repo_copy(r, NULL, replica, &copied, &busy, &err));
    CHECK(copied.already);
    CHECK_INT((int)copied.rewrapped, (int)total);
    rs_repo_copied_free(&copied);
    CHECK_INT((int)sealed_to(replica, idb, &sealed), (int)total);
    CHECK(sums_match(replica) > 0);
    cmd = rs_xasprintf("diff -r -q '%s/packs' '%s/packs' > /dev/null && "
                       "diff -r -q '%s/snapshots' '%s/snapshots' > /dev/null",
                       repo, replica, repo, replica);
    CHECK(system(cmd) == 0);
    free(cmd);
    CHECK(r && rs_repo_copy(r, NULL, replica, &copied, &busy, &err));
    CHECK_INT((int)copied.rewrapped, 0);
    rs_repo_copied_free(&copied);
    if (r)
    {
        rs_repo_close(r);
    }
done:
    rs_seal_forget_secret_keys();
    free(name);
    rs_buf_free(&err);
    rs_buf_free(&seen);
    free(dir);
    free(abase);
    free(bbase);
    free(apub);
    free(asec);
    free(bpub);
    free(bsec);
    free(repo);
    free(orig);
    free(proxied);
    free(replica);
    free(undo);
    free(client);
    free(capply);
    free(tree);
    free(cache);
}

static void test_pq_marker(const char *top)
{
    char                *dir = rs_xasprintf("%s/pqmark", top);
    char                *base = rs_xasprintf("%s/key", dir);
    char                *pub = rs_xasprintf("%s/key.pub", dir);
    char                *sec = rs_xasprintf("%s/key.sec", dir);
    char                *tree = rs_xasprintf("%s/tree", dir);
    char                *fresh = rs_xasprintf("%s/fresh", dir);
    char                *kept = rs_xasprintf("%s/kept", dir);
    char                *torn = rs_xasprintf("%s/torn", dir);
    char                *plain = rs_xasprintf("%s/plain", dir);
    char                *marker;
    char                *text;
    const char          *recips[1];
    const char          *secs[1];
    char                 id[17];
    struct rs_buf        err;
    struct rs_scan_stats st;
    struct rs_repo      *r;
    char                *name = NULL;
    bool                 busy;
    ino_t                ino;
    FILE                *f;

    rs_buf_init(&err);
    (void)mkdir(dir, 0700);
    CHECK(rs_seal_keygen(base, id, &err));
    recips[0] = pub;
    secs[0] = sec;
    CHECK(rs_seal_use_secret_keys(secs, 1, &err));
    rs_repo_set_cache_dir(dir);
    put(tree, "etc/conf", "conf\n", 0644);

    TEST_CASE("repo: init with post-quantum keys marks the repository from the start");
    CHECK(rs_repo_init_for(fresh, recips, 1, &err));
    CHECK(marked_post_quantum(fresh));
    CHECK(rs_repo_dir_encrypted(fresh));
    CHECK(rs_repo_init_for(plain, NULL, 0, &err));
    CHECK(!rs_repo_dir_encrypted(plain) && !marked_post_quantum(plain));

    TEST_CASE("repo: the post-quantum line is added to the marker, never renamed over it");
    CHECK(rs_repo_init(kept, true, &err));
    ino = marker_inode(kept);
    CHECK(ino != 0);
    /* Its directory one nothing is renamed in or removed from: as a
     * machine's own account, not writable at all (root writes anyway, and
     * the inode says it all the same). */
    CHECK(chmod(kept, 0500) == 0);
    r = rs_repo_open(kept, RS_REPO_APPEND, &busy, &err);
    CHECK(r != NULL);
    if (r)
    {
        rs_repo_set_recipients(r, recips, 1);
        CHECK(snap(r, tree, "2026-12-23T00:00:00.000000000Z", NULL, &st, &name));
        CHECK_STR(err.data ? err.data : "", "");
        rs_repo_close(r);
    }
    (void)chmod(kept, 0700);
    CHECK(marked_post_quantum(kept));
    CHECK(marker_inode(kept) == ino);
    free(name);
    name = NULL;

    TEST_CASE("repo: a post-quantum line a crash cut short is finished, once");
    CHECK(rs_repo_init(torn, true, &err));
    marker = rs_xasprintf("%s/" RS_REPO_MARKER, torn);
    f = fopen(marker, "a");
    CHECK(f != NULL);
    if (f)
    {
        (void)fputs("post-qu", f);
        (void)fclose(f);
    }
    CHECK(rs_repo_dir_encrypted(torn));
    CHECK(!marked_post_quantum(torn));
    r = rs_repo_open(torn, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    if (r)
    {
        rs_repo_set_recipients(r, recips, 1);
        CHECK(snap(r, tree, "2026-12-23T00:00:01.000000000Z", NULL, &st, &name));
        rs_repo_close(r);
    }
    text = rs_test_slurp(marker);
    CHECK(strlen(text) > 24 &&
          strcmp(text + strlen(text) - 24, "\nencrypted\npost-quantum\n") == 0);
    CHECK(strstr(text, "post-qupost") == NULL);
    free(text);
    free(marker);
    free(name);

    rs_seal_forget_secret_keys();
    rs_buf_free(&err);
    free(plain);
    free(torn);
    free(kept);
    free(fresh);
    free(tree);
    free(sec);
    free(pub);
    free(base);
    free(dir);
}

/*
 * An encrypted repository, written, read, pruned and checked: with OpenPGP
 * keys through gpg, or with `pq`, restate's own post-quantum keys (seal.h),
 * which need no gpg -- the same, but for how a missing key is said and that
 * the marker says so.
 */
static void test_encrypted(const char *top, bool pq)
{
    char                  *dir = rs_xasprintf("%s/%s", top, pq ? "pq" : "pgp");
    char                  *home = rs_xasprintf("%s/gnupg", dir);
    char                  *sec = rs_xasprintf("%s/key.sec", dir);
    char                  *empty = rs_xasprintf("%s/gnupg-empty", dir);
    char                  *pub = rs_xasprintf("%s/pub.gpg", dir);
    char                  *repo = rs_xasprintf("%s/erepo", dir);
    char                  *tree = rs_xasprintf("%s/etree", dir);
    char                  *cache = rs_xasprintf("%s/cache", dir);
    char                  *key1 = NULL;
    char                  *key2 = NULL;
    char                  *old_home = getenv("GNUPGHOME") ? rs_xstrdup(getenv("GNUPGHOME")) : NULL;
    const char            *recips[1];
    char                  *first = NULL;
    char                  *second = NULL;
    char                  *third = NULL;
    char                  *pattern;
    char                  *cmd;
    struct rs_buf          err;
    struct rs_buf          seen;
    struct rs_index        ix;
    struct rs_scan_stats   st;
    struct rs_repo        *r;
    struct rs_repo_stream *s;
    struct rs_repo_keep    keep;
    struct rs_repo_pruned  pr;
    bool                   busy;
    const char            *secs[1];
    const char            *no_key = pq ? "no secret key was given" : "could not be decrypted";

    (void)mkdir(dir, 0700);
    if (!pq && (!rs_program_path(RS_PROG_GPG) || !rs_test_have_gpg()))
    {
        (void)printf("  (encrypted repository tests with OpenPGP keys skipped: they need "
                     "gpg)\n");
        goto done;
    }
    rs_buf_init(&err);
    rs_buf_init(&seen);
    (void)mkdir(home, 0700);
    (void)mkdir(empty, 0700);
    secs[0] = sec;
    if (pq)
    {
        char *base = rs_xasprintf("%s/key", dir);
        char  id[17];

        free(pub);
        pub = rs_xasprintf("%s/key.pub", dir);
        CHECK(rs_seal_keygen(base, id, &err));
        CHECK(rs_seal_use_secret_keys(secs, 1, &err));
        free(base);
    } else
    {
        cmd = rs_xasprintf("GNUPGHOME='%s' gpg --batch --pinentry-mode loopback --passphrase '' "
                           "--quick-gen-key 'restate test <test@example.invalid>' "
                           "default default never",
                           home);
        CHECK(quiet_system(cmd) == 0);
        free(cmd);
        cmd = rs_xasprintf("GNUPGHOME='%s' gpg --batch --export > '%s' 2>/dev/null", home, pub);
        CHECK(system(cmd) == 0);
        free(cmd);
    }
    (void)setenv("GNUPGHOME", home, 1);
    rs_repo_set_cache_dir(cache);
    recips[0] = pub;
    put(tree, "etc/conf", "conf\n", 0644);
    big_file(tree, "big", 3 * 1024 * 1024, 11);

    TEST_CASE("repo: an encrypted repository, and the keys it needs");
    CHECK(rs_repo_init(repo, true, &err));
    CHECK(rs_repo_dir_encrypted(repo));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    if (!r)
    {
        goto out;
    }
    CHECK(rs_repo_encrypted(r));
    CHECK(rs_repo_writer_begin(r, &err) == NULL);
    CHECK_CONTAINS(err.data ? err.data : "", "give the public keys");
    rs_buf_reset(&err);
    rs_repo_set_recipients(r, recips, 1);
    rs_repo_set_pack_size(1024 * 1024);
    CHECK(snap(r, tree, "2026-04-01T00:00:00.000000000Z", NULL, &st, &first));

    TEST_CASE("repo: everything in it encrypted, and this machine's copy of what it wrote");
    CHECK(marked_post_quantum(repo) == pq);
    pattern = rs_xasprintf("'%s'/packs/*.idx", repo);
    CHECK(all_sealed(pattern));
    free(pattern);
    pattern = rs_xasprintf("'%s'/packs/*.tar.gz", repo);
    CHECK(all_sealed(pattern));
    free(pattern);
    pattern = rs_xasprintf("'%s'/snapshots/*/[ik]*", repo);
    CHECK(all_sealed(pattern));
    free(pattern);
    /* All but the pack lists and the .sums, which name packs and nothing
     * of what is in them, for the storage to check and prune by. */
    pattern = rs_xasprintf("grep -qx 'restate-packs 1' '%s'/snapshots/*/packs && "
                           "grep -q '^restate-sum 1$' '%s'/packs/*.sum", repo, repo);
    CHECK(quiet_system(pattern) == 0);
    free(pattern);
    pattern = rs_xasprintf("'%s'/*/packs/*.idx", cache);
    CHECK(count(pattern) >= 2);
    if (count(pattern) < 2)
    {
        char *dirs = rs_xasprintf("'%s'/packs '%s'/* '%s'/*/packs", repo, cache, cache);

        show(dirs);
        free(dirs);
    }
    free(pattern);
    /* The chunking key: in the repository, encrypted, and here in the clear. */
    pattern = rs_xasprintf("'%s'/" RS_REPO_CHUNK_KEY, repo);
    CHECK(all_sealed(pattern));
    free(pattern);
    pattern = rs_xasprintf("'%s'/*/keys/chunks", cache);
    CHECK_INT(count(pattern), 1);
    free(pattern);
    key1 = cached_key(cache);
    CHECK(key1 && strlen(key1) == 64);
    pattern = rs_xasprintf("'%s'/*/snapshots/*.json.gz", cache);
    CHECK_INT(count(pattern), 1);
    free(pattern);

    TEST_CASE("repo: an encrypted repository read back with its secret key");
    rs_index_init(&ix);
    CHECK(rs_repo_load_index(r, first, &ix, &err));
    s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
    CHECK(read_stream(s, &seen, &err));
    CHECK(rs_repo_stream_close(s, &err));
    CHECK_INT(matching(&ix, seen.data), 2);
    CHECK(new_bytes(r, first) > 0);
    rs_buf_reset(&seen);
    rs_index_free(&ix);
    rs_repo_close(r);

    TEST_CASE("repo: an encrypted repository's packs decrypted once a read, however often "
              "it goes back into them");
    {
        char           *otree = rs_xasprintf("%s/otree", dir);
        char           *orepo = rs_xasprintf("%s/orepo", dir);
        char           *oname = NULL;
        char           *a = rs_xasprintf("%s/a", otree);
        char           *b = rs_xasprintf("%s/b", otree);
        struct rs_repo *o;

        put(otree, "etc/conf", "conf\n", 0644);
        big_file(otree, "a", 8 * 1024 * 1024, 21);
        CHECK(rs_repo_init(orepo, true, &err));
        o = rs_repo_open(orepo, RS_REPO_WRITE, &busy, &err);
        CHECK(o != NULL);
        if (o)
        {
            static const char *const only_a[] = { "/a" };
            uint64_t                 before;
            uint64_t                 most;
            uint64_t                 ahead;
            size_t                   packs;
            FILE                    *in;
            FILE                    *out;
            int                      k;

            rs_repo_set_recipients(o, recips, 1);
            /* a first, alone, so its chunks go into the packs in its own
             * order. Stored in one snapshot with b, whichever of the two the
             * directory listed first was stored first; with b first, where a
             * pack ended among a's quarters depended on the random chunking
             * key, and about one run in a hundred a read of a alone had to
             * hold three packs at once. */
            CHECK(snap(o, otree, "2026-03-31T00:00:00.000000000Z", NULL, &st, &oname));
            free(oname);
            oname = NULL;
            /* b: a's quarters, last first, so its chunks are a's out of order. */
            in = fopen(a, "r");
            out = fopen(b, "w");
            for (k = 3; in && out && k >= 0; k--)
            {
                char   chunk[65536];
                size_t left = 2 * 1024 * 1024;

                (void)fseek(in, (long)k * 2 * 1024 * 1024, SEEK_SET);
                while (left > 0)
                {
                    size_t got = fread(chunk, 1, sizeof(chunk), in);

                    if (got == 0)
                    {
                        break;
                    }
                    (void)fwrite(chunk, 1, got, out);
                    left -= got;
                }
            }
            if (in)
            {
                (void)fclose(in);
            }
            if (out)
            {
                (void)fclose(out);
            }
            CHECK(snap(o, otree, "2026-04-01T00:00:00.000000000Z", NULL, &st, &oname));
            pattern = rs_xasprintf("'%s'/packs/*.tar.gz", orepo);
            packs = count(pattern);
            free(pattern);
            CHECK(packs >= 4);
            rs_index_init(&ix);
            CHECK(rs_repo_load_index(o, oname, &ix, &err));
            before = rs_repo_unsealed();
            (void)rs_repo_unsealed_most();
            s = rs_repo_stream_open(o, &ix, NULL, 0, &err);
            CHECK(read_stream(s, &seen, &err));
            CHECK(rs_repo_stream_close(s, &err));
            CHECK_INT(matching(&ix, seen.data), 3);
            CHECK(rs_repo_unsealed() - before <= packs);
            CHECK(rs_repo_unsealed() - before > 0);
            most = rs_repo_unsealed_most();
            rs_buf_reset(&seen);

            TEST_CASE("repo: a decrypted pack let go once the read is past it");
            before = rs_repo_unsealed();
            /* a alone, its chunks in one pack after another: each let go as
             * the read goes on to the next, so that two at most are held,
             * where every one of them was kept before. */
            s = rs_repo_stream_open(o, &ix, only_a, 1, &err);
            CHECK(read_stream(s, &seen, &err));
            CHECK(rs_repo_stream_close(s, &err));
            CHECK_CONTAINS(seen.data, "/a");
            CHECK(strstr(seen.data, "/b") == NULL);
            ahead = rs_repo_unsealed_most();
            CHECK(ahead > 0);
            CHECK(ahead <= 2);
            CHECK(ahead < most || most <= 2);
            CHECK(rs_repo_unsealed() - before >= 4);
            rs_buf_reset(&seen);
            /* Room for one at a time: each let go as the next is read. */
            rs_repo_set_unsealed_bytes(1);
            s = rs_repo_stream_open(o, &ix, NULL, 0, &err);
            CHECK(read_stream(s, &seen, &err));
            CHECK(rs_repo_stream_close(s, &err));
            CHECK_INT(matching(&ix, seen.data), 3);
            rs_repo_set_unsealed_bytes(0);
            rs_buf_reset(&seen);
            rs_index_free(&ix);
            rs_repo_close(o);
        }
        free(oname);
        free(a);
        free(b);
        free(otree);
        free(orepo);
    }

    TEST_CASE("repo: captured into, and pruned, without the secret key");
    (void)setenv("GNUPGHOME", empty, 1);
    rs_seal_forget_secret_keys();
    rs_quiet = true;
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    rs_repo_set_recipients(r, recips, 1);
    rs_index_init(&ix);
    CHECK(!rs_repo_load_index(r, first, &ix, &err));
    CHECK_CONTAINS(err.data ? err.data : "", no_key);
    rs_buf_reset(&err);
    rs_index_free(&ix);
    rs_index_init(&ix);
    CHECK(rs_repo_load_index_cached(r, first, &ix, &err));
    put(tree, "etc/conf", "changed\n", 0644);
    CHECK(snap(r, tree, "2026-04-02T00:00:00.000000000Z", &ix, &st, &second));
    CHECK_INT(st.reused, 1);
    CHECK(new_bytes(r, second) == 0);   /* its summary cannot be read */
    rs_index_free(&ix);
    rs_repo_close(r);
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    memset(&keep, 0, sizeof(keep));
    keep.last = 1;
    CHECK(rs_repo_prune(r, &keep, false, &pr, &err));
    CHECK_STR(err.data ? err.data : "", "");
    CHECK_INT(pr.ndropped, 1);
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);

    TEST_CASE("repo: without the cache or the key, a capture stores what it cannot see again, "
              "and prune removes nothing");
    rs_test_rmtree(cache);
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    rs_repo_set_recipients(r, recips, 1);
    CHECK(snap(r, tree, "2026-04-03T00:00:00.000000000Z", NULL, &st, &third));
    rs_repo_close(r);
    /* A key of its own, since it cannot read the repository's; which stays. */
    key2 = cached_key(cache);
    CHECK(key2 && key1 && strcmp(key1, key2) != 0);
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(!rs_repo_prune(r, &keep, false, &pr, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "could not be read");
    rs_buf_reset(&err);
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);
    rs_quiet = false;

    TEST_CASE("repo: an encrypted repository is not checked without its key");
    {
        struct rs_repo_checked c;

        r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
        CHECK(!rs_repo_check(r, NULL, &c, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "could not be decrypted, so it cannot be checked");
        rs_buf_reset(&err);
        rs_repo_close(r);
    }

    TEST_CASE("repo: with the key again, the repository's chunking key is read back");
    (void)setenv("GNUPGHOME", home, 1);
    if (pq)
    {
        CHECK(rs_seal_use_secret_keys(secs, 1, &err));
    }
    rs_test_rmtree(cache);
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    rs_repo_set_recipients(r, recips, 1);
    {
        struct rs_repo_writer *w = rs_repo_writer_begin(r, &err);

        CHECK(w != NULL);
        rs_repo_writer_abort(w);
    }
    rs_repo_close(r);
    free(key2);
    key2 = cached_key(cache);
    CHECK(key2 && key1 && strcmp(key1, key2) == 0);

    TEST_CASE("repo: with the key again, prune rewrites, and what is left is whole");
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(rs_repo_prune(r, &keep, false, &pr, &err));
    CHECK_STR(err.data ? err.data : "", "");
    CHECK(pr.packs_left > 0 || pr.packs_removed > 0);
    if (pr.packs_left == 0 && pr.packs_removed == 0)
    {
        char *dirs = rs_xasprintf("'%s'/packs '%s'/snapshots/* '%s'/*/packs", repo, repo, cache);

        show(dirs);
        free(dirs);
    }
    rs_repo_pruned_free(&pr);
    rs_repo_set_recipients(r, recips, 1);
    CHECK(rs_repo_prune(r, &keep, false, &pr, &err));
    rs_repo_pruned_free(&pr);
    rs_index_init(&ix);
    CHECK(rs_repo_load_index(r, third, &ix, &err));
    s = rs_repo_stream_open(r, &ix, NULL, 0, &err);
    CHECK(read_stream(s, &seen, &err));
    CHECK(rs_repo_stream_close(s, &err));
    CHECK_INT(matching(&ix, seen.data), 2);
    rs_buf_reset(&seen);
    rs_index_free(&ix);

    TEST_CASE("repo: an encrypted repository's packs are whole, and repack says so");
    pattern = rs_xasprintf("'%s'/packs/*.seek", repo);
    CHECK_INT(count(pattern), 0);
    free(pattern);
    CHECK(!rs_repo_repack(r, true, &pr, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "gpg reads one only from its start");
    rs_buf_reset(&err);
    rs_repo_pruned_free(&pr);
    rs_repo_close(r);

    TEST_CASE("repo: an encrypted repository checked, with its key");
    {
        struct rs_repo_checked c;

        r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
        CHECK(rs_repo_check(r, NULL, &c, &err));
        CHECK_INT(c.packs_bad, 0);
        CHECK_INT(c.snapshots_bad, 0);
        CHECK(c.chunks > 0);
        rs_repo_close(r);
    }

    TEST_CASE("repo: ingest into an encrypted repository, and what it refuses there");
    {
        char                   *plain = rs_xasprintf("%s/eplain", dir);
        char                   *enc2 = rs_xasprintf("%s/erepo2", dir);
        char                   *why = NULL;
        char                   *pk;
        char                   *path;
        struct rs_repo_ingested got;
        struct rs_repo_checked  c;
        size_t                  i;

        memset(&got, 0, sizeof(got));
        CHECK(rs_repo_init(plain, false, &err));
        CHECK(rs_repo_init(enc2, true, &err));
        pk = nth_pack(repo, 0);
        CHECK(pk != NULL);
        path = rs_xasprintf("%s/packs/%s.tar.gz", repo, pk ? pk : "none");
        CHECK(!ingest_one(plain, path, &got, &why));
        CHECK_CONTAINS(why, "it is encrypted");
        free(path);
        free(pk);
        for (i = 0; (pk = nth_pack(repo, i)) != NULL; i++)
        {
            path = rs_xasprintf("%s/packs/%s.tar.gz", repo, pk);
            CHECK(ingest_one(enc2, path, &got, &why));
            free(path);
            free(pk);
        }
        path = rs_xasprintf("%s/snapshots/%s", repo, third);
        CHECK(!ingest_one(plain, path, &got, &why));
        CHECK(ingest_one(enc2, path, &got, &why));
        CHECK_INT(got.snapshots_added, 1);
        free(path);
        /* Marked by what it took in, as the proxy's ingest marks it. */
        CHECK(marked_post_quantum(enc2) == pq);
        r = rs_repo_open(enc2, RS_REPO_READ, &busy, &err);
        CHECK(r && rs_repo_check(r, NULL, &c, &err));
        CHECK_INT(c.packs_bad, 0);
        CHECK_INT(c.snapshots_bad, 0);
        CHECK_INT(c.missing, 0);
        rs_repo_close(r);
        /* A .seek beside an encrypted pack is not one restate would write. */
        pk = nth_pack(repo, 0);
        path = rs_xasprintf("%s/estage", dir);
        cmd = rs_xasprintf("mkdir -p '%s' && cd '%s/packs' && cp %s.tar.gz %s.sum %s.idx '%s'/ && "
                           "echo x > '%s/%s.seek'", path, repo, pk, pk, pk, path, path, pk);
        CHECK(shell_quietly(cmd) == 0);
        free(cmd);
        cmd = rs_xasprintf("%s/%s.tar.gz", path, pk);
        CHECK(!ingest_one(plain, cmd, &got, &why));
        {
            char *enc3 = rs_xasprintf("%s/erepo3", dir);

            CHECK(rs_repo_init(enc3, true, &err));
            CHECK(!ingest_one(enc3, cmd, &got, &why));
            CHECK_CONTAINS(why, "an encrypted pack has none");
            free(enc3);
        }
        free(cmd);
        free(path);
        free(pk);
        free(why);
        free(plain);
        free(enc2);
    }

out:
    rs_quiet = false;
    rs_repo_set_pack_size(0);
    rs_repo_set_cache_dir(NULL);
    if (!pq)
    {
        cmd = rs_xasprintf("GNUPGHOME='%s' gpgconf --kill gpg-agent", home);
        (void)quiet_system(cmd);
        free(cmd);
    }
    rs_seal_forget_secret_keys();
    rs_buf_free(&err);
    rs_buf_free(&seen);
    free(key1);
    free(key2);
    free(first);
    free(second);
    free(third);

done:
    if (old_home)
    {
        (void)setenv("GNUPGHOME", old_home, 1);
    } else
    {
        (void)unsetenv("GNUPGHOME");
    }
    free(old_home);
    free(home);
    free(sec);
    free(dir);
    free(empty);
    free(pub);
    free(repo);
    free(tree);
    free(cache);
}

/* The first file in `dir` whose name ends in `ext`, as a path; NULL if none. */
static char *a_file(const char *dir, const char *ext)
{
    DIR                 *d = opendir(dir);
    const struct dirent *de;
    char                *found = NULL;
    char                *best = NULL;

    while (d && (de = readdir(d)) != NULL)
    {
        size_t len = strlen(de->d_name);

        if (len > strlen(ext) && strcmp(de->d_name + len - strlen(ext), ext) == 0 &&
            (!best || strcmp(de->d_name, best) < 0))
        {
            free(best);
            best = rs_xstrdup(de->d_name);
        }
    }
    if (d)
    {
        (void)closedir(d);
    }
    if (best)
    {
        found = rs_xasprintf("%s/%s", dir, best);
        free(best);
    }
    return found;
}

/* What a check found, and what it warned of. */
struct checked_run {
    struct rs_repo        *r;
    struct rs_repo_checked c;
    bool                   ok;
    char                  *said;
    char                  *warned;
};

static int run_check(const void *arg)
{
    struct checked_run *run = (struct checked_run *)(uintptr_t)arg;
    struct rs_buf       err;

    rs_buf_init(&err);
    run->ok = rs_repo_check(run->r, NULL, &run->c, &err);
    run->said = rs_buf_detach(&err);
    return run->ok ? 0 : 1;
}

/* `repo` copied to `dir`/`name`, with `how` done to it by sh in its packs
 * directory ($idx and $pack the first pack's), then checked. */

static void check_copy(const char *dir, const char *repo, const char *name, const char *how,
                       struct checked_run *out)
{
    char           *copy = rs_xasprintf("%s/%s", dir, name);
    char           *packs = rs_xasprintf("%s/packs", copy);
    char           *cmd = rs_xasprintf("cp -R '%s' '%s'", repo, copy);
    char           *idx;
    char           *outs = NULL;
    struct rs_buf   err;
    bool            busy;

    CHECK(quiet_system(cmd) == 0);
    free(cmd);
    idx = a_file(packs, ".idx");
    if (idx && how)
    {
        size_t len = strlen(idx);

        cmd = rs_xasprintf("cd '%s' && idx='%s' pack='%.*s.tar.gz' && { %s; }", packs, idx,
                           (int)(len - 4), idx, how);
        CHECK(quiet_system(cmd) == 0);
        free(cmd);
    }
    free(idx);
    memset(out, 0, sizeof(*out));
    rs_buf_init(&err);
    out->r = rs_repo_open(copy, RS_REPO_READ, &busy, &err);
    CHECK(out->r != NULL);
    if (out->r)
    {
        (void)rs_test_capture(run_check, out, &outs, &out->warned);
        free(outs);
        rs_repo_close(out->r);
    }
    rs_buf_free(&err);
    free(packs);
    free(copy);
}

static void test_checked(const char *dir)
{
    char                *repo = rs_xasprintf("%s/crepo", dir);
    char                *tree = rs_xasprintf("%s/ctree", dir);
    char                *name = NULL;
    struct rs_scan_stats st;
    struct rs_repo      *r;
    struct rs_buf        err;
    struct checked_run   run;
    bool                 busy;

    rs_buf_init(&err);
    put(tree, "etc/small", "small\n", 0644);
    put(tree, "home/u/notes", "notes\n", 0644);
    big_file(tree, "home/u/big", 3 * RS_REPO_CHUNK_AVG, 7);
    CHECK(rs_repo_init(repo, false, &err));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    if (!r)
    {
        free(repo);
        free(tree);
        return;
    }
    CHECK(snap(r, tree, "2026-10-01T00:00:00.000000000Z", NULL, &st, &name));
    free(name);
    put(tree, "etc/small", "small, and changed\n", 0644);
    CHECK(snap(r, tree, "2026-10-02T00:00:00.000000000Z", NULL, &st, &name));
    free(name);
    rs_repo_close(r);

    TEST_CASE("repo: a repository checked, and whole");
    check_copy(dir, repo, "c-whole", NULL, &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs, 2);
    CHECK_INT(run.c.packs_bad, 0);
    CHECK(run.c.chunks >= 4);
    CHECK(run.c.bytes >= 3 * RS_REPO_CHUNK_AVG);
    CHECK_INT(run.c.snapshots, 2);
    CHECK_INT(run.c.snapshots_bad, 0);
    CHECK_INT(run.c.files, 6);
    CHECK_INT(run.c.missing, 0);
    CHECK_INT(run.c.leftovers, 0);
    free(run.said);
    free(run.warned);

    /* More padding than a pipe holds: gzip must be read to its end, not
     * killed writing it. */
    TEST_CASE("repo: checked, a pack padded far past its end");
    check_copy(dir, repo, "c-padded",
               "dd if=/dev/zero bs=65536 count=16 2> /dev/null | gzip -c >> \"$pack\"", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs_bad, 0);
    CHECK_INT(run.c.snapshots_bad, 0);
    free(run.said);
    free(run.warned);

    TEST_CASE("repo: checked, a chunk not what its index says");
    check_copy(dir, repo, "c-digest",
               "sed '2s/^\\([0-9]* \\)./\\1x/' \"$idx\" > t && sed 's/ x/ 0/' t > \"$idx\"", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs_bad, 1);
    CHECK(run.c.missing >= 1);
    CHECK(run.c.snapshots_bad >= 1);
    free(run.said);
    free(run.warned);

    TEST_CASE("repo: checked, a pack that has gone");
    check_copy(dir, repo, "c-gone", "rm \"$pack\"", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs, 1);
    CHECK_INT(run.c.packs_bad, 1);
    CHECK_INT(run.c.snapshots_bad, 2);
    free(run.said);
    free(run.warned);

    TEST_CASE("repo: checked, a pack cut short");
    check_copy(dir, repo, "c-short",
               "dd if=\"$pack\" of=t bs=2000 count=1 2> /dev/null && mv t \"$pack\"", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs_bad, 1);
    CHECK(run.c.missing >= 1);
    free(run.said);
    free(run.warned);

    TEST_CASE("repo: checked, a pack's index that is not one");
    check_copy(dir, repo, "c-garbled", "echo nonsense > \"$idx\"", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs_bad, 1);
    free(run.said);
    free(run.warned);

    TEST_CASE("repo: checked, an index listing a member its pack has not");
    check_copy(dir, repo, "c-more", "echo \"999 - 1\" >> \"$idx\"", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs_bad, 1);
    CHECK_INT(run.c.missing, 0);
    free(run.said);
    free(run.warned);

    TEST_CASE("repo: checked, a pack holding a member its index does not list");
    check_copy(dir, repo, "c-less", "sed '2d' \"$idx\" > t && mv t \"$idx\"", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs_bad, 1);
    free(run.said);
    free(run.warned);

    TEST_CASE("repo: checked, a snapshot whose index has gone, and a capture's leftover");
    check_copy(dir, repo, "c-snap",
               "rm ../snapshots/20261001T000000Z/index.json.gz && cp \"$pack\" left.tar.gz", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.packs_bad, 0);
    CHECK_INT(run.c.leftovers, 1);
    CHECK_INT(run.c.snapshots, 2);
    CHECK_INT(run.c.snapshots_bad, 1);
    free(run.said);
    free(run.warned);

    TEST_CASE("repo: checked, a snapshot whose kit cannot be read");
    check_copy(dir, repo, "c-kit", "rm ../snapshots/20261002T000000Z/kit", &run);
    CHECK(run.ok);
    CHECK_INT(run.c.snapshots_bad, 1);
    free(run.said);
    free(run.warned);

    rs_buf_free(&err);
    free(repo);
    free(tree);
}

/* Whether `text` is a .sum, by its whole length. */
static bool sum_ok(const char *text)
{
    char     hex[RS_SHA256_HEX_SIZE];
    uint64_t size = 0;

    return rs_repo_parse_sum(text, strlen(text), hex, &size);
}

static void test_formats(void)
{
    static const char good_sum[] =
        "restate-sum 1\nsha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "size 1234\n";
    char                  hex[RS_SHA256_HEX_SIZE];
    uint64_t              size = 0;
    char                **names = NULL;
    size_t                n = 0;
    struct rs_repo_record rec;

    TEST_CASE("repo: a pack's .sum, parsed");
    CHECK(rs_repo_parse_sum(good_sum, strlen(good_sum), hex, &size));
    CHECK_INT(size, 1234);
    CHECK_STR(hex, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    CHECK(sum_ok("restate-sum 1\nsha256 0123456789abcdef0123456789abcdef0123456789abcdef"
                 "0123456789abcdef\nsize 0\n"));
    CHECK(!rs_repo_parse_sum("restate-sum 2\n", 14, hex, &size));
    CHECK(!rs_repo_parse_sum(good_sum, strlen(good_sum) - 1, hex, &size));
    CHECK(!sum_ok("restate-sum 1\nsha256 0123456789ABCDEF0123456789abcdef0123456789abcdef"
                  "0123456789abcdef\nsize 1\n"));
    CHECK(!sum_ok("restate-sum 1\nsha256 0123456789abcdef0123456789abcdef0123456789abcdef"
                  "0123456789abcdef\nsize 01\n"));
    CHECK(!sum_ok("restate-sum 1\nsha256 0123456789abcdef0123456789abcdef0123456789abcdef"
                  "0123456789abcdef\nsize 99999999999999999999\n"));
    CHECK(!sum_ok("restate-sum 1\nsha256 0123456789abcdef0123456789abcdef0123456789abcdef"
                  "0123456789abcdef\nsize x\n"));
    CHECK(!rs_repo_parse_sum("restate-sum 1\nsha1 01\n", 22, hex, &size));

    TEST_CASE("repo: a snapshot's pack list, parsed");
    CHECK(rs_repo_parse_pack_list("restate-packs 1\na\nb\n", 20, &names, &n));
    CHECK_INT(n, 2);
    rs_repo_free_names(names, n);
    CHECK(rs_repo_parse_pack_list("restate-packs 1\n", 16, &names, &n));
    CHECK_INT(n, 0);
    CHECK(!rs_repo_parse_pack_list("restate-packs 1\nb\na\n", 20, &names, &n));
    CHECK(!rs_repo_parse_pack_list("restate-packs 1\na\na\n", 20, &names, &n));
    CHECK(!rs_repo_parse_pack_list("restate-packs 1\n../x\n", 21, &names, &n));
    CHECK(!rs_repo_parse_pack_list("restate-packs 1\na", 17, &names, &n));
    CHECK(!rs_repo_parse_pack_list("restate-packs 2\n", 16, &names, &n));
    CHECK(names == NULL && n == 0);

    TEST_CASE("repo: a check's record, parsed");
    {
        const char *hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        char       *text = rs_xasprintf("restate-record 1\npacks/a.idx %s 10\n"
                                        "snapshots/x/kit %s 0\n",
                                        hash, hash);
        char       *bad;

        CHECK(rs_repo_parse_record(text, strlen(text), &rec));
        CHECK_INT(rec.n, 2);
        CHECK_STR(rec.n == 2 ? rec.entries[1].path : NULL, "snapshots/x/kit");
        rs_repo_record_free(&rec);
        free(text);
        bad = rs_xasprintf("restate-record 1\nsnapshots/x %s 1\npacks/a %s 1\n", hash, hash);
        CHECK(!rs_repo_parse_record(bad, strlen(bad), &rec));
        free(bad);
        bad = rs_xasprintf("restate-record 1\n../x %s 1\n", hash);
        CHECK(!rs_repo_parse_record(bad, strlen(bad), &rec));
        free(bad);
        bad = rs_xasprintf("restate-record 1\na//b %s 1\n", hash);
        CHECK(!rs_repo_parse_record(bad, strlen(bad), &rec));
        free(bad);
        bad = rs_xasprintf("restate-record 1\na %s x\n", hash);
        CHECK(!rs_repo_parse_record(bad, strlen(bad), &rec));
        free(bad);
        bad = rs_xasprintf("restate-record 1\na %.63sg 1\n", hash);
        CHECK(!rs_repo_parse_record(bad, strlen(bad), &rec));
        free(bad);
        CHECK(!rs_repo_parse_record("restate-record 1\na b 1", 22, &rec));
        CHECK(!rs_repo_parse_record("record\n", 7, &rec));
        CHECK(rs_repo_parse_record("restate-record 1\n", 17, &rec));
        CHECK_INT(rec.n, 0);
    }

    TEST_CASE("repo: a pack's .seek, parsed");
    {
        static const char *const bad[] = {
            "restate-seek 1\n",                 /* no segment at all */
            "restate-seek 2\n1 0\n",
            "restate-seek 1\n2 0\n",            /* not from the first member */
            "restate-seek 1\n1 5\n",            /* nor from the start */
            "restate-seek 1\n1 0\n9 100\n9 200\n",
            "restate-seek 1\n1 0\n9 100\n10 100\n",
            "restate-seek 1\n1 0\n9 100",       /* cut short */
            "restate-seek 1\n1 0\n09 100\n",
            "restate-seek 1\n1 0\n9  100\n",
            "restate-seek 1\n1 0\n9 99999999999999999999\n",
        };
        static const char    good[] = "restate-seek 1\n1 0\n9 100\n20 230\n";
        struct rs_repo_seek *at = NULL;
        size_t               i;

        CHECK(rs_repo_parse_seek(good, strlen(good), &at, &n));
        CHECK_INT(n, 3);
        CHECK(n == 3 && at[2].member == 20 && at[2].offset == 230);
        free(at);
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        {
            CHECK(!rs_repo_parse_seek(bad[i], strlen(bad[i]), &at, &n));
            CHECK(at == NULL && n == 0);
        }
    }
}

/* Every file in `dir`, with what says it was not changed: its inode, size and
 * modification time, as "path ino size mtime" lines. */
static void fingerprint_tree(const char *dir, struct rs_buf *out)
{
    char *cmd = rs_xasprintf("cd '%s' && find . -type f ! -name '.*' | sort | while read -r f; do "
                             "ls -li --time-style=+%%s.%%N \"$f\" 2>/dev/null || ls -li \"$f\"; "
                             "done", dir);
    FILE *fp = popen(cmd, "r");
    char  line[4096];

    rs_buf_add(out, "", 0);
    while (fp && fgets(line, sizeof(line), fp))
    {
        rs_buf_addstr(out, line);
    }
    if (fp)
    {
        (void)pclose(fp);
    }
    free(cmd);
}

/* Whether every line of `before` is in `after`: nothing that was there was
 * changed or removed. */
static bool all_still_there(const char *before, const char *after)
{
    const char *p = before;

    while (p && *p)
    {
        size_t len = strcspn(p, "\n");
        char  *line = rs_xstrndup(p, len);
        bool   found = strstr(after, line) != NULL;

        free(line);
        if (!found)
        {
            return false;
        }
        p += len + (p[len] == '\n' ? 1 : 0);
    }
    return true;
}

static int check_quietly(const void *arg)
{
    const struct checked_run *run = arg;
    struct checked_run       *mut = (struct checked_run *)(uintptr_t)run;
    struct rs_repo_check_opts o;
    struct rs_buf             err;

    memset(&o, 0, sizeof(o));
    o.metadata_only = mut->said != NULL && strcmp(mut->said, "meta") == 0;
    o.record = mut->warned;
    rs_buf_init(&err);
    mut->ok = rs_repo_check(mut->r, &o, &mut->c, &err);
    rs_buf_free(&err);
    return 0;
}

/* A check of `repo`, keyless or not, with or without a record. */
static void storage_check(const char *repo, bool meta, const char *record,
                          struct rs_repo_checked *c, char **errs)
{
    struct checked_run run;
    struct rs_buf      err;
    char              *out = NULL;
    bool               busy;

    memset(&run, 0, sizeof(run));
    rs_buf_init(&err);
    run.r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK(run.r != NULL);
    run.said = meta ? rs_xstrdup("meta") : NULL;
    run.warned = record ? rs_xstrdup(record) : NULL;
    if (run.r)
    {
        (void)rs_test_capture(check_quietly, &run, &out, errs);
        CHECK(run.ok);
        rs_repo_close(run.r);
    }
    free(out);
    free(run.said);
    free(run.warned);
    *c = run.c;
    rs_buf_free(&err);
}

/* How many packs in `repo` have a .sum that is the digest and size of their
 * file; -1 if one has none, or one that is not. */
static int sums_match(const char *repo)
{
    char                *packs = rs_xasprintf("%s/packs", repo);
    DIR                 *d = opendir(packs);
    const struct dirent *de;
    int                  n = 0;

    while (d && (de = readdir(d)) != NULL)
    {
        size_t        len = strlen(de->d_name);
        char         *sum;
        char         *content;
        struct rs_buf text;
        struct rs_buf bytes;
        char          want[RS_SHA256_HEX_SIZE];
        uint64_t      size = 0;

        if (len <= 4 || strcmp(de->d_name + len - 4, ".idx") != 0 || de->d_name[0] == '.')
        {
            continue;
        }
        sum = rs_xasprintf("%s/%.*s.sum", packs, (int)(len - 4), de->d_name);
        content = rs_xasprintf("%s/%.*s.tar.gz", packs, (int)(len - 4), de->d_name);
        rs_buf_init(&text);
        rs_buf_init(&bytes);
        if (!slurp(sum, &text) || !slurp(content, &bytes) ||
            !rs_repo_parse_sum(text.data, text.len, want, &size))
        {
            n = -1;
        } else
        {
            char got[RS_SHA256_HEX_SIZE];

            rs_sha256_hex(bytes.data, bytes.len, got);
            n = n >= 0 && strcmp(want, got) == 0 && size == bytes.len ? n + 1 : -1;
        }
        rs_buf_free(&text);
        rs_buf_free(&bytes);
        free(sum);
        free(content);
    }
    if (d)
    {
        (void)closedir(d);
    }
    free(packs);
    return n;
}

/* How many packs the pack list of snapshot `name` names; -1 if it is not one. */
static int packs_listed(const char *repo, const char *name)
{
    char         *path = rs_xasprintf("%s/snapshots/%s/packs", repo, name ? name : "");
    struct rs_buf text;
    char        **names = NULL;
    size_t        n = 0;
    int           listed = -1;

    rs_buf_init(&text);
    if (slurp(path, &text) && rs_repo_parse_pack_list(text.data, text.len, &names, &n))
    {
        listed = (int)n;
        rs_repo_free_names(names, n);
    }
    rs_buf_free(&text);
    free(path);
    return listed;
}

static void test_storage(const char *dir)
{
    char                  *repo = rs_xasprintf("%s/srepo", dir);
    char                  *tree = rs_xasprintf("%s/stree", dir);
    char                  *dest = rs_xasprintf("%s/sdest", dir);
    char                  *record = rs_xasprintf("%s/s.record", dir);
    char                  *a = NULL;
    char                  *b = NULL;
    char                  *c3 = NULL;
    char                  *errs = NULL;
    char                  *cmd;
    struct rs_scan_stats   st;
    struct rs_repo        *r;
    const struct rs_repo  *r2;
    struct rs_repo_usage   u;
    struct rs_repo_checked c;
    struct rs_repo_copied  copied;
    struct rs_repo_keep    keep;
    struct rs_repo_pruned  pr;
    struct rs_buf          err;
    struct rs_buf          before;
    struct rs_buf          after;
    bool                   busy;

    rs_buf_init(&err);
    rs_repo_set_pack_size(1024 * 1024);
    put(tree, "etc/a", "a\n", 0644);
    put(tree, "data/small", "small\n", 0644);
    big_file(tree, "data/old", 2 * RS_REPO_CHUNK_AVG, 21);
    CHECK(rs_repo_init(repo, false, &err));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    if (!r)
    {
        goto out;
    }

    TEST_CASE("repo: one writer at a time, even in one process");
    r2 = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r2 == NULL && busy);
    CHECK_CONTAINS(err.data, "another capture or prune is using it");
    rs_buf_reset(&err);
    r2 = rs_repo_open(repo, RS_REPO_APPEND, &busy, &err);
    CHECK(r2 == NULL && busy);
    rs_buf_reset(&err);

    TEST_CASE("repo: a capture's progress counts what it reads, not the packs it writes");
    {
        FILE              *fp = tmpfile();
        char               line[512];
        unsigned long long read_bytes = 0;

        CHECK(fp != NULL);
        rs_progress_json(fp);
        rs_progress_phase("walking", 0);
        CHECK(snap(r, tree, "2026-05-01T00:00:00.000000000Z", NULL, &st, &a));
        rs_progress_done();
        rs_progress_json(NULL);
        if (fp)
        {
            rewind(fp);
            while (fgets(line, sizeof(line), fp))
            {
                const char *at = strstr(line, "\"read_bytes\": ");

                if (at)
                {
                    read_bytes = strtoull(at + strlen("\"read_bytes\": "), NULL, 10);
                }
            }
            (void)fclose(fp);
        }
        /* The .sums are of what was written, not read back for them. */
        CHECK(st.bytes_hashed > 2 * RS_REPO_CHUNK_AVG);
        CHECK_INT((long long)read_bytes, (long long)st.bytes_hashed);
    }
    big_file(tree, "data/new", 2 * RS_REPO_CHUNK_AVG, 22);
    CHECK(snap(r, tree, "2026-05-02T00:00:00.000000000Z", NULL, &st, &b));
    rs_repo_close(r);

    TEST_CASE("repo: each pack's .sum, and each snapshot's pack list, beside them");
    CHECK(sums_match(repo) >= 2);
    CHECK(packs_listed(repo, a) >= 1);
    CHECK(packs_listed(repo, b) > packs_listed(repo, a));

    TEST_CASE("repo: what it holds, and what each snapshot needs, adds and alone keeps");
    r = rs_repo_open(repo, RS_REPO_LOOK, &busy, &err);
    rs_repo_du(r, &u);
    CHECK_INT(u.nsnapshots, 2);
    CHECK(u.packs >= 2 && u.pack_bytes > 2 * RS_REPO_CHUNK_AVG && u.bytes > u.pack_bytes);
    if (u.nsnapshots == 2)
    {
        CHECK(u.snapshots[0].listed && u.snapshots[1].listed);
        CHECK(u.snapshots[0].bytes > 0 && u.snapshots[0].new_bytes == u.snapshots[0].bytes);
        CHECK(u.snapshots[1].bytes > u.snapshots[0].bytes);
        CHECK(u.snapshots[1].new_bytes > 0 && u.snapshots[1].new_bytes < u.snapshots[1].bytes);
        CHECK(u.snapshots[1].unique_bytes == u.snapshots[1].new_bytes);
        CHECK(u.snapshots[0].unique_bytes == 0);
    }
    rs_repo_usage_free(&u);
    rs_repo_close(r);

    TEST_CASE("repo: a capture adds files, and changes none already there");
    rs_buf_init(&before);
    rs_buf_init(&after);
    fingerprint_tree(repo, &before);
    /* Nothing the first two had: a prune that keeps only this one then has
     * whole packs to remove. */
    put(tree, "etc/a", "a, and more\n", 0644);
    put(tree, "data/small", "small, and more\n", 0644);
    {
        char *gone = rs_xasprintf("%s/data/old", tree);

        (void)unlink(gone);
        free(gone);
        gone = rs_xasprintf("%s/data/new", tree);
        (void)unlink(gone);
        free(gone);
    }
    r = rs_repo_open(repo, RS_REPO_APPEND, &busy, &err);
    CHECK(r != NULL);
    CHECK(r && snap(r, tree, "2026-05-03T00:00:00.000000000Z", NULL, &st, &c3));
    rs_repo_close(r);
    fingerprint_tree(repo, &after);
    CHECK(before.len > 0 && all_still_there(before.data, after.data));
    CHECK(after.len > before.len);
    rs_buf_free(&before);
    rs_buf_free(&after);

    TEST_CASE("repo: --append-only refuses what would change a file: a version 1 marker");
    cmd = rs_xasprintf("{ cp -R '%s' '%s/v1' && printf 'restate-repository 1\\n' > "
                       "'%s/v1/restate-repository'; }", repo, dir, dir);
    CHECK(quiet_system(cmd) == 0);
    free(cmd);
    {
        char *v1 = rs_xasprintf("%s/v1", dir);

        r = rs_repo_open(v1, RS_REPO_APPEND, &busy, &err);
        CHECK(r == NULL && !busy);
        CHECK_CONTAINS(err.data, "--append-only does not");
        rs_buf_reset(&err);
        free(v1);
    }

    TEST_CASE("repo: checked without reading an index, and a record of it kept");
    storage_check(repo, true, record, &c, &errs);
    CHECK_INT(c.packs_bad, 0);
    CHECK_INT(c.snapshots, 3);
    CHECK_INT(c.snapshots_bad, 0);
    CHECK_INT(c.unsummed, 0);
    CHECK_INT(c.unlisted, 0);
    CHECK_INT(c.nchanged, 0);
    CHECK(c.bytes > 0 && c.chunks == 0);
    rs_repo_checked_free(&c);
    free(errs);
    storage_check(repo, false, record, &c, &errs);
    CHECK_INT(c.packs_bad, 0);
    CHECK(c.chunks > 0);
    CHECK_INT(c.nchanged, 0);
    rs_repo_checked_free(&c);
    free(errs);

    TEST_CASE("repo: a copy, made, then not copied twice, then a snapshot older");
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK(rs_repo_copy(r, b, dest, &copied, &busy, &err));
    CHECK(copied.made && !copied.already && copied.packs_copied >= 2 && copied.bytes > 0);
    rs_repo_copied_free(&copied);
    CHECK(rs_repo_copy(r, b, dest, &copied, &busy, &err));
    CHECK(copied.already && copied.packs_copied == 0);
    rs_repo_copied_free(&copied);
    CHECK(rs_repo_copy(r, a, dest, &copied, &busy, &err));
    CHECK(!copied.already && copied.packs_there >= 1 && copied.packs_copied == 0);
    rs_repo_copied_free(&copied);
    CHECK(!rs_repo_copy(r, "nothere", dest, &copied, &busy, &err));
    CHECK_CONTAINS(err.data, "no snapshot \"nothere\"");
    rs_repo_copied_free(&copied);
    rs_buf_reset(&err);
    rs_repo_close(r);
    storage_check(dest, false, NULL, &c, &errs);
    CHECK_INT(c.snapshots, 2);
    CHECK_INT(c.snapshots_bad + c.packs_bad, 0);
    rs_repo_checked_free(&c);
    free(errs);

    TEST_CASE("repo: a copy where one by that name is there, and not the same");
    cmd = rs_xasprintf("{ printf x >> '%s/snapshots/%s/index.json.gz'; }", dest, b);
    CHECK(quiet_system(cmd) == 0);
    free(cmd);
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    CHECK(!rs_repo_copy(r, b, dest, &copied, &busy, &err));
    CHECK_CONTAINS(err.data, "not the same snapshot");
    rs_repo_copied_free(&copied);
    rs_buf_reset(&err);

    TEST_CASE("repo: a copy into a repository of another kind");
    {
        char *enc = rs_xasprintf("%s/senc", dir);

        CHECK(rs_repo_init(enc, true, &err));
        CHECK(!rs_repo_copy(r, a, enc, &copied, &busy, &err));
        CHECK_CONTAINS(err.data, "the same kind");
        rs_repo_copied_free(&copied);
        rs_buf_reset(&err);
        free(enc);
    }

    TEST_CASE("repo: a copy of a snapshot with no pack list, from its index");
    {
        char *list = rs_xasprintf("%s/snapshots/%s/packs", repo, c3);
        char *dest2 = rs_xasprintf("%s/sdest2", dir);

        CHECK(unlink(list) == 0);
        CHECK(rs_repo_copy(r, c3, dest2, &copied, &busy, &err));
        CHECK(copied.packs_copied >= 1);
        rs_repo_copied_free(&copied);
        free(list);
        list = rs_xasprintf("%s/snapshots/%s/packs", dest2, c3);
        CHECK(access(list, F_OK) == 0);
        free(list);
        free(dest2);
    }
    rs_repo_close(r);

    TEST_CASE("repo: a snapshot with no pack list, and a pack with no .sum, said");
    {
        char *packs = rs_xasprintf("%s/packs", repo);
        char *pack = a_file(packs, ".sum");

        CHECK(pack && unlink(pack) == 0);
        storage_check(repo, true, NULL, &c, &errs);
        CHECK_INT(c.unsummed, 1);
        CHECK_INT(c.unlisted, 1);
        CHECK_INT(c.packs_bad, 0);
        rs_repo_checked_free(&c);
        free(errs);

        TEST_CASE("repo: a keyless prune refuses while a snapshot kept has no list");
        memset(&keep, 0, sizeof(keep));
        keep.last = 1;
        r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
        CHECK(!rs_repo_prune_whole(r, &keep, false, &pr, &err));
        CHECK_CONTAINS(err.data, "has no list of the packs it needs");
        CHECK_INT(pr.ndropped, 0);
        rs_repo_pruned_free(&pr);
        rs_buf_reset(&err);

        TEST_CASE("repo: a prune with the key gives them back their lists and .sums");
        keep.last = 10;
        CHECK(rs_repo_prune(r, &keep, false, &pr, &err));
        rs_repo_pruned_free(&pr);
        CHECK(access(pack, F_OK) == 0);
        rs_repo_close(r);
        storage_check(repo, true, NULL, &c, &errs);
        CHECK_INT(c.unsummed + c.unlisted, 0);
        rs_repo_checked_free(&c);
        free(errs);
        free(pack);
        free(packs);
    }

    TEST_CASE("repo: a keyless prune: whole packs no snapshot kept needs, and no more");
    keep.last = 1;
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(rs_repo_prune_whole(r, &keep, true, &pr, &err));
    CHECK_INT(pr.ndropped, 2);
    CHECK_INT(pr.packs_removed, 0);
    rs_repo_pruned_free(&pr);
    CHECK(rs_repo_prune_whole(r, &keep, false, &pr, &err));
    CHECK_INT(pr.ndropped, 2);
    CHECK(pr.packs_removed >= 1 && pr.bytes_freed > 0);
    rs_repo_pruned_free(&pr);
    CHECK(rs_repo_record_update(r, record, &err));
    rs_repo_close(r);
    storage_check(repo, false, record, &c, &errs);
    CHECK_INT(c.snapshots, 1);
    CHECK_INT(c.snapshots_bad + c.packs_bad, 0);
    CHECK_INT(c.nchanged, 0);
    rs_repo_checked_free(&c);
    free(errs);

    TEST_CASE("repo: what changed since the record, and what went");
    {
        char *packs = rs_xasprintf("%s/packs", repo);
        char *pack = a_file(packs, ".tar.gz");

        cmd = rs_xasprintf("{ printf x >> '%s'; }", pack);
        CHECK(quiet_system(cmd) == 0);
        free(cmd);
        storage_check(repo, true, record, &c, &errs);
        CHECK_INT(c.packs_bad, 1);
        CHECK_INT(c.nchanged, 1);
        CHECK_CONTAINS(c.nchanged ? c.changed[0] : "", "changed packs/");
        CHECK_CONTAINS(errs, "not what its .sum says");
        rs_repo_checked_free(&c);
        free(errs);
        cmd = rs_xasprintf("rm -rf '%s/snapshots/%s'", repo, c3);
        CHECK(quiet_system(cmd) == 0);
        free(cmd);
        storage_check(repo, true, record, &c, &errs);
        CHECK(c.nchanged >= 3);
        CHECK_CONTAINS(c.nchanged ? c.changed[0] : "", "removed snapshots/");
        rs_repo_checked_free(&c);
        free(errs);

        TEST_CASE("repo: a pack new to the record is recorded as its .sum says, not read for it");
        {
            const char           *base = strrchr(pack, '/') + 1;
            char                 *sum = rs_xasprintf("%s/%.*s.sum", packs,
                                                     (int)(strlen(base) - strlen(".tar.gz")),
                                                     base);
            char                 *rel = rs_xasprintf("packs/%s", base);
            char                  want[RS_SHA256_HEX_SIZE];
            uint64_t              size = 0;
            struct rs_buf         text;
            struct rs_repo_record rec;

            rs_buf_init(&text);
            CHECK(slurp(sum, &text) && rs_repo_parse_sum(text.data, text.len, want, &size));
            rs_buf_free(&text);
            CHECK(unlink(record) == 0);
            r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
            CHECK(r && rs_repo_record_update(r, record, &err));
            rs_repo_close(r);
            rs_buf_init(&text);
            CHECK(slurp(record, &text) && rs_repo_parse_record(text.data, text.len, &rec));
            {
                const struct rs_repo_record_entry *e = NULL;
                size_t                             i;

                for (i = 0; i < rec.n; i++)
                {
                    e = strcmp(rec.entries[i].path, rel) == 0 ? &rec.entries[i] : e;
                }
                /* The pack was changed after it was written: what was
                 * written is what is recorded, for a check to tell. */
                CHECK_STR(e ? e->hash : "", want);
                CHECK_INT(e ? (long long)e->size : -1, (long long)size);
            }
            rs_repo_record_free(&rec);
            rs_buf_free(&text);
            storage_check(repo, true, record, &c, &errs);
            CHECK(c.nchanged >= 1);
            rs_repo_checked_free(&c);
            free(errs);
            free(rel);
            free(sum);
        }
        free(pack);
        free(packs);
    }

    TEST_CASE("repo: a record that is not one");
    rs_test_write(dir, "s.record", "not a record\n", 0600);
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    {
        struct rs_repo_check_opts o;

        memset(&o, 0, sizeof(o));
        o.record = record;
        CHECK(!rs_repo_check(r, &o, &c, &err));
        CHECK_CONTAINS(err.data, "not a record restate wrote");
        rs_buf_reset(&err);
        CHECK(!rs_repo_record_update(r, record, &err));
        rs_buf_reset(&err);
    }
    rs_repo_close(r);

out:
    rs_repo_set_pack_size(0);
    rs_buf_free(&err);
    free(a);
    free(b);
    free(c3);
    free(repo);
    free(tree);
    free(dest);
    free(record);
}

/* A prune's stop: asked, it says to stop once it has been asked stop_at times. */
static int  stop_at;
static int  stop_asked;

static bool stop_counted(void)
{
    return ++stop_asked > stop_at;
}

/* A prune of `repo`, keeping one snapshot, that is asked to stop after `at`
 * questions; the record follows it, as a prune's --record does. */
static void prune_stopped(const char *repo, bool whole, int at, const char *record,
                          struct rs_repo_pruned *pr)
{
    struct rs_repo_keep keep;
    struct rs_repo     *r;
    struct rs_buf       err;
    bool                busy;
    bool                ok;

    memset(&keep, 0, sizeof(keep));
    keep.last = 1;
    rs_buf_init(&err);
    r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
    CHECK(r != NULL);
    if (!r)
    {
        memset(pr, 0, sizeof(*pr));
        rs_buf_free(&err);
        return;
    }
    stop_at = at;
    stop_asked = 0;
    rs_repo_set_stop(r, at >= 0 ? stop_counted : NULL);
    ok = whole ? rs_repo_prune_whole(r, &keep, false, pr, &err)
               : rs_repo_prune(r, &keep, false, pr, &err);
    CHECK(ok);
    CHECK(rs_repo_record_update(r, record, &err));
    CHECK_STR(err.data ? err.data : "", "");
    rs_repo_close(r);
    rs_buf_free(&err);
}

/* A full check of `repo` against `record`: whole, and nothing changed. */
static void whole_since(const char *repo, const char *record, size_t snapshots)
{
    struct rs_repo_checked c;
    char                  *errs = NULL;

    storage_check(repo, false, record, &c, &errs);
    CHECK_INT(c.snapshots, snapshots);
    CHECK_INT(c.snapshots_bad + c.packs_bad + c.leftovers + c.missing, 0);
    CHECK_INT(c.nchanged, 0);
    CHECK_STR(errs ? errs : "", "");
    rs_repo_checked_free(&c);
    free(errs);
}

static void test_stopped(const char *dir)
{
    static const char *const dates[] = { "2026-06-01T00:00:00.000000000Z",
                                         "2026-06-02T00:00:00.000000000Z",
                                         "2026-06-03T00:00:00.000000000Z",
                                         "2026-06-04T00:00:00.000000000Z",
                                         "2026-06-05T00:00:00.000000000Z" };
    char                    *repo = rs_xasprintf("%s/prepo", dir);
    char                    *tree = rs_xasprintf("%s/ptree", dir);
    char                    *record = rs_xasprintf("%s/p.record", dir);
    char                    *name = NULL;
    struct rs_scan_stats     st;
    struct rs_repo_pruned    pr;
    struct rs_repo          *r;
    struct rs_buf            err;
    size_t                   i;
    size_t                   n;
    bool                     busy;

    rs_buf_init(&err);
    rs_repo_set_pack_size(64 * 1024);
    put(tree, "etc/a", "a\n", 0644);
    put(tree, "data/small", "small\n", 0644);
    CHECK(rs_repo_init(repo, false, &err));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    for (i = 0; r && i < 3; i++)
    {
        big_file(tree, "data/f", 2 * RS_REPO_CHUNK_AVG, 40 + (unsigned)i);
        CHECK(snap(r, tree, dates[i], NULL, &st, &name));
        free(name);
    }
    if (r)
    {
        CHECK(rs_repo_record_update(r, record, &err));
        rs_repo_close(r);
    }

    TEST_CASE("repo: a keyless prune asked to stop drops no more, and removes no pack");
    prune_stopped(repo, true, 1, record, &pr);
    CHECK(pr.stopped);
    CHECK_INT(stop_asked, 2);
    CHECK_INT(pr.ndropped, 1);
    CHECK_INT(pr.packs_removed, 0);
    rs_repo_pruned_free(&pr);
    whole_since(repo, record, 2);

    TEST_CASE("repo: a keyless prune asked to stop between packs, and then finished");
    /* Dropping one, then one pack -- which the snapshot kept may need -- and
     * asked again before the next. */
    prune_stopped(repo, true, 2, record, &pr);
    CHECK(pr.stopped);
    CHECK_INT(stop_asked, 3);
    CHECK_INT(pr.ndropped, 1);
    CHECK(pr.packs_removed <= 1);
    rs_repo_pruned_free(&pr);
    whole_since(repo, record, 1);
    prune_stopped(repo, true, -1, record, &pr);
    CHECK(!pr.stopped);
    CHECK(pr.packs_removed > 0);
    rs_repo_pruned_free(&pr);
    whole_since(repo, record, 1);

    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    for (i = 3; r && i < 5; i++)
    {
        big_file(tree, "data/f", 2 * RS_REPO_CHUNK_AVG, 40 + (unsigned)i);
        CHECK(snap(r, tree, dates[i], NULL, &st, &name));
        free(name);
    }
    if (r)
    {
        CHECK(rs_repo_record_update(r, record, &err));
        rs_repo_close(r);
    }

    TEST_CASE("repo: a prune asked to stop while it reads what is kept removes no content");
    prune_stopped(repo, false, 2, record, &pr);
    CHECK(pr.stopped);
    CHECK_INT(stop_asked, 3);
    CHECK_INT(pr.ndropped, 2);
    CHECK_INT(pr.packs_removed + pr.packs_rewritten, 0);
    rs_repo_pruned_free(&pr);
    whole_since(repo, record, 1);

    TEST_CASE("repo: a prune asked to stop between packs leaves what is kept whole");
    {
        char **names;

        r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
        CHECK(r != NULL);
        big_file(tree, "data/f", 2 * RS_REPO_CHUNK_AVG, 46);
        CHECK(r && snap(r, tree, "2026-06-06T00:00:00.000000000Z", NULL, &st, &name));
        free(name);
        if (r)
        {
            CHECK(rs_repo_record_update(r, record, &err));
            rs_repo_close(r);
        }
        /* Dropping one, reading one, then one pack, as above. */
        prune_stopped(repo, false, 3, record, &pr);
        CHECK(pr.stopped);
        CHECK_INT(stop_asked, 4);
        CHECK_INT(pr.ndropped, 1);
        CHECK(pr.packs_removed + pr.packs_rewritten <= 1);
        rs_repo_pruned_free(&pr);
        whole_since(repo, record, 1);
        prune_stopped(repo, false, -1, record, &pr);
        CHECK(!pr.stopped);
        CHECK(pr.packs_removed > 0);
        rs_repo_pruned_free(&pr);
        whole_since(repo, record, 1);
        r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
        names = r ? rs_repo_snapshots(r, &n) : NULL;
        CHECK_INT(names ? n : 0, 1);
        if (names)
        {
            rs_repo_free_names(names, n);
        }
        if (r)
        {
            rs_repo_close(r);
        }
    }
    rs_repo_set_pack_size(0);
    rs_buf_free(&err);
    free(repo);
    free(tree);
    free(record);
}

/* Whether what protect could not protect says `needle`. */
static bool failed_with(const struct rs_repo_protected *p, const char *needle)
{
    size_t i;

    for (i = 0; i < p->nfailed; i++)
    {
        if (strstr(p->failed[i], needle))
        {
            return true;
        }
    }
    return false;
}

/* Whether this process is in group `gid`. */
static bool in_group(gid_t gid)
{
    gid_t groups[256];
    int   n = getgroups((int)(sizeof(groups) / sizeof(groups[0])), groups);
    int   i;

    for (i = 0; i < n; i++)
    {
        if (groups[i] == gid)
        {
            return true;
        }
    }
    return getegid() == gid;
}

#if defined(__FreeBSD__) && defined(_PC_ACL_NFS4)
#define ACL_TESTS 1

/* Whether `dir` is on a filesystem with NFSv4 ACLs. */
static bool nfs4_acls_here(const char *dir)
{
    return pathconf(dir, _PC_ACL_NFS4) > 0;
}

/* Whether `path` has protect's ACL: its group removes nothing from it. */
static bool group_removes_nothing(const char *path)
{
    char *cmd = rs_xasprintf("getfacl -q '%s' | grep -q '^ *group@:----D---------:-------:deny$'",
                             path);
    bool  yes = system(cmd) == 0;

    free(cmd);
    return yes;
}
#endif

/* What protect makes a directory the machines add to, in `dir`: 0770 on
 * Linux, where flags protect what is in it, sticky elsewhere, or 0770 with an
 * ACL where the filesystem has NFSv4 ACLs. */
static unsigned shared_mode(const char *dir)
{
    if (rs_fsflags_supported())
    {
        return 0770;
    }
#ifdef ACL_TESTS
    if (nfs4_acls_here(dir))
    {
        return 0770;
    }
#endif
    (void)dir;
    return 01770;
}

/* The immutable and append-only flags of `name` in `dir`, as RS_FSFLAGS_*. */
static unsigned flags_of(const char *dir, const char *name)
{
    char    *path = rs_xasprintf("%s/%s", dir, name);
    int      fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    unsigned flags = 0;

    if (fd >= 0)
    {
        (void)rs_fsflags_get(fd, &flags);
        (void)close(fd);
    }
    free(path);
    return flags;
}

/* What protect does where it cannot set the flags: nothing, and says so. */
static void protect_refused(const char *dir, enum rs_fsflags_mode as, const char *says)
{
    char                    *repo = rs_xasprintf("%s/refused-%d", dir, (int)as);
    struct rs_buf            err;
    struct rs_repo_protected p;

    rs_buf_init(&err);
    CHECK(rs_repo_init(repo, false, &err));
    rs_fsflags_pretend(as);
    CHECK(!rs_repo_protect(repo, geteuid(), getegid(), &p, &err));
    if (geteuid() == 0 && as == RS_FSFLAGS_PRETEND_REFUSED)
    {
        says = "CAP_LINUX_IMMUTABLE";
    }
    CHECK_CONTAINS(err.data ? err.data : "", says);
    CHECK_CONTAINS(err.data ? err.data : "", "nothing was changed");
    CHECK_INT(mode_of(repo, "packs"), 0700);
    rs_fsflags_pretend(RS_FSFLAGS_PRETEND);
    rs_buf_free(&err);
    free(repo);
}

/* Protect, where the file server has lent out the files a machine has just
 * written (an NFSv4 delegation): it waits for them, and says which it could
 * not have. */
static void test_protect_waits(const char *top)
{
    char                    *dir = rs_xasprintf("%s/protect-waits", top);
    char                    *tree = rs_xasprintf("%s/tree", dir);
    char                    *soon = rs_xasprintf("%s/soon", dir);
    char                    *never = rs_xasprintf("%s/never", dir);
    char                    *name = NULL;
    struct rs_buf            err;
    struct rs_scan_stats     st;
    struct rs_repo          *r;
    struct rs_repo_protected p;
    bool                     busy;

    rs_buf_init(&err);
    rs_fsflags_pretend(RS_FSFLAGS_PRETEND);
    CHECK(mkdir(dir, 0700) == 0);
    put(tree, "etc/conf", "conf\n", 0644);
    CHECK(rs_repo_init(soon, false, &err));
    CHECK(rs_repo_init(never, false, &err));
    r = rs_repo_open(soon, RS_REPO_WRITE, &busy, &err);
    CHECK(r && snap(r, tree, "2026-06-01T00:00:00.000000000Z", NULL, &st, &name));
    rs_repo_close(r);
    free(name);
    name = NULL;
    r = rs_repo_open(never, RS_REPO_WRITE, &busy, &err);
    CHECK(r && snap(r, tree, "2026-06-01T00:00:00.000000000Z", NULL, &st, &name));
    rs_repo_close(r);
    free(name);

    TEST_CASE("repo: protect waits for files the server has lent out, and protects them");
    rs_repo_set_protect_wait(2000, 2);
    CHECK(rs_repo_protect(soon, geteuid(), getegid(), &p, &err));
    CHECK_INT(p.nfailed, 0);
    CHECK_INT(p.waited_for, 2);
    CHECK(p.files > 2);
    rs_repo_protected_free(&p);

    TEST_CASE("repo: and says which it waited for in vain");
    rs_repo_set_protect_wait(300, 1000000);
    CHECK(rs_repo_protect(never, geteuid(), getegid(), &p, &err));
    CHECK(p.nfailed > 0);
    CHECK_INT(p.nfailed, p.waited_for);
    CHECK_CONTAINS(p.nfailed ? p.failed[0] : "", strerror(EWOULDBLOCK));
    rs_repo_protected_free(&p);
    rs_repo_set_protect_wait(-1, 0);
    rs_fsflags_pretend(RS_FSFLAGS_REAL);
    rs_buf_free(&err);
    free(dir);
    free(tree);
    free(soon);
    free(never);
}

/* Protect, as this system has it (`as` RS_FSFLAGS_REAL), or with the flags
 * Linux's protect sets, pretended: setting them is root's alone there. */
static void test_protected(const char *top, enum rs_fsflags_mode as)
{
    char                    *dir = rs_xasprintf("%s/protect-%d", top, (int)as);
    bool                     flags;
    char                    *repo = rs_xasprintf("%s/prot", dir);
    char                    *tree = rs_xasprintf("%s/tree7", dir);
    char                    *packs = rs_xasprintf("%s/prot/packs", dir);
    char                    *snaps = rs_xasprintf("%s/prot/snapshots", dir);
    char                    *first = NULL;
    char                    *second = NULL;
    char                    *third = NULL;
    char                    *path;
    char                    *cmd;
    char                   **names;
    struct rs_buf            err;
    struct rs_scan_stats     st;
    struct rs_repo          *r;
    struct rs_repo_protected p;
    struct rs_index          ix;
    size_t                   n;
    size_t                   total;
    bool                     busy;
    int                      i;

    rs_buf_init(&err);
    /* Not the group's to read: root makes what it makes in a directory its
     * group reads readable by that group too (adopt), and these check modes. */
    CHECK(mkdir(dir, 0700) == 0);
    rs_fsflags_pretend(as);
    flags = rs_fsflags_supported();
    CHECK(mkdir(tree, 0755) == 0);
    for (i = 0; i < 6; i++)
    {
        char *f = rs_xasprintf("f%02d", i);

        big_file(tree, f, 8192, (unsigned)(7000 + i));
        free(f);
    }
    CHECK(rs_repo_init(repo, false, &err));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(snap(r, tree, "2026-06-01T00:00:00.000000000Z", NULL, &st, &first));
    big_file(tree, "f00", 8192, 7100);
    CHECK(snap(r, tree, "2026-06-02T00:00:00.000000000Z", NULL, &st, &second));
    rs_repo_close(r);
    /* What is being written: a pack's temporary file, a pack whose .idx is not
     * there yet, a snapshot not yet under its name. */
    put(packs, ".unfinished.tar.gz.tmp", "x", 0600);
    put(packs, "unfinished.tar.gz", "x", 0600);
    path = rs_xasprintf("%s/.%s.abcdef", snaps, "being-written");
    CHECK(mkdir(path, 0700) == 0);
    put(path, "info", "{}", 0600);
    free(path);

    TEST_CASE("repo: protected, everything finished is read-only and the directories shared");
    CHECK(rs_repo_protect(repo, geteuid(), getegid(), &p, &err));
    CHECK_INT(p.nfailed, 0);
    CHECK_INT(p.dirs, 3);
    CHECK_INT(p.snapshots, 2);
    CHECK(p.files > 8);
    CHECK_INT(mode_of(repo, "."), shared_mode(repo));
    CHECK_INT(mode_of(repo, "packs"), shared_mode(repo));
    CHECK_INT(mode_of(repo, "snapshots"), shared_mode(repo));
#ifdef ACL_TESTS
    /* The ACL only where there are no flags to protect with instead. */
    if (!flags && nfs4_acls_here(repo))
    {
        CHECK(group_removes_nothing(repo));
        CHECK(group_removes_nothing(packs));
        CHECK(group_removes_nothing(snaps));
    }
#endif
    CHECK_INT(mode_of(snaps, first), 0550);
    CHECK_INT(mode_of(snaps, second), 0550);
    path = rs_xasprintf("%s/%s", snaps, first);
    CHECK_INT(mode_of(path, "index.json.gz"), 0440);
    CHECK_INT(mode_of(path, "packs"), 0440);
    if (flags)
    {
        /* Nothing at the top removed or renamed, packs/ moved aside
         * included; nothing finished changed at all. */
        CHECK_INT(flags_of(repo, "."), RS_FSFLAGS_APPEND);
        CHECK_INT(flags_of(repo, "packs"), 0);
        CHECK_INT(flags_of(repo, "snapshots"), 0);
        CHECK_INT(flags_of(snaps, first), RS_FSFLAGS_IMMUTABLE);
        CHECK_INT(flags_of(path, "index.json.gz"), RS_FSFLAGS_IMMUTABLE);
        CHECK_INT(flags_of(repo, "lock"), 0);
        CHECK_INT(flags_of(repo, RS_REPO_MARKER), 0);
    }
    free(path);
    {
        DIR                 *d = opendir(packs);
        const struct dirent *de;
        size_t               idx = 0;
        size_t               ro = 0;

        while (d && (de = readdir(d)) != NULL)
        {
            size_t len = strlen(de->d_name);

            if (len > 4 && strcmp(de->d_name + len - 4, ".idx") == 0 && de->d_name[0] != '.')
            {
                idx++;
                ro += mode_of(packs, de->d_name) == 0440 &&
                              (!flags || flags_of(packs, de->d_name) == RS_FSFLAGS_IMMUTABLE)
                          ? 1
                          : 0;
            }
        }
        if (d)
        {
            (void)closedir(d);
        }
        CHECK(idx > 0);
        CHECK_INT(ro, idx);
    }
    /* Left as they are: the marker, the lock, readers, and what is unfinished. */
    CHECK_INT(mode_of(repo, RS_REPO_MARKER), 0600);
    CHECK_INT(mode_of(repo, "lock"), 0600);
    CHECK_INT(mode_of(packs, ".unfinished.tar.gz.tmp"), 0600);
    CHECK_INT(mode_of(packs, "unfinished.tar.gz"), 0600);
    path = rs_xasprintf("%s/.%s.abcdef", snaps, "being-written");
    CHECK_INT(mode_of(path, "."), 0700);
    CHECK_INT(mode_of(path, "info"), 0600);

    TEST_CASE("repo: protected again, nothing changes");
    total = p.files + p.dirs + p.snapshots + p.unchanged;
    rs_repo_protected_free(&p);
    CHECK(rs_repo_protect(repo, geteuid(), getegid(), &p, &err));
    CHECK_INT(p.files + p.dirs + p.snapshots, 0);
    CHECK_INT(p.nfailed, 0);
    CHECK(p.unchanged > 0 && p.unchanged <= total);
    rs_repo_protected_free(&p);

    TEST_CASE("repo: protected again, a link to what is protected changes nothing");
    {
        char *from = rs_xasprintf("%s/%s/index.json.gz", snaps, first);
        char *to = rs_xasprintf("%s/linked-to-protected", repo);

        CHECK(link(from, to) == 0);
        CHECK(rs_repo_protect(repo, geteuid(), getegid(), &p, &err));
        CHECK_INT(p.nfailed, 0);
        CHECK_INT(p.files + p.dirs + p.snapshots, 0);
        rs_repo_protected_free(&p);
        CHECK(unlink(to) == 0);
        free(from);
        free(to);
    }

    TEST_CASE("repo: protected, a capture --append-only still adds, and it is read back");
    cmd = rs_xasprintf("rm -rf '%s' '%s/unfinished.tar.gz' '%s/.unfinished.tar.gz.tmp'", path,
                       packs, packs);
    CHECK(system(cmd) == 0);
    free(cmd);
    free(path);
    big_file(tree, "f01", 8192, 7200);
    r = rs_repo_open(repo, RS_REPO_APPEND, &busy, &err);
    CHECK(r != NULL);
    CHECK(r && snap(r, tree, "2026-06-03T00:00:00.000000000Z", NULL, &st, &third));
    if (r)
    {
        rs_repo_close(r);
    }
    CHECK(rs_repo_protect(repo, geteuid(), getegid(), &p, &err));
    CHECK_INT(p.snapshots, 1);
    CHECK(p.files > 0);
    CHECK_INT(p.dirs, 0);
    rs_repo_protected_free(&p);
    r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
    names = r ? rs_repo_snapshots(r, &n) : NULL;
    CHECK_INT(names ? n : 0, 3);
    rs_index_init(&ix);
    CHECK(r && rs_repo_load_index(r, third ? third : "", &ix, &err));
    rs_index_free(&ix);
    if (names)
    {
        rs_repo_free_names(names, n);
    }
    if (r)
    {
        rs_repo_close(r);
    }

    TEST_CASE("repo: protect follows no symlink, and gives away no file with a second name");
    path = rs_xasprintf("%s/f02", tree);
    CHECK(chmod(path, 0644) == 0);
    cmd = rs_xasprintf("%s/evil.idx", packs);
    CHECK(symlink(path, cmd) == 0);
    free(cmd);
    cmd = rs_xasprintf("%s/linked.idx", packs);
    CHECK(link(path, cmd) == 0);
    free(cmd);
    cmd = rs_xasprintf("%s/fifo.idx", packs);
    CHECK(mkfifo(cmd, 0600) == 0);
    free(cmd);
    CHECK(rs_repo_protect(repo, geteuid(), getegid(), &p, &err));
    CHECK_INT(p.nfailed, 3);
    CHECK(failed_with(&p, "evil.idx: not a regular file"));
    CHECK(failed_with(&p, "linked.idx: it has other names"));
    CHECK(failed_with(&p, "fifo.idx: not a regular file"));
    CHECK_INT(mode_of(tree, "f02"), 0644);
    rs_repo_protected_free(&p);
    cmd = rs_xasprintf("%s/evil.idx", packs);
    CHECK(unlink(cmd) == 0);
    free(cmd);
    cmd = rs_xasprintf("%s/linked.idx", packs);
    CHECK(unlink(cmd) == 0);
    free(cmd);
    cmd = rs_xasprintf("%s/fifo.idx", packs);
    CHECK(unlink(cmd) == 0);
    free(cmd);
    free(path);

    TEST_CASE("repo: protect says what it could not make another's");
    if (geteuid() != 0 && !in_group(0))
    {
        /* Root's group, which no one outside it may give a file to. */
        CHECK(rs_repo_protect(repo, geteuid(), 0, &p, &err));
        CHECK(p.nfailed > 0);
        CHECK(failed_with(&p, strerror(EPERM)));
        rs_repo_protected_free(&p);
        /* And what it could not give away keeps its flags. */
        CHECK(!flags || flags_of(repo, ".") == RS_FSFLAGS_APPEND);
        path = rs_xasprintf("%s/%s", snaps, first);
        CHECK(!flags || flags_of(path, "index.json.gz") == RS_FSFLAGS_IMMUTABLE);
        free(path);
    }
    CHECK(!rs_repo_protect(tree, geteuid(), getegid(), &p, &err));
    CHECK_CONTAINS(err.data ? err.data : "", "not a restate repository");
    rs_buf_reset(&err);
    path = rs_xasprintf("%s/nothing-here", dir);
    CHECK(!rs_repo_protect(path, geteuid(), getegid(), &p, &err));
    rs_buf_reset(&err);
    free(path);

    TEST_CASE("repo: made in an empty directory made ready for a group, it stays so");
    path = rs_xasprintf("%s/ready", dir);
    CHECK(mkdir(path, 0700) == 0 && chmod(path, 01770) == 0);
    CHECK(rs_repo_init(path, false, &err));
    CHECK_INT(mode_of(path, "."), 01770);
    free(path);
#ifdef ACL_TESTS
    if (nfs4_acls_here(dir))
    {
        path = rs_xasprintf("%s/ready-acl", dir);
        cmd = rs_xasprintf("mkdir -m 0770 '%s' && setfacl -a 0 group@:D::deny '%s'", path, path);
        CHECK(system(cmd) == 0);
        CHECK(rs_repo_init(path, false, &err));
        CHECK_INT(mode_of(path, "."), 0770);
        CHECK(group_removes_nothing(path));
        free(cmd);
        free(path);
    }
#endif
    path = rs_xasprintf("%s/plain", dir);
    CHECK(mkdir(path, 0755) == 0);
    CHECK(rs_repo_init(path, false, &err));
    CHECK_INT(mode_of(path, "."), 0700);
    free(path);
    if (flags)
    {
        int fd;

        path = rs_xasprintf("%s/ready-append", dir);
        CHECK(mkdir(path, 0770) == 0 && chmod(path, 0770) == 0);
        fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        CHECK(fd >= 0 && rs_fsflags_set(fd, RS_FSFLAGS_APPEND) == 0);
        CHECK(rs_repo_init(path, false, &err));
        CHECK_INT(mode_of(path, "."), 0770);
        CHECK(fd >= 0 && rs_fsflags_set(fd, 0) == 0);
        if (fd >= 0)
        {
            (void)close(fd);
        }
        free(path);
    }

    TEST_CASE("repo: protected, root signs, prunes, repacks and checks it all the same");
    {
        struct rs_repo_keep   keep;
        struct rs_repo_pruned pr;

        /* What only root may write to, as anyone else: its flags, which
         * root is held to too, are what this is about. */
        if (geteuid() != 0)
        {
            cmd = rs_xasprintf("chmod -R u+w '%s'", repo);
            CHECK(system(cmd) == 0);
            free(cmd);
        }
        r = rs_repo_open(repo, RS_REPO_PRUNE, &busy, &err);
        CHECK(r != NULL);
        CHECK(r && third && rs_repo_add_signature(r, third, "sig\n", 4, &err));
        CHECK_STR(err.data ? err.data : "", "");
        memset(&keep, 0, sizeof(keep));
        keep.last = 1;
        CHECK(r && rs_repo_prune(r, &keep, false, &pr, &err));
        CHECK_STR(err.data ? err.data : "", "");
        CHECK_INT(pr.ndropped, 2);
        CHECK(pr.packs_removed + pr.packs_rewritten > 0);
        rs_repo_pruned_free(&pr);
        names = r ? rs_repo_snapshots(r, &n) : NULL;
        CHECK_INT(names ? n : 0, 1);
        if (names)
        {
            rs_repo_free_names(names, n);
        }
        CHECK(r && rs_repo_repack(r, false, &pr, &err));
        CHECK_STR(err.data ? err.data : "", "");
        rs_repo_pruned_free(&pr);
        if (r)
        {
            rs_repo_close(r);
        }
        r = rs_repo_open(repo, RS_REPO_READ, &busy, &err);
        rs_index_init(&ix);
        CHECK(r && rs_repo_load_index(r, third ? third : "", &ix, &err));
        rs_index_free(&ix);
        if (r)
        {
            rs_repo_close(r);
        }
        /* The snapshot left, signed, is immutable again. */
        CHECK(!flags || flags_of(snaps, third ? third : "") == RS_FSFLAGS_IMMUTABLE);
        CHECK(!flags || flags_of(repo, ".") == RS_FSFLAGS_APPEND);
    }
    if (as != RS_FSFLAGS_REAL)
    {
        TEST_CASE("repo: protect changes nothing where it cannot set the flags");
        protect_refused(dir, RS_FSFLAGS_PRETEND_REFUSED, "only root can");
        protect_refused(dir, RS_FSFLAGS_PRETEND_NONE, "has no immutable or append-only flags");
    }

    /* Writable again, to be cleared away. */
    rs_fsflags_pretend(RS_FSFLAGS_REAL);
    cmd = flags && as == RS_FSFLAGS_REAL
              ? rs_xasprintf("chattr -R -i -a '%s' && chmod -R u+w '%s'", repo, repo)
              : rs_xasprintf("chmod -R u+w '%s'", repo);
    CHECK(system(cmd) == 0);
    free(cmd);
    free(first);
    free(second);
    free(third);
    free(packs);
    free(snaps);
    free(repo);
    free(tree);
    free(dir);
    rs_buf_free(&err);
}

/* Whether the flags can be set here, in `dir`: where they are Linux's, only
 * by root, and not by a container's root without CAP_LINUX_IMMUTABLE, nor on
 * a filesystem without them. */
static bool flags_settable(const char *dir)
{
    char *probe = rs_xasprintf("%s/flags-probe", dir);
    bool  ok = false;

    if (mkdir(probe, 0700) == 0)
    {
        int fd = open(probe, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        ok = fd >= 0 && rs_fsflags_set(fd, RS_FSFLAGS_APPEND) == 0;
        if (ok)
        {
            (void)rs_fsflags_set(fd, 0);
        }
        if (fd >= 0)
        {
            (void)close(fd);
        }
        (void)rmdir(probe);
    }
    free(probe);
    return ok;
}

static void test_ingest(const char *dir)
{
    char                   *a = rs_xasprintf("%s/ingest-a", dir);
    char                   *b = rs_xasprintf("%s/ingest-b", dir);
    char                   *tree = rs_xasprintf("%s/ingest-tree", dir);
    char                   *stage = rs_xasprintf("%s/ingest-stage", dir);
    char                   *name = NULL;
    char                   *p0 = NULL;
    char                   *p1 = NULL;
    char                   *why = NULL;
    char                   *path;
    char                   *cmd;
    size_t                  i;
    struct rs_repo         *r;
    struct rs_repo_ingested got;
    struct rs_repo_checked  c;
    struct rs_scan_stats    st;
    struct rs_buf           err;
    char                   *errs = NULL;
    char                   *snaps = NULL;
    char                   *packs = NULL;
    bool                    busy;

    rs_buf_init(&err);
    CHECK(rs_repo_init(a, false, &err));
    CHECK(rs_repo_init(b, false, &err));
    put(tree, "etc/conf", "conf\n", 0644);
    big_file(tree, "big", 3 * 1024 * 1024, 21);
    r = rs_repo_open(a, RS_REPO_WRITE, &busy, &err);
    rs_repo_set_pack_size(1024 * 1024);
    CHECK(r && snap(r, tree, "2026-05-01T00:00:00.000000000Z", NULL, &st, &name));
    rs_repo_close(r);
    p0 = nth_pack(a, 0);
    p1 = nth_pack(a, 1);
    CHECK(p0 && p1 && name);
    if (!p0 || !p1 || !name)
    {
        goto out;
    }
    memset(&got, 0, sizeof(got));

    TEST_CASE("repo: ingest refuses a snapshot before the packs it needs");
    path = rs_xasprintf("%s/snapshots/%s", a, name);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "which");
    CHECK_CONTAINS(why, "has not got");
    snaps = rs_xasprintf("%s/snapshots", b);
    CHECK_INT(entries(snaps, "*"), 0);

    TEST_CASE("repo: ingest takes the packs, then the snapshot, and the copy is whole");
    for (i = 0;; i++)
    {
        char *pk = nth_pack(a, i);
        char *pp;

        if (!pk)
        {
            break;
        }
        pp = rs_xasprintf("%s/packs/%s.tar.gz", a, pk);
        CHECK(ingest_one(b, pp, &got, &why));
        free(pp);
        free(pk);
    }
    CHECK(ingest_one(b, path, &got, &why));
    CHECK_INT(got.snapshots_added, 1);
    CHECK(got.packs_added >= 2 && got.bytes > 0);
    CHECK_INT(got.packs_there + got.snapshots_there, 0);
    storage_check(b, false, NULL, &c, &errs);
    CHECK_INT(c.packs_bad, 0);
    CHECK_INT(c.snapshots, 1);
    CHECK_INT(c.snapshots_bad, 0);
    CHECK_INT(c.missing, 0);
    rs_repo_checked_free(&c);
    free(errs);
    errs = NULL;
    packs = rs_xasprintf("%s/packs", b);
    CHECK_INT(entries(packs, ".*"), 0);
    CHECK_INT(entries(snaps, ".*"), 0);

    TEST_CASE("repo: ingest of what is there already, the same, is nothing to do");
    memset(&got, 0, sizeof(got));
    CHECK(ingest_one(b, path, &got, &why));
    free(path);
    path = rs_xasprintf("%s/packs/%s.tar.gz/", a, p0);
    CHECK(!ingest_one(b, path, &got, &why));
    free(path);
    path = rs_xasprintf("%s/packs/%s.tar.gz", a, p0);
    CHECK(ingest_one(b, path, &got, &why));
    CHECK_INT(got.snapshots_there, 1);
    CHECK_INT(got.packs_there, 1);
    CHECK_INT(got.packs_added + got.snapshots_added, 0);
    free(path);

    TEST_CASE("repo: ingest refuses a pack not what its .sum says, or its .idx");
    (void)mkdir(stage, 0755);
    /* p0 by name, with p1's .sum: not the pack a has under that name. */
    cmd = rs_xasprintf("rm -rf '%s'/* && cd '%s/packs' && cp %s.tar.gz %s.idx '%s'/ && "
                       "cp %s.sum '%s/%s.sum'", stage, a, p0, p0, stage, p1, stage, p0);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    path = rs_xasprintf("%s/%s.tar.gz", stage, p0);
    CHECK(!ingest_one(a, path, &got, &why));
    CHECK_CONTAINS(why, "there already, and not the same pack");
    /* Its own .sum, and its content changed: a repository without it
     * refuses it. */
    cmd = rs_xasprintf("cp '%s/packs/%s.sum' '%s'/ && "
                       "printf x | dd of='%s/%s.tar.gz' bs=1 seek=100 conv=notrunc", a, p0,
                       stage, stage, p0);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    {
        char *c2 = rs_xasprintf("%s/ingest-c", dir);
        char *c2packs = rs_xasprintf("%s/packs", c2);

        CHECK(rs_repo_init(c2, false, &err));
        CHECK(!ingest_one(c2, path, &got, &why));
        CHECK_CONTAINS(why, "it is not what its .sum says");
        CHECK_INT(entries(c2packs, "*"), 0);
        /* p0's content and .sum, with p1's .idx. */
        cmd = rs_xasprintf("rm -rf '%s'/* && cd '%s/packs' && cp %s.tar.gz %s.sum '%s'/ && "
                           "cp %s.idx '%s/%s.idx'", stage, a, p0, p0, stage, p1, stage, p0);
        CHECK(shell_quietly(cmd) == 0);
        free(cmd);
        CHECK(!ingest_one(c2, path, &got, &why));
        CHECK_CONTAINS(why, p0);
        CHECK_INT(entries(c2packs, "*"), 0);

        TEST_CASE("repo: ingest refuses a pack without its .idx, or a .seek or .idx not one");
        cmd = rs_xasprintf("rm '%s/%s.idx'", stage, p0);
        CHECK(shell_quietly(cmd) == 0);
        free(cmd);
        CHECK(!ingest_one(c2, path, &got, &why));
        CHECK_CONTAINS(why, "not there; a pack comes with its .sum and .idx");
        cmd = rs_xasprintf("cp '%s/packs/%s.idx' '%s'/ && echo nonsense > '%s/%s.seek'", a, p0,
                           stage, stage, p0);
        CHECK(shell_quietly(cmd) == 0);
        free(cmd);
        CHECK(!ingest_one(c2, path, &got, &why));
        CHECK_CONTAINS(why, "not a .seek restate wrote");
        cmd = rs_xasprintf("rm '%s/%s.seek' && echo nonsense > '%s/%s.idx'", stage, p0, stage, p0);
        CHECK(shell_quietly(cmd) == 0);
        free(cmd);
        CHECK(!ingest_one(c2, path, &got, &why));
        CHECK_CONTAINS(why, "not a pack index restate wrote");
        cmd = rs_xasprintf("echo nonsense > '%s/%s.sum'", stage, p0);
        CHECK(shell_quietly(cmd) == 0);
        free(cmd);
        CHECK(!ingest_one(c2, path, &got, &why));
        CHECK_CONTAINS(why, "not a .sum restate wrote");
        cmd = rs_xasprintf("rm '%s/%s.sum' && mkdir '%s/%s.sum'", stage, p0, stage, p0);
        CHECK(shell_quietly(cmd) == 0);
        free(cmd);
        CHECK(!ingest_one(c2, path, &got, &why));
        CHECK_CONTAINS(why, "not a regular file");
        free(c2packs);
        free(c2);
    }
    free(path);

    TEST_CASE("repo: ingest refuses what is neither a pack nor a snapshot");
    path = rs_xasprintf("%s/packs/%s.idx", a, p0);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "neither a pack");
    free(path);
    path = rs_xasprintf("%s/nothing.tar.gz", stage);
    CHECK(!ingest_one(b, path, &got, &why));
    free(path);
    cmd = rs_xasprintf("rm -rf '%s'/* && touch '%s/.hidden.tar.gz'", stage, stage);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    path = rs_xasprintf("%s/.hidden.tar.gz", stage);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "not a name restate gives a pack");
    free(path);

    TEST_CASE("repo: ingest refuses a snapshot with more in it, less, or not its own");
    cmd = rs_xasprintf("rm -rf '%s'/* && cp -R '%s/snapshots/%s' '%s/20260601T000000Z' && "
                       "touch '%s/20260601T000000Z/extra'", stage, a, name, stage, stage);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    path = rs_xasprintf("%s/20260601T000000Z", stage);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "not a file a snapshot has");
    cmd = rs_xasprintf("rm '%s/extra' '%s/kit'", path, path);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "kit: not there");
    cmd = rs_xasprintf("ln -s info '%s/kit'", path);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "kit: not a regular file");
    cmd = rs_xasprintf("rm '%s/kit' && cp '%s/snapshots/%s/kit' '%s'/ && "
                       "echo nonsense > '%s/index.json.gz'", path, a, name, path, path);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "not an index restate wrote");
    cmd = rs_xasprintf("echo nonsense > '%s/packs'", path);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "not a pack list restate wrote");
    CHECK_INT(entries(snaps, ".*"), 0);
    CHECK_INT(entries(snaps, "20260601T000000Z"), 0);
    free(path);
    cmd = rs_xasprintf("rm -rf '%s'/* && cp -R '%s/snapshots/%s' '%s/%s' && "
                       "printf x >> '%s/%s/index.json.gz'", stage, a, name, stage, name, stage,
                       name);
    CHECK(shell_quietly(cmd) == 0);
    free(cmd);
    path = rs_xasprintf("%s/%s", stage, name);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "there already, and not the same snapshot");
    free(path);
    path = rs_xasprintf("%s/.odd", stage);
    (void)mkdir(path, 0755);
    CHECK(!ingest_one(b, path, &got, &why));
    CHECK_CONTAINS(why, "not a name restate gives a snapshot");
    free(path);

out:
    rs_buf_free(&err);
    free(snaps);
    free(packs);
    free(why);
    free(name);
    free(p0);
    free(p1);
    free(a);
    free(b);
    free(tree);
    free(stage);
}

void test_repo(void)
{
    char *dir = rs_test_tmpdir();

    test_pure();
    test_made(dir);
    test_unfinished(dir);
    test_written(dir);
    test_chunks(dir);
    test_seek(dir);
    test_unadoptable();
    test_adopted(dir);
    if (!rs_fsflags_supported() || flags_settable(dir))
    {
        test_protected(dir, RS_FSFLAGS_REAL);
    } else
    {
        (void)printf("  (protect tests with the real flags skipped: they cannot be set here)\n");
    }
    test_protected(dir, RS_FSFLAGS_PRETEND);
    test_protect_waits(dir);
    test_checked(dir);
    test_formats();
    test_storage(dir);
    test_stopped(dir);
    test_encrypted(dir, false);
    test_encrypted(dir, true);
    test_pq_marker(dir);
    test_rekey(dir);
    test_rewrap(dir);
    test_ingest(dir);
    rs_test_rmtree(dir);
    free(dir);
}
