/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "seal.h"
#include "test.h"

/* A file `path` of `len` bytes of a pattern; true if it was written. */
static bool write_file(const char *path, const unsigned char *data, size_t len)
{
    int  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    bool ok = fd >= 0 && rs_write_all(fd, data, len);

    if (fd >= 0)
    {
        (void)close(fd);
    }
    return ok;
}

/* The whole of `path`, into `out`. */
static bool read_file(const char *path, struct rs_buf *out)
{
    int     fd = open(path, O_RDONLY | O_CLOEXEC);
    char    chunk[65536];
    ssize_t n;

    rs_buf_init(out);
    rs_buf_add(out, "", 0);
    if (fd < 0)
    {
        return false;
    }
    while ((n = read(fd, chunk, sizeof(chunk))) > 0)
    {
        rs_buf_add(out, chunk, (size_t)n);
    }
    (void)close(fd);
    return n == 0;
}

/* `plain` sealed to `pubs` into `sealed`, synchronously. */
static bool seal_file(const char *const *pubs, size_t n, const char *plain, const char *sealed,
                      struct rs_buf *err)
{
    int  in = open(plain, O_RDONLY | O_CLOEXEC);
    int  out = open(sealed, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    bool ok = in >= 0 && out >= 0 && rs_seal_write(pubs, n, in, out, err);

    if (in >= 0)
    {
        (void)close(in);
    }
    if (out >= 0)
    {
        (void)close(out);
    }
    return ok;
}

/* `sealed` opened into `plain`, synchronously. */
static bool open_file(const char *sealed, const char *plain, struct rs_buf *err)
{
    int  in = open(sealed, O_RDONLY | O_CLOEXEC);
    int  out = open(plain, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    bool ok = in >= 0 && out >= 0 && rs_seal_read(in, out, NULL, NULL, err);

    if (in >= 0)
    {
        (void)close(in);
    }
    if (out >= 0)
    {
        (void)close(out);
    }
    return ok;
}

/* Whether the files `a` and `b` hold the same bytes. */
static bool same_file(const char *a, const char *b)
{
    struct rs_buf x;
    struct rs_buf y;
    bool          same;

    same = read_file(a, &x) && read_file(b, &y) && x.len == y.len &&
           memcmp(x.data, y.data, x.len) == 0;
    rs_buf_free(&x);
    rs_buf_free(&y);
    return same;
}

/* One byte of `path` at `at` flipped. */
static void flip(const char *path, off_t at)
{
    int           fd = open(path, O_RDWR | O_CLOEXEC);
    unsigned char b = 0;

    if (fd >= 0 && pread(fd, &b, 1, at) == 1)
    {
        b ^= 0x40;
        if (pwrite(fd, &b, 1, at) != 1)
        {
            b = 0;
        }
    }
    if (fd >= 0)
    {
        (void)close(fd);
    }
}

/* Through the pipe, as the repository's pipelines use it: `plain` sealed
 * with rs_seal_encrypt into `sealed`, then read back with rs_seal_decrypt
 * into `back`. */
static bool through_pipes(const char *const *pubs, size_t n, const struct rs_buf *plain,
                          const char *sealed, struct rs_buf *back, struct rs_buf *err)
{
    struct rs_seal s;
    int            out = open(sealed, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    int            in;
    bool           ok;
    char           chunk[8192];
    ssize_t        got;

    rs_buf_init(back);
    rs_buf_add(back, "", 0);
    ok = out >= 0 && rs_seal_encrypt(pubs, n, out, &s, err);
    if (out >= 0)
    {
        (void)close(out);
    }
    if (!ok)
    {
        return false;
    }
    ok = rs_write_all(s.fd, plain->data, plain->len);
    ok = rs_seal_finish(&s, !ok, err) && ok;
    if (!ok)
    {
        return false;
    }
    in = open(sealed, O_RDONLY | O_CLOEXEC);
    ok = in >= 0 && rs_seal_decrypt(in, &s, err);
    if (in >= 0)
    {
        (void)close(in);
    }
    if (!ok)
    {
        return false;
    }
    while ((got = read(s.fd, chunk, sizeof(chunk))) > 0)
    {
        rs_buf_add(back, chunk, (size_t)got);
    }
    return rs_seal_finish(&s, false, err) && got == 0;
}

void test_seal(void)
{
    char             *dir = rs_test_tmpdir();
    char             *a = rs_xasprintf("%s/a", dir);
    char             *b = rs_xasprintf("%s/b", dir);
    char             *a_pub = rs_xasprintf("%s/a.pub", dir);
    char             *a_sec = rs_xasprintf("%s/a.sec", dir);
    char             *b_pub = rs_xasprintf("%s/b.pub", dir);
    char             *b_sec = rs_xasprintf("%s/b.sec", dir);
    char             *plain = rs_xasprintf("%s/plain", dir);
    char             *sealed = rs_xasprintf("%s/sealed", dir);
    char             *back = rs_xasprintf("%s/back", dir);
    char             *bad = rs_xasprintf("%s/bad", dir);
    char              ida[17];
    char              idb[17];
    char              id[17];
    char              ids[RS_SEAL_MAX_RECIPIENTS][17];
    struct rs_buf     err;
    struct rs_buf     text;
    struct rs_buf     data;
    struct rs_buf     got;
    unsigned char    *big;
    size_t            sizes[] = { 0, 1, 65535, 65536, 65537, 3 * 65536, 200000 };
    size_t            i;
    struct stat       st;
    enum rs_seal_kind kind = RS_SEAL_OPENPGP;
    const char       *both[2];
    const char       *only_a[1];
    const char       *sec_a[1];
    const char       *sec_b[1];
    const char       *pub_as_sec[1];

    rs_buf_init(&err);
    both[0] = a_pub;
    both[1] = b_pub;
    only_a[0] = a_pub;
    sec_a[0] = a_sec;
    sec_b[0] = b_sec;
    pub_as_sec[0] = a_pub;

    TEST_CASE("seal: keygen writes a public key and a private secret one");
    CHECK(rs_seal_keygen(a, ida, &err));
    CHECK(rs_seal_keygen(b, idb, &err));
    CHECK_INT((int)strlen(ida), 16);
    CHECK(strcmp(ida, idb) != 0);
    CHECK(rs_test_private(a_sec, 0600));
    CHECK(stat(a_pub, &st) == 0);
    CHECK_INT(rs_seal_file_kind(a_pub), RS_SEAL_PUBLIC);
    CHECK_INT(rs_seal_file_kind(a_sec), RS_SEAL_SECRET);
    CHECK_INT(rs_seal_file_kind(plain), RS_SEAL_NOT_OURS);
    CHECK(read_file(a_pub, &text));
    CHECK_CONTAINS(text.data, "restate-public-key 1\nkem " RS_SEAL_KEM "\nid ");
    CHECK_CONTAINS(text.data, ida);
    rs_buf_free(&text);
    CHECK(rs_seal_key_id(a_pub, id, &err) && strcmp(id, ida) == 0);
    CHECK(rs_seal_key_id(a_sec, id, &err) && strcmp(id, ida) == 0);

    TEST_CASE("seal: keygen will not write over a key");
    rs_buf_reset(&err);
    CHECK(!rs_seal_keygen(a, id, &err));
    CHECK_CONTAINS(err.data, "a.sec");

    TEST_CASE("seal: a key file that is not one, or not whole, is refused");
    rs_test_write(dir, "not", "hello\n", 0600);
    rs_buf_reset(&err);
    CHECK(!rs_seal_key_id(plain, id, &err));
    rs_buf_reset(&err);
    {
        char *not = rs_xasprintf("%s/not", dir);

        CHECK(!rs_seal_key_id(not, id, &err));
        CHECK_CONTAINS(err.data, "not a key restate keygen made");
        free(not);
    }
    rs_test_write(dir, "kem", "restate-public-key 1\nkem RSA\nid 00\nkey AAAA\n", 0600);
    rs_test_write(dir, "short", "restate-public-key 1\nkem " RS_SEAL_KEM "\nid 00\nkey AAAA\n",
                  0600);
    rs_test_write(dir, "wrongid", "", 0600);
    {
        char *p = rs_xasprintf("%s/kem", dir);

        rs_buf_reset(&err);
        CHECK(!rs_seal_key_id(p, id, &err));
        CHECK_CONTAINS(err.data, "a key for RSA");
        free(p);
        p = rs_xasprintf("%s/short", dir);
        rs_buf_reset(&err);
        CHECK(!rs_seal_key_id(p, id, &err));
        CHECK_CONTAINS(err.data, "is not a " RS_SEAL_KEM " key");
        free(p);
    }
    /* Its id changed: the file says one thing and its key another. */
    CHECK(read_file(a_pub, &text));
    {
        char *edited = rs_xstrdup(text.data);
        char *at = strstr(edited, ida);

        if (at)
        {
            at[0] = at[0] == '0' ? '1' : '0';
        }
        rs_test_write(dir, "wrongid", edited, 0600);
        free(edited);
    }
    rs_buf_free(&text);
    {
        char *p = rs_xasprintf("%s/wrongid", dir);

        rs_buf_reset(&err);
        CHECK(!rs_seal_key_id(p, id, &err));
        CHECK_CONTAINS(err.data, "is not its key's");
        free(p);
    }

    TEST_CASE("seal: secret keys are held, and a public one is not one");
    rs_buf_reset(&err);
    CHECK(!rs_seal_use_secret_keys(pub_as_sec, 1, &err));
    CHECK_CONTAINS(err.data, "the secret key, the .sec file, is needed");
    CHECK_INT((int)rs_seal_secret_keys(), 0);
    CHECK(rs_seal_use_secret_keys(sec_a, 1, &err));
    CHECK_INT((int)rs_seal_secret_keys(), 1);

    TEST_CASE("seal: every size, across segment boundaries, comes back whole");
    big = rs_xmalloc(200000);
    for (i = 0; i < 200000; i++)
    {
        big[i] = (unsigned char)(i * 31 + (i >> 9));
    }
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
    {
        rs_buf_reset(&err);
        CHECK(write_file(plain, big, sizes[i]));
        CHECK(seal_file(only_a, 1, plain, sealed, &err));
        CHECK(stat(sealed, &st) == 0 &&
              (size_t)st.st_size == rs_seal_header_size(1) + sizes[i] +
                                        16 * (sizes[i] / 65536 + 1) -
                                        (sizes[i] > 0 && sizes[i] % 65536 == 0 ? 16 : 0));
        CHECK(open_file(sealed, back, &err));
        CHECK(same_file(plain, back));
    }

    TEST_CASE("seal: its header names the keys, without any key");
    CHECK(write_file(plain, big, 1000));
    rs_buf_reset(&err);
    CHECK(seal_file(both, 2, plain, sealed, &err));
    CHECK(read_file(sealed, &data));
    CHECK(rs_seal_detect((const unsigned char *)data.data, data.len));
    CHECK(!rs_seal_detect((const unsigned char *)"rs-seal", 7));
    CHECK_INT((int)rs_seal_recipients((const unsigned char *)data.data, data.len, ids,
                                      RS_SEAL_MAX_RECIPIENTS, &kind), 2);
    CHECK_INT(kind, RS_SEAL_STREAM);
    CHECK_STR(ids[0], ida);
    CHECK_STR(ids[1], idb);
    /* Not enough of it read to reach the end of its header: none. */
    CHECK_INT((int)rs_seal_recipients((const unsigned char *)data.data, 100, ids, 2, NULL), 0);
    rs_buf_free(&data);

    TEST_CASE("seal: either key opens a file sealed to both");
    CHECK(open_file(sealed, back, &err));
    CHECK(same_file(plain, back));
    CHECK(rs_seal_use_secret_keys(sec_b, 1, &err));
    CHECK(open_file(sealed, back, &err));
    CHECK(same_file(plain, back));

    TEST_CASE("seal: a key it is not sealed to opens nothing, and says whose it is");
    rs_buf_reset(&err);
    CHECK(seal_file(only_a, 1, plain, sealed, &err));
    rs_buf_reset(&err);
    CHECK(!open_file(sealed, back, &err));
    CHECK_CONTAINS(err.data, ida);
    CHECK_CONTAINS(err.data, "no secret key for it was given");
    CHECK(rs_seal_use_secret_keys(sec_a, 1, &err));

    TEST_CASE("seal: a changed byte anywhere is found");
    {
        /* The salt, the ML-KEM ciphertext, the X448 key, the wrapped key,
         * the header's MAC, the data. */
        off_t at[] = { 15, 27 + 32 + 10, 27 + 32 + 1568 + 5, 27 + 32 + 1568 + 56 + 5,
                       (off_t)rs_seal_header_size(1) - 3, (off_t)rs_seal_header_size(1) + 7 };
        const char *say[] = { "does not open", "does not open", "does not open", "does not open",
                              "does not match its key", "does not authenticate" };
        size_t k;

        for (k = 0; k < sizeof(at) / sizeof(at[0]); k++)
        {
            rs_buf_reset(&err);
            CHECK(seal_file(only_a, 1, plain, sealed, &err));
            flip(sealed, at[k]);
            rs_buf_reset(&err);
            CHECK(!open_file(sealed, back, &err));
            CHECK_CONTAINS(err.data, say[k]);
        }
    }

    TEST_CASE("seal: a file cut short is found, at a segment boundary too");
    CHECK(write_file(plain, big, 3 * 65536));
    rs_buf_reset(&err);
    CHECK(seal_file(only_a, 1, plain, sealed, &err));
    CHECK(truncate(sealed, (off_t)(rs_seal_header_size(1) + 2 * (65536 + 16))) == 0);
    rs_buf_reset(&err);
    CHECK(!open_file(sealed, back, &err));
    CHECK_CONTAINS(err.data, "does not authenticate");
    CHECK(truncate(sealed, (off_t)(rs_seal_header_size(1) + 5)) == 0);
    rs_buf_reset(&err);
    CHECK(!open_file(sealed, back, &err));
    CHECK_CONTAINS(err.data, "cut short");
    CHECK(truncate(sealed, 100) == 0);
    rs_buf_reset(&err);
    CHECK(!open_file(sealed, back, &err));
    CHECK_CONTAINS(err.data, "cut short in its header");
    rs_test_write(dir, "bad", "{\"not\": \"sealed\"}\n", 0600);
    rs_buf_reset(&err);
    CHECK(!open_file(bad, back, &err));
    CHECK_CONTAINS(err.data, "not a sealed file");

    TEST_CASE("seal: a kind or a count this restate does not read is refused");
    CHECK(write_file(plain, big, 10));
    rs_buf_reset(&err);
    CHECK(seal_file(only_a, 1, plain, sealed, &err));
    flip(sealed, 9);   /* the kind */
    rs_buf_reset(&err);
    CHECK(!open_file(sealed, back, &err));
    CHECK_CONTAINS(err.data, "of a kind this restate does not read");

    TEST_CASE("seal: too many keys, or none, is refused before anything is written");
    rs_buf_reset(&err);
    CHECK(!seal_file(only_a, 0, plain, sealed, &err));
    CHECK_CONTAINS(err.data, "1 to 16 keys");

    TEST_CASE("seal: a rekeyed OpenPGP file's header holds its session key, and its data "
              "follows as it was");
    {
        unsigned char session[33];
        unsigned char back_key[48];
        unsigned char head[16];
        size_t        len = 0;
        off_t         offset = 0;
        int           fd;

        session[0] = 9;
        for (i = 1; i < sizeof(session); i++)
        {
            session[i] = (unsigned char)(i * 7);
        }
        CHECK(rs_seal_use_secret_keys(sec_a, 1, &err));
        fd = open(sealed, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        rs_buf_reset(&err);
        CHECK(rs_seal_write_openpgp(both, 2, session, sizeof(session), fd, &err));
        CHECK(rs_write_all(fd, "PGPDATA", 7));
        (void)close(fd);
        CHECK(read_file(sealed, &data));
        CHECK_INT(rs_seal_kind_of((const unsigned char *)data.data, data.len), RS_SEAL_OPENPGP);
        CHECK_INT((int)rs_seal_recipients((const unsigned char *)data.data, data.len, ids,
                                          RS_SEAL_MAX_RECIPIENTS, &kind), 2);
        CHECK_INT(kind, RS_SEAL_OPENPGP);
        CHECK_INT((int)data.len, (int)(rs_seal_header_size(2) + 7));
        rs_buf_free(&data);
        fd = open(sealed, O_RDONLY);
        CHECK(rs_seal_open_openpgp(fd, back_key, &len, &offset, &err));
        CHECK_INT((int)len, (int)sizeof(session));
        CHECK(memcmp(back_key, session, sizeof(session)) == 0);
        CHECK_INT((int)offset, (int)rs_seal_header_size(2));
        CHECK(pread(fd, head, 7, offset) == 7 && memcmp(head, "PGPDATA", 7) == 0);
        (void)close(fd);
        /* Not something rs_seal_read opens: gpg reads it, with the key. */
        fd = open(sealed, O_RDONLY);
        rs_buf_reset(&err);
        CHECK(!rs_seal_read(fd, -1, NULL, NULL, &err));
        CHECK_CONTAINS(err.data, "through gpg");
        (void)close(fd);
        /* Sealed to `a` alone and opened with `b`: nothing. */
        CHECK(rs_seal_use_secret_keys(sec_b, 1, &err));
        fd = open(sealed, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        CHECK(rs_seal_write_openpgp(only_a, 1, session, sizeof(session), fd, &err));
        (void)close(fd);
        fd = open(sealed, O_RDONLY);
        rs_buf_reset(&err);
        CHECK(!rs_seal_open_openpgp(fd, back_key, &len, &offset, &err));
        CHECK_CONTAINS(err.data, ida);
        (void)close(fd);
        CHECK(rs_seal_use_secret_keys(sec_a, 1, &err));
        /* A changed header byte is found. */
        flip(sealed, 40);
        fd = open(sealed, O_RDONLY);
        rs_buf_reset(&err);
        CHECK(!rs_seal_open_openpgp(fd, back_key, &len, &offset, &err));
        (void)close(fd);
        /* A stream file is not one. */
        CHECK(write_file(plain, big, 100));
        CHECK(seal_file(only_a, 1, plain, sealed, &err));
        fd = open(sealed, O_RDONLY);
        rs_buf_reset(&err);
        CHECK(!rs_seal_open_openpgp(fd, back_key, &len, &offset, &err));
        CHECK_CONTAINS(err.data, "not a rekeyed OpenPGP file");
        (void)close(fd);
        /* Keys of no length an OpenPGP session key has are refused. */
        rs_buf_reset(&err);
        CHECK(!rs_seal_write_openpgp(only_a, 1, session, 1, -1, &err));
        CHECK_CONTAINS(err.data, "not one");
        CHECK_INT(rs_seal_kind_of((const unsigned char *)"rs-seal", 7), 0);
    }

    TEST_CASE("seal: a sealed file's header made again for other keys opens its data, and "
              "the old key no longer does");
    {
        struct rs_buf hdr;
        struct rs_buf moved;
        unsigned char session[33];
        unsigned char back_key[48];
        size_t        hlen1 = rs_seal_header_size(1);
        size_t        hlen2 = rs_seal_header_size(2);
        size_t        len = 0;
        off_t         offset = 0;
        int           fd;

        rs_buf_init(&hdr);
        rs_buf_init(&moved);
        /* A stream sealed to `a`, made again for `a` and `b`, then `b`. */
        CHECK(rs_seal_use_secret_keys(sec_a, 1, &err));
        CHECK(write_file(plain, big, 150000));
        rs_buf_reset(&err);
        CHECK(seal_file(only_a, 1, plain, sealed, &err));
        CHECK(read_file(sealed, &data));
        CHECK(rs_seal_rewrap((const unsigned char *)data.data, data.len, both, 2, &hdr, &err));
        CHECK_INT((int)hdr.len, (int)hlen2);
        CHECK(rs_seal_same_salt((const unsigned char *)data.data, data.len,
                                (const unsigned char *)hdr.data, hdr.len));
        CHECK_INT((int)rs_seal_recipients((const unsigned char *)hdr.data, hdr.len, ids,
                                          RS_SEAL_MAX_RECIPIENTS, &kind), 2);
        CHECK_INT(kind, RS_SEAL_STREAM);
        rs_buf_add(&moved, hdr.data, hdr.len);
        rs_buf_add(&moved, data.data + hlen1, data.len - hlen1);
        CHECK(write_file(bad, (const unsigned char *)moved.data, moved.len));
        CHECK(rs_seal_use_secret_keys(sec_b, 1, &err));
        CHECK(open_file(bad, back, &err));
        CHECK(same_file(plain, back));
        /* And again, from `a` and `b` to `b` alone, opened with `b`. */
        rs_buf_reset(&hdr);
        CHECK(rs_seal_rewrap((const unsigned char *)moved.data, moved.len, &both[1], 1, &hdr,
                             &err));
        rs_buf_reset(&data);
        rs_buf_add(&data, hdr.data, hdr.len);
        rs_buf_add(&data, moved.data + hlen2, moved.len - hlen2);
        CHECK(write_file(bad, (const unsigned char *)data.data, data.len));
        CHECK(open_file(bad, back, &err));
        CHECK(same_file(plain, back));
        CHECK(rs_seal_use_secret_keys(sec_a, 1, &err));
        rs_buf_reset(&err);
        CHECK(!open_file(bad, back, &err));
        CHECK_CONTAINS(err.data, idb);
        /* Without a key it is sealed to, nothing is made. */
        rs_buf_reset(&hdr);
        rs_buf_reset(&err);
        CHECK(!rs_seal_rewrap((const unsigned char *)data.data, data.len, only_a, 1, &hdr,
                              &err));
        CHECK_CONTAINS(err.data, "no secret key for it was given");
        CHECK_INT((int)hdr.len, 0);
        /* A rekeyed OpenPGP file's: the same session key, to `b`. */
        session[0] = 9;
        for (i = 1; i < sizeof(session); i++)
        {
            session[i] = (unsigned char)(i * 5);
        }
        fd = open(sealed, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        CHECK(rs_seal_write_openpgp(only_a, 1, session, sizeof(session), fd, &err));
        CHECK(rs_write_all(fd, "PGPDATA", 7));
        (void)close(fd);
        rs_buf_free(&data);
        CHECK(read_file(sealed, &data));
        rs_buf_reset(&hdr);
        CHECK(rs_seal_rewrap((const unsigned char *)data.data, data.len, &both[1], 1, &hdr,
                             &err));
        CHECK_INT(rs_seal_kind_of((const unsigned char *)hdr.data, hdr.len), RS_SEAL_OPENPGP);
        rs_buf_add(&hdr, data.data + hlen1, data.len - hlen1);
        CHECK(write_file(bad, (const unsigned char *)hdr.data, hdr.len));
        CHECK(rs_seal_use_secret_keys(sec_b, 1, &err));
        fd = open(bad, O_RDONLY);
        CHECK(rs_seal_open_openpgp(fd, back_key, &len, &offset, &err));
        CHECK(len == sizeof(session) && memcmp(back_key, session, len) == 0);
        (void)close(fd);
        /* What is not a sealed file's whole header is refused. */
        rs_buf_reset(&hdr);
        rs_buf_reset(&err);
        CHECK(!rs_seal_rewrap((const unsigned char *)"not sealed at all, no", 21, only_a, 1,
                              &hdr, &err));
        CHECK_CONTAINS(err.data, "not a sealed file");
        rs_buf_reset(&err);
        CHECK(!rs_seal_rewrap((const unsigned char *)data.data, 100, only_a, 1, &hdr, &err));
        CHECK_CONTAINS(err.data, "cut short in its header");
        rs_buf_reset(&err);
        CHECK(!rs_seal_rewrap((const unsigned char *)data.data, data.len, only_a, 0, &hdr,
                              &err));
        CHECK_CONTAINS(err.data, "1 to 16 keys");
        memcpy(back_key, data.data, 40);
        back_key[9] = 9;    /* a kind this restate does not read */
        rs_buf_reset(&err);
        CHECK(!rs_seal_rewrap(back_key, 40, only_a, 1, &hdr, &err));
        CHECK_CONTAINS(err.data, "of a kind this restate does not read");
        CHECK(!rs_seal_same_salt((const unsigned char *)data.data, 10,
                                 (const unsigned char *)data.data, data.len));
        CHECK(rs_seal_use_secret_keys(sec_a, 1, &err));
        rs_buf_free(&hdr);
        rs_buf_free(&moved);
        rs_buf_free(&data);
    }

    TEST_CASE("seal: through a pipe, as the repository's pipelines run it");
    rs_buf_init(&data);
    rs_buf_add(&data, big, 200000);
    rs_buf_reset(&err);
    CHECK(through_pipes(both, 2, &data, sealed, &got, &err));
    CHECK(got.len == data.len && memcmp(got.data, data.data, data.len) == 0);
    rs_buf_free(&got);

    TEST_CASE("seal: through a pipe, what fails says why");
    rs_seal_forget_secret_keys();
    {
        struct rs_seal s;
        int            in = open(sealed, O_RDONLY | O_CLOEXEC);

        rs_buf_reset(&err);
        CHECK(!rs_seal_decrypt(in, &s, &err));
        CHECK_CONTAINS(err.data, "--decrypt-with NAME.sec");
        (void)close(in);
        in = open(plain, O_RDONLY | O_CLOEXEC);
        rs_buf_reset(&err);
        CHECK(!rs_seal_decrypt(in, &s, &err));
        CHECK_CONTAINS(err.data, "not a sealed file");
        (void)close(in);
        rs_buf_reset(&err);
        CHECK(!rs_seal_encrypt(only_a, 0, 1, &s, &err));
        CHECK_CONTAINS(err.data, "1 to 16 keys");
    }
    CHECK(rs_seal_use_secret_keys(sec_b, 1, &err));
    rs_buf_reset(&err);
    CHECK(seal_file(only_a, 1, plain, sealed, &err));
    {
        struct rs_seal s;
        int            in = open(sealed, O_RDONLY | O_CLOEXEC);

        /* Asked before anything starts: the keys held are not its. */
        rs_buf_reset(&err);
        CHECK(in >= 0 && !rs_seal_decrypt(in, &s, &err));
        CHECK_CONTAINS(err.data, ida);
        CHECK_CONTAINS(err.data, "the secret keys given (--decrypt-with) are not it");
        (void)close(in);
    }
    /* Changed after the check, so that it is the child that finds it: what
     * it says reaches rs_seal_finish. */
    CHECK(rs_seal_use_secret_keys(sec_a, 1, &err));
    flip(sealed, (off_t)rs_seal_header_size(1) + 3);
    {
        struct rs_seal s;
        int            in = open(sealed, O_RDONLY | O_CLOEXEC);
        char           chunk[64];

        rs_buf_reset(&err);
        CHECK(in >= 0 && rs_seal_decrypt(in, &s, &err));
        (void)close(in);
        while (read(s.fd, chunk, sizeof(chunk)) > 0)
        {
        }
        rs_buf_reset(&err);
        CHECK(!rs_seal_finish(&s, false, &err));
        CHECK_CONTAINS(err.data, "does not authenticate");
    }
    /* A sealing to a key file that is not there fails in the child, and
     * says so when it is finished. The child may be gone before the write:
     * SIGPIPE is ignored around it, as restate's own writers do. */
    {
        struct rs_seal   s;
        struct sigaction ignore;
        struct sigaction saved;
        const char      *missing[1];
        int              out = open(sealed, O_WRONLY | O_TRUNC | O_CLOEXEC);
        char            *gone = rs_xasprintf("%s/gone.pub", dir);

        missing[0] = gone;
        rs_buf_reset(&err);
        CHECK(out >= 0 && rs_seal_encrypt(missing, 1, out, &s, &err));
        (void)close(out);
        memset(&ignore, 0, sizeof(ignore));
        ignore.sa_handler = SIG_IGN;
        (void)sigaction(SIGPIPE, &ignore, &saved);
        (void)rs_write_all(s.fd, "x", 1);
        (void)sigaction(SIGPIPE, &saved, NULL);
        rs_buf_reset(&err);
        CHECK(!rs_seal_finish(&s, false, &err));
        CHECK_CONTAINS(err.data, "gone.pub");
        free(gone);
    }
    rs_seal_forget_secret_keys();
    CHECK_INT((int)rs_seal_secret_keys(), 0);

    free(big);
    rs_buf_free(&data);
    rs_buf_free(&err);
    rs_test_rmtree(dir);
    free(dir);
    free(a);
    free(b);
    free(a_pub);
    free(a_sec);
    free(b_pub);
    free(b_sec);
    free(plain);
    free(sealed);
    free(back);
    free(bad);
}
