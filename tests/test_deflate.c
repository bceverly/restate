/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "deflate.h"
#include "test.h"
#include "util.h"

/*
 * Made by the real thing. multi_vec is `gzip -n -9` of "hello, " and of
 * "world\n", one after the other. flags_vec is gzip's deflate of "a header
 * with every flag\n" inside a header written by hand with FEXTRA, FNAME,
 * FCOMMENT and FHCRC, since the gzip program never writes the first or the
 * last. blocks_vec is zlib's: a stored block, a fixed-code block and a
 * dynamic-code block, in that order, joined at sync-flush boundaries.
 */
static const unsigned char multi_vec[] = {
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7,
    0x51, 0x00, 0x00, 0x99, 0x56, 0xea, 0x11, 0x07, 0x00, 0x00, 0x00, 0x1f, 0x8b, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x03, 0x2b, 0xcf, 0x2f, 0xca, 0x49, 0xe1, 0x02, 0x00, 0xa8, 0x61, 0x38,
    0xdd, 0x06, 0x00, 0x00, 0x00
};
static const unsigned char flags_vec[] = {
    0x1f, 0x8b, 0x08, 0x1e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x08, 0x00, 0x52, 0x53, 0x04, 0x00,
    0x61, 0x62, 0x63, 0x64, 0x6e, 0x61, 0x6d, 0x65, 0x2e, 0x74, 0x78, 0x74, 0x00, 0x61, 0x20, 0x63,
    0x6f, 0x6d, 0x6d, 0x65, 0x6e, 0x74, 0x00, 0x32, 0x25, 0x4b, 0x54, 0xc8, 0x48, 0x4d, 0x4c, 0x49,
    0x2d, 0x52, 0x28, 0xcf, 0x2c, 0xc9, 0x50, 0x48, 0x2d, 0x4b, 0x2d, 0xaa, 0x54, 0x48, 0xcb, 0x49,
    0x4c, 0xe7, 0x02, 0x00, 0xf7, 0x0a, 0x7a, 0x8c, 0x19, 0x00, 0x00, 0x00
};
static const unsigned char blocks_vec[] = {
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x39, 0x00, 0xc6, 0xff, 0x73,
    0x74, 0x6f, 0x72, 0x65, 0x64, 0x20, 0x62, 0x6c, 0x6f, 0x63, 0x6b, 0x20, 0x74, 0x65, 0x78, 0x74,
    0x2e, 0x20, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x64, 0x20, 0x62, 0x6c, 0x6f, 0x63, 0x6b, 0x20, 0x74,
    0x65, 0x78, 0x74, 0x2e, 0x20, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x64, 0x20, 0x62, 0x6c, 0x6f, 0x63,
    0x6b, 0x20, 0x74, 0x65, 0x78, 0x74, 0x2e, 0x20, 0x00, 0x00, 0x00, 0xff, 0xff, 0x4a, 0xcb, 0xac,
    0x48, 0x4d, 0x51, 0xc8, 0x28, 0x4d, 0x4b, 0xcb, 0x4d, 0xcc, 0x53, 0x48, 0xca, 0xc9, 0x4f, 0xce,
    0xd6, 0x51, 0x48, 0xc3, 0x14, 0xd4, 0x53, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xd5, 0xcb, 0xd1,
    0x0d, 0x80, 0x30, 0x08, 0x05, 0xc0, 0x55, 0xde, 0x04, 0xee, 0x84, 0x40, 0x85, 0x68, 0x21, 0xb1,
    0x34, 0xd5, 0xed, 0x9d, 0xc3, 0xfb, 0x3f, 0x79, 0x83, 0xba, 0x33, 0x6c, 0xb6, 0xd6, 0x29, 0xb0,
    0x5f, 0xc9, 0x27, 0x96, 0x97, 0x41, 0x23, 0xe7, 0x61, 0x28, 0x7d, 0x0a, 0x95, 0x50, 0xba, 0x03,
    0x5e, 0x03, 0xb9, 0x02, 0x9c, 0xa2, 0x63, 0x83, 0xfc, 0x76, 0x7f, 0x54, 0x02, 0x05, 0xc1, 0x5b,
    0x01, 0x00, 0x00
};

/* The text blocks_vec holds. */
static void blocks_text(struct rs_buf *b)
{
    int i;

    for (i = 0; i < 3; i++)
    {
        rs_buf_addstr(b, "stored block text. ");
    }
    rs_buf_addstr(b, "fixed huffman block, fixed huffman block. ");
    for (i = 0; i < 4; i++)
    {
        rs_buf_addstr(b, "dynamic huffman block with enough text to earn its own codes. ");
    }
}

static bool to_buf(void *ctx, const void *data, size_t n)
{
    rs_buf_add(ctx, data, n);
    return true;
}

static bool refuse(void *ctx, const void *data, size_t n)
{
    (void)ctx;
    (void)data;
    (void)n;
    return false;
}

/* gzip of `n` bytes, written `step` bytes at a time. */
static bool gz(int level, const void *data, size_t n, size_t step, struct rs_buf *out)
{
    struct rs_deflate   *z = rs_deflate_new(level, to_buf, out);
    const unsigned char *p = data;
    bool                 ok = true;
    size_t               i;

    for (i = 0; i < n && ok; i += step)
    {
        ok = rs_deflate_write(z, p + i, n - i < step ? n - i : step);
    }
    ok = rs_deflate_finish(z) && ok;
    rs_deflate_free(z);
    return ok;
}

/* gunzip of `n` bytes, fed `step` at a time: whether it all succeeded. */
static bool gunzip(const void *data, size_t n, size_t step, struct rs_buf *out, struct rs_buf *err)
{
    struct rs_inflate   *z = rs_inflate_new(to_buf, out);
    const unsigned char *p = data;
    bool                 ok = true;
    size_t               i;

    for (i = 0; i < n && ok; i += step)
    {
        ok = rs_inflate_write(z, p + i, n - i < step ? n - i : step, err) >= 0;
    }
    ok = ok && rs_inflate_finish(z, err);
    rs_inflate_free(z);
    return ok;
}

static bool round_trip(int level, const void *data, size_t n, size_t cstep, size_t dstep)
{
    struct rs_buf c;
    struct rs_buf d;
    struct rs_buf err;
    bool          ok;

    rs_buf_init(&c);
    rs_buf_init(&d);
    rs_buf_init(&err);
    ok = gz(level, data, n, cstep, &c) && gunzip(c.data, c.len, dstep, &d, &err) && d.len == n &&
         (n == 0 || memcmp(d.data, data, n) == 0);
    rs_buf_free(&c);
    rs_buf_free(&d);
    rs_buf_free(&err);
    return ok;
}

static uint32_t rng_next(uint32_t *s)
{
    *s ^= *s << 13;
    *s ^= *s >> 17;
    *s ^= *s << 5;
    return *s;
}

/* Text, noise, runs and structured binary, in pieces, as a disk image has. */
static unsigned char *mixed(size_t n, uint32_t seed)
{
    static const char *const words[] = {
        "restate", "rebuild", "the ", "machine ", "snapshot", "\n", "index", " = ", "{ ",
        "\"path\": ", "/usr/lib/", "0x7f", "package", ", ", "config"
    };
    unsigned char           *p = rs_xmalloc(n);
    size_t                   i = 0;

    while (i < n)
    {
        size_t   len = 1 + rng_next(&seed) % 4096;
        unsigned kind = rng_next(&seed) % 4;
        size_t   k;

        if (len > n - i)
        {
            len = n - i;
        }
        k = 0;
        while (k < len)
        {
            if (kind == 0)
            {
                const char *w = words[rng_next(&seed) % (sizeof(words) / sizeof(words[0]))];

                for (; *w && k < len; w++)
                {
                    p[i + k++] = (unsigned char)*w;
                }
            } else if (kind == 1)
            {
                p[i + k++] = (unsigned char)rng_next(&seed);
            } else if (kind == 2)
            {
                p[i + k++] = (unsigned char)(len & 0xff);
            } else
            {
                p[i + k] = (unsigned char)((k % 16 == 0) ? rng_next(&seed) : k % 7);
                k++;
            }
        }
        i += len;
    }
    return p;
}

/* Raw deflate written by hand, for the inputs no compressor would make. */
struct bits {
    unsigned char b[2048];
    size_t        n;
    unsigned      bit;
};

static void put(struct bits *w, unsigned v, unsigned n)
{
    unsigned i;

    for (i = 0; i < n; i++)
    {
        if (w->bit == 0)
        {
            w->b[w->n++] = 0;
        }
        if ((v >> i) & 1u)
        {
            w->b[w->n - 1] |= (unsigned char)(1u << w->bit);
        }
        w->bit = (w->bit + 1) & 7u;
    }
}

/* A Huffman code: sent from its most significant bit. */
static void put_code(struct bits *w, unsigned code, unsigned len)
{
    while (len-- > 0)
    {
        put(w, (code >> len) & 1u, 1);
    }
}

/* A dynamic block header listing all 19 code-length code lengths. */
static void dyn_head(struct bits *w, unsigned hlit, unsigned hdist, const unsigned char cl[19])
{
    static const unsigned char order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    unsigned                   i;

    put(w, 1, 1);
    put(w, 2, 2);
    put(w, hlit - 257, 5);
    put(w, hdist - 1, 5);
    put(w, 15, 4);
    for (i = 0; i < 19; i++)
    {
        put(w, cl[order[i]], 3);
    }
}

/* `w` as a gzip member whose trailer is right for `expect`. */
static void wrap(const struct bits *w, const char *expect, struct rs_buf *out)
{
    static const unsigned char head[10] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3 };
    size_t                     n = strlen(expect);
    uint32_t                   crc = rs_crc32(0, expect, n);
    unsigned char              tail[8];
    int                        i;

    for (i = 0; i < 4; i++)
    {
        tail[i] = (unsigned char)(crc >> (8 * i));
        tail[4 + i] = (unsigned char)(n >> (8 * i));
    }
    rs_buf_reset(out);
    rs_buf_add(out, head, sizeof(head));
    rs_buf_add(out, w->b, w->n);
    rs_buf_add(out, tail, sizeof(tail));
}

/* Decodes `w`; true if it gave exactly `expect`. Otherwise `err` says why. */
static bool decodes(const struct bits *w, const char *expect, struct rs_buf *err)
{
    struct rs_buf g;
    struct rs_buf d;
    bool          ok;

    rs_buf_init(&g);
    rs_buf_init(&d);
    rs_buf_reset(err);
    wrap(w, expect, &g);
    ok = gunzip(g.data, g.len, g.len, &d, err) && d.len == strlen(expect) &&
         memcmp(d.data, expect, d.len) == 0;
    rs_buf_free(&g);
    rs_buf_free(&d);
    return ok;
}

/* Decoding `data` fails, and says something containing `why`. */
static void rejects(const void *data, size_t n, const char *why)
{
    struct rs_buf d;
    struct rs_buf err;

    rs_buf_init(&d);
    rs_buf_init(&err);
    CHECK(!gunzip(data, n, n ? n : 1, &d, &err));
    CHECK_CONTAINS(err.data, why);
    rs_buf_reset(&err);
    CHECK(!gunzip(data, n, 1, &d, &err));
    CHECK_CONTAINS(err.data, why);
    rs_buf_free(&d);
    rs_buf_free(&err);
}

static void test_vectors(void)
{
    struct rs_buf      d;
    struct rs_buf      err;
    struct rs_buf      want;
    struct rs_inflate *z;
    size_t             step;

    rs_buf_init(&d);
    rs_buf_init(&err);
    rs_buf_init(&want);

    TEST_CASE("deflate: CRC-32, whole and in pieces");
    CHECK(rs_crc32(0, "123456789", 9) == 0xcbf43926u);
    CHECK(rs_crc32(rs_crc32(0, "1234", 4), "56789", 5) == 0xcbf43926u);
    CHECK(rs_crc32(0, "", 0) == 0);

    TEST_CASE("deflate: gzip's two-member stream, fed whole and a byte at a time");
    for (step = 1; step <= sizeof(multi_vec); step += sizeof(multi_vec) - 1)
    {
        rs_buf_reset(&d);
        CHECK(gunzip(multi_vec, sizeof(multi_vec), step, &d, &err));
        CHECK_STR(d.data, "hello, world\n");
    }

    TEST_CASE("deflate: FEXTRA, FNAME, FCOMMENT and FHCRC");
    for (step = 1; step <= sizeof(flags_vec); step += sizeof(flags_vec) - 1)
    {
        rs_buf_reset(&d);
        CHECK(gunzip(flags_vec, sizeof(flags_vec), step, &d, &err));
        CHECK_STR(d.data, "a header with every flag\n");
    }

    TEST_CASE("deflate: stored, fixed and dynamic blocks in one stream");
    blocks_text(&want);
    for (step = 1; step <= sizeof(blocks_vec); step += 6)
    {
        rs_buf_reset(&d);
        CHECK(gunzip(blocks_vec, sizeof(blocks_vec), step, &d, &err));
        CHECK_STR(d.data, want.data);
    }

    TEST_CASE("deflate: write says whether the input ends at a member's end");
    z = rs_inflate_new(to_buf, &d);
    CHECK_INT(rs_inflate_write(z, multi_vec, 20, &err), 1);
    CHECK_INT(rs_inflate_write(z, multi_vec + 20, 7, &err), 0);
    CHECK_INT(rs_inflate_write(z, multi_vec + 27, 1, &err), 1);
    CHECK_INT(rs_inflate_write(z, multi_vec + 28, sizeof(multi_vec) - 28, &err), 0);
    CHECK(rs_inflate_finish(z, &err));
    rs_inflate_free(z);

    TEST_CASE("deflate: every truncation of a stream is an error");
    {
        size_t cut;
        int    bad = 0;

        for (cut = 0; cut < sizeof(blocks_vec); cut++)
        {
            rs_buf_reset(&err);
            if (gunzip(blocks_vec, cut, 1, &d, &err) || !strstr(err.data, "gzip data"))
            {
                bad++;
            }
        }
        CHECK_INT(bad, 0);
        /* Inside the second member counts too: the first one does not save it. */
        rejects(multi_vec, sizeof(multi_vec) - 1, "ends too early");
        rejects(multi_vec, 28, "ends too early");
    }

    rs_buf_free(&d);
    rs_buf_free(&err);
    rs_buf_free(&want);
}

static void test_corrupt(void)
{
    unsigned char      v[sizeof(blocks_vec) + 2];
    struct bits        w;
    struct rs_buf      err;
    struct rs_buf      d;
    struct rs_inflate *z;
    unsigned char      cl[19];
    int                i;

    rs_buf_init(&err);
    rs_buf_init(&d);

    TEST_CASE("deflate: a wrong CRC or length in the trailer is caught");
    memcpy(v, multi_vec, 27);
    v[19] ^= 1;
    rejects(v, 27, "CRC does not match");
    memcpy(v, multi_vec, 27);
    v[23] ^= 1;
    rejects(v, 27, "length does not match");
    memcpy(v, blocks_vec, sizeof(blocks_vec));
    v[40] ^= 0x10;
    rejects(v, sizeof(blocks_vec), "gzip data");

    TEST_CASE("deflate: headers that are not gzip's");
    rejects("", 0, "no gzip data");
    rejects("x", 1, "not in gzip format");
    memcpy(v, multi_vec, 27);
    v[1] = 0x8c;
    rejects(v, 27, "not in gzip format");
    memcpy(v, multi_vec, 27);
    v[2] = 7;
    rejects(v, 27, "unknown compression method");
    memcpy(v, multi_vec, 27);
    v[3] = 0x20;
    rejects(v, 27, "reserved flags");
    memcpy(v, flags_vec, sizeof(flags_vec));
    v[39] ^= 1;
    rejects(v, sizeof(flags_vec), "header's CRC");
    memcpy(v, multi_vec, 27);
    v[27] = 'x';
    rejects(v, 28, "something other than gzip data");
    rejects(multi_vec, 10, "ends too early");

    TEST_CASE("deflate: fixed-code blocks, good and bad");
    memset(&w, 0, sizeof(w));
    put(&w, 1, 1);
    put(&w, 1, 2);
    put_code(&w, 0x30 + 'a', 8);
    put_code(&w, 1, 7);      /* length 3 */
    put_code(&w, 0, 5);      /* distance 1 */
    put_code(&w, 0, 7);      /* end of block */
    CHECK(decodes(&w, "aaaa", &err));

    memset(&w, 0, sizeof(w));
    put(&w, 1, 1);
    put(&w, 1, 2);
    put_code(&w, 0x30 + 'a', 8);
    put_code(&w, 1, 7);
    put_code(&w, 1, 5);      /* distance 2, one byte too far */
    put_code(&w, 0, 7);
    CHECK(!decodes(&w, "aaaa", &err));
    CHECK_CONTAINS(err.data, "too far back");

    memset(&w, 0, sizeof(w));
    put(&w, 1, 1);
    put(&w, 1, 2);
    put_code(&w, 0xc0 + 6, 8);   /* 286 */
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "invalid literal/length code");

    memset(&w, 0, sizeof(w));
    put(&w, 1, 1);
    put(&w, 1, 2);
    put_code(&w, 0x30 + 'a', 8);
    put_code(&w, 1, 7);
    put_code(&w, 30, 5);
    put_code(&w, 0, 7);
    CHECK(!decodes(&w, "aaaa", &err));
    CHECK_CONTAINS(err.data, "invalid distance code");

    TEST_CASE("deflate: bad block types and stored lengths");
    memset(&w, 0, sizeof(w));
    put(&w, 1, 1);
    put(&w, 3, 2);
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "invalid block type");

    memset(&w, 0, sizeof(w));
    put(&w, 1, 1);
    put(&w, 0, 2);
    put(&w, 0, 5);
    put(&w, 1, 16);
    put(&w, 0xfffe, 16);
    put(&w, 'a', 8);
    CHECK(decodes(&w, "a", &err));
    w.b[3] ^= 1;
    CHECK(!decodes(&w, "a", &err));
    CHECK_CONTAINS(err.data, "complement");

    TEST_CASE("deflate: dynamic code tables, good and bad");
    /* Code-length code: 0 is "0", 1 is "10", 2 is "11". */
    memset(cl, 0, sizeof(cl));
    cl[0] = 1;
    cl[1] = 2;
    cl[2] = 2;

    /* 'a' and end-of-block, one bit each; one one-bit distance code. */
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 1, cl);
    for (i = 0; i < 257; i++)
    {
        if (i == 'a' || i == 256)
        {
            put_code(&w, 2, 2);
        } else
        {
            put_code(&w, 0, 1);
        }
    }
    put_code(&w, 2, 2);
    put_code(&w, 0, 1);
    put_code(&w, 0, 1);
    put_code(&w, 1, 1);
    CHECK(decodes(&w, "aa", &err));

    /* A lone two-bit literal/length code is incomplete. */
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 1, cl);
    for (i = 0; i < 256; i++)
    {
        put_code(&w, 0, 1);
    }
    put_code(&w, 3, 2);
    put_code(&w, 2, 2);
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "invalid literal/length code");

    /* 257 one-bit codes are over-subscribed. */
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 1, cl);
    for (i = 0; i < 258; i++)
    {
        put_code(&w, 2, 2);
    }
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "invalid literal/length code");

    /* So are three one-bit distance codes. */
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 3, cl);
    for (i = 0; i < 257; i++)
    {
        put_code(&w, i == 'a' || i == 256 ? 2u : 0u, i == 'a' || i == 256 ? 2u : 1u);
    }
    for (i = 0; i < 3; i++)
    {
        put_code(&w, 2, 2);
    }
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "invalid distance code");

    /* No end-of-block code. */
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 1, cl);
    for (i = 0; i < 257; i++)
    {
        put_code(&w, i == 'a' ? 2u : 0u, i == 'a' ? 2u : 1u);
    }
    put_code(&w, 2, 2);
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "end-of-block");

    /* 287 literal/length codes, where 286 is the most. */
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 287, 1, cl);
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "too many");

    /* Code-length codes that are over-subscribed, and incomplete. */
    memset(cl, 1, sizeof(cl));
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 1, cl);
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "code-length code");
    memset(cl, 0, sizeof(cl));
    cl[0] = 1;
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 1, cl);
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "code-length code");

    /* A repeat with nothing before it, and one running past the end. */
    memset(cl, 0, sizeof(cl));
    cl[0] = 1;
    cl[16] = 1;
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 1, cl);
    put_code(&w, 1, 1);
    put(&w, 0, 2);
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "before the first");
    memset(cl, 0, sizeof(cl));
    cl[0] = 1;
    cl[18] = 1;
    memset(&w, 0, sizeof(w));
    dyn_head(&w, 257, 1, cl);
    put_code(&w, 1, 1);
    put(&w, 127, 7);
    put_code(&w, 1, 1);
    put(&w, 127, 7);
    CHECK(!decodes(&w, "", &err));
    CHECK_CONTAINS(err.data, "past the end");

    TEST_CASE("deflate: an error stays an error");
    z = rs_inflate_new(to_buf, &d);
    rs_buf_reset(&err);
    CHECK_INT(rs_inflate_write(z, "nope", 4, &err), -1);
    rs_buf_reset(&err);
    CHECK_INT(rs_inflate_write(z, multi_vec, sizeof(multi_vec), &err), -1);
    CHECK_CONTAINS(err.data, "not in gzip format");
    CHECK(!rs_inflate_finish(z, &err));
    rs_inflate_free(z);

    TEST_CASE("deflate: a sink that refuses fails both directions");
    {
        struct rs_deflate *c = rs_deflate_new(6, refuse, NULL);

        CHECK(rs_deflate_write(c, "abc", 3));    /* nothing has reached the sink yet */
        CHECK(!rs_deflate_finish(c));
        CHECK(!rs_deflate_write(c, "abc", 3));
        rs_deflate_free(c);
        z = rs_inflate_new(refuse, NULL);
        rs_buf_reset(&err);
        CHECK_INT(rs_inflate_write(z, multi_vec, sizeof(multi_vec), &err), -1);
        CHECK_CONTAINS(err.data, "could not be written");
        rs_inflate_free(z);
    }

    rs_buf_free(&err);
    rs_buf_free(&d);
}

/* Damaged and random input: whatever it decodes to, it must not crash, and
 * a failure always says why. Run under ASan this is a small fuzzer. */
static void test_hostile(void)
{
    struct rs_buf  c;
    struct rs_buf  d;
    struct rs_buf  err;
    unsigned char *src = mixed(20000, 7);
    unsigned char *v;
    uint32_t       seed = 12345;
    int            bad = 0;
    int            i;

    rs_buf_init(&c);
    rs_buf_init(&d);
    rs_buf_init(&err);
    CHECK(gz(6, src, 20000, 20000, &c));
    v = rs_xmalloc(c.len);

    TEST_CASE("deflate: damaged streams fail cleanly");
    for (i = 0; i < 3000; i++)
    {
        int flips = 1 + (int)(rng_next(&seed) % 4);
        int k;

        memcpy(v, c.data, c.len);
        for (k = 0; k < flips; k++)
        {
            v[10 + rng_next(&seed) % (c.len - 10)] ^= (unsigned char)(1u << (rng_next(&seed) % 8));
        }
        rs_buf_reset(&d);
        rs_buf_reset(&err);
        if (!gunzip(v, c.len, 1 + rng_next(&seed) % 5000, &d, &err) && err.len == 0)
        {
            bad++;
        }
    }
    CHECK_INT(bad, 0);

    TEST_CASE("deflate: random bytes after a gzip header fail cleanly");
    for (i = 0; i < 3000; i++)
    {
        size_t n = 11 + rng_next(&seed) % (c.len - 11);
        size_t k;

        memcpy(v, c.data, 10);
        for (k = 10; k < n; k++)
        {
            v[k] = (unsigned char)rng_next(&seed);
        }
        rs_buf_reset(&d);
        rs_buf_reset(&err);
        if (gunzip(v, n, n, &d, &err) || err.len == 0)
        {
            bad++;
        }
    }
    CHECK_INT(bad, 0);

    free(v);
    free(src);
    rs_buf_free(&c);
    rs_buf_free(&d);
    rs_buf_free(&err);
}

/* Writes `n` bytes to `dir`/`name`. */
static void put_file(const char *dir, const char *name, const void *data, size_t n)
{
    char *path = rs_xasprintf("%s/%s", dir, name);
    FILE *f = fopen(path, "wb");

    CHECK(f != NULL);
    if (f)
    {
        CHECK(fwrite(data, 1, n, f) == n);
        CHECK(fclose(f) == 0);
    }
    free(path);
}

void test_deflate(void)
{
    static const size_t steps[] = { 1, 3, 100, 65536, 1u << 22 };
    const size_t        nsteps = sizeof(steps) / sizeof(steps[0]);
    size_t              big = 2u << 20;
    unsigned char      *data = mixed(big, 1);
    unsigned char      *noise = rs_xmalloc(200000);
    unsigned char      *runs = rs_xmalloc(1u << 20);
    struct rs_buf       c;
    uint32_t            seed = 99;
    size_t              i;
    size_t              s;
    size_t              smallest = 0;
    size_t              largest = 0;
    int                 level;

    rs_buf_init(&c);
    for (i = 0; i < 200000; i++)
    {
        noise[i] = (unsigned char)rng_next(&seed);
    }
    for (i = 0; i < (1u << 20); i++)
    {
        runs[i] = (unsigned char)("abcabcabd"[i % 9]);
    }

    TEST_CASE("deflate: nothing and one byte, at every level");
    for (level = 1; level <= 9; level++)
    {
        CHECK(round_trip(level, "", 0, 1, 1));
        CHECK(round_trip(level, "x", 1, 1, 1));
    }
    rs_buf_reset(&c);
    CHECK(gz(6, "", 0, 1, &c));
    /* As `gzip -n` makes it: the header, an empty fixed block, the trailer. */
    CHECK_INT(c.len, 20);
    CHECK(memcmp(c.data, "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x03\x00", 12) == 0);

    TEST_CASE("deflate: repetitive data shrinks to almost nothing");
    rs_buf_reset(&c);
    CHECK(gz(6, runs, 1u << 20, 1u << 20, &c));
    CHECK(c.len < 4000);
    CHECK(round_trip(1, runs, 1u << 20, 4096, 4096));
    CHECK(round_trip(9, runs, 1u << 20, 4096, 777));

    TEST_CASE("deflate: noise is stored, at little cost");
    for (level = 1; level <= 9; level += 4)
    {
        rs_buf_reset(&c);
        CHECK(gz(level, noise, 200000, 200000, &c));
        CHECK(c.len <= 200000 + 200000 / 16384 * 5 + 30);
        CHECK(round_trip(level, noise, 200000, 5000, 5000));
    }

    TEST_CASE("deflate: a few MB of mixed data, at every level");
    for (level = 1; level <= 9; level++)
    {
        rs_buf_reset(&c);
        CHECK(gz(level, data, big, 65536, &c));
        if (level == 1)
        {
            largest = c.len;
        }
        if (level == 9)
        {
            smallest = c.len;
        }
        CHECK(round_trip(level, data, big, 1u << 22, 65536));
    }
    CHECK(smallest < largest);
    CHECK(largest < big / 2);

    TEST_CASE("deflate: written and read in pieces of any size");
    for (s = 0; s < nsteps; s++)
    {
        CHECK(round_trip(6, data, 100000, steps[s], steps[nsteps - 1 - s]));
        CHECK(round_trip(2, data, 100000, steps[s], steps[s]));
    }

    test_vectors();
    test_corrupt();
    test_hostile();

    TEST_CASE("deflate: the gzip program agrees, both ways");
    if (access("/usr/bin/gzip", X_OK) == 0 || access("/bin/gzip", X_OK) == 0)
    {
        char         *dir = rs_test_tmpdir();
        char         *cmd;
        struct rs_buf d;
        struct rs_buf err;
        char         *path;
        FILE         *f;

        rs_buf_init(&d);
        rs_buf_init(&err);
        put_file(dir, "data", data, big);
        rs_buf_reset(&c);
        CHECK(gz(6, data, big, 65536, &c));
        put_file(dir, "ours.gz", c.data, c.len);
        cmd = rs_xasprintf("cd '%s' && gzip -dc ours.gz | cmp -s - data && "
                           "gzip -6 -c data > theirs.gz", dir);
        CHECK(system(cmd) == 0);
        free(cmd);

        path = rs_xasprintf("%s/theirs.gz", dir);
        f = fopen(path, "rb");
        CHECK(f != NULL);
        if (f)
        {
            char   chunk[65536];
            size_t n;

            rs_buf_reset(&c);
            while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0)
            {
                rs_buf_add(&c, chunk, n);
            }
            (void)fclose(f);
        }
        free(path);
        CHECK(gunzip(c.data, c.len, 10007, &d, &err));
        CHECK(d.len == big && memcmp(d.data, data, big) == 0);
        rs_buf_free(&d);
        rs_buf_free(&err);
        rs_test_rmtree(dir);
        free(dir);
    }

    rs_buf_free(&c);
    free(data);
    free(noise);
    free(runs);
}
