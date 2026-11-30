/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * deflate and inflate, RFC 1951, in gzip's framing, RFC 1952.
 *
 * The compressor is the design zlib made standard: a 32 KiB window searched
 * through hash chains, lazy matching at the higher levels, and each block
 * written whichever way is smallest -- with Huffman codes made for it, with
 * the fixed codes, or stored as it is. The levels are zlib's, number for
 * number, so a level means what it means to gzip.
 *
 * The decompressor works in steps that each either complete or change
 * nothing: a header byte, a block header with its code tables, one
 * literal or match, a run of stored bytes. A step that runs out of input
 * puts the bit reader back where the step began and waits for more, so input
 * can arrive in pieces of any size, a byte at a time included, and no step
 * ever acts on bits it does not have.
 *
 * Every multi-byte quantity is assembled byte by byte, so nothing here has an
 * opinion about the machine's byte order.
 */
#include "deflate.h"

#include <stdlib.h>
#include <string.h>

/* RFC 1951's limits. */
#define WSIZE 32768u                /* the window, and the farthest a match reaches */
#define WMASK (WSIZE - 1u)
#define MIN_MATCH 3u
#define MAX_MATCH 258u
#define MAX_BITS 15u                /* the longest literal/length or distance code */
#define MAX_CL_BITS 7u              /* the longest code-length code */
#define L_CODES 286u                /* literal/length symbols a stream may use */
#define L_ALL 288u                  /* with the two the fixed code defines but forbids */
#define D_CODES 30u
#define D_ALL 32u
#define CL_CODES 19u
#define END_BLOCK 256u
#define STORED_MAX 65535u

/*
 * The compressor's own. A match needs MAX_MATCH bytes ahead of it and one
 * more to hash, so the window is searched only while that much is buffered,
 * and a match never reaches back so far that sliding the window would take
 * its source away.
 */
#define WINDOW_SIZE ((size_t)2 * WSIZE)
#define MIN_LOOKAHEAD (MAX_MATCH + MIN_MATCH + 1u)
#define MAX_DIST (WSIZE - MIN_LOOKAHEAD)
#define HASH_BITS 15u
#define HASH_SIZE (1u << HASH_BITS)
#define SYM_MAX 16384u              /* symbols in a block before it is written */
#define TOO_FAR 4096u               /* a 3-byte match farther than this costs more than it saves */
#define OUT_SIZE 16384u

/* The decompressor's: what it reads ahead, and the window it writes into. */
#define IN_SIZE 65536u
#define OUT_CAP ((size_t)2 * WSIZE)
#define FAST_BITS 10u
#define FAST_SIZE (1u << FAST_BITS)

/* What a length or distance symbol stands for, RFC 1951 section 3.2.5. */
static const uint16_t len_base[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
    131, 163, 195, 227, 258
};
static const unsigned char len_extra[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
};
static const uint16_t dist_base[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
};
static const unsigned char dist_extra[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
    13, 13
};
/* The extra bits after code-length symbols 16, 17 and 18. */
static const unsigned char rle_bits[3] = { 2, 3, 7 };
/* The order a dynamic block lists its code-length code lengths in. */
static const unsigned char cl_order[CL_CODES] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
};

/* The table for the reflected polynomial 0xedb88320. */
static const uint32_t crc_table[256] = {
    0x00000000, 0x77073096, 0xee0e612c, 0x990951ba, 0x076dc419, 0x706af48f,
    0xe963a535, 0x9e6495a3, 0x0edb8832, 0x79dcb8a4, 0xe0d5e91e, 0x97d2d988,
    0x09b64c2b, 0x7eb17cbd, 0xe7b82d07, 0x90bf1d91, 0x1db71064, 0x6ab020f2,
    0xf3b97148, 0x84be41de, 0x1adad47d, 0x6ddde4eb, 0xf4d4b551, 0x83d385c7,
    0x136c9856, 0x646ba8c0, 0xfd62f97a, 0x8a65c9ec, 0x14015c4f, 0x63066cd9,
    0xfa0f3d63, 0x8d080df5, 0x3b6e20c8, 0x4c69105e, 0xd56041e4, 0xa2677172,
    0x3c03e4d1, 0x4b04d447, 0xd20d85fd, 0xa50ab56b, 0x35b5a8fa, 0x42b2986c,
    0xdbbbc9d6, 0xacbcf940, 0x32d86ce3, 0x45df5c75, 0xdcd60dcf, 0xabd13d59,
    0x26d930ac, 0x51de003a, 0xc8d75180, 0xbfd06116, 0x21b4f4b5, 0x56b3c423,
    0xcfba9599, 0xb8bda50f, 0x2802b89e, 0x5f058808, 0xc60cd9b2, 0xb10be924,
    0x2f6f7c87, 0x58684c11, 0xc1611dab, 0xb6662d3d, 0x76dc4190, 0x01db7106,
    0x98d220bc, 0xefd5102a, 0x71b18589, 0x06b6b51f, 0x9fbfe4a5, 0xe8b8d433,
    0x7807c9a2, 0x0f00f934, 0x9609a88e, 0xe10e9818, 0x7f6a0dbb, 0x086d3d2d,
    0x91646c97, 0xe6635c01, 0x6b6b51f4, 0x1c6c6162, 0x856530d8, 0xf262004e,
    0x6c0695ed, 0x1b01a57b, 0x8208f4c1, 0xf50fc457, 0x65b0d9c6, 0x12b7e950,
    0x8bbeb8ea, 0xfcb9887c, 0x62dd1ddf, 0x15da2d49, 0x8cd37cf3, 0xfbd44c65,
    0x4db26158, 0x3ab551ce, 0xa3bc0074, 0xd4bb30e2, 0x4adfa541, 0x3dd895d7,
    0xa4d1c46d, 0xd3d6f4fb, 0x4369e96a, 0x346ed9fc, 0xad678846, 0xda60b8d0,
    0x44042d73, 0x33031de5, 0xaa0a4c5f, 0xdd0d7cc9, 0x5005713c, 0x270241aa,
    0xbe0b1010, 0xc90c2086, 0x5768b525, 0x206f85b3, 0xb966d409, 0xce61e49f,
    0x5edef90e, 0x29d9c998, 0xb0d09822, 0xc7d7a8b4, 0x59b33d17, 0x2eb40d81,
    0xb7bd5c3b, 0xc0ba6cad, 0xedb88320, 0x9abfb3b6, 0x03b6e20c, 0x74b1d29a,
    0xead54739, 0x9dd277af, 0x04db2615, 0x73dc1683, 0xe3630b12, 0x94643b84,
    0x0d6d6a3e, 0x7a6a5aa8, 0xe40ecf0b, 0x9309ff9d, 0x0a00ae27, 0x7d079eb1,
    0xf00f9344, 0x8708a3d2, 0x1e01f268, 0x6906c2fe, 0xf762575d, 0x806567cb,
    0x196c3671, 0x6e6b06e7, 0xfed41b76, 0x89d32be0, 0x10da7a5a, 0x67dd4acc,
    0xf9b9df6f, 0x8ebeeff9, 0x17b7be43, 0x60b08ed5, 0xd6d6a3e8, 0xa1d1937e,
    0x38d8c2c4, 0x4fdff252, 0xd1bb67f1, 0xa6bc5767, 0x3fb506dd, 0x48b2364b,
    0xd80d2bda, 0xaf0a1b4c, 0x36034af6, 0x41047a60, 0xdf60efc3, 0xa867df55,
    0x316e8eef, 0x4669be79, 0xcb61b38c, 0xbc66831a, 0x256fd2a0, 0x5268e236,
    0xcc0c7795, 0xbb0b4703, 0x220216b9, 0x5505262f, 0xc5ba3bbe, 0xb2bd0b28,
    0x2bb45a92, 0x5cb36a04, 0xc2d7ffa7, 0xb5d0cf31, 0x2cd99e8b, 0x5bdeae1d,
    0x9b64c2b0, 0xec63f226, 0x756aa39c, 0x026d930a, 0x9c0906a9, 0xeb0e363f,
    0x72076785, 0x05005713, 0x95bf4a82, 0xe2b87a14, 0x7bb12bae, 0x0cb61b38,
    0x92d28e9b, 0xe5d5be0d, 0x7cdcefb7, 0x0bdbdf21, 0x86d3d2d4, 0xf1d4e242,
    0x68ddb3f8, 0x1fda836e, 0x81be16cd, 0xf6b9265b, 0x6fb077e1, 0x18b74777,
    0x88085ae6, 0xff0f6a70, 0x66063bca, 0x11010b5c, 0x8f659eff, 0xf862ae69,
    0x616bffd3, 0x166ccf45, 0xa00ae278, 0xd70dd2ee, 0x4e048354, 0x3903b3c2,
    0xa7672661, 0xd06016f7, 0x4969474d, 0x3e6e77db, 0xaed16a4a, 0xd9d65adc,
    0x40df0b66, 0x37d83bf0, 0xa9bcae53, 0xdebb9ec5, 0x47b2cf7f, 0x30b5ffe9,
    0xbdbdf21c, 0xcabac28a, 0x53b39330, 0x24b4a3a6, 0xbad03605, 0xcdd70693,
    0x54de5729, 0x23d967bf, 0xb3667a2e, 0xc4614ab8, 0x5d681b02, 0x2a6f2b94,
    0xb40bbe37, 0xc30c8ea1, 0x5a05df1b, 0x2d02ef8d
};

uint32_t rs_crc32(uint32_t crc, const void *data, size_t n)
{
    const unsigned char *p = data;
    size_t               i;

    crc = ~crc;
    for (i = 0; i < n; i++)
    {
        crc = crc_table[(crc ^ p[i]) & 0xffu] ^ (crc >> 8);
    }
    return ~crc;
}

/* The low `n` bits of `code`, in the opposite order: deflate sends a Huffman
 * code from its first bit, into a stream filled from the least significant. */
static unsigned reverse_bits(unsigned code, unsigned n)
{
    unsigned r = 0;
    unsigned i;

    for (i = 0; i < n; i++)
    {
        r = (r << 1) | (code & 1u);
        code >>= 1;
    }
    return r;
}

/* ------------------------------------------------------------------------ */
/* The compressor. */

/* zlib's table, level by level. */
struct level {
    uint16_t good;     /* a match this long: search a quarter as far for a better one */
    uint16_t lazy;     /* lazy: no better match is sought past this; greedy: the longest
                        * match whose every position is hashed */
    uint16_t nice;     /* a match this long ends the search */
    uint16_t chain;    /* positions tried per search */
    bool     is_lazy;
};

static const struct level levels[10] = {
    { 0, 0, 0, 0, false },
    { 4, 4, 8, 4, false },
    { 4, 5, 16, 8, false },
    { 4, 6, 32, 32, false },
    { 4, 4, 16, 16, true },
    { 8, 16, 32, 32, true },
    { 8, 16, 128, 128, true },
    { 8, 32, 128, 256, true },
    { 32, 128, 258, 1024, true },
    { 32, 258, 258, 4096, true }
};

struct rs_deflate {
    rs_deflate_sink sink;
    void           *ctx;
    bool            failed;      /* the sink refused something */
    bool            finished;
    uint32_t        crc;
    uint32_t        isize;
    int             level;
    struct level    cfg;

    /*
     * The window is two of RFC 1951's: input is appended until it is full,
     * then the older half is dropped and the newer slid down over it. head
     * and prev hold positions in it, with 0 standing for none -- position 0
     * is then never matched, one byte in 64 KiB.
     */
    unsigned char window[WINDOW_SIZE];
    uint16_t      head[HASH_SIZE];
    uint16_t      prev[WSIZE];
    size_t        fill;          /* bytes in the window */
    size_t        strstart;      /* the next byte to code */
    size_t        match_start;
    size_t        match_length;
    size_t        prev_match;
    size_t        prev_length;
    bool          match_available;

    /*
     * The block being gathered: its symbols, their counts, and where its
     * bytes began in the window. That start goes negative once the window
     * slides past it, and then the block can no longer be stored as it is.
     */
    long long     block_start;
    size_t        block_len;
    size_t        nsym;
    uint16_t      sym_dist[SYM_MAX];   /* 0 for a literal */
    unsigned char sym_lc[SYM_MAX];     /* the literal, or the length less 3 */
    uint32_t      lfreq[L_ALL];
    uint32_t      dfreq[D_CODES];

    /* Length less 3 to length symbol, and distance less 1 to distance symbol:
     * the first 256 distances directly, the rest by 128s. */
    unsigned char lcode[256];
    unsigned char dcode[512];
    unsigned char fixed_llen[L_ALL];
    uint16_t      fixed_lcode[L_ALL];
    unsigned char fixed_dlen[D_ALL];
    uint16_t      fixed_dcode[D_ALL];

    uint64_t      bitbuf;
    unsigned      bitcnt;
    size_t        olen;
    unsigned char out[OUT_SIZE];
};

static void out_flush(struct rs_deflate *z)
{
    if (z->olen > 0 && !z->failed && !z->sink(z->ctx, z->out, z->olen))
    {
        z->failed = true;
    }
    z->olen = 0;
}

static void out_byte(struct rs_deflate *z, unsigned b)
{
    if (z->olen == OUT_SIZE)
    {
        out_flush(z);
    }
    z->out[z->olen++] = (unsigned char)(b & 0xffu);
}

static void out_bytes(struct rs_deflate *z, const unsigned char *p, size_t n)
{
    while (n > 0)
    {
        size_t k = OUT_SIZE - z->olen;

        if (k == 0)
        {
            out_flush(z);
            continue;
        }
        if (k > n)
        {
            k = n;
        }
        memcpy(z->out + z->olen, p, k);
        z->olen += k;
        p += k;
        n -= k;
    }
}

/* `n` bits of `v`, at most 16, least significant first. */
static void put_bits(struct rs_deflate *z, unsigned v, unsigned n)
{
    z->bitbuf |= (uint64_t)v << z->bitcnt;
    z->bitcnt += n;
    if (z->bitcnt >= 32)
    {
        if (z->olen + 4 > OUT_SIZE)
        {
            out_flush(z);
        }
        z->out[z->olen++] = (unsigned char)(z->bitbuf & 0xffu);
        z->out[z->olen++] = (unsigned char)((z->bitbuf >> 8) & 0xffu);
        z->out[z->olen++] = (unsigned char)((z->bitbuf >> 16) & 0xffu);
        z->out[z->olen++] = (unsigned char)((z->bitbuf >> 24) & 0xffu);
        z->bitbuf >>= 32;
        z->bitcnt -= 32;
    }
}

/* Pads to a byte boundary and moves every whole byte out of the bit buffer. */
static void align_bits(struct rs_deflate *z)
{
    put_bits(z, 0, (8u - (z->bitcnt & 7u)) & 7u);
    while (z->bitcnt > 0)
    {
        out_byte(z, (unsigned)(z->bitbuf & 0xffu));
        z->bitbuf >>= 8;
        z->bitcnt -= 8;
    }
}

/*
 * The code lengths in the minimum-redundancy code for `n` weights sorted
 * ascending, replacing them -- Moffat and Katajainen's in-place method, which
 * needs no tree and no heap. The longest lengths come out first.
 */
static void min_redundancy(uint32_t *a, int n)
{
    int root;
    int leaf;
    int next;
    int avbl;
    int used;
    int dpth;

    if (n == 1)
    {
        a[0] = 1;
        return;
    }
    a[0] += a[1];
    root = 0;
    leaf = 2;
    for (next = 1; next < n - 1; next++)
    {
        if (leaf >= n || a[root] < a[leaf])
        {
            a[next] = a[root];
            a[root++] = (uint32_t)next;
        } else
        {
            a[next] = a[leaf++];
        }
        if (leaf >= n || (root < next && a[root] < a[leaf]))
        {
            a[next] += a[root];
            a[root++] = (uint32_t)next;
        } else
        {
            a[next] += a[leaf++];
        }
    }
    a[n - 2] = 0;
    for (next = n - 3; next >= 0; next--)
    {
        a[next] = a[a[next]] + 1;
    }
    avbl = 1;
    used = 0;
    dpth = 0;
    root = n - 2;
    next = n - 1;
    while (avbl > 0)
    {
        while (root >= 0 && a[root] == (uint32_t)dpth)
        {
            used++;
            root--;
        }
        while (avbl > used)
        {
            a[next--] = (uint32_t)dpth;
            avbl--;
        }
        avbl = 2 * used;
        dpth++;
        used = 0;
    }
}

static int compare_keys(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;

    return (x > y) - (x < y);
}

/*
 * Huffman code lengths for `n` symbols with these frequencies, none longer
 * than `limit`. A code that comes out too deep is flattened the way miniz
 * does it: everything too long is cut to the limit, then leaves are moved down
 * until the lengths describe a complete code again, the least frequent
 * symbols keeping the longest codes.
 *
 * Fewer than two symbols in use still get a code of two one-bit codes: a
 * one-symbol code is incomplete, and zlib accepts that for distances only.
 */
static void build_lengths(const uint32_t *freq, size_t n, unsigned limit, unsigned char *lens)
{
    uint64_t key[L_ALL];
    uint32_t w[L_ALL];
    unsigned num[MAX_BITS + 1];
    size_t   used = 0;
    size_t   i;
    size_t   k;
    unsigned l;
    uint32_t total;

    memset(lens, 0, n);
    for (i = 0; i < n; i++)
    {
        if (freq[i] != 0)
        {
            key[used++] = ((uint64_t)freq[i] << 16) | i;
        }
    }
    if (used < 2)
    {
        size_t only = used == 1 ? (size_t)(key[0] & 0xffffu) : 0;

        lens[only] = 1;
        lens[only == 0 ? 1 : 0] = 1;
        return;
    }
    qsort(key, used, sizeof(key[0]), compare_keys);
    for (i = 0; i < used; i++)
    {
        w[i] = (uint32_t)(key[i] >> 16);
    }
    min_redundancy(w, (int)used);

    memset(num, 0, sizeof(num));
    for (i = 0; i < used; i++)
    {
        num[w[i] > limit ? limit : w[i]]++;
    }
    total = 0;
    for (l = 1; l <= limit; l++)
    {
        total += (uint32_t)num[l] << (limit - l);
    }
    while (total != (uint32_t)1 << limit)
    {
        num[limit]--;
        for (l = limit - 1; l > 0; l--)
        {
            if (num[l] != 0)
            {
                num[l]--;
                num[l + 1] += 2;
                break;
            }
        }
        total--;
    }
    i = 0;
    for (l = limit; l > 0; l--)
    {
        for (k = 0; k < num[l]; k++)
        {
            lens[key[i++] & 0xffffu] = (unsigned char)l;
        }
    }
}

/* The canonical code for these lengths, RFC 1951 section 3.2.2, each code
 * reversed ready for put_bits. */
static void build_codes(const unsigned char *lens, size_t n, uint16_t *codes)
{
    unsigned count[MAX_BITS + 1];
    unsigned next[MAX_BITS + 1];
    unsigned code = 0;
    unsigned b;
    size_t   i;

    memset(count, 0, sizeof(count));
    for (i = 0; i < n; i++)
    {
        count[lens[i]]++;
    }
    count[0] = 0;
    for (b = 1; b <= MAX_BITS; b++)
    {
        code = (code + count[b - 1]) << 1;
        next[b] = code;
    }
    for (i = 0; i < n; i++)
    {
        codes[i] = lens[i] ? (uint16_t)reverse_bits(next[lens[i]]++, lens[i]) : 0;
    }
}

static unsigned dist_symbol(const struct rs_deflate *z, unsigned d)
{
    return d < 256 ? z->dcode[d] : z->dcode[256 + (d >> 7)];
}

/* What this block's symbols cost in bits with these lengths. */
static uint64_t data_cost(const struct rs_deflate *z, const unsigned char *llen,
                          const unsigned char *dlen)
{
    uint64_t bits = 0;
    unsigned i;

    for (i = 0; i < L_CODES; i++)
    {
        unsigned extra = i > END_BLOCK ? len_extra[i - 257] : 0;

        bits += (uint64_t)z->lfreq[i] * (llen[i] + extra);
    }
    for (i = 0; i < D_CODES; i++)
    {
        bits += (uint64_t)z->dfreq[i] * (dlen[i] + (unsigned)dist_extra[i]);
    }
    return bits;
}

static void write_data(struct rs_deflate *z, const unsigned char *llen, const uint16_t *lcodes,
                       const unsigned char *dlen, const uint16_t *dcodes)
{
    size_t i;

    for (i = 0; i < z->nsym; i++)
    {
        unsigned d = z->sym_dist[i];
        unsigned lc = z->sym_lc[i];

        if (d == 0)
        {
            put_bits(z, lcodes[lc], llen[lc]);
        } else
        {
            unsigned c = z->lcode[lc];
            unsigned dc;

            put_bits(z, lcodes[257 + c], llen[257 + c]);
            put_bits(z, lc - (len_base[c] - 3u), len_extra[c]);
            d--;
            dc = dist_symbol(z, d);
            put_bits(z, dcodes[dc], dlen[dc]);
            put_bits(z, d - (dist_base[dc] - 1u), dist_extra[dc]);
        }
    }
    put_bits(z, lcodes[END_BLOCK], llen[END_BLOCK]);
}

/* The block as it is, in pieces of at most 65535 bytes. */
static void write_stored(struct rs_deflate *z, const unsigned char *p, size_t n, bool last)
{
    do
    {
        size_t   k = n > STORED_MAX ? STORED_MAX : n;
        unsigned len = (unsigned)k;
        bool     fin = last && n <= STORED_MAX;

        put_bits(z, fin ? 1u : 0u, 3);
        align_bits(z);
        out_byte(z, len);
        out_byte(z, len >> 8);
        out_byte(z, ~len);
        out_byte(z, ~len >> 8);
        out_bytes(z, p, k);
        p += k;
        n -= k;
    } while (n > 0);
}

/* Writes the gathered block whichever of the three ways is smallest. */
static void flush_block(struct rs_deflate *z, bool last)
{
    unsigned char llen[L_ALL];
    unsigned char dlen[D_CODES];
    unsigned char all[L_CODES + D_CODES];
    unsigned char rle_sym[L_CODES + D_CODES];
    unsigned char rle_extra[L_CODES + D_CODES];
    uint32_t      clfreq[CL_CODES];
    unsigned char cllen[CL_CODES];
    size_t        nrle = 0;
    unsigned      hlit = L_CODES;
    unsigned      hdist = D_CODES;
    unsigned      hclen = CL_CODES;
    unsigned      total;
    unsigned      i;
    uint64_t      dyn_cost;
    uint64_t      fixed_cost;
    uint64_t      stored_cost = UINT64_MAX;

    z->lfreq[END_BLOCK] = 1;
    build_lengths(z->lfreq, L_CODES, MAX_BITS, llen);
    llen[286] = 0;
    llen[287] = 0;
    build_lengths(z->dfreq, D_CODES, MAX_BITS, dlen);
    while (hlit > 257 && llen[hlit - 1] == 0)
    {
        hlit--;
    }
    while (hdist > 1 && dlen[hdist - 1] == 0)
    {
        hdist--;
    }

    /* The lengths of both codes as one sequence, run-length coded with the
     * code-length alphabet's 16 (repeat the last), 17 and 18 (zeros). */
    memcpy(all, llen, hlit);
    memcpy(all + hlit, dlen, hdist);
    total = hlit + hdist;
    memset(clfreq, 0, sizeof(clfreq));
    for (i = 0; i < total;)
    {
        unsigned l = all[i];
        unsigned run = 1;

        while (i + run < total && all[i + run] == l)
        {
            run++;
        }
        i += run;
        if (l == 0)
        {
            while (run >= 11)
            {
                unsigned r = run > 138 ? 138 : run;

                rle_sym[nrle] = 18;
                rle_extra[nrle++] = (unsigned char)(r - 11);
                run -= r;
            }
            if (run >= 3)
            {
                rle_sym[nrle] = 17;
                rle_extra[nrle++] = (unsigned char)(run - 3);
                run = 0;
            }
        } else
        {
            rle_sym[nrle] = (unsigned char)l;
            rle_extra[nrle++] = 0;
            run--;
            while (run >= 3)
            {
                unsigned r = run > 6 ? 6 : run;

                rle_sym[nrle] = 16;
                rle_extra[nrle++] = (unsigned char)(r - 3);
                run -= r;
            }
        }
        while (run > 0)
        {
            rle_sym[nrle] = (unsigned char)l;
            rle_extra[nrle++] = 0;
            run--;
        }
    }
    for (i = 0; i < nrle; i++)
    {
        clfreq[rle_sym[i]]++;
    }
    build_lengths(clfreq, CL_CODES, MAX_CL_BITS, cllen);
    while (hclen > 4 && cllen[cl_order[hclen - 1]] == 0)
    {
        hclen--;
    }

    dyn_cost = 3 + 5 + 5 + 4 + 3 * (uint64_t)hclen + data_cost(z, llen, dlen);
    for (i = 0; i < nrle; i++)
    {
        dyn_cost += cllen[rle_sym[i]];
        if (rle_sym[i] >= 16)
        {
            dyn_cost += rle_bits[rle_sym[i] - 16];
        }
    }
    fixed_cost = 3 + data_cost(z, z->fixed_llen, z->fixed_dlen);
    if (z->block_start >= 0)
    {
        uint64_t pieces = z->block_len / STORED_MAX + 1;

        /* Header bits, the padding to a byte at most, LEN and NLEN. */
        stored_cost = pieces * (3 + 7 + 32) + 8 * (uint64_t)z->block_len;
    }

    if (stored_cost <= dyn_cost && stored_cost <= fixed_cost)
    {
        write_stored(z, z->window + z->block_start, z->block_len, last);
    } else if (fixed_cost <= dyn_cost)
    {
        put_bits(z, last ? 3u : 2u, 3);
        write_data(z, z->fixed_llen, z->fixed_lcode, z->fixed_dlen, z->fixed_dcode);
    } else
    {
        uint16_t lcodes[L_ALL];
        uint16_t dcodes[D_CODES];
        uint16_t clcodes[CL_CODES];

        build_codes(llen, L_ALL, lcodes);
        build_codes(dlen, D_CODES, dcodes);
        build_codes(cllen, CL_CODES, clcodes);
        put_bits(z, last ? 5u : 4u, 3);
        put_bits(z, hlit - 257, 5);
        put_bits(z, hdist - 1, 5);
        put_bits(z, hclen - 4, 4);
        for (i = 0; i < hclen; i++)
        {
            put_bits(z, cllen[cl_order[i]], 3);
        }
        for (i = 0; i < nrle; i++)
        {
            unsigned s = rle_sym[i];

            put_bits(z, clcodes[s], cllen[s]);
            if (s >= 16)
            {
                put_bits(z, rle_extra[i], rle_bits[s - 16]);
            }
        }
        write_data(z, llen, lcodes, dlen, dcodes);
    }

    z->block_start += (long long)z->block_len;
    z->block_len = 0;
    z->nsym = 0;
    memset(z->lfreq, 0, sizeof(z->lfreq));
    memset(z->dfreq, 0, sizeof(z->dfreq));
}

/* Each returns whether the block is full. */
static bool tally_literal(struct rs_deflate *z, unsigned c)
{
    z->sym_dist[z->nsym] = 0;
    z->sym_lc[z->nsym] = (unsigned char)c;
    z->nsym++;
    z->lfreq[c]++;
    z->block_len++;
    return z->nsym == SYM_MAX;
}

static bool tally_match(struct rs_deflate *z, size_t dist, size_t len)
{
    unsigned lc = (unsigned)(len - MIN_MATCH);

    z->sym_dist[z->nsym] = (uint16_t)dist;
    z->sym_lc[z->nsym] = (unsigned char)lc;
    z->nsym++;
    z->lfreq[257u + z->lcode[lc]]++;
    z->dfreq[dist_symbol(z, (unsigned)dist - 1u)]++;
    z->block_len += len;
    return z->nsym == SYM_MAX;
}

static unsigned hash3(const unsigned char *p)
{
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);

    return (unsigned)((v * 2654435761u) >> (32u - HASH_BITS));
}

/* Enters the string at `pos` in its hash chain and returns the position the
 * chain held before it, 0 for none -- or 0 when fewer than three bytes are
 * left to hash. */
static size_t insert_string(struct rs_deflate *z, size_t pos)
{
    unsigned h;
    size_t   was;

    if (pos + MIN_MATCH > z->fill)
    {
        return 0;
    }
    h = hash3(z->window + pos);
    was = z->head[h];
    z->prev[pos & WMASK] = (uint16_t)was;
    z->head[h] = (uint16_t)pos;
    return was;
}

/*
 * The longest match for the string at strstart, following the chain from
 * `cur`; only one longer than `best` counts. Sets match_start when it finds
 * one. Never longer than what is buffered, and never farther than MAX_DIST.
 */
static size_t longest_match(struct rs_deflate *z, size_t cur, size_t best)
{
    const unsigned char *scan = z->window + z->strstart;
    size_t               ahead = z->fill - z->strstart;
    size_t               maxlen = ahead < MAX_MATCH ? ahead : MAX_MATCH;
    size_t               limit = z->strstart > MAX_DIST ? z->strstart - MAX_DIST : 0;
    size_t               nice = z->cfg.nice;
    unsigned             chain = z->cfg.chain;

    if (best >= maxlen)
    {
        return maxlen;
    }
    if (best >= z->cfg.good)
    {
        chain >>= 2;
    }
    if (nice > maxlen)
    {
        nice = maxlen;
    }
    do
    {
        const unsigned char *m = z->window + cur;
        size_t               len;

        /* best < maxlen, and cur < strstart, so every byte read here is
         * one the window holds. */
        if (m[best] != scan[best] || m[best - 1] != scan[best - 1] || m[0] != scan[0] ||
            m[1] != scan[1])
        {
            continue;
        }
        len = 2;
        while (len < maxlen && m[len] == scan[len])
        {
            len++;
        }
        if (len > best)
        {
            z->match_start = cur;
            best = len;
            if (len >= nice)
            {
                break;
            }
        }
    } while ((cur = z->prev[cur & WMASK]) > limit && cur < z->strstart && --chain != 0);
    return best;
}

/* Levels 1 to 3: take the first match found, and when it is long, do not
 * even hash the positions it covers. */
static void deflate_greedy(struct rs_deflate *z, bool flush)
{
    size_t need = flush ? 1 : MIN_LOOKAHEAD;

    while (z->fill - z->strstart >= need)
    {
        size_t head = insert_string(z, z->strstart);
        size_t len = 0;
        bool   full;

        if (head != 0 && head < z->strstart && z->strstart - head <= MAX_DIST)
        {
            len = longest_match(z, head, MIN_MATCH - 1);
        }
        if (len >= MIN_MATCH)
        {
            full = tally_match(z, z->strstart - z->match_start, len);
            if (len <= z->cfg.lazy)
            {
                size_t end = z->strstart + len;

                while (++z->strstart < end)
                {
                    (void)insert_string(z, z->strstart);
                }
            } else
            {
                z->strstart += len;
            }
        } else
        {
            full = tally_literal(z, z->window[z->strstart]);
            z->strstart++;
        }
        if (full)
        {
            flush_block(z, false);
        }
    }
}

/* Levels 4 to 9: a match is held back one byte, in case the next position
 * starts a longer one. */
static void deflate_lazy(struct rs_deflate *z, bool flush)
{
    size_t need = flush ? 1 : MIN_LOOKAHEAD;

    while (z->fill - z->strstart >= need)
    {
        size_t head = insert_string(z, z->strstart);

        z->prev_length = z->match_length;
        z->prev_match = z->match_start;
        z->match_length = MIN_MATCH - 1;
        if (head != 0 && head < z->strstart && z->prev_length < z->cfg.lazy &&
            z->strstart - head <= MAX_DIST)
        {
            z->match_length = longest_match(z, head, z->prev_length);
            if (z->match_length == MIN_MATCH && z->strstart - z->match_start > TOO_FAR)
            {
                z->match_length = MIN_MATCH - 1;
            }
        }
        if (z->prev_length >= MIN_MATCH && z->match_length <= z->prev_length)
        {
            /* The previous match wins: code it, and hash what it covers. */
            size_t end = z->strstart - 1 + z->prev_length;
            bool   full = tally_match(z, z->strstart - 1 - z->prev_match, z->prev_length);

            while (++z->strstart < end)
            {
                (void)insert_string(z, z->strstart);
            }
            z->match_available = false;
            z->match_length = MIN_MATCH - 1;
            if (full)
            {
                flush_block(z, false);
            }
        } else if (z->match_available)
        {
            if (tally_literal(z, z->window[z->strstart - 1]))
            {
                flush_block(z, false);
            }
            z->strstart++;
        } else
        {
            z->match_available = true;
            z->strstart++;
        }
    }
}

static void compress(struct rs_deflate *z, bool flush)
{
    if (z->cfg.is_lazy)
    {
        deflate_lazy(z, flush);
    } else
    {
        deflate_greedy(z, flush);
    }
}

/* Drops the older half of the window. Only called once the window is full
 * and searched to within MIN_LOOKAHEAD of its end, so every position still
 * in use is in the newer half. */
static void slide(struct rs_deflate *z)
{
    size_t i;

    memmove(z->window, z->window + WSIZE, WSIZE);
    z->fill -= WSIZE;
    z->strstart -= WSIZE;
    z->match_start = z->match_start >= WSIZE ? z->match_start - WSIZE : 0;
    z->block_start -= (long long)WSIZE;
    for (i = 0; i < HASH_SIZE; i++)
    {
        z->head[i] = (uint16_t)(z->head[i] >= WSIZE ? z->head[i] - WSIZE : 0);
    }
    for (i = 0; i < WSIZE; i++)
    {
        z->prev[i] = (uint16_t)(z->prev[i] >= WSIZE ? z->prev[i] - WSIZE : 0);
    }
}

struct rs_deflate *rs_deflate_new(int level, rs_deflate_sink sink, void *ctx)
{
    struct rs_deflate *z = rs_xcalloc(1, sizeof(*z));
    unsigned           code;
    unsigned           n;
    unsigned           i;

    level = level < 1 ? 1 : level > 9 ? 9 : level;
    z->sink = sink;
    z->ctx = ctx;
    z->level = level;
    z->cfg = levels[level];
    z->match_length = MIN_MATCH - 1;
    z->prev_length = MIN_MATCH - 1;

    /* Length 258 has a symbol of its own, 285, rather than 284's last
     * value, so it is written over what the loop put there. */
    n = 0;
    for (code = 0; code < 28; code++)
    {
        for (i = 0; i < (1u << len_extra[code]); i++)
        {
            z->lcode[n++] = (unsigned char)code;
        }
    }
    z->lcode[255] = 28;
    n = 0;
    for (code = 0; code < 16; code++)
    {
        for (i = 0; i < (1u << dist_extra[code]); i++)
        {
            z->dcode[n++] = (unsigned char)code;
        }
    }
    n >>= 7;
    for (; code < D_CODES; code++)
    {
        for (i = 0; i < (1u << (dist_extra[code] - 7u)); i++)
        {
            z->dcode[256 + n++] = (unsigned char)code;
        }
    }
    for (i = 0; i < L_ALL; i++)
    {
        z->fixed_llen[i] = (unsigned char)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
    }
    build_codes(z->fixed_llen, L_ALL, z->fixed_lcode);
    memset(z->fixed_dlen, 5, sizeof(z->fixed_dlen));
    build_codes(z->fixed_dlen, D_ALL, z->fixed_dcode);

    /* ID1 ID2, deflate, no flags, MTIME 0, XFL, OS 3. */
    out_byte(z, 0x1f);
    out_byte(z, 0x8b);
    out_byte(z, 8);
    out_byte(z, 0);
    for (i = 0; i < 4; i++)
    {
        out_byte(z, 0);
    }
    out_byte(z, level == 9 ? 2u : level == 1 ? 4u : 0u);
    out_byte(z, 3);
    return z;
}

bool rs_deflate_write(struct rs_deflate *z, const void *data, size_t n)
{
    const unsigned char *p = data;

    if (z->finished || z->failed)
    {
        return false;
    }
    z->crc = rs_crc32(z->crc, p, n);
    z->isize += (uint32_t)n;
    while (n > 0 && !z->failed)
    {
        size_t k;

        if (z->fill == WINDOW_SIZE)
        {
            slide(z);
        }
        k = WINDOW_SIZE - z->fill;
        if (k > n)
        {
            k = n;
        }
        memcpy(z->window + z->fill, p, k);
        z->fill += k;
        p += k;
        n -= k;
        compress(z, false);
    }
    return !z->failed;
}

bool rs_deflate_finish(struct rs_deflate *z)
{
    unsigned i;

    if (z->finished)
    {
        return false;
    }
    z->finished = true;
    compress(z, true);
    if (z->match_available)
    {
        if (tally_literal(z, z->window[z->strstart - 1]))
        {
            flush_block(z, false);
        }
        z->match_available = false;
    }
    flush_block(z, true);
    align_bits(z);
    for (i = 0; i < 32; i += 8)
    {
        out_byte(z, (unsigned)(z->crc >> i));
    }
    for (i = 0; i < 32; i += 8)
    {
        out_byte(z, (unsigned)(z->isize >> i));
    }
    out_flush(z);
    return !z->failed;
}

void rs_deflate_free(struct rs_deflate *z)
{
    free(z);
}

/* ------------------------------------------------------------------------ */
/* The decompressor. */

/*
 * A Huffman code, decoded two ways. `fast` answers for every code of
 * FAST_BITS or fewer in one lookup, as the symbol with its length above it;
 * 0 there means a longer code, or none, and the canonical walk over `count`
 * and `symbol` settles it a bit at a time, as puff does.
 */
struct huff {
    uint16_t count[MAX_BITS + 1];
    uint16_t symbol[L_ALL];
    uint16_t fast[FAST_SIZE];
};

enum istate {
    S_HEADER,
    S_BLOCK,
    S_CODES,
    S_STORED,
    S_TRAILER,
    S_FAILED
};

/* Where the header parse is: one field after another, each a byte at a time. */
enum hstate {
    H_ID1,
    H_ID2,
    H_CM,
    H_FLG,
    H_REST,        /* MTIME, XFL and OS */
    H_XLEN,
    H_EXTRA,
    H_NAME,
    H_COMMENT,
    H_HCRC
};

#define F_HCRC 0x02u
#define F_EXTRA 0x04u
#define F_NAME 0x08u
#define F_COMMENT 0x10u
#define F_RESERVED 0xe0u

struct rs_inflate {
    rs_deflate_sink sink;
    void           *ctx;
    enum istate     state;
    const char     *error;
    bool            final;       /* finish: the input has ended */
    unsigned long   members;     /* completed */

    enum hstate     hstate;
    unsigned        flags;
    unsigned        hcount;      /* bytes left in a fixed-size field */
    unsigned        hvalue;      /* a two-byte field, as it arrives */
    uint32_t        hcrc;

    bool            last;        /* the block being decoded is the last */
    size_t          stored_left;

    /* The codes the block uses: the fixed ones, or its own. */
    const struct huff *lit;
    const struct huff *dist;
    struct huff        dyn_lit;
    struct huff        dyn_dist;
    struct huff        fixed_lit;
    struct huff        fixed_dist;

    /* Input not yet decoded, and the bits taken from it ahead of need. */
    unsigned char   in[IN_SIZE];
    size_t          in_len;
    size_t          in_pos;
    uint64_t        bitbuf;
    unsigned        bitcnt;
    bool            shortage;    /* a read wanted bits the input did not have */

    /* The window: output from `flushed` on has not reached the sink. */
    unsigned char   out[OUT_CAP];
    size_t          wpos;
    size_t          flushed;
    uint64_t        total;       /* bytes out of this member */
    uint32_t        crc;
};

/* Where a step began, to go back to when the input runs out inside it. */
struct mark {
    size_t   pos;
    uint64_t bitbuf;
    unsigned bitcnt;
};

static struct mark mark_at(const struct rs_inflate *z)
{
    struct mark m;

    m.pos = z->in_pos;
    m.bitbuf = z->bitbuf;
    m.bitcnt = z->bitcnt;
    return m;
}

static int fail(struct rs_inflate *z, const char *why)
{
    z->error = why;
    z->state = S_FAILED;
    return -1;
}

/* A step ran out of input: wait for more where it began, or, with no more to
 * come, the stream is cut short. */
static int stall(struct rs_inflate *z, const struct mark *m)
{
    if (z->final)
    {
        return fail(z, "the gzip data ends too early");
    }
    z->in_pos = m->pos;
    z->bitbuf = m->bitbuf;
    z->bitcnt = m->bitcnt;
    z->shortage = false;
    return 0;
}

static void refill(struct rs_inflate *z)
{
    while (z->bitcnt <= 56 && z->in_pos < z->in_len)
    {
        z->bitbuf |= (uint64_t)z->in[z->in_pos++] << z->bitcnt;
        z->bitcnt += 8;
    }
}

/* `n` bits, at most 32; 0 and `shortage` set if the input has fewer. */
static unsigned get_bits(struct rs_inflate *z, unsigned n)
{
    unsigned v;

    if (z->bitcnt < n)
    {
        refill(z);
        if (z->bitcnt < n)
        {
            z->shortage = true;
            return 0;
        }
    }
    v = (unsigned)(z->bitbuf & (((uint64_t)1 << n) - 1u));
    z->bitbuf >>= n;
    z->bitcnt -= n;
    return v;
}

static bool have_byte(const struct rs_inflate *z)
{
    return z->bitcnt >= 8 || z->in_pos < z->in_len;
}

/* Drops the bits to the next byte boundary. */
static void align_input(struct rs_inflate *z)
{
    unsigned n = z->bitcnt & 7u;

    z->bitbuf >>= n;
    z->bitcnt -= n;
}

/*
 * One symbol of code `h`: its value, -1 if the input ran out first (with
 * `shortage` set), or -2 if the bits are no code at all. Bits past the end of
 * the input read as zeros, and a code that needs them counts as running out.
 */
static int decode(struct rs_inflate *z, const struct huff *h)
{
    unsigned e;
    unsigned len;
    int      code = 0;
    int      first = 0;
    int      index = 0;
    uint64_t bits;

    if (z->bitcnt < MAX_BITS)
    {
        refill(z);
    }
    e = h->fast[z->bitbuf & (FAST_SIZE - 1u)];
    if (e != 0)
    {
        len = e >> 9;
        if (len > z->bitcnt)
        {
            z->shortage = true;
            return -1;
        }
        z->bitbuf >>= len;
        z->bitcnt -= len;
        return (int)(e & 0x1ffu);
    }
    bits = z->bitbuf;
    for (len = 1; len <= MAX_BITS; len++)
    {
        int count = h->count[len];

        if (len > z->bitcnt)
        {
            z->shortage = true;
            return -1;
        }
        code |= (int)(bits & 1u);
        bits >>= 1;
        if (code - first < count)
        {
            z->bitbuf >>= len;
            z->bitcnt -= len;
            return h->symbol[index + code - first];
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -2;
}

/*
 * Builds `h` from `n` code lengths, each 0 to 15. Returns false for lengths
 * that describe no code: too many codes of a length (over-subscribed), or too
 * few (incomplete). zlib's rules for the exceptions are followed exactly:
 * a literal/length or distance code may be incomplete only when it is a
 * single one-bit code, and may be empty -- a block with no matches has no
 * distance codes -- while a code-length code must be complete.
 */
static bool build_huff(struct huff *h, const unsigned char *lens, unsigned n, bool code_lengths)
{
    uint16_t offs[MAX_BITS + 2];
    unsigned len;
    unsigned sym;
    unsigned used;
    unsigned code;
    unsigned idx;
    int      left;

    memset(h->count, 0, sizeof(h->count));
    for (sym = 0; sym < n; sym++)
    {
        h->count[lens[sym]]++;
    }
    used = n - h->count[0];
    left = 1;
    for (len = 1; len <= MAX_BITS; len++)
    {
        left <<= 1;
        left -= h->count[len];
        if (left < 0)
        {
            return false;
        }
    }
    if (left > 0 && (code_lengths || (used != 0 && !(used == 1 && h->count[1] == 1))))
    {
        return false;
    }

    offs[1] = 0;
    for (len = 1; len <= MAX_BITS; len++)
    {
        offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    }
    for (sym = 0; sym < n; sym++)
    {
        if (lens[sym] != 0)
        {
            h->symbol[offs[lens[sym]]++] = (uint16_t)sym;
        }
    }

    /* Every code of FAST_BITS or fewer fills each table entry whose low bits
     * are that code, whatever the bits above it. */
    memset(h->fast, 0, sizeof(h->fast));
    code = 0;
    idx = 0;
    for (len = 1; len <= FAST_BITS; len++)
    {
        unsigned k;

        for (k = 0; k < h->count[len]; k++)
        {
            unsigned e = (len << 9) | h->symbol[idx++];
            unsigned i;

            for (i = reverse_bits(code, len); i < FAST_SIZE; i += 1u << len)
            {
                h->fast[i] = (uint16_t)e;
            }
            code++;
        }
        code <<= 1;
    }
    return true;
}

/* Hands the window's new output to the sink, and slides the window down if
 * it is too full for another match. */
static bool flush_out(struct rs_inflate *z)
{
    size_t n = z->wpos - z->flushed;

    if (n > 0)
    {
        z->crc = rs_crc32(z->crc, z->out + z->flushed, n);
        if (!z->sink(z->ctx, z->out + z->flushed, n))
        {
            (void)fail(z, "the decompressed data could not be written");
            return false;
        }
        z->flushed = z->wpos;
    }
    if (z->wpos > OUT_CAP - MAX_MATCH)
    {
        memmove(z->out, z->out + z->wpos - WSIZE, WSIZE);
        z->wpos = WSIZE;
        z->flushed = WSIZE;
    }
    return true;
}

/* The next header field after the one just finished, as the flags say. */
static void next_field(struct rs_inflate *z)
{
    if (z->hstate < H_XLEN && (z->flags & F_EXTRA))
    {
        z->hstate = H_XLEN;
        z->hcount = 2;
        z->hvalue = 0;
    } else if (z->hstate < H_NAME && (z->flags & F_NAME))
    {
        z->hstate = H_NAME;
    } else if (z->hstate < H_COMMENT && (z->flags & F_COMMENT))
    {
        z->hstate = H_COMMENT;
    } else if (z->hstate < H_HCRC && (z->flags & F_HCRC))
    {
        z->hstate = H_HCRC;
        z->hcount = 2;
        z->hvalue = 0;
    } else
    {
        /* The header is done: a member begins. */
        z->state = S_BLOCK;
        z->hstate = H_ID1;
        z->crc = 0;
        z->total = 0;
        z->wpos = 0;
        z->flushed = 0;
    }
}

/* One byte of a member's header. */
static int header_byte(struct rs_inflate *z, unsigned c)
{
    if (z->hstate != H_HCRC)
    {
        unsigned char b = (unsigned char)c;

        z->hcrc = rs_crc32(z->hcrc, &b, 1);
    }
    switch (z->hstate)
    {
    case H_ID1:
    case H_ID2:
        if (c != (z->hstate == H_ID1 ? 0x1fu : 0x8bu))
        {
            return fail(z, z->members > 0 ? "there is something other than gzip data after "
                                            "the end of the gzip data"
                                          : "not in gzip format");
        }
        z->hstate = z->hstate == H_ID1 ? H_ID2 : H_CM;
        break;
    case H_CM:
        if (c != 8)
        {
            return fail(z, "the gzip data uses an unknown compression method");
        }
        z->hstate = H_FLG;
        break;
    case H_FLG:
        if (c & F_RESERVED)
        {
            return fail(z, "the gzip header sets reserved flags");
        }
        z->flags = c;
        z->hstate = H_REST;
        z->hcount = 6;
        break;
    case H_REST:
        if (--z->hcount == 0)
        {
            next_field(z);
        }
        break;
    case H_XLEN:
        z->hvalue |= c << (8 * (2 - z->hcount));
        if (--z->hcount == 0)
        {
            z->hstate = H_EXTRA;
            z->hcount = z->hvalue;
            if (z->hcount == 0)
            {
                next_field(z);
            }
        }
        break;
    case H_EXTRA:
        if (--z->hcount == 0)
        {
            next_field(z);
        }
        break;
    case H_NAME:
    case H_COMMENT:
        if (c == 0)
        {
            next_field(z);
        }
        break;
    case H_HCRC:
        z->hvalue |= c << (8 * (2 - z->hcount));
        if (--z->hcount == 0)
        {
            if (z->hvalue != (z->hcrc & 0xffffu))
            {
                return fail(z, "the gzip header's CRC does not match the header");
            }
            next_field(z);
        }
        break;
    }
    return 1;
}

static int step_header(struct rs_inflate *z)
{
    unsigned c;

    if (!have_byte(z))
    {
        if (z->final && (z->hstate != H_ID1 || z->members == 0))
        {
            return fail(z, z->members == 0 && z->hstate == H_ID1 ? "there is no gzip data"
                                                                 : "the gzip data ends too early");
        }
        return 0;
    }
    if (z->hstate == H_ID1)
    {
        z->hcrc = 0;
    }
    c = get_bits(z, 8);
    return header_byte(z, c);
}

/* The code lengths of a dynamic block, and its two codes built from them. */
static int read_dynamic(struct rs_inflate *z, const struct mark *m)
{
    unsigned char lens[L_CODES + D_CODES];
    unsigned char cl[CL_CODES];
    struct huff   clh;
    unsigned      hlit = get_bits(z, 5) + 257;
    unsigned      hdist = get_bits(z, 5) + 1;
    unsigned      hclen = get_bits(z, 4) + 4;
    unsigned      i;

    memset(cl, 0, sizeof(cl));
    for (i = 0; i < hclen; i++)
    {
        cl[cl_order[i]] = (unsigned char)get_bits(z, 3);
    }
    if (z->shortage)
    {
        return stall(z, m);
    }
    if (hlit > L_CODES || hdist > D_CODES)
    {
        return fail(z, "the gzip data has too many length or distance codes");
    }
    if (!build_huff(&clh, cl, CL_CODES, true))
    {
        return fail(z, "the gzip data has an invalid code-length code");
    }
    for (i = 0; i < hlit + hdist;)
    {
        int      sym = decode(z, &clh);
        unsigned rep;
        unsigned value = 0;

        if (sym == -1)
        {
            return stall(z, m);
        }
        if (sym < 0)
        {
            return fail(z, "the gzip data has an invalid code length");
        }
        if (sym < 16)
        {
            lens[i++] = (unsigned char)sym;
            continue;
        }
        if (sym == 16)
        {
            if (i == 0)
            {
                return fail(z, "the gzip data repeats a code length before the first");
            }
            value = lens[i - 1];
            rep = 3 + get_bits(z, 2);
        } else if (sym == 17)
        {
            rep = 3 + get_bits(z, 3);
        } else
        {
            rep = 11 + get_bits(z, 7);
        }
        if (z->shortage)
        {
            return stall(z, m);
        }
        if (rep > hlit + hdist - i)
        {
            return fail(z, "the gzip data repeats a code length past the end of the lengths");
        }
        memset(lens + i, (int)value, rep);
        i += rep;
    }
    if (lens[END_BLOCK] == 0)
    {
        return fail(z, "the gzip data has no end-of-block code");
    }
    if (!build_huff(&z->dyn_lit, lens, hlit, false))
    {
        return fail(z, "the gzip data has an invalid literal/length code");
    }
    if (!build_huff(&z->dyn_dist, lens + hlit, hdist, false))
    {
        return fail(z, "the gzip data has an invalid distance code");
    }
    z->lit = &z->dyn_lit;
    z->dist = &z->dyn_dist;
    return 1;
}

static int step_block(struct rs_inflate *z)
{
    struct mark m = mark_at(z);
    unsigned    type;

    z->last = get_bits(z, 1) != 0;
    type = get_bits(z, 2);
    if (z->shortage)
    {
        return stall(z, &m);
    }
    switch (type)
    {
    case 0:
    {
        unsigned len;
        unsigned nlen;

        align_input(z);
        len = get_bits(z, 16);
        nlen = get_bits(z, 16);
        if (z->shortage)
        {
            return stall(z, &m);
        }
        if (len != (~nlen & 0xffffu))
        {
            return fail(z, "the gzip data has a stored block whose length does not match "
                           "its complement");
        }
        z->stored_left = len;
        z->state = S_STORED;
        return 1;
    }
    case 1:
        z->lit = &z->fixed_lit;
        z->dist = &z->fixed_dist;
        z->state = S_CODES;
        return 1;
    case 2:
    {
        int r = read_dynamic(z, &m);

        if (r == 1)
        {
            z->state = S_CODES;
        }
        return r;
    }
    default:
        return fail(z, "the gzip data has an invalid block type");
    }
}

static void end_block(struct rs_inflate *z)
{
    z->state = z->last ? S_TRAILER : S_BLOCK;
}

/* Literals and matches until the end of the block, or of the input. */
static int step_codes(struct rs_inflate *z)
{
    for (;;)
    {
        struct mark m = mark_at(z);
        int         sym;
        unsigned    len;
        unsigned    dist;
        size_t      from;
        size_t      i;

        if (z->wpos > OUT_CAP - MAX_MATCH && !flush_out(z))
        {
            return -1;
        }
        sym = decode(z, z->lit);
        if (sym == -1)
        {
            return stall(z, &m);
        }
        if (sym < 0)
        {
            return fail(z, "the gzip data has an invalid literal/length code");
        }
        if (sym < (int)END_BLOCK)
        {
            z->out[z->wpos++] = (unsigned char)sym;
            z->total++;
            continue;
        }
        if (sym == (int)END_BLOCK)
        {
            end_block(z);
            return 1;
        }
        sym -= 257;
        if (sym >= 29)
        {
            return fail(z, "the gzip data has an invalid literal/length code");
        }
        len = len_base[sym] + get_bits(z, len_extra[sym]);
        sym = decode(z, z->dist);
        if (sym == -1 || z->shortage)
        {
            return stall(z, &m);
        }
        if (sym < 0 || sym >= (int)D_CODES)
        {
            return fail(z, "the gzip data has an invalid distance code");
        }
        dist = dist_base[sym] + get_bits(z, dist_extra[sym]);
        if (z->shortage)
        {
            return stall(z, &m);
        }
        if (dist > z->total)
        {
            return fail(z, "the gzip data refers to a distance too far back");
        }
        /* dist <= 32768 <= wpos once the window has slid, and dist <= total
         * == wpos before it has, so `from` is always in the window. A byte at
         * a time, because a match may overlap the bytes it is making. */
        from = z->wpos - dist;
        for (i = 0; i < len; i++)
        {
            z->out[z->wpos + i] = z->out[from + i];
        }
        z->wpos += len;
        z->total += len;
    }
}

static int step_stored(struct rs_inflate *z)
{
    while (z->stored_left > 0)
    {
        size_t k;

        if (z->wpos == OUT_CAP && !flush_out(z))
        {
            return -1;
        }
        if (z->bitcnt >= 8)
        {
            /* Bytes the bit reader took ahead come first. */
            z->out[z->wpos++] = (unsigned char)(z->bitbuf & 0xffu);
            z->bitbuf >>= 8;
            z->bitcnt -= 8;
            z->stored_left--;
            z->total++;
            continue;
        }
        k = z->in_len - z->in_pos;
        if (k == 0)
        {
            if (z->final)
            {
                return fail(z, "the gzip data ends too early");
            }
            return 0;
        }
        if (k > z->stored_left)
        {
            k = z->stored_left;
        }
        if (k > OUT_CAP - z->wpos)
        {
            k = OUT_CAP - z->wpos;
        }
        memcpy(z->out + z->wpos, z->in + z->in_pos, k);
        z->in_pos += k;
        z->wpos += k;
        z->total += k;
        z->stored_left -= k;
    }
    end_block(z);
    return 1;
}

static int step_trailer(struct rs_inflate *z)
{
    struct mark m = mark_at(z);
    uint32_t    crc;
    uint32_t    isize;

    align_input(z);
    crc = get_bits(z, 16);
    crc |= (uint32_t)get_bits(z, 16) << 16;
    isize = get_bits(z, 16);
    isize |= (uint32_t)get_bits(z, 16) << 16;
    if (z->shortage)
    {
        return stall(z, &m);
    }
    if (!flush_out(z))
    {
        return -1;
    }
    if (crc != z->crc)
    {
        return fail(z, "the gzip data is corrupt: its CRC does not match");
    }
    if (isize != (uint32_t)(z->total & 0xffffffffu))
    {
        return fail(z, "the gzip data is corrupt: its length does not match");
    }
    z->members++;
    z->state = S_HEADER;
    return 1;
}

/* Steps until one needs input that has not come. -1 for an error, else 0. */
static int run(struct rs_inflate *z)
{
    int r = 1;

    while (r == 1)
    {
        z->shortage = false;
        switch (z->state)
        {
        case S_HEADER:
            r = step_header(z);
            break;
        case S_BLOCK:
            r = step_block(z);
            break;
        case S_CODES:
            r = step_codes(z);
            break;
        case S_STORED:
            r = step_stored(z);
            break;
        case S_TRAILER:
            r = step_trailer(z);
            break;
        case S_FAILED:
        default:
            r = -1;
            break;
        }
    }
    if (r == 0 && z->state != S_HEADER && !flush_out(z))
    {
        r = -1;
    }
    return r;
}

static bool at_boundary(const struct rs_inflate *z)
{
    return z->state == S_HEADER && z->hstate == H_ID1 && z->members > 0 && z->bitcnt == 0 &&
           z->in_pos == z->in_len;
}

struct rs_inflate *rs_inflate_new(rs_deflate_sink sink, void *ctx)
{
    struct rs_inflate *z = rs_xcalloc(1, sizeof(*z));
    unsigned char      lens[L_ALL];
    unsigned           i;

    z->sink = sink;
    z->ctx = ctx;
    z->state = S_HEADER;
    z->hstate = H_ID1;
    for (i = 0; i < L_ALL; i++)
    {
        lens[i] = (unsigned char)(i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8);
    }
    (void)build_huff(&z->fixed_lit, lens, L_ALL, false);
    /* All 32 distance codes, so the code is complete; 30 and 31 are rejected
     * when they turn up. */
    memset(lens, 5, D_ALL);
    (void)build_huff(&z->fixed_dist, lens, D_ALL, false);
    return z;
}

int rs_inflate_write(struct rs_inflate *z, const void *data, size_t n, struct rs_buf *err)
{
    const unsigned char *p = data;

    if (z->final && z->state != S_FAILED)
    {
        (void)fail(z, "gzip data was written after its end");
    }
    for (;;)
    {
        size_t k = IN_SIZE - z->in_len;

        if (z->state == S_FAILED)
        {
            rs_buf_addstr(err, z->error);
            return -1;
        }
        if (k > n)
        {
            k = n;
        }
        if (k > 0)
        {
            memcpy(z->in + z->in_len, p, k);
        }
        z->in_len += k;
        p += k;
        n -= k;
        if (run(z) < 0)
        {
            continue;
        }
        /* What is left is the little a step stalled on: keep it for the next. */
        memmove(z->in, z->in + z->in_pos, z->in_len - z->in_pos);
        z->in_len -= z->in_pos;
        z->in_pos = 0;
        if (z->in_len == IN_SIZE)
        {
            /* No step is anywhere near this long; but never loop on it. */
            (void)fail(z, "the gzip data could not be decoded");
            continue;
        }
        if (n == 0)
        {
            return at_boundary(z) ? 0 : 1;
        }
    }
}

bool rs_inflate_finish(struct rs_inflate *z, struct rs_buf *err)
{
    if (z->state != S_FAILED)
    {
        z->final = true;
        (void)run(z);
    }
    if (z->state != S_FAILED && !at_boundary(z))
    {
        (void)fail(z, "the gzip data ends too early");
    }
    if (z->state == S_FAILED)
    {
        rs_buf_addstr(err, z->error);
        return false;
    }
    return true;
}

void rs_inflate_free(struct rs_inflate *z)
{
    free(z);
}
