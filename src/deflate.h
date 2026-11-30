/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * gzip in this address space: deflate (RFC 1951) inside gzip's framing
 * (RFC 1952), both ways.
 *
 * Everywhere else restate runs gzip as its own process (gzip.h), and that is
 * still the better arrangement where there is a gzip to run. Windows has none,
 * and restate links libc and nothing more, so zlib is not an option either;
 * this is the codec written out, a few hundred lines that are checked against
 * the real gzip by the unit tests.
 *
 * Both directions are push-style streams: the caller hands over bytes as they
 * come, and what they turn into is handed to a sink callback in pieces of the
 * codec's choosing. Nothing is global, so a stream can live on a thread of its
 * own; one stream must not be used from two threads at once.
 *
 * The decompressor reads what it is given as hostile. Every length, code and
 * distance is checked before it is used, its memory is fixed when the stream
 * is made and never grows, and every malformed input ends in an error rather
 * than a crash or a loop.
 */
#ifndef RESTATE_DEFLATE_H
#define RESTATE_DEFLATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "util.h"

/*
 * Where the output goes: `n` bytes at `data`, valid only for the call. It
 * returns false to say they could not be taken -- a full disk, a closed pipe
 * -- and the stream fails from then on.
 */
typedef bool (*rs_deflate_sink)(void *ctx, const void *data, size_t n);

/*
 * The CRC-32 of ISO 3309, the one gzip's trailer carries. `crc` is the value
 * so far, 0 to begin with, so a long input can be fed in pieces.
 */
uint32_t rs_crc32(uint32_t crc, const void *data, size_t n);

struct rs_deflate;

/*
 * A compressor writing one gzip member to `sink`. `level` is gzip's, 1
 * (fastest) to 9 (smallest), with the same trade between them; a value
 * outside that range is taken as the nearer end.
 *
 * The header is the one `gzip -n` writes: no name, a modification time of
 * zero, and 3 (Unix) as the operating system -- the byte gzip itself writes
 * on every system restate runs on, so an image made on Windows is the same
 * bytes as one made anywhere else. Nothing reaches the sink before the first
 * write. Never NULL: out of memory exits, as every allocation here does.
 */
struct rs_deflate *rs_deflate_new(int level, rs_deflate_sink sink, void *ctx);
/* Compresses `n` more bytes. False once the sink has refused anything. */
bool rs_deflate_write(struct rs_deflate *z, const void *data, size_t n);
/*
 * Ends the member: the last block, then the CRC-32 and length trailer, and
 * everything still held is handed to the sink. True if the sink took all of
 * it. Nothing can be written after it.
 */
bool rs_deflate_finish(struct rs_deflate *z);
/* Frees the stream, finished or not; NULL is allowed. */
void rs_deflate_free(struct rs_deflate *z);

struct rs_inflate;

/*
 * A decompressor handing what it decodes to `sink`. It takes any number of
 * gzip members one after another, as `gzip -d` does -- pigz and a
 * concatenation of .gz files both make them -- and their output runs
 * together. Never NULL.
 */
struct rs_inflate *rs_inflate_new(rs_deflate_sink sink, void *ctx);
/*
 * Decodes `n` more bytes of gzip. Returns -1 for an error, with why added to
 * `err`; the stream is dead from then on and every later call fails the
 * same way. Otherwise 0 if what has been fed so far ends exactly at the end
 * of a gzip member, everything decoded and checked, and 1 if it stops inside
 * one and more is wanted.
 *
 * Decoded data reaches the sink as it is produced, before the CRC-32 at the
 * end of its member has been checked -- the way `gzip -d` writes it -- so a
 * caller acting on it must hold its result until the stream succeeds. A
 * refusal from the sink is an error like any other.
 */
int  rs_inflate_write(struct rs_inflate *z, const void *data, size_t n, struct rs_buf *err);
/*
 * Says the input has ended. True only if it ended exactly at the end of a
 * complete, verified member, and there was at least one; an empty input is
 * not gzip. Otherwise false, with why added to `err`.
 */
bool rs_inflate_finish(struct rs_inflate *z, struct rs_buf *err);
/* Frees the stream; NULL is allowed. */
void rs_inflate_free(struct rs_inflate *z);

#endif /* RESTATE_DEFLATE_H */
