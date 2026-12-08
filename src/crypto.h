/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * The cryptographic library restate is built with: OpenSSL, the version
 * third_party/openssl.pin names, linked statically on every platform
 * (scripts/openssl.sh), for post-quantum key wrapping -- ML-KEM-1024 with
 * X448, as one hybrid -- in an encrypted repository.
 *
 * The one library restate links beyond the system's own, and linked in
 * whole: a recovery tool must not depend on a library the broken machine may
 * be missing, and no supported system's own OpenSSL is relied on for a
 * version or a configuration. Its openssl.cnf is not read: nothing on the
 * machine changes what it does.
 */
#ifndef RESTATE_CRYPTO_H
#define RESTATE_CRYPTO_H

#include <stdbool.h>

#include "util.h"

/* The hybrid key encapsulation an encrypted repository's keys are wrapped
 * with, as OpenSSL names it. */
#define RS_CRYPTO_KEM "X448MLKEM1024"

/* "OpenSSL 3.5.10", the library as it says of itself. */
const char *rs_crypto_library(void);

/* One whole round of the hybrid KEM, as a repository's key wrapping will use
 * it: a key pair made, a secret encapsulated to its public half and taken
 * back with its secret half. True if the two secrets agree; false, having
 * said why into `err`, if any step failed or they did not. */
bool rs_crypto_selftest(struct rs_buf *err);

/* `n` random bytes into `buf`: from the file `path` where one is given -- the
 * tests' stand-in, a file of known bytes or none at all -- and otherwise
 * from OpenSSL's generator, seeded by the system's own source on every
 * platform (getrandom or /dev/urandom, arc4random, BCryptGenRandom on
 * Windows, which has no /dev/urandom). False, with nothing to use in `buf`,
 * where there were not `n` to be had. */
bool rs_crypto_random(void *buf, size_t n, const char *path);

/* The test hook: the next self-test fails at step `step` (1 key pair, 2
 * encapsulate, 3 decapsulate, 4 the secrets compared), 0 for none. */
void rs_crypto_fail_at(int step);

#endif /* RESTATE_CRYPTO_H */
