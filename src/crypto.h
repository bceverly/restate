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

/* The test hook: the next self-test fails at step `step` (1 key pair, 2
 * encapsulate, 3 decapsulate, 4 the secrets compared), 0 for none. */
void rs_crypto_fail_at(int step);

#endif /* RESTATE_CRYPTO_H */
