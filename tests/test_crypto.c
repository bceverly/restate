/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "opts.h"
#include "test.h"

static int print_version(const void *arg)
{
    (void)arg;
    rs_print_version(stdout);
    return 0;
}

static int print_version_failing(const void *arg)
{
    (void)arg;
    rs_crypto_fail_at(2);
    rs_print_version(stdout);
    return 0;
}

void test_crypto(void)
{
    struct rs_buf err;
    char         *out;
    char         *errtext;
    int           step;

    rs_buf_init(&err);

    TEST_CASE("crypto: the library is the pinned OpenSSL 3.5");
    CHECK(strncmp(rs_crypto_library(), "OpenSSL 3.5.", 12) == 0);

    TEST_CASE("crypto: a hybrid ML-KEM-1024 + X448 round, twice over");
    CHECK(rs_crypto_selftest(&err));
    CHECK(err.len == 0);
    CHECK(rs_crypto_selftest(&err));

    TEST_CASE("crypto: each step that can fail says which it was");
    for (step = 1; step <= 4; step++)
    {
        static const char *const said[] = { "key pair", "encapsulation", "decapsulation",
                                             "not the one sent" };

        rs_buf_reset(&err);
        rs_crypto_fail_at(step);
        CHECK(!rs_crypto_selftest(&err));
        CHECK_CONTAINS(err.data, RS_CRYPTO_KEM);
        CHECK_CONTAINS(err.data, said[step - 1]);
    }
    rs_buf_reset(&err);
    CHECK(rs_crypto_selftest(&err));   /* the hook is spent */

    TEST_CASE("crypto: --version names the library and the self-test");
    CHECK_INT(rs_test_capture(print_version, NULL, &out, &errtext), 0);
    CHECK_CONTAINS(out, "Cryptography: OpenSSL 3.5.");
    CHECK_CONTAINS(out, "X448MLKEM1024 self-test passed");
    free(out);
    free(errtext);
    CHECK_INT(rs_test_capture(print_version_failing, NULL, &out, &errtext), 0);
    CHECK_CONTAINS(out, "SELF-TEST FAILED");
    CHECK_CONTAINS(out, "encapsulation");
    free(out);
    free(errtext);

    rs_buf_free(&err);
}
