/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* The step the next self-test fails at, for the tests; 0 for none. */
static int fail_at;

void rs_crypto_fail_at(int step)
{
    fail_at = step;
}

bool rs_crypto_random(void *buf, size_t n, const char *path)
{
    unsigned char *at = buf;
    size_t         got = 0;
    int            fd;

    if (!path)
    {
        return n == 0 || (n <= (size_t)INT_MAX && RAND_bytes(at, (int)n) == 1);
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    while (fd >= 0 && got < n)
    {
        ssize_t k = read(fd, at + got, n - got);

        if (k < 0 && errno == EINTR)
        {
            continue;
        }
        if (k <= 0)
        {
            break;
        }
        got += (size_t)k;
    }
    if (fd >= 0)
    {
        (void)close(fd);
    }
    return got == n;
}

const char *rs_crypto_library(void)
{
    return "OpenSSL " OPENSSL_VERSION_STR;
}

/* Why the step `what` failed, in OpenSSL's words where it has some. */
static void failed(struct rs_buf *err, const char *what)
{
    unsigned long code = ERR_get_error();

    if (code != 0)
    {
        char text[256];

        ERR_error_string_n(code, text, sizeof(text));
        rs_buf_addf(err, "%s %s: %s", RS_CRYPTO_KEM, what, text);
    } else
    {
        rs_buf_addf(err, "%s %s failed", RS_CRYPTO_KEM, what);
    }
    ERR_clear_error();
}

bool rs_crypto_selftest(struct rs_buf *err)
{
    EVP_PKEY      *key = NULL;
    EVP_PKEY_CTX  *enc = NULL;
    EVP_PKEY_CTX  *dec = NULL;
    unsigned char *ct = NULL;
    unsigned char  sent[128];
    unsigned char  got[128];
    size_t         ctlen = 0;
    size_t         sentlen = sizeof(sent);
    size_t         gotlen = sizeof(got);
    int            step = fail_at;
    bool           ok = false;

    fail_at = 0;
    key = step == 1 ? NULL : EVP_PKEY_Q_keygen(NULL, NULL, RS_CRYPTO_KEM);
    if (!key)
    {
        failed(err, "key pair");
        goto out;
    }
    enc = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (step == 2 || !enc || EVP_PKEY_encapsulate_init(enc, NULL) <= 0 ||
        EVP_PKEY_encapsulate(enc, NULL, &ctlen, NULL, &sentlen) <= 0 ||
        sentlen > sizeof(sent))
    {
        failed(err, "encapsulation");
        goto out;
    }
    ct = rs_xmalloc(ctlen);
    if (EVP_PKEY_encapsulate(enc, ct, &ctlen, sent, &sentlen) <= 0)
    {
        failed(err, "encapsulation");
        goto out;
    }
    dec = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (step == 3 || !dec || EVP_PKEY_decapsulate_init(dec, NULL) <= 0 ||
        EVP_PKEY_decapsulate(dec, got, &gotlen, ct, ctlen) <= 0)
    {
        failed(err, "decapsulation");
        goto out;
    }
    if (step == 4)
    {
        got[0] ^= 1;
    }
    if (gotlen != sentlen || memcmp(got, sent, sentlen) != 0)
    {
        rs_buf_addf(err, "%s: the secret taken back is not the one sent", RS_CRYPTO_KEM);
        goto out;
    }
    ok = true;
out:
    OPENSSL_cleanse(sent, sizeof(sent));
    OPENSSL_cleanse(got, sizeof(got));
    free(ct);
    EVP_PKEY_CTX_free(dec);
    EVP_PKEY_CTX_free(enc);
    EVP_PKEY_free(key);
    return ok;
}
