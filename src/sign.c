/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "sign.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "json.h"

#define FPR_LEN     32                        /* SHA-256 of the public key */
#define MLDSA_SEED  32
#define MLDSA_PUB   2592
#define MLDSA_SIG   4627
#define ED448_LEN   57
#define ED448_SIG   114
#define PUB_LEN     (MLDSA_PUB + ED448_LEN)
#define SEED_LEN    (MLDSA_SEED + ED448_LEN)
#define SIG_LEN     (MLDSA_SIG + ED448_SIG)
#define DIGEST_LEN  64                        /* SHA-512 of the data */
#define NAME_MAX_LEN 200
#define KEY_FILE_MAX 8192
#define SIG_TEXT_MAX 16384

static const char context[] = "restate-signature 1";   /* and its 0 */
#define MESSAGE_LEN (sizeof(context) + FPR_LEN + 8 + DIGEST_LEN)

static const char public_first[] = "restate-signing-public-key 1\n";
static const char secret_first[] = "restate-signing-secret-key 1\n";
static const char sig_first[] = "restate-signature 1\n";

struct key {
    unsigned char pub[PUB_LEN];
    unsigned char fpr[FPR_LEN];
    unsigned char seed[SEED_LEN];
    bool          secret;
    char          id[17];
    char          name[NAME_MAX_LEN + 1];
};

static void key_wipe(struct key *k)
{
    OPENSSL_cleanse(k, sizeof(*k));
}

/* OpenSSL's parameters take what they only read as non-const. */
static void *unconst(const void *p)
{
    union {
        const void *c;
        void       *v;
    } u;

    u.c = p;
    return u.v;
}

/* What OpenSSL last said, after `what`, into err; its queue emptied. */
static void openssl_failed(struct rs_buf *err, const char *what)
{
    unsigned long code = ERR_get_error();

    if (code != 0)
    {
        char text[256];

        ERR_error_string_n(code, text, sizeof(text));
        rs_buf_addf(err, "%s: %s", what, text);
    } else
    {
        rs_buf_addf(err, "%s failed", what);
    }
    ERR_clear_error();
}

static void hex(const unsigned char *data, size_t n, char *out)
{
    static const char digits[] = "0123456789ABCDEF";
    size_t            i;

    for (i = 0; i < n; i++)
    {
        out[2 * i] = digits[data[i] >> 4];
        out[2 * i + 1] = digits[data[i] & 15];
    }
    out[2 * n] = '\0';
}

static bool sha256(const void *data, size_t len, unsigned char *out)
{
    unsigned int n = 0;

    return EVP_Digest(data, len, out, &n, EVP_sha256(), NULL) == 1 && n == 32;
}

static EVP_PKEY *mldsa_from_seed(const unsigned char *seed)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-87", NULL);
    OSSL_PARAM    p[2];
    EVP_PKEY     *k = NULL;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, unconst(seed),
                                             MLDSA_SEED);
    p[1] = OSSL_PARAM_construct_end();
    if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_CTX_set_params(c, p) <= 0 ||
        EVP_PKEY_generate(c, &k) <= 0)
    {
        k = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return k;
}

static EVP_PKEY *mldsa_from_public(const unsigned char *pub)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-87", NULL);
    OSSL_PARAM    p[2];
    EVP_PKEY     *k = NULL;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, unconst(pub), MLDSA_PUB);
    p[1] = OSSL_PARAM_construct_end();
    if (!c || EVP_PKEY_fromdata_init(c) <= 0 ||
        EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, p) <= 0)
    {
        k = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return k;
}

/* The public half and the id of a key from its seed. */
static bool key_from_seed(struct key *k, struct rs_buf *err)
{
    EVP_PKEY *m = mldsa_from_seed(k->seed);
    EVP_PKEY *e = EVP_PKEY_new_raw_private_key_ex(NULL, "ED448", NULL, k->seed + MLDSA_SEED,
                                                  ED448_LEN);
    size_t    ml = 0;
    size_t    el = ED448_LEN;
    bool      ok = m && e &&
                   EVP_PKEY_get_octet_string_param(m, OSSL_PKEY_PARAM_PUB_KEY, k->pub, MLDSA_PUB,
                                                   &ml) == 1 &&
                   ml == MLDSA_PUB &&
                   EVP_PKEY_get_raw_public_key(e, k->pub + MLDSA_PUB, &el) == 1 &&
                   el == ED448_LEN && sha256(k->pub, PUB_LEN, k->fpr);

    if (!ok)
    {
        openssl_failed(err, RS_SIGN_ALG " key");
    } else
    {
        hex(k->fpr, 8, k->id);
        k->secret = true;
    }
    EVP_PKEY_free(m);
    EVP_PKEY_free(e);
    return ok;
}

/* The value of `name` in a key file's or signature's text, NULL if none. */
static char *field(const char *text, const char *name)
{
    size_t      n = strlen(name);
    const char *p = text;

    while (p && *p)
    {
        if (strncmp(p, name, n) == 0 && p[n] == ' ')
        {
            const char *v = p + n + 1;

            return rs_xstrndup(v, strcspn(v, "\r\n"));
        }
        p = strchr(p, '\n');
        p = p ? p + 1 : NULL;
    }
    return NULL;
}

/* Whether `name` may name a key: printable, no more than NAME_MAX_LEN. */
static bool name_ok(const char *name)
{
    size_t i;

    for (i = 0; name[i]; i++)
    {
        if (name[i] < 0x20 || name[i] > 0x7e || name[i] == '"' || name[i] == '\\')
        {
            return false;
        }
    }
    return i > 0 && i <= NAME_MAX_LEN;
}

static bool read_text(const char *path, struct rs_buf *out, struct rs_buf *err)
{
    int     fd = open(path, O_RDONLY | O_CLOEXEC);
    char    chunk[4096];
    ssize_t got;

    rs_buf_init(out);
    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        return false;
    }
    while ((got = read(fd, chunk, sizeof(chunk))) > 0 && out->len + (size_t)got <= KEY_FILE_MAX)
    {
        rs_buf_add(out, chunk, (size_t)got);
    }
    (void)close(fd);
    rs_buf_add(out, "", 0);
    if (got != 0)
    {
        rs_buf_addf(err, "%s: %s", path, got < 0 ? strerror(errno) : "too large for a key file");
        if (out->data)
        {
            OPENSSL_cleanse(out->data, out->len);
        }
        rs_buf_free(out);
        return false;
    }
    return true;
}

enum rs_sign_file rs_sign_file_kind(const char *path)
{
    int     fd = open(path, O_RDONLY | O_CLOEXEC);
    char    head[sizeof(secret_first)];
    ssize_t got;

    if (fd < 0)
    {
        return RS_SIGN_NOT_OURS;
    }
    got = read(fd, head, sizeof(head) - 1);
    (void)close(fd);
    if (got != (ssize_t)sizeof(head) - 1)
    {
        return RS_SIGN_NOT_OURS;
    }
    head[got] = '\0';
    if (strcmp(head, public_first) == 0)
    {
        return RS_SIGN_PUBLIC;
    }
    return strcmp(head, secret_first) == 0 ? RS_SIGN_SECRET : RS_SIGN_NOT_OURS;
}

/* A key file read into `k`: its public half always, its seed if it is a
 * secret key -- the public half then made from the seed, and its id checked
 * against what the file says. */
static bool key_read(const char *path, struct key *k, struct rs_buf *err)
{
    struct rs_buf text;
    struct rs_buf raw;
    char         *alg = NULL;
    char         *id = NULL;
    char         *name = NULL;
    char         *data = NULL;
    bool          secret;
    bool          ok;

    memset(k, 0, sizeof(*k));
    if (!read_text(path, &text, err))
    {
        return false;
    }
    secret = rs_starts_with(text.data, secret_first);
    ok = secret || rs_starts_with(text.data, public_first);
    if (!ok)
    {
        rs_buf_addf(err, "%s: not a signing key restate keygen --signing made", path);
    }
    if (ok)
    {
        alg = field(text.data, "alg");
        id = field(text.data, "id");
        name = field(text.data, "name");
        data = field(text.data, secret ? "seed" : "key");
        ok = alg && strcmp(alg, RS_SIGN_ALG) == 0;
        if (!ok)
        {
            rs_buf_addf(err, "%s: a key for %s, not %s", path, alg ? alg : "nothing",
                        RS_SIGN_ALG);
        }
    }
    if (ok && name && !name_ok(name))
    {
        rs_buf_addf(err, "%s: its name is not printable text of up to %d characters", path,
                    NAME_MAX_LEN);
        ok = false;
    }
    rs_buf_init(&raw);
    if (ok)
    {
        ok = data && rs_base64_decode(data, strlen(data), &raw) &&
             raw.len == (secret ? SEED_LEN : PUB_LEN);
        if (!ok)
        {
            rs_buf_addf(err, "%s: its %s is not a %s key", path, secret ? "seed" : "key",
                        RS_SIGN_ALG);
        }
    }
    if (ok && secret)
    {
        memcpy(k->seed, raw.data, SEED_LEN);
        ok = key_from_seed(k, err);
    } else if (ok)
    {
        memcpy(k->pub, raw.data, PUB_LEN);
        ok = sha256(k->pub, PUB_LEN, k->fpr);
        hex(k->fpr, 8, k->id);
    }
    if (ok && (!id || strcmp(id, k->id) != 0))
    {
        rs_buf_addf(err, "%s: its id %s is not its key's, %s", path, id ? id : "(none)", k->id);
        ok = false;
    }
    if (ok)
    {
        (void)snprintf(k->name, sizeof(k->name), "%s", name ? name : "");
    }
    if (raw.data)
    {
        OPENSSL_cleanse(raw.data, raw.len);
    }
    if (text.data)
    {
        OPENSSL_cleanse(text.data, text.len);
    }
    rs_buf_free(&raw);
    rs_buf_free(&text);
    free(alg);
    free(id);
    free(name);
    if (data)
    {
        OPENSSL_cleanse(data, strlen(data));
    }
    free(data);
    if (!ok)
    {
        key_wipe(k);
    }
    return ok;
}

bool rs_sign_key_id(const char *path, char *id, struct rs_buf *err)
{
    struct key k;

    if (!key_read(path, &k, err))
    {
        return false;
    }
    memcpy(id, k.id, 17);
    key_wipe(&k);
    return true;
}

/* `text` into a new file `path`, `mode`, which must not be there. */
static bool write_new(const char *path, const char *text, mode_t mode, struct rs_buf *err)
{
    int  fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode);
    bool ok;

    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        return false;
    }
    ok = rs_write_all(fd, text, strlen(text)) && fsync(fd) == 0;
    if (!ok)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
    }
    if (close(fd) != 0 && ok)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        ok = false;
    }
    if (!ok)
    {
        (void)unlink(path);
    }
    return ok;
}

/* The name a key made as `base` is given: its last part, made printable. */
static void name_for(const char *base, char *name)
{
    const char *last = base;
    const char *p;
    size_t      n = 0;

    for (p = base; *p; p++)
    {
        if (*p == '/' || *p == '\\')
        {
            last = p + 1;
        }
    }
    for (p = last; *p && n < NAME_MAX_LEN; p++)
    {
        name[n] = *p;
        if (*p < 0x20 || *p > 0x7e || *p == '"' || *p == '\\')
        {
            name[n] = '_';
        }
        n++;
    }
    name[n] = '\0';
    if (n == 0)
    {
        (void)snprintf(name, NAME_MAX_LEN + 1, "%s", "signing key");
    }
}

bool rs_sign_keygen(const char *base, char *id, struct rs_buf *err)
{
    struct key    k;
    struct rs_buf b64;
    char         *pub_path = rs_xasprintf("%s.pub", base);
    char         *sec_path = rs_xasprintf("%s.sec", base);
    char         *pub_text = NULL;
    char         *sec_text = NULL;
    bool          ok;

    memset(&k, 0, sizeof(k));
    rs_buf_init(&b64);
    ok = RAND_bytes(k.seed, SEED_LEN) == 1;
    if (!ok)
    {
        openssl_failed(err, "the random source");
    }
    ok = ok && key_from_seed(&k, err);
    if (ok)
    {
        name_for(base, k.name);
        rs_base64_encode(&b64, k.pub, PUB_LEN);
        pub_text = rs_xasprintf("%salg %s\nid %s\nname %s\nkey %.*s\n", public_first,
                                RS_SIGN_ALG, k.id, k.name, (int)b64.len, b64.data);
        rs_buf_reset(&b64);
        rs_base64_encode(&b64, k.seed, SEED_LEN);
        sec_text = rs_xasprintf("%salg %s\nid %s\nname %s\nseed %.*s\n", secret_first,
                                RS_SIGN_ALG, k.id, k.name, (int)b64.len, b64.data);
        /* The secret first, and the public half only once it is safe. */
        ok = write_new(sec_path, sec_text, 0600, err);
        if (ok && !write_new(pub_path, pub_text, 0644, err))
        {
            (void)unlink(sec_path);
            ok = false;
        }
    }
    if (ok)
    {
        memcpy(id, k.id, 17);
    }
    if (b64.data)
    {
        OPENSSL_cleanse(b64.data, b64.len);
    }
    rs_buf_free(&b64);
    if (sec_text)
    {
        OPENSSL_cleanse(sec_text, strlen(sec_text));
    }
    free(sec_text);
    free(pub_text);
    free(pub_path);
    free(sec_path);
    key_wipe(&k);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Signatures                                                                */
/* ------------------------------------------------------------------------- */

/* The message both halves sign. */
static void message(unsigned char *m, const unsigned char *fpr, uint64_t when,
                    const unsigned char *digest)
{
    size_t at = sizeof(context);
    int    i;

    memcpy(m, context, sizeof(context));
    memcpy(m + at, fpr, FPR_LEN);
    at += FPR_LEN;
    for (i = 7; i >= 0; i--)
    {
        m[at++] = (unsigned char)(when >> (8 * i));
    }
    memcpy(m + at, digest, DIGEST_LEN);
}

/* SHA-512 of the file `path`, read through. */
static bool digest_file(const char *path, unsigned char *out, struct rs_buf *err)
{
    EVP_MD_CTX   *c = EVP_MD_CTX_new();
    int           fd = open(path, O_RDONLY | O_CLOEXEC);
    unsigned char chunk[65536];
    unsigned int  n = 0;
    ssize_t       got = -1;
    bool          ok = c && fd >= 0 && EVP_DigestInit_ex(c, EVP_sha512(), NULL) == 1;

    while (ok && (got = read(fd, chunk, sizeof(chunk))) > 0)
    {
        ok = EVP_DigestUpdate(c, chunk, (size_t)got) == 1;
    }
    ok = ok && got == 0 && EVP_DigestFinal_ex(c, out, &n) == 1 && n == DIGEST_LEN;
    if (!ok)
    {
        rs_buf_addf(err, "%s: %s", path, fd < 0 || got < 0 ? strerror(errno) : "SHA-512 failed");
    }
    if (fd >= 0)
    {
        (void)close(fd);
    }
    EVP_MD_CTX_free(c);
    return ok;
}

static bool sign_one(EVP_PKEY *k, const unsigned char *m, unsigned char *sig, size_t want)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t      len = want;
    bool        ok = c && EVP_DigestSignInit_ex(c, NULL, NULL, NULL, NULL, k, NULL) == 1 &&
              EVP_DigestSign(c, sig, &len, m, MESSAGE_LEN) == 1 && len == want;

    EVP_MD_CTX_free(c);
    return ok;
}

static bool verify_one(EVP_PKEY *k, const unsigned char *m, const unsigned char *sig, size_t len)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    bool        ok = c && EVP_DigestVerifyInit_ex(c, NULL, NULL, NULL, NULL, k, NULL) == 1 &&
              EVP_DigestVerify(c, sig, len, m, MESSAGE_LEN) == 1;

    EVP_MD_CTX_free(c);
    ERR_clear_error();
    return ok;
}

/* Whether `sig` (both halves) is good over `m` by the key `k`. */
static bool verify(const struct key *k, const unsigned char *m, const unsigned char *sig)
{
    EVP_PKEY *ml = mldsa_from_public(k->pub);
    EVP_PKEY *ed = EVP_PKEY_new_raw_public_key_ex(NULL, "ED448", NULL, k->pub + MLDSA_PUB,
                                                  ED448_LEN);
    bool      ok = ml && ed && verify_one(ml, m, sig, MLDSA_SIG) &&
                   verify_one(ed, m, sig + MLDSA_SIG, ED448_SIG);

    EVP_PKEY_free(ml);
    EVP_PKEY_free(ed);
    ERR_clear_error();
    return ok;
}

static void signer_of(const struct key *k, uint64_t when, struct rs_pgp_signer *signer)
{
    time_t    t = (time_t)when;
    struct tm tm;

    memset(signer, 0, sizeof(*signer));
    hex(k->fpr, 20, signer->fpr);
    if (k->name[0])
    {
        (void)snprintf(signer->who, sizeof(signer->who), "%s", k->name);
    } else
    {
        (void)snprintf(signer->who, sizeof(signer->who), "restate signing key %s", k->id);
    }
    if (gmtime_r(&t, &tm))
    {
        (void)strftime(signer->when, sizeof(signer->when), "%Y-%m-%d", &tm);
    }
}

bool rs_sign_make(const char *keyfile, const char *datafile, struct rs_buf *sig,
                  struct rs_pgp_signer *signer, struct rs_buf *err)
{
    struct key     k;
    unsigned char  digest[DIGEST_LEN];
    unsigned char  m[MESSAGE_LEN];
    unsigned char *s = rs_xmalloc(SIG_LEN);
    EVP_PKEY      *ml = NULL;
    EVP_PKEY      *ed = NULL;
    uint64_t       when = (uint64_t)time(NULL);
    bool           ok;

    memset(signer, 0, sizeof(*signer));
    ok = key_read(keyfile, &k, err);
    if (ok && !k.secret)
    {
        rs_buf_addf(err, "%s: a public key, which cannot sign: give its .sec", keyfile);
        ok = false;
    }
    ok = ok && digest_file(datafile, digest, err);
    if (ok)
    {
        message(m, k.fpr, when, digest);
        ml = mldsa_from_seed(k.seed);
        ed = EVP_PKEY_new_raw_private_key_ex(NULL, "ED448", NULL, k.seed + MLDSA_SEED,
                                             ED448_LEN);
        ok = ml && ed && sign_one(ml, m, s, MLDSA_SIG) &&
             sign_one(ed, m, s + MLDSA_SIG, ED448_SIG);
        if (!ok)
        {
            openssl_failed(err, RS_SIGN_ALG " signature");
        }
    }
    /* Checked as it will be read, against the public half. */
    if (ok && !verify(&k, m, s))
    {
        rs_buf_addf(err, "%s: the signature it made does not verify", keyfile);
        ok = false;
    }
    if (ok)
    {
        struct rs_buf b64;

        rs_buf_init(&b64);
        rs_base64_encode(&b64, s, SIG_LEN);
        rs_buf_reset(sig);
        rs_buf_addf(sig, "%salg %s\nkey %s\ntime %llu\nsig %.*s\n", sig_first, RS_SIGN_ALG,
                    k.id, (unsigned long long)when, (int)b64.len, b64.data);
        rs_buf_free(&b64);
        signer_of(&k, when, signer);
    }
    EVP_PKEY_free(ml);
    EVP_PKEY_free(ed);
    free(s);
    key_wipe(&k);
    return ok;
}

bool rs_sign_detect(const void *sig, size_t len)
{
    return len >= sizeof(sig_first) - 1 && memcmp(sig, sig_first, sizeof(sig_first) - 1) == 0;
}

/* A signature's text, made a string: NULL if it is not one of ours. */
static char *sig_text(const void *sig, size_t len)
{
    if (!rs_sign_detect(sig, len) || len > SIG_TEXT_MAX || memchr(sig, '\0', len))
    {
        return NULL;
    }
    return rs_xstrndup(sig, len);
}

static bool id_ok(const char *id)
{
    size_t i;

    for (i = 0; i < 16; i++)
    {
        if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'A' && id[i] <= 'F')))
        {
            return false;
        }
    }
    return id[16] == '\0';
}

bool rs_sign_issuer(const void *sig, size_t len, char *id)
{
    char *text = sig_text(sig, len);
    char *key = text ? field(text, "key") : NULL;
    bool  ok = key && id_ok(key);

    if (ok)
    {
        memcpy(id, key, 17);
    }
    free(key);
    free(text);
    return ok;
}

/* The parts of one of our signatures: false if it is not well formed. */
static bool sig_parse(const void *sig, size_t len, char *id, uint64_t *when, unsigned char *s)
{
    char         *text = sig_text(sig, len);
    char         *alg = text ? field(text, "alg") : NULL;
    char         *key = text ? field(text, "key") : NULL;
    char         *at = text ? field(text, "time") : NULL;
    char         *b64 = text ? field(text, "sig") : NULL;
    char         *end = NULL;
    struct rs_buf raw;
    bool          ok;

    rs_buf_init(&raw);
    ok = alg && strcmp(alg, RS_SIGN_ALG) == 0 && key && id_ok(key) && at && at[0] >= '0' &&
         at[0] <= '9' && b64;
    if (ok)
    {
        errno = 0;
        *when = (uint64_t)strtoull(at, &end, 10);
        ok = errno == 0 && end && *end == '\0' &&
             rs_base64_decode(b64, strlen(b64), &raw) && raw.len == SIG_LEN;
    }
    if (ok)
    {
        memcpy(id, key, 17);
        memcpy(s, raw.data, SIG_LEN);
    }
    rs_buf_free(&raw);
    free(alg);
    free(key);
    free(at);
    free(b64);
    free(text);
    return ok;
}

bool rs_sign_check(const char *const *keys, size_t n, const void *data, size_t len,
                   const void *sig, size_t siglen, struct rs_pgp_signer *signer,
                   struct rs_buf *why)
{
    unsigned char *s = rs_xmalloc(SIG_LEN);
    unsigned char  digest[DIGEST_LEN];
    unsigned int   dl = 0;
    char           id[17];
    uint64_t       when = 0;
    bool           found = false;
    bool           ok = false;
    size_t         i;

    memset(signer, 0, sizeof(*signer));
    if (!sig_parse(sig, siglen, id, &when, s))
    {
        rs_buf_addstr(why, "a bad signature (not one restate can read)");
        free(s);
        return false;
    }
    if (EVP_Digest(data ? data : "", len, digest, &dl, EVP_sha512(), NULL) != 1 ||
        dl != DIGEST_LEN)
    {
        openssl_failed(why, "SHA-512");
        free(s);
        return false;
    }
    for (i = 0; i < n && !ok; i++)
    {
        struct key    k;
        struct rs_buf ignore;

        if (rs_sign_file_kind(keys[i]) == RS_SIGN_NOT_OURS)
        {
            continue;
        }
        rs_buf_init(&ignore);
        if (key_read(keys[i], &k, &ignore) && strcmp(k.id, id) == 0)
        {
            unsigned char m[MESSAGE_LEN];

            found = true;
            message(m, k.fpr, when, digest);
            ok = verify(&k, m, s);
            if (ok)
            {
                signer_of(&k, when, signer);
            }
        }
        rs_buf_free(&ignore);
        key_wipe(&k);
    }
    if (!ok)
    {
        if (found)
        {
            rs_buf_addstr(why, "a bad signature");
        } else
        {
            rs_buf_addf(why, "signed by a key that is not given (" RS_SIGN_ALG " ID %s)", id);
        }
    }
    free(s);
    return ok;
}

bool rs_sign_with(const char *keyfile, const char *datafile, struct rs_buf *sig,
                  struct rs_pgp_signer *signer, struct rs_buf *err)
{
    if (rs_sign_file_kind(keyfile) != RS_SIGN_NOT_OURS)
    {
        return rs_sign_make(keyfile, datafile, sig, signer, err);
    }
    return rs_pgp_sign(keyfile, datafile, sig, signer, err);
}

/* rs_signing_open's: the key, of either kind, and a directory of its own for
 * the bytes signed and checked, which gpg reads from files. */
struct rs_signing {
    const char            *keyfile;
    bool                   post_quantum;
    char                   id[17];      /* a post-quantum key's */
    struct rs_pgp_signing *pgp;         /* an OpenPGP key's */
    char                  *dir;
    unsigned               seq;
};

struct rs_signing *rs_signing_open(const char *keyfile, struct rs_buf *err)
{
    struct rs_signing *s = rs_xcalloc(1, sizeof(*s));

    s->keyfile = keyfile;
    s->post_quantum = rs_sign_file_kind(keyfile) != RS_SIGN_NOT_OURS;
    s->dir = rs_pgp_home(err);
    if (s->dir && !s->post_quantum)
    {
        s->pgp = rs_pgp_signing_open(keyfile, err);
    }
    if (!s->dir || (s->post_quantum ? !rs_sign_key_id(keyfile, s->id, err) : s->pgp == NULL))
    {
        rs_signing_close(s);
        return NULL;
    }
    return s;
}

void rs_signing_close(struct rs_signing *s)
{
    if (s)
    {
        rs_pgp_signing_close(s->pgp);
        if (s->dir)
        {
            rs_pgp_home_remove(s->dir);
        }
        free(s);
    }
}

bool rs_signing_post_quantum(const struct rs_signing *s)
{
    return s->post_quantum;
}

const char *rs_signing_file(const struct rs_signing *s)
{
    return s->keyfile;
}

/* `len` bytes into a new file of s->dir, its name returned; NULL, with why. */
static char *signing_put(struct rs_signing *s, const char *what, const void *data, size_t len,
                         struct rs_buf *err)
{
    char *path = rs_xasprintf("%s/%s%u", s->dir, what, s->seq++);
    int   fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool  ok = fd >= 0 && rs_write_all(fd, data ? data : "", len);

    if (fd >= 0 && close(fd) != 0)
    {
        ok = false;
    }
    if (!ok)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        (void)unlink(path);
        free(path);
        return NULL;
    }
    return path;
}

bool rs_signing_sign(struct rs_signing *s, const void *data, size_t len, struct rs_buf *sig,
                     struct rs_pgp_signer *signer, struct rs_buf *err)
{
    char *file = signing_put(s, "data", data, len, err);
    bool  ok;

    memset(signer, 0, sizeof(*signer));
    rs_buf_reset(sig);
    if (!file)
    {
        return false;
    }
    ok = s->post_quantum ? rs_sign_make(s->keyfile, file, sig, signer, err)
                         : rs_pgp_signing_sign(s->pgp, file, sig, signer, err);
    (void)unlink(file);
    free(file);
    return ok;
}

enum rs_pgp_checked rs_signing_check(struct rs_signing *s, const void *data, size_t len,
                                     const void *sig, size_t siglen, struct rs_buf *why)
{
    enum rs_pgp_checked verdict = RS_PGP_CHECKED_OTHER;

    if (s->post_quantum)
    {
        struct rs_pgp_signer signer;
        char                 id[17];
        const char          *keys[] = { s->keyfile };

        if (!rs_sign_detect(sig, siglen))
        {
            rs_buf_addstr(why, "not a post-quantum signature");
        } else if (rs_sign_check(keys, 1, data, len, sig, siglen, &signer, why))
        {
            verdict = RS_PGP_CHECKED_GOOD;
        } else if (rs_sign_issuer(sig, siglen, id) && strcmp(id, s->id) == 0)
        {
            verdict = RS_PGP_CHECKED_BAD;
        }
    } else if (rs_sign_detect(sig, siglen))
    {
        rs_buf_addstr(why, "not an OpenPGP signature");
    } else
    {
        char *file = signing_put(s, "data", data, len, why);
        char *sigfile = file ? signing_put(s, "sig", sig, siglen, why) : NULL;

        if (sigfile)
        {
            verdict = rs_pgp_signing_check(s->pgp, file, sigfile, why);
            (void)unlink(sigfile);
        }
        if (file)
        {
            (void)unlink(file);
        }
        free(file);
        free(sigfile);
    }
    return verdict;
}
