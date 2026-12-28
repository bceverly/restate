/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "seal.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef _WIN32
#include <sys/wait.h>
#endif

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "json.h"

/* ------------------------------------------------------------------------- */
/* The format                                                                */
/* ------------------------------------------------------------------------- */

static const unsigned char magic[8] = { 'r', 's', '-', 's', 'e', 'a', 'l', 0 };

#define VERSION      1
#define SALT_LEN     16
#define FPR_LEN      32               /* SHA-256 of the public key */
#define MLKEM_PUB    1568
#define MLKEM_CT     1568
#define MLKEM_SS     32
#define MLKEM_SEED   64
#define X448_LEN     56
#define PUB_LEN      (MLKEM_PUB + X448_LEN)
#define SEED_LEN     (MLKEM_SEED + X448_LEN)
#define SLOT_PLAIN   48               /* a length byte, then up to 47 bytes */
#define TAG_LEN      16
#define SLOT_LEN     (SLOT_PLAIN + TAG_LEN)
#define STANZA_LEN   (FPR_LEN + MLKEM_CT + X448_LEN + SLOT_LEN)
#define FIXED_LEN    (sizeof(magic) + 3 + SALT_LEN)
#define MAC_LEN      48               /* HMAC-SHA-384 */
#define FILE_KEY     32
#define SEGMENT      65536
#define NONCE_LEN    12

static const char info_kek[] = "restate-seal 1 kek";
static const char info_mac[] = "restate-seal 1 header";
static const char info_data[] = "restate-seal 1 payload";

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

static char sha384_name[] = "SHA384";

size_t rs_seal_header_size(size_t n)
{
    return FIXED_LEN + n * STANZA_LEN + MAC_LEN;
}

bool rs_seal_detect(const unsigned char *head, size_t len)
{
    return len >= sizeof(magic) + 1 && memcmp(head, magic, sizeof(magic)) == 0 &&
           head[sizeof(magic)] == VERSION;
}

bool rs_seal_same_salt(const unsigned char *a, size_t alen, const unsigned char *b, size_t blen)
{
    return alen >= FIXED_LEN && blen >= FIXED_LEN && rs_seal_detect(a, alen) &&
           rs_seal_detect(b, blen) &&
           memcmp(a + sizeof(magic) + 3, b + sizeof(magic) + 3, SALT_LEN) == 0;
}

static void hex_id(const unsigned char *fpr, char *id)
{
    static const char digits[] = "0123456789ABCDEF";
    size_t            i;

    for (i = 0; i < 8; i++)
    {
        id[2 * i] = digits[fpr[i] >> 4];
        id[2 * i + 1] = digits[fpr[i] & 15];
    }
    id[16] = '\0';
}

size_t rs_seal_recipients(const unsigned char *data, size_t len, char ids[][17], size_t max,
                          enum rs_seal_kind *kind)
{
    size_t n;
    size_t i;

    if (len < FIXED_LEN || !rs_seal_detect(data, len))
    {
        return 0;
    }
    n = data[sizeof(magic) + 2];
    if (kind)
    {
        *kind = (enum rs_seal_kind)data[sizeof(magic) + 1];
    }
    if (n == 0 || n > RS_SEAL_MAX_RECIPIENTS || len < rs_seal_header_size(n))
    {
        return 0;
    }
    for (i = 0; i < n && i < max; i++)
    {
        hex_id(data + FIXED_LEN + i * STANZA_LEN, ids[i]);
    }
    return i;
}

/* ------------------------------------------------------------------------- */
/* Keys                                                                      */
/* ------------------------------------------------------------------------- */

struct key {
    unsigned char pub[PUB_LEN];
    unsigned char fpr[FPR_LEN];
    unsigned char seed[SEED_LEN];
    bool          secret;
    char          id[17];
};

static void key_wipe(struct key *k)
{
    OPENSSL_cleanse(k, sizeof(*k));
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

static bool sha256(const void *data, size_t len, unsigned char *out)
{
    unsigned int n = 0;

    return EVP_Digest(data, len, out, &n, EVP_sha256(), NULL) == 1 && n == 32;
}

static EVP_PKEY *mlkem_from_seed(const unsigned char *seed)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    OSSL_PARAM    p[2];
    EVP_PKEY     *k = NULL;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, unconst(seed),
                                             MLKEM_SEED);
    p[1] = OSSL_PARAM_construct_end();
    if (!c || EVP_PKEY_keygen_init(c) <= 0 || EVP_PKEY_CTX_set_params(c, p) <= 0 ||
        EVP_PKEY_generate(c, &k) <= 0)
    {
        k = NULL;
    }
    EVP_PKEY_CTX_free(c);
    return k;
}

static EVP_PKEY *mlkem_from_public(const unsigned char *pub)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    OSSL_PARAM    p[2];
    EVP_PKEY     *k = NULL;

    p[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, unconst(pub), MLKEM_PUB);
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
    EVP_PKEY *m = mlkem_from_seed(k->seed);
    EVP_PKEY *x = EVP_PKEY_new_raw_private_key_ex(NULL, "X448", NULL, k->seed + MLKEM_SEED,
                                                  X448_LEN);
    size_t    ml = 0;
    size_t    xl = X448_LEN;
    bool      ok = m && x &&
                   EVP_PKEY_get_octet_string_param(m, OSSL_PKEY_PARAM_PUB_KEY, k->pub, MLKEM_PUB,
                                                   &ml) == 1 &&
                   ml == MLKEM_PUB &&
                   EVP_PKEY_get_raw_public_key(x, k->pub + MLKEM_PUB, &xl) == 1 &&
                   xl == X448_LEN && sha256(k->pub, PUB_LEN, k->fpr);

    if (!ok)
    {
        openssl_failed(err, RS_SEAL_KEM " key");
    } else
    {
        hex_id(k->fpr, k->id);
        k->secret = true;
    }
    EVP_PKEY_free(m);
    EVP_PKEY_free(x);
    return ok;
}

#define KEY_FILE_MAX 8192

/* The value of `field` in a key file's text, NULL if it has none. */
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
        rs_buf_free(out);
        return false;
    }
    return true;
}

static const char public_first[] = "restate-public-key 1\n";
static const char secret_first[] = "restate-secret-key 1\n";

enum rs_seal_file rs_seal_file_kind(const char *path)
{
    int     fd = open(path, O_RDONLY | O_CLOEXEC);
    char    head[sizeof(secret_first)];
    ssize_t got;

    if (fd < 0)
    {
        return RS_SEAL_NOT_OURS;
    }
    got = read(fd, head, sizeof(head) - 1);
    (void)close(fd);
    if (got != (ssize_t)sizeof(head) - 1)
    {
        return RS_SEAL_NOT_OURS;
    }
    head[got] = '\0';
    if (strcmp(head, public_first) == 0)
    {
        return RS_SEAL_PUBLIC;
    }
    return strcmp(head, secret_first) == 0 ? RS_SEAL_SECRET : RS_SEAL_NOT_OURS;
}

/* A key file read into `k`: its public half always, its seed if it is a
 * secret key -- the public half then made from the seed, and its id checked
 * against what the file says. */
static bool key_read(const char *path, struct key *k, struct rs_buf *err)
{
    struct rs_buf text;
    struct rs_buf raw;
    char         *kem = NULL;
    char         *id = NULL;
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
        rs_buf_addf(err, "%s: not a key restate keygen made", path);
    }
    if (ok)
    {
        kem = field(text.data, "kem");
        id = field(text.data, "id");
        data = field(text.data, secret ? "seed" : "key");
        ok = kem && strcmp(kem, RS_SEAL_KEM) == 0;
        if (!ok)
        {
            rs_buf_addf(err, "%s: a key for %s, not %s", path, kem ? kem : "nothing",
                        RS_SEAL_KEM);
        }
    }
    rs_buf_init(&raw);
    if (ok)
    {
        ok = data && rs_base64_decode(data, strlen(data), &raw) &&
             raw.len == (secret ? SEED_LEN : PUB_LEN);
        if (!ok)
        {
            rs_buf_addf(err, "%s: its %s is not a %s key", path, secret ? "seed" : "key",
                        RS_SEAL_KEM);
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
        hex_id(k->fpr, k->id);
    }
    if (ok && (!id || strcmp(id, k->id) != 0))
    {
        rs_buf_addf(err, "%s: its id %s is not its key's, %s", path, id ? id : "(none)", k->id);
        ok = false;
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
    free(kem);
    free(id);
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

bool rs_seal_key_id(const char *path, char *id, struct rs_buf *err)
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

bool rs_seal_keygen(const char *base, char *id, struct rs_buf *err)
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
        rs_base64_encode(&b64, k.pub, PUB_LEN);
        pub_text = rs_xasprintf("%skem %s\nid %s\nkey %.*s\n", public_first, RS_SEAL_KEM, k.id,
                                (int)b64.len, b64.data);
        rs_buf_reset(&b64);
        rs_base64_encode(&b64, k.seed, SEED_LEN);
        sec_text = rs_xasprintf("%skem %s\nid %s\nseed %.*s\n", secret_first, RS_SEAL_KEM, k.id,
                                (int)b64.len, b64.data);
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

/* The secret keys held for the run (--decrypt-with). */
static struct key *secrets;
static size_t      nsecrets;

void rs_seal_forget_secret_keys(void)
{
    size_t i;

    for (i = 0; i < nsecrets; i++)
    {
        key_wipe(&secrets[i]);
    }
    free(secrets);
    secrets = NULL;
    nsecrets = 0;
}

size_t rs_seal_secret_keys(void)
{
    return nsecrets;
}

bool rs_seal_use_secret_keys(const char *const *paths, size_t n, struct rs_buf *err)
{
    size_t i;

    rs_seal_forget_secret_keys();
    secrets = n > 0 ? rs_xcalloc(n, sizeof(*secrets)) : NULL;
    for (i = 0; i < n; i++)
    {
        if (!key_read(paths[i], &secrets[nsecrets], err))
        {
            rs_seal_forget_secret_keys();
            return false;
        }
        if (!secrets[nsecrets].secret)
        {
            rs_buf_addf(err, "%s: a public key; the secret key, the .sec file, is needed",
                        paths[i]);
            rs_seal_forget_secret_keys();
            return false;
        }
        nsecrets++;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* The primitives                                                            */
/* ------------------------------------------------------------------------- */

static bool hkdf(const unsigned char *ikm, size_t ikmlen, const unsigned char *salt,
                 size_t saltlen, const unsigned char *info, size_t infolen, unsigned char *out,
                 size_t outlen)
{
    EVP_KDF     *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *c = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    OSSL_PARAM   p[5];
    bool         ok;

    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, sha384_name, 0);
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, unconst(ikm), ikmlen);
    p[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, unconst(salt), saltlen);
    p[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, unconst(info), infolen);
    p[4] = OSSL_PARAM_construct_end();
    ok = c && EVP_KDF_derive(c, out, outlen, p) == 1;
    EVP_KDF_CTX_free(c);
    EVP_KDF_free(kdf);
    return ok;
}

/* AES-256-GCM, one way or the other: `len` bytes of `in` into `out` (the
 * same length), the tag after them when sealing, checked when opening. */
static bool gcm(bool seal, const unsigned char *key, const unsigned char *nonce,
                const unsigned char *aad, size_t aadlen, const unsigned char *in, size_t len,
                unsigned char *out, unsigned char *tag)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int             n = 0;
    int             fin = 0;
    bool            ok = c && EVP_CipherInit_ex2(c, EVP_aes_256_gcm(), key, nonce, seal ? 1 : 0,
                                                 NULL) == 1;

    if (ok && aadlen > 0)
    {
        ok = EVP_CipherUpdate(c, NULL, &n, aad, (int)aadlen) == 1;
    }
    if (ok && len > 0)
    {
        ok = EVP_CipherUpdate(c, out, &n, in, (int)len) == 1;
    }
    if (ok && !seal)
    {
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) == 1;
    }
    ok = ok && EVP_CipherFinal_ex(c, out + n, &fin) == 1;
    if (ok && seal)
    {
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) == 1;
    }
    EVP_CIPHER_CTX_free(c);
    return ok;
}

static bool hmac384(const unsigned char *key, const unsigned char *data, size_t len,
                    unsigned char *out)
{
    EVP_MAC     *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *c = mac ? EVP_MAC_CTX_new(mac) : NULL;
    OSSL_PARAM   p[2];
    size_t       n = 0;
    bool         ok;

    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, sha384_name, 0);
    p[1] = OSSL_PARAM_construct_end();
    ok = c && EVP_MAC_init(c, key, MAC_LEN, p) == 1 && EVP_MAC_update(c, data, len) == 1 &&
         EVP_MAC_final(c, out, &n, MAC_LEN) == 1 && n == MAC_LEN;
    EVP_MAC_CTX_free(c);
    EVP_MAC_free(mac);
    return ok;
}

/* X448 between `priv` (a key) and the raw public `pub`, into `out`. */
static bool x448(EVP_PKEY *priv, const unsigned char *pub, unsigned char *out)
{
    EVP_PKEY     *peer = EVP_PKEY_new_raw_public_key_ex(NULL, "X448", NULL, pub, X448_LEN);
    EVP_PKEY_CTX *c = peer ? EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL) : NULL;
    size_t        n = X448_LEN;
    bool          ok = c && EVP_PKEY_derive_init(c) == 1 &&
                       EVP_PKEY_derive_set_peer(c, peer) == 1 &&
                       EVP_PKEY_derive(c, out, &n) == 1 && n == X448_LEN;

    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(peer);
    return ok;
}

/* The key that wraps a file's for one recipient: HKDF-SHA-384 over both
 * shared secrets, salted with the file's salt, its info everything public
 * about the exchange -- the recipient's id and key, the ML-KEM ciphertext,
 * the X448 key made for it. */
static bool kek(const unsigned char *mlkem_ss, const unsigned char *x448_ss,
                const unsigned char *salt, const unsigned char *stanza,
                const unsigned char *recipient_pub, unsigned char *out)
{
    unsigned char ikm[MLKEM_SS + X448_LEN];
    unsigned char info[sizeof(info_kek) - 1 + FPR_LEN + MLKEM_CT + X448_LEN + PUB_LEN];
    size_t        at = 0;
    bool          ok;

    memcpy(ikm, mlkem_ss, MLKEM_SS);
    memcpy(ikm + MLKEM_SS, x448_ss, X448_LEN);
    memcpy(info + at, info_kek, sizeof(info_kek) - 1);
    at += sizeof(info_kek) - 1;
    memcpy(info + at, stanza, FPR_LEN + MLKEM_CT + X448_LEN);
    at += FPR_LEN + MLKEM_CT + X448_LEN;
    memcpy(info + at, recipient_pub, PUB_LEN);
    at += PUB_LEN;
    ok = hkdf(ikm, sizeof(ikm), salt, SALT_LEN, info, at, out, 32);
    OPENSSL_cleanse(ikm, sizeof(ikm));
    return ok;
}

/* One recipient's stanza, `st` (STANZA_LEN bytes), wrapping `secret` (`len`
 * bytes, at most SLOT_PLAIN - 1) for the public key `k`. */
static bool stanza_make(const struct key *k, const unsigned char *fixed,
                        const unsigned char *secret, size_t len, unsigned char *st,
                        struct rs_buf *err)
{
    EVP_PKEY      *m = mlkem_from_public(k->pub);
    EVP_PKEY_CTX  *e = m ? EVP_PKEY_CTX_new_from_pkey(NULL, m, NULL) : NULL;
    EVP_PKEY      *eph = EVP_PKEY_Q_keygen(NULL, NULL, "X448");
    unsigned char  mss[MLKEM_SS];
    unsigned char  xss[X448_LEN];
    unsigned char  wrap[32];
    unsigned char  slot[SLOT_PLAIN];
    unsigned char  nonce[NONCE_LEN];
    size_t         ctlen = MLKEM_CT;
    size_t         sslen = MLKEM_SS;
    size_t         xl = X448_LEN;
    unsigned char *ct = st + FPR_LEN;
    unsigned char *xpub = ct + MLKEM_CT;
    unsigned char *wrapped = xpub + X448_LEN;
    bool           ok;

    memcpy(st, k->fpr, FPR_LEN);
    memset(nonce, 0, sizeof(nonce));
    memset(slot, 0, sizeof(slot));
    slot[0] = (unsigned char)len;
    memcpy(slot + 1, secret, len);
    ok = e && eph && EVP_PKEY_encapsulate_init(e, NULL) == 1 &&
         EVP_PKEY_encapsulate(e, ct, &ctlen, mss, &sslen) == 1 && ctlen == MLKEM_CT &&
         sslen == MLKEM_SS && EVP_PKEY_get_raw_public_key(eph, xpub, &xl) == 1 &&
         xl == X448_LEN && x448(eph, k->pub + MLKEM_PUB, xss) &&
         kek(mss, xss, fixed + sizeof(magic) + 3, st, k->pub, wrap) &&
         gcm(true, wrap, nonce, fixed, FIXED_LEN, slot, SLOT_PLAIN, wrapped,
             wrapped + SLOT_PLAIN);
    if (!ok)
    {
        openssl_failed(err, "sealing to key " RS_SEAL_KEM);
    }
    OPENSSL_cleanse(mss, sizeof(mss));
    OPENSSL_cleanse(xss, sizeof(xss));
    OPENSSL_cleanse(wrap, sizeof(wrap));
    OPENSSL_cleanse(slot, sizeof(slot));
    EVP_PKEY_free(eph);
    EVP_PKEY_CTX_free(e);
    EVP_PKEY_free(m);
    return ok;
}

/* The secret a stanza wraps, if `k` (a secret key) is the one it is for:
 * 1, with it in `secret` and its length in *len; 0 if it is not this key's;
 * -1 if it is and it does not open -- a file damaged, or made to look so. */
static int stanza_open(const struct key *k, const unsigned char *fixed, const unsigned char *st,
                       unsigned char *secret, size_t *len)
{
    EVP_PKEY            *m;
    EVP_PKEY            *x;
    EVP_PKEY_CTX        *d;
    unsigned char        mss[MLKEM_SS];
    unsigned char        xss[X448_LEN];
    unsigned char        wrap[32];
    unsigned char        slot[SLOT_PLAIN];
    unsigned char        nonce[NONCE_LEN];
    unsigned char        tag[TAG_LEN];
    size_t               sslen = MLKEM_SS;
    const unsigned char *ct = st + FPR_LEN;
    const unsigned char *xpub = ct + MLKEM_CT;
    const unsigned char *wrapped = xpub + X448_LEN;
    bool                 ok;

    if (CRYPTO_memcmp(st, k->fpr, FPR_LEN) != 0)
    {
        return 0;
    }
    m = mlkem_from_seed(k->seed);
    x = EVP_PKEY_new_raw_private_key_ex(NULL, "X448", NULL, k->seed + MLKEM_SEED, X448_LEN);
    d = m ? EVP_PKEY_CTX_new_from_pkey(NULL, m, NULL) : NULL;
    memset(nonce, 0, sizeof(nonce));
    memcpy(tag, wrapped + SLOT_PLAIN, TAG_LEN);
    ok = d && x && EVP_PKEY_decapsulate_init(d, NULL) == 1 &&
         EVP_PKEY_decapsulate(d, mss, &sslen, ct, MLKEM_CT) == 1 && sslen == MLKEM_SS &&
         x448(x, xpub, xss) && kek(mss, xss, fixed + sizeof(magic) + 3, st, k->pub, wrap) &&
         gcm(false, wrap, nonce, fixed, FIXED_LEN, wrapped, SLOT_PLAIN, slot, tag) &&
         slot[0] > 0 && slot[0] < SLOT_PLAIN;
    if (ok)
    {
        *len = slot[0];
        memcpy(secret, slot + 1, *len);
    }
    ERR_clear_error();
    OPENSSL_cleanse(mss, sizeof(mss));
    OPENSSL_cleanse(xss, sizeof(xss));
    OPENSSL_cleanse(wrap, sizeof(wrap));
    OPENSSL_cleanse(slot, sizeof(slot));
    EVP_PKEY_CTX_free(d);
    EVP_PKEY_free(m);
    EVP_PKEY_free(x);
    return ok ? 1 : -1;
}

/* The keys a file's secret gives: the header's MAC key, and the data's. */
static bool file_keys(const unsigned char *secret, size_t len, const unsigned char *salt,
                      unsigned char *mac_key, unsigned char *data_key)
{
    return hkdf(secret, len, salt, SALT_LEN, (const unsigned char *)info_mac,
                sizeof(info_mac) - 1, mac_key, MAC_LEN) &&
           hkdf(secret, len, salt, SALT_LEN, (const unsigned char *)info_data,
                sizeof(info_data) - 1, data_key, 32);
}

static void segment_nonce(uint64_t counter, bool last, unsigned char *nonce)
{
    int i;

    memset(nonce, 0, NONCE_LEN);
    for (i = 0; i < 8; i++)
    {
        nonce[10 - i] = (unsigned char)(counter >> (8 * i));
    }
    nonce[11] = last ? 1 : 0;
}

/* Up to `want` bytes from `fd`, as many as there are before its end. */
static ssize_t read_full(int fd, unsigned char *buf, size_t want)
{
    size_t got = 0;

    while (got < want)
    {
        ssize_t n = read(fd, buf + got, want - got);

        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        if (n < 0)
        {
            return -1;
        }
        if (n == 0)
        {
            break;
        }
        got += (size_t)n;
    }
    return (ssize_t)got;
}

/* ------------------------------------------------------------------------- */
/* Sealing and opening                                                       */
/* ------------------------------------------------------------------------- */

/*
 * A header of `kind` sealing `secret` (`len` bytes) to the public keys in the
 * files `pubs`, written to `out`; the data key it gives into `data_key`.
 * False, with why; the keys read are wiped either way.
 */
static bool header_make(const char *const *pubs, size_t n, enum rs_seal_kind kind,
                        const unsigned char *secret, size_t len, const unsigned char *salt,
                        unsigned char *header, unsigned char *data_key, struct rs_buf *err);

static bool header_write(const char *const *pubs, size_t n, enum rs_seal_kind kind,
                         const unsigned char *secret, size_t len, int out,
                         unsigned char *data_key, struct rs_buf *err)
{
    size_t         hlen = rs_seal_header_size(n);
    unsigned char *header;
    bool           ok;

    if (n == 0 || n > RS_SEAL_MAX_RECIPIENTS)
    {
        rs_buf_addf(err, "a file is sealed to 1 to %d keys, not %zu", RS_SEAL_MAX_RECIPIENTS, n);
        return false;
    }
    header = rs_xcalloc(1, hlen);
    ok = header_make(pubs, n, kind, secret, len, NULL, header, data_key, err);
    if (ok && !rs_write_all(out, header, hlen))
    {
        rs_buf_addf(err, "writing: %s", strerror(errno));
        ok = false;
    }
    free(header);
    return ok;
}

/*
 * The header itself, into `header` (rs_seal_header_size(n) bytes): with
 * `salt`, that one -- a header made again for a file sealed already, whose
 * data its salt and secret are the keys of -- or else a random one.
 */
static bool header_make(const char *const *pubs, size_t n, enum rs_seal_kind kind,
                        const unsigned char *secret, size_t len, const unsigned char *salt,
                        unsigned char *header, unsigned char *data_key, struct rs_buf *err)
{
    struct key    *keys;
    size_t         hlen = rs_seal_header_size(n);
    unsigned char  mac_key[MAC_LEN];
    size_t         i;
    bool           ok = true;

    keys = rs_xcalloc(n, sizeof(*keys));
    for (i = 0; ok && i < n; i++)
    {
        ok = key_read(pubs[i], &keys[i], err);
    }
    memcpy(header, magic, sizeof(magic));
    header[sizeof(magic)] = VERSION;
    header[sizeof(magic) + 1] = (unsigned char)kind;
    header[sizeof(magic) + 2] = (unsigned char)n;
    if (salt)
    {
        memcpy(header + sizeof(magic) + 3, salt, SALT_LEN);
    } else if (ok && RAND_bytes(header + sizeof(magic) + 3, SALT_LEN) != 1)
    {
        openssl_failed(err, "the random source");
        ok = false;
    }
    for (i = 0; ok && i < n; i++)
    {
        ok = stanza_make(&keys[i], header, secret, len, header + FIXED_LEN + i * STANZA_LEN, err);
    }
    ok = ok && file_keys(secret, len, header + sizeof(magic) + 3, mac_key, data_key) &&
         hmac384(mac_key, header, hlen - MAC_LEN, header + hlen - MAC_LEN);
    OPENSSL_cleanse(mac_key, sizeof(mac_key));
    for (i = 0; i < n; i++)
    {
        key_wipe(&keys[i]);
    }
    free(keys);
    return ok;
}

int rs_seal_kind_of(const unsigned char *head, size_t len)
{
    if (len < sizeof(magic) + 2 || !rs_seal_detect(head, len))
    {
        return 0;
    }
    return head[sizeof(magic) + 1];
}

bool rs_seal_write_openpgp(const char *const *pubs, size_t n, const unsigned char *session,
                           size_t len, int out, struct rs_buf *err)
{
    unsigned char data_key[32];
    bool          ok;

    if (len < 2 || len >= SLOT_PLAIN)
    {
        rs_buf_addf(err, "an OpenPGP session key of %zu bytes, which is not one", len);
        return false;
    }
    ok = header_write(pubs, n, RS_SEAL_OPENPGP, session, len, out, data_key, err);
    OPENSSL_cleanse(data_key, sizeof(data_key));
    return ok;
}

bool rs_seal_write(const char *const *pubs, size_t n, int in, int out, struct rs_buf *err)
{
    unsigned char  secret[FILE_KEY];
    unsigned char  data_key[32];
    unsigned char  nonce[NONCE_LEN];
    unsigned char *buf = NULL;
    unsigned char *sealed = NULL;
    uint64_t       counter = 0;
    bool           ok = true;
    bool           last = false;

    if (RAND_bytes(secret, FILE_KEY) != 1)
    {
        openssl_failed(err, "the random source");
        return false;
    }
    ok = header_write(pubs, n, RS_SEAL_STREAM, secret, FILE_KEY, out, data_key, err);
    /* A segment held back until the next has begun: the last is marked so,
     * and only the end of the input says which one that is. */
    if (ok)
    {
        buf = rs_xmalloc(SEGMENT + 1);
        sealed = rs_xmalloc(SEGMENT + TAG_LEN);
    }
    size_t have = 0;

    while (ok && !last)
    {
        ssize_t got = read_full(in, buf + have, SEGMENT + 1 - have);
        size_t  len;

        if (got < 0)
        {
            rs_buf_addf(err, "reading: %s", strerror(errno));
            ok = false;
            break;
        }
        have += (size_t)got;
        last = have <= SEGMENT;
        len = last ? have : SEGMENT;
        segment_nonce(counter++, last, nonce);
        ok = gcm(true, data_key, nonce, NULL, 0, buf, len, sealed, sealed + len) &&
             rs_write_all(out, sealed, len + TAG_LEN);
        if (!ok)
        {
            rs_buf_addf(err, "writing: %s", strerror(errno));
        } else if (!last)
        {
            buf[0] = buf[SEGMENT];
            have = 1;
        }
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(data_key, sizeof(data_key));
    if (buf)
    {
        OPENSSL_cleanse(buf, SEGMENT + 1);
    }
    free(buf);
    free(sealed);
    return ok;
}

/* A sealed file's header, read and opened with a key held: its kind, and its
 * secret into `secret` (*len bytes). False, with why. */
/* The fixed part of a header, `fixed`, checked: its kind into *kind, and the
 * whole header's size into *hlen. False, with why. */
static bool header_fixed(const unsigned char *fixed, enum rs_seal_kind *kind, size_t *hlen,
                         struct rs_buf *err)
{
    size_t n = fixed[sizeof(magic) + 2];

    *kind = (enum rs_seal_kind)fixed[sizeof(magic) + 1];
    if (n == 0 || n > RS_SEAL_MAX_RECIPIENTS ||
        (*kind != RS_SEAL_STREAM && *kind != RS_SEAL_OPENPGP))
    {
        rs_buf_addstr(err, "a sealed file of a kind this restate does not read");
        return false;
    }
    *hlen = rs_seal_header_size(n);
    return true;
}

/* A whole header, `header` (`hlen` bytes, its fixed part checked), opened
 * with a key held: its secret into `secret` (*len bytes), and the keys it
 * gives. False, with why. */
static bool header_check(const unsigned char *header, size_t hlen, unsigned char *secret,
                         size_t *len, unsigned char *mac_key, unsigned char *data_key,
                         struct rs_buf *err)
{
    unsigned char mac[MAC_LEN];
    size_t        n = header[sizeof(magic) + 2];
    size_t        i;
    size_t        k;
    int           found = 0;
    bool          ok = false;

    for (i = 0; found == 0 && i < n; i++)
    {
        for (k = 0; found == 0 && k < nsecrets; k++)
        {
            found = stanza_open(&secrets[k], header, header + FIXED_LEN + i * STANZA_LEN, secret,
                                len);
        }
    }
    if (found == 0)
    {
        char   ids[RS_SEAL_MAX_RECIPIENTS][17];
        size_t m = rs_seal_recipients(header, hlen, ids, RS_SEAL_MAX_RECIPIENTS, NULL);

        rs_buf_addstr(err, "sealed to ");
        for (i = 0; i < m; i++)
        {
            rs_buf_addf(err, "%s%s", i > 0 ? ", " : "", ids[i]);
        }
        rs_buf_addf(err, ", and no secret key for %s was given (--decrypt-with)",
                    m == 1 ? "it" : "any of them");
    } else if (found < 0)
    {
        rs_buf_addstr(err, "its key for this secret key does not open: the file is damaged, or "
                      "was changed");
    } else
    {
        ok = true;
    }
    ok = ok && file_keys(secret, *len, header + sizeof(magic) + 3, mac_key, data_key) &&
         hmac384(mac_key, header, hlen - MAC_LEN, mac);
    if (ok && CRYPTO_memcmp(mac, header + hlen - MAC_LEN, MAC_LEN) != 0)
    {
        rs_buf_addstr(err, "its header does not match its key: the file was changed");
        ok = false;
    }
    return ok;
}

/* A sealed file's header, read and opened with a key held: its kind, and its
 * secret into `secret` (*len bytes). False, with why. */
static bool header_open(int in, unsigned char *secret, size_t *len, enum rs_seal_kind *kind,
                        unsigned char *mac_key, unsigned char *data_key, size_t *hlen_out,
                        struct rs_buf *err)
{
    unsigned char  fixed[FIXED_LEN];
    unsigned char *header;
    size_t         hlen = 0;
    bool           ok;

    if (read_full(in, fixed, FIXED_LEN) != (ssize_t)FIXED_LEN || !rs_seal_detect(fixed, FIXED_LEN))
    {
        rs_buf_addstr(err, "not a sealed file, or one cut short");
        return false;
    }
    if (!header_fixed(fixed, kind, &hlen, err))
    {
        return false;
    }
    header = rs_xmalloc(hlen);
    memcpy(header, fixed, FIXED_LEN);
    ok = read_full(in, header + FIXED_LEN, hlen - FIXED_LEN) == (ssize_t)(hlen - FIXED_LEN);
    if (!ok)
    {
        rs_buf_addstr(err, "a sealed file cut short in its header");
    }
    ok = ok && header_check(header, hlen, secret, len, mac_key, data_key, err);
    *hlen_out = hlen;
    free(header);
    return ok;
}

bool rs_seal_rewrap(const unsigned char *head, size_t len, const char *const *pubs, size_t n,
                    struct rs_buf *hdr, struct rs_buf *err)
{
    unsigned char     secret[SLOT_PLAIN];
    unsigned char     mac_key[MAC_LEN];
    unsigned char     data_key[32];
    unsigned char    *made;
    enum rs_seal_kind kind = RS_SEAL_STREAM;
    size_t            slen = 0;
    size_t            hlen = 0;
    size_t            mlen = rs_seal_header_size(n);
    bool              ok;

    if (n == 0 || n > RS_SEAL_MAX_RECIPIENTS)
    {
        rs_buf_addf(err, "a file is sealed to 1 to %d keys, not %zu", RS_SEAL_MAX_RECIPIENTS, n);
        return false;
    }
    if (len < FIXED_LEN || !rs_seal_detect(head, len))
    {
        rs_buf_addstr(err, "not a sealed file, or one cut short");
        return false;
    }
    if (!header_fixed(head, &kind, &hlen, err))
    {
        return false;
    }
    if (len < hlen)
    {
        rs_buf_addstr(err, "a sealed file cut short in its header");
        return false;
    }
    made = rs_xcalloc(1, mlen);
    /* The same secret and the same salt: the data's key, which they give, is
     * the one its data is sealed with. Only who it is sealed to changes. */
    ok = header_check(head, hlen, secret, &slen, mac_key, data_key, err) &&
         header_make(pubs, n, kind, secret, slen, head + sizeof(magic) + 3, made, data_key, err);
    if (ok)
    {
        rs_buf_add(hdr, made, mlen);
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(mac_key, sizeof(mac_key));
    OPENSSL_cleanse(data_key, sizeof(data_key));
    free(made);
    return ok;
}

bool rs_seal_open_openpgp(int in, unsigned char *session, size_t *len, off_t *offset,
                          struct rs_buf *err)
{
    unsigned char     secret[SLOT_PLAIN];
    unsigned char     mac_key[MAC_LEN];
    unsigned char     data_key[32];
    enum rs_seal_kind kind = RS_SEAL_STREAM;
    size_t            n = 0;
    size_t            hlen = 0;
    bool              ok = header_open(in, secret, &n, &kind, mac_key, data_key, &hlen, err);

    OPENSSL_cleanse(mac_key, sizeof(mac_key));
    OPENSSL_cleanse(data_key, sizeof(data_key));
    if (ok && (kind != RS_SEAL_OPENPGP || n < 2))
    {
        rs_buf_addstr(err, "not a rekeyed OpenPGP file");
        ok = false;
    }
    if (ok)
    {
        memcpy(session, secret, n);
        *len = n;
        *offset = (off_t)hlen;
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    return ok;
}

bool rs_seal_read(int in, int out, char **openpgp, off_t *offset, struct rs_buf *err)
{
    unsigned char      secret[SLOT_PLAIN];
    unsigned char      mac_key[MAC_LEN];
    unsigned char      data_key[32];
    unsigned char      nonce[NONCE_LEN];
    unsigned char     *buf;
    unsigned char     *plain;
    enum rs_seal_kind  kind = RS_SEAL_STREAM;
    size_t             len = 0;
    size_t             hlen = 0;
    size_t             have = 0;
    uint64_t           counter = 0;
    bool               last = false;
    bool               ok;

    if (openpgp)
    {
        *openpgp = NULL;
    }
    ok = header_open(in, secret, &len, &kind, mac_key, data_key, &hlen, err);
    if (ok && kind == RS_SEAL_OPENPGP)
    {
        /* The algorithm, then the key, as gpg takes it: "9:HEX". */
        if (openpgp && offset && len >= 2)
        {
            struct rs_buf b;
            size_t        i;

            rs_buf_init(&b);
            rs_buf_addf(&b, "%u:", (unsigned)secret[0]);
            for (i = 1; i < len; i++)
            {
                rs_buf_addf(&b, "%02X", (unsigned)secret[i]);
            }
            *openpgp = b.data;
            *offset = (off_t)hlen;
        } else
        {
            rs_buf_addstr(err, "a rekeyed OpenPGP file, read through gpg");
        }
        OPENSSL_cleanse(secret, sizeof(secret));
        OPENSSL_cleanse(mac_key, sizeof(mac_key));
        OPENSSL_cleanse(data_key, sizeof(data_key));
        return false;
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    if (!ok)
    {
        return false;
    }
    buf = rs_xmalloc(SEGMENT + TAG_LEN + 1);
    plain = rs_xmalloc(SEGMENT);
    while (ok && !last)
    {
        ssize_t got = read_full(in, buf + have, SEGMENT + TAG_LEN + 1 - have);
        size_t  seg;

        if (got < 0)
        {
            rs_buf_addf(err, "reading: %s", strerror(errno));
            ok = false;
            break;
        }
        have += (size_t)got;
        last = have <= SEGMENT + TAG_LEN;
        seg = last ? have : SEGMENT + TAG_LEN;
        if (seg < TAG_LEN || (last && seg == TAG_LEN && counter > 0))
        {
            rs_buf_addstr(err, "cut short: its last segment is missing");
            ok = false;
            break;
        }
        segment_nonce(counter++, last, nonce);
        if (!gcm(false, data_key, nonce, NULL, 0, buf, seg - TAG_LEN, plain,
                 buf + seg - TAG_LEN))
        {
            ERR_clear_error();
            rs_buf_addf(err, "segment %llu does not authenticate: the file was cut short or "
                        "changed", (unsigned long long)(counter - 1));
            ok = false;
            break;
        }
        if (!rs_write_all(out, plain, seg - TAG_LEN))
        {
            rs_buf_addf(err, "writing: %s", strerror(errno));
            ok = false;
        } else if (!last)
        {
            buf[0] = buf[SEGMENT + TAG_LEN];
            have = 1;
        }
    }
    OPENSSL_cleanse(mac_key, sizeof(mac_key));
    OPENSSL_cleanse(data_key, sizeof(data_key));
    OPENSSL_cleanse(plain, SEGMENT);
    free(buf);
    free(plain);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Behind a pipe                                                             */
/* ------------------------------------------------------------------------- */

/* What the sealing behind the pipe does, and how it ended. */
struct job {
    bool         seal;
    char       **pubs;   /* copies, for a thread's sake */
    size_t       n;
    int          in;
    int          out;
    bool         ok;
    char         why[512];
};

static void run_job(struct job *j)
{
    struct rs_buf err;

    rs_buf_init(&err);
    j->ok = j->seal ? rs_seal_write((const char *const *)j->pubs, j->n, j->in, j->out, &err)
                    : rs_seal_read(j->in, j->out, NULL, NULL, &err);
    (void)snprintf(j->why, sizeof(j->why), "%s", err.data ? err.data : "");
    rs_buf_free(&err);
}

static void job_free(struct job *j)
{
    size_t i;

    if (!j)
    {
        return;
    }
    for (i = 0; j->pubs && i < j->n; i++)
    {
        free(j->pubs[i]);
    }
    free(j->pubs);
    free(j);
}

#ifdef _WIN32
static void job_thread(void *arg)
{
    struct job *j = arg;

    run_job(j);
    /* Both its own: the other side sees the end. */
    (void)close(j->in);
    (void)close(j->out);
}
#else
/* What the child did, on its status pipe: "+" all well, or "-" and why. Said
 * there rather than in its exit status, which a tool watching the process
 * may make its own -- valgrind's, for one, counting the memory a forked
 * child was given as its leaks. */
static void job_child(struct job *j, int status_fd)
{
    long max = sysconf(_SC_OPEN_MAX);
    int  k;

    (void)signal(SIGPIPE, SIG_DFL);
    /* Nothing of its parent's but its own: held open here, another
     * pipeline's pipe would never see its end. */
    for (k = 3; k < (max > 0 && max < 65536 ? (int)max : 65536); k++)
    {
        if (k != j->in && k != j->out && k != status_fd)
        {
            (void)close(k);
        }
    }
    run_job(j);
    (void)rs_write_all(status_fd, j->ok ? "+" : "-", 1);
    if (!j->ok)
    {
        (void)rs_write_all(status_fd, j->why, strlen(j->why));
    }
    _exit(j->ok ? 0 : 1);
}
#endif

/* The pipe a filter's caller has its end of. */
static bool make_pipe(int p[2], struct rs_buf *err)
{
    if (pipe(p) != 0)
    {
        rs_buf_addf(err, "pipe: %s", strerror(errno));
        return false;
    }
    (void)fcntl(p[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(p[1], F_SETFD, FD_CLOEXEC);
    return true;
}

/* Where a child's reason is read from, kept with the job. */
struct running {
    struct job *job;
    int         status_fd;
};

static bool start(struct job *j, int ours, struct rs_seal *s, struct rs_buf *err)
{
    struct running *r = rs_xcalloc(1, sizeof(*r));

    r->job = j;
    r->status_fd = -1;
#ifdef _WIN32
    s->pid = rs_win_thread(job_thread, j);
    if (s->pid < 0)
    {
        rs_buf_addstr(err, "sealing: no thread could be started");
        free(r);
        return false;
    }
#else
    {
        int sp[2];

        if (!make_pipe(sp, err))
        {
            free(r);
            return false;
        }
        s->pid = fork();
        if (s->pid == 0)
        {
            (void)close(sp[0]);
            (void)close(ours);
            job_child(j, sp[1]);
        }
        (void)close(sp[1]);
        if (s->pid < 0)
        {
            rs_buf_addf(err, "sealing: fork: %s", strerror(errno));
            (void)close(sp[0]);
            free(r);
            return false;
        }
        r->status_fd = sp[0];
        /* The child's ends are its own now. */
        (void)close(j->in);
        (void)close(j->out);
    }
#endif
    s->fd = ours;
    s->job = r;
    return true;
}

bool rs_seal_encrypt(const char *const *pubs, size_t n, int out_fd, struct rs_seal *s,
                     struct rs_buf *err)
{
    struct job *j;
    int         p[2];
    size_t      i;

    memset(s, 0, sizeof(*s));
    s->fd = -1;
    if (n == 0 || n > RS_SEAL_MAX_RECIPIENTS)
    {
        rs_buf_addf(err, "a file is sealed to 1 to %d keys, not %zu", RS_SEAL_MAX_RECIPIENTS, n);
        return false;
    }
    if (!make_pipe(p, err))
    {
        return false;
    }
    j = rs_xcalloc(1, sizeof(*j));
    j->seal = true;
    j->n = n;
    j->pubs = rs_xcalloc(n, sizeof(*j->pubs));
    for (i = 0; i < n; i++)
    {
        j->pubs[i] = rs_xstrdup(pubs[i]);
    }
    j->in = p[0];
    j->out = dup(out_fd);
    if (j->out < 0 || !start(j, p[1], s, err))
    {
        if (j->out < 0)
        {
            rs_buf_addf(err, "sealing: %s", strerror(errno));
        } else
        {
            (void)close(j->out);
        }
        (void)close(p[0]);
        (void)close(p[1]);
        job_free(j);
        return false;
    }
    return true;
}

/* Whether one of the secret keys held is a recipient of the file `fd`,
 * whose header is read from its start: the question asked before anything
 * is started, so a reader without its key is told so, and nothing else. */
static bool key_held_for(int fd, struct rs_buf *err)
{
    unsigned char  fixed[FIXED_LEN];
    unsigned char *header;
    size_t         n;
    size_t         hlen;
    size_t         i;
    size_t         k;
    bool           found = false;

    if (pread(fd, fixed, FIXED_LEN, 0) != (ssize_t)FIXED_LEN || !rs_seal_detect(fixed, FIXED_LEN))
    {
        rs_buf_addstr(err, "not a sealed file");
        return false;
    }
    n = fixed[sizeof(magic) + 2];
    if (n == 0 || n > RS_SEAL_MAX_RECIPIENTS)
    {
        rs_buf_addstr(err, "a sealed file of a kind this restate does not read");
        return false;
    }
    hlen = rs_seal_header_size(n);
    header = rs_xmalloc(hlen);
    if (pread(fd, header, hlen, 0) != (ssize_t)hlen)
    {
        rs_buf_addstr(err, "a sealed file cut short in its header");
        free(header);
        return false;
    }
    for (i = 0; !found && i < n; i++)
    {
        for (k = 0; !found && k < nsecrets; k++)
        {
            found = memcmp(header + FIXED_LEN + i * STANZA_LEN, secrets[k].fpr, FPR_LEN) == 0;
        }
    }
    if (!found)
    {
        char   ids[RS_SEAL_MAX_RECIPIENTS][17];
        size_t m = rs_seal_recipients(header, hlen, ids, RS_SEAL_MAX_RECIPIENTS, NULL);

        rs_buf_addstr(err, "it is sealed to the post-quantum key");
        rs_buf_addstr(err, m == 1 ? " " : "s ");
        for (i = 0; i < m; i++)
        {
            rs_buf_addf(err, "%s%s", i > 0 ? ", " : "", ids[i]);
        }
        rs_buf_addstr(err, nsecrets == 0 ? ", and no secret key was given (--decrypt-with "
                                           "NAME.sec)"
                                         : ", and the secret keys given (--decrypt-with) are "
                                           "not it");
    }
    free(header);
    return found;
}

bool rs_seal_decrypt(int in_fd, struct rs_seal *s, struct rs_buf *err)
{
    struct job *j;
    int         p[2];

    memset(s, 0, sizeof(*s));
    s->fd = -1;
    if (!key_held_for(in_fd, err))
    {
        return false;
    }
    if (!make_pipe(p, err))
    {
        return false;
    }
    j = rs_xcalloc(1, sizeof(*j));
    j->in = dup(in_fd);
    j->out = p[1];
    if (j->in < 0 || lseek(j->in, 0, SEEK_SET) != 0 || !start(j, p[0], s, err))
    {
        if (j->in >= 0)
        {
            (void)close(j->in);
        }
        (void)close(p[0]);
        (void)close(p[1]);
        job_free(j);
        return false;
    }
    return true;
}

bool rs_seal_finish(struct rs_seal *s, bool abandon, struct rs_buf *err)
{
    struct running *r = s->job;
    bool            ok = false;
    int             status = 0;
    char            why[512];

    why[0] = '\0';
    /* Closing ours ends it: the end of what it seals, or, for a reader
     * stopped early, a pipe it can no longer write to. */
    if (s->fd >= 0)
    {
        (void)close(s->fd);
        s->fd = -1;
    }
    if (!r)
    {
        return abandon;
    }
#ifndef _WIN32
    if (abandon && s->pid > 0)
    {
        (void)kill(s->pid, SIGTERM);
    }
    if (r->status_fd >= 0)
    {
        ssize_t got = read_full(r->status_fd, (unsigned char *)why, sizeof(why) - 1);

        why[got > 0 ? got : 0] = '\0';
        (void)close(r->status_fd);
    }
#endif
    while (s->pid > 0 && waitpid(s->pid, &status, 0) < 0 && errno == EINTR)
    {
    }
#ifdef _WIN32
    (void)status;
    ok = r->job->ok;
    (void)snprintf(why, sizeof(why), "%s", r->job->why);
#else
    /* As it said, not as it exited; a child killed before it said either
     * failed. */
    (void)status;
    ok = why[0] == '+';
    if (why[0] == '-' || why[0] == '+')
    {
        memmove(why, why + 1, strlen(why));
    }
#endif
    if (!ok && !abandon)
    {
        rs_buf_addstr(err, why[0] ? why : "sealing failed");
    }
    job_free(r->job);
    free(r);
    s->job = NULL;
    s->pid = 0;
    return ok || abandon;
}
