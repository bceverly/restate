/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <stdlib.h>
#include <string.h>

#include "sign.h"
#include "test.h"

/* `text` with its first `from` replaced by `to`, into DIR/NAME: the path. */
static char *altered(const char *dir, const char *name, const char *text, const char *from,
                     const char *to)
{
    const char   *at = strstr(text, from);
    struct rs_buf b;
    char         *path = rs_xasprintf("%s/%s", dir, name);

    rs_buf_init(&b);
    if (at)
    {
        rs_buf_add(&b, text, (size_t)(at - text));
        rs_buf_addstr(&b, to);
        rs_buf_addstr(&b, at + strlen(from));
    } else
    {
        rs_buf_addstr(&b, text);
    }
    rs_test_write(dir, name, b.data, 0600);
    rs_buf_free(&b);
    return path;
}

/* Whether `sig` checks out over `data` against the one key `key`; why not in
 * `why`. */
static bool good(const char *key, const char *data, const struct rs_buf *sig, struct rs_buf *why)
{
    struct rs_pgp_signer signer;
    const char          *keys[1];

    keys[0] = key;
    rs_buf_reset(why);
    return rs_sign_check(keys, 1, data, strlen(data), sig->data, sig->len, &signer, why);
}

static void damaged_keys(const char *dir, const char *pub_text, const char *sec_text)
{
    struct rs_buf err;
    char          id[17];
    char         *p;

    rs_buf_init(&err);

    TEST_CASE("sign: a key file that is damaged is refused, saying how");
    p = altered(dir, "alg.pub", pub_text, "ML-DSA-87+Ed448", "ML-DSA-44");
    CHECK(!rs_sign_key_id(p, id, &err));
    CHECK_CONTAINS(err.data, "not ML-DSA-87+Ed448");
    free(p);
    rs_buf_reset(&err);
    p = altered(dir, "id.pub", pub_text, "\nid ", "\nid 0");
    CHECK(!rs_sign_key_id(p, id, &err));
    CHECK_CONTAINS(err.data, "is not its key's");
    free(p);
    rs_buf_reset(&err);
    p = altered(dir, "key.pub", pub_text, "\nkey ", "\nkey AAAA");
    CHECK(!rs_sign_key_id(p, id, &err));
    CHECK_CONTAINS(err.data, "its key is not");
    free(p);
    rs_buf_reset(&err);
    p = altered(dir, "seed.sec", sec_text, "\nseed ", "\nseed AAAA");
    CHECK(!rs_sign_key_id(p, id, &err));
    CHECK_CONTAINS(err.data, "its seed is not");
    free(p);
    rs_buf_reset(&err);
    p = altered(dir, "name.pub", pub_text, "\nname ", "\nname \"");
    CHECK(!rs_sign_key_id(p, id, &err));
    CHECK_CONTAINS(err.data, "its name");
    free(p);
    rs_buf_reset(&err);
    p = altered(dir, "other.pub", pub_text, "restate-signing-public-key 1",
                "restate-public-key 1");
    CHECK(rs_sign_file_kind(p) == RS_SIGN_NOT_OURS);
    CHECK(!rs_sign_key_id(p, id, &err));
    CHECK_CONTAINS(err.data, "not a signing key");
    free(p);
    rs_buf_reset(&err);
    p = rs_xasprintf("%s/missing.pub", dir);
    CHECK(rs_sign_file_kind(p) == RS_SIGN_NOT_OURS);
    CHECK(!rs_sign_key_id(p, id, &err));
    CHECK_CONTAINS(err.data, "missing.pub");
    free(p);
    rs_buf_free(&err);
}

static void damaged_signatures(const char *dir, const char *pub, const char *data,
                               const struct rs_buf *sig)
{
    struct rs_buf why;
    struct rs_buf bad;
    char          id[17];
    char         *text = rs_xstrndup(sig->data, sig->len);
    char         *p;
    char         *s;

    rs_buf_init(&why);
    rs_buf_init(&bad);

    TEST_CASE("sign: a signature that is damaged, or changed, is a bad one");
    /* Its time, its algorithm, its key's id, its signature: each changed. */
    p = altered(dir, "t.sig", text, "\ntime ", "\ntime 1");
    s = rs_test_slurp(p);
    rs_buf_addstr(&bad, s);
    CHECK(!good(pub, data, &bad, &why));
    CHECK_STR(why.data, "a bad signature");
    free(s);
    free(p);
    rs_buf_reset(&bad);
    p = altered(dir, "a.sig", text, "ML-DSA-87+Ed448", "ML-DSA-65+Ed448");
    s = rs_test_slurp(p);
    rs_buf_addstr(&bad, s);
    CHECK(!good(pub, data, &bad, &why));
    CHECK_CONTAINS(why.data, "not one restate can read");
    CHECK(rs_sign_issuer(bad.data, bad.len, id));
    free(s);
    free(p);
    rs_buf_reset(&bad);
    p = altered(dir, "k.sig", text, "\nkey ", "\nkey 0");
    s = rs_test_slurp(p);
    rs_buf_addstr(&bad, s);
    CHECK(!good(pub, data, &bad, &why));
    CHECK(!rs_sign_issuer(bad.data, bad.len, id));
    free(s);
    free(p);
    rs_buf_reset(&bad);
    p = altered(dir, "s.sig", text, "\nsig ", "\nsig AAAA");
    s = rs_test_slurp(p);
    rs_buf_addstr(&bad, s);
    CHECK(!good(pub, data, &bad, &why));
    CHECK_CONTAINS(why.data, "not one restate can read");
    free(s);
    free(p);
    rs_buf_reset(&bad);
    p = altered(dir, "w.sig", text, "\ntime ", "\ntime x");
    s = rs_test_slurp(p);
    rs_buf_addstr(&bad, s);
    CHECK(!good(pub, data, &bad, &why));
    free(s);
    free(p);
    /* Not ours at all; and ours with a 0 in it. */
    rs_buf_reset(&bad);
    rs_buf_addstr(&bad, "-----BEGIN PGP SIGNATURE-----\n");
    CHECK(!rs_sign_detect(bad.data, bad.len));
    CHECK(!good(pub, data, &bad, &why));
    rs_buf_reset(&bad);
    rs_buf_add(&bad, text, strlen(text));
    rs_buf_add(&bad, "\0", 1);
    CHECK(!good(pub, data, &bad, &why));
    /* The data changed under it. */
    rs_buf_reset(&bad);
    rs_buf_add(&bad, sig->data, sig->len);
    CHECK(!good(pub, "the index, changed", &bad, &why));
    CHECK_STR(why.data, "a bad signature");

    rs_buf_free(&bad);
    rs_buf_free(&why);
    free(text);
}

void test_sign(void)
{
    struct rs_buf        err;
    struct rs_buf        sig;
    struct rs_buf        why;
    struct rs_pgp_signer signer;
    struct rs_pgp_signer checked;
    char                *dir = rs_test_tmpdir();
    char                *base = rs_xasprintf("%s/backup-signing", dir);
    char                *pub = rs_xasprintf("%s.pub", base);
    char                *sec = rs_xasprintf("%s.sec", base);
    char                *obase = rs_xasprintf("%s/other", dir);
    char                *opub = rs_xasprintf("%s.pub", obase);
    char                *data = rs_xasprintf("%s/index", dir);
    char                *missing = rs_xasprintf("%s/missing", dir);
    char                *pub_text;
    char                *sec_text;
    const char          *index = "the index, as it is stored";
    char                 id[17];
    char                 again[17];
    char                 issuer[17];

    rs_buf_init(&err);
    rs_buf_init(&sig);
    rs_buf_init(&why);

    TEST_CASE("sign: keygen --signing makes a key pair, and will not write over one");
    CHECK(rs_sign_keygen(base, id, &err));
    CHECK_INT((int)strlen(id), 16);
    CHECK(rs_sign_file_kind(pub) == RS_SIGN_PUBLIC);
    CHECK(rs_sign_file_kind(sec) == RS_SIGN_SECRET);
    CHECK(rs_sign_key_id(pub, again, &err) && strcmp(again, id) == 0);
    CHECK(rs_sign_key_id(sec, again, &err) && strcmp(again, id) == 0);
    pub_text = rs_test_slurp(pub);
    sec_text = rs_test_slurp(sec);
    CHECK_CONTAINS(pub_text, "\nname backup-signing\n");
    CHECK(!rs_sign_keygen(base, again, &err));
    CHECK_CONTAINS(err.data, "backup-signing.sec");
    rs_buf_reset(&err);
    CHECK(rs_sign_keygen(obase, again, &err));
    CHECK(strcmp(again, id) != 0);

    TEST_CASE("sign: a signature, checked by its key, and by no other");
    rs_test_write(dir, "index", index, 0600);
    CHECK(rs_sign_make(sec, data, &sig, &signer, &err));
    CHECK(rs_sign_detect(sig.data, sig.len));
    CHECK_STR(signer.who, "backup-signing");
    CHECK_INT((int)strlen(signer.fpr), 40);
    CHECK(rs_starts_with(signer.fpr, id));
    CHECK_INT((int)strlen(signer.when), 10);
    CHECK(rs_sign_issuer(sig.data, sig.len, issuer));
    CHECK_STR(issuer, id);
    CHECK(good(pub, index, &sig, &why));
    CHECK(good(sec, index, &sig, &why));
    {
        const char *both[2];

        both[0] = opub;
        both[1] = pub;
        CHECK(rs_sign_check(both, 2, index, strlen(index), sig.data, sig.len, &checked, &why));
        CHECK_STR(checked.fpr, signer.fpr);
        CHECK_STR(checked.who, "backup-signing");
    }
    CHECK(!good(opub, index, &sig, &why));
    CHECK_CONTAINS(why.data, "signed by a key that is not given (ML-DSA-87+Ed448 ID ");
    CHECK_CONTAINS(why.data, id);
    /* A key file that is not ours is passed over, as gpgv's are here. */
    CHECK(!good(data, index, &sig, &why));
    CHECK_CONTAINS(why.data, "not given");

    TEST_CASE("sign: a public key cannot sign, nor anything that is not there");
    rs_buf_reset(&err);
    CHECK(!rs_sign_make(pub, data, &sig, &signer, &err));
    CHECK_CONTAINS(err.data, "cannot sign");
    rs_buf_reset(&err);
    CHECK(!rs_sign_make(sec, missing, &sig, &signer, &err));
    CHECK_CONTAINS(err.data, "missing");
    rs_buf_reset(&err);
    CHECK(!rs_sign_with(sec, missing, &sig, &signer, &err));
    CHECK_CONTAINS(err.data, "missing");

    TEST_CASE("sign: a key without a name is named by its id");
    {
        char *nameless = altered(dir, "nameless.sec", sec_text, "\nname backup-signing", "");

        rs_buf_reset(&err);
        rs_buf_reset(&sig);
        CHECK(rs_sign_with(nameless, data, &sig, &signer, &err));
        CHECK_CONTAINS(signer.who, "restate signing key ");
        CHECK_CONTAINS(signer.who, id);
        free(nameless);
    }
    rs_buf_reset(&sig);
    CHECK(rs_sign_make(sec, data, &sig, &signer, &err));

    damaged_keys(dir, pub_text, sec_text);
    damaged_signatures(dir, pub, index, &sig);

    rs_buf_free(&err);
    rs_buf_free(&sig);
    rs_buf_free(&why);
    free(pub_text);
    free(sec_text);
    free(base);
    free(pub);
    free(sec);
    free(obase);
    free(opub);
    free(data);
    free(missing);
    free(dir);
}
