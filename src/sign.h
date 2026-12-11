/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Post-quantum signatures of a snapshot's or an image's index: restate's own
 * format, beside OpenPGP's (pgp.h), for keys `restate keygen --signing` makes.
 *
 * Each signature is two, over one message: an ML-DSA-87 signature and an
 * Ed448 one, and it is good only if both are. It holds as long as either
 * does: ML-DSA against a quantum computer, Ed448 against a flaw found in
 * ML-DSA. The message is
 *
 *   "restate-signature 1" 0, SHA-256 of the public key[32],
 *   the time it was made[8, big-endian seconds], SHA-512 of the data[64]
 *
 * and the signature, which is kept where an OpenPGP one would be (a
 * snapshot's index.sig, an image's restate/index.sig), is text:
 *
 *   restate-signature 1
 *   alg ML-DSA-87+Ed448
 *   key 3F2A9C0D81B4E7A6
 *   time 1765000000
 *   sig <base64: ML-DSA-87's 4627 bytes, then Ed448's 114>
 *
 * A restate before 5.2 takes that for an OpenPGP signature that gpgv cannot
 * read, and so refuses the snapshot as unverified: it never accepts one it
 * cannot check.
 *
 * Key files are text, as sealing keys are (seal.h), with headers of their
 * own so that neither is taken for the other:
 *
 *   restate-signing-public-key 1      restate-signing-secret-key 1
 *   alg ML-DSA-87+Ed448               alg ML-DSA-87+Ed448
 *   id 3F2A9C0D81B4E7A6               id 3F2A9C0D81B4E7A6
 *   name backup-signing               name backup-signing
 *   key <base64, 2649 bytes>          seed <base64, 89 bytes: ML-DSA's
 *                                       32-byte seed, then Ed448's key>
 *
 * The id is the first 8 bytes of the public key's SHA-256, in hex; the name,
 * keygen's NAME, is what a verified signature says made it. Everything here
 * is OpenSSL's, never written here.
 */
#ifndef RESTATE_SIGN_H
#define RESTATE_SIGN_H

#include <stdbool.h>
#include <stddef.h>

#include "pgp.h"
#include "util.h"

/* The hybrid, as key files, signatures and messages name it. */
#define RS_SIGN_ALG "ML-DSA-87+Ed448"

/* What a key file is. */
enum rs_sign_file {
    RS_SIGN_NOT_OURS = 0,  /* not a signing key of ours: an OpenPGP key, or anything else */
    RS_SIGN_PUBLIC,
    RS_SIGN_SECRET
};

/* Which kind of key file `path` is, from its first line; RS_SIGN_NOT_OURS for
 * one that cannot be read. */
enum rs_sign_file rs_sign_file_kind(const char *path);

/*
 * A new signing key pair, written as `base`.pub and `base`.sec (0600),
 * neither of which may be there already, named for `base`'s last part. Its
 * id into `id` (at least 17 bytes). False, with why; nothing is left behind.
 */
bool rs_sign_keygen(const char *base, char *id, struct rs_buf *err);

/* The id of the signing key in `path`, public or secret, into `id` (at least
 * 17 bytes); false, with why, if it is not one, or not a good one. */
bool rs_sign_key_id(const char *path, char *id, struct rs_buf *err);

/* Whether the `len` bytes of a signature are one of ours. */
bool rs_sign_detect(const void *sig, size_t len);

/* The id of the key one of our signatures names, into `id` (17 bytes); false
 * if it is not one. What it claims only: rs_sign_check verifies. */
bool rs_sign_issuer(const void *sig, size_t len, char *id);

/*
 * A signature over the file `datafile` by the secret key in `keyfile`, into
 * `sig`: checked against the key's public half before it is given, and who
 * made it put in `signer` (fpr: the first 20 bytes of the key's SHA-256 in
 * hex; who: its name). False, with why.
 */
bool rs_sign_make(const char *keyfile, const char *datafile, struct rs_buf *sig,
                  struct rs_pgp_signer *signer, struct rs_buf *err);

/*
 * Whether `sig` is a good signature of ours over `data` by one of the public
 * (or secret) keys in the files `keys` -- those that are not ours passed
 * over. True with who made it in `signer`; else false, and why not added to
 * `why`: "a bad signature", "signed by a key that is not given (ID ...)".
 */
bool rs_sign_check(const char *const *keys, size_t n, const void *data, size_t len,
                   const void *sig, size_t siglen, struct rs_pgp_signer *signer,
                   struct rs_buf *why);

/* rs_sign_make for a signing key of ours, rs_pgp_sign for any other. */
bool rs_sign_with(const char *keyfile, const char *datafile, struct rs_buf *sig,
                  struct rs_pgp_signer *signer, struct rs_buf *err);

/*
 * A signing key, of either kind, held open to make and check more than one
 * signature: an OpenPGP one imported once (rs_pgp_signing_open), so its
 * passphrase is asked for once. NULL, with why, if it cannot be used.
 */
struct rs_signing;
struct rs_signing *rs_signing_open(const char *keyfile, struct rs_buf *err);
void               rs_signing_close(struct rs_signing *s);
bool               rs_signing_post_quantum(const struct rs_signing *s);
const char        *rs_signing_file(const struct rs_signing *s);

/* A signature over `len` bytes of `data` into `sig` (replacing what it
 * held), checked before it is given; who made it into `signer`. */
bool rs_signing_sign(struct rs_signing *s, const void *data, size_t len, struct rs_buf *sig,
                     struct rs_pgp_signer *signer, struct rs_buf *err);

/* Whether `sig` over `data` is a good signature by the key, one the key made
 * over other bytes (RS_PGP_CHECKED_BAD), or anything else -- another key's,
 * the other kind's, not a signature -- with why not into `why`. */
enum rs_pgp_checked rs_signing_check(struct rs_signing *s, const void *data, size_t len,
                                     const void *sig, size_t siglen, struct rs_buf *why);

#endif /* RESTATE_SIGN_H */
