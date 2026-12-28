/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Post-quantum encryption of a repository's files: restate's own sealed
 * format, beside OpenPGP's (pgp.h), for keys `restate keygen` makes.
 *
 * Each file gets a key of its own, 32 random bytes, wrapped once for each
 * public key it is sealed to with a hybrid of ML-KEM-1024 and X448: an
 * ML-KEM encapsulation and an X448 exchange with a key made for that one
 * file, their two secrets put through HKDF-SHA-384 with everything public
 * about the exchange (both ciphertexts, the recipient's key) into the key
 * that wraps the file's, with AES-256-GCM. The file's key survives as long
 * as either half does: ML-KEM against a quantum computer, X448 against a
 * flaw found in ML-KEM. The data follows in AES-256-GCM segments of 64 KiB
 * (the STREAM construction: each segment's nonce its number, and the last
 * marked as the last, so a file cut short or reordered does not decrypt),
 * and an HMAC-SHA-384 over the header keyed from the file's key binds the
 * recipients to it. Everything here is OpenSSL's (crypto.h), never written
 * here.
 *
 *   magic "rs-seal" 0, version 1, kind, recipients, salt[16]
 *   per recipient: id[32] (SHA-256 of its public key), ML-KEM ciphertext
 *                  [1568], X448 public[56], the wrapped key[64]
 *   HMAC-SHA-384[48]
 *   the data: segments of up to 65536 bytes, each with its 16-byte tag
 *
 * The kind is 1 for that; 2 is a file whose data is an OpenPGP message's
 * encrypted packet, kept as it was, and whose wrapped key is that message's
 * session key (restate rekey: the RSA wrapping replaced without decrypting
 * anything) -- read through gpg --override-session-key.
 *
 * As gzip and gpg are, the sealing runs behind a pipe: in a child process,
 * or on Windows a thread, so the pipelines that use them are unchanged.
 *
 * Key files are text:
 *
 *   restate-public-key 1              restate-secret-key 1
 *   kem ML-KEM-1024+X448              kem ML-KEM-1024+X448
 *   id 3F2A9C0D81B4E7A6               id 3F2A9C0D81B4E7A6
 *   key <base64, 1624 bytes>          seed <base64, 120 bytes: ML-KEM's
 *                                       64-byte seed, then X448's key>
 *
 * The id is the first 8 bytes of the key's SHA-256, in hex: what du and the
 * results name a key by, as they name an OpenPGP key by its key ID.
 */
#ifndef RESTATE_SEAL_H
#define RESTATE_SEAL_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "util.h"

/* The hybrid, as key files and messages name it. */
#define RS_SEAL_KEM "ML-KEM-1024+X448"

/* How many keys one file may be sealed to. */
#define RS_SEAL_MAX_RECIPIENTS 16

/* The kinds of what follows the header. */
enum rs_seal_kind {
    RS_SEAL_STREAM = 1,    /* AES-256-GCM segments */
    RS_SEAL_OPENPGP = 2    /* an OpenPGP encrypted packet, its session key wrapped */
};

/* What a key file is. */
enum rs_seal_file {
    RS_SEAL_NOT_OURS = 0,  /* not one of these: an OpenPGP key, or anything else */
    RS_SEAL_PUBLIC,
    RS_SEAL_SECRET
};

/* Which kind of key file `path` is, from its first line; RS_SEAL_NOT_OURS for
 * one that cannot be read. */
enum rs_seal_file rs_seal_file_kind(const char *path);

/*
 * A new key pair, written as `base`.pub and `base`.sec (0600), neither of
 * which may be there already. Its id into `id` (at least 17 bytes). False,
 * with the reason in `err`, if the random source or a file failed; nothing is
 * left behind then.
 */
bool rs_seal_keygen(const char *base, char *id, struct rs_buf *err);

/* The id of the key in the file `path`, public or secret, into `id` (at
 * least 17 bytes); false, with why, if it is not a key file of ours. */
bool rs_seal_key_id(const char *path, char *id, struct rs_buf *err);

/* Whether `head` (a file's first `len` bytes, 8 at least) is sealed. */
bool rs_seal_detect(const unsigned char *head, size_t len);

/* The kind of the sealed file whose first `len` bytes are `head` (10 or more);
 * 0 for what is not one. */
int rs_seal_kind_of(const unsigned char *head, size_t len);

/* The ids of the keys a sealed file is sealed to, from its header, as 16
 * upper-case hex digits, at most `max`; 0 for what is not a sealed file or
 * holds no more of one than `len` bytes reach. The kind into *kind. */
size_t rs_seal_recipients(const unsigned char *data, size_t len, char ids[][17], size_t max,
                          enum rs_seal_kind *kind);

/* Whether two sealed files' headers, the first `alen` and `blen` bytes of
 * each, hold the same salt: a header made again for a file sealed already
 * keeps its own (rs_seal_rewrap), as its data needs. */
bool rs_seal_same_salt(const unsigned char *a, size_t alen, const unsigned char *b, size_t blen);

/* How many bytes of a file reach past the header of a sealed file sealed to
 * `n` keys: what rs_seal_recipients needs to see. */
size_t rs_seal_header_size(size_t n);

/*
 * The secret keys sealed files are opened with, from the key files named
 * (--decrypt-with): each read, and kept for the run. False, with why, if one
 * is not a secret key of ours or does not hold the key its id says.
 * rs_seal_forget_secret_keys wipes them.
 */
bool rs_seal_use_secret_keys(const char *const *paths, size_t n, struct rs_buf *err);
void rs_seal_forget_secret_keys(void);
/* How many secret keys are held. */
size_t rs_seal_secret_keys(void);

/*
 * Seals what is read from `in` until its end into `out`, to the public keys
 * in the files `pubs`: the whole of a file, synchronously. False, with why.
 */
bool rs_seal_write(const char *const *pubs, size_t n, int in, int out, struct rs_buf *err);

/*
 * The header of a file of kind RS_SEAL_OPENPGP, written to `out`: `session`,
 * an OpenPGP session key as its algorithm's number and then the key (`len`
 * bytes, 2 to 47), sealed to the public keys in the files `pubs`. What
 * follows it is the OpenPGP message's encrypted packet, as it was, which the
 * caller writes. False, with why.
 */
bool rs_seal_write_openpgp(const char *const *pubs, size_t n, const unsigned char *session,
                           size_t len, int out, struct rs_buf *err);

/*
 * A sealed file's header made again for other keys (restate rekey --rewrap):
 * `head`, the file's first `len` bytes, its whole header at least, opened
 * with the secret keys held, and the same secret, under the same salt and of
 * the same kind, sealed to the public keys in the files `pubs`, appended to
 * `hdr` (rs_seal_header_size(n) bytes). What follows the old header is the
 * data the new one opens, unchanged. False, with why.
 */
bool rs_seal_rewrap(const unsigned char *head, size_t len, const char *const *pubs, size_t n,
                    struct rs_buf *hdr, struct rs_buf *err);

/*
 * Opens the sealed file read from `in` into `out` with the secret keys held:
 * everything written to `out` has been authenticated, segment by segment, and
 * the whole only if this returns true. A file of kind RS_SEAL_OPENPGP is not
 * opened here: false, and *openpgp gets its session key, as gpg's
 * --override-session-key takes it ("9:HEX"), and *offset where its OpenPGP
 * packet begins, for the caller to give gpg.
 */
bool rs_seal_read(int in, int out, char **openpgp, off_t *offset, struct rs_buf *err);

/*
 * A file of kind RS_SEAL_OPENPGP, read from `in` from its start: its header
 * opened with the secret keys held, the OpenPGP session key in it into
 * `session` (48 bytes; *len long, as rs_pgp_decrypt_session takes it), and
 * where its OpenPGP packet begins into *offset. False, with why.
 */
bool rs_seal_open_openpgp(int in, unsigned char *session, size_t *len, off_t *offset,
                          struct rs_buf *err);

/*
 * The same, behind a pipe, as gzip and gpg are run: rs_seal_encrypt writes
 * what is sealed to `out_fd`, and s->fd takes the plaintext; rs_seal_decrypt
 * reads `in_fd` (a file: its header is read first, to say before anything
 * starts whether a key for it is held), and s->fd gives the plaintext.
 */
struct rs_seal {
    pid_t pid;
    int   fd;
    void *job;    /* Windows: the thread's; else NULL */
};

bool rs_seal_encrypt(const char *const *pubs, size_t n, int out_fd, struct rs_seal *s,
                     struct rs_buf *err);
bool rs_seal_decrypt(int in_fd, struct rs_seal *s, struct rs_buf *err);

/* Closes our end and waits: true if all went well. With `abandon`, a reader
 * stopped early: told to stop, and how it ends does not matter. */
bool rs_seal_finish(struct rs_seal *s, bool abandon, struct rs_buf *err);

#endif /* RESTATE_SEAL_H */
