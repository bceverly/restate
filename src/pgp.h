/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Encrypting images, with gpg as a separate process.
 *
 * An image holds whatever the machine had that a reinstall would not put
 * back, and that can include keys: a LUKS key file under /etc, SSH host keys,
 * TLS private keys, a password store. `capture --encrypt-to` encrypts the
 * image to one or more OpenPGP public keys, so a capture can run unattended --
 * from cron, with no passphrase anywhere -- and only the holder of a matching
 * secret key can read the result.
 *
 * gpg runs as a filter in the same pipe as gzip: tar, then gzip, then gpg,
 * then the 0600 temporary that becomes the image. (The content kept during
 * the walk is staged unencrypted in an unlinked temporary beside it first --
 * the index has to lead the archive and is finished last -- which the manual
 * says, with what to do where that matters.)
 *
 * Encrypting needs no keyring: gpg runs in an empty home directory of its own
 * and reads each recipient's key from the file named. Reading an image back
 * runs gpg the other way, in the invoking user's own GnuPG home, which is
 * where the secret key is and where gpg-agent asks for its passphrase -- or,
 * given --decrypt-with, in a home of restate's own with that key in it.
 */
#ifndef RESTATE_PGP_H
#define RESTATE_PGP_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "util.h"

struct rs_pgp {
    pid_t pid;
    int   fd;      /* write plaintext here, or read it from here */
    char *home;    /* the throwaway GnuPG home an encryption runs in */
};

/* Whether `head` (the first `len` bytes of a file) is an OpenPGP encrypted
 * message, binary or ASCII-armored. */
bool rs_pgp_detect(const unsigned char *head, size_t len);

/* The ids of the keys a binary OpenPGP message is encrypted to, from the
 * session key packets at its head -- which say so in the clear, so no key is
 * needed to read them -- as 16 upper-case hex digits, each once, at most
 * `max` of them; all zeros for a recipient the message leaves anonymous. 0
 * for what is not such a message, or holds no more of it than `len` bytes
 * reach. */
size_t rs_pgp_recipients(const unsigned char *data, size_t len, char ids[][17], size_t max);

/*
 * The key a detached signature says made it, read from its own packet, in
 * uppercase hex into `out` (at least 65 bytes): its issuer fingerprint where
 * it has one (40 digits for a v4 key, 64 for v6), else its 16-digit key ID.
 * False if `data` does not start with a signature packet that names one.
 * Only what the signature claims: verifying it is gpgv's (rs_pgp_verify).
 */
bool rs_pgp_sig_issuer(const unsigned char *data, size_t len, char *out);

/* Starts gpg encrypting to the public keys in `recipients` (files), writing
 * the ciphertext to `out_fd`. */
bool rs_pgp_encrypt(const char *const *recipients, size_t n, int out_fd, struct rs_pgp *pg,
                    struct rs_buf *err);

/*
 * The passphrase of the secret key, for every gpg restate runs after this
 * to read from a pipe of its own (--passphrase-fd) rather than ask for it;
 * NULL forgets it, wiping the copy held.
 */
void rs_pgp_set_passphrase(const char *text);

/* Starts gpg decrypting from `in_fd`. */
bool rs_pgp_decrypt(int in_fd, struct rs_pgp *pg, struct rs_buf *err);

/*
 * Where the encrypted data of the message whose first `len` bytes are `head`
 * begins: past its session key packets, all of which must be in `head`; 0
 * if they are not, or it is not such a message. *to_keys says whether any
 * of them is to a public key, rather than a passphrase.
 */
size_t rs_pgp_data_offset(const unsigned char *head, size_t len, bool *to_keys);

/*
 * The session key of the message whose first `len` bytes are `head` -- its
 * session key packets and the start of its data -- as gpg gives it with the
 * secret keys --decrypt-with gave (or this user's): the algorithm's number,
 * then the key, into `out` (48 bytes), *out_len long. Only the head is read;
 * nothing is decrypted but the key, and nothing gpg says is shown, as it
 * says the key. False, with why.
 */
bool rs_pgp_session_key(const unsigned char *head, size_t len, unsigned char *out,
                        size_t *out_len, struct rs_buf *err);

/*
 * Starts gpg decrypting from `in_fd` -- an OpenPGP message's encrypted data
 * packet, with no session key packet before it -- with the session key
 * `session` (`len` bytes, as rs_pgp_session_key gives it), which gpg reads
 * from a pipe, never its command line; no secret key is needed.
 */
bool rs_pgp_decrypt_session(int in_fd, const unsigned char *session, size_t len,
                            struct rs_pgp *pg, struct rs_buf *err);

/* Closes our end and waits for gpg; true if it exited 0. With `abandon`, a
 * reader stopped early: told to stop, and how it ends does not matter. */
bool rs_pgp_finish(struct rs_pgp *pg, bool abandon, struct rs_buf *err);

/*
 * ASCII armor taken off: the base64 between "-----BEGIN PGP ...-----" and
 * "-----END PGP ...-----", without the armor's headers and its checksum line,
 * decoded into `out`; every block in `text`, one after the other (a keyring
 * file may hold several keys). False if there is no block, or one does not
 * decode. apt reads .asc keys this way; gpgv reads only binary ones.
 */
bool rs_pgp_dearmor(const char *text, size_t len, struct rs_buf *out);

/* A new directory under /tmp, 0700, for gpg's or gpgv's home; NULL, with the
 * reason in `err`, if one cannot be made. rs_pgp_home_remove removes it and
 * whatever gpg left in it, and frees the name. */
char *rs_pgp_home(struct rs_buf *err);
void  rs_pgp_home_remove(char *home);

/*
 * Runs gpgv, in `home`, against the keyring files named, on `sig`: a file
 * signed inline (an apt InRelease) when `data` is NULL, else a detached
 * signature over `data`. Its status lines (--status-fd) go into `status`.
 * False only if it could not be run at all; what it found is in `status`, and
 * rs_pgp_verdict reads it.
 */
bool rs_pgp_gpgv(const char *home, const char *const *keyrings, size_t n, const char *sig,
                 const char *data, struct rs_buf *status, struct rs_buf *err);

/* Who made a good signature, as gpgv reports it. */
struct rs_pgp_signer {
    char fpr[41];     /* the signing key's primary fingerprint, 40 hex digits */
    char who[256];    /* its user ID, "Pat <pat@example.com>", as gpgv gives it */
    char when[11];    /* the day it was made, "2026-10-09" */
};

/*
 * What gpgv's status lines say. True for a good signature by a key in the
 * keyrings -- valid, unexpired, unrevoked -- with who made it in `signer`;
 * otherwise false, and why not, in a few words, added to `why`: "a bad
 * signature", "signed by a key that has expired", "signed by a key that is
 * not given (ID 0123456789ABCDEF)", "not signed".
 */
bool rs_pgp_verdict(const char *status, struct rs_pgp_signer *signer, struct rs_buf *why);

/* Whether a key file's `len` bytes are ASCII-armored rather than binary. */
bool rs_pgp_armored(const char *data, size_t len);

/*
 * The OpenPGP keys in the file `path` -- binary or armored, one or several --
 * written as one binary keyring, which is all gpgv reads, to `dest` (created,
 * 0600). False, with the reason in `err`, if the file cannot be read or holds
 * nothing that looks like a key.
 */
bool rs_pgp_keyring(const char *path, const char *dest, struct rs_buf *err);

/* The same keys, binary, added to `out`. */
bool rs_pgp_key_bytes(const char *path, struct rs_buf *out, struct rs_buf *err);

/*
 * A detached signature over the file `data`, by the first secret key in
 * `keyfile` (gpg --export-secret-keys, armored or not), into `sig`, binary.
 * gpg runs in a throwaway home the key is imported into, and asks for its
 * passphrase, if it has one, the way gpg does -- through gpg-agent's pinentry,
 * on the terminal named by GPG_TTY or the desktop. The signature is then
 * checked against the key's public half, and who made it put in `signer`.
 */
bool rs_pgp_sign(const char *keyfile, const char *data, struct rs_buf *sig,
                 struct rs_pgp_signer *signer, struct rs_buf *err);

/*
 * rs_pgp_sign's work, for more than one signature by the same key: the key
 * imported once into a GnuPG home of its own, so a passphrase is asked for
 * once, however many are made. NULL, with why, if gpg cannot import it.
 * rs_pgp_signing_close removes the home.
 */
struct rs_pgp_signing;
struct rs_pgp_signing *rs_pgp_signing_open(const char *keyfile, struct rs_buf *err);
void                   rs_pgp_signing_close(struct rs_pgp_signing *s);

/* A detached signature over the file `data`, as rs_pgp_sign makes one. */
bool rs_pgp_signing_sign(struct rs_pgp_signing *s, const char *data, struct rs_buf *sig,
                         struct rs_pgp_signer *signer, struct rs_buf *err);

/* What the detached signature in the file `sigfile` over `data` is: good by
 * the key, made by the key but not over these bytes, or anything else -- by
 * another key, or not a signature -- with why not into `why`. */
enum rs_pgp_checked {
    RS_PGP_CHECKED_GOOD,
    RS_PGP_CHECKED_BAD,
    RS_PGP_CHECKED_OTHER
};
enum rs_pgp_checked rs_pgp_signing_check(const struct rs_pgp_signing *s, const char *data,
                                         const char *sigfile, struct rs_buf *why);

/*
 * The OpenPGP secret keys in the `n` files `keyfiles` (gpg
 * --export-secret-keys, armored or not) imported into a GnuPG home made for
 * them -- in memory where the system has a place for that -- which every gpg
 * decrypting after this runs in, rather than the invoking user's own; gpg
 * tries each key a message is encrypted to. False, with the reason in `err`,
 * if gpg is not there or a file holds no secret key. rs_pgp_forget_secret_key
 * stops gpg-agent there and removes the home and the keys with it.
 */
bool rs_pgp_use_secret_key(const char *const *keyfiles, size_t n, struct rs_buf *err);
void rs_pgp_forget_secret_key(void);
/* Where the secret key decrypting needs would be, for saying it was not:
 * "this user's GnuPG home", or the --decrypt-with key file -- with what gpg
 * said when that key, imported, was first used and would not be. Good until
 * the next call. */
const char *rs_pgp_key_place(void);

#endif /* RESTATE_PGP_H */
