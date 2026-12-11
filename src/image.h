/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * An image: a tar archive of three parts, each compressed on its own -- and,
 * with --encrypt-to, encrypted on its own, with ".gpg" after its name -- so
 * that each can be read without reading the others:
 *
 *   restate/index.json.gz     the index, first: what verify, diff, buildsheet
 *                             and autoinstall read, without touching the rest
 *   restate/kit.tar.gz        what a reinstall needs before anything else --
 *                             /etc/apt, and the packages no repository has --
 *                             small, so it is had in seconds
 *   restate/files.tar.gz      every kept file, directory, symlink and FIFO,
 *                             with its owner, mode and times, as
 *                             restate/files/etc/hosts, ... (the kit's
 *                             members are here too)
 *
 * The outer archive is not compressed, so tar finds a part by skipping past
 * the others' bytes rather than decompressing them:
 *
 *   tar -xOf IMAGE restate/files.tar.gz | tar -xzpf - --numeric-owner \
 *       -C / --strip-components=2
 *
 * An image written before 1.1 is one gzip'd tar with index.json first and
 * the files after it; it is still read.
 *
 * index.json has to come first and has to describe the content exactly, and
 * those pull in opposite directions: the digests are only known once every
 * file has been read. So the content is written during the walk to an
 * unlinked temporary file beside the destination -- each file read once, the
 * same bytes hashed and stored -- and the image is assembled afterwards: the
 * index, then that content copied in, through gzip, into a 0600 file that is
 * renamed over the destination only once it is complete.
 *
 * The temporary file costs disk space equal to the uncompressed content. For
 * the machine state restate keeps, that is small; it is the price of an index
 * that is both first and true.
 */
#ifndef RESTATE_IMAGE_H
#define RESTATE_IMAGE_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>

#include "gzip.h"
#include "index.h"
#include "pgp.h"
#include "tar.h"

#define RS_IMAGE_INDEX_NAME "restate/index.json"      /* before 1.1 */
#define RS_IMAGE_INDEX_PART "restate/index.json.gz"
#define RS_IMAGE_KIT_PART   "restate/kit.tar.gz"
#define RS_IMAGE_FILES_PART "restate/files.tar.gz"
#define RS_IMAGE_FILES_DIR  "restate/files"
/* A detached OpenPGP signature over the index part's bytes as stored -- the
 * gzip, or the ciphertext of an encrypted image -- so it is checked, and an
 * image signed, without decrypting anything. The last member, where `restate
 * sign` can add it to an image already written. */
#define RS_IMAGE_SIG_PART   "restate/index.sig"
/* An image signed twice (5.4): the OpenPGP signature in RS_IMAGE_SIG_PART,
 * and restate's post-quantum one over the same bytes in a member after it,
 * which a restate before 5.4 passes over, as it does any it does not know. */
#define RS_IMAGE_SIG_PQ_PART "restate/index.sig.pq"

/*
 * The kit carries the image's account files for restore to merge with the
 * system's (see accounts.h); unpacking the kit by hand must leave them out,
 * or it lays the old accounts over the new system's before its packages
 * are installed -- and dpkg stops at the first system group it cannot find.
 * These are tar's arguments for that.
 */
#define RS_IMAGE_KIT_KEEP_ACCOUNTS                                             \
    "--exclude=restate/files/etc/passwd --exclude=restate/files/etc/group "   \
    "--exclude=restate/files/etc/shadow --exclude=restate/files/etc/gshadow"
/* An index larger than this is not one restate wrote: 16 GiB, where a
 * process can hold one that size -- three and a half million paths are more
 * than 2 GiB of it -- and 2 GiB where it cannot (32 bits). */
#if SIZE_MAX > 0xffffffffU
#define RS_IMAGE_INDEX_MAX ((size_t)16 * 1024 * 1024 * 1024)
#else
#define RS_IMAGE_INDEX_MAX ((size_t)2 * 1024 * 1024 * 1024 - 1)
#endif

struct rs_image_writer {
    int                  content_fd;   /* the unlinked temporary */
    struct rs_tar_writer tar;
    char                *dest;
    const char *const   *recipients;   /* public key files to encrypt to; see pgp.h */
    size_t               nrecipients;
    /* Paths that go into the kit as well as the files: each exactly, or, if
     * it ends in a slash, everything beneath it. */
    const char *const   *kit;
    size_t               nkit;
    struct {
        uint64_t offset;   /* in the content, where a kit member starts */
        uint64_t length;
    }                   *spans;
    size_t               nspans;
    const char          *sign_with;    /* a secret key file, or NULL; see pgp.h */
    const char          *sign_pq;      /* a second, post-quantum key, or NULL (sign.h) */
    struct rs_pgp_signer signer;       /* who signed it, once it is */
    struct rs_pgp_signer signer_pq;    /* who signed RS_IMAGE_SIG_PQ_PART, if sign_pq did */
};

/* Stages the content of images being written in `dir` rather than beside
 * them (--tmpdir): an image written to a network share then costs the share
 * only the image. NULL goes back to beside them. */
void rs_image_set_stage_dir(const char *dir);

/* Creates the temporary content file beside `dest`. */
bool rs_image_begin(struct rs_image_writer *iw, const char *dest, struct rs_buf *err);

/* The rs_store_fn for rs_scan; `ctx` is the rs_image_writer. */
bool rs_image_store(void *ctx, struct rs_entry *e, int fd, const struct stat *st,
                    struct rs_buf *err);

/* Whether `path` is one of `list`, or beneath one of them that ends in a
 * slash: how the kit is chosen. */
bool rs_image_in_list(const char *path, const char *const *list, size_t n);

/* "/etc/hosts" -> "restate/files/etc/hosts"; "/" -> "restate/files". */
char *rs_image_member_name(const char *path);

/* The tar member for `e`, named `name`, with `size` bytes of data if it is a
 * regular file; false for a device node, which an image does not archive. */
bool rs_image_member(const struct rs_entry *e, const char *name, uint64_t size,
                     struct rs_tar_member *m);

/*
 * Copies exactly `size` bytes of `fd` into `tar` -- the tar header has
 * already promised that many -- hashing exactly what is stored into e->hash.
 * A file that grows while it is read is kept as it was when the copy began;
 * one that shrinks, or whose read fails, is padded with zeros and its digest
 * marked unreadable. False only if `tar` could not be written.
 */
bool rs_image_copy_file(struct rs_tar_writer *tar, struct rs_entry *e, int fd, uint64_t size);
/* Hands what rs_image_copy_file copies to `tap` as well, until it is called
 * again with NULL: how a scan checks a file against its package in the same
 * read that stores it. */
void rs_image_copy_tap(void (*tap)(void *ctx, const void *data, size_t n), void *ctx);

/* Writes the image: the index, then the content. Discards everything on
 * failure, and in every case releases the writer. */
bool rs_image_finish(struct rs_image_writer *iw, const struct rs_index *ix,
                     struct rs_buf *err);
void rs_image_abort(struct rs_image_writer *iw);

/*
 * An image's files, as a tar stream to read member by member: from an image
 * in parts, the files part alone -- its bytes, and no more, written into
 * gzip (or gpg) as reading makes room for them, so neither ever reads past
 * it -- and from an image made before 1.1, the one stream, index.json first.
 * No process but gzip and gpg: the part is fed from the reading loop itself.
 */
struct rs_repo;
struct rs_repo_stream;

struct rs_image_stream {
    int            fd;         /* gzip's output: the tar stream */
    int            image_fd;
    struct rs_gzip gz;
    struct rs_pgp  pg;
    bool           sealed;
    int            feed;       /* the pipe into gzip or gpg, or -1 */
    uint64_t       feed_at;    /* where the part's next bytes are in the image */
    uint64_t       feed_left;
    bool           feed_failed;
    unsigned char  chunk[65536];
    size_t         chunk_len;
    size_t         chunk_pos;
    /* A snapshot in a repository (repo.h), read instead of an image. */
    struct rs_repo        *repo;
    struct rs_repo_stream *snapshot;
    struct rs_index       *snapshot_ix;
};

bool rs_image_open_files(const char *path, struct rs_image_stream *s, struct rs_buf *err);
/* The files, with only those `include`'s patterns cover read where that saves
 * reading: from a snapshot in a repository, whose other packs are not opened.
 * What is not covered may still be in the stream, as an image file's always
 * is, for the reader to pass over; every directory, symlink and FIFO is.
 * `ix`, if not NULL, is the snapshot's index, read already -- and held, as it
 * is, until the stream is closed -- so that it is not read again. `skip`, if
 * not NULL, is per entry of `ix`: a file a snapshot's stream leaves out, its
 * content read already (an image file's is there to pass over). */
bool rs_image_open_files_matching(const char *path, const struct rs_index *ix,
                                  const char *const *include, size_t ninclude,
                                  const bool *skip, struct rs_image_stream *s,
                                  struct rs_buf *err);
/* The kit, the same way; an image from before 1.1 has none. */
bool rs_image_open_kit(const char *path, const struct rs_index *ix, struct rs_image_stream *s,
                       struct rs_buf *err);
/* Up to `n` bytes of the tar stream: how many, 0 at its end, -1 on error. */
ssize_t rs_image_read_files(struct rs_image_stream *s, void *buf, size_t n);
/* Stops everything, and with `abandon` does not mind how: true if gzip and
 * gpg finished cleanly and the whole part was fed to them. */
bool rs_image_close_files(struct rs_image_stream *s, bool abandon, struct rs_buf *err);

/*
 * The shell command that unpacks one part of `image` (RS_IMAGE_KIT_PART or
 * RS_IMAGE_FILES_PART) into `dest`, as it was: "tar -xOf IMAGE PART | tar
 * -xzpf - --numeric-owner -C DEST --strip-components=2", then `extra`, if any,
 * as further arguments to the second tar.
 */
void rs_image_part_command(struct rs_buf *out, const char *image, const char *part,
                           const char *dest, const char *extra);

/*
 * The shell command that puts `image`'s files back under `dest` ("/" on the
 * system itself, "/target" from an installer): `restate restore`, as the
 * image's kit put it back under `dest` -- in /usr/local/sbin, /usr/local/bin,
 * /usr/sbin or /usr/bin -- or, if none is there, the files part unpacked with
 * tar, as rs_image_part_command does it, without restore's checks or its
 * merging of the accounts, and saying so. `fstab` leaves
 * /etc/fstab and /etc/crypttab out, for an installer that formatted the
 * volumes itself. `trust`, where given, goes on restore's command line as it
 * is: "--trusted-key /tmp/key.gpg", or "--allow-unverified". `as`, where
 * given, restores a copy of the machine named that (restore --as), keeping
 * the network the installer gave it (/etc/netplan): tar cannot, so with no
 * restate in the kit the command then fails, saying why. An incomplete
 * restore (some files refused, exit 3) is said, not taken as failure;
 * anything worse fails the command.
 */
void rs_image_restore_command(struct rs_buf *out, const char *image, const char *dest,
                              bool fstab, const char *trust, const char *as);

/*
 * The index part of the image at `path` as stored, into `index_part`, and its
 * signature, into `sig` -- left empty if it has none. False, with the reason
 * in `err`, if it is not an image in parts (a bare index, an image from
 * before 1.1), which cannot be signed.
 */
bool rs_image_signed_bytes(const char *path, struct rs_buf *index_part, struct rs_buf *sig,
                           struct rs_buf *err);

/* Adds the signature `sig` to the image at `path`, in place, as its last
 * member. Refused if it has one already. */
bool rs_image_add_signature(const char *path, const void *sig, size_t len, struct rs_buf *err);

/* The second, post-quantum signature of the image or snapshot at `path`
 * (RS_IMAGE_SIG_PQ_PART, a snapshot's index.sig.pq) into `sig`, left empty
 * if it has none; and adding one, refused if it has one already. */
bool rs_image_signature_pq(const char *path, struct rs_buf *sig, struct rs_buf *err);
bool rs_image_add_signature_pq(const char *path, const void *sig, size_t len,
                               struct rs_buf *err);

/* restate sign's replacing, in a repository's snapshot only (an image's
 * index is never rewritten): `sig` in place of the signature there, in
 * index.sig or, `second`, index.sig.pq. False, with why. */
bool rs_image_replace_signature(const char *path, bool second, const void *sig, size_t len,
                                struct rs_buf *err);

/* What was found of one of an image's or snapshot's signatures, and made of
 * it: sig[0] its index.sig, sig[1] its index.sig.pq (5.4). */
struct rs_image_sig {
    bool                 present;
    bool                 post_quantum;  /* restate's own (sign.h), not OpenPGP */
    bool                 checked;       /* judged: a key of its kind was trusted */
    bool                 good;
    char                 issuer[65];    /* the key it names, unchecked; "" if none */
    struct rs_pgp_signer signer;        /* who made it, when good */
};
struct rs_image_sigs {
    struct rs_image_sig sig[2];
};

/*
 * rs_image_trusted, saying of each signature what it found in `sigs` (NULL
 * for none). Signed once, the signature is judged by the keys given as it
 * always was. Signed twice, each signature is judged by the trusted keys of
 * its kind if any are given, every one judged has to be good -- a bad one
 * is not outvoted -- and at least one has to be judged; `signer` is then
 * the post-quantum signer if that one was judged, else the OpenPGP one.
 */
bool rs_image_trust(const char *path, const char *const *trusted, size_t n,
                    struct rs_image_sigs *sigs, struct rs_pgp_signer *signer,
                    char digest[RS_SHA256_HEX_SIZE], struct rs_buf *why);

/*
 * rs_image_trust of what has been read already: the index part, its
 * signature and its post-quantum second (each empty if there is none).
 * Nothing is read: a snapshot's, through restate-proxy, is not asked for
 * again.
 */
bool rs_image_trust_bytes(const struct rs_buf *index_part, const struct rs_buf *sig,
                          const struct rs_buf *sig_pq, const char *const *trusted, size_t n,
                          struct rs_image_sigs *sigs, struct rs_pgp_signer *signer,
                          char digest[RS_SHA256_HEX_SIZE], struct rs_buf *why);

/*
 * Whether the image at `path` is signed by one of the keys in the files
 * `trusted` (gpg --export, armored or not). True, with who signed it in
 * `signer`, if it is; otherwise false, and why not in `why`: "it is not
 * signed", "signed by a key that is not given (ID ...)", "a bad signature".
 * With no keys at all, a signed image is said to be signed by a key not
 * given, which names it. The SHA-256 of the index part it checked goes into
 * `digest`, to be matched with the index read (rs_index.part_sha256): the
 * same bytes, not the same file, are what was checked.
 */
bool rs_image_trusted(const char *path, const char *const *trusted, size_t n,
                      struct rs_pgp_signer *signer, char digest[RS_SHA256_HEX_SIZE],
                      struct rs_buf *why);

/*
 * Whether the restate that wrote an index of version `version` knows
 * restore's --allow-unverified and --trusted-key: a restore command for
 * its image, run by the restate in its kit, must not pass them to one that
 * does not.
 */
bool rs_image_knows_trust(const char *version);

/*
 * Writes the snapshot `ref` ("REPO::NAME", repo.h), whose index is `ix`, as
 * an image through `iw` -- begun with rs_image_begin, its recipients and its
 * signing key set as for a capture -- with the kit the snapshot had. Each
 * file is checked against its digest on the way, and the export fails if
 * one does not match or is not there: an image is only as good as the
 * repository it came from. Releases the writer whatever happens.
 */
bool rs_image_export(const char *ref, struct rs_index *ix, struct rs_image_writer *iw,
                     struct rs_buf *err);

/*
 * Reads an index from `path`: an image -- in parts, or from before 1.1 one
 * gzip'd stream -- a snapshot in a repository (repo.h), or a bare index.json,
 * and sets ix->in_parts for an image in parts or a snapshot. "-" is standard
 * input, which must be a bare index -- a stream cannot be handed to gzip
 * after its first bytes are read.
 */
bool rs_index_load(struct rs_index *ix, const char *path, struct rs_buf *err);

#endif /* RESTATE_IMAGE_H */
