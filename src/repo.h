/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * A repository: captures kept together, each piece of content stored once.
 *
 * An image holds everything it keeps, so a nightly capture writes the whole
 * machine every night, and a week of them is seven copies of it. A
 * repository is a directory instead, made by `restate init`, which capture
 * -o adds a snapshot to:
 *
 *   restate-repository           "restate-repository 2", "id HEX" -- which
 *                                names this machine's cache of it -- and
 *                                "encrypted" for one that is
 *   chunk-key                    an encrypted repository's: the key its chunk
 *                                boundaries follow, encrypted to its keys
 *   chunk-key.TIME-N             the same key, sealed to newer keys by a capture
 *                                given them; a prune keeps only the newest copy
 *   lock                         held by a capture, or a prune, while it runs
 *   readers                      held shared by whatever reads a snapshot's
 *                                content, and by a prune alone
 *   packs/NAME.tar.gz            content: a gzip'd tar of chunks named 1, 2,
 *                                3, ... in the order they were written
 *   packs/NAME.idx               which of them is which: "restate-pack 2",
 *                                then "MEMBER SHA256 SIZE" per chunk, or
 *                                "MEMBER - SIZE" for one stored for nothing;
 *                                and "= SHA256 SIZE CHUNK CHUNK ..." for a
 *                                file of more than one chunk
 *   snapshots/NAME/index.json.gz the capture's index, exactly as an image's
 *   snapshots/NAME/index.sig     its signature, if it is signed
 *   snapshots/NAME/kit           the paths in the kit, one per line
 *   snapshots/NAME/info          a summary, for `restate snapshots`
 *
 * Chunks: a file is cut where its content says to -- a rolling hash over it,
 * FastCDC's, cut where the hash's top bits are zero, so chunks average a
 * mebibyte -- and each chunk is stored only if no pack has it already. A
 * file that changes a little, a disk image, then costs the chunks around
 * what changed, not the file again: an insertion moves only the cuts near
 * it. A file smaller than a chunk's minimum is a chunk itself, whose digest
 * is the file's, and a pack written by restate 1.3.0 -- whole files, a
 * chunk each, under "restate-pack 1" -- is read as one.
 *
 * Encrypted: `restate init --encrypt-to KEY` makes a repository whose packs,
 * their .idx files and each snapshot's files are encrypted to the OpenPGP
 * public keys given -- gpg after gzip, as an image's parts are -- so it can
 * sit on storage that is not trusted. The keys are never taken from the
 * repository, where whoever holds the storage could swap in their own: a
 * capture or prune into it is given them with --encrypt-to each time. A
 * capture needs no secret key: what it needs to know of what is already
 * there -- the .idx files, and the last snapshot's index -- it keeps in this
 * machine's cache of the repository (/var/cache/restate/repositories/ID),
 * as it writes them, and decrypts only what it does not have, if it can.
 * Restoring, and pruning what the cache does not cover, need the secret key.
 * Its chunks are cut where a key of its own says (chunk-key), not where
 * anyone could work out: the sizes of encrypted chunks then say nothing
 * about which known files it holds.
 *
 * Incremental runs: a file whose size, mtime, ctime and inode are what the
 * last snapshot recorded is not read at all (scan.h), as `git status` and
 * rsync trust the same things, so a capture after the first takes as long as
 * what changed.
 *
 * Every step is written beside its final name and renamed into place: a pack
 * is not counted until its .idx is there, and a snapshot is not there until
 * its directory is renamed into place, last, once its content is all on
 * disk. A capture that is interrupted leaves temporary files, which prune
 * clears, and nothing that looks finished.
 *
 * A snapshot is named "REPO::NAME" -- or "REPO" alone for the newest -- and
 * everything that reads an image reads one (image.c): its index, its kit,
 * its files, its signature. The content comes as a tar stream like an
 * image's files part, made from the chunks: files in the order their first
 * chunk was written, from a few packs open at once, each read forward, so
 * a restore reads each pack about once.
 */
#ifndef RESTATE_REPO_H
#define RESTATE_REPO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "index.h"
#include "json.h"
#include "pgp.h"
#include "util.h"

#define RS_REPO_MARKER   "restate-repository"
#define RS_REPO_CHUNK_KEY "chunk-key"
/* A pack is closed once this much has been written into it, before gzip:
 * small enough that reading one for a single chunk is quick. */
#define RS_REPO_PACK_SIZE ((uint64_t)32 * 1024 * 1024)
/* gzip begins again at the first member after each this much, and the pack's
 * .seek says where in the file each such member starts: so a pack can be read
 * from near the member wanted, not only from its start. */
#define RS_REPO_SEGMENT_SIZE ((uint64_t)2 * 1024 * 1024)
/* Chunks: at least, about, and at most this many bytes. */
#define RS_REPO_CHUNK_MIN ((size_t)256 * 1024)
#define RS_REPO_CHUNK_AVG ((size_t)1024 * 1024)
#define RS_REPO_CHUNK_MAX ((size_t)4 * 1024 * 1024)
/* What separates a repository from a snapshot's name in a reference. */
#define RS_REPO_SEP      "::"

/* How a repository is opened: to read a snapshot's content, to add one, or
 * to prune -- which nothing else may be doing. */
enum rs_repo_lock {
    RS_REPO_LOOK = 0,   /* the index and the list of snapshots only */
    RS_REPO_READ,
    RS_REPO_WRITE,
    RS_REPO_PRUNE,
    /* As RS_REPO_WRITE, for capture --append-only: refused where adding a
     * snapshot would mean changing a file already there (making a version 1
     * repository version 2). A capture otherwise only ever adds files. */
    RS_REPO_APPEND,
    /* As RS_REPO_APPEND, with no lock taken: for a process whose lock
     * another holds for it, all the while it has the repository open --
     * restate-proxy's, whose listener holds a capture's session's lock. */
    RS_REPO_HELD,
    /* restate rekey: as RS_REPO_PRUNE where the repository is local; through
     * restate-proxy, a rekey session, whose lock the proxy takes. */
    RS_REPO_REKEY
};

struct rs_repo;

/* Makes an empty repository at `dir`, which must not exist or be empty;
 * encrypted if `encrypted`. */
bool rs_repo_init(const char *dir, bool encrypted, struct rs_buf *err);
/* The same, encrypted to `recips` (`n` of them, all of one kind): marked as
 * holding post-quantum sealed files from the start when they are restate's
 * post-quantum keys, so the first such file needs no change to the marker. */
bool rs_repo_init_for(const char *dir, const char *const *recips, size_t n, struct rs_buf *err);

/* Whether `dir` is a repository, and whether it is an encrypted one. */
bool rs_repo_is(const char *dir);
bool rs_repo_dir_encrypted(const char *dir);

/*
 * Whether `ref` names a snapshot: "REPO::NAME", or a repository alone for its
 * newest. The repository's directory into *dir and the name into *name --
 * NULL for the newest -- both the caller's to free.
 */
bool rs_repo_ref(const char *ref, char **dir, char **name);

/* Whether `name` is one a snapshot could have: letters, digits, '.', '-' and
 * '_', not starting with '.', at most 64 of them. */
bool rs_repo_name_valid(const char *name);

/* Opens the repository at `dir`, locked as `lock` says. NULL on failure, with
 * *busy set if something else holds the lock. */
struct rs_repo *rs_repo_open(const char *dir, enum rs_repo_lock lock, bool *busy,
                             struct rs_buf *err);
void            rs_repo_close(struct rs_repo *r);
/* While on, a repository behind restate-proxy opened to look or read is kept
 * open once its last opener closes it, and given again to the next to open
 * it: one session, its files fetched once, for a run that opens it again and
 * again (restore). Turned off, one no one has open is closed. */
void            rs_repo_keep_remote(bool on);
/* While on, the repository kept is kept as a look, not a read: for a run
 * that reads only indexes (restore --plan). Set before the first open. */
void            rs_repo_keep_remote_look(bool on);
const char     *rs_repo_dir(const struct rs_repo *r);
bool            rs_repo_encrypted(const struct rs_repo *r);
/* This machine's cache of an encrypted repository: its directory, NULL for a
 * repository that is not encrypted (or a user with nowhere to keep one), and
 * the bytes of the files in it, 0 while it has none. */
const char     *rs_repo_cache_path(const struct rs_repo *r);
uint64_t        rs_repo_cache_bytes(const struct rs_repo *r);
/* The public key files what is written is encrypted to, for an encrypted
 * repository: borrowed, and needed by a writer and by a prune's rewrites. */
void            rs_repo_set_recipients(struct rs_repo *r, const char *const *recips, size_t n);
/* What a prune asks, at each point it could stop and leave the repository
 * whole, whether to stop there: NULL, the default, for never. */
void            rs_repo_set_stop(struct rs_repo *r, bool (*stop)(void));
/* restate rekey --rewrap: a rekey seals again, to the keys it is given, each
 * file sealed already to post-quantum keys that are not just those --
 * opened with the secret keys held (--decrypt-with), its data unchanged. */
void            rs_repo_set_rewrap(struct rs_repo *r, bool rewrap);
/*
 * --no-lock: whether a repository opened RS_REPO_READ is read without its
 * readers lock, for one that cannot be written -- a read-only mount in a
 * recovery, where the lock file cannot be made. Each such open warns that
 * a prune on the storage host is then not kept out. The other locks are
 * taken whatever this says: nothing that writes a repository skips them.
 */
void            rs_repo_set_no_lock(bool no_lock);

/* The snapshots, oldest first; the caller frees them with rs_repo_free_names. */
char **rs_repo_snapshots(const struct rs_repo *r, size_t *n);
void   rs_repo_free_names(char **names, size_t n);

/* `name`, or the newest snapshot if it is NULL, as a snapshot that exists;
 * NULL, saying why, if there is none. */
char *rs_repo_resolve(struct rs_repo *r, const char *name, struct rs_buf *err);

/* A snapshot's index as stored -- what its signature covers -- and its
 * signature, left empty if it has none. */
bool rs_repo_index_bytes(const struct rs_repo *r, const char *name, struct rs_buf *gz,
                         struct rs_buf *sig, struct rs_buf *err);
/* A snapshot's index, read; ix->part_sha256 is the digest of its bytes. */
bool rs_repo_load_index(struct rs_repo *r, const char *name, struct rs_index *ix,
                        struct rs_buf *err);
/* The same from this machine's cache, where it has it -- for a capture and a
 * prune, which trust it: the index it wrote, kept as it wrote it -- else as
 * rs_repo_load_index reads it. */
bool rs_repo_load_index_cached(struct rs_repo *r, const char *name, struct rs_index *ix,
                               struct rs_buf *err);
/* Signs a snapshot that is not signed yet. */
bool rs_repo_add_signature(struct rs_repo *r, const char *name, const void *sig, size_t len,
                           struct rs_buf *err);

/* A snapshot signed twice (5.4) has its OpenPGP signature in index.sig, as
 * any has, and its post-quantum one in a file of its own beside it, which a
 * restate before 5.4 passes over: it goes on checking index.sig. */
#define RS_REPO_SIG_PQ "index.sig.pq"
/* That second signature, left empty if there is none. */
bool rs_repo_index_sig_pq(const struct rs_repo *r, const char *name, struct rs_buf *sig,
                          struct rs_buf *err);
/* Adds it, to a snapshot that has none yet. */
bool rs_repo_add_signature_pq(struct rs_repo *r, const char *name, const void *sig, size_t len,
                              struct rs_buf *err);
/* The paths in a snapshot's kit. */
bool rs_repo_kit(const struct rs_repo *r, const char *name, char ***paths, size_t *n,
                 struct rs_buf *err);
/* A snapshot's summary: what capture wrote in its info file. */
bool rs_repo_info(const struct rs_repo *r, const char *name, struct rs_jval *info,
                  struct rs_buf *err);

/* ------------------------------------------------------------------------- */
/* Adding a snapshot                                                         */
/* ------------------------------------------------------------------------- */

struct rs_repo_writer;

/* What a snapshot added. */
struct rs_repo_written {
    char                *name;
    uint64_t             objects;   /* files with content that was new */
    uint64_t             bytes;     /* the new content's size, before gzip */
    struct rs_pgp_signer signer;    /* who signed it, if it was */
    struct rs_pgp_signer signer_pq; /* who signed index.sig.pq, if a second key did */
};

/* NULL, saying why, where the keys given (rs_repo_set_recipients) do not
 * suit the repository: none for an encrypted one, or some for one that is
 * not. */
struct rs_repo_writer *rs_repo_writer_begin(struct rs_repo *r, struct rs_buf *err);
/* The paths that are the snapshot's kit, as for an image (image.h). */
void rs_repo_writer_kit(struct rs_repo_writer *w, const char *const *kit, size_t n);
/* The rs_store_fn for rs_scan; `ctx` is the writer. A regular file with `fd`
 * -1 is one whose content the repository has already (rs_repo_have). */
bool rs_repo_store(void *ctx, struct rs_entry *e, int fd, const struct stat *st,
                   struct rs_buf *err);
/* Whether the repository holds content with the digest `hash`. */
bool rs_repo_have(const void *ctx, const char hash[RS_SHA256_HEX_SIZE]);
/* Writes the snapshot, signed with the secret key in `sign_with` if it is
 * not NULL -- and, if `sign_pq` is not NULL, with that post-quantum key too,
 * into RS_REPO_SIG_PQ -- and releases the writer whatever happens. */
bool rs_repo_writer_finish(struct rs_repo_writer *w, const struct rs_index *ix,
                           const char *sign_with, const char *sign_pq,
                           struct rs_repo_written *out, struct rs_buf *err);
/* Discards everything written, and releases the writer. */
void rs_repo_writer_abort(struct rs_repo_writer *w);

/* ------------------------------------------------------------------------- */
/* Reading a snapshot's content                                              */
/* ------------------------------------------------------------------------- */

struct rs_repo_stream;

/*
 * The content of the snapshot whose index is `ix`, as a tar stream of
 * members named as an image's files part names them: the directories,
 * symlinks and FIFOs, then the files in the order their content was
 * written, then the end of the archive. With `only` not NULL, just the
 * entries at or beneath those paths (as the kit is chosen). A file the packs
 * do not have all of is left out, for whoever reads the stream to find
 * missing; one whose pack cannot be read, found only on the way, is sent as
 * zeros after what could be read, with a warning, for restore to refuse.
 */
struct rs_repo_stream *rs_repo_stream_open(struct rs_repo *r, const struct rs_index *ix,
                                           const char *const *only, size_t nonly,
                                           struct rs_buf *err);
/* The same, with only the files `include`'s patterns cover (rs_glob_covers)
 * read from the packs, and none when `ninclude` is 0 means every file; every
 * directory, symlink and FIFO is in the stream whatever the patterns, so the
 * ones above a file are there to be put back with it. `skip`, if not NULL,
 * is per entry of `ix`: a file not sent at all, its content read already. */
struct rs_repo_stream *rs_repo_stream_open_matching(struct rs_repo *r, const struct rs_index *ix,
                                                    const char *const *only, size_t nonly,
                                                    const char *const *include,
                                                    size_t ninclude, const bool *skip,
                                                    struct rs_buf *err);
/* Up to `n` bytes of the stream: how many, 0 at its end, -1 on an error. */
ssize_t rs_repo_stream_read(struct rs_repo_stream *s, void *buf, size_t n);
/* True if every pack read was read cleanly. */
bool    rs_repo_stream_close(struct rs_repo_stream *s, struct rs_buf *err);

/* ------------------------------------------------------------------------- */
/* Pruning                                                                   */
/* ------------------------------------------------------------------------- */

/* How many to keep, counting back from the newest: the newest `last`, and
 * the newest of each of the most recent `daily` days, `weekly` ISO weeks,
 * `monthly` months and `yearly` years that have one. */
struct rs_repo_keep {
    unsigned           last;
    unsigned           daily;
    unsigned           weekly;
    unsigned           monthly;
    unsigned           yearly;
    const char *const *held;    /* kept whatever the rest say: a legal hold */
    size_t             nheld;
};

/* Which of the snapshots `names` (oldest first, as rs_repo_snapshots gives
 * them) to keep, into kept[i]. A name that is not a time is always kept, and
 * so is one keep->held names. The held are kept as well as what the rest
 * choose, and count toward none of them. */
void rs_repo_choose(char *const *names, size_t n, const struct rs_repo_keep *keep, bool *kept);

struct rs_repo_pruned {
    char   **dropped;         /* the snapshots dropped, or that would be */
    size_t   ndropped;
    size_t   packs_removed;
    size_t   packs_rewritten;
    size_t   packs_left;      /* worth rewriting, but encrypted, and no keys given */
    uint64_t bytes_freed;     /* on disk */
    bool     stopped;         /* asked to stop (rs_repo_set_stop) before the end */
};

/* Drops the snapshots `keep` does not keep, then the content no remaining
 * one refers to; with `dry_run`, only says which. A pack whose .idx cannot
 * be read stops it removing any content. It writes each remaining snapshot's
 * pack list again, and a .sum for each pack that has none. Asked to stop, it
 * stops between one snapshot or pack and the next, with out->dropped saying
 * only what went; it still writes again the lists that a pack it rewrote
 * changed, and leaves the rest for the next prune. */
bool rs_repo_prune(struct rs_repo *r, const struct rs_repo_keep *keep, bool dry_run,
                   struct rs_repo_pruned *out, struct rs_buf *err);
/*
 * The same without reading any index -- so without the secret key of an
 * encrypted repository, or this machine's cache of it: the snapshots are
 * dropped, and then each pack that no snapshot left lists in its pack list,
 * whole. A pack only partly needed is kept as it is. Refused, with nothing
 * removed, if a snapshot that is kept has no pack list. It stops as
 * rs_repo_prune does, and removes no pack once a snapshot it drops is left.
 */
bool rs_repo_prune_whole(struct rs_repo *r, const struct rs_repo_keep *keep, bool dry_run,
                         struct rs_repo_pruned *out, struct rs_buf *err);
void rs_repo_pruned_free(struct rs_repo_pruned *p);

/*
 * Writes again each pack that has no .seek -- every pack restate wrote before
 * 2.0.0.8 -- so it can be read from the middle; what no snapshot needs is
 * dropped on the way, as rs_repo_prune drops it, and every snapshot is kept.
 * With `dry_run`, only counts them, into out->packs_rewritten. Refused for
 * an encrypted repository, whose packs gpg reads only from their start. It
 * stops as rs_repo_prune does; what it has written by then is kept, and the
 * next repack goes on from there.
 */
bool rs_repo_repack(struct rs_repo *r, bool dry_run, struct rs_repo_pruned *out,
                    struct rs_buf *err);

/* ------------------------------------------------------------------------- */
/* Protecting what is finished                                               */
/* ------------------------------------------------------------------------- */

struct rs_repo_protected {
    size_t files;        /* finished files made the owner's, 0440 */
    size_t snapshots;    /* snapshots with anything made so, each 0550 */
    size_t dirs;         /* the repository, packs and snapshots made shared */
    size_t unchanged;    /* files and directories that were so already */
    size_t waited_for;   /* files the file server had lent out, waited for */
    char **failed;       /* "PATH: why", for each that could not be made so */
    size_t nfailed;
};

/*
 * Makes what is finished in the repository at `dir` -- each pack whose .idx
 * is there, each snapshot under its own name, the chunk key -- `owner`'s and
 * `group`'s and read-only: files 0440, a snapshot's directory 0550, and on
 * Linux immutable. The repository, packs/ and snapshots/ become `owner`'s
 * and `group`'s, so that the group adds to them, and removes only what is
 * its own: what it has not finished. On Linux they are 0770, the repository
 * append-only; with NFSv4 ACLs, 0770 and an ACL; otherwise 1770, sticky. The
 * marker, the lock and readers, which a capture or a restore opens as its
 * own, are left as they are, and so is anything being written. Run as root
 * on the storage, with `owner` 0, it leaves the machines a share maps into
 * `group` able to add snapshots, and to read them, and unable to change or
 * remove any that are there.
 *
 * Only what is not so already is changed. Never through a symlink, and never
 * a file with a second name: what the machines could plant there, root
 * would otherwise give away. False, saying why, only if `dir` is not a
 * repository that can be opened, or on Linux cannot be made append-only (not
 * as root, or on a filesystem without the flag), with nothing changed; each
 * thing that could not be protected is in out->failed.
 */
bool rs_repo_protect(const char *dir, uid_t owner, gid_t group, struct rs_repo_protected *out,
                     struct rs_buf *err);
void rs_repo_protected_free(struct rs_repo_protected *p);

/* ------------------------------------------------------------------------- */
/* Usage, and copying                                                        */
/* ------------------------------------------------------------------------- */

struct rs_repo_snapshot_usage {
    char    *name;
    bool     listed;         /* it has a pack list; without one, nothing below is known */
    uint64_t bytes;          /* the packs it needs, on disk */
    uint64_t unique_bytes;   /* of those, the packs no other snapshot needs: what dropping it
                              * frees */
    uint64_t new_bytes;      /* of those, the packs no older snapshot needs: what it added */
};

struct rs_repo_usage {
    uint64_t                       bytes;        /* everything in the repository, on disk */
    uint64_t                       pack_bytes;   /* of that, the packs */
    size_t                         packs;
    struct rs_repo_snapshot_usage *snapshots;    /* oldest first */
    size_t                         nsnapshots;
};

/* What the repository holds, and what each snapshot needs of it, from the
 * sizes of its files and the snapshots' pack lists alone: no pack or index
 * is read, so no key is needed. */
void rs_repo_du(struct rs_repo *r, struct rs_repo_usage *out);
void rs_repo_usage_free(struct rs_repo_usage *u);

/* A key the repository's files are encrypted to, and which files. */
struct rs_repo_key_use {
    char     id[17];        /* its key id: 16 upper-case hex digits, all zeros for
                             * a recipient a file leaves anonymous */
    size_t   packs;         /* the packs with a file encrypted to it */
    uint64_t bytes;         /* those packs, on disk */
    char   **snapshots;     /* the snapshots with a file of their own encrypted to it */
    size_t   nsnapshots;
    bool     chunk_key;     /* the chunking key is encrypted to it */
    bool     post_quantum;  /* a key restate keygen made (seal.h), not an OpenPGP key */
};

struct rs_repo_keys {
    struct rs_repo_key_use *keys;     /* in the order they are first met */
    size_t                  nkeys;
    size_t                  files;    /* files encrypted to a key named here */
    size_t                  files_post_quantum; /* of them, sealed to post-quantum keys */
    size_t                  unreadable; /* encrypted files whose keys could not be read */
};

/*
 * rekey: each file encrypted to OpenPGP keys -- its session key wrapped with
 * RSA -- sealed instead to post-quantum keys, without decrypting anything
 * but that key: the file's session key put in a sealed header (seal.h's
 * RS_SEAL_OPENPGP) and its OpenPGP data packet kept as it was, byte for byte.
 */
#define RS_REKEY_AGES 7               /* 0, 30, 60, 90, 120, 150 and 180 days on */
#define RS_REKEY_FAILURES_SHOWN 8

struct rs_repo_rekeyed {
    size_t   files;      /* rekeyed, or with a dry run to be */
    uint64_t bytes;      /* their size, which a rekey writes again */
    size_t   already;    /* sealed to post-quantum keys already */
    size_t   left;       /* encrypted to a passphrase alone, which this leaves */
    size_t   failed;     /* that could not be: their keys not given, or damaged */
    char    *failures[RS_REKEY_FAILURES_SHOWN];  /* the first, and why */
    size_t   nfailures;
    struct {
        size_t   files;
        uint64_t bytes;
    } ages[RS_REKEY_AGES];   /* a dry run's: by days since each was written */
    int64_t  oldest;     /* a dry run's: the oldest and newest written, or 0 */
    int64_t  newest;
    bool     stopped;    /* by a signal: a rerun goes on from there */
    bool     removed;    /* --drop-undo's: the journal's directory, emptied */
    /* Snapshots that are signed and whose index a rekey rewrites (with a dry
     * run, would): re-signed, their signatures dropped (--drop-signatures),
     * and of those to be, how many have a signature of each kind no key was
     * given for. */
    size_t   signed_;
    size_t   resigned;
    size_t   dropped;
    size_t   unkeyed_openpgp;
    size_t   unkeyed_post_quantum;
    /* Through restate-proxy, where its account could not replace them
     * (6.0): staged for the storage host's root to apply (rekey --apply);
     * and --undo's, staged and not applied, discarded. */
    size_t   staged;
    /* On the storage host: packs rekeyed already whose .sum an older
     * restate's rekey left saying what they were, written again (with a dry
     * run, to be). */
    size_t   resummed;
    /* --rewrap's: of `files`, those sealed already to other post-quantum
     * keys, their headers made again for the keys given (with a dry run, to
     * be). */
    size_t   rewrapped;
};

/* Beside each other in a client's staging (STAGING/CLIENT): what rekeys
 * through restate-proxy replaced, and what they staged for root to apply. */
#define RS_REKEY_UNDO_DIR  "rekey-undo"
#define RS_REKEY_APPLY_DIR "rekey-apply"

/*
 * What a rekey does about signatures. A snapshot's signatures are over its
 * index as stored, which a rekey rewrites, so each one a rekey would leave
 * bad is checked against the key given for its kind -- it has to be a good
 * one by that key -- and made again over the new index, or with `drop`
 * removed. Without a key for a kind, and without `drop`, a rekey refuses
 * before it changes anything.
 */
struct rs_signing;
struct rs_repo_resigning {
    struct rs_signing *openpgp;
    struct rs_signing *post_quantum;
    bool               drop;
};

/*
 * restate-proxy's half of a rekey through it (docs/proxy-protocol.md,
 * "Rekeying"): `header`, `len` bytes a client sent, put in place of the
 * OpenPGP key packets of the file `name` -- a repository file's name, which
 * the caller has checked -- and its data packet kept as it is. The header has
 * to be a whole one of kind RS_SEAL_OPENPGP sealed only to keys among the
 * `nids` in `ids`; what it replaces is kept first under the directory `undo`
 * as `name` (NULL keeps nothing). The status the protocol answers with: 201
 * rekeyed, 200 rekeyed already, 403 a key not in `ids`, 404 no such file, 422
 * not a header, or not a file encrypted to OpenPGP keys, 507 or 500; why
 * into `err`. The repository is opened without its lock (RS_REPO_HELD),
 * which the session holds.
 */
int rs_repo_rekey_put(struct rs_repo *r, const char *name, const void *header, size_t len,
                      const char (*ids)[17], size_t nids, const char *undo, const char *apply,
                      struct rs_buf *err);

/*
 * restate-proxy's half of a rekey's signing: `sig`, `len` bytes, put in place
 * of `name`, a snapshot's index.sig or RS_REPO_SIG_PQ -- or with `len` 0 that
 * removed -- where the snapshot's index is a rekeyed one and the signature
 * is there. What it replaces is kept first under `undo`, as
 * rs_repo_rekey_put keeps key packets, unless something is kept already.
 * 201 put, 200 as it is already, 404 no such signature, 422 not a
 * signature or the index not rekeyed, 507 or 500; why into `err`.
 */
int rs_repo_resign_put(const struct rs_repo *r, const char *name, const void *sig,
                       size_t len, const char *undo, const char *apply, struct rs_buf *err);

/* Whether `name` is one rs_repo_resign_put takes: snapshots/NAME/index.sig or
 * snapshots/NAME/index.sig.pq. */
bool rs_repo_resign_name(const char *name);

/*
 * restate sign's replacing: the snapshot `name`'s signature in index.sig (or,
 * `second`, RS_REPO_SIG_PQ) written again as `sig`, `len` bytes, in place of
 * the one there. The caller has checked that the one there is the same key's
 * and no longer good. False, with why.
 */
bool rs_repo_replace_signature(struct rs_repo *r, const char *name, bool second, const void *sig,
                               size_t len, struct rs_buf *err);

/*
 * What rekeys through restate-proxy kept in `undo` put back (restate rekey
 * --undo, on the storage host): each file named there that is a rekeyed one
 * has its key packets again in place of its header, and what was kept of it
 * is removed; one pruned since, or put back already, is passed and its
 * keeping removed too. Counted into `out`: files put back, `already`, `left`
 * (pruned), `failed`. False, with why, only where nothing could be begun.
 */
bool rs_repo_rekey_undo(struct rs_repo *r, const char *undo, struct rs_repo_rekeyed *out,
                        struct rs_buf *err);

/*
 * The undo journal `undo` that rekeys through restate-proxy kept let go of
 * (restate rekey --drop-undo, on the storage host), once the rekey is done:
 * refused, with why, while any file of the repository still has its key
 * wrapped to OpenPGP. What was kept of each file now rekeyed, or pruned
 * since, is removed; of one that is not rekeyed now it is kept, and counted
 * failed. Counted into `out`: `files` and their `bytes` kept, `left` (pruned),
 * `failed`; `removed` if the journal's directory itself was removed,
 * nothing being left in it. Opened RS_REPO_PRUNE.
 */
bool rs_repo_rekey_drop_undo(struct rs_repo *r, const char *undo, struct rs_repo_rekeyed *out,
                             struct rs_buf *err);

/*
 * What rekeys through restate-proxy staged in `apply` (STAGING/CLIENT/
 * rekey-apply) put in place (restate rekey --apply, on the storage host, as
 * root), 6.0: where the proxy's account could not replace a file -- the
 * repository made ready for machines only to add to, or protected -- it
 * staged the header (or signature) instead and answered 202. Each header is
 * checked again, and the file to be as it was when it was staged (its key
 * packets those the undo journal beside `apply` kept), then put in place as
 * a local rekey puts one, through protect's flags, the file keeping its
 * owner, mode and flags. Counted into `out`: `files` and their `bytes`,
 * `already`, `left` (pruned), `failed`, signatures `resigned` and `dropped`.
 * What a rekey left beside a file is removed. False, with why, only where
 * nothing more could be done. Opened RS_REPO_PRUNE.
 */
bool rs_repo_rekey_apply(struct rs_repo *r, const char *apply, struct rs_repo_rekeyed *out,
                         struct rs_buf *err);

/*
 * Rekeys the repository -- or, `dry_run`, counts what it would, by age as of
 * `now` -- to the post-quantum public keys in the files `pubs`, with the
 * OpenPGP secret keys --decrypt-with gave. Opened RS_REPO_PRUNE (or
 * RS_REPO_LOOK for a dry run). Each file is replaced whole or not at all, and
 * one rekeyed already is passed, so a run stopped or failed part way goes on
 * where it was when run again. A file whose key is not held is counted and
 * passed. False, with why, only where nothing more can be done: the
 * repository's marker, or a file that cannot be put in place.
 */
bool rs_repo_rekey(struct rs_repo *r, const char *const *pubs, size_t n, bool dry_run,
                   int64_t now, struct rs_repo_rekeyed *out, struct rs_buf *err);
/* The same, doing what `sg` says about signatures (NULL: no key, no drop).
 * A rekey that would leave a signature bad that `sg` gives no key for, and
 * does not drop, is refused before anything is changed; through
 * restate-proxy, so is one with signatures to put that the proxy does not
 * take (before 5.5). A snapshot whose signature is not a good one by the
 * key given is passed, as a failure, and its index is not rekeyed. */
bool rs_repo_rekey_resigning(struct rs_repo *r, const char *const *pubs, size_t n, bool dry_run,
                             int64_t now, const struct rs_repo_resigning *sg,
                             struct rs_repo_rekeyed *out, struct rs_buf *err);
void rs_repo_rekeyed_free(struct rs_repo_rekeyed *k);

/* The keys the repository's packs, snapshots and chunking key are encrypted
 * to, read from the session keys at the head of each file, which say so in
 * the clear: no key is needed. A key no file is encrypted to any more is one
 * nothing in the repository needs to be read. */
void rs_repo_keys(struct rs_repo *r, struct rs_repo_keys *out);
void rs_repo_keys_free(struct rs_repo_keys *k);

struct rs_repo_copied {
    char    *name;            /* the snapshot */
    bool     already;         /* the destination had it, the same */
    bool     made;            /* the destination was made, as a repository like the source */
    size_t   packs_copied;
    size_t   packs_there;     /* the destination had them already */
    uint64_t bytes;           /* copied */
    /* From a repository rekeyed to post-quantum keys: files the destination
     * had, the same data with its OpenPGP key packets, given the source's
     * header -- or, through restate-proxy where its account cannot replace
     * them, staged for the storage host's root (rekey --apply). */
    size_t   rewrapped;
    size_t   staged;
};

/*
 * Copies the snapshot `name` (NULL: the newest) of `r` into the repository
 * at `dest` -- made, encrypted or not as `r` is, if it is not there -- with
 * the packs it needs that `dest` has not got: every file as it is, so an
 * encrypted one stays encrypted and nothing is decrypted. `dest` is locked
 * as a capture locks it. The packs are those the snapshot's pack list
 * names, or, for a snapshot without one, those its index needs, which then
 * has to be readable here.
 *
 * From a repository rekeyed to post-quantum keys (rs_repo_rekey), what
 * `dest` has already of the snapshot, its packs and its chunking key -- the
 * same data, with OpenPGP key packets where the source has a rekey's
 * header -- is given the source's header, as a rekey would, and a rekeyed
 * index the source's signatures: through restate-proxy in a rekey session
 * after the copy's, which its grant has to allow (operations = rekey, and
 * rekey_to for the keys).
 */
bool rs_repo_copy(struct rs_repo *r, const char *name, const char *dest,
                  struct rs_repo_copied *out, bool *busy, struct rs_buf *err);
void rs_repo_copied_free(struct rs_repo_copied *c);

/* ------------------------------------------------------------------------- */
/* Ingesting                                                                 */
/* ------------------------------------------------------------------------- */

/* What rs_repo_ingest did, added to across calls. */
struct rs_repo_ingested {
    size_t   packs_added;
    size_t   packs_there;      /* the same pack was there already */
    size_t   snapshots_added;
    size_t   snapshots_there;  /* the same snapshot was there already */
    uint64_t bytes;            /* copied in */
    /* Why the last call failed, where it is not that what it was given is
     * not valid: a different pack or snapshot has the name, or writing into
     * the repository failed, as this errno says (ENOSPC, say). */
    bool     taken;
    int      sys_errno;
};

/*
 * Puts one pack or snapshot written elsewhere into `r`, opened with
 * RS_REPO_WRITE, refusing anything that is not valid. `path` is a pack's
 * content, NAME.tar.gz, with its .sum and .idx (and any .seek) beside it,
 * or a snapshot's directory, NAME. Each is copied in under a name nothing
 * reads, checked there -- so what is checked is what goes in -- and renamed
 * into place, the pack's .idx last, so it counts all at once or not at all:
 *
 * - a pack's content is what its .sum says; in a repository that is not
 *   encrypted, its .idx and .seek can be read and its content is what its
 *   .idx says (encrypted, the storage has no key: the .sum is all there is,
 *   and the rest must be encrypted);
 * - a snapshot holds its index, kit, summary and pack list (and perhaps a
 *   signature), nothing else; every pack its list names is in `r`; and its
 *   index can be read, where `r` is not encrypted.
 *
 * The same pack or snapshot already there is nothing to do; a different one
 * under its name is refused. What `path` names is left as it is.
 */
bool rs_repo_ingest(struct rs_repo *r, const char *path, struct rs_repo_ingested *out,
                    struct rs_buf *err);

/*
 * The chunk key at `path`, written elsewhere, put in place in `r` as `name`
 * ("chunk-key" or "chunk-key.NAME") unless something of that name is there
 * already, which is kept: *placed says which. Refused unless `r` is
 * encrypted and it is a file encrypted as a chunk key is, no larger than
 * restate writes one; out->sys_errno as for rs_repo_ingest.
 */
bool rs_repo_ingest_chunk_key(struct rs_repo *r, const char *path, const char *name, bool *placed,
                              struct rs_repo_ingested *out, struct rs_buf *err);

/*
 * The pack `name` taken out of `r` again: its .idx first, so that nothing
 * counts it from then on, and then its other files. For what put it there
 * and then did not finish -- restate-proxy, ending a capture's session that
 * committed packs and no snapshot -- as a local capture that fails takes out
 * the packs it wrote.
 */
bool rs_repo_remove_pack(struct rs_repo *r, const char *name, struct rs_buf *err);

/* ------------------------------------------------------------------------- */
/* Checking                                                                  */
/* ------------------------------------------------------------------------- */

/* How to check. */
struct rs_repo_check_opts {
    bool        metadata_only;  /* no index read, no key needed: each pack against its .sum,
                                 * each snapshot's files and the packs its list names */
    const char *record;         /* a file of what was there at the last check, to report
                                 * what has been removed or changed since; then updated */
};

struct rs_repo_checked {
    size_t   packs;          /* read through */
    size_t   packs_bad;      /* not what their indexes say, or unreadable */
    uint64_t chunks;         /* checked against their digests */
    uint64_t bytes;          /* of content read */
    size_t   leftovers;      /* packs with no index: an interrupted capture's, which prune clears */
    size_t   snapshots;
    size_t   snapshots_bad;  /* an index or kit unreadable, or content not all there */
    uint64_t files;          /* the files with content the snapshots need */
    uint64_t missing;        /* of those, not whole in the repository */
    size_t   unsummed;       /* packs with no .sum: written before restate 2.0 */
    size_t   unlisted;       /* snapshots with no pack list: likewise */
    char   **changed;        /* with a record: "removed PATH" or "changed PATH" */
    size_t   nchanged;
};

void rs_repo_checked_free(struct rs_repo_checked *c);

/*
 * Reads every pack through and checks every chunk in it against the digest
 * its .idx gives -- the repository's own .idx, not this machine's copy --
 * then every snapshot's index and kit, and that the content of every file
 * each needs is whole among the chunks found good. What is wrong is warned
 * of as it is found, and counted in `out`. False, with `err` set, only if it
 * could not check at all: an encrypted repository it has no key for.
 */
bool rs_repo_check(struct rs_repo *r, const struct rs_repo_check_opts *opts,
                   struct rs_repo_checked *out, struct rs_buf *err);

/* With a record (rs_repo_check_opts), prune updates it too: what prune
 * removes is no longer expected, and what it writes is. */
bool rs_repo_record_update(struct rs_repo *r, const char *record, struct rs_buf *err);

/* ------------------------------------------------------------------------- */
/* Exposed for the tests and the fuzzer                                      */
/* ------------------------------------------------------------------------- */

/* One line of a pack's .idx. */
struct rs_repo_member {
    uint64_t member;
    uint64_t size;
    bool     live;
    char     hash[RS_SHA256_HEX_SIZE];
};

/* One list in a pack's .idx: a file, and its chunks -- chunks[first] on. */
struct rs_repo_list {
    char     hash[RS_SHA256_HEX_SIZE];
    uint64_t size;
    size_t   first;
    size_t   n;
};

struct rs_repo_idx {
    struct rs_repo_member *members;
    size_t                 nmembers;
    struct rs_repo_list   *lists;
    size_t                 nlists;
    char                 (*chunks)[RS_SHA256_HEX_SIZE];
    size_t                 nchunks;
};

/* A pack's .sum: its content file's digest and size. */
bool rs_repo_parse_sum(const char *text, size_t len, char hex[RS_SHA256_HEX_SIZE], uint64_t *size);
/* A snapshot's pack list: the names, in order, each once. */
bool rs_repo_parse_pack_list(const char *text, size_t len, char ***names, size_t *n);
/* A check's record: "restate-record 1", then "PATH SHA256 SIZE" per file,
 * each path once and in order; freed with rs_repo_record_free. */
struct rs_repo_record_entry {
    char    *path;                       /* relative to the repository */
    char     hash[RS_SHA256_HEX_SIZE];
    uint64_t size;
};

struct rs_repo_record {
    struct rs_repo_record_entry *entries;   /* by path */
    size_t                       n;
};
bool rs_repo_parse_record(const char *text, size_t len, struct rs_repo_record *out);
void rs_repo_record_free(struct rs_repo_record *rec);

/* A pack's .seek: "restate-seek 1", then "MEMBER OFFSET" per segment -- the
 * first member in it, and where in the pack's file it begins. The first is
 * "1 0"; both go up from line to line. */
struct rs_repo_seek {
    uint64_t member;
    uint64_t offset;
};
bool rs_repo_parse_seek(const char *text, size_t len, struct rs_repo_seek **out, size_t *n);

/* Parses a pack's .idx, version 1 or 2; members must be numbered upward, and
 * a list has two chunks at least. */
bool rs_repo_parse_idx(const char *text, size_t len, struct rs_repo_idx *out);
void rs_repo_idx_free(struct rs_repo_idx *x);

/* Where a chunk that starts at `p`, with `n` bytes there, ends: n itself if
 * that is no more than RS_REPO_CHUNK_MIN, and never past RS_REPO_CHUNK_MAX. */
size_t rs_repo_chunk_cut(const unsigned char *p, size_t n);
/* The same with the boundaries an encrypted repository's key gives. */
size_t rs_repo_chunk_cut_keyed(const unsigned char key[32], const unsigned char *p, size_t n);

/* Parses a repository's marker: its format's version, and whether it is
 * encrypted; false, with *newer set if a later restate made it, when it is
 * not one this restate reads. */
bool rs_repo_parse_marker(const char *text, int *version, bool *encrypted, bool *newer);

/* A repository's identity, as its marker gives it: hex digits, and the NUL. */
#define RS_REPO_ID_SIZE 33
/* The same, and its identity (empty for a format 1 repository, which
 * records none) and whether it is post-quantum besides. */
bool rs_repo_parse_marker_id(const char *text, int *version, bool *encrypted, bool *post_quantum,
                             char id[RS_REPO_ID_SIZE]);

/* Replaces where the caches of encrypted repositories go, for the unit
 * tests' benefit; NULL restores the default. Nothing in restate calls it. */
void rs_repo_set_cache_dir(const char *dir);

/* Replaces RS_REPO_PACK_SIZE, for the unit tests' benefit: they need packs
 * that fill up. 0 restores the default. Nothing in restate itself calls it. */
void rs_repo_set_pack_size(uint64_t bytes);
/* The same for RS_REPO_SEGMENT_SIZE. */
void rs_repo_set_segment_size(uint64_t bytes);
/* The same for how much of an encrypted repository's packs a read keeps
 * decrypted in temporary files -- 4 GiB, or a quarter of what is free there,
 * if less -- for tests whose packs are few. */
void rs_repo_set_unsealed_bytes(uint64_t bytes);
/* How many encrypted packs reads have decrypted into such files, so far. */
uint64_t rs_repo_unsealed(void);
/* The most of them one read has held at once since this was last asked; for
 * the tests, as the others. */
uint64_t rs_repo_unsealed_most(void);
/* With `always`, what restate makes in a repository is given the owner and
 * group of the directory it is made in as it is when run as root, for the
 * unit tests' benefit: they are not root. Nothing in restate itself calls it. */
void rs_repo_set_adopting(bool always);
/* With `refuse`, each new file restate makes in a repository is made and then
 * its open refused, as a Linux client older than 6.x refuses it in a sticky
 * directory on a share that maps root to another user -- for the unit tests'
 * benefit, which have no such share. Nothing in restate itself calls it. */
void rs_repo_set_refusing_creates(bool refuse);
/* Replaces how long protect waits for files the file server has lent out
 * (180 seconds), and makes the next `lent` files' opens refused as lent, for
 * the unit tests' benefit: they have no NFS server. A negative wait restores
 * the default. Nothing in restate itself calls it. */
void rs_repo_set_protect_wait(long wait_ms, int lent);

/* Replaces how a lock file is locked, how NFS is told, and the pause between
 * asking again where NFS says EIO, for the unit tests' benefit: they cannot
 * make a file server refuse. NULL and a negative pause restore the defaults.
 * Nothing in restate itself calls it. */
void rs_repo_set_locking(int (*lock)(int fd, bool shared), bool (*nfs)(int fd), long nap_ms);

/* The name a snapshot taken at `created` (an index's "created") is given:
 * "20261011T030000Z". */
char *rs_repo_snapshot_name(const char *created);

#endif /* RESTATE_REPO_H */
