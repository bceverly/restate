/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Walking a filesystem tree into an index.
 *
 * The walk never follows a symbolic link and never opens anything by a path
 * longer than one component. Every directory and file is opened relative to
 * its parent's descriptor with O_NOFOLLOW and checked against what fstatat
 * said it was, so a directory swapped for a symlink in the middle of a scan --
 * by a user who owns something under /home, say -- cannot steer a scan running
 * as root into reading somewhere else and recording it under their name.
 *
 * Files are opened with O_NOATIME where the system has it, so reading a file
 * to hash or store it does not change the access time the index records.
 *
 * A file whose content is only in the cloud -- a placeholder that OneDrive,
 * iCloud Drive, Dropbox or Google Drive left in its folder (macOS's
 * SF_DATALESS; Windows' recall-on-open and recall-on-data-access
 * attributes) -- is recorded, its metadata and all, but not read: reading
 * it would download it, which run as a service may fill the disk, or be
 * refused (EDEADLK) and make the capture incomplete for nothing. It is
 * marked "cloud only" in the index and counted in skipped_cloud_only; a
 * restore leaves it to its provider. A directory only in the cloud is
 * recorded and not entered. On macOS the walk also tells the system not to
 * download anything it touches, should a file be evicted while it is read.
 */
#ifndef RESTATE_SCAN_H
#define RESTATE_SCAN_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/stat.h>

#include "index.h"
#include "pkgdb.h"
#include "rules.h"

/*
 * How many directories deep a scan goes. A real system is a few dozen deep at
 * most; this is far beyond that, and close to where each level's open
 * descriptor would exhaust the default limit anyway.
 */
#define RS_SCAN_MAX_DEPTH 1000

/*
 * Where an image's content goes. Called once for every entry whose content is
 * to be kept, in walk order, before the entry is added to the index. For a
 * regular file `fd` is open on it and the callback must read it to the end,
 * filling e->hash and e->hash_state as it goes -- one read serves both the
 * digest and the copy, so the digest describes exactly the bytes stored. For
 * anything else `fd` is -1. The callback sets e->stored.
 *
 * Returning false stops the scan: the destination failed (a full disk), and
 * an image with a hole in it is worse than none.
 */
typedef bool (*rs_store_fn)(void *ctx, struct rs_entry *e, int fd,
                            const struct stat *st, struct rs_buf *err);

/* A group of paths walked last, between two calls of rs_scan_opts.around. */
struct rs_scan_group {
    const char *const *paths;
    size_t             npaths;
    /* How many at the end of `paths` are walked even when the group is left
     * out (RS_AROUND_LEAVE_OUT): a hook's dump directory, which holds the
     * copy that counts when the rest is not copied. */
    size_t             always;
};

/* What the first call of rs_scan_opts.around says to do with its group. */
enum rs_around {
    RS_AROUND_WALK = 0,     /* walk its paths */
    RS_AROUND_LEAVE_OUT,    /* record none of them: what they hold is copied otherwise */
    RS_AROUND_STOP          /* walk no more: an interrupted capture */
};

/*
 * A directory the walk reads in place of what it finds at `tree`: the
 * snapshot of the filesystem mounted there, or, under a snapshot, a mount
 * that is not one, read as it is -- a snapshot holds only the empty
 * directory something else is mounted on.
 */
struct rs_scan_source {
    const char *tree;  /* beneath the root; "/" for the root itself */
    const char *dir;   /* opened when it is reached, where fd is -1 */
    int         fd;    /* open on it, held for the whole walk; or -1 */
};

struct rs_scan_opts {
    const char            *root;      /* the directory to treat as "/" */
    const struct rs_rules *rules;
    bool                   hash;      /* compute content digests */
    bool                   all;       /* record expendable paths too */
    bool                   one_fs;    /* do not descend into other filesystems */
    bool                   verbose;   /* report every skipped path */
    unsigned               max_depth; /* 0: RS_SCAN_MAX_DEPTH */
    rs_store_fn            store;     /* NULL: an index only, no content */
    void                  *store_ctx;
    bool                   store_baseline; /* keep baseline content too */
    /* Walk and classify only, recording nothing and reading no file: the
     * bytes the same walk would read are added up in stats->bytes_hashed,
     * which is what lets a progress bar show a percentage. */
    bool                   count_only;
    /* Files recorded and kept as state whatever the rules say, even under a
     * directory the walk leaves out: the packages no repository has, from
     * apt's and snapd's caches, and the restate making the capture. Each is
     * reached as the walk reaches anything, one directory at a time, never
     * through a symlink, and is state where the walk reaches it too: its
     * content kept, even where a package has it as it is. */
    const char *const     *keep;
    size_t                 nkeep;
    /* Mount points recorded and gone no further into, as paths beneath the
     * root, sorted: network filesystems' and automounts' (mounts.h). Not
     * opened at all, so an automount mounts nothing. Each one the walk reaches
     * is set in remote_reached, an array as long, if that is not NULL. */
    /* Read in place of what is at each one's tree path (capture --from-snapshot),
     * sorted by it. */
    const struct rs_scan_source *sources;
    size_t                       nsources;
    /* Asked once a directory: true ends the walk, as "interrupted". */
    bool                  (*stop)(void);
    const char *const     *remote;
    size_t                 nremote;
    bool                  *remote_reached;
    /* Restate repositories -- a directory whose restate-repository file says
     * it is one -- recorded and gone no further into, as network filesystems
     * are: other machines' backups on a storage host, a disk of them, stored
     * again would fill what they are stored into. Not when walk_repositories
     * is set (an index made before this was so, which walked them), nor for
     * one at a path in include_repositories (beneath the root, any order),
     * nor beneath a path in keep. Each left out is passed to repository(),
     * if it is set; a count_only walk passes none. */
    bool                   walk_repositories;
    const char *const     *include_repositories;
    size_t                 ninclude_repositories;
    void                   (*repository)(void *ctx, const char *path);
    void                  *repository_ctx;
    /* The package manager's record of the files it installed (pkgdb.h), or
     * NULL to classify by the rules alone. With it, every regular file the
     * rules call baseline or state is checked against its package:
     *
     *   - one that still matches what its package installed is baseline,
     *     with the package named, wherever it is -- an unchanged conffile in
     *     /etc, a vendor's files in /opt
     *   - one that does not is state, "modified", and kept
     *   - one in a baseline tree -- /usr, /boot -- that no package installed
     *     is state, and kept: it was put there by hand
     *
     * so the rules' "baseline" comes to mean "where only packages put
     * files", and a scan no longer takes that on trust. */
    const struct rs_pkgdb *pkgdb;
    /* macOS has given restate Full Disk Access (fda.h): what still says
     * EPERM is kept from every program -- System Integrity Protection, the
     * system's data vaults -- and is counted in skipped_protected, not as
     * unreadable. Without it, EPERM may be what Full Disk Access would let
     * in, and stays unreadable. */
    bool                   eperm_protected;
    /*
     * Paths the walk leaves to the end, in groups: everything else first,
     * then for each group in turn around(around_ctx, i, true), the group's
     * paths walked as they would have been, and around(around_ctx, i,
     * false). capture --quiesce pauses a database or a VM in the first call
     * and resumes it in the second, so it is paused only while its own
     * files are copied. The second call is made whatever the first returned,
     * and what it returns is not looked at. The first returning
     * RS_AROUND_LEAVE_OUT passes over the group's paths, recording none of
     * them; RS_AROUND_STOP stops the walk there (an interrupted capture), and
     * rs_scan then fails with "interrupted".
     */
    const struct rs_scan_group *defer;
    size_t                      ndefer;
    enum rs_around              (*around)(const void *ctx, size_t group, bool before);
    const void                 *around_ctx;
    /*
     * An incremental run: the index of the last capture, sorted. A regular
     * file whose size, mtime, ctime and inode are what it records is taken to
     * be what it was -- as `git status` and rsync take it -- and not read:
     * its digest and what the package check made of it come from there. One
     * whose content is kept is read anyway unless have(store_ctx, digest)
     * says the store holds that content already; the store is then called
     * with no descriptor. A file the package manager owns now and did not
     * then is read, to be checked.
     */
    const struct rs_index      *prev;
    bool                        (*have)(const void *ctx, const char hash[RS_SHA256_HEX_SIZE]);
};

struct rs_scan_stats {
    uint64_t recorded;
    uint64_t by_class[RS_CLASS_COUNT]; /* indexed by enum rs_class */
    uint64_t skipped_ephemeral;
    uint64_t skipped_expendable;
    uint64_t skipped_sockets;
    uint64_t skipped_mounts;
    uint64_t skipped_remote;  /* network filesystems and automounts (opts->remote) */
    uint64_t skipped_repositories; /* restate repositories (opts->walk_repositories) */
    uint64_t skipped_cloud_only; /* files and directories only in the cloud: not read */
    uint64_t skipped_protected;  /* EPERM with Full Disk Access (opts->eperm_protected) */
    uint64_t unreadable;
    uint64_t refused;         /* of those, EPERM: kept by the system, not by a mode (fda.h) */
    uint64_t vanished;        /* listed, then removed before they were read: left out */
    uint64_t grew;            /* kept as they were when their copy began */
    uint64_t pkg_unmodified;  /* files as their package installed them */
    uint64_t pkg_modified;    /* files changed since their package installed them */
    uint64_t unpackaged;      /* files in a baseline tree no package installed */
    uint64_t bytes_hashed;
    uint64_t stored;
    uint64_t reused;          /* files not read: unchanged since the last capture */
    uint64_t bytes_reused;
    uint64_t paused;          /* capture --quiesce: things paused by their hooks */
    uint64_t pause_failed;    /* of those, not paused or not resumed */
};

/* The folder a path only in the cloud is kept in, as the result names it:
 * the provider's own under ~/Library/CloudStorage or ~/Library/Mobile
 * Documents, else the folder of a home directory it is in, else its parent.
 * The caller's to free. */
char *rs_scan_cloud_provider(const char *path);

/* For the tests: a file or directory called `name` is taken to be only in
 * the cloud, as well as what the system says is. NULL for none again. */
void rs_scan_pretend_cloud(const char *name);

/*
 * Returns true if the walk completed -- possibly with unreadable paths, which
 * are counted in stats->unreadable and warned about -- and false if it could
 * not start at all or the store callback failed, with the reason in `err`.
 */
bool rs_scan(const struct rs_scan_opts *opts, struct rs_index *out,
             struct rs_scan_stats *stats, struct rs_buf *err);

/*
 * Opens the regular file `name` relative to `dirfd` for reading, refusing to
 * follow a symlink and refusing anything that is not, once open, the same
 * regular file `expect` describes (NULL: any regular file). -1 with errno set
 * on failure; ESTALE means it changed between the stat and the open.
 */
int rs_open_regular_at(int dirfd, const char *name, const struct stat *expect);

/* Reads `fd` to the end, hashing it. */
bool rs_hash_fd(int fd, char hex[RS_SHA256_HEX_SIZE], uint64_t *bytes);

/* rs_open_regular_at and rs_hash_fd together. */
bool rs_hash_file_at(int dirfd, const char *name, const struct stat *expect,
                     char hex[RS_SHA256_HEX_SIZE], uint64_t *bytes);

#endif /* RESTATE_SCAN_H */
