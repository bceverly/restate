/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * The repositories under a storage root, and the removal of one: for the
 * storage host, where a machine that is gone leaves its repository behind.
 *
 * rs_repos_find walks a directory for repositories -- a directory with a
 * restate-repository marker in it -- and says of each what can be learned
 * without a key, a lock or reading a pack: its identity, its snapshots, the
 * space it takes, whether protect has made it so its writers cannot remove
 * anything, and who writes to it: the host each unencrypted snapshot's
 * summary names, and the restate-proxy grants whose repository it is. It
 * descends into no repository, follows no symlink, and enters no directory
 * whose name begins with a dot (a ZFS .zfs, a snapshot directory, another
 * tool's own), and changes nothing: it is safe while captures run.
 *
 * rs_repos_destroy removes one repository, whole, and only when told its
 * identity: it takes the lock a prune takes, so it refuses while anything
 * writes to it, reads it or prunes it (restate-proxy's sessions hold that
 * lock too); refuses one protect has made immutable unless told to remove
 * it all the same; renames it to a hidden name beside it, so that a removal
 * cut off part way leaves nothing that looks like a repository, removes its
 * marker first, and then the rest, following no symlink. A removal that was
 * cut off is finished by running it again on that hidden name, which
 * rs_repos_find lists among the leftovers.
 *
 * Neither goes through restate-proxy: a client of the proxy can add to a
 * repository and remove nothing from it, by design, so a removal is the
 * storage host's own act.
 */
#ifndef RESTATE_REPOS_H
#define RESTATE_REPOS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "repo.h"
#include "util.h"

/* What a repository's hidden name, while it is being removed, begins with:
 * the rest is its identity. */
#define RS_REPOS_STAGING ".restate-destroying-"

/* One repository, as rs_repos_survey found it. */
struct rs_repos_entry {
    char    *path;
    char     id[RS_REPO_ID_SIZE];
    int      version;            /* of its format */
    bool     encrypted;
    bool     post_quantum;
    size_t   snapshots;
    char    *oldest;             /* its snapshots' names, or NULL with none */
    char    *newest;
    uint64_t bytes;              /* every file in it, as their sizes say */
    uint64_t files;
    size_t   protected_snapshots; /* made immutable or read-only by protect */
    bool     append_only;        /* its own directory, by protect, on Linux */
    char   **hosts;              /* the hosts its snapshots' summaries name */
    size_t   nhosts;
    char    *newest_host;        /* the newest snapshot's, or NULL */
    size_t   summaries_unread;   /* summaries encrypted, or not to be read */
    char   **grants;             /* restate-proxy clients whose repository it is */
    size_t   ngrants;
};

/* A directory a removal was cut off in, to finish. */
struct rs_repos_leftover {
    char *path;
    char  id[RS_REPO_ID_SIZE];
};

/* What could not be looked at, and why. */
struct rs_repos_unread {
    char *path;
    char *why;
};

struct rs_repos_found {
    struct rs_repos_entry    *repos;
    size_t                    nrepos;
    struct rs_repos_leftover *leftovers;
    size_t                    nleftovers;
    struct rs_repos_unread   *unread;
    size_t                    nunread;
    bool                      grants_read; /* the grants directory was there */
};

/* The repository at `path`, looked at: false, saying why, if it is not one.
 * `grants_dir` (NULL for none) names the clients whose grant is for it. */
bool rs_repos_survey(const char *path, const char *grants_dir, struct rs_repos_entry *e,
                     struct rs_buf *err);
void rs_repos_entry_free(struct rs_repos_entry *e);

/* Every repository under `root`, which must be a directory: false, saying
 * why, if it cannot be read at all. */
bool rs_repos_find(const char *root, const char *grants_dir, struct rs_repos_found *out,
                   struct rs_buf *err);
void rs_repos_found_free(struct rs_repos_found *f);

/* What rs_repos_destroy removed, or with dry_run would have. */
struct rs_repos_destroyed {
    char     id[RS_REPO_ID_SIZE];
    size_t   snapshots;
    uint64_t bytes;
    uint64_t files;
    size_t   protected_snapshots;
    char    *staged;      /* the hidden name it was given, while it went */
    bool     resumed;     /* it was a removal cut off before, finished now */
    bool     removed;     /* every file of it is gone */
};

/*
 * Removes the repository at `path` -- or finishes the removal that left the
 * hidden directory `path` -- whose identity must be `confirm`. Unless
 * `even_protected`, refuses one with anything protect made immutable or
 * read-only. With `dry_run`, removes nothing and says what would go. Returns
 * a RESTATE_EXIT_* status: OK; BUSY if something holds its lock; TROUBLE,
 * saying why in `err`, for anything else, having removed nothing unless
 * out->staged is set.
 */
int  rs_repos_destroy(const char *path, const char *confirm, bool even_protected, bool dry_run,
                      struct rs_repos_destroyed *out, struct rs_buf *err);
void rs_repos_destroyed_free(struct rs_repos_destroyed *d);

#endif
