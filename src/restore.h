/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Putting an image's files back.
 *
 * tar can unpack an image by hand, and the build sheet used to say so; this
 * is what tar does not do. The image is distrusted: every member has to be
 * an entry the index lists, a regular file's content has to hash to the
 * index's digest before it is put in place -- it is written beside its
 * destination first and renamed over it only then, so a file that does not
 * match never lands -- and a member the index does not list is refused.
 * Nothing it writes can be steered by the tree it writes into: every path is
 * reached from the root one directory at a time with O_NOFOLLOW, a symlink
 * where a directory should be is replaced rather than followed, and every
 * file is created beside its destination and renamed.
 *
 * A file already in place as the index records it -- a regular file of the
 * same size and modification time, with the index's names for it and no
 * others, whose content hashes to the index's digest -- is not written
 * again, only given the index's owner, attributes, mode and times: a
 * restore run again, or onto a copy of the machine, then needs no room
 * beside a large file for a second copy of it, and none of the time to
 * write it. The image's copy is still read through and checked.
 *
 * Then what tar does loosely: owners, modes and times (to the nanosecond)
 * from the index, extended attributes -- POSIX ACLs and file capabilities
 * among them, set after the owner, since a change of owner clears a file's
 * capabilities, with the users and groups an ACL names mapped as owners
 * are -- a directory's set only once its contents are in, so
 * writing them does not undo them; hard links made links again; device
 * nodes, which an image records but does not archive, made from the index.
 *
 * Owners are restored by name. The image's /etc/passwd, /etc/group and
 * their shadows, from its kit, are merged with the system's own (see
 * accounts.h) -- whose packages may have numbered their users differently,
 * and whose installer made an account of its own -- every file's owner is
 * mapped by the names the index records, through the merged accounts, and
 * the merged files are what is written for those four. With numeric_owner,
 * or from an image with no kit (one from before 1.1), the numbers the index
 * records, and the image's own account files, as `tar --numeric-owner`
 * would put them back.
 */
#ifndef RESTATE_RESTORE_H
#define RESTATE_RESTORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "index.h"
#include "json.h"
#include "util.h"

struct rs_restore_opts {
    const char        *root;       /* where the image's "/" goes */
    const char *const *exclude;    /* patterns (as rules use them) left out */
    size_t             nexclude;
    bool               dry_run;    /* check everything, write nothing */
    bool               index_only; /* and, dry, read nothing but the index: what
                                    * would be put back, no content checked */
    bool               quiet;      /* and, dry, not say what would be put back */
    bool               verbose;    /* name everything put back */
    bool               numeric_owner; /* the index's numbers, not names */
    bool               kit;        /* the kit alone -- /etc/apt and the kept
                                    * packages -- and not the account files */
    const bool        *leave;      /* per index entry: left out, as restore --as
                                    * leaves the image's identity (identity.h);
                                    * or NULL */
    const char *const *include;    /* patterns: only what they cover, and the
                                    * directories it is in; none for everything */
    size_t             ninclude;
    struct rs_jval    *plan;       /* an array the paths put back -- or that would
                                    * be -- are added to, up to plan_max; or NULL */
    size_t             plan_max;
    /* An array the dump directories' markers (hooks.h) put back -- or that
     * would be -- are added to, for their hooks to be asked "restored"; or
     * NULL. */
    struct rs_jval    *hooks;
    /* The processor of the machine restored onto, as rs_arch names it, or
     * NULL for any. A program the image keeps that is built for another, and
     * that a package installed, is left as this machine's package has it:
     * the package is this processor's build, and the image's would not run. */
    const char        *arch;
    /* Per index entry, or NULL: a file whose content this run has read whole
     * already, and found as the index says -- check --read-all, reading each
     * content once over every snapshot. Not read again, and counted as
     * known; only a snapshot in a repository leaves it out of the stream. */
    const bool        *known;
};

struct rs_restore_stats {
    uint64_t files;
    uint64_t unchanged;   /* of those, already in place as the image has them */
    uint64_t directories;
    uint64_t symlinks;
    uint64_t links;       /* hard links made */
    uint64_t other;       /* FIFOs and device nodes */
    uint64_t bytes;
    uint64_t excluded;
    uint64_t identity;    /* left out by o->leave */
    uint64_t known;       /* files not read, o->known: read whole already */
    uint64_t refused;     /* not in the index, or not what it says */
    uint64_t failed;      /* could not be written */
    uint64_t missing;     /* the index says stored; the image does not have it */
    uint64_t cloud_only;  /* files only in the cloud when captured: their provider's */
    uint64_t owners;      /* owners that could not be set (not root) */
    uint64_t xattrs;      /* extended attributes that could not be set */
    uint64_t flags;       /* files whose flags (chflags.h) could not be set */
    bool     flags_none;  /* ... because this system has none */
    uint64_t acls;        /* files whose NFSv4 or macOS ACL (acl.h) could not be set */
    bool     acls_none;   /* ... because this system has none */
    uint64_t other_arch_left; /* programs of another processor, a package's: left */
    uint64_t other_arch;  /* programs of another processor no package installed: put
                           * back, though they will not run here */
    uint64_t planned;     /* paths put back, or that would be: all, not only plan_max */
    bool     merged;      /* the accounts were merged, owners mapped by name */
};

/*
 * Restores the files of the image at `path`, whose index is `ix`. True if it
 * read the whole image; the stats say what was put back, and what was not.
 * With o->kit, only the kit's files, which a package restore needs before
 * any package is installed: the account files are left for the files' own
 * restore, which merges them with the accounts the packages have made.
 */
bool rs_restore(const char *path, const struct rs_index *ix, const struct rs_restore_opts *o,
                struct rs_restore_stats *st, struct rs_buf *err);

/*
 * An --include as the snapshot reaches it. The index holds real paths, and
 * nothing is ever "under" a symlink there, so a pattern written through one
 * -- /var/snap/nextcloud/current/..., where current is a symlink -- would
 * match nothing. Its leading literal components (up to the first with a *,
 * ? or \ in it) are walked through the index's own symlinks, never the
 * host's: relative targets and absolute ones, . and .., at most
 * RS_RESTORE_HOPS of them. A symlink that is the last thing a pattern names
 * is not followed: the symlink itself is what that asks for.
 */
#define RS_RESTORE_HOPS 40

struct rs_restore_followed {
    char  *pattern;  /* the include through them, a pattern still */
    char **through;  /* the symlinks it went through, as paths */
    size_t nthrough;
};

/* True, filling `f`, if `pattern` goes through a symlink the index holds;
 * false, with `f` empty, if it goes through none -- or through too many. */
bool rs_restore_follow(const struct rs_index *ix, const char *pattern,
                       struct rs_restore_followed *f);
void rs_restore_followed_free(struct rs_restore_followed *f);

/* True if `pattern` covers any entry of the index. */
bool rs_restore_matches(const struct rs_index *ix, const char *pattern);

/* `path` as a pattern that matches it alone. */
char *rs_restore_literal(const char *path);

#endif /* RESTATE_RESTORE_H */
