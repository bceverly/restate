/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Allocation that cannot return NULL, a growable byte buffer, and the
 * diagnostics every module writes.
 */
#ifndef RESTATE_UTIL_H
#define RESTATE_UTIL_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#include "restate.h"

/*
 * Out of memory is reported and the program exits with RESTATE_EXIT_TROUBLE.
 * A partial index written after a failed allocation would be worse than no
 * index at all, so there is nothing to recover to.
 *
 * Every size computed from a count is checked for overflow before it reaches
 * the allocator: rs_xcalloc and rs_xreallocarray do the multiplication
 * themselves rather than trusting the caller to.
 */
void *rs_xmalloc(size_t n) RESTATE_NONNULL_RETURN;
void *rs_xcalloc(size_t count, size_t size) RESTATE_NONNULL_RETURN;
void *rs_xrealloc(void *p, size_t n) RESTATE_NONNULL_RETURN;
void *rs_xreallocarray(void *p, size_t count, size_t size) RESTATE_NONNULL_RETURN;
char *rs_xstrdup(const char *s) RESTATE_NONNULL_RETURN;
char *rs_xstrndup(const char *s, size_t n) RESTATE_NONNULL_RETURN;
char *rs_xasprintf(const char *fmt, ...) RESTATE_PRINTF(1, 2) RESTATE_NONNULL_RETURN;
char *rs_xvasprintf(const char *fmt, va_list ap) RESTATE_PRINTF(1, 0) RESTATE_NONNULL_RETURN;

/* A growable, always NUL-terminated byte buffer. */
struct rs_buf {
    char  *data;
    size_t len;
    size_t cap;
};

void  rs_buf_init(struct rs_buf *b);
void  rs_buf_free(struct rs_buf *b);
void  rs_buf_reset(struct rs_buf *b);
void  rs_buf_add(struct rs_buf *b, const void *data, size_t n);
void  rs_buf_addc(struct rs_buf *b, char c);
void  rs_buf_addstr(struct rs_buf *b, const char *s);
void  rs_buf_addf(struct rs_buf *b, const char *fmt, ...) RESTATE_PRINTF(2, 3);
/* Hands the contents to the caller (who frees them) and empties the buffer. */
char *rs_buf_detach(struct rs_buf *b);

/*
 * Diagnostics, prefixed with the program name and written to stderr.
 *
 * rs_quiet silences warnings but never errors: an error is the reason the exit
 * status is non-zero, and a script that asked for quiet still deserves to be
 * told why it failed.
 */
extern bool rs_quiet;
/* Called with each warning's text, said or not -- --quiet silences it on
 * standard error, not in a run's result (result.h). NULL by default. */
extern void (*rs_warn_hook)(const char *msg);
/* Called with each error's text, as it is said. NULL by default. */
extern void (*rs_error_hook)(const char *msg);
void rs_warn(const char *fmt, ...) RESTATE_PRINTF(1, 2);
void rs_error(const char *fmt, ...) RESTATE_PRINTF(1, 2);

/* true if `s` starts with `prefix`. */
bool rs_starts_with(const char *s, const char *prefix);

/*
 * Appends `word` to `b` as one shell word: as it is where it is plainly safe,
 * single-quoted otherwise. For commands written out for a person or an
 * installer to run, from names that came from a captured tree.
 */
void rs_shell_word(struct rs_buf *b, const char *word);

/*
 * A temporary file, as tmpfile(3) makes one -- open for reading and
 * writing, its name already removed -- but in the directory
 * rs_set_tmpfile_dir named, where it named one: for a process that may write
 * only where it was confined to (restate-proxy's committer), as tmpfile(3)
 * itself always writes in /tmp. NULL, errno set, if it could not be made.
 */
void  rs_set_tmpfile_dir(const char *dir);
FILE *rs_tmpfile(void);

/*
 * lstat(2), for deciding whether a file or directory is to be trusted --
 * whose it is, and who else may write it. On Windows, where that is the
 * ACL's to say and only a descriptor's fstat reads it (src/win/compat.h),
 * the path is opened, never through a link, and asked; elsewhere, lstat.
 */
struct stat;
int rs_lstat_secure(const char *path, struct stat *st);

/*
 * Where restate makes the directories and files only it uses -- a GnuPG
 * home, a dry run's restore, a script it runs -- never where the
 * environment says: /tmp; on Windows, which has none, Windows' own place
 * for them (GetTempPath2: C:\Windows\SystemTemp, as SYSTEM).
 */
const char *rs_tmp_root(void);

/*
 * All of `n` bytes written to `fd`, a write at a time of at most
 * RS_WRITE_MAX, again where a signal interrupts one: false, with errno, if
 * any fails. macOS refuses outright (EINVAL) a write of more than INT_MAX
 * bytes, where Linux writes part of it -- and a snapshot's index of three
 * million paths is more than that.
 */
#define RS_WRITE_MAX ((size_t)1 << 30)
bool rs_write_all(int fd, const void *data, size_t n);

#endif /* RESTATE_UTIL_H */
