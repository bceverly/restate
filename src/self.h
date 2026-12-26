/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Where this program runs from, as the system says: Linux's /proc/self/exe,
 * FreeBSD's and NetBSD's KERN_PROC_PATHNAME, macOS's _NSGetExecutablePath.
 * OpenBSD says nowhere: there it is the name it was started by, found as the
 * shell found it -- through PATH when the name has no slash. What restate
 * finds beside itself -- its hooks, and the restate a capture keeps in its
 * kit -- is found from it.
 */
#ifndef RESTATE_SELF_H
#define RESTATE_SELF_H

/* This program's path, absolute, clean and a regular file's, newly
 * allocated; NULL where the system does not say, or says something else. */
char *rs_self_path(void);

/* The name this program was started by, argv[0], kept (not copied: main's
 * argv lasts as long as the program) for a system that says nowhere. */
void rs_self_set_argv0(const char *argv0);

/* `argv0` as the shell would have found it: itself, resolved, when it has a
 * slash; else the first executable regular file of that name in the
 * directories of `path` (PATH's form; an empty one is the current
 * directory), resolved. Newly allocated; NULL when there is none, or no
 * `path` to search. */
char *rs_self_from_argv0(const char *argv0, const char *path);

#endif
