/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Where this program runs from, as the system says: Linux's /proc/self/exe,
 * FreeBSD's and NetBSD's KERN_PROC_PATHNAME, macOS's _NSGetExecutablePath.
 * OpenBSD says nowhere. What restate finds beside itself -- its hooks, and
 * the restate a capture keeps in its kit -- is found from it.
 */
#ifndef RESTATE_SELF_H
#define RESTATE_SELF_H

/* This program's path, absolute, clean and a regular file's, newly
 * allocated; NULL where the system does not say, or says something else. */
char *rs_self_path(void);

#endif
