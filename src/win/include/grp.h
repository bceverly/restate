/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/* <grp.h> on Windows. */
#ifndef RESTATE_GRP_H
#define RESTATE_GRP_H

#include "../compat.h"

struct group {
    char  *gr_name;
    gid_t  gr_gid;
    char **gr_mem;
};
struct group *rs_win_getgrgid(gid_t gid);
struct group *rs_win_getgrnam(const char *name);
#define getgrgid(g) rs_win_getgrgid(g)
#define getgrnam(n) rs_win_getgrnam(n)

#endif
