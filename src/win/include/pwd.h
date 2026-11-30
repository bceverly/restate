/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/* <pwd.h> on Windows. */
#ifndef RESTATE_PWD_H
#define RESTATE_PWD_H

#include "../compat.h"

/* An account, as getpwuid() gives one: on Windows, uid 0 is the
 * Administrators group's, and the only one there is. */
struct passwd {
    char *pw_name;
    char *pw_dir;
    char *pw_shell;
    uid_t pw_uid;
    gid_t pw_gid;
};
struct passwd *rs_win_getpwuid(uid_t uid);
struct passwd *rs_win_getpwnam(const char *name);
#define getpwuid(u) rs_win_getpwuid(u)
#define getpwnam(n) rs_win_getpwnam(n)

#endif
