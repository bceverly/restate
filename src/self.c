/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "self.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__FreeBSD__) || defined(__NetBSD__)
#include <sys/sysctl.h>
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <stdint.h>
#endif

#include "index.h"
#include "util.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* What the system says, into buf; false where it says nothing. */
static bool said(char *buf, size_t size)
{
#if defined(__linux__)
    ssize_t n = readlink("/proc/self/exe", buf, size - 1); /* Flawfinder: ignore */

    if (n <= 0)
    {
        return false;
    }
    buf[n] = '\0';
    return true;
#elif defined(__FreeBSD__) || defined(__NetBSD__)
#ifdef __FreeBSD__
    int    mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1 };
#else
    int    mib[4] = { CTL_KERN, KERN_PROC_ARGS, -1, KERN_PROC_PATHNAME };
#endif
    size_t len = size;

    if (sysctl(mib, 4, buf, &len, NULL, 0) != 0 || len == 0 || len > size)
    {
        return false;
    }
    buf[size - 1] = '\0';
    return true;
#elif defined(__APPLE__)
    char     raw[PATH_MAX];
    uint32_t len = sizeof(raw);

    /* dyld's is the path it was started by, which may hold a symlink or a
     * "..": resolved, as the others' are. */
    if (_NSGetExecutablePath(raw, &len) != 0 || size < PATH_MAX ||
        !realpath(raw, buf)) /* Flawfinder: ignore */
    {
        return false;
    }
    return true;
#else
    (void)buf;
    (void)size;
    return false;
#endif
}

char *rs_self_path(void)
{
    char        buf[PATH_MAX];
    struct stat st;

    if (!said(buf, sizeof(buf)) || buf[0] != '/' || !rs_path_is_clean(buf) ||
        lstat(buf, &st) != 0 || !S_ISREG(st.st_mode))
    {
        return NULL;
    }
    return rs_xstrdup(buf);
}
