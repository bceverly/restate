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

static const char *start_name;

void rs_self_set_argv0(const char *argv0)
{
    start_name = argv0;
}

#ifndef _WIN32
/* `dir`/`name`, resolved, if an executable regular file. */
static char *found_in(const char *dir, size_t dlen, const char *name)
{
    char        resolved[PATH_MAX];
    char       *cand;
    struct stat st;

    cand = dlen == 0 ? rs_xstrdup(name) : rs_xasprintf("%.*s/%s", (int)dlen, dir, name);
    if (stat(cand, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0 ||
        !realpath(cand, resolved)) /* Flawfinder: ignore */
    {
        free(cand);
        return NULL;
    }
    free(cand);
    return rs_xstrdup(resolved);
}

char *rs_self_from_argv0(const char *argv0, const char *path)
{
    const char *p;

    if (!argv0 || !*argv0)
    {
        return NULL;
    }
    if (strchr(argv0, '/'))
    {
        return found_in(NULL, 0, argv0);
    }
    if (!path)
    {
        return NULL;
    }
    for (p = path; ; )
    {
        size_t len = strcspn(p, ":");
        char  *hit = found_in(p, len, argv0);

        if (hit)
        {
            return hit;
        }
        if (p[len] == '\0')
        {
            return NULL;
        }
        p += len + 1;
    }
}
#else
char *rs_self_from_argv0(const char *argv0, const char *path)
{
    (void)argv0;
    (void)path;
    return NULL;
}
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
    char   raw[PATH_MAX];
    size_t len = sizeof(raw);

    /* NetBSD's is the path it was started by made absolute, "./" and ".."
     * kept (./bin/restate is /cwd/./bin/restate): resolved, as Linux's is. */
    if (sysctl(mib, 4, raw, &len, NULL, 0) != 0 || len == 0 || len > sizeof(raw) ||
        size < PATH_MAX)
    {
        return false;
    }
    raw[sizeof(raw) - 1] = '\0';
    return realpath(raw, buf) != NULL; /* Flawfinder: ignore */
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
#elif !defined(_WIN32)
    /* OpenBSD: the name it was started by, as the shell found it. */
    char *found = rs_self_from_argv0(start_name, getenv("PATH")); /* Flawfinder: ignore */

    if (!found || strlen(found) >= size)
    {
        free(found);
        return false;
    }
    memcpy(buf, found, strlen(found) + 1);
    free(found);
    return true;
#else
    (void)buf;
    (void)size;
    (void)start_name;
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
