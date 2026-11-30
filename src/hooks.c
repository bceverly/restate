/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "hooks.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "run.h"
#include "self.h"
#include "util.h"

#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

/* How long a hook may take, in seconds: a pause can be a large dump. */
#define PAUSE_TIMEOUT  (30u * 60u)
#define RESUME_TIMEOUT (10u * 60u)
/* Saying which paths it covers is quick; and a few thousand of them at most. */
#define PATHS_TIMEOUT  60u
#define PATHS_MAX      ((size_t)1024 * 1024)
/* Whether what a hook pauses is here: a look at a file or two. */
#define PRESENT_TIMEOUT 10u

static const char *const *test_dirs;
static size_t             ntest_dirs;

void rs_hooks_set_dirs(const char *const *dirs, size_t n)
{
    test_dirs = dirs;
    ntest_dirs = dirs ? n : 0;
}

/* The hooks restate ships: libexec/restate/hooks beside the sbin (or bin)
 * this program runs from, as `make install` lays them out -- /usr/local's,
 * or pkgsrc's /usr/pkg -- or /usr/local's where the system does not say. */
static char *shipped_dir(void)
{
    char *self = rs_self_path();
    char *dir;
    int   up;

    if (!self)
    {
        return rs_xstrdup("/usr/local/libexec/restate/hooks");
    }
    /* .../sbin/restate, up two: the program, then its directory. */
    for (up = 0; up < 2; up++)
    {
        char *slash = strrchr(self, '/');

        if (!slash || slash == self)
        {
            free(self);
            return rs_xstrdup("/usr/local/libexec/restate/hooks");
        }
        *slash = '\0';
    }
    dir = rs_xasprintf("%s/libexec/restate/hooks", self);
    free(self);
    return dir;
}

char *rs_hook_lib(void)
{
    char       *shipped = shipped_dir();
    char       *lib = rs_xasprintf("%s/lib", shipped);
    char       *file = rs_xasprintf("%s/service.sh", lib);
    struct stat f;
    struct stat d;
    bool        ok;

    /* What every hook sources, held to what a hook is: root's, and no one
     * else's to change, the file and its directory. */
    ok = lstat(file, &f) == 0 && S_ISREG(f.st_mode) && f.st_uid == 0 &&
         (f.st_mode & (S_IWGRP | S_IWOTH)) == 0 && lstat(lib, &d) == 0 && S_ISDIR(d.st_mode) &&
         d.st_uid == 0 && (d.st_mode & (S_IWGRP | S_IWOTH)) == 0;
    free(shipped);
    free(file);
    if (!ok)
    {
        free(lib);
        return NULL;
    }
    return lib;
}

/* A kind is a hook's file name: a plain word. */
static bool plain(const char *kind)
{
    return kind[0] != '\0' && kind[0] != '.' &&
           strspn(kind, "abcdefghijklmnopqrstuvwxyz0123456789-_") == strlen(kind);
}

char *rs_hook_find(const char *kind)
{
    char *shipped;
    char *path;

    if (!plain(kind))
    {
        return NULL;
    }
    if (test_dirs)
    {
        size_t i;

        for (i = 0; i < ntest_dirs; i++)
        {
            path = rs_xasprintf("%s/%s", test_dirs[i], kind);
            if (rs_hook_usable(path))
            {
                return path;
            }
            free(path);
        }
        return NULL;
    }
    path = rs_xasprintf("%s/%s", RS_HOOKS_SITE_DIR, kind);
    if (rs_hook_usable(path))
    {
        return path;
    }
    free(path);
    shipped = shipped_dir();
    path = rs_xasprintf("%s/%s", shipped, kind);
    free(shipped);
    if (rs_hook_usable(path))
    {
        return path;
    }
    free(path);
    return NULL;
}

char *rs_hook_for_program(const char *program)
{
    const char *site = test_dirs ? test_dirs[0] : RS_HOOKS_SITE_DIR;
    char       *path;
    size_t      i;

    /* A kind's name, or a shipped hook's, means that thing, not a program
     * that happens to share it: the docker command is not dockerd. */
    if (!plain(program) || rs_live_kind(program))
    {
        return NULL;
    }
    for (i = test_dirs ? 1 : 0; i < (test_dirs ? ntest_dirs : 1); i++)
    {
        char       *shipped = test_dirs ? rs_xstrdup(test_dirs[i]) : shipped_dir();
        struct stat st;

        path = rs_xasprintf("%s/%s", shipped, program);
        free(shipped);
        if (lstat(path, &st) == 0)
        {
            free(path);
            return NULL;
        }
        free(path);
    }
    path = rs_xasprintf("%s/%s", site, program);
    if (rs_hook_usable(path))
    {
        return path;
    }
    free(path);
    return NULL;
}

static int by_name(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* The names in `dir` that rs_hook_find would run, added to the list. */
static void list_hooks(const char *dir, char ***names, size_t *n)
{
    DIR                 *d = opendir(dir);
    const struct dirent *de;

    while (d && (de = readdir(d)) != NULL)
    {
        char  *found;
        size_t i;
        bool   have = false;

        if (!plain(de->d_name))
        {
            continue;
        }
        for (i = 0; *names && i < *n && !have; i++)
        {
            have = strcmp((*names)[i], de->d_name) == 0;
        }
        found = have ? NULL : rs_hook_find(de->d_name);
        /* Left out only when it says what it pauses is not on this host.
         * Never asked of the tests' directories: those are the system's own
         * (/usr/bin), whose programs are no hooks, and run with "present"
         * would do what each does. */
        if (found && !test_dirs && rs_hook_present(found, de->d_name) == RS_HOOK_ABSENT)
        {
            free(found);
            found = NULL;
        }
        if (found)
        {
            *names = rs_xreallocarray(*names, *n + 1, sizeof(**names));
            (*names)[(*n)++] = rs_xstrdup(de->d_name);
            free(found);
        }
    }
    if (d)
    {
        (void)closedir(d);
    }
}

char **rs_hooks_list(size_t *n)
{
    char **names = NULL;

    *n = 0;
    if (test_dirs)
    {
        size_t i;

        for (i = 0; i < ntest_dirs; i++)
        {
            list_hooks(test_dirs[i], &names, n);
        }
    } else
    {
        char *shipped = shipped_dir();

        list_hooks(RS_HOOKS_SITE_DIR, &names, n);
        list_hooks(shipped, &names, n);
        free(shipped);
    }
    if (names && *n > 1)
    {
        qsort(names, *n, sizeof(*names), by_name);
    }
    return names;
}

/* "postgresql-18-main": the kind and name, as one file name. */
static char *dump_name(const struct rs_live *l)
{
    char  *s = rs_xasprintf("%s-%s", l->kind, l->name);
    size_t i;

    for (i = 0; s[i]; i++)
    {
        unsigned char c = (unsigned char)s[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-' || c == '_'))
        {
            s[i] = '_';
        }
    }
    return s;
}

/* Opens the directory `name` in `dirfd`, making it first if `make`; never
 * through a symlink. */
static int open_dir(int dirfd, const char *name, bool make)
{
    int fd;

    if (make && mkdirat(dirfd, name, 0700) != 0 && errno != EEXIST)
    {
        return -1;
    }
    fd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return fd;
}

bool rs_hook_dump_dir(const char *root, const struct rs_live *l, char **tree_path,
                      struct rs_buf *err)
{
    /* var and lib are the system's; restate, dumps and the last are made. */
    static const char *const parts[] = { "var", "lib", "restate", "dumps" };
    char                    *name = dump_name(l);
    struct stat              st;
    size_t                   i;
    int                      fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

    for (i = 0; fd >= 0 && i <= sizeof(parts) / sizeof(parts[0]); i++)
    {
        const char *part = i < sizeof(parts) / sizeof(parts[0]) ? parts[i] : name;
        int         next = open_dir(fd, part, i >= 2);

        (void)close(fd);
        fd = next;
    }
    /* Root's alone: a dump of every database is no one else's to read. */
    {
        const char *why = NULL;

        if (fd >= 0 && fstat(fd, &st) == 0 && st.st_uid != geteuid())
        {
            why = "not restate's own";
        } else if (fd < 0 || fstat(fd, &st) != 0 || fchmod(fd, 0700) != 0)
        {
            why = strerror(errno);
        }
        if (why)
        {
            rs_buf_addf(err, "%s%s/%s: %s", strcmp(root, "/") == 0 ? "" : root, RS_HOOKS_DUMPS,
                        name, why);
            if (fd >= 0)
            {
                (void)close(fd);
            }
            free(name);
            return false;
        }
    }
    /* Which hook it is, and for what, for a restore to ask it "restored"
     * (rs_hook_restored): the dump directory's own name is made safe, and
     * is not both of them again. */
    {
        char   *mark = rs_xasprintf("%s\n%s\n", l->kind, l->name);
        size_t  len = strlen(mark);
        int     flags = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC;
        int     m = fd < 0 ? -1 : openat(fd, RS_HOOKS_MARKER, flags, 0600);
        ssize_t w = m >= 0 ? write(m, mark, len) : -1;
        bool    wrote = w == (ssize_t)len;

        if (w >= 0 && !wrote)
        {
            errno = EIO;
        }

        if (m >= 0 && close(m) != 0)
        {
            wrote = false;
        }
        free(mark);
        if (!wrote)
        {
            rs_buf_addf(err, "%s%s/%s/%s: %s", strcmp(root, "/") == 0 ? "" : root,
                        RS_HOOKS_DUMPS, name, RS_HOOKS_MARKER, strerror(errno));
            (void)close(fd);
            free(name);
            return false;
        }
    }
    (void)close(fd);
    *tree_path = rs_xasprintf("%s/%s", RS_HOOKS_DUMPS, name);
    free(name);
    return true;
}

bool rs_hook_is_marker(const char *path)
{
    static const char dumps[] = RS_HOOKS_DUMPS "/";
    const char       *slash;

    if (strncmp(path, dumps, sizeof(dumps) - 1) != 0)
    {
        return false;
    }
    path += sizeof(dumps) - 1;
    slash = strchr(path, '/');
    return slash && slash != path && strcmp(slash + 1, RS_HOOKS_MARKER) == 0;
}

/* A kind or a name as a marker may hold it: a line of printable characters,
 * and a kind no more than a hook's file name can be. */
static bool marker_word(const char *s, size_t n, bool kind)
{
    size_t i;

    if (n == 0 || n > RS_HOOKS_MARKER_WORD)
    {
        return false;
    }
    for (i = 0; i < n; i++)
    {
        unsigned char c = (unsigned char)s[i];

        if (kind ? !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')
                 : c < 0x20 || c == 0x7f)
        {
            return false;
        }
    }
    return !kind || (s[0] != '.' && s[0] != '-');
}

bool rs_hook_marker_parse(const char *text, size_t len, char **kind, char **name)
{
    const char *nl = text ? memchr(text, '\n', len) : NULL;
    const char *rest;
    const char *end;

    *kind = NULL;
    *name = NULL;
    if (!nl)
    {
        return false;
    }
    rest = nl + 1;
    end = memchr(rest, '\n', len - (size_t)(rest - text));
    if (!end || end + 1 != text + len || !marker_word(text, (size_t)(nl - text), true) ||
        !marker_word(rest, (size_t)(end - rest), false))
    {
        return false;
    }
    *kind = rs_xstrndup(text, (size_t)(nl - text));
    *name = rs_xstrndup(rest, (size_t)(end - rest));
    return true;
}

bool rs_hook_restored(const char *hook, const char *kind, const char *name, const char *root,
                      const char *dump_dir, int *code, struct rs_buf *err)
{
    char  *env[6];
    char  *argv[4];
    size_t i;
    bool   ok;

    env[0] = rs_xstrdup("RESTATE_ACTION=restored");
    env[1] = rs_xasprintf("RESTATE_KIND=%s", kind);
    env[2] = rs_xasprintf("RESTATE_NAME=%s", name);
    env[3] = rs_xasprintf("RESTATE_ROOT=%s", root);
    env[4] = rs_xasprintf("RESTATE_DUMP_DIR=%s", dump_dir);
    env[5] = NULL;
    argv[0] = rs_xstrdup(hook);
    argv[1] = rs_xstrdup("restored");
    argv[2] = rs_xstrdup(name);
    argv[3] = NULL;
    *code = -1;
    ok = rs_run_hook(hook, argv, env, RESUME_TIMEOUT, -1, code, err);
    for (i = 0; i < 3; i++)
    {
        free(argv[i]);
    }
    for (i = 0; i < 5; i++)
    {
        free(env[i]);
    }
    return ok;
}

/* The settings in `c` for the hook at `hook`, by its file's name: "KEY=VALUE"
 * a line, the order they were given in. */
static void settings_for(const char *hook, const struct rs_hook_call *c, struct rs_buf *out)
{
    const char *slash = strrchr(hook, '/');
    const char *name = slash ? slash + 1 : hook;
    size_t      len = strlen(name);
    size_t      i;

    for (i = 0; c && i < c->nsettings; i++)
    {
        if (strncmp(c->settings[i], name, len) == 0 && c->settings[i][len] == '.')
        {
            rs_buf_addf(out, "%s%s", out->len ? "\n" : "", c->settings[i] + len + 1);
        }
    }
}

/* A file for a pause to reply in, empty, root's alone: its path, or NULL. */
static char *reply_file(void)
{
    const char *dir = getenv("TMPDIR"); /* Flawfinder: ignore -- only where a file is made */
    char       *path;
    int         fd;

    if (!dir || dir[0] != '/')
    {
        dir = rs_tmp_root();
    }
    path = rs_xasprintf("%s/restate-hook.XXXXXX", dir);
    fd = mkstemp(path);
    if (fd < 0)
    {
        free(path);
        return NULL;
    }
    (void)close(fd);
    return path;
}

/* Whether the reply at `path` is RS_HOOK_LEAVE_OUT, a line of its own; the
 * file removed either way. */
static bool replied_leave_out(const char *path)
{
    char    text[64];
    ssize_t got = 0;
    int     fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    size_t  len;

    if (fd >= 0)
    {
        got = read(fd, text, sizeof(text) - 1);
        (void)close(fd);
    }
    (void)unlink(path);
    if (got <= 0)
    {
        return false;
    }
    len = (size_t)got;
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == ' ' || text[len - 1] == '\t'))
    {
        len--;
    }
    return len == strlen(RS_HOOK_LEAVE_OUT) && memcmp(text, RS_HOOK_LEAVE_OUT, len) == 0;
}

bool rs_hook_run(const char *hook, const char *action, const struct rs_live *l,
                 const struct rs_hook_call *c, bool *leave_out, struct rs_buf *err)
{
    struct rs_buf  paths;
    struct rs_buf  settings;
    struct passwd *pw = getpwuid((uid_t)l->uid);
    char          *reply = leave_out ? reply_file() : NULL;
    char          *env[12];
    char          *argv[4];
    size_t         i;
    int            code = -1;
    bool           ok;

    if (leave_out)
    {
        *leave_out = false;
    }
    rs_buf_init(&paths);
    rs_buf_init(&settings);
    for (i = 0; i < l->npaths; i++)
    {
        rs_buf_addf(&paths, "%s%s", i ? "\n" : "", l->paths[i]);
    }
    settings_for(hook, c, &settings);
    env[0] = rs_xasprintf("RESTATE_ACTION=%s", action);
    env[1] = rs_xasprintf("RESTATE_KIND=%s", l->kind);
    env[2] = rs_xasprintf("RESTATE_NAME=%s", l->name);
    env[3] = rs_xasprintf("RESTATE_PID=%ld", l->pid);
    env[4] = rs_xasprintf("RESTATE_UID=%lu", l->uid);
    env[5] = rs_xasprintf("RESTATE_USER=%s", pw && pw->pw_name ? pw->pw_name : "");
    env[6] = rs_xasprintf("RESTATE_PATHS=%s", paths.data ? paths.data : "");
    env[7] = rs_xasprintf("RESTATE_DUMP_DIR=%s", c && c->dump_dir ? c->dump_dir : "");
    env[8] = rs_xasprintf("RESTATE_QUIESCE=%s", c && c->quiescing ? "yes" : "no");
    env[9] = rs_xasprintf("RESTATE_SETTINGS=%s", settings.data ? settings.data : "");
    env[10] = rs_xasprintf("RESTATE_REPLY=%s", reply ? reply : "");
    env[11] = NULL;
    argv[0] = rs_xstrdup(hook);
    argv[1] = rs_xstrdup(action);
    argv[2] = rs_xstrdup(l->name);
    argv[3] = NULL;
    ok = rs_run_hook(hook, argv, env, strcmp(action, "pause") == 0 ? PAUSE_TIMEOUT : RESUME_TIMEOUT,
                     -1, &code, err);
    if (ok && code != 0)
    {
        rs_buf_addf(err, "%s %s %s exited %d", hook, action, l->name, code);
        ok = false;
    }
    /* Read whether it ran to the end or not: a pause that failed may still
     * say that its files are not worth copying. */
    if (reply)
    {
        *leave_out = replied_leave_out(reply);
        free(reply);
    }
    for (i = 0; i < 3; i++)
    {
        free(argv[i]);
    }
    for (i = 0; i < 11; i++)
    {
        free(env[i]);
    }
    rs_buf_free(&settings);
    rs_buf_free(&paths);
    return ok;
}

/*
 * Runs `HOOK ACTION NAME` and keeps the first PATHS_MAX bytes of what it
 * prints in `text`, with its exit status in *code. False only if it could not
 * be run.
 */
static bool ask(const char *hook, const char *action, const char *name, unsigned timeout,
                struct rs_buf *text, int *code, struct rs_buf *err)
{
    FILE  *out = tmpfile();
    char  *env[3];
    char  *argv[4];
    bool   ok;
    size_t i;

    *code = -1;
    if (!out)
    {
        rs_buf_addf(err, "a temporary file for %s %s: %s", hook, action, strerror(errno));
        return false;
    }
    env[0] = rs_xasprintf("RESTATE_ACTION=%s", action);
    env[1] = rs_xasprintf("RESTATE_NAME=%s", name);
    env[2] = NULL;
    argv[0] = rs_xstrdup(hook);
    argv[1] = rs_xstrdup(action);
    argv[2] = rs_xstrdup(name);
    argv[3] = NULL;
    ok = rs_run_hook(hook, argv, env, timeout, fileno(out), code, err);
    for (i = 0; i < 3; i++)
    {
        free(argv[i]);
    }
    free(env[0]);
    free(env[1]);
    /* Read through the descriptor the hook wrote to: the stream's own
     * buffer was never used. */
    if (ok && lseek(fileno(out), 0, SEEK_SET) == 0)
    {
        char    chunk[4096];
        ssize_t got;

        while ((got = read(fileno(out), chunk, sizeof(chunk))) > 0 && text->len < PATHS_MAX)
        {
            rs_buf_add(text, chunk, (size_t)got);
        }
    }
    (void)fclose(out);
    return ok;
}

enum rs_hook_presence rs_hook_present(const char *hook, const char *name)
{
    struct rs_buf         text;
    struct rs_buf         err;
    int                   code = -1;
    enum rs_hook_presence said = RS_HOOK_UNKNOWN;

    rs_buf_init(&text);
    rs_buf_init(&err);
    if (ask(hook, "present", name, PRESENT_TIMEOUT, &text, &code, &err) && code == 0 && text.data)
    {
        size_t len = strcspn(text.data, "\n");

        if (len == 7 && strncmp(text.data, "present", 7) == 0)
        {
            said = RS_HOOK_PRESENT;
        } else if (len == 6 && strncmp(text.data, "absent", 6) == 0)
        {
            said = RS_HOOK_ABSENT;
        }
    }
    rs_buf_free(&text);
    rs_buf_free(&err);
    return said;
}

bool rs_hook_paths(const char *hook, const char *name, char ***paths, size_t *n,
                   struct rs_buf *err)
{
    struct rs_buf text;
    const char   *p;
    int           code = -1;

    *paths = NULL;
    *n = 0;
    rs_buf_init(&text);
    if (!ask(hook, "paths", name, PATHS_TIMEOUT, &text, &code, err))
    {
        rs_buf_free(&text);
        return false;
    }
    /* One that does not know the question has no paths to give. */
    for (p = code == 0 ? text.data : NULL; p && *p; )
    {
        size_t len = strcspn(p, "\n");

        /* Absolute paths alone, each as the walk would reach it. */
        if (len > 1 && p[0] == '/' && len < PATH_MAX)
        {
            char *line = rs_xstrndup(p, len);
            char *real = realpath(line, NULL); /* Flawfinder: ignore */

            if (real)
            {
                *paths = rs_xreallocarray(*paths, *n + 1, sizeof(**paths));
                (*paths)[(*n)++] = real;
            }
            free(line);
        }
        p += len + (p[len] == '\n' ? 1 : 0);
    }
    rs_buf_free(&text);
    return true;
}
