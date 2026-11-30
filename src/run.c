/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "run.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "hooks.h"

#ifdef _WIN32
/* Windows' own programs, where it keeps them (src/win/compat.c reads these
 * as %SystemRoot% and %ProgramFiles%): curl and ssh-keygen come with
 * Windows; gpg with Gpg4win, if it is installed. No gzip: restate's own
 * (src/deflate.c). Each is in a directory only administrators may change. */
static const char *const gzip_paths[] = { "/SystemRoot/System32/gzip.exe" };
static const char *const curl_paths[] = { "/SystemRoot/System32/curl.exe" };
static const char *const gpgv_paths[] = { "/ProgramFilesX86/GnuPG/bin/gpgv.exe",
                                          "/ProgramFiles/GnuPG/bin/gpgv.exe" };
static const char *const gpg_paths[] = { "/ProgramFilesX86/GnuPG/bin/gpg.exe",
                                         "/ProgramFiles/GnuPG/bin/gpg.exe" };
static const char *const pigz_paths[] = { "/SystemRoot/System32/pigz.exe" };
static const char *const gpgconf_paths[] = { "/ProgramFilesX86/GnuPG/bin/gpgconf.exe",
                                             "/ProgramFiles/GnuPG/bin/gpgconf.exe" };
static const char *const sh_paths[] = { "/SystemRoot/System32/cmd.exe" };
static const char *const ssh_keygen_paths[] = { "/SystemRoot/System32/OpenSSH/ssh-keygen.exe" };
static const char *const pkg_paths[] = { "/SystemRoot/System32/pkg.exe" };
static const char *const rpm_paths[] = { "/SystemRoot/System32/rpm.exe" };
static const char *const zfs_paths[] = { "/SystemRoot/System32/zfs.exe" };
static const char *const mksnap_ffs_paths[] = { "/SystemRoot/System32/mksnap_ffs.exe" };
static const char *const mdconfig_paths[] = { "/SystemRoot/System32/mdconfig.exe" };
static const char *const mount_paths[] = { "/SystemRoot/System32/mount.exe" };
static const char *const umount_paths[] = { "/SystemRoot/System32/umount.exe" };
static const char *const tmutil_paths[] = { "/SystemRoot/System32/tmutil.exe" };
static const char *const mount_apfs_paths[] = { "/SystemRoot/System32/mount_apfs.exe" };
#else
static const char *const gzip_paths[] = { "/usr/bin/gzip", "/bin/gzip" };
/* /usr/local/bin too, for curl and the GnuPG tools: that is where FreeBSD's
 * and OpenBSD's packages put them; and /usr/pkg/bin, where NetBSD's pkgsrc
 * does. A path is used only if it and its directory belong to root and
 * nobody else can write them -- see usable() -- which is what rules out a
 * Homebrew /usr/local/bin on macOS, owned by whoever installed it. */
static const char *const curl_paths[] = { "/usr/bin/curl", "/usr/local/bin/curl",
                                          "/usr/pkg/bin/curl", "/bin/curl" };
static const char *const gpgv_paths[] = { "/usr/bin/gpgv", "/usr/local/bin/gpgv",
                                          "/usr/pkg/bin/gpgv", "/bin/gpgv" };
static const char *const gpg_paths[] = { "/usr/bin/gpg", "/usr/local/bin/gpg",
                                         "/usr/pkg/bin/gpg", "/bin/gpg" };
static const char *const pigz_paths[] = { "/usr/bin/pigz", "/usr/local/bin/pigz",
                                          "/usr/pkg/bin/pigz", "/bin/pigz" };
static const char *const gpgconf_paths[] = { "/usr/bin/gpgconf", "/usr/local/bin/gpgconf",
                                             "/usr/pkg/bin/gpgconf", "/bin/gpgconf" };
static const char *const sh_paths[] = { "/bin/sh", "/usr/bin/sh" };
static const char *const ssh_keygen_paths[] = { "/usr/bin/ssh-keygen", "/usr/local/bin/ssh-keygen",
                                                "/bin/ssh-keygen" };
/* pkg itself, not /usr/sbin/pkg, which only bootstraps it. */
static const char *const pkg_paths[] = { "/usr/local/sbin/pkg" };
static const char *const rpm_paths[] = { "/usr/bin/rpm", "/bin/rpm" };
/* FreeBSD's in /sbin, OpenZFS's on Linux in /usr/sbin or /sbin. */
static const char *const zfs_paths[] = { "/sbin/zfs", "/usr/sbin/zfs", "/usr/local/sbin/zfs" };
/* FreeBSD's, for UFS snapshots. */
static const char *const mksnap_ffs_paths[] = { "/sbin/mksnap_ffs" };
static const char *const mdconfig_paths[] = { "/sbin/mdconfig" };
static const char *const mount_paths[] = { "/sbin/mount" };
static const char *const umount_paths[] = { "/sbin/umount" };
/* macOS's, for APFS snapshots. */
static const char *const tmutil_paths[] = { "/usr/bin/tmutil" };
static const char *const mount_apfs_paths[] = { "/sbin/mount_apfs" };
#endif
/* Windows', for its volume shadow copies (src/winsnap.c). */
static const char *const powershell_paths[] = {
    "/SystemRoot/System32/WindowsPowerShell/v1.0/powershell.exe"
};

/* The environment each program gets beyond PATH and LC_ALL: curl the proxy
 * settings, gpg what it needs to find the key that decrypts an image and to
 * ask for its passphrase. Nothing else is passed to anything. */
static const char *const no_env[] = { NULL };
static const char *const curl_env[] = {
    "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY", NULL
};
static const char *const sh_env[] = {
    "http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "no_proxy", "NO_PROXY", NULL
};
static const char *const gpg_env[] = {
    "HOME", "GNUPGHOME", "GPG_TTY", "TERM", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS", NULL
};

#define ENV_MAX 8
/* What a hook is given beyond PATH and LC_ALL. */
#define HOOK_ENV_MAX 16

struct program {
    const char        *name;
    const char *const *defaults;
    size_t             ndefaults;
    const char *const *paths;
    size_t             npaths;
    const char *const *env;
    const char        *pinned; /* rs_program_pin's choice, checked then */
};

#define PROGRAM(n, list, env) \
    { n, list, sizeof(list) / sizeof((list)[0]), list, sizeof(list) / sizeof((list)[0]), env, NULL }

static struct program programs[RS_PROG_COUNT] = {
    PROGRAM("gzip", gzip_paths, no_env),
    PROGRAM("curl", curl_paths, curl_env),
    PROGRAM("gpgv", gpgv_paths, no_env),
    PROGRAM("gpg", gpg_paths, gpg_env),
    PROGRAM("pigz", pigz_paths, no_env),
    PROGRAM("gpgconf", gpgconf_paths, no_env),
    PROGRAM("sh", sh_paths, sh_env),
    PROGRAM("ssh-keygen", ssh_keygen_paths, no_env),
    PROGRAM("pkg", pkg_paths, no_env),
    PROGRAM("rpm", rpm_paths, no_env),
    PROGRAM("zfs", zfs_paths, no_env),
    PROGRAM("mksnap_ffs", mksnap_ffs_paths, no_env),
    PROGRAM("mdconfig", mdconfig_paths, no_env),
    PROGRAM("mount", mount_paths, no_env),
    PROGRAM("umount", umount_paths, no_env),
    PROGRAM("tmutil", tmutil_paths, no_env),
    PROGRAM("mount_apfs", mount_apfs_paths, no_env),
    PROGRAM("powershell", powershell_paths, no_env),
};

#undef PROGRAM

const char *rs_program_name(enum rs_program p)
{
    return programs[p].name;
}

void rs_program_set_paths(enum rs_program p, const char *const *list, size_t n)
{
    programs[p].pinned = NULL;
    if (list)
    {
        programs[p].paths = list;
        programs[p].npaths = n;
    } else
    {
        programs[p].paths = programs[p].defaults;
        programs[p].npaths = programs[p].ndefaults;
    }
}

/* Owned by root, and writable by nobody else. */
static bool root_only(const struct stat *st)
{
    return st->st_uid == 0 && (st->st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/*
 * A regular file someone may execute, which only root could have put there:
 * the file and its directory both root's and writable by no one else. restate
 * runs as root, and a program anyone else could replace would run as root too.
 */
static bool usable(const char *path)
{
    struct stat st;
    struct stat dir;
    const char *slash = strrchr(path, '/');
    char       *parent;
    bool        ok;

    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) || !(st.st_mode & 0111) || !root_only(&st) ||
        !slash)
    {
        return false;
    }
    parent = slash == path ? rs_xstrdup("/") : rs_xstrndup(path, (size_t)(slash - path));
    ok = stat(parent, &dir) == 0 && root_only(&dir);
    free(parent);
    return ok;
}

const char *rs_program_path(enum rs_program p)
{
    size_t i;

    if (programs[p].pinned)
    {
        return programs[p].pinned;
    }
    for (i = 0; i < programs[p].npaths; i++)
    {
        if (usable(programs[p].paths[i]))
        {
            return programs[p].paths[i];
        }
    }
    return NULL;
}

void rs_program_pin(enum rs_program p)
{
    programs[p].pinned = NULL;
    programs[p].pinned = rs_program_path(p);
}

/* Starts `path` with the descriptors given and `envp`; posix_spawn's code. */
static int spawn_one(const char *path, char *const argv[], char *const envp[], int in_fd,
                     int out_fd, int err_fd, pid_t *pid)
{
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t          attr;
    sigset_t                   reset;
    sigset_t                   none;
    int                        rc;

    (void)posix_spawn_file_actions_init(&actions);
    (void)posix_spawnattr_init(&attr);
    if (in_fd >= 0)
    {
        (void)posix_spawn_file_actions_adddup2(&actions, in_fd, STDIN_FILENO);
    }
    if (out_fd >= 0)
    {
        (void)posix_spawn_file_actions_adddup2(&actions, out_fd, STDOUT_FILENO);
    }
    if (err_fd >= 0)
    {
        (void)posix_spawn_file_actions_adddup2(&actions, err_fd, STDERR_FILENO);
    }
    /* SIGPIPE may be ignored here while an image is written, and an ignored
     * signal survives exec; the child should die of it like any filter. And
     * restate blocks the signals that would stop it while a service is
     * paused -- it must not die before resuming it -- which a child would
     * inherit: it gets none blocked, so a Ctrl-C still stops a hook. */
    (void)sigemptyset(&reset);
    (void)sigaddset(&reset, SIGPIPE);
    (void)sigemptyset(&none);
    (void)posix_spawnattr_setsigdefault(&attr, &reset);
    (void)posix_spawnattr_setsigmask(&attr, &none);
    (void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    rc = posix_spawn(pid, path, &actions, &attr, argv, envp);
    (void)posix_spawn_file_actions_destroy(&actions);
    (void)posix_spawnattr_destroy(&attr);
    return rc;
}

int rs_spawn_alone(const char *path, char *const argv[], char *const env[], int out_fd,
                   pid_t *pid)
{
    static const int           sigs[] = { SIGPIPE, SIGCHLD, SIGHUP, SIGTERM, SIGINT };
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t          attr;
    sigset_t                   reset;
    sigset_t                   none;
    short                      flags = (short)(POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK |
                                               POSIX_SPAWN_SETPGROUP);
    size_t                     i;
    int                        rc;

    (void)posix_spawn_file_actions_init(&actions);
    (void)posix_spawnattr_init(&attr);
    (void)posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    (void)posix_spawn_file_actions_adddup2(&actions, out_fd, STDOUT_FILENO);
    (void)sigemptyset(&reset);
    for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
    {
        (void)sigaddset(&reset, sigs[i]);
    }
    (void)sigemptyset(&none);
    (void)posix_spawnattr_setsigdefault(&attr, &reset);
    (void)posix_spawnattr_setsigmask(&attr, &none);
    (void)posix_spawnattr_setpgroup(&attr, 0);
    (void)posix_spawnattr_setflags(&attr, flags);
    rc = posix_spawn(pid, path, &actions, &attr, argv, env);
    (void)posix_spawn_file_actions_destroy(&actions);
    (void)posix_spawnattr_destroy(&attr);
    return rc;
}

bool rs_spawn(enum rs_program p, char *const argv[], int in_fd, int out_fd, int err_fd,
              pid_t *pid, struct rs_buf *err)
{
    /* posix_spawn takes char *const[] and string literals are const, so the
     * environment is built from writable copies and nothing is cast. */
    const struct program *prog;
    char                 *envp[2 + ENV_MAX + 1];
    size_t                nenv = 0;
    size_t                i;
    int                   rc = ENOENT;

    /* Every caller passes one of the enum's values; checked anyway, since
     * it indexes the table. */
    if ((size_t)p >= RS_PROG_COUNT)
    {
        rs_buf_addf(err, "no program numbered %d", (int)p);
        return false;
    }
    prog = &programs[(size_t)p];
    envp[nenv++] = rs_xstrdup("PATH=/usr/bin:/bin:/usr/local/bin");
    envp[nenv++] = rs_xstrdup("LC_ALL=C");
    for (i = 0; i < ENV_MAX && prog->env[i]; i++)
    {
        /* Untrusted, and not interpreted here: it goes to the program, which
         * reads these very variables itself, as the caller could have set them. */
        const char *v = getenv(prog->env[i]); /* Flawfinder: ignore */

        if (v && *v)
        {
            envp[nenv++] = rs_xasprintf("%s=%s", prog->env[i], v);
        }
    }
    envp[nenv] = NULL;

    if (prog->pinned)
    {
        rc = spawn_one(prog->pinned, argv, envp, in_fd, out_fd, err_fd, pid);
    }
    for (i = 0; !prog->pinned && i < prog->npaths; i++)
    {
        if (!usable(prog->paths[i]))
        {
            continue;
        }
        rc = spawn_one(prog->paths[i], argv, envp, in_fd, out_fd, err_fd, pid);
        if (rc == 0)
        {
            break;
        }
    }
    for (i = 0; i < nenv; i++)
    {
        free(envp[i]);
    }
    if (rc != 0)
    {
        struct rs_buf where;

        rs_buf_init(&where);
        for (i = 0; i < prog->npaths; i++)
        {
            rs_buf_addf(&where, "%s%s", i ? ", " : "", prog->paths[i]);
        }
        rs_buf_addf(err, "could not run %s (looked for %s): %s", prog->name, where.data,
                    strerror(rc));
        rs_buf_free(&where);
        return false;
    }
    return true;
}

bool rs_hook_usable(const char *path)
{
    return usable(path);
}

/* Waits for `pid` until `deadline` (seconds since the epoch, by the monotonic
 * clock); then asks it to stop, and after a few seconds more makes it. */
static bool wait_until(pid_t pid, time_t deadline, int *code, bool *late, struct rs_buf *err)
{
    struct timespec nap = { 0, 50L * 1000 * 1000 };
    struct timespec now;
    int             status = 0;
    int             sig = 0;

    *late = false;
    for (;;)
    {
        pid_t r = waitpid(pid, &status, WNOHANG);

        if (r == pid)
        {
            break;
        }
        if (r < 0 && errno != EINTR)
        {
            rs_buf_addf(err, "waiting for a child process: %s", strerror(errno));
            return false;
        }
        (void)clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec >= deadline)
        {
            /* SIGTERM first; SIGKILL if that has not done it in five more. */
            *late = true;
            sig = sig == 0 ? SIGTERM : SIGKILL;
            (void)kill(pid, sig);
            deadline = now.tv_sec + 5;
        }
        (void)nanosleep(&nap, NULL);
    }
    if (WIFEXITED(status))
    {
        *code = WEXITSTATUS(status);
    } else
    {
        *code = WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 255;
    }
    return true;
}

bool rs_run_hook(const char *path, char *const argv[], char *const env[], unsigned timeout,
                 int out_fd, int *code, struct rs_buf *err)
{
    char           *envp[3 + HOOK_ENV_MAX + 1];
    char           *lib;
    size_t          nenv = 0;
    size_t          i;
    pid_t           pid;
    int             rc;
    bool            late = false;
    bool            ok;
    struct timespec now;

    if (!usable(path))
    {
        rs_buf_addf(err, "%s: not run: it and its directory must be root's, and writable by "
                         "no one else", path);
        return false;
    }
    /* Where the administration tools a hook runs live, /snap/bin (lxc)
     * among them; nothing from the environment restate was started with. */
    envp[nenv++] = rs_xstrdup("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:"
                              "/snap/bin:/usr/pkg/sbin:/usr/pkg/bin");
    envp[nenv++] = rs_xstrdup("LC_ALL=C");
    /* What the shipped hooks share, for them and for a site's copy of one
     * to source (hooks.h). */
    lib = rs_hook_lib();
    if (lib)
    {
        envp[nenv++] = rs_xasprintf("RESTATE_HOOK_LIB=%s", lib);
        free(lib);
    }
    for (i = 0; env && i < HOOK_ENV_MAX && env[i]; i++)
    {
        envp[nenv++] = rs_xstrdup(env[i]);
    }
    envp[nenv] = NULL;
    rc = spawn_one(path, argv, envp, -1, out_fd, -1, &pid);
    for (i = 0; i < nenv; i++)
    {
        free(envp[i]);
    }
    if (rc != 0)
    {
        rs_buf_addf(err, "could not run %s: %s", path, strerror(rc));
        return false;
    }
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    ok = wait_until(pid, now.tv_sec + (time_t)timeout, code, &late, err);
    if (ok && late)
    {
        rs_buf_addf(err, "%s took longer than %u seconds, and was stopped", path, timeout);
        return false;
    }
    return ok;
}

bool rs_wait(pid_t pid, int *code, struct rs_buf *err)
{
    int status = 0;

    while (waitpid(pid, &status, 0) < 0)
    {
        if (errno != EINTR)
        {
            rs_buf_addf(err, "waiting for a child process: %s", strerror(errno));
            return false;
        }
    }
    if (WIFEXITED(status))
    {
        *code = WEXITSTATUS(status);
    } else
    {
        *code = WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 255;
    }
    return true;
}

static void cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD);

    if (flags >= 0)
    {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

static bool open_pipe(int p[2], struct rs_buf *err)
{
    if (pipe(p) < 0)
    {
        rs_buf_addf(err, "pipe: %s", strerror(errno));
        return false;
    }
    cloexec(p[0]);
    cloexec(p[1]);
    return true;
}

bool rs_run(enum rs_program p, char *const argv[], struct rs_buf *out, struct rs_buf *errtext,
            int *code, struct rs_buf *err)
{
    int           op[2] = { -1, -1 };
    int           ep[2] = { -1, -1 };
    struct pollfd fds[2];
    pid_t         pid;
    bool          ok;

    if ((out && !open_pipe(op, err)) || (errtext && !open_pipe(ep, err)))
    {
        if (op[0] >= 0)
        {
            (void)close(op[0]);
            (void)close(op[1]);
        }
        return false;
    }
    ok = rs_spawn(p, argv, -1, op[1], ep[1], &pid, err);
    if (op[1] >= 0)
    {
        (void)close(op[1]);
    }
    if (ep[1] >= 0)
    {
        (void)close(ep[1]);
    }
    if (!ok)
    {
        if (op[0] >= 0)
        {
            (void)close(op[0]);
        }
        if (ep[0] >= 0)
        {
            (void)close(ep[0]);
        }
        return false;
    }
    /* Both streams at once: reading one to the end first could leave the
     * child blocked writing the other into a full pipe. */
    fds[0].fd = op[0];
    fds[0].events = POLLIN;
    fds[1].fd = ep[0];
    fds[1].events = POLLIN;
    while (fds[0].fd >= 0 || fds[1].fd >= 0)
    {
        int k;

        if (poll(fds, 2, -1) < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            break;
        }
        for (k = 0; k < 2; k++)
        {
            char    chunk[4096];
            ssize_t n;

            if (fds[k].fd < 0 || !(fds[k].revents & (POLLIN | POLLHUP | POLLERR)))
            {
                continue;
            }
            n = read(fds[k].fd, chunk, sizeof(chunk));
            if (n > 0)
            {
                rs_buf_add(k == 0 ? out : errtext, chunk, (size_t)n);
            } else if (n == 0 || errno != EINTR)
            {
                (void)close(fds[k].fd);
                fds[k].fd = -1;
            }
        }
    }
    if (out && !out->data)
    {
        rs_buf_add(out, "", 0);
    }
    if (errtext && !errtext->data)
    {
        rs_buf_add(errtext, "", 0);
    }
    return rs_wait(pid, code, err);
}

bool rs_curl_many(const char *const *urls, const char *const *dests, size_t count,
                  const struct rs_curl_opts *co, int *code, struct rs_buf *why,
                  struct rs_buf *err)
{
    struct rs_buf errtext;
    bool          local = count > 0 && rs_starts_with(urls[0], "file://");
    const char   *protos = local ? "=file" : co->plain_http ? "=http,https" : "=https";
    char        **argv = rs_xcalloc(26 + 3 * count, sizeof(*argv));
    char          limit[24];
    size_t        n = 0;
    size_t        i;
    bool          ok;

    argv[n++] = rs_xstrdup("curl");
    argv[n++] = rs_xstrdup("-q");   /* first: ignore ~/.curlrc */
    argv[n++] = rs_xstrdup("--fail");
    argv[n++] = rs_xstrdup("--location");
    argv[n++] = rs_xstrdup("--show-error");
    argv[n++] = rs_xstrdup("--proto");
    argv[n++] = rs_xstrdup(protos);
    argv[n++] = rs_xstrdup("--proto-redir");
    argv[n++] = rs_xstrdup(protos);
    if (!local)
    {
        argv[n++] = rs_xstrdup("--tlsv1.2");
        argv[n++] = rs_xstrdup("--retry");
        argv[n++] = rs_xstrdup("3");
    }
    if (co->max_time > 0)
    {
        (void)snprintf(limit, sizeof(limit), "%u", co->max_time);
        argv[n++] = rs_xstrdup("--max-time");
        argv[n++] = rs_xstrdup(limit);
    }
    if (co->netrc)
    {
        argv[n++] = rs_xstrdup("--netrc-file");
        argv[n++] = rs_xstrdup(co->netrc);
    }
    argv[n++] = rs_xstrdup(co->progress ? "--progress-bar" : "--silent");
    if (co->resume)
    {
        argv[n++] = rs_xstrdup("--continue-at");
        argv[n++] = rs_xstrdup("-");
    }
    /* One process, one connection, for many files from one server; a URL
     * that fails does not stop the rest. */
    for (i = 0; i < count; i++)
    {
        argv[n++] = rs_xstrdup("--output");
        argv[n++] = rs_xstrdup(dests[i]);
        argv[n++] = rs_xstrdup(urls[i]);
    }
    argv[n] = NULL;
    rs_buf_init(&errtext);
    ok = rs_run(RS_PROG_CURL, argv, NULL, co->progress ? NULL : &errtext, code, err);
    for (i = 0; i < n; i++)
    {
        free(argv[i]);
    }
    free(argv);
    if (ok && *code != 0)
    {
        while (errtext.len > 0 && (errtext.data[errtext.len - 1] == '\n' ||
                                   errtext.data[errtext.len - 1] == '\r'))
        {
            errtext.data[--errtext.len] = '\0';
        }
        rs_buf_reset(why);
        rs_buf_addf(why, "curl exit %d%s%s", *code, errtext.len ? ": " : "",
                    errtext.len ? errtext.data : "");
    }
    rs_buf_free(&errtext);
    return ok;
}

bool rs_curl(const char *url, const char *dest, const struct rs_curl_opts *co, int *code,
             struct rs_buf *why, struct rs_buf *err)
{
    return rs_curl_many(&url, &dest, 1, co, code, why, err);
}
