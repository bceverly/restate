/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Running another program: the one place restate does.
 *
 * restate runs eighteen programs, each for something it should not do itself:
 * gzip (compression), pigz (the same compression on every core, where it is
 * installed), curl (HTTPS), gpgv (OpenPGP signature checks), gpg (encrypting,
 * decrypting and signing images), gpgconf (stopping the gpg-agent a
 * signature started in a throwaway home), sh (the script restore
 * --packages writes, which runs apt, snap and the rest as a person would)
 * ssh-keygen (new SSH host keys, for restore --as), FreeBSD's pkg and rpm
 * (what each package installed, which they keep in SQLite), and zfs, and
 * FreeBSD's mksnap_ffs, mdconfig, mount and umount, and macOS's tmutil and
 * mount_apfs, and Windows' PowerShell (the snapshots capture --from-snapshot
 * reads from, snap.h and winsnap.h). Writing a
 * compressor, a TLS stack or an OpenPGP implementation here would be
 * hundreds of lines of exactly the code that should not be written twice;
 * linking a library for them would end "links nothing but libc". As
 * separate processes their code stays out of this address space.
 *
 * Each is found at a fixed absolute path -- never through $PATH, because
 * restate runs as root and a PATH reaching a user-writable directory would
 * hand that user root -- and used only if it and its directory belong to root
 * and are writable by nobody else. It is started with posix_spawn: no shell,
 * nothing run in the child before the exec, and an environment of PATH and
 * LC_ALL plus what that one program needs: the proxy variables for curl and
 * for sh (apt reads them), and for gpg the home, terminal and display it
 * finds a key and asks for its passphrase with.
 *
 * And, with capture --quiesce, hooks: the scripts that pause a database or a
 * VM while its files are copied (hooks.h), held to the same rule of being
 * root's and writable by no one else, file and directory.
 */
#ifndef RESTATE_RUN_H
#define RESTATE_RUN_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "util.h"

enum rs_program {
    RS_PROG_GZIP = 0,
    RS_PROG_CURL,
    RS_PROG_GPGV,
    RS_PROG_GPG,
    RS_PROG_PIGZ,
    RS_PROG_GPGCONF,
    RS_PROG_SH,
    RS_PROG_SSH_KEYGEN,
    RS_PROG_PKG,
    RS_PROG_RPM,
    RS_PROG_ZFS,
    RS_PROG_MKSNAP_FFS,
    RS_PROG_MDCONFIG,
    RS_PROG_MOUNT,
    RS_PROG_UMOUNT,
    RS_PROG_TMUTIL,
    RS_PROG_MOUNT_APFS,
    RS_PROG_POWERSHELL,
    RS_PROG_COUNT
};

/* "gzip", "curl", "gpgv", "gpg", "pigz", "gpgconf", "sh", "ssh-keygen", "pkg",
 * "rpm", "zfs", "mksnap_ffs", "mdconfig", "mount", "umount", "tmutil",
 * "mount_apfs". */
const char *rs_program_name(enum rs_program p);

/* The first of the program's fixed paths that is an executable file, or
 * NULL: for messages, and for deciding whether a feature is available. */
const char *rs_program_path(enum rs_program p);

/*
 * Replaces a program's fixed paths, for the unit tests' benefit -- they need a
 * program that is missing and one that fails. NULL restores the default.
 * Nothing in restate itself calls it, and no option or variable reaches it.
 */
void rs_program_set_paths(enum rs_program p, const char *const *list, size_t n);

/* Checks `p`'s paths now, as rs_program_path does, and from then on uses the
 * one found without checking again (until rs_program_set_paths). For a
 * process about to be confined: unveil leaves it the program but not the
 * directory holding it, which the check needs to see. */
void rs_program_pin(enum rs_program p);

/*
 * Starts the program with `in_fd`, `out_fd` and `err_fd` as its standard
 * input, output and error; -1 leaves that one as restate's own. A path that is
 * not an executable file is skipped before it is tried, because not every
 * posix_spawn can say an exec failed: OpenBSD's, and glibc's under valgrind,
 * report success and leave the child to exit 127 -- which rs_wait reports.
 */
bool rs_spawn(enum rs_program p, char *const argv[], int in_fd, int out_fd, int err_fd,
              pid_t *pid, struct rs_buf *err);

/*
 * Starts the program at `path` and does not wait for it: for a caller that
 * watches it in a poll loop of its own, restate-proxy's quota hook. Standard
 * input /dev/null, standard output `out_fd`, standard error the caller's;
 * the environment `env` and nothing else; a process group of its own, so that
 * what it starts can be killed with it; no signal blocked, and SIGPIPE,
 * SIGCHLD, SIGHUP, SIGTERM and SIGINT as they would be by default. Returns
 * posix_spawn's code: 0, or why it could not be started.
 */
int rs_spawn_alone(const char *path, char *const argv[], char *const env[], int out_fd,
                   pid_t *pid);

/* Waits for `pid`. *code is its exit status, or 128 + the signal that
 * killed it. */
bool rs_wait(pid_t pid, int *code, struct rs_buf *err);

/*
 * Runs the program to completion. Its standard output and error are captured
 * into `out` and `errtext` when those are not NULL, and left as restate's own
 * when they are. *code as rs_wait's.
 */
bool rs_run(enum rs_program p, char *const argv[], struct rs_buf *out, struct rs_buf *errtext,
            int *code, struct rs_buf *err);

/* Whether `path` is a file restate would run: an executable regular file,
 * it and its directory root's and writable by no one else. */
bool rs_hook_usable(const char *path);

/*
 * Runs the hook at `path` with `argv`, and an environment of PATH (the
 * system's administration directories), LC_ALL and the "NAME=value" strings
 * in `env` (NULL-terminated, at most 16). Its standard input and error are
 * restate's own, and its standard output too unless `out_fd` is not -1. It is
 * stopped -- SIGTERM, then SIGKILL -- once it has run `timeout` seconds. True
 * if it ran to an end, with *code as rs_wait's; false, with the reason in
 * `err`, if it could not be run or had to be stopped.
 */
bool rs_run_hook(const char *path, char *const argv[], char *const env[], unsigned timeout,
                 int out_fd, int *code, struct rs_buf *err);

/* How rs_curl fetches. */
struct rs_curl_opts {
    bool     resume;       /* carry on from what `dest` holds already */
    bool     progress;     /* a progress bar on the terminal, not a quiet run */
    bool     plain_http;   /* http:// too, for what is checked by its signature */
    unsigned max_time;     /* seconds before giving up, or 0 for no limit */
    /* A netrc file of credentials for the hosts that need them (curl
     * --netrc-file), or NULL: apt's, for a repository that wants a login. */
    const char *netrc;
};

/*
 * curl, fetching `url` into `dest`: HTTPS only -- or file:, for a mirror that
 * is a local directory -- unless co->plain_http, redirects held to the same,
 * ~/.curlrc ignored. Without a progress bar its complaints are captured, and
 * a failure's go in `why` rather than onto the terminal ahead of restate's
 * own message. False only if it could not be run; *code says how it went.
 */
bool rs_curl(const char *url, const char *dest, const struct rs_curl_opts *co, int *code,
             struct rs_buf *why, struct rs_buf *err);

/*
 * The same for `count` files at once, url[i] into dests[i], in one curl and
 * over one connection where they share a server: a URL that fails does not
 * stop the others, and *code is curl's for the last that failed. What was
 * fetched has to be checked file by file.
 */
bool rs_curl_many(const char *const *urls, const char *const *dests, size_t count,
                  const struct rs_curl_opts *co, int *code, struct rs_buf *why,
                  struct rs_buf *err);

#endif /* RESTATE_RUN_H */
