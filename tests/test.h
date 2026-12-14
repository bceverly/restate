/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * A test harness in one header.
 *
 * No external framework: restate is a small C program with no dependencies,
 * and a test runner that needs a package installed before `make test` works
 * would undo that. What is here is what a unit test needs -- a name, checks
 * that keep going after a failure so one run reports every problem, and a
 * count at the end.
 */
#ifndef RESTATE_TEST_H
#define RESTATE_TEST_H

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "restate.h"

extern int         rs_test_checks;
extern int         rs_test_failures;
extern const char *rs_test_case;
/* This program, as an absolute path, for a test that runs it again. */
extern const char *rs_test_argv0;

void rs_test_begin(const char *name);
void rs_test_fail(const char *file, int line, const char *fmt, ...)
    RESTATE_PRINTF(3, 4);

/* A fresh scratch directory under $TMPDIR, removed by rs_test_rmtree. The
 * returned string is the caller's to free. */
char *rs_test_tmpdir(void);
void  rs_test_rmtree(const char *path);
/* Whether gpg can make the tests a key: gpg itself, gpgconf, and the
 * gpg-agent that holds a secret key -- which a system can be without even
 * where gpg is installed, a package build's chroot among them. */
bool  rs_test_have_gpg(void);
/* Writes `text` to `dir`/`name`, creating it with `mode`. */
void  rs_test_write(const char *dir, const char *name, const char *text, unsigned mode);
/* Runs `fn` with stdout and stderr sent to files, and returns what it
 * returned; the captured text lands in `out` and `err` (caller frees). */
int   rs_test_capture(int (*fn)(const void *), const void *arg, char **out, char **err);
/* What is in the file at `path`, "" if it cannot be read; the caller frees it. */
char *rs_test_slurp(const char *path);
/* Whether the file at `path` is private as a mode of `mode` says: its mode,
 * on Unix; on Windows, which has none, whether anyone besides its owner may
 * read or write it (as fstat says, from its ACL) where `mode` says no one. */
bool rs_test_private(const char *path, unsigned mode);

#define TEST_CASE(name) rs_test_begin(name)

#define CHECK(cond)                                                            \
    do {                                                                       \
        rs_test_checks++;                                                      \
        if (!(cond))                                                           \
            rs_test_fail(__FILE__, __LINE__, "%s", #cond);                     \
    } while (0)

#define CHECK_STR(actual, expected)                                            \
    do {                                                                       \
        const char *a_ = (actual);                                             \
        const char *e_ = (expected);                                           \
        rs_test_checks++;                                                      \
        if (!a_ || !e_ || strcmp(a_, e_) != 0)                                 \
            rs_test_fail(__FILE__, __LINE__, "expected \"%s\", got \"%s\"",    \
                         e_ ? e_ : "(null)", a_ ? a_ : "(null)");              \
    } while (0)

#define CHECK_INT(actual, expected)                                            \
    do {                                                                       \
        long long a_ = (long long)(actual);                                    \
        long long e_ = (long long)(expected);                                  \
        rs_test_checks++;                                                      \
        if (a_ != e_)                                                          \
            rs_test_fail(__FILE__, __LINE__, "%s: expected %lld, got %lld",    \
                         #actual, e_, a_);                                     \
    } while (0)

#define CHECK_CONTAINS(haystack, needle)                                       \
    do {                                                                       \
        const char *h_ = (haystack);                                           \
        rs_test_checks++;                                                      \
        if (!h_ || !strstr(h_, (needle)))                                      \
            rs_test_fail(__FILE__, __LINE__, "\"%s\" does not contain \"%s\"", \
                         h_ ? h_ : "(null)", (needle));                        \
    } while (0)

/* Every suite, declared here and called from test_main.c. */
void test_util(void);
void test_sha256(void);
void test_crypto(void);
void test_seal(void);
void test_sign(void);
void test_md5(void);
void test_blake2b(void);
void test_sha1(void);
void test_deflate(void);
void test_pkgdb(void);
void test_xattr(void);
void test_fsflags(void);
void test_repos(void);
void test_chflags(void);
void test_acl(void);
void test_fda(void);
void test_snapshots(void);
void test_live(void);
void test_sources(void);
void test_repo(void);
void test_glob(void);
void test_rules(void);
void test_json(void);
void test_meta(void);
void test_index(void);
void test_image(void);
void test_machine(void);
void test_packages(void);
void test_restore(void);
void test_accounts(void);
void test_installer(void);
void test_rebuild(void);
void test_pgp(void);
void test_bsd(void);
void test_bsdsheet(void);
void test_progress(void);
void test_scan(void);
void test_diff(void);
void test_opts(void);
void test_cmd(void);
void test_reinstall(void);
void test_baseline(void);
void test_identity(void);
void test_clones(void);
void test_jobs(void);
void test_arch(void);
void test_result(void);
void test_grant(void);
void test_request(void);
void test_remote(void);
void test_httpsurl(void);
#ifdef RS_WITH_PROXY
/* tests/proxy/: built only where restate-proxy can be (scripts/tls.sh). */
void test_tls(void);
void test_serve(void);
void test_sessions(void);
void test_commit(void);
void test_quota(void);
void test_confine(void);
/* The confined half of test_confine, as `unittests --confine-test ROLE REPO
 * STAGING OTHER`. */
int  test_confine_run(char **args);
/* The server half of test_tls, as `unittests --tls-serve FD CERT KEY HOW`. */
int  test_tls_serve(char **args);
void test_https(void);
void test_settings(void);
/* The server half of test_https, as `unittests --https-serve FD CERT KEY HOW`. */
int  test_https_serve(char **args);
/* A self-signed certificate for `cn` and its key, DIR/NAME.crt and
 * DIR/NAME.key, made by openssl(1): false if it could not be. */
bool rs_test_make_cert(const char *dir, const char *name, const char *cn);
#endif

#endif /* RESTATE_TEST_H */
