/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gzip.h"
#include "self.h"
#include "sha256.h"
#include "test.h"
#include "util.h"

/* Bytes that do not compress: gzip's output is as large as its input. */
static void noise(uint32_t *x, unsigned char *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        *x ^= *x << 13;
        *x ^= *x >> 17;
        *x ^= *x << 5;
        b[i] = (unsigned char)*x;
    }
}

/*
 * gzip fed, and its output taken, by one loop polling both pipes, as a pack
 * is written, with what it is given not compressing: both pipes fill. Each
 * end waiting on the other is a matter of timing, so pipe_full_says_so is
 * what pins down the room a pipe is said to have; this is the whole of it.
 */
static void gzip_by_poll(void)
{
    static unsigned char in[65536];
    static unsigned char out[65536];
    const size_t         total = (size_t)4 << 20;
    struct rs_gzip       gz;
    struct rs_buf        e;
    uint32_t             x = 2463534242U;
    size_t               made = 0;
    size_t               fed = 0;
    size_t               at = 0;
    size_t               have = 0;
    uint64_t             got = 0;
    int                  tap[2];
    bool                 ok;

    rs_buf_init(&e);
    CHECK(pipe(tap) == 0);
    ok = rs_gzip_compress(tap[1], &gz, &e);
    CHECK(ok);
    (void)close(tap[1]);
    if (!ok)
    {
        (void)close(tap[0]);
        rs_buf_free(&e);
        return;
    }
    (void)fcntl(gz.fd, F_SETFL, fcntl(gz.fd, F_GETFL) | O_NONBLOCK);
    (void)fcntl(tap[0], F_SETFL, fcntl(tap[0], F_GETFL) | O_NONBLOCK);
    while (ok && fed < total)
    {
        struct pollfd p[2] = { { gz.fd, POLLOUT, 0 }, { tap[0], POLLIN, 0 } };
        ssize_t       n;

        if (poll(p, 2, -1) < 0)
        {
            ok = errno == EINTR;
            continue;
        }
        if (p[1].revents != 0 && (n = read(tap[0], out, sizeof(out))) > 0)
        {
            got += (uint64_t)n;
        }
        if ((p[0].revents & POLLOUT) == 0)
        {
            continue;
        }
        if (at == have)
        {
            have = total - made < sizeof(in) ? total - made : sizeof(in);
            noise(&x, in, have);
            made += have;
            at = 0;
        }
        n = write(gz.fd, in + at, have - at);
        if (n > 0)
        {
            at += (size_t)n;
            fed += (size_t)n;
        } else if (n < 0 && errno != EAGAIN && errno != EINTR)
        {
            ok = false;
        }
    }
    (void)close(gz.fd);
    gz.fd = -1;
    for (;;)
    {
        ssize_t n = read(tap[0], out, sizeof(out));

        if (n > 0)
        {
            got += (uint64_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EINTR))
        {
            struct pollfd p = { tap[0], POLLIN, 0 };

            (void)poll(&p, 1, -1);
        } else
        {
            break;
        }
    }
    (void)close(tap[0]);
    CHECK(ok);
    CHECK(rs_gzip_finish(&gz, false, &e));
    CHECK(fed == total);
    CHECK(got > total);
    rs_buf_free(&e);
}

#ifdef _WIN32
static void read_once(void *arg)
{
    static char b[65536];

    (void)read(*(int *)arg, b, sizeof(b));
}
#endif

/*
 * A pipe set O_NONBLOCK, which nobody reads, comes to say it is full --
 * poll without POLLOUT, or write EAGAIN -- before a write blocks: on
 * Windows its room was once reckoned from what its write end cannot see,
 * and a capture stalled for good, writing into a full pipe. And a reader
 * waiting does not make it look full, which would stall it the other way.
 */
static void pipe_full_says_so(void)
{
    static char buf[65536];
    int         p[2];
    int         i;
    bool        full = false;

    CHECK(pipe(p) == 0);
    (void)fcntl(p[1], F_SETFL, fcntl(p[1], F_GETFL) | O_NONBLOCK);
#ifdef _WIN32
    {
        pid_t         t = rs_win_thread(read_once, &p[0]);
        struct pollfd w = { p[1], POLLOUT, 0 };
        int           status;

        CHECK(t > 0);
        (void)poll(NULL, 0, 200); /* its read, under way */
        CHECK(poll(&w, 1, 0) == 1 && (w.revents & POLLOUT) != 0);
        CHECK(write(p[1], buf, 1) == 1);
        CHECK(waitpid(t, &status, 0) == t);
    }
#endif
    for (i = 0; i < 4096 && !full; i++)
    {
        struct pollfd w = { p[1], POLLOUT, 0 };

        if (poll(&w, 1, 0) == 0 || (w.revents & POLLOUT) == 0)
        {
            full = true;
        } else if (write(p[1], buf, sizeof(buf)) < 0)
        {
            full = errno == EAGAIN;
            CHECK(full);
            break;
        }
    }
    CHECK(full);
    (void)close(p[0]);
    (void)close(p[1]);
}

/* OpenBSD's way to its own path: argv[0] as the shell found it. */
static void self_from_argv0(void)
{
#ifndef _WIN32
    char *t = rs_test_tmpdir();
    /* realpath's, as what is found is: macOS's $TMPDIR is under /var, a
     * link to /private/var. */
    char *d = realpath(t, NULL); /* Flawfinder: ignore */
    char *bin = rs_xasprintf("%s/bin", d);
    char *other = rs_xasprintf("%s/other", d);
    char *want;
    char *path;
    char *s;
    char *cwd = getcwd(NULL, 0);

    CHECK(mkdir(bin, 0700) == 0);
    CHECK(mkdir(other, 0700) == 0);
    rs_test_write(bin, "prog", "#!/bin/sh\n", 0700);
    rs_test_write(other, "prog", "not executable\n", 0600);
    want = rs_xasprintf("%s/dir", other);
    CHECK(mkdir(want, 0700) == 0);
    free(want);
    want = rs_xasprintf("%s/prog", bin);

    /* Through PATH: a non-executable file and a missing directory passed by. */
    path = rs_xasprintf("%s/none:%s:%s", d, other, bin);
    s = rs_self_from_argv0("prog", path);
    CHECK_STR(s, want);
    free(s);
    free(path);
    /* An empty entry is the current directory. */
    CHECK(chdir(bin) == 0);
    s = rs_self_from_argv0("prog", "/nonexistent:");
    CHECK_STR(s, want);
    free(s);
    /* With a slash: itself, resolved. */
    s = rs_self_from_argv0("../bin/prog", NULL);
    CHECK_STR(s, want);
    free(s);
    CHECK(cwd && chdir(cwd) == 0);
    free(cwd);
    CHECK(rs_self_from_argv0("prog", "/nonexistent") == NULL);
    CHECK(rs_self_from_argv0("prog", NULL) == NULL);
    CHECK(rs_self_from_argv0("", "/bin") == NULL);
    CHECK(rs_self_from_argv0(NULL, "/bin") == NULL);
    path = rs_xasprintf("%s/dir", other);
    CHECK(rs_self_from_argv0(path, NULL) == NULL);
    free(path);
    path = rs_xasprintf("%s/prog", other);
    CHECK(rs_self_from_argv0(path, NULL) == NULL);
    free(path);
    /* Kept for rs_self_path, which uses it only where the system says
     * nowhere; here it says, and is believed. */
    rs_self_set_argv0("prog");
    s = rs_self_path();
#if defined(__linux__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__APPLE__)
    CHECK(s != NULL && s[0] == '/');
#endif
    free(s);
    rs_self_set_argv0(NULL);
    free(want);
    free(other);
    free(bin);
    rs_test_rmtree(t);
    free(d);
    free(t);
#else
    /* Windows finds itself another way: nothing is taken from argv[0]. */
    CHECK(rs_self_from_argv0("prog", "C:\\bin") == NULL);
#endif
}

static int warn_then_error(const void *arg)
{
    (void)arg;
    rs_warn("first %d", 1);
    rs_quiet = true;
    rs_warn("never shown");
    rs_error("an error is shown even when quiet: %s", "yes");
    rs_quiet = false;
    return 7;
}

void test_util(void)
{
    struct rs_buf b;
    char         *s;
    char         *out;
    char         *err;
    void         *p;

    TEST_CASE("self: OpenBSD's own path, from argv[0] and PATH");
    self_from_argv0();

    TEST_CASE("util: buffers grow and stay terminated");
    rs_buf_init(&b);
    CHECK(b.data == NULL);
    s = rs_buf_detach(&b);
    CHECK_STR(s, "");
    free(s);
    rs_buf_addstr(&b, "abc");
    rs_buf_addc(&b, '-');
    rs_buf_addf(&b, "%d/%s", 42, "x");
    CHECK_STR(b.data, "abc-42/x");
    CHECK_INT(b.len, 8);
    for (int i = 0; i < 1000; i++)
    {
        rs_buf_addc(&b, 'z');
    }
    CHECK_INT(b.len, 1008);
    CHECK_INT(b.data[b.len], '\0');
    rs_buf_reset(&b);
    CHECK_STR(b.data, "");
    rs_buf_add(&b, "", 0);
    CHECK_INT(b.len, 0);
    s = rs_buf_detach(&b);
    CHECK_STR(s, "");
    CHECK(b.data == NULL);
    free(s);
    rs_buf_free(&b);

    TEST_CASE("util: string helpers");
    s = rs_xstrndup("hello", 3);
    CHECK_STR(s, "hel");
    free(s);
    s = rs_xstrndup("hi", 10);
    CHECK_STR(s, "hi");
    free(s);
    s = rs_xasprintf("%s-%04d", "v", 7);
    CHECK_STR(s, "v-0007");
    free(s);
    CHECK(rs_starts_with("/etc/passwd", "/etc"));
    CHECK(!rs_starts_with("/et", "/etc"));
    p = rs_xcalloc(0, 0);
    CHECK(p != NULL);
    free(p);
    p = rs_xreallocarray(NULL, 4, 8);
    CHECK(p != NULL);
    free(p);
    p = rs_xmalloc(0);
    CHECK(p != NULL);
    free(p);

    TEST_CASE("util: restate's own temporary files go where the system keeps them");
    {
        struct stat st;

#ifdef _WIN32
        /* Windows has no /tmp: its own place, a directory, in restate's form. */
        CHECK(strcmp(rs_tmp_root(), "/tmp") != 0);
        CHECK(rs_tmp_root()[0] == '/');
#else
        CHECK_STR(rs_tmp_root(), "/tmp");
#endif
        CHECK(stat(rs_tmp_root(), &st) == 0 && S_ISDIR(st.st_mode));
    }

    TEST_CASE("util: rs_write_all writes all of it, or says it could not");
    {
        char *path = rs_test_tmpdir();
        char *file = rs_xasprintf("%s/written", path);
        int   fd = open(file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        char  back[16] = { 0 };

        CHECK(fd >= 0);
        CHECK(rs_write_all(fd, "hello, world", 12));
        CHECK(rs_write_all(fd, "", 0));
        CHECK(close(fd) == 0);
        fd = open(file, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0 && read(fd, back, sizeof(back)) == 12);
        CHECK_STR(back, "hello, world");
        /* Read-only: refused, with why. */
        errno = 0;
        CHECK(!rs_write_all(fd, "x", 1));
        CHECK(errno != 0);
        (void)close(fd);
        rs_test_rmtree(path);
        free(file);
        free(path);
    }

    TEST_CASE("util: warnings respect --quiet, errors do not");
    CHECK_INT(rs_test_capture(warn_then_error, NULL, &out, &err), 7);
    CHECK_STR(out, "");
    CHECK_CONTAINS(err, "restate: warning: first 1");
    CHECK(strstr(err, "never shown") == NULL);
    CHECK_CONTAINS(err, "restate: an error is shown even when quiet: yes");
    free(out);
    free(err);

    TEST_CASE("util: a pipe nobody reads says it is full before a write blocks");
    pipe_full_says_so();

    TEST_CASE("util: gzip fed and drained by poll does not stall on what will not compress");
    gzip_by_poll();
}

void test_sha256(void)
{
    char             hex[RS_SHA256_HEX_SIZE];
    struct rs_sha256 ctx;
    char             million[1000];
    int              i;

    TEST_CASE("sha256: the FIPS 180-4 test vectors");
    rs_sha256_hex("", 0, hex);
    CHECK_STR(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    rs_sha256_hex("abc", 3, hex);
    CHECK_STR(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    rs_sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, hex);
    CHECK_STR(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    TEST_CASE("sha256: a million 'a's, fed in uneven pieces");
    memset(million, 'a', sizeof(million));
    rs_sha256_init(&ctx);
    for (i = 0; i < 1000; i++)
    {
        /* 1000 bytes at a time, split 7 + 993 so the buffering path runs. */
        rs_sha256_update(&ctx, million, 7);
        rs_sha256_update(&ctx, million + 7, sizeof(million) - 7);
    }
    rs_sha256_final(&ctx, hex);
    CHECK_STR(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

    TEST_CASE("sha256: recognizing a digest");
    CHECK(rs_sha256_valid_hex(hex));
    CHECK(!rs_sha256_valid_hex("abc"));
    hex[10] = 'G';
    CHECK(!rs_sha256_valid_hex(hex));
    CHECK(!rs_sha256_valid_hex(
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"));
    CHECK(!rs_sha256_valid_hex(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550"));
}
