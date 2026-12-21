/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/un.h>
#endif

#include "cmd.h"
#include "image.h"
#include "index.h"
#include "pgp.h"
#include "run.h"
#include "test.h"

static int quiet_system(const char *cmd)
{
    char *full = rs_xasprintf("%s > /dev/null 2>&1", cmd);
    int   rc = system(full);

    free(full);
    return rc;
}

static int run(const void *arg)
{
    return rs_cmd_run(arg);
}

/* How many GnuPG homes for a secret key there are, this user's. */
static size_t secret_homes(void)
{
    static const char *const dirs[] = { "/tmp", "/dev/shm", "/run" };
    size_t                   n = 0;
    size_t                   i;

    for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
    {
        DIR           *d = opendir(dirs[i]);
        struct dirent *e;

        while (d && (e = readdir(d)) != NULL)
        {
            char       *path = rs_xasprintf("%s/%s", dirs[i], e->d_name);
            struct stat st;

            if (strncmp(e->d_name, "restate-gpg.", 12) == 0 && lstat(path, &st) == 0 &&
                st.st_uid == geteuid())
            {
                n++;
            }
            free(path);
        }
        if (d)
        {
            (void)closedir(d);
        }
    }
    return n;
}

#ifndef _WIN32
/* The secret key's home that process `pid` made, if there is one. */
static char *home_of(pid_t pid)
{
    static const char *const dirs[] = { "/tmp", "/dev/shm", "/run" };
    char                    *prefix = rs_xasprintf("restate-gpg.%ld.", (long)pid);
    char                    *home = NULL;
    size_t                   i;

    for (i = 0; !home && i < sizeof(dirs) / sizeof(dirs[0]); i++)
    {
        DIR           *d = opendir(dirs[i]);
        struct dirent *e;

        while (d && !home && (e = readdir(d)) != NULL)
        {
            if (strncmp(e->d_name, prefix, strlen(prefix)) == 0)
            {
                home = rs_xasprintf("%s/%s", dirs[i], e->d_name);
            }
        }
        if (d)
        {
            (void)closedir(d);
        }
    }
    free(prefix);
    return home;
}

/* Where the agent for `home` listens, as gpgconf says; "" if it does not. */
static char *agent_socket(const char *home)
{
    char *cmd = rs_xasprintf("gpgconf --homedir '%s' --list-dirs agent-socket 2>/dev/null", home);
    FILE *f = popen(cmd, "r");
    char  line[512] = "";

    if (f)
    {
        if (!fgets(line, sizeof(line), f))
        {
            line[0] = '\0';
        }
        (void)pclose(f);
    }
    line[strcspn(line, "\n")] = '\0';
    free(cmd);
    return rs_xstrdup(line);
}

/* Whether an agent answers at `sock`, waiting up to five seconds for one that
 * is going to be gone; `want` is the answer being waited for. */
static bool agent_answers(const char *sock, bool want)
{
    int tries;

    for (tries = 0; tries < 50; tries++)
    {
        struct sockaddr_un a;
        int                fd = socket(AF_UNIX, SOCK_STREAM, 0);
        bool               up;

        memset(&a, 0, sizeof(a));
        a.sun_family = AF_UNIX;
        (void)snprintf(a.sun_path, sizeof(a.sun_path), "%s", sock);
        up = fd >= 0 && connect(fd, (const struct sockaddr *)&a, sizeof(a)) == 0;
        if (fd >= 0)
        {
            (void)close(fd);
        }
        if (up == want)
        {
            return up;
        }
        (void)usleep(100000);
    }
    return !want;
}

/* A child that takes the secret key into a home, tells its agent's socket
 * down `fd`, and ends with `sig`; the socket read back, "" if none came. */
static char *killed_with_key(const char *sec, int sig, int *status)
{
    int   p[2];
    pid_t pid;
    char  sock[512] = "";

    *status = 0;
    if (pipe(p) != 0)
    {
        return rs_xstrdup("");
    }
    pid = fork();
    if (pid == 0)
    {
        struct rs_buf why;

        (void)close(p[0]);
        rs_buf_init(&why);
        if (rs_pgp_use_secret_key(&sec, 1, &why))
        {
            char *home = home_of(getpid());
            char *at = home ? agent_socket(home) : rs_xstrdup("");

            (void)!write(p[1], at, strlen(at));
            (void)close(p[1]);
            free(at);
            free(home);
            (void)raise(sig);
        }
        _exit(3);
    }
    (void)close(p[1]);
    if (pid > 0)
    {
        ssize_t n = read(p[0], sock, sizeof(sock) - 1);

        sock[n > 0 ? n : 0] = '\0';
        (void)waitpid(pid, status, 0);
    }
    (void)close(p[0]);
    return rs_xstrdup(sock);
}
#endif

/* Whether this gpg can decrypt with a secret key exported from `home` once it
 * is imported somewhere else, as --decrypt-with does: GnuPG 2.5 with
 * libgcrypt 1.12 cannot, with a cv25519 key, and libgcrypt 1.12.0 cannot
 * reliably (GnuPG T8094) -- as a service runs it, and depending on the very
 * path of the GnuPG home. So asked of restate itself, which imports into a
 * home of its own and says, before it starts, when it cannot. */
static bool gpg_reimports;

static bool reimports(const char *home, const char *dir)
{
    char         *probe = rs_xasprintf("%s/probe.sec", dir);
    char         *cmd = rs_xasprintf("GNUPGHOME='%s' gpg --batch --export-secret-keys > '%s' "
                                     "2>/dev/null", home, probe);
    const char   *keys[1];
    struct rs_buf err;
    bool          ok;

    rs_buf_init(&err);
    keys[0] = probe;
    ok = system(cmd) == 0 && rs_pgp_use_secret_key(keys, 1, &err);
    rs_pgp_forget_secret_key();
    rs_buf_free(&err);
    (void)unlink(probe);
    free(cmd);
    free(probe);
    return ok;
}

/* The secret key in `sec` given with --decrypt-with: used, said, and gone
 * after, and gone too when a signal ends restate while it is there. */
static void secret_key_cases(const char *sec, const char *pub)
{
    struct rs_buf err;
    size_t        before = secret_homes();
#ifndef _WIN32
    char         *sock;
    int           st = 0;
#endif

    rs_buf_init(&err);
    if (!gpg_reimports)
    {
        TEST_CASE("pgp: a secret key this gpg cannot use once imported, refused, saying so");
        CHECK(!rs_pgp_use_secret_key(&sec, 1, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "once it is imported");
        CHECK_INT(secret_homes(), before);
        rs_buf_free(&err);
        (void)printf("  (secret key file tests skipped: this gpg cannot use one it imports)\n");
        return;
    }
    TEST_CASE("pgp: a secret key given as a file, in a home of its own");
    CHECK_STR(rs_pgp_key_place(), "this user's GnuPG home");
    CHECK(rs_pgp_use_secret_key(&sec, 1, &err));
    CHECK_STR(rs_pgp_key_place(), "the key files --decrypt-with gives");
    CHECK_INT(secret_homes(), before + 1);
    rs_pgp_forget_secret_key();
    rs_pgp_forget_secret_key();
    CHECK_STR(rs_pgp_key_place(), "this user's GnuPG home");
    CHECK_INT(secret_homes(), before);

    TEST_CASE("pgp: a file with no secret key in it, or none at all");
    CHECK(!rs_pgp_use_secret_key(&pub, 1, &err));
    CHECK_CONTAINS(err.data, "no secret key in it");
    rs_buf_reset(&err);
    {
        const char *both[] = { sec, "/nonexistent/key.sec" };

        CHECK(!rs_pgp_use_secret_key(both, 2, &err));
        CHECK_CONTAINS(err.data, "gpg --with-colons failed");
    }
    CHECK_INT(secret_homes(), before);
    {
        static const char *const missing[] = { "/nonexistent/gpg" };

        rs_buf_reset(&err);
        rs_program_set_paths(RS_PROG_GPG, missing, 1);
        CHECK(!rs_pgp_use_secret_key(&sec, 1, &err));
        CHECK_CONTAINS(err.data, "decrypting needs gpg");
        rs_program_set_paths(RS_PROG_GPG, NULL, 0);
    }
    rs_buf_free(&err);

#ifndef _WIN32
    /* Unix's alone. */
    TEST_CASE("pgp: a signal that ends restate takes the secret key's home, and its agent");
    sock = killed_with_key(sec, SIGTERM, &st);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);
    CHECK_INT(secret_homes(), before);
    CHECK(sock[0] != '\0');
    CHECK(!agent_answers(sock, false));
    free(sock);

    TEST_CASE("pgp: a home SIGKILL left, and its agent, gone with the next secret key");
    sock = killed_with_key(sec, SIGKILL, &st);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    CHECK_INT(secret_homes(), before + 1);
    CHECK(sock[0] != '\0' && agent_answers(sock, true));
    rs_buf_reset(&err);
    CHECK(rs_pgp_use_secret_key(&sec, 1, &err));
    CHECK_INT(secret_homes(), before + 1);
    CHECK(!agent_answers(sock, false));
    rs_pgp_forget_secret_key();
    CHECK_INT(secret_homes(), before);
    rs_buf_free(&err);
    free(sock);
#endif
}

static void detect_cases(void)
{
    static const unsigned char gz[] = { 0x1f, 0x8b, 0x08, 0x00 };
    static const unsigned char old_pkesk[] = { 0x84, 0x5e, 0x03 };
    static const unsigned char old_skesk[] = { 0x8c, 0x0d, 0x04 };
    static const unsigned char new_pkesk[] = { 0xc1, 0x5e, 0x03 };
    static const unsigned char new_skesk[] = { 0xc3, 0x0d, 0x04 };
    static const unsigned char signature[] = { 0x89, 0x01, 0x33 };
    static const char          armor[] = "-----BEGIN PGP MESSAGE-----\n\nhQ==\n";

    TEST_CASE("pgp: what an encrypted message looks like");
    CHECK(rs_pgp_detect(old_pkesk, sizeof(old_pkesk)));
    CHECK(rs_pgp_detect(old_skesk, sizeof(old_skesk)));
    CHECK(rs_pgp_detect(new_pkesk, sizeof(new_pkesk)));
    CHECK(rs_pgp_detect(new_skesk, sizeof(new_skesk)));
    CHECK(rs_pgp_detect((const unsigned char *)armor, strlen(armor)));
    CHECK(!rs_pgp_detect(gz, sizeof(gz)));
    CHECK(!rs_pgp_detect(signature, sizeof(signature)));
    CHECK(!rs_pgp_detect(old_pkesk, 1));
    CHECK(!rs_pgp_detect((const unsigned char *)"{\"format\"", 9));
}

/* Where a message's encrypted data begins, from packets made by hand. */
static void data_offset_cases(void)
{
    /* A public-key session key packet (new format, 4 bytes of body), then
     * a symmetric one (old format, 2), then the data: integrity-protected
     * (18), with a partial length, as gpg writes a stream. */
    static const unsigned char msg[] = {
        0xc1, 0x04, 0x03, 0x01, 0x02, 0x03,
        0x8c, 0x02, 0x04, 0x09,
        0xd2, 0xea, 0x01, 0x02
    };
    /* A symmetric session key alone, then old-format encrypted data (9). */
    static const unsigned char pass_only[] = { 0xc3, 0x01, 0x04, 0xa4, 0x05, 0x00 };
    /* A session key packet with no data after it, and one cut short. */
    static const unsigned char no_data[] = { 0xc1, 0x02, 0x03, 0x01 };
    /* Data where the session key packets should be. */
    static const unsigned char no_keys[] = { 0xd2, 0x05, 0x01 };
    /* A literal data packet (11) after the key: not encrypted data. */
    static const unsigned char literal[] = { 0xc1, 0x01, 0x03, 0xcb, 0x01, 0x00 };
    bool                       to_keys = false;

    TEST_CASE("pgp: where a message's encrypted data begins, past its session keys");
    CHECK_INT((int)rs_pgp_data_offset(msg, sizeof(msg), &to_keys), 10);
    CHECK(to_keys);
    CHECK_INT((int)rs_pgp_data_offset(pass_only, sizeof(pass_only), &to_keys), 3);
    CHECK(!to_keys);
    CHECK_INT((int)rs_pgp_data_offset(no_data, sizeof(no_data), &to_keys), 0);
    CHECK_INT((int)rs_pgp_data_offset(msg, 5, &to_keys), 0);
    CHECK_INT((int)rs_pgp_data_offset(no_keys, sizeof(no_keys), &to_keys), 0);
    CHECK_INT((int)rs_pgp_data_offset(literal, sizeof(literal), &to_keys), 0);
}

/* The key ids at the head of an encrypted message, from packets made by hand. */
static void issuer_cases(void)
{
    /* A v4 signature: version, type, algorithms, the hashed subpackets -- a
     * creation time, then the issuer fingerprint, v4 -- and the unhashed, a
     * key ID; then the hash's first bytes and the MPIs, which are not read. */
    static const unsigned char v4[] = {
        0xc2, 0x32, 0x04, 0x00, 0x16, 0x0a, 0x00, 0x1d,
        0x05, 0x02, 0x6a, 0x00, 0x00, 0x00,
        0x16, 0x21, 0x04, 0x76, 0xfc, 0x5d, 0x5d, 0x87, 0xad, 0xce, 0x70, 0xd3, 0xaf, 0x87,
        0x2f, 0xae, 0xcd, 0x3f, 0x3f, 0x70, 0xff, 0x0a, 0x48,
        0x00, 0x0a, 0x09, 0x10, 0xae, 0xcd, 0x3f, 0x3f, 0x70, 0xff, 0x0a, 0x48,
        0x12, 0x34, 0x01
    };
    /* Old-format header, and a key ID alone, in the unhashed area. */
    static const unsigned char v4_keyid[] = {
        0x88, 0x13, 0x04, 0x00, 0x01, 0x08, 0x00, 0x00, 0x00, 0x0a,
        0x09, 0x10, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00
    };
    /* Neither area names a key. */
    static const unsigned char anonymous[] = { 0xc2, 0x08, 0x04, 0x00, 0x01, 0x08,
                                               0x00, 0x00, 0x00, 0x00 };
    /* v6: four-byte area lengths, a 32-byte fingerprint, the five-byte
     * subpacket length form. */
    static const unsigned char v6[] = {
        0xc2, 0x34, 0x06, 0x00, 0x1b, 0x0a, 0x00, 0x00, 0x00, 0x27,
        0xff, 0x00, 0x00, 0x00, 0x22, 0x21, 0x06,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
        0x1d, 0x1e, 0x1f, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00
    };
    /* v3: the key ID at its fixed place. */
    static const unsigned char v3[] = {
        0xc2, 0x13, 0x03, 0x05, 0x00, 0x6a, 0x00, 0x00, 0x00, 0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18, 0x01, 0x08, 0x00, 0x00
    };
    char   out[65];
    size_t i;

    TEST_CASE("pgp: who a detached signature says made it");
    CHECK(rs_pgp_sig_issuer(v4, sizeof(v4), out));
    CHECK_STR(out, "76FC5D5D87ADCE70D3AF872FAECD3F3F70FF0A48");
    CHECK(rs_pgp_sig_issuer(v4_keyid, sizeof(v4_keyid), out));
    CHECK_STR(out, "0102030405060708");
    CHECK(rs_pgp_sig_issuer(v6, sizeof(v6), out));
    CHECK_STR(out, "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20");
    CHECK(rs_pgp_sig_issuer(v3, sizeof(v3), out));
    CHECK_STR(out, "1112131415161718");

    TEST_CASE("pgp: and what names none, or is not a signature");
    /* Cut short anywhere: never more than is there. */
    for (i = 0; i < sizeof(v4); i++)
    {
        CHECK(!rs_pgp_sig_issuer(v4, i, out));
    }
    for (i = 0; i < sizeof(v6) - 5; i++)
    {
        CHECK(!rs_pgp_sig_issuer(v6, i, out));
    }
    {
        unsigned char b[sizeof(v4)];

        /* Not a signature packet; another version; an area longer than the
         * packet; a subpacket longer than its area; one of no length. */
        memcpy(b, v4, sizeof(b));
        b[0] = 0xc1;
        CHECK(!rs_pgp_sig_issuer(b, sizeof(b), out));
        memcpy(b, v4, sizeof(b));
        b[2] = 5;
        CHECK(!rs_pgp_sig_issuer(b, sizeof(b), out));
        memcpy(b, v4, sizeof(b));
        b[7] = 0x40;
        CHECK(!rs_pgp_sig_issuer(b, sizeof(b), out));
        memcpy(b, v4, sizeof(b));
        b[8] = 0x1d;
        CHECK(!rs_pgp_sig_issuer(b, sizeof(b), out));
        memcpy(b, v4, sizeof(b));
        b[8] = 0x00;
        CHECK(!rs_pgp_sig_issuer(b, sizeof(b), out));
    }
    CHECK(!rs_pgp_sig_issuer(anonymous, sizeof(anonymous), out));
    CHECK_STR(out, "");
    CHECK(!rs_pgp_sig_issuer(NULL, 0, out));
    CHECK(!rs_pgp_sig_issuer((const unsigned char *)"\xc2\x00", 2, out));
}

static void recipient_cases(void)
{
    /* New format: a v3 PKESK to 0102030405060708, then the same again, then a
     * SKESK, then one to 1112131415161718 -- and then the message. */
    static const unsigned char v3[] = {
        0xc1, 0x0a, 0x03, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x12,
        0xc1, 0x0a, 0x03, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x12,
        0xc3, 0x02, 0x04, 0x09,
        0x84, 0x0a, 0x03, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x01,
        0xd2, 0x01, 0x01
    };
    /* v6 PKESKs (RFC 9580): to a v4 key, whose id is its fingerprint's last 8
     * bytes; to a v6 key, its first 8; and to no one in particular. */
    static const unsigned char v6[] = {
        0xc1, 0x18, 0x06, 0x15, 0x04,
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
        0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0x19,
        0xc1, 0x24, 0x06, 0x21, 0x06,
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
        0xce, 0xcf, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb,
        0xdc, 0xdd, 0xde, 0xdf, 0x19,
        0xc1, 0x03, 0x06, 0x00, 0x19
    };
    /* Old-format two- and four-byte lengths, and a two-byte new-format one. */
    static const unsigned char lengths[] = {
        0x85, 0x00, 0x0a, 0x03, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x01,
        0x86, 0x00, 0x00, 0x00, 0x0a, 0x03, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
        0x01
    };
    static const unsigned char partial[] = { 0xc1, 0xe0, 0x03, 0x01 };
    static const unsigned char indeterminate[] = { 0x87, 0x03, 0x01 };
    static const unsigned char signature[] = { 0x89, 0x01, 0x33 };
    char                       ids[4][17];

    TEST_CASE("pgp: the keys a message is encrypted to, read in the clear");
    CHECK_INT(rs_pgp_recipients(v3, sizeof(v3), ids, 4), 2);
    CHECK_STR(ids[0], "0102030405060708");
    CHECK_STR(ids[1], "1112131415161718");
    CHECK_INT(rs_pgp_recipients(v6, sizeof(v6), ids, 4), 3);
    CHECK_STR(ids[0], "B0B1B2B3B4B5B6B7");
    CHECK_STR(ids[1], "C0C1C2C3C4C5C6C7");
    CHECK_STR(ids[2], "0000000000000000");
    CHECK_INT(rs_pgp_recipients(lengths, sizeof(lengths), ids, 4), 2);
    CHECK_STR(ids[0], "2122232425262728");
    CHECK_STR(ids[1], "3132333435363738");

    TEST_CASE("pgp: no more keys than there is room for, or than the bytes hold");
    CHECK_INT(rs_pgp_recipients(v3, sizeof(v3), ids, 1), 1);
    CHECK_INT(rs_pgp_recipients(v3, 11, ids, 4), 0);
    CHECK_INT(rs_pgp_recipients(v3, 12, ids, 4), 1);
    CHECK_INT(rs_pgp_recipients(lengths, 2, ids, 4), 0);
    CHECK_INT(rs_pgp_recipients(partial, sizeof(partial), ids, 4), 0);
    CHECK_INT(rs_pgp_recipients(indeterminate, sizeof(indeterminate), ids, 4), 0);
    CHECK_INT(rs_pgp_recipients(signature, sizeof(signature), ids, 4), 0);
    CHECK_INT(rs_pgp_recipients((const unsigned char *)"plain", 5, ids, 4), 0);
    CHECK_INT(rs_pgp_recipients(v6 + 25, 5, ids, 4), 0);
}

static void failure_cases(const char *dir)
{
    static const char *const missing[] = { "/nonexistent/gpg" };
    const char              *keys[1] = { NULL };
    struct rs_pgp            pg;
    struct rs_buf            err;
    char                    *nokey = rs_xasprintf("%s/no-such-key.gpg", dir);

    rs_buf_init(&err);
    TEST_CASE("pgp: what stops an encryption before it starts");
    CHECK(!rs_pgp_encrypt(keys, 0, 1, &pg, &err));
    CHECK_CONTAINS(err.data, "at least one recipient");
    keys[0] = nokey;
    rs_buf_reset(&err);
    CHECK(!rs_pgp_encrypt(keys, 1, 1, &pg, &err));
    CHECK_CONTAINS(err.data, "no-such-key.gpg");
    rs_test_write(dir, "garbage.gpg", "not a key\n", 0644);
    free(nokey);
    nokey = rs_xasprintf("%s/garbage.gpg", dir);
    keys[0] = nokey;
    rs_program_set_paths(RS_PROG_GPG, missing, 1);
    rs_buf_reset(&err);
    CHECK(!rs_pgp_encrypt(keys, 1, 1, &pg, &err));
    CHECK_CONTAINS(err.data, "could not run gpg");
    rs_buf_reset(&err);
    CHECK(!rs_pgp_decrypt(0, &pg, &err));
    CHECK_CONTAINS(err.data, "could not run gpg");
    rs_program_set_paths(RS_PROG_GPG, NULL, 0);
    free(nokey);
    rs_buf_free(&err);
}

/*
 * A message to the key in `home` with AEAD's data packet (tag 20), as gpg 2.3
 * writes to a key that allows it and gpg 2.4 with --force-ocb: its session key taken from
 * its head, and its data packet alone decrypted with it, as a rekeyed file is.
 * gpg 2.3 gives such a key as "9.2:HEX", and takes a data packet of AEAD's
 * for armor unless told it is not.
 */
static void aead_session_case(const char *dir, const char *home)
{
    char         *plain = rs_xasprintf("%s/aead.txt", dir);
    char         *enc = rs_xasprintf("%s/aead.txt.gpg", dir);
    char         *data = rs_xasprintf("%s/aead.data", dir);
    /* --force-ocb from gpg 2.4, --force-aead in 2.3. */
    char         *cmd = rs_xasprintf("dd if=/dev/zero bs=1000 count=100 2> /dev/null | "
                                     "tr '\\0' 'a' > '%s' && for f in --force-ocb --force-aead; "
                                     "do GNUPGHOME='%s' gpg --batch --trust-model always $f "
                                     "-r test@example.invalid -o '%s' --yes --encrypt '%s' "
                                     "> /dev/null 2>&1 && exit 0; done; exit 1",
                                     plain, home, enc, plain);
    struct rs_buf whole;
    struct rs_buf err;
    struct rs_buf back;
    unsigned char key[48];
    size_t        klen = 0;
    size_t        off;
    bool          to_keys = false;

    rs_buf_init(&whole);
    rs_buf_init(&err);
    rs_buf_init(&back);
    if (quiet_system(cmd) != 0)
    {
        (void)printf("  (AEAD session key test skipped: this gpg cannot be made to write AEAD)\n");
        goto done;
    }
    TEST_CASE("pgp: an AEAD message's session key, and its data packet read with it");
    {
        FILE  *f = fopen(enc, "rb");
        char   chunk[4096];
        size_t got;

        CHECK(f != NULL);
        while (f && (got = fread(chunk, 1, sizeof(chunk), f)) > 0)
        {
            rs_buf_add(&whole, chunk, got);
        }
        if (f)
        {
            (void)fclose(f);
        }
    }
    off = rs_pgp_data_offset((const unsigned char *)whole.data, whole.len, &to_keys);
    CHECK(off > 0 && to_keys);
    CHECK((unsigned char)whole.data[off] == 0xd4);    /* new-format tag 20 */
    CHECK(rs_pgp_session_key((const unsigned char *)whole.data, whole.len, key, &klen, &err));
    CHECK_STR(err.data ? err.data : "", "");
    CHECK_INT(key[0], 9);
    CHECK_INT((int)klen, 33);
    {
        FILE *f = fopen(data, "wb");

        CHECK(f && fwrite(whole.data + off, 1, whole.len - off, f) == whole.len - off);
        if (f)
        {
            (void)fclose(f);
        }
    }
    {
        int           fd = open(data, O_RDONLY);
        struct rs_pgp pg;
        char          chunk[4096];
        ssize_t       got;

        memset(&pg, 0, sizeof(pg));
        pg.fd = -1;
        CHECK(fd >= 0 && rs_pgp_decrypt_session(fd, key, klen, &pg, &err));
        while (pg.fd >= 0 && (got = read(pg.fd, chunk, sizeof(chunk))) > 0)
        {
            rs_buf_add(&back, chunk, (size_t)got);
        }
        CHECK(pg.fd >= 0 && rs_pgp_finish(&pg, false, &err));
        CHECK_STR(err.data ? err.data : "", "");
        CHECK_INT((int)back.len, 100000);
        CHECK(back.len > 0 && back.data[0] == 'a' && back.data[back.len - 1] == 'a');
        if (fd >= 0)
        {
            (void)close(fd);
        }
    }
done:
    rs_buf_free(&whole);
    rs_buf_free(&err);
    rs_buf_free(&back);
    free(cmd);
    free(plain);
    free(enc);
    free(data);
}

void test_pgp(void)
{
    char                  *dir = rs_test_tmpdir();
    char                  *home = rs_xasprintf("%s/gnupg", dir);
    char                  *empty = rs_xasprintf("%s/empty", dir);
    char                  *pub = rs_xasprintf("%s/pub.gpg", dir);
    char                  *img = rs_xasprintf("%s/img.tgz.gpg", dir);
    char                  *sec = rs_xasprintf("%s/sec.gpg", dir);
    char                  *tree = rs_xasprintf("%s/tree", dir);
    char                  *old_home = getenv("GNUPGHOME") ? rs_xstrdup(getenv("GNUPGHOME")) : NULL;
    const char            *keys[2];
    struct rs_image_writer iw;
    struct rs_index        ix;
    struct rs_index        back;
    struct rs_buf          err;
    char                  *cmd;

    detect_cases();
    data_offset_cases();
    recipient_cases();
    issuer_cases();
    failure_cases(dir);

    if (!rs_program_path(RS_PROG_GPG) || !rs_test_have_gpg())
    {
        (void)printf("  (image encryption tests skipped: they need gpg)\n");
        goto done;
    }

    TEST_CASE("pgp: a key to encrypt to");
    (void)mkdir(home, 0700);
    (void)mkdir(empty, 0700);
    cmd = rs_xasprintf("GNUPGHOME='%s' gpg --batch --pinentry-mode loopback --passphrase '' "
                       "--quick-gen-key 'restate test <test@example.invalid>' "
                       "default default never",
                       home);
    CHECK(quiet_system(cmd) == 0);
    free(cmd);
    cmd = rs_xasprintf("GNUPGHOME='%s' gpg --batch --export > '%s' 2>/dev/null", home, pub);
    CHECK(system(cmd) == 0);
    free(cmd);
    gpg_reimports = reimports(home, dir);
    (void)setenv("GNUPGHOME", home, 1);
    aead_session_case(dir, home);

    TEST_CASE("pgp: an encrypted image, written and read back");
    rs_buf_init(&err);
    rs_index_init(&ix);
    ix.root = rs_xstrdup("/");
    CHECK(rs_image_begin(&iw, img, &err));
    keys[0] = pub;
    keys[1] = pub;
    iw.recipients = keys;
    iw.nrecipients = 2;
    CHECK(rs_image_finish(&iw, &ix, &err));
    CHECK_STR(err.data ? err.data : "", "");
    {
        /* Each part encrypted on its own, and named so. */
        char *list = rs_xasprintf("tar -tf '%s' | tr '\\n' ' ' | grep -qx "
                                  "'restate/index.json.gz.gpg restate/kit.tar.gz.gpg "
                                  "restate/files.tar.gz.gpg '", img);
        char *head = rs_xasprintf("cd '%s' && tar -xf '%s' restate/files.tar.gz.gpg && "
                                  "dd if=restate/files.tar.gz.gpg bs=2 count=1 2> /dev/null | "
                                  "od -An -tx1 | "
                                  "grep -qv '1f 8b'", dir, img);

        CHECK(system(list) == 0);
        CHECK(system(head) == 0);
        free(list);
        free(head);
    }
    rs_index_init(&back);
    CHECK(rs_index_load(&back, img, &err));
    CHECK_STR(back.root, "/");
    rs_index_free(&back);

    TEST_CASE("pgp: without the secret key it cannot be read");
    (void)setenv("GNUPGHOME", empty, 1);
    rs_index_init(&back);
    rs_buf_reset(&err);
    CHECK(!rs_index_load(&back, img, &err));
    CHECK_CONTAINS(err.data, "could not decrypt it");
    rs_index_free(&back);
    (void)setenv("GNUPGHOME", home, 1);

    TEST_CASE("pgp: a key file gpg cannot use leaves no image behind");
    (void)unlink(img);
    keys[0] = rs_xasprintf("%s/garbage.gpg", dir);
    CHECK(rs_image_begin(&iw, img, &err));
    iw.recipients = keys;
    iw.nrecipients = 1;
    rs_buf_reset(&err);
    CHECK(!rs_image_finish(&iw, &ix, &err));
    CHECK_CONTAINS(err.data, "gpg failed");
    CHECK(access(img, F_OK) != 0);
    free((char *)keys[0]);

    TEST_CASE("pgp: capture --encrypt-to");
    {
        struct rs_options o;
        const char       *recips[1];
        char             *out = NULL;
        char             *errs = NULL;

        (void)mkdir(tree, 0755);
        rs_test_write(tree, "secret.key", "the key\n", 0600);
        memset(&o, 0, sizeof(o));
        o.command = CMD_CAPTURE;
        o.root = tree;
        o.output = img;
        o.no_default_rules = true;
        o.quiet = true;
        recips[0] = pub;
        o.recipients = recips;
        o.nrecipients = 1;
        CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_OK);
        free(out);
        free(errs);
        o.command = CMD_VERIFY;
        o.args = &img;
        o.nargs = 1;
        o.output = NULL;
        CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_OK);
        free(out);
        free(errs);

        /* Restored: the files part decrypted on its own, and only it. */
        {
            char       *into = rs_xasprintf("%s/restored", dir);
            char       *key = rs_xasprintf("%s/restored/secret.key", dir);
            const char *keyf[1];

            (void)mkdir(into, 0755);
            o.command = CMD_RESTORE;
            o.root = into;
            o.allow_unverified = true;
            CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_OK);
            CHECK(access(key, F_OK) == 0);
            free(out);
            free(errs);

            /* Without the secret key, nothing is put back. */
            (void)unlink(key);
            (void)setenv("GNUPGHOME", empty, 1);
            CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_TROUBLE);
            CHECK(access(key, F_OK) != 0);
            (void)setenv("GNUPGHOME", home, 1);
            free(out);
            free(errs);

            /* Or with the secret key given as a file, no GnuPG home holding it. */
            cmd = rs_xasprintf("GNUPGHOME='%s' gpg --batch --export-secret-keys > '%s' "
                               "2>/dev/null", home, sec);
            CHECK(system(cmd) == 0);
            free(cmd);
            (void)setenv("GNUPGHOME", empty, 1);
            keyf[0] = sec;
            o.decrypt_with = keyf;
            o.ndecrypt_with = 1;
            if (gpg_reimports)
            {
                CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_OK);
                CHECK(access(key, F_OK) == 0);
            } else
            {
                CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_TROUBLE);
                CHECK_CONTAINS(errs, "once it is imported");
            }
            CHECK_STR(rs_pgp_key_place(), "this user's GnuPG home");
            free(out);
            free(errs);
            keyf[0] = pub;
            CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_TROUBLE);
            CHECK_CONTAINS(errs, "--decrypt-with: ");
            free(out);
            free(errs);
            o.decrypt_with = NULL;
            o.ndecrypt_with = 0;
            secret_key_cases(sec, pub);
            (void)setenv("GNUPGHOME", home, 1);
            o.root = tree;
            free(key);
            free(into);
        }

        o.command = CMD_CAPTURE;
        o.output = img;
        o.args = NULL;
        o.nargs = 0;
        recips[0] = "/nonexistent/key.gpg";
        CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(errs, "--encrypt-to /nonexistent/key.gpg");
        free(out);
        free(errs);
        {
            static const char *const missing[] = { "/nonexistent/gpg" };

            recips[0] = pub;
            rs_program_set_paths(RS_PROG_GPG, missing, 1);
            CHECK_INT(rs_test_capture(run, &o, &out, &errs), RESTATE_EXIT_TROUBLE);
            CHECK_CONTAINS(errs, "--encrypt-to needs gpg");
            rs_program_set_paths(RS_PROG_GPG, NULL, 0);
            free(out);
            free(errs);
        }
    }

    cmd = rs_xasprintf("GNUPGHOME='%s' gpgconf --kill gpg-agent", home);
    (void)quiet_system(cmd);
    free(cmd);
    rs_index_free(&ix);
    rs_buf_free(&err);

done:
    if (old_home)
    {
        (void)setenv("GNUPGHOME", old_home, 1);
    } else
    {
        (void)unsetenv("GNUPGHOME");
    }
    rs_test_rmtree(dir);
    free(old_home);
    free(home);
    free(empty);
    free(pub);
    free(img);
    free(sec);
    free(tree);
    free(dir);
}
