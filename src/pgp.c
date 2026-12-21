/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "pgp.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#endif

#include "json.h"
#include "run.h"
#include "util.h"

#define ARMOR "-----BEGIN PGP MESSAGE-----"

bool rs_pgp_detect(const unsigned char *head, size_t len)
{
    unsigned tag;

    if (len >= sizeof(ARMOR) - 1 && memcmp(head, ARMOR, sizeof(ARMOR) - 1) == 0)
    {
        return true;
    }
    if (len < 2 || !(head[0] & 0x80))
    {
        return false;
    }
    /* RFC 9580 packet headers: the new format's tag is the low six bits, the
     * old format's the four above the length type. An encrypted message
     * starts with a session key, public-key (1) or symmetric (3). */
    tag = (head[0] & 0x40) ? (unsigned)(head[0] & 0x3f) : (unsigned)((head[0] >> 2) & 0x0f);
    return tag == 1 || tag == 3;
}

/* One packet's tag and body at `p`, `left` bytes from the end: the length of
 * its header, or 0 if it is not whole there or its length is one only a
 * stream knows (indeterminate, or partial). RFC 9580, 4.2. */
static size_t packet_at(const unsigned char *p, size_t left, unsigned *tag, size_t *body)
{
    size_t h;

    if (left < 2 || !(p[0] & 0x80))
    {
        return 0;
    }
    if (p[0] & 0x40)
    {
        *tag = p[0] & 0x3f;
        if (p[1] < 192)
        {
            *body = p[1];
            h = 2;
        } else if (p[1] < 224)
        {
            if (left < 3)
            {
                return 0;
            }
            *body = ((size_t)(p[1] - 192) << 8) + p[2] + 192;
            h = 3;
        } else if (p[1] == 255 && left >= 6)
        {
            *body = ((size_t)p[2] << 24) | ((size_t)p[3] << 16) | ((size_t)p[4] << 8) | p[5];
            h = 6;
        } else
        {
            return 0;
        }
    } else
    {
        static const size_t sizes[] = { 1, 2, 4 };
        size_t              n;
        size_t              i;

        *tag = (p[0] >> 2) & 0x0f;
        if ((p[0] & 3) == 3)
        {
            return 0;
        }
        n = sizes[p[0] & 3];
        if (left < 1 + n)
        {
            return 0;
        }
        *body = 0;
        for (i = 0; i < n; i++)
        {
            *body = (*body << 8) | p[1 + i];
        }
        h = 1 + n;
    }
    return *body <= left - h ? h : 0;
}

/* `n` bytes of `b` in uppercase hex into `out`. */
static void hex_of(const unsigned char *b, size_t n, char *out)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t            i;

    for (i = 0; i < n; i++)
    {
        out[2 * i] = hex[b[i] >> 4];
        out[2 * i + 1] = hex[b[i] & 15];
    }
    out[2 * n] = '\0';
}

/*
 * The issuer in the `len` bytes of subpackets at `p`: a fingerprint (33)
 * into fpr, a key ID (16) into keyid, each left alone if there is none.
 * False if the area is not well formed. RFC 9580, 5.2.3.7.
 */
static bool issuer_in(const unsigned char *p, size_t len, char *fpr, char *keyid)
{
    size_t at = 0;

    while (at < len)
    {
        size_t n;
        size_t h;

        if (p[at] < 192)
        {
            n = p[at];
            h = 1;
        } else if (p[at] < 255)
        {
            if (len - at < 2)
            {
                return false;
            }
            n = ((size_t)(p[at] - 192) << 8) + p[at + 1] + 192;
            h = 2;
        } else
        {
            if (len - at < 5)
            {
                return false;
            }
            n = ((size_t)p[at + 1] << 24) | ((size_t)p[at + 2] << 16) |
                ((size_t)p[at + 3] << 8) | p[at + 4];
            h = 5;
        }
        if (n == 0 || n > len - at - h)
        {
            return false;
        }
        {
            const unsigned char *s = p + at + h;
            unsigned             type = s[0] & 0x7f;

            if (type == 33 && ((n == 22 && s[1] == 4) || (n == 34 && s[1] == 6)))
            {
                hex_of(s + 2, n - 2, fpr);
            } else if (type == 16 && n == 9)
            {
                hex_of(s + 1, 8, keyid);
            }
        }
        at += h + n;
    }
    return true;
}

bool rs_pgp_sig_issuer(const unsigned char *data, size_t len, char *out)
{
    unsigned             tag = 0;
    size_t               body = 0;
    size_t               h = data ? packet_at(data, len, &tag, &body) : 0;
    const unsigned char *b = data ? data + h : NULL;
    char                 fpr[65] = "";
    char                 keyid[17] = "";

    out[0] = '\0';
    if (h == 0 || tag != 2 || body < 1)
    {
        return false;
    }
    if (b[0] == 3 && body >= 15)
    {
        /* v3: the key ID at a fixed place. */
        hex_of(b + 7, 8, out);
        return true;
    }
    if (b[0] == 4 && body >= 6)
    {
        size_t hashed = ((size_t)b[4] << 8) | b[5];
        size_t unhashed;

        if (hashed > body - 6 || body - 6 - hashed < 2)
        {
            return false;
        }
        unhashed = ((size_t)b[6 + hashed] << 8) | b[7 + hashed];
        if (unhashed > body - 8 - hashed || !issuer_in(b + 6, hashed, fpr, keyid) ||
            !issuer_in(b + 8 + hashed, unhashed, fpr, keyid))
        {
            return false;
        }
    } else if (b[0] == 6 && body >= 8)
    {
        size_t hashed = ((size_t)b[4] << 24) | ((size_t)b[5] << 16) | ((size_t)b[6] << 8) | b[7];
        size_t unhashed;

        if (hashed > body - 8 || body - 8 - hashed < 4)
        {
            return false;
        }
        unhashed = ((size_t)b[8 + hashed] << 24) | ((size_t)b[9 + hashed] << 16) |
                   ((size_t)b[10 + hashed] << 8) | b[11 + hashed];
        if (unhashed > body - 12 - hashed || !issuer_in(b + 8, hashed, fpr, keyid) ||
            !issuer_in(b + 12 + hashed, unhashed, fpr, keyid))
        {
            return false;
        }
    } else
    {
        return false;
    }
    (void)snprintf(out, 65, "%s", fpr[0] ? fpr : keyid);
    return out[0] != '\0';
}

size_t rs_pgp_recipients(const unsigned char *data, size_t len, char ids[][17], size_t max)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t            at = 0;
    size_t            n = 0;

    if (!data)
    {
        return 0;
    }
    while (n < max && at < len)
    {
        unsigned             tag = 0;
        size_t               body = 0;
        size_t               h = packet_at(data + at, len - at, &tag, &body);
        const unsigned char *b = data + at + h;
        const unsigned char *id = NULL;
        static const unsigned char none[8] = { 0 };

        /* Session keys, public (1) or symmetric (3), come first; what
         * follows them is the message, which says nothing of keys. */
        if (h == 0 || (tag != 1 && tag != 3))
        {
            break;
        }
        if (tag == 1 && body >= 10 && b[0] == 3)
        {
            id = b + 1;
        } else if (tag == 1 && body >= 2 && b[0] == 6)
        {
            /* A key version and its fingerprint, or nothing for a recipient
             * left anonymous: a v4 key's id is its fingerprint's last 8
             * bytes, a v6 key's its first 8. */
            if (b[1] == 0)
            {
                id = none;
            } else if (b[1] == 21 && b[2] == 4 && body >= 23)
            {
                id = b + 3 + 12;
            } else if (b[1] == 33 && b[2] == 6 && body >= 35)
            {
                id = b + 3;
            }
        }
        if (id)
        {
            bool   seen = false;
            size_t i;

            for (i = 0; i < 8; i++)
            {
                ids[n][2 * i] = hex[id[i] >> 4];
                ids[n][2 * i + 1] = hex[id[i] & 15];
            }
            ids[n][16] = '\0';
            for (i = 0; i < n && !seen; i++)
            {
                seen = strcmp(ids[i], ids[n]) == 0;
            }
            n += seen ? 0 : 1;
        }
        at += h + body;
    }
    return n;
}

static void cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD);

    if (flags >= 0)
    {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

static bool make_pipe(int p[2], struct rs_buf *err)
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

/* The throwaway home, and whatever gpg left in it: files, and one level of
 * directories (private-keys-v1.d, public-keys.d). */
static void remove_home(const char *home) /* NOLINT(misc-no-recursion) */
{
    DIR           *d = opendir(home);
    struct dirent *e;

    while (d && (e = readdir(d)) != NULL)
    {
        char       *path;
        struct stat st;

        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
        {
            continue;
        }
        path = rs_xasprintf("%s/%s", home, e->d_name);
        if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode))
        {
            remove_home(path);
        } else
        {
            (void)unlink(path);
        }
        free(path);
    }
    if (d)
    {
        (void)closedir(d);
    }
    (void)rmdir(home);
}

bool rs_pgp_encrypt(const char *const *recipients, size_t n, int out_fd, struct rs_pgp *pg,
                    struct rs_buf *err)
{
    char  **argv;
    size_t  a = 0;
    size_t  i;
    int     p[2];
    bool    ok;

    memset(pg, 0, sizeof(*pg));
    pg->fd = -1;
    if (n == 0)
    {
        rs_buf_addstr(err, "encrypting needs at least one recipient's public key");
        return false;
    }
    for (i = 0; i < n; i++)
    {
        int fd = open(recipients[i], O_RDONLY | O_CLOEXEC);

        if (fd < 0)
        {
            rs_buf_addf(err, "%s: %s", recipients[i], strerror(errno));
            return false;
        }
        (void)close(fd);
    }
    pg->home = rs_xasprintf("%s/restate-gpg.XXXXXX", rs_tmp_root());
    if (!mkdtemp(pg->home))
    {
        rs_buf_addf(err, "a GnuPG home under %s: %s", rs_tmp_root(), strerror(errno));
        free(pg->home);
        pg->home = NULL;
        return false;
    }
    argv = rs_xcalloc(16 + 2 * n, sizeof(*argv));
    argv[a++] = rs_xstrdup("gpg");
    argv[a++] = rs_xstrdup("--homedir");
    argv[a++] = rs_xstrdup(pg->home);
    argv[a++] = rs_xstrdup("--batch");
    argv[a++] = rs_xstrdup("--no-tty");
    argv[a++] = rs_xstrdup("--quiet");
    argv[a++] = rs_xstrdup("--no-options");
    /* The keys are the ones named on the command line, which is all the
     * trust there is to decide; and the data is gzip's, so not compressed again. */
    argv[a++] = rs_xstrdup("--trust-model");
    argv[a++] = rs_xstrdup("always");
    argv[a++] = rs_xstrdup("--compress-algo");
    argv[a++] = rs_xstrdup("none");
    argv[a++] = rs_xstrdup("--encrypt");
    for (i = 0; i < n; i++)
    {
        argv[a++] = rs_xstrdup("--recipient-file");
        argv[a++] = rs_xstrdup(recipients[i]);
    }
    argv[a] = NULL;
    ok = make_pipe(p, err);
    if (ok)
    {
        ok = rs_spawn(RS_PROG_GPG, argv, p[0], out_fd, -1, &pg->pid, err);
        (void)close(p[0]);
        if (ok)
        {
            pg->fd = p[1];
        } else
        {
            (void)close(p[1]);
        }
    }
    for (i = 0; i < a; i++)
    {
        free(argv[i]);
    }
    free(argv);
    if (!ok)
    {
        remove_home(pg->home);
        free(pg->home);
        pg->home = NULL;
    }
    return ok;
}

/* The passphrase --passphrase-fd gave, for every gpg that needs one; NULL
 * for gpg to ask for it as it would. */
static char *passphrase;

void rs_pgp_set_passphrase(const char *text)
{
    if (passphrase)
    {
        volatile char *v = passphrase;

        while (*v)
        {
            *v++ = '\0';
        }
        free(passphrase);
        passphrase = NULL;
    }
    if (text)
    {
        passphrase = rs_xstrdup(text);
    }
}

/* The descriptor `fd`, which gpg is to inherit, as its --*-fd options take
 * it: a number, which on Windows is a handle's, the handle given to gpg as
 * well as its standard three (rs_win_child_fd). */
static char *fd_arg(int fd)
{
#ifdef _WIN32
    return rs_win_child_fd(fd);
#else
    return rs_xasprintf("%d", fd);
#endif
}

/*
 * The passphrase, for one gpg to read: a pipe with it in, whose reading end
 * the child inherits and the caller closes once gpg has started. -1 if there
 * is no passphrase, or no pipe. A passphrase is far smaller than a pipe holds,
 * so writing it all before gpg starts cannot block.
 */
static int text_pipe(const char *text)
{
    int    p[2];
    size_t len;
    bool   ok;

    if (!text || pipe(p) != 0)
    {
        return -1;
    }
    len = strlen(text);
    ok = write(p[1], text, len) == (ssize_t)len && write(p[1], "\n", 1) == 1;
    (void)close(p[1]);
    cloexec(p[0]);
    {
        /* Inherited by gpg alone: it is cleared again once gpg has started. */
        int flags = fcntl(p[0], F_GETFD);

        (void)fcntl(p[0], F_SETFD, flags & ~FD_CLOEXEC);
    }
    if (!ok)
    {
        (void)close(p[0]);
        return -1;
    }
    return p[0];
}

static int passphrase_pipe(void)
{
    return text_pipe(passphrase);
}

/* Adds what makes gpg read the passphrase from `fd` to argv at *a. */
static void passphrase_args(char **argv, size_t *a, int fd)
{
    argv[(*a)++] = rs_xstrdup("--pinentry-mode");
    argv[(*a)++] = rs_xstrdup("loopback");
    argv[(*a)++] = rs_xstrdup("--passphrase-fd");
    argv[(*a)++] = fd_arg(fd);
}

/* The GnuPG home rs_pgp_use_secret_key made, which every gpg decrypting
 * runs in; NULL for the invoking user's own. */
static char *secret_home;

bool rs_pgp_decrypt(int in_fd, struct rs_pgp *pg, struct rs_buf *err)
{
    char  *argv[14];
    size_t a = 0;
    size_t i;
    int    pfd = passphrase_pipe();
    int    p[2];
    bool   ok;

    memset(pg, 0, sizeof(*pg));
    pg->fd = -1;
    argv[a++] = rs_xstrdup("gpg");
    if (secret_home)
    {
        argv[a++] = rs_xstrdup("--homedir");
        argv[a++] = rs_xstrdup(secret_home);
        argv[a++] = rs_xstrdup("--no-options");
    }
    argv[a++] = rs_xstrdup("--quiet");
    argv[a++] = rs_xstrdup("--batch");
    if (pfd >= 0)
    {
        passphrase_args(argv, &a, pfd);
    }
    argv[a++] = rs_xstrdup("--decrypt");
    argv[a] = NULL;
    ok = make_pipe(p, err);
    if (ok && !rs_spawn(RS_PROG_GPG, argv, in_fd, p[1], -1, &pg->pid, err))
    {
        (void)close(p[0]);
        (void)close(p[1]);
        ok = false;
    }
    if (ok)
    {
        (void)close(p[1]);
        pg->fd = p[0];
    }
    if (pfd >= 0)
    {
        (void)close(pfd);
    }
    for (i = 0; i < a; i++)
    {
        free(argv[i]);
    }
    return ok;
}

size_t rs_pgp_data_offset(const unsigned char *head, size_t len, bool *to_keys)
{
    size_t at = 0;

    *to_keys = false;
    while (at < len)
    {
        unsigned tag = 0;
        size_t   body = 0;
        size_t   h = packet_at(head + at, len - at, &tag, &body);

        if (h > 0 && (tag == 1 || tag == 3))
        {
            *to_keys = *to_keys || tag == 1;
            at += h + body;
            continue;
        }
        /* The encrypted data, whatever its length says: symmetrically
         * encrypted (9), with integrity protection (18), or AEAD (20). */
        if (at > 0 && (head[at] & 0x80))
        {
            unsigned t = (head[at] & 0x40) ? (unsigned)(head[at] & 0x3f)
                                           : (unsigned)((head[at] >> 2) & 0x0f);

            if (t == 9 || t == 18 || t == 20)
            {
                return at;
            }
        }
        break;
    }
    return 0;
}

/* A string that held a key, cleared before it is let go; NULL is nothing. */
static void wipe_text(char *text)
{
    volatile char *v = text;

    while (v && *v)
    {
        *v++ = '\0';
    }
    free(text);
}

/* A hex digit's value, or -1. */
static int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    return -1;
}

/* The text of a status line's word after `key`, from gpg's --status-fd
 * output in `status`: a copy, or NULL. */
static char *status_word(const char *status, const char *key)
{
    const char *at = strstr(status, key);
    size_t      n;

    if (!at)
    {
        return NULL;
    }
    at += strlen(key);
    n = strcspn(at, " \r\n");
    return n > 0 ? rs_xstrndup(at, n) : NULL;
}

bool rs_pgp_session_key(const unsigned char *head, size_t len, unsigned char *out,
                        size_t *out_len, struct rs_buf *err)
{
    char         *argv[18];
    size_t        a = 0;
    size_t        i;
    FILE         *in = rs_tmpfile();
    int           null = open("/dev/null", O_WRONLY | O_CLOEXEC);
    int           pfd = passphrase_pipe();
    int           sp[2] = { -1, -1 };
    struct rs_buf status;
    pid_t         pid = 0;
    int           code = 0;
    char         *key = NULL;
    bool          ok = in != NULL && null >= 0;

    rs_buf_init(&status);
    *out_len = 0;
    if (!ok)
    {
        rs_buf_addf(err, "a temporary file for gpg: %s", strerror(errno));
    }
    /* Only the message's start: its session keys, and enough of the data
     * after them for gpg to begin, which it then says the key of before it
     * finds the rest missing. */
    ok = ok && fwrite(head, 1, len, in) == len && fflush(in) == 0 &&
         lseek(fileno(in), 0, SEEK_SET) == 0;
    ok = ok && make_pipe(sp, err);
    if (ok)
    {
        int flags = fcntl(sp[1], F_GETFD);

        (void)fcntl(sp[1], F_SETFD, flags & ~FD_CLOEXEC);
        argv[a++] = rs_xstrdup("gpg");
        if (secret_home)
        {
            argv[a++] = rs_xstrdup("--homedir");
            argv[a++] = rs_xstrdup(secret_home);
            argv[a++] = rs_xstrdup("--no-options");
        }
        argv[a++] = rs_xstrdup("--quiet");
        argv[a++] = rs_xstrdup("--batch");
        if (pfd >= 0)
        {
            passphrase_args(argv, &a, pfd);
        }
        argv[a++] = rs_xstrdup("--status-fd");
        argv[a++] = fd_arg(sp[1]);
        argv[a++] = rs_xstrdup("--show-session-key");
        argv[a++] = rs_xstrdup("--decrypt");
        argv[a] = NULL;
        /* Its output, and its messages -- which say the session key too --
         * go nowhere. */
        ok = rs_spawn(RS_PROG_GPG, argv, fileno(in), null, null, &pid, err);
    }
    if (sp[1] >= 0)
    {
        (void)close(sp[1]);
    }
    if (pfd >= 0)
    {
        (void)close(pfd);
    }
    if (ok)
    {
        char    chunk[4096];
        ssize_t n;

        while ((n = read(sp[0], chunk, sizeof(chunk))) != 0)
        {
            if (n < 0 && errno == EINTR)
            {
                continue;
            }
            if (n < 0)
            {
                break;
            }
            rs_buf_add(&status, chunk, (size_t)n);
        }
        /* It fails, as the data stops short; the key it said is what counts. */
        ok = rs_wait(pid, &code, err);
    }
    if (sp[0] >= 0)
    {
        (void)close(sp[0]);
    }
    key = ok && status.data ? status_word(status.data, "[GNUPG:] SESSION_KEY ") : NULL;
    if (ok && !key)
    {
        char *id = status.data ? status_word(status.data, "[GNUPG:] NO_SECKEY ") : NULL;
        char *to = !id && status.data ? status_word(status.data, "[GNUPG:] ENC_TO ") : NULL;

        if (id)
        {
            rs_buf_addf(err, "encrypted to %s, and its secret key is not in %s, or its "
                        "passphrase was not given", id, rs_pgp_key_place());
        } else if (to)
        {
            /* gpg 2.2 says no NO_SECKEY when --quiet, only whom it is to. */
            rs_buf_addf(err, "encrypted to %s, and gpg did not give its session key: its "
                        "secret key is not in %s, its passphrase was not given, or the "
                        "message is damaged", to, rs_pgp_key_place());
        } else
        {
            rs_buf_addstr(err, "gpg did not give its session key: not a message to a key "
                          "held here, or one that is damaged");
        }
        free(id);
        free(to);
        ok = false;
    }
    if (key)
    {
        /* "ALGO:HEX": the algorithm's number, then the key -- or, from gpg
         * 2.3 for an AEAD packet, "ALGO.MODE:HEX", whose mode the packet
         * itself says, so only the algorithm is kept. */
        const char   *colon = strchr(key, ':');
        char         *end = NULL;
        unsigned long algo = colon ? strtoul(key, &end, 10) : 0;
        size_t        hex = colon ? strlen(colon + 1) : 0;

        if (end && *end == '.')
        {
            (void)strtoul(end + 1, &end, 10);
        }
        ok = colon && end == colon && algo > 0 && algo < 256 && hex >= 2 && hex % 2 == 0 &&
             hex / 2 <= 46;
        for (i = 0; ok && i < hex / 2; i++)
        {
            int hi = hex_digit(colon[1 + 2 * i]);
            int lo = hex_digit(colon[2 + 2 * i]);

            ok = hi >= 0 && lo >= 0;
            out[1 + i] = (unsigned char)(ok ? hi << 4 | lo : 0);
        }
        out[0] = (unsigned char)algo;
        *out_len = ok ? 1 + hex / 2 : 0;
        if (!ok)
        {
            rs_buf_addstr(err, "gpg gave a session key that is not one");
        }
        wipe_text(key);
    }
    if (status.data)
    {
        volatile char *v = status.data;
        size_t         k;

        for (k = 0; k < status.len; k++)
        {
            v[k] = '\0';
        }
    }
    rs_buf_free(&status);
    for (i = 0; i < a; i++)
    {
        free(argv[i]);
    }
    if (in)
    {
        (void)fclose(in);
    }
    if (null >= 0)
    {
        (void)close(null);
    }
    return ok;
}

bool rs_pgp_decrypt_session(int in_fd, const unsigned char *session, size_t len,
                            struct rs_pgp *pg, struct rs_buf *err)
{
    char         *argv[12];
    size_t        a = 0;
    size_t        i;
    struct rs_buf text;
    int           kfd;
    int           null = open("/dev/null", O_WRONLY | O_CLOEXEC);
    int           p[2];
    bool          ok = null >= 0;

    memset(pg, 0, sizeof(*pg));
    pg->fd = -1;
    rs_buf_init(&text);
    rs_buf_addf(&text, "%u:", (unsigned)session[0]);
    for (i = 1; i < len; i++)
    {
        rs_buf_addf(&text, "%02X", (unsigned)session[i]);
    }
    kfd = text_pipe(text.data);
    {
        volatile char *v = text.data;
        size_t         k;

        for (k = 0; k < text.len; k++)
        {
            v[k] = '\0';
        }
    }
    rs_buf_free(&text);
    if (!ok || kfd < 0)
    {
        rs_buf_addf(err, "gpg's session key: %s", strerror(errno));
        ok = false;
    }
    if (ok)
    {
        argv[a++] = rs_xstrdup("gpg");
        argv[a++] = rs_xstrdup("--quiet");
        argv[a++] = rs_xstrdup("--batch");
        /* What it reads begins with the data packet, and gpg 2.3 takes one
         * of AEAD's (tag 20) there for armor, and finds none: it is told. */
        argv[a++] = rs_xstrdup("--no-armor");
        argv[a++] = rs_xstrdup("--override-session-key-fd");
        argv[a++] = fd_arg(kfd);
        argv[a++] = rs_xstrdup("--decrypt");
        argv[a] = NULL;
        ok = make_pipe(p, err);
        /* Its messages go nowhere: given a session key, gpg says it back. */
        if (ok && !rs_spawn(RS_PROG_GPG, argv, in_fd, p[1], null, &pg->pid, err))
        {
            (void)close(p[0]);
            (void)close(p[1]);
            ok = false;
        }
        if (ok)
        {
            (void)close(p[1]);
            pg->fd = p[0];
        }
    }
    if (kfd >= 0)
    {
        (void)close(kfd);
    }
    if (null >= 0)
    {
        (void)close(null);
    }
    for (i = 0; i < a; i++)
    {
        free(argv[i]);
    }
    return ok;
}

bool rs_pgp_finish(struct rs_pgp *pg, bool abandon, struct rs_buf *err)
{
    int  code = 0;
    bool ok;

    if (pg->fd >= 0)
    {
        (void)close(pg->fd);
        pg->fd = -1;
    }
    if (abandon)
    {
        (void)kill(pg->pid, SIGTERM);
    }
    ok = rs_wait(pg->pid, &code, err);
    if (pg->home)
    {
        remove_home(pg->home);
        free(pg->home);
        pg->home = NULL;
    }
    if (!ok || abandon)
    {
        return ok;
    }
    if (code != 0)
    {
        rs_buf_addf(err, "gpg failed (exit %d)", code);
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Armor, homes, gpgv and its verdict                                         */
/* ------------------------------------------------------------------------- */

bool rs_pgp_dearmor(const char *text, size_t len, struct rs_buf *out)
{
    const char *p = text;
    const char *end = text + len;
    bool        any = false;

    while (p < end)
    {
        const char   *begin = NULL;
        const char   *q;
        struct rs_buf body;
        bool          headers = true;
        bool          ended = false;

        /* The next "-----BEGIN PGP ": a line of its own. */
        for (q = p; q < end; )
        {
            const char *nl = memchr(q, '\n', (size_t)(end - q));
            size_t      n = nl ? (size_t)(nl - q) : (size_t)(end - q);

            if (n >= 15 && memcmp(q, "-----BEGIN PGP ", 15) == 0)
            {
                begin = nl ? nl + 1 : end;
                break;
            }
            q = nl ? nl + 1 : end;
        }
        if (!begin)
        {
            break;
        }
        rs_buf_init(&body);
        for (q = begin; q < end; )
        {
            const char *nl = memchr(q, '\n', (size_t)(end - q));
            size_t      n = nl ? (size_t)(nl - q) : (size_t)(end - q);

            while (n > 0 && (q[n - 1] == '\r' || q[n - 1] == ' ' || q[n - 1] == '\t'))
            {
                n--;
            }
            if (n >= 13 && memcmp(q, "-----END PGP ", 13) == 0)
            {
                ended = true;
                q = nl ? nl + 1 : end;
                break;
            }
            if (headers)
            {
                /* "Version: ..." and the like, up to a blank line. A block
                 * with no headers starts its base64 at once. */
                if (n == 0)
                {
                    headers = false;
                } else if (!memchr(q, ':', n))
                {
                    headers = false;
                    rs_buf_add(&body, q, n);
                }
            } else if (n == 0 || q[0] != '=')
            {
                /* Not the "=" line, the CRC24 checksum RFC 9580 makes
                 * optional, which is left out. */
                rs_buf_add(&body, q, n);
            }
            q = nl ? nl + 1 : end;
        }
        {
            struct rs_buf bytes;

            rs_buf_init(&bytes);
            if (!ended || !rs_base64_decode(body.data ? body.data : "", body.len, &bytes))
            {
                rs_buf_free(&bytes);
                rs_buf_free(&body);
                return false;
            }
            rs_buf_add(out, bytes.data ? bytes.data : "", bytes.len);
            rs_buf_free(&bytes);
        }
        rs_buf_free(&body);
        any = true;
        p = q;
    }
    return any;
}

char *rs_pgp_home(struct rs_buf *err)
{
    char *home = rs_xasprintf("%s/restate-gpg.XXXXXX", rs_tmp_root());

    if (!mkdtemp(home))
    {
        rs_buf_addf(err, "a GnuPG home under %s: %s", rs_tmp_root(), strerror(errno));
        free(home);
        return NULL;
    }
    return home;
}

void rs_pgp_home_remove(char *home)
{
    if (home)
    {
        remove_home(home);
        free(home);
    }
}

bool rs_pgp_gpgv(const char *home, const char *const *keyrings, size_t n, const char *sig,
                 const char *data, struct rs_buf *status, struct rs_buf *err)
{
    char        **argv = rs_xcalloc(8 + 2 * n, sizeof(*argv));
    struct rs_buf errtext;
    size_t        a = 0;
    size_t        i;
    int           code = 0;
    bool          ok;

    argv[a++] = rs_xstrdup("gpgv");
    argv[a++] = rs_xstrdup("--homedir");
    argv[a++] = rs_xstrdup(home);
    argv[a++] = rs_xstrdup("--status-fd");
    argv[a++] = rs_xstrdup("1");
    for (i = 0; i < n; i++)
    {
        argv[a++] = rs_xstrdup("--keyring");
        argv[a++] = rs_xstrdup(keyrings[i]);
    }
    argv[a++] = rs_xstrdup(sig);
    if (data)
    {
        argv[a++] = rs_xstrdup(data);
    }
    argv[a] = NULL;
    rs_buf_init(&errtext);
    /* Its exit status says no more than the status lines do. */
    ok = rs_run(RS_PROG_GPGV, argv, status, &errtext, &code, err);
    rs_buf_free(&errtext);
    for (i = 0; i < a; i++)
    {
        free(argv[i]);
    }
    free(argv);
    return ok;
}

/* The status line starting "[GNUPG:] KEYWORD ", if there is one: its
 * arguments, up to the end of the line, in `args`. */
static bool status_line(const char *status, const char *keyword, char *args, size_t cap)
{
    const char *p = status;
    size_t      klen = strlen(keyword);

    while (p && *p)
    {
        const char *nl = strchr(p, '\n');
        size_t      n = nl ? (size_t)(nl - p) : strlen(p);

        if (n > 9 + klen && strncmp(p, "[GNUPG:] ", 9) == 0 &&
            strncmp(p + 9, keyword, klen) == 0 && (p[9 + klen] == ' '))
        {
            size_t take = n - 9 - klen - 1;

            if (take >= cap)
            {
                take = cap - 1;
            }
            memcpy(args, p + 9 + klen + 1, take);
            args[take] = '\0';
            return true;
        }
        p = nl ? nl + 1 : NULL;
    }
    return false;
}

/* Whether `s` is exactly 40 hex digits. */
static bool fingerprint(const char *s, size_t n)
{
    return n == 40 && strspn(s, "0123456789ABCDEFabcdef") >= 40;
}

bool rs_pgp_verdict(const char *status, struct rs_pgp_signer *signer, struct rs_buf *why)
{
    char args[512];

    memset(signer, 0, sizeof(*signer));
    if (status_line(status, "BADSIG", args, sizeof(args)))
    {
        rs_buf_addstr(why, "a bad signature");
    } else if (status_line(status, "REVKEYSIG", args, sizeof(args)))
    {
        rs_buf_addstr(why, "signed by a key that has been revoked");
    } else if (status_line(status, "EXPKEYSIG", args, sizeof(args)))
    {
        rs_buf_addstr(why, "signed by a key that has expired");
    } else if (status_line(status, "EXPSIG", args, sizeof(args)))
    {
        rs_buf_addstr(why, "a signature that has expired");
    } else if (status_line(status, "NO_PUBKEY", args, sizeof(args)))
    {
        size_t n = strcspn(args, " ");

        rs_buf_addf(why, "signed by a key that is not given (ID %.*s)", (int)(n > 40 ? 40 : n),
                    args);
    } else if (status_line(status, "GOODSIG", args, sizeof(args)))
    {
        /* GOODSIG <long key ID> <user ID> */
        const char *uid = strchr(args, ' ');
        const char *last;

        (void)snprintf(signer->who, sizeof(signer->who), "%s", uid ? uid + 1 : "");
        if (!status_line(status, "VALIDSIG", args, sizeof(args)))
        {
            rs_buf_addstr(why, "a signature gpgv did not describe");
            return false;
        }
        /* VALIDSIG <fpr> <date> <ts> <expires> <ver> <res> <algo> <hash>
         * <class> <primary fpr>: the primary key's, where it is given. */
        last = strrchr(args, ' ');
        if (last && fingerprint(last + 1, strlen(last + 1)))
        {
            memcpy(signer->fpr, last + 1, 40);
        } else if (fingerprint(args, strcspn(args, " ")))
        {
            memcpy(signer->fpr, args, 40);
        } else
        {
            rs_buf_addstr(why, "a signature gpgv did not describe");
            memset(signer, 0, sizeof(*signer));
            return false;
        }
        signer->fpr[40] = '\0';
        {
            const char *date = strchr(args, ' ');

            if (date && strlen(date + 1) >= 10 && date[5] == '-' && date[8] == '-')
            {
                memcpy(signer->when, date + 1, 10);
                signer->when[10] = '\0';
            }
        }
        return true;
    } else if (status_line(status, "ERRSIG", args, sizeof(args)))
    {
        rs_buf_addstr(why, "a signature that could not be checked");
    } else
    {
        rs_buf_addstr(why, "not signed");
    }
    return false;
}

bool rs_pgp_armored(const char *data, size_t len)
{
    static const char begin[] = "-----BEGIN PGP ";
    size_t            skip = 0;

    while (skip < len && (data[skip] == ' ' || data[skip] == '\t' || data[skip] == '\r' ||
                          data[skip] == '\n'))
    {
        skip++;
    }
    return len - skip >= sizeof(begin) - 1 && memcmp(data + skip, begin, sizeof(begin) - 1) == 0;
}

/* A key file is read up to this much. */
#define KEYFILE_MAX ((size_t)16 * 1024 * 1024)

static bool read_file(const char *path, size_t max, struct rs_buf *out, struct rs_buf *err)
{
    char    chunk[8192];
    ssize_t n;
    int     fd = open(path, O_RDONLY | O_CLOEXEC);

    rs_buf_init(out);
    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        return false;
    }
    while ((n = read(fd, chunk, sizeof(chunk))) > 0 && out->len <= max)
    {
        rs_buf_add(out, chunk, (size_t)n);
    }
    (void)close(fd);
    if (n < 0 || out->len > max)
    {
        rs_buf_addf(err, "%s: %s", path, n < 0 ? strerror(errno) : "too large to be a key");
        rs_buf_free(out);
        return false;
    }
    /* Terminated, for a reader that wants text; the length is the bytes'. */
    rs_buf_add(out, "", 0);
    return true;
}

static bool write_new(const char *path, const void *data, size_t len, struct rs_buf *err)
{
    int     fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    ssize_t w;

    if (fd < 0)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        return false;
    }
    w = write(fd, data, len);
    if (close(fd) != 0 || w != (ssize_t)len)
    {
        rs_buf_addf(err, "%s: %s", path, strerror(errno));
        return false;
    }
    return true;
}

bool rs_pgp_key_bytes(const char *path, struct rs_buf *out, struct rs_buf *err)
{
    struct rs_buf raw;
    size_t        before = out->len;
    bool          ok;

    if (!read_file(path, KEYFILE_MAX, &raw, err))
    {
        return false;
    }
    /* Binary starts with a packet, whose first byte has its top bit set;
     * anything else is armored, or not a key. */
    if (raw.len > 0 && (raw.data[0] & 0x80) != 0)
    {
        rs_buf_add(out, raw.data, raw.len);
        ok = true;
    } else
    {
        ok = rs_pgp_dearmor(raw.data, raw.len, out);
    }
    if (!ok || out->len == before)
    {
        rs_buf_addf(err, "%s: not an OpenPGP key (gpg --export writes one)", path);
        ok = false;
    }
    rs_buf_free(&raw);
    return ok;
}

bool rs_pgp_keyring(const char *path, const char *dest, struct rs_buf *err)
{
    struct rs_buf bin;
    bool          ok;

    rs_buf_init(&bin);
    ok = rs_pgp_key_bytes(path, &bin, err) && write_new(dest, bin.data, bin.len, err);
    rs_buf_free(&bin);
    return ok;
}

/* Runs gpg in `home` with the arguments after the common ones, what it writes
 * added to `got` if that is not NULL; false, with what gpg said, unless it
 * exits 0. */
static bool gpg_in(const char *home, const char *const *args, size_t n, struct rs_buf *got,
                   struct rs_buf *err)
{
    char        **argv = rs_xcalloc(12 + n, sizeof(*argv));
    struct rs_buf out;
    struct rs_buf errtext;
    size_t        a = 0;
    size_t        i;
    int           code = 0;
    int           pfd = passphrase_pipe();
    bool          ok;

    argv[a++] = rs_xstrdup("gpg");
    argv[a++] = rs_xstrdup("--homedir");
    argv[a++] = rs_xstrdup(home);
    argv[a++] = rs_xstrdup("--batch");
    argv[a++] = rs_xstrdup("--quiet");
    argv[a++] = rs_xstrdup("--no-options");
    if (pfd >= 0)
    {
        passphrase_args(argv, &a, pfd);
    }
    for (i = 0; i < n; i++)
    {
        argv[a++] = rs_xstrdup(args[i]);
    }
    argv[a] = NULL;
    rs_buf_init(&out);
    rs_buf_init(&errtext);
    ok = rs_run(RS_PROG_GPG, argv, &out, &errtext, &code, err);
    if (pfd >= 0)
    {
        (void)close(pfd);
    }
    if (ok && code != 0)
    {
        size_t len = errtext.len;

        while (len > 0 && errtext.data[len - 1] == '\n')
        {
            len--;
        }
        rs_buf_addf(err, "gpg %s failed: %.*s", args[0], (int)len,
                    errtext.data ? errtext.data : "");
        ok = false;
    }
    if (ok && got && out.data)
    {
        rs_buf_add(got, out.data, out.len);
    }
    rs_buf_free(&out);
    rs_buf_free(&errtext);
    for (i = 0; i < a; i++)
    {
        free(argv[i]);
    }
    free(argv);
    return ok;
}

/* A throwaway home removed, the agent gpg started for it going with it, and
 * the directory for its sockets that gpg makes under /run/user, if it made
 * one: nothing else removes that, and one is left for every home. */
static void end_home(char *home)
{
    if (rs_program_path(RS_PROG_GPGCONF))
    {
        char          a0[] = "gpgconf";
        char          a1[] = "--homedir";
        char          kill_[] = "--kill";
        char          agent[] = "gpg-agent";
        char          sockets[] = "--remove-socketdir";
        char         *argv[6];
        int           code;
        struct rs_buf ignored;

        argv[0] = a0;
        argv[1] = a1;
        argv[2] = home;
        argv[3] = kill_;
        argv[4] = agent;
        argv[5] = NULL;
        rs_buf_init(&ignored);
        (void)rs_run(RS_PROG_GPGCONF, argv, NULL, NULL, &code, &ignored);
        argv[3] = sockets;
        argv[4] = NULL;
        (void)rs_run(RS_PROG_GPGCONF, argv, NULL, NULL, &code, &ignored);
        rs_buf_free(&ignored);
    }
    rs_pgp_home_remove(home);
}

/* rs_pgp_signing_open's: a GnuPG home with the key in it, and its public
 * half exported beside it for gpgv. */
struct rs_pgp_signing {
    char    *home;
    char    *pubfile;
    unsigned seq;
};

struct rs_pgp_signing *rs_pgp_signing_open(const char *keyfile, struct rs_buf *err)
{
    struct rs_pgp_signing *s;
    char                  *home = rs_pgp_home(err);

    if (!home)
    {
        return NULL;
    }
    s = rs_xcalloc(1, sizeof(*s));
    s->home = home;
    s->pubfile = rs_xasprintf("%s/pub.gpg", home);
    {
        const char *import[] = { "--import", keyfile };
        const char *export[] = { "--output", s->pubfile, "--export" };

        if (!gpg_in(home, import, 2, NULL, err) || !gpg_in(home, export, 3, NULL, err))
        {
            rs_pgp_signing_close(s);
            return NULL;
        }
    }
    return s;
}

void rs_pgp_signing_close(struct rs_pgp_signing *s)
{
    if (s)
    {
        free(s->pubfile);
        end_home(s->home);
        free(s);
    }
}

/* gpgv on the detached signature `sigfile` over `data`, against the key's
 * public half: its status lines into `status`. */
static bool signing_gpgv(const struct rs_pgp_signing *s, const char *sigfile, const char *data,
                         struct rs_buf *status, struct rs_buf *err)
{
    const char *ring[] = { s->pubfile };

    return rs_pgp_gpgv(s->home, ring, 1, sigfile, data, status, err);
}

bool rs_pgp_signing_sign(struct rs_pgp_signing *s, const char *data, struct rs_buf *sig,
                         struct rs_pgp_signer *signer, struct rs_buf *err)
{
    char         *sigfile = rs_xasprintf("%s/sig%u", s->home, s->seq++);
    struct rs_buf status;
    struct rs_buf why;
    bool          ok;

    memset(signer, 0, sizeof(*signer));
    {
        const char *sign[] = { "--detach-sign", "--output", sigfile, data };

        ok = gpg_in(s->home, sign, 4, NULL, err);
    }
    rs_buf_init(&status);
    rs_buf_init(&why);
    /* Checked, as anyone checking it later will check it. */
    ok = ok && signing_gpgv(s, sigfile, data, &status, err);
    if (ok && !rs_pgp_verdict(status.data ? status.data : "", signer, &why))
    {
        rs_buf_addf(err, "the signature just made does not check: %s", why.data);
        ok = false;
    }
    if (ok)
    {
        struct rs_buf bytes;

        ok = read_file(sigfile, KEYFILE_MAX, &bytes, err);
        if (ok)
        {
            rs_buf_add(sig, bytes.data, bytes.len);
            rs_buf_free(&bytes);
        }
    }
    (void)unlink(sigfile);
    rs_buf_free(&status);
    rs_buf_free(&why);
    free(sigfile);
    return ok;
}

enum rs_pgp_checked rs_pgp_signing_check(const struct rs_pgp_signing *s, const char *data,
                                         const char *sigfile, struct rs_buf *why)
{
    struct rs_pgp_signer signer;
    struct rs_buf        status;
    enum rs_pgp_checked  verdict = RS_PGP_CHECKED_OTHER;

    rs_buf_init(&status);
    if (signing_gpgv(s, sigfile, data, &status, why))
    {
        const char *text = status.data ? status.data : "";
        char        args[512];

        if (rs_pgp_verdict(text, &signer, why))
        {
            verdict = RS_PGP_CHECKED_GOOD;
        } else if (status_line(text, "BADSIG", args, sizeof(args)))
        {
            /* By this key -- gpgv names the signer it has -- and not over
             * these bytes. */
            verdict = RS_PGP_CHECKED_BAD;
        }
    }
    rs_buf_free(&status);
    return verdict;
}

bool rs_pgp_sign(const char *keyfile, const char *data, struct rs_buf *sig,
                 struct rs_pgp_signer *signer, struct rs_buf *err)
{
    struct rs_pgp_signing *s = rs_pgp_signing_open(keyfile, err);
    bool                   ok;

    memset(signer, 0, sizeof(*signer));
    if (!s)
    {
        return false;
    }
    ok = rs_pgp_signing_sign(s, data, sig, signer, err);
    rs_pgp_signing_close(s);
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Decrypting with a key file                                                 */
/* ------------------------------------------------------------------------- */

/*
 * The homes for a secret key that a restate no longer running left in `dir`:
 * one killed outright, by SIGKILL or a power cut, that removed nothing. Each
 * is named for the process that made it, restate-gpg.PID.XXXXXX, so one is
 * taken only once that process is gone, and only if it is this user's own
 * directory: its agent stopped, then it removed, as end_home does.
 */
static void sweep_homes(const char *dir)
{
#ifndef _WIN32
    DIR                 *d = opendir(dir);
    const struct dirent *e;

    while (d && (e = readdir(d)) != NULL)
    {
        const char *p = e->d_name;
        char       *end;
        long        pid;
        struct stat st;
        char       *home;

        if (strncmp(p, "restate-gpg.", 12) != 0)
        {
            continue;
        }
        errno = 0;
        pid = strtol(p + 12, &end, 10);
        if (errno != 0 || end == p + 12 || *end != '.' || pid <= 0 || (pid_t)pid == getpid() ||
            kill((pid_t)pid, 0) == 0 || errno != ESRCH)
        {
            continue;
        }
        home = rs_xasprintf("%s/%s", dir, p);
        if (lstat(home, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
            (st.st_mode & 077) != 0)
        {
            free(home);
            continue;
        }
        end_home(home);
    }
    if (d)
    {
        (void)closedir(d);
    }
#else
    (void)dir;
#endif
}

/*
 * A home for a secret key: in memory where the system has a file system there
 * for it -- /run for root, /dev/shm for anyone, on Linux -- so the key is
 * never on a disk, else under /tmp. 0700, as mkdtemp makes it, and named for
 * this process, so that a later restate can tell it is left over should this
 * one be killed before it removes it (sweep_homes).
 */
static char *memory_home(struct rs_buf *err)
{
    const char *dirs[] = {
#ifdef __linux__
        "/run",
        "/dev/shm",
#endif
        rs_tmp_root(),
    };
    size_t i;

    for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
    {
        struct stat st;
        char       *home;

        if ((strcmp(dirs[i], "/run") == 0 && geteuid() != 0) || lstat(dirs[i], &st) != 0 ||
            !S_ISDIR(st.st_mode))
        {
            continue;
        }
        sweep_homes(dirs[i]);
        home = rs_xasprintf("%s/restate-gpg.%ld.XXXXXX", dirs[i], (long)getpid());
        if (mkdtemp(home))
        {
            return home;
        }
        free(home);
    }
    rs_buf_addf(err, "a GnuPG home under %s: %s", rs_tmp_root(), strerror(errno));
    return NULL;
}

/* Whether gpg's --with-colons listing has a secret key in it. */
static bool lists_secret_key(const struct rs_buf *list)
{
    const char *p = list->data;

    while (p && *p)
    {
        if (strncmp(p, "sec:", 4) == 0 || strncmp(p, "ssb:", 4) == 0)
        {
            return true;
        }
        p = strchr(p, '\n');
        p = p ? p + 1 : NULL;
    }
    return false;
}

/*
 * What is in the secret home, deepest first, and the sockets gpg-agent may
 * make there, for a signal that ends restate to remove: unlink and rmdir are
 * safe in a handler, and walking the directory is not.
 */
static char  **doomed;
static size_t  ndoomed;

static const int        stop_sigs[] = { SIGTERM, SIGINT, SIGHUP, SIGQUIT };
static struct sigaction stop_saved[sizeof(stop_sigs) / sizeof(stop_sigs[0])];

static void doom(const char *path)
{
    doomed = rs_xreallocarray(doomed, ndoomed + 1, sizeof(*doomed));
    doomed[ndoomed++] = rs_xstrdup(path);
}

/* Every file under `dir`, each directory after what is in it, then `dir`,
 * into doomed. */
static void doom_tree(const char *dir) /* NOLINT(misc-no-recursion) */
{
    DIR           *d = opendir(dir);
    struct dirent *e;

    while (d && (e = readdir(d)) != NULL)
    {
        char       *path;
        struct stat st;

        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
        {
            continue;
        }
        path = rs_xasprintf("%s/%s", dir, e->d_name);
        if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode))
        {
            doom_tree(path);
        } else
        {
            doom(path);
        }
        free(path);
    }
    if (d)
    {
        (void)closedir(d);
    }
    doom(dir);
}

#ifndef _WIN32
/* The secret home's agent's socket, for a signal that ends restate to tell
 * the agent to go: made ready beforehand, as the handler can only connect. */
static struct sockaddr_un agent_addr;
static bool               agent_known;

/* What `gpgconf --homedir home --list-dirs` says for `key`, unescaped (it
 * writes a colon as %3a); NULL if it says nothing. */
static char *gpg_dir(const struct rs_buf *list, const char *key)
{
    size_t      klen = strlen(key);
    const char *p = list->data;

    while (p && *p)
    {
        const char *eol = strchr(p, '\n');
        size_t      len = eol ? (size_t)(eol - p) : strlen(p);

        if (len > klen && strncmp(p, key, klen) == 0 && p[klen] == ':')
        {
            char  *v = rs_xcalloc(len - klen, 1);
            size_t i;
            size_t o = 0;

            for (i = klen + 1; i < len; i++)
            {
                if (p[i] == '%' && i + 2 < len && hex_digit(p[i + 1]) >= 0 &&
                    hex_digit(p[i + 2]) >= 0)
                {
                    v[o++] = (char)(hex_digit(p[i + 1]) * 16 + hex_digit(p[i + 2]));
                    i += 2;
                } else
                {
                    v[o++] = p[i];
                }
            }
            return v;
        }
        p = eol ? eol + 1 : NULL;
    }
    return NULL;
}
#endif

/* Asks the secret home's agent to stop, as `gpgconf --kill gpg-agent` would:
 * in a signal handler, so with what is safe there alone, and not long. It
 * would go anyway once its home is removed, as it watches that -- but not if
 * it never sees the removal. */
static void stop_agent(void)
{
#ifndef _WIN32
    static const char kill_[] = "KILLAGENT\n";
    char              said[256];
    struct timeval    tv;
    int               fd;
    int               flags = 0;

    if (!agent_known)
    {
        return;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
    {
        return;
    }
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    {
        int on = 1;

        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
    }
#endif
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    /* Its greeting, then the command, then its answer: it stops once the
     * connection ends. */
    if (connect(fd, (const struct sockaddr *)&agent_addr, sizeof(agent_addr)) == 0 &&
        read(fd, said, sizeof(said)) > 0 &&
        send(fd, kill_, sizeof(kill_) - 1, flags) == (ssize_t)(sizeof(kill_) - 1) &&
        read(fd, said, sizeof(said)) <= 0)
    {
        /* No answer, or none in time: the agent goes all the same, on its
         * own, once its home is gone. */
    }
    (void)close(fd);
#endif
}

/* Removes what doomed names, and ends restate the way the signal says. */
static void stopped(int sig)
{
    size_t i;

    stop_agent();
    for (i = 0; i < ndoomed; i++)
    {
        if (unlink(doomed[i]) != 0)
        {
            (void)rmdir(doomed[i]);
        }
    }
    for (i = 0; i < sizeof(stop_sigs) / sizeof(stop_sigs[0]); i++)
    {
        if (stop_sigs[i] == sig)
        {
            (void)sigaction(sig, &stop_saved[i], NULL);
        }
    }
    (void)raise(sig);
}

/* While the secret home is there, a signal that ends restate removes it. */
static void guard_home(const char *home)
{
    static const char *const sockets[] = { "S.gpg-agent",     "S.gpg-agent.extra",
                                           "S.gpg-agent.ssh", "S.gpg-agent.browser",
                                           "S.scdaemon",      "S.keyboxd" };
    struct sigaction         act;
    size_t                   i;

    for (i = 0; i < sizeof(sockets) / sizeof(sockets[0]); i++)
    {
        char *path = rs_xasprintf("%s/%s", home, sockets[i]);

        doom(path);
        free(path);
    }
    doom_tree(home);
#ifndef _WIN32
    /* Where gpg keeps the agent's sockets, which is under /run/user rather
     * than in the home where there is one: the agent told to stop there, and
     * that directory removed after the home, as --remove-socketdir would. */
    if (rs_program_path(RS_PROG_GPGCONF))
    {
        char          a0[] = "gpgconf";
        char          a1[] = "--homedir";
        char          a3[] = "--list-dirs";
        char         *argv[5];
        char         *homedir = rs_xstrdup(home);
        struct rs_buf list;
        struct rs_buf ignored;
        int           code = -1;

        argv[0] = a0;
        argv[1] = a1;
        argv[2] = homedir;
        argv[3] = a3;
        argv[4] = NULL;
        rs_buf_init(&list);
        rs_buf_init(&ignored);
        if (rs_run(RS_PROG_GPGCONF, argv, &list, NULL, &code, &ignored) && code == 0 && list.data)
        {
            char *sock = gpg_dir(&list, "agent-socket");
            char *dir = gpg_dir(&list, "socketdir");

            if (sock && strlen(sock) < sizeof(agent_addr.sun_path))
            {
                memset(&agent_addr, 0, sizeof(agent_addr));
                agent_addr.sun_family = AF_UNIX;
                memcpy(agent_addr.sun_path, sock, strlen(sock));
                agent_known = true;
            }
            if (dir && strcmp(dir, home) != 0)
            {
                for (i = 0; i < sizeof(sockets) / sizeof(sockets[0]); i++)
                {
                    char *path = rs_xasprintf("%s/%s", dir, sockets[i]);

                    doom(path);
                    free(path);
                }
                doom(dir);
            }
            free(sock);
            free(dir);
        }
        rs_buf_free(&list);
        rs_buf_free(&ignored);
        free(homedir);
    }
#endif
    memset(&act, 0, sizeof(act));
    act.sa_handler = stopped;
    (void)sigemptyset(&act.sa_mask);
    for (i = 0; i < sizeof(stop_sigs) / sizeof(stop_sigs[0]); i++)
    {
        (void)sigaction(stop_sigs[i], &act, &stop_saved[i]);
    }
}

static void unguard_home(void)
{
    size_t i;

#ifndef _WIN32
    agent_known = false;
#endif
    for (i = 0; i < sizeof(stop_sigs) / sizeof(stop_sigs[0]); i++)
    {
        (void)sigaction(stop_sigs[i], &stop_saved[i], NULL);
    }
    for (i = 0; i < ndoomed; i++)
    {
        free(doomed[i]);
    }
    free(doomed);
    doomed = NULL;
    ndoomed = 0;
}

/* Imports the secret key in `keyfile` into `home`: refused unless gpg, told
 * to show what is in it and import nothing, lists a secret key. */
static bool import_secret(const char *home, const char *keyfile, struct rs_buf *err)
{
    const char   *show[] = { "--with-colons", "--import-options", "show-only", "--import",
                             keyfile };
    const char   *import[] = { "--import", keyfile };
    struct rs_buf list;
    bool          ok;

    rs_buf_init(&list);
    ok = gpg_in(home, show, 5, &list, err);
    if (ok && !lists_secret_key(&list))
    {
        rs_buf_addf(err, "%s: no secret key in it (gpg --export-secret-keys writes one)",
                    keyfile);
        ok = false;
    }
    rs_buf_free(&list);
    return ok && gpg_in(home, import, 2, NULL, err);
}

/*
 * The few bytes `open_` decrypts in `home`, tried up to three times: the once
 * gpg-agent refuses a key it has just imported, and twice more should it
 * refuse again: a release run on GitHub's Ubuntu runner once failed with "Bad
 * passphrase" for the right one, on the run's first decrypting after. False
 * only if gpg, the last time, says it has no such key or calls it bad. When a
 * passphrase was given and every try fails for some other reason, what gpg
 * said is kept, for rs_pgp_key_place.
 */
/* What gpg said when the key --decrypt-with gives was first used and would
 * not be, a passphrase given; for the error the run then ends with. */
static char *first_said;

/* Whether this gpg is built on libgcrypt 1.12, the one that refuses an
 * imported key (see first_use): asked of gpg --version, which names it. */
static bool gcrypt_112(const char *home)
{
    const char   *version[] = { "--version" };
    struct rs_buf out;
    struct rs_buf ignored;
    bool          is;

    rs_buf_init(&out);
    rs_buf_init(&ignored);
    is = gpg_in(home, version, 1, &out, &ignored) && out.data &&
         strstr(out.data, "libgcrypt 1.12") != NULL;
    rs_buf_free(&out);
    rs_buf_free(&ignored);
    return is;
}

static bool first_open(const char *home, const char *const *open_)
{
    struct rs_buf said;
    bool          opened = false;
    bool          usable = true;
    bool          bad_passphrase;
    int           tries;

    rs_buf_init(&said);
    for (tries = 0; !opened && tries < 3; tries++)
    {
        rs_buf_reset(&said);
        opened = gpg_in(home, open_, 7, NULL, &said);
    }
    /* A passphrase given and refused is what is wrong then, not the key,
     * though gpg 2.2 (EL 8's) says "No secret key" of it as well. */
    bad_passphrase = !opened && passphrase && said.data &&
                     (strstr(said.data, "BAD_PASSPHRASE") || strstr(said.data, "Bad passphrase"));

    /* Refused for want of the key: on libgcrypt 1.12, the key as imported,
     * which no passphrase helps. Anywhere else gpg says the same of a wrong
     * passphrase (gpg 2.2, EL 8's, asks for none, and says "No secret key"),
     * which is then for the run's own decrypting to say. */
    if (!opened && said.data && !bad_passphrase &&
        (strstr(said.data, "No secret key") || strstr(said.data, "Bad secret key")) &&
        gcrypt_112(home))
    {
        usable = false;
    } else if (!opened && passphrase)
    {
        /* A passphrase was given and gpg still would not: what it said, the
         * one clue to why, since the run's own decrypting fails the same way
         * and says only that it did. Its first message, without "gpg: ", and
         * not its status lines ("[GNUPG:] ..."). */
        const char *why = said.data ? strstr(said.data, "gpg: ") : NULL;

        why = bad_passphrase ? "Bad passphrase" : why ? why + strlen("gpg: ") : "gpg failed";
        free(first_said);
        first_said = rs_xstrndup(why, strcspn(why, "\n"));
    }
    rs_buf_free(&said);
    return usable;
}

/*
 * Each secret key in `home` used once, on a few bytes encrypted to it there,
 * however that ends. gpg-agent keeps an imported key as it came until it is
 * first used, and gpg-agent 2.4 with libgcrypt 1.12 then refuses it once --
 * "Bad secret key", or "Bad passphrase" for the right one -- and takes it
 * every time after: so the once is here, not on the first thing the run
 * decrypts. False if gpg refuses every try at what was just encrypted to a
 * key it holds, for want of the key or calling it bad, as it refuses an
 * imported cv25519 key every time with GnuPG 2.5 and libgcrypt 1.12, and
 * with libgcrypt 1.12.0, which cannot validate one (GnuPG T8094) -- there
 * as a service runs it, and not always as a shell does: nothing encrypted to
 * it could be read.
 */
static bool first_use(const char *home)
{
    const char   *list[] = { "--with-colons", "--list-secret-keys" };
    char         *plain = rs_xasprintf("%s/first-use", home);
    char         *sealed = rs_xasprintf("%s/first-use.gpg", home);
    char         *outfile = rs_xasprintf("%s/first-use.out", home);
    char          fpr[41];
    const char   *seal[] = { "--yes", "--trust-model", "always", "--output", sealed,
                             "--recipient", fpr, "--encrypt", plain };
    /* Decrypted into the private home, never to /dev/null: gpg removes its
     * output file when a decrypt fails, and as root that is the device. */
    /* gpg's status lines too, on its stderr: --quiet keeps gpg 2.2 from saying
     * "Bad passphrase", and BAD_PASSPHRASE is the one way it tells a wrong
     * passphrase from a key it cannot use ("No secret key" for both). */
    const char   *open_[] = { "--decrypt", "--status-fd", "2", "--yes", "--output", outfile,
                              sealed };
    struct rs_buf keys;
    struct rs_buf ignored;
    const char   *p;
    bool          primary = false;
    bool          usable = true;

    rs_buf_init(&keys);
    rs_buf_init(&ignored);
    p = gpg_in(home, list, 2, &keys, &ignored) && write_new(plain, "x", 1, &ignored) ? keys.data
                                                                                     : NULL;
    while (p && *p)
    {
        const char *eol = strchr(p, '\n');

        /* Each primary key's fingerprint: field 10 of the "fpr" line after its
         * "sec" line. */
        if (strncmp(p, "sec:", 4) == 0)
        {
            primary = true;
        } else if (primary && strncmp(p, "fpr:", 4) == 0)
        {
            const char *f = p;
            int         colons = 0;

            while (*f && *f != '\n' && colons < 9)
            {
                colons += *f++ == ':';
            }
            primary = false;
            if (colons == 9 && fingerprint(f, 40) && f[40] == ':')
            {
                memcpy(fpr, f, 40);
                fpr[40] = '\0';
                /* Refused again for want of the key, that is: not for a
                 * passphrase, which the decrypting says for itself. */
                if (gpg_in(home, seal, 9, NULL, &ignored) && !first_open(home, open_))
                {
                    usable = false;
                }
                (void)unlink(sealed);
                (void)unlink(outfile);
            }
        }
        p = eol ? eol + 1 : NULL;
    }
    (void)unlink(plain);
    rs_buf_free(&keys);
    rs_buf_free(&ignored);
    free(plain);
    free(sealed);
    free(outfile);
    return usable;
}

bool rs_pgp_use_secret_key(const char *const *keyfiles, size_t n, struct rs_buf *err)
{
    char  *home;
    size_t i;
    bool   ok = true;

    rs_pgp_forget_secret_key();
    if (!rs_program_path(RS_PROG_GPG))
    {
        rs_buf_addstr(err, "decrypting needs gpg, and it is not installed (or not owned by root)");
        return false;
    }
    home = memory_home(err);
    if (!home)
    {
        return false;
    }
    for (i = 0; ok && i < n; i++)
    {
        ok = import_secret(home, keyfiles[i], err);
    }
    if (!ok)
    {
        end_home(home);
        return false;
    }
    if (!first_use(home))
    {
        rs_buf_addstr(err, "this gpg cannot decrypt with the secret key --decrypt-with gives once "
                           "it is imported, as libgcrypt 1.12.0 cannot with a cv25519 key (GnuPG "
                           "T8094, fixed in 1.12.1), nor GnuPG 2.5 with libgcrypt 1.12; run it "
                           "with GNUPGHOME set to the GnuPG home that has the key, or encrypt to "
                           "an RSA key");
        end_home(home);
        return false;
    }
    secret_home = home;
    guard_home(home);
    return true;
}

const char *rs_pgp_key_place(void)
{
    static char *place;

    if (!secret_home)
    {
        return "this user's GnuPG home";
    }
    if (!first_said)
    {
        return "the key files --decrypt-with gives";
    }
    free(place);
    place = rs_xasprintf("the key files --decrypt-with gives (used once as it was imported, "
                         "gpg said \"%s\")", first_said);
    return place;
}

void rs_pgp_forget_secret_key(void)
{
    free(first_said);
    first_said = NULL;
    if (secret_home)
    {
        end_home(secret_home);
        secret_home = NULL;
        unguard_home();
    }
}
