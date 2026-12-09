/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * POSIX on Windows, as restate uses it (compat.h says what is made of
 * what). Every path is converted here, and only here: from restate's form,
 * UTF-8 with '/', to Windows' own, UTF-16 with '\' and the \\?\ prefix.
 */
#include "compat.h"

#ifdef _WIN32

/* Windows' headers, windows.h first: the others need what it declares. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <aclapi.h>
#include <sddl.h>
#include <winioctl.h>

#include "../util.h"

/* ---- Errors ------------------------------------------------------------ */

static int errno_of(DWORD e)
{
    switch (e)
    {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_NETPATH:
    case ERROR_BAD_NET_NAME:
    case ERROR_INVALID_DRIVE:
    case ERROR_NOT_READY:
    case ERROR_BAD_PATHNAME:
        return ENOENT;
    case ERROR_ACCESS_DENIED:
    case ERROR_PRIVILEGE_NOT_HELD:
    case ERROR_WRITE_PROTECT:
        return EACCES;
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return EBUSY;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
        return EEXIST;
    case ERROR_DIR_NOT_EMPTY:
        return ENOTEMPTY;
    case ERROR_DIRECTORY:
        return ENOTDIR;
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:
        return ENOSPC;
    case ERROR_NOT_SAME_DEVICE:
        return EXDEV;
    case ERROR_BROKEN_PIPE:
    case ERROR_NO_DATA:
        return EPIPE;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return ENOMEM;
    case ERROR_FILENAME_EXCED_RANGE:
        return ENAMETOOLONG;
    case ERROR_NOT_SUPPORTED:
    case ERROR_INVALID_FUNCTION:
        return ENOTSUP;
    case ERROR_CANT_RESOLVE_FILENAME:
    case ERROR_STOPPED_ON_SYMLINK:
        return ELOOP;
    case ERROR_INVALID_HANDLE:
        return EBADF;
    default:
        return EIO;
    }
}

static int fail(void)
{
    errno = errno_of(GetLastError());
    return -1;
}

/* ---- Text: UTF-8 and UTF-16 --------------------------------------------- */

static wchar_t *wide(const char *s)
{
    int      n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    wchar_t *w;

    if (n <= 0)
    {
        errno = EILSEQ;
        return NULL;
    }
    w = rs_xreallocarray(NULL, (size_t)n, sizeof(*w));
    (void)MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n);
    return w;
}

static char *narrow(const wchar_t *w)
{
    int   n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s;

    if (n <= 0)
    {
        return rs_xstrdup("");
    }
    s = rs_xmalloc((size_t)n);
    (void)WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}

/* ---- Paths ------------------------------------------------------------ */

static char *known_dir(int csidl_env)
{
    const char *v = NULL;

    switch (csidl_env)
    {
    case 0:
        v = getenv("ProgramData"); /* Flawfinder: ignore -- Windows' own */
        break;
    case 1:
        v = getenv("SystemRoot"); /* Flawfinder: ignore -- Windows' own */
        break;
    default:
        break;
    }
    return rs_xstrdup(v && *v ? v : (csidl_env == 0 ? "C:\\ProgramData" : "C:\\Windows"));
}

/* Where Windows keeps its own programs, by the variable that says: the
 * paths restate looks for them at (run.c) start with these. */
static const struct {
    const char *posix;
    const char *var;
    const char *otherwise;
} systems[] = {
    { "/SystemRoot", "SystemRoot", "C:\\Windows" },
    { "/ProgramFiles", "ProgramFiles", "C:\\Program Files" },
    { "/ProgramFilesX86", "ProgramFiles(x86)", "C:\\Program Files (x86)" },
};

/* restate's POSIX places, and where each is on Windows: under
 * %ProgramData%\restate, what a system keeps of restate's own. */
static const struct {
    const char *posix;
    const char *under; /* beneath %ProgramData%\restate */
} places[] = {
    { "/etc/restate", "" },
    { "/var/lib/restate", "\\lib" },
    { "/var/cache/restate", "\\cache" },
    { "/var/log/restate", "\\log" },
    { "/run/restate", "\\run" },
    { "/var/run/restate", "\\run" },
    { "/usr/local/libexec/restate", "\\libexec" },
};

static bool is_drive(const char *p)
{
    return ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' &&
           (p[2] == '\0' || p[2] == '/' || p[2] == '\\');
}

const char *rs_win_system_drive(void)
{
    static char drive[4] = "";

    if (drive[0] == '\0')
    {
        const char *s = getenv("SystemDrive"); /* Flawfinder: ignore -- Windows' own */

        drive[0] = '/';
        drive[1] = s && is_drive(s) ? (char)toupper((unsigned char)s[0]) : 'C';
        drive[2] = ':';
        drive[3] = '\0';
    }
    return drive;
}

static wchar_t *native(const char *path);

char *rs_win_from_native(const char *path)
{
    struct rs_buf b;
    size_t        i;

    rs_buf_init(&b);
    if (is_drive(path))
    {
        /* The system drive is "/" itself, as a Unix system's root is; any
         * other, "/D:". */
        char letter = (char)toupper((unsigned char)path[0]);

        if (letter != rs_win_system_drive()[1])
        {
            rs_buf_addc(&b, '/');
            rs_buf_addc(&b, letter);
            rs_buf_addc(&b, ':');
        }
        path += 2;
        if (*path == '\0')
        {
            rs_buf_addc(&b, '/');
        }
    } else if ((path[0] == '\\' || path[0] == '/') && (path[1] == '\\' || path[1] == '/'))
    {
        /* \\?\C:\x is C:\x; \\?\UNC\srv\x is \\srv\x; the rest, devices. */
        if ((path[2] == '?' || path[2] == '.') && (path[3] == '\\' || path[3] == '/'))
        {
            if (is_drive(path + 4))
            {
                char *r = rs_win_from_native(path + 4);

                rs_buf_free(&b);
                return r;
            }
            if (strncmp(path + 4, "UNC", 3) == 0 && (path[7] == '\\' || path[7] == '/'))
            {
                rs_buf_addstr(&b, "/");
                path += 7;
            }
        }
    }
    for (i = 0; path[i]; i++)
    {
        rs_buf_addc(&b, path[i] == '\\' ? '/' : path[i]);
    }
    /* No '/' at the end, but for "/" itself: "/D:", not "/D:/". */
    while (b.len > 1 && b.data[b.len - 1] == '/')
    {
        b.data[--b.len] = '\0';
    }
    if (b.len == 0)
    {
        rs_buf_addc(&b, '/');
    }
    return rs_buf_detach(&b);
}

char *rs_win_to_display(const char *path)
{
    wchar_t *w = native(path);
    char    *s;
    char    *r;

    if (!w)
    {
        return rs_xstrdup(path);
    }
    s = narrow(w);
    free(w);
    /* Without the \\?\ that lifts MAX_PATH, which no one types. */
    if (rs_starts_with(s, "\\\\?\\UNC\\"))
    {
        r = rs_xasprintf("\\\\%s", s + 8);
    } else if (rs_starts_with(s, "\\\\?\\") && is_drive(s + 4))
    {
        r = rs_xstrdup(s + 4);
    } else
    {
        r = rs_xstrdup(s);
    }
    free(s);
    return r;
}

/* `path` with every "." and ".." taken out, as the \\?\ form needs: Windows
 * does no such thing to a path given it with that prefix. */
static void lexical_clean(struct rs_buf *out, const char *path, size_t keep)
{
    size_t start = keep;

    rs_buf_add(out, path, keep);
    path += keep;
    while (*path)
    {
        const char *end = path;
        size_t      n;

        while (*end && *end != '\\')
        {
            end++;
        }
        n = (size_t)(end - path);
        if (n == 0 || (n == 1 && path[0] == '.'))
        {
            (void)0; /* nothing: "." and an empty one */
        } else if (n == 2 && path[0] == '.' && path[1] == '.')
        {
            while (out->len > start && out->data[out->len - 1] != '\\')
            {
                out->len--;
            }
            if (out->len > start)
            {
                out->len--;
            }
            out->data[out->len] = '\0';
        } else
        {
            if (out->len > 0 && out->data[out->len - 1] != '\\')
            {
                rs_buf_addc(out, '\\');
            }
            rs_buf_add(out, path, n);
        }
        path = *end ? end + 1 : end;
    }
    if (out->len == keep && keep > 0 && out->data[keep - 1] != '\\')
    {
        rs_buf_addc(out, '\\');
    }
}

/* The Windows path, UTF-16, for restate's `path`; NULL, with errno set, for
 * one that cannot be. */
static wchar_t *native(const char *path)
{
    struct rs_buf b;
    struct rs_buf clean;
    size_t        i;
    wchar_t      *w;

    if (!path || !*path)
    {
        errno = ENOENT;
        return NULL;
    }
    if (strcmp(path, "/dev/null") == 0)
    {
        return wide("NUL");
    }
    if (strcmp(path, "/dev/tty") == 0)
    {
        return wide("CONIN$");
    }
    rs_buf_init(&b);
    for (i = 0; i < sizeof(places) / sizeof(places[0]); i++)
    {
        size_t n = strlen(places[i].posix);

        if (strncmp(path, places[i].posix, n) == 0 && (path[n] == '\0' || path[n] == '/'))
        {
            char *pd = known_dir(0);

            rs_buf_addstr(&b, "\\\\?\\");
            rs_buf_addstr(&b, pd);
            rs_buf_addstr(&b, "\\restate");
            rs_buf_addstr(&b, places[i].under);
            free(pd);
            path += n;
            break;
        }
    }
    for (i = 0; b.len == 0 && i < sizeof(systems) / sizeof(systems[0]); i++)
    {
        size_t      n = strlen(systems[i].posix);
        const char *v = getenv(systems[i].var); /* Flawfinder: ignore -- Windows' own */

        if (strncmp(path, systems[i].posix, n) == 0 && (path[n] == '\0' || path[n] == '/'))
        {
            rs_buf_addstr(&b, "\\\\?\\");
            rs_buf_addstr(&b, v && *v ? v : systems[i].otherwise);
            path += n;
        }
    }
    if (b.len > 0)
    {
        (void)0; /* the rest of a place's path, as it is */
    } else if (path[0] == '/' && is_drive(path + 1))
    {
        rs_buf_addstr(&b, "\\\\?\\");
        rs_buf_addc(&b, path[1]);
        rs_buf_addstr(&b, ":\\");
        path += path[3] == '/' ? 4 : 3;
    } else if (path[0] == '/' && path[1] == '/' && path[2] == '?' && path[3] == '/')
    {
        rs_buf_addstr(&b, "\\\\?\\");
        path += 4;
    } else if (path[0] == '/' && path[1] == '/' && path[2] == '.' && path[3] == '/')
    {
        rs_buf_addstr(&b, "\\\\.\\");
        path += 4;
    } else if (path[0] == '/' && path[1] == '/')
    {
        rs_buf_addstr(&b, "\\\\?\\UNC\\");
        path += 2;
    } else if (path[0] == '/')
    {
        rs_buf_addstr(&b, "\\\\?\\");
        rs_buf_addc(&b, rs_win_system_drive()[1]);
        rs_buf_addstr(&b, ":\\");
        path++;
    } else
    {
        /* Relative: Windows makes it absolute, and clean, itself. */
        wchar_t *rel;
        DWORD    n;
        wchar_t *full;

        for (i = 0; path[i]; i++)
        {
            rs_buf_addc(&b, path[i] == '/' ? '\\' : path[i]);
        }
        rel = wide(b.data);
        rs_buf_free(&b);
        if (!rel)
        {
            return NULL;
        }
        n = GetFullPathNameW(rel, 0, NULL, NULL);
        full = n ? rs_xreallocarray(NULL, (size_t)n + 8, sizeof(wchar_t)) : NULL;
        if (!full || GetFullPathNameW(rel, n, full + 4, NULL) == 0)
        {
            free(rel);
            free(full);
            return fail(), NULL;
        }
        free(rel);
        if (full[4] == L'\\' && full[5] == L'\\')
        {
            /* \\server\share\x: \\?\UNC\server\share\x */
            size_t   len = wcslen(full + 4);
            wchar_t *u = rs_xreallocarray(NULL, len + 8, sizeof(wchar_t));

            memcpy(u, L"\\\\?\\UNC", 7 * sizeof(wchar_t));
            memcpy(u + 7, full + 5, len * sizeof(wchar_t)); /* the rest, and its NUL */
            free(full);
            return u;
        }
        full[0] = L'\\';
        full[1] = L'\\';
        full[2] = L'?';
        full[3] = L'\\';
        return full;
    }
    for (i = 0; path[i]; i++)
    {
        rs_buf_addc(&b, path[i] == '/' ? '\\' : path[i]);
    }
    rs_buf_init(&clean);
    {
        /* The prefix and the drive or share, kept whatever ".." says. */
        size_t keep = 4;

        if (b.len >= 7 && b.data[5] == ':')
        {
            keep = 7;
        }
        lexical_clean(&clean, b.data, keep < b.len ? keep : b.len);
    }
    rs_buf_free(&b);
    {
        /* A shadow copy's root is its device with a '\' after it: without,
         * the device itself. */
        static const char dev[] = "\\\\?\\GLOBALROOT\\Device\\";

        if (strncmp(clean.data, dev, sizeof(dev) - 1) == 0 &&
            !strchr(clean.data + sizeof(dev) - 1, '\\'))
        {
            rs_buf_addc(&clean, '\\');
        }
    }
    w = wide(clean.data);
    rs_buf_free(&clean);
    return w;
}

/* ---- Descriptors ------------------------------------------------------- */

/* What each descriptor is, beyond the runtime's own: its path, for the
 * calls made relative to it, and its flags. */
#define MAX_FDS 16384
struct fdinfo {
    char *path;
    bool  cloexec;
    bool  nonblock;
    bool  child;    /* given to the next program started: rs_win_child_fd */
};
static struct fdinfo fds[MAX_FDS];
static SRWLOCK       fds_lock = SRWLOCK_INIT;

static void remember(int fd, const char *path, int flags)
{
    if (fd < 0 || fd >= MAX_FDS)
    {
        return;
    }
    AcquireSRWLockExclusive(&fds_lock);
    free(fds[fd].path);
    fds[fd].path = path ? rs_xstrdup(path) : NULL;
    fds[fd].cloexec = (flags & O_CLOEXEC) != 0;
    fds[fd].nonblock = (flags & O_NONBLOCK) != 0;
    ReleaseSRWLockExclusive(&fds_lock);
}

static void forget(int fd)
{
    if (fd < 0 || fd >= MAX_FDS)
    {
        return;
    }
    AcquireSRWLockExclusive(&fds_lock);
    free(fds[fd].path);
    fds[fd].path = NULL;
    fds[fd].cloexec = false;
    fds[fd].nonblock = false;
    fds[fd].child = false;
    ReleaseSRWLockExclusive(&fds_lock);
}

/* `path` beneath the directory `dirfd` is, as restate writes it; NULL, with
 * errno set, if `dirfd` is no directory of ours. */
static char *at(int dirfd, const char *path)
{
    char *p = NULL;

    if (!path)
    {
        errno = EFAULT;
        return NULL;
    }
    if (dirfd == AT_FDCWD || path[0] == '/')
    {
        return rs_xstrdup(path);
    }
    if (dirfd < 0 || dirfd >= MAX_FDS)
    {
        errno = EBADF;
        return NULL;
    }
    AcquireSRWLockShared(&fds_lock);
    if (fds[dirfd].path)
    {
        size_t n = strlen(fds[dirfd].path);

        if (path[0] == '\0' || strcmp(path, ".") == 0)
        {
            p = rs_xstrdup(fds[dirfd].path);
        } else
        {
            p = rs_xasprintf("%s%s%s", fds[dirfd].path,
                             n > 0 && fds[dirfd].path[n - 1] == '/' ? "" : "/", path);
        }
    }
    ReleaseSRWLockShared(&fds_lock);
    if (!p)
    {
        errno = EBADF;
    }
    return p;
}

static HANDLE handle_of(int fd)
{
    intptr_t h = _get_osfhandle(fd);

    if (h == -1 || h == -2)
    {
        errno = EBADF;
        return INVALID_HANDLE_VALUE;
    }
    return (HANDLE)h;
}

/* A path made absolute, as restate writes one, for remembering a
 * descriptor's directory: the current directory's may change after. */
static char *absolute(const char *path)
{
    wchar_t *w;
    char    *a;

    w = native(path);
    if (!w)
    {
        return rs_xstrdup(path);
    }
    a = narrow(w);
    free(w);
    {
        char *r = rs_win_from_native(a);

        free(a);
        return r;
    }
}

/* ---- Who may read it ------------------------------------------------------ */

static unsigned int mask = 022;

unsigned int rs_win_umask(unsigned int m)
{
    unsigned int was = mask;

    mask = m & 0777;
    return was;
}

/* A file restate makes that no one else is to read -- its mode, after the
 * umask, gives the group and others nothing (main makes it 077) -- is made
 * with an ACL of its own, as Unix's mode is: SYSTEM's, the Administrators'
 * and its owner's, and nothing inherited from the directory it is in. */
static bool private_sd(PSECURITY_DESCRIPTOR *sd, bool dir)
{
    const wchar_t *sddl = dir ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"
                              : L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";

    return ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, sd,
                                                                NULL) != 0;
}

static bool trusted_sid(PSID sid, PSID owner)
{
    static const WELL_KNOWN_SID_TYPE trusted[] = { WinLocalSystemSid, WinBuiltinAdministratorsSid,
                                                   WinCreatorOwnerSid };
    size_t                           i;

    if (owner && EqualSid(sid, owner))
    {
        return true;
    }
    for (i = 0; i < sizeof(trusted) / sizeof(trusted[0]); i++)
    {
        if (IsWellKnownSid(sid, trusted[i]))
        {
            return true;
        }
    }
    /* NT SERVICE\TrustedInstaller, which owns Windows' own files. */
    {
        LPWSTR text = NULL;
        bool   ti = false;

        if (ConvertSidToStringSidW(sid, &text))
        {
            /* and OWNER RIGHTS, S-1-3-4: the owner's, whoever that is */
            static const wchar_t installer[] = L"S-1-5-80-956008885-3418522649-1831038044-"
                                               L"1853292631-2271478464";

            ti = wcscmp(text, installer) == 0 || wcscmp(text, L"S-1-3-4") == 0;
            LocalFree(text);
        }
        return ti;
    }
}

/* The group's and others' bits of a mode, from who else the file's ACL
 * lets read it (044) and write it (022): what restate's checks of a key or
 * a token, "no one else can read or write", ask of a mode. */
static unsigned int acl_bits(HANDLE h)
{
    PSID                 owner = NULL;
    PACL                 dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    unsigned int         bits = 0;
    DWORD                i;

    if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, NULL, &dacl, NULL, &sd) != ERROR_SUCCESS)
    {
        return 0;
    }
    if (!dacl)
    {
        LocalFree(sd);
        return 066; /* no ACL at all: anyone may do anything */
    }
    for (i = 0; i < dacl->AceCount; i++)
    {
        ACE_HEADER *ace = NULL;

        if (!GetAce(dacl, i, (LPVOID *)&ace) || (ace->AceFlags & INHERIT_ONLY_ACE) ||
            ace->AceType != ACCESS_ALLOWED_ACE_TYPE)
        {
            continue;
        }
        {
            const ACCESS_ALLOWED_ACE *a = (const ACCESS_ALLOWED_ACE *)ace;
            PSID                      sid = (PSID)(uintptr_t)&a->SidStart;
            ACCESS_MASK               m = a->Mask;

            if (trusted_sid(sid, owner))
            {
                continue;
            }
            if (m & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL))
            {
                bits |= 044;
            }
            if (m & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE | GENERIC_ALL |
                     WRITE_DAC | WRITE_OWNER))
            {
                bits |= 022;
            }
        }
    }
    LocalFree(sd);
    return bits;
}

/* The SDDL `full` with the entries it inherits taken out: an entry is
 * "(type;flags;rights;object;inherited object;sid)", and an inherited one's
 * flags have "ID" in them. */
static char *explicit_only(const char *full)
{
    struct rs_buf b;
    const char   *p = full;
    bool          in_dacl = false;

    rs_buf_init(&b);
    while (*p)
    {
        if (*p == '(')
        {
            const char *end = strchr(p, ')');
            const char *semi = strchr(p, ';');
            bool        inherited = false;

            if (!end)
            {
                break;
            }
            if (semi && semi < end)
            {
                const char *f = semi + 1;
                const char *fend = strchr(f, ';');

                for (; fend && f + 1 < fend; f += 2)
                {
                    if (f[0] == 'I' && f[1] == 'D')
                    {
                        inherited = true;
                    }
                }
            }
            if (!(in_dacl && inherited))
            {
                rs_buf_add(&b, p, (size_t)(end - p) + 1);
            }
            p = end + 1;
            continue;
        }
        if (p[0] == 'D' && p[1] == ':')
        {
            in_dacl = true;
        } else if (p[0] == 'S' && p[1] == ':')
        {
            in_dacl = false;
        }
        rs_buf_addc(&b, *p++);
    }
    return rs_buf_detach(&b);
}

char *rs_win_acl_read(int fd)
{
    HANDLE               h = handle_of(fd);
    PSECURITY_DESCRIPTOR sd = NULL;
    LPWSTR               text = NULL;
    char                *full;
    char                *r;

    if (h == INVALID_HANDLE_VALUE)
    {
        return NULL;
    }
    if (GetSecurityInfo(h, SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                            DACL_SECURITY_INFORMATION,
                        NULL, NULL, NULL, NULL, &sd) != ERROR_SUCCESS)
    {
        errno = EACCES;
        return NULL;
    }
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &text, NULL))
    {
        LocalFree(sd);
        (void)fail();
        return NULL;
    }
    LocalFree(sd);
    full = narrow(text);
    LocalFree(text);
    r = explicit_only(full);
    free(full);
    return r;
}

int rs_win_acl_set(int fd, const char *sddl)
{
    wchar_t                    *w = wide(sddl);
    PSECURITY_DESCRIPTOR        sd = NULL;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD                       revision = 0;
    PSID                        owner = NULL;
    PSID                        group = NULL;
    PACL                        dacl = NULL;
    BOOL                        present = FALSE;
    BOOL                        dflt = FALSE;
    SECURITY_INFORMATION        what = 0;
    char                       *p = NULL;
    wchar_t                    *wp;
    HANDLE                      h;
    DWORD                       e;

    if (!w)
    {
        return -1;
    }
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(w, SDDL_REVISION_1, &sd, NULL))
    {
        free(w);
        errno = EINVAL;
        return -1;
    }
    free(w);
    (void)GetSecurityDescriptorControl(sd, &control, &revision);
    if (GetSecurityDescriptorOwner(sd, &owner, &dflt) && owner)
    {
        what |= OWNER_SECURITY_INFORMATION;
    }
    if (GetSecurityDescriptorGroup(sd, &group, &dflt) && group)
    {
        what |= GROUP_SECURITY_INFORMATION;
    }
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &dflt) && present)
    {
        bool kept = (control & SE_DACL_PROTECTED) != 0;

        what |= DACL_SECURITY_INFORMATION | (kept ? PROTECTED_DACL_SECURITY_INFORMATION
                                                  : UNPROTECTED_DACL_SECURITY_INFORMATION);
    }
    /* A handle of its own, that may change them: `fd`'s may only read. */
    AcquireSRWLockShared(&fds_lock);
    p = fd >= 0 && fd < MAX_FDS && fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
    ReleaseSRWLockShared(&fds_lock);
    wp = p ? native(p) : NULL;
    free(p);
    if (!wp)
    {
        LocalFree(sd);
        errno = EBADF;
        return -1;
    }
    h = CreateFileW(wp, READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    free(wp);
    if (h == INVALID_HANDLE_VALUE)
    {
        LocalFree(sd);
        return fail();
    }
    e = SetSecurityInfo(h, SE_FILE_OBJECT, what, owner, group, dacl, NULL);
    CloseHandle(h);
    LocalFree(sd);
    if (e != ERROR_SUCCESS)
    {
        errno = errno_of(e);
        return -1;
    }
    return 0;
}

/* ---- Alternate data streams --------------------------------------------- */

static char *path_of(int fd)
{
    char *p = NULL;

    AcquireSRWLockShared(&fds_lock);
    p = fd >= 0 && fd < MAX_FDS && fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
    ReleaseSRWLockShared(&fds_lock);
    if (!p)
    {
        errno = EBADF;
    }
    return p;
}

int rs_win_streams(int fd, char ***names)
{
    char                    *p = path_of(fd);
    wchar_t                 *w = p ? native(p) : NULL;
    WIN32_FIND_STREAM_DATA   d;
    HANDLE                   f;
    int                      n = 0;

    free(p);
    *names = NULL;
    if (!w)
    {
        return -1;
    }
    f = FindFirstStreamW(w, FindStreamInfoStandard, &d, 0);
    free(w);
    if (f == INVALID_HANDLE_VALUE)
    {
        DWORD e = GetLastError();

        /* None, or a filesystem without them (FAT, a share): none. */
        return e == ERROR_HANDLE_EOF || e == ERROR_INVALID_PARAMETER ? 0 : fail();
    }
    do
    {
        /* ":NAME:$DATA"; the file's own is "::$DATA". */
        size_t len = wcslen(d.cStreamName);

        if (len > 7 && d.cStreamName[0] == L':' && d.cStreamName[1] != L':' &&
            wcscmp(d.cStreamName + len - 6, L":$DATA") == 0)
        {
            wchar_t *name = rs_xreallocarray(NULL, len - 6, sizeof(wchar_t));

            memcpy(name, d.cStreamName + 1, (len - 7) * sizeof(wchar_t));
            name[len - 7] = L'\0';
            *names = rs_xreallocarray(*names, (size_t)n + 1, sizeof(**names));
            (*names)[n++] = narrow(name);
            free(name);
        }
    } while (FindNextStreamW(f, &d));
    FindClose(f);
    return n;
}

static HANDLE stream_handle(int fd, const char *name, bool write)
{
    char    *p = path_of(fd);
    char    *full = p ? rs_xasprintf("%s:%s", p, name) : NULL;
    wchar_t *w = full ? native(full) : NULL;
    HANDLE   h;

    free(p);
    free(full);
    if (!w)
    {
        return INVALID_HANDLE_VALUE;
    }
    h = CreateFileW(w, write ? GENERIC_WRITE : GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                    write ? CREATE_ALWAYS : OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE)
    {
        (void)fail();
    }
    return h;
}

ssize_t rs_win_stream_read(int fd, const char *name, void *buf, size_t n)
{
    HANDLE        h = stream_handle(fd, name, false);
    LARGE_INTEGER size;
    DWORD         got = 0;
    BOOL          ok;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    if (!GetFileSizeEx(h, &size) || (uint64_t)size.QuadPart > n)
    {
        CloseHandle(h);
        errno = E2BIG;
        return -1;
    }
    ok = ReadFile(h, buf, (DWORD)size.QuadPart, &got, NULL);
    CloseHandle(h);
    return ok ? (ssize_t)got : fail();
}

int rs_win_stream_write(int fd, const char *name, const void *value, size_t n)
{
    HANDLE h = stream_handle(fd, name, true);
    DWORD  put = 0;
    BOOL   ok;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    ok = WriteFile(h, value, (DWORD)n, &put, NULL) && put == n;
    CloseHandle(h);
    return ok ? 0 : fail();
}

/* ---- Opening ------------------------------------------------------------ */

#define REPARSE_TAG_SYMLINK    0xA000000CUL
#define REPARSE_TAG_MOUNTPOINT 0xA0000003UL

static bool symlink_tag(DWORD tag)
{
    return tag == REPARSE_TAG_SYMLINK || tag == REPARSE_TAG_MOUNTPOINT;
}

/* What restate's open() flags ask of CreateFileW. */
static HANDLE open_handle(const char *path, int flags, DWORD extra_access, bool follow,
                          unsigned int mode)
{
    wchar_t             *w = native(path);
    SECURITY_ATTRIBUTES  sa = { sizeof(sa), NULL, FALSE };
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD                rights = extra_access;
    DWORD                disposition = OPEN_EXISTING;
    DWORD                attrs = FILE_FLAG_BACKUP_SEMANTICS;
    HANDLE               h;

    if (!w)
    {
        return INVALID_HANDLE_VALUE;
    }
    switch (flags & (O_RDONLY | O_WRONLY | O_RDWR))
    {
    case O_WRONLY:
        rights |= (flags & O_APPEND) ? FILE_APPEND_DATA : GENERIC_WRITE;
        break;
    case O_RDWR:
        rights |= GENERIC_READ | ((flags & O_APPEND) ? FILE_APPEND_DATA : GENERIC_WRITE);
        break;
    default:
        rights |= GENERIC_READ;
        break;
    }
    rights |= FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    if ((flags & O_CREAT) && (flags & O_EXCL))
    {
        disposition = CREATE_NEW;
    } else if ((flags & O_CREAT) && (flags & O_TRUNC))
    {
        disposition = CREATE_ALWAYS;
    } else if (flags & O_CREAT)
    {
        disposition = OPEN_ALWAYS;
    } else if (flags & O_TRUNC)
    {
        disposition = TRUNCATE_EXISTING;
    }
    if (!follow || (flags & O_NOFOLLOW))
    {
        attrs |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    if (flags & O_CREAT && (flags & O_EXCL))
    {
        /* A link where the file is to be made is not followed. */
        attrs |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    if ((flags & O_CREAT) && ((mode & ~mask) & 077) == 0 && private_sd(&sd, false))
    {
        sa.lpSecurityDescriptor = sd;
    }
    h = CreateFileW(w, rights, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    sd ? &sa : NULL, disposition, attrs, NULL);
    if (sd)
    {
        LocalFree(sd);
    }
    if (h == INVALID_HANDLE_VALUE && (rights & GENERIC_READ) && !(flags & (O_WRONLY | O_RDWR)) &&
        GetLastError() == ERROR_ACCESS_DENIED)
    {
        /* A directory, or a file in use, that can be asked of but not
         * read: its attributes alone. */
        h = CreateFileW(w, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, disposition,
                        attrs, NULL);
    }
    free(w);
    if (h == INVALID_HANDLE_VALUE)
    {
        (void)fail();
        return h;
    }
    if (flags & (O_NOFOLLOW | O_DIRECTORY))
    {
        FILE_ATTRIBUTE_TAG_INFO tag;

        if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)))
        {
            if ((flags & O_NOFOLLOW) && (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                symlink_tag(tag.ReparseTag))
            {
                CloseHandle(h);
                errno = ELOOP;
                return INVALID_HANDLE_VALUE;
            }
            if ((flags & O_DIRECTORY) && !(tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY))
            {
                CloseHandle(h);
                errno = ENOTDIR;
                return INVALID_HANDLE_VALUE;
            }
        }
    }
    return h;
}

int rs_win_open(const char *path, int flags, ...)
{
    unsigned int mode = 0666;
    HANDLE       h;
    int          crt = _O_BINARY | _O_NOINHERIT;
    int          fd;

    if (flags & O_CREAT)
    {
        va_list ap;

        va_start(ap, flags);
        mode = (unsigned int)va_arg(ap, int);
        va_end(ap);
    }
    h = open_handle(path, flags, 0, true, mode);

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    if ((flags & (O_RDONLY | O_WRONLY | O_RDWR)) == O_RDONLY)
    {
        crt |= _O_RDONLY;
    }
    if (flags & O_APPEND)
    {
        crt |= _O_APPEND;
    }
    fd = _open_osfhandle((intptr_t)h, crt);
    if (fd < 0)
    {
        CloseHandle(h);
        errno = EMFILE;
        return -1;
    }
    {
        char *a = absolute(path);

        remember(fd, a, flags);
        free(a);
    }
    return fd;
}

int rs_win_openat(int dirfd, const char *path, int flags, ...)
{
    char        *p = at(dirfd, path);
    unsigned int mode = 0666;
    int          fd;

    if (flags & O_CREAT)
    {
        va_list ap;

        va_start(ap, flags);
        mode = (unsigned int)va_arg(ap, int);
        va_end(ap);
    }
    if (!p)
    {
        return -1;
    }
    fd = rs_win_open(p, flags, mode);
    free(p);
    return fd;
}

int rs_win_close(int fd)
{
    forget(fd);
    return _close(fd);
}

int rs_win_dup(int fd)
{
    int to = _dup(fd);

    if (to >= 0 && fd >= 0 && fd < MAX_FDS)
    {
        char *p = NULL;

        AcquireSRWLockShared(&fds_lock);
        p = fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
        ReleaseSRWLockShared(&fds_lock);
        remember(to, p, 0);
        free(p);
    }
    return to;
}

int rs_win_dup2(int fd, int to)
{
    if (_dup2(fd, to) != 0)
    {
        return -1;
    }
    if (fd >= 0 && fd < MAX_FDS)
    {
        char *p = NULL;

        AcquireSRWLockShared(&fds_lock);
        p = fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
        ReleaseSRWLockShared(&fds_lock);
        remember(to, p, 0);
        free(p);
    }
    return to;
}

/* ---- What a file is ---------------------------------------------------- */

static struct timespec timespec_of(LARGE_INTEGER t)
{
    /* 100 ns since 1601, made seconds since 1970. */
    struct timespec ts;
    int64_t         v = t.QuadPart - 116444736000000000LL;
    int64_t         sec = v / 10000000LL;
    int64_t         rem = v % 10000000LL;

    if (rem < 0)
    {
        rem += 10000000LL;
        sec--;
    }
    ts.tv_sec = (time_t)sec;
    ts.tv_nsec = (long)(rem * 100);
    return ts;
}

static LARGE_INTEGER filetime_of(const struct timespec *ts)
{
    LARGE_INTEGER t;

    t.QuadPart = (int64_t)ts->tv_sec * 10000000LL + ts->tv_nsec / 100 + 116444736000000000LL;
    return t;
}

/* Whether a file is a program, as Windows tells one: by its name. */
static bool program_name(const char *path)
{
    static const char *const ends[] = { ".exe", ".com", ".bat", ".cmd" };
    size_t                   n = path ? strlen(path) : 0;
    size_t                   i;

    for (i = 0; i < sizeof(ends) / sizeof(ends[0]); i++)
    {
        if (n > 4 && _stricmp(path + n - 4, ends[i]) == 0)
        {
            return true;
        }
    }
    return false;
}

static int stat_handle(HANDLE h, struct rs_win_stat *st)
{
    BY_HANDLE_FILE_INFORMATION info;
    FILE_BASIC_INFO            basic;
    FILE_ATTRIBUTE_TAG_INFO    tag;
    DWORD                      type = GetFileType(h);

    memset(st, 0, sizeof(*st));
    if (type == FILE_TYPE_PIPE)
    {
        st->st_mode = S_IFIFO | 0600;
        return 0;
    }
    if (type == FILE_TYPE_CHAR)
    {
        st->st_mode = S_IFCHR | 0666;
        return 0;
    }
    if (!GetFileInformationByHandle(h, &info))
    {
        return fail();
    }
    st->st_dev = info.dwVolumeSerialNumber;
    st->st_ino = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
    st->st_nlink = info.nNumberOfLinks;
    st->st_size = (int64_t)(((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow);
    st->st_attributes = info.dwFileAttributes;
    if (GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic)))
    {
        st->st_birthtim = timespec_of(basic.CreationTime);
        st->st_atim = timespec_of(basic.LastAccessTime);
        st->st_mtim = timespec_of(basic.LastWriteTime);
        st->st_ctim = timespec_of(basic.ChangeTime);
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)))
    {
        st->st_reparse_tag = tag.ReparseTag;
    }
    if (st->st_reparse_tag && symlink_tag(st->st_reparse_tag))
    {
        st->st_mode = S_IFLNK | 0777;
    } else if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
    {
        st->st_mode = S_IFDIR | 0755;
    } else
    {
        st->st_mode = S_IFREG | ((info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) ? 0444 : 0644);
    }
    st->st_blksize = 4096;
    st->st_blocks = (st->st_size + 511) / 512;
    return 0;
}

/* What FindFirstFile says of a file that cannot be opened at all -- the
 * paging file, a file another has open with no sharing -- in place of what
 * its handle would. */
static int stat_found(const char *path, struct rs_win_stat *st)
{
    wchar_t         *w = native(path);
    WIN32_FIND_DATAW fd;
    HANDLE           h;
    LARGE_INTEGER    t;

    if (!w)
    {
        return -1;
    }
    h = FindFirstFileW(w, &fd);
    free(w);
    if (h == INVALID_HANDLE_VALUE)
    {
        return fail();
    }
    FindClose(h);
    memset(st, 0, sizeof(*st));
    st->st_attributes = fd.dwFileAttributes;
    st->st_size = (int64_t)(((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
    st->st_nlink = 1;
    t.LowPart = fd.ftLastWriteTime.dwLowDateTime;
    t.HighPart = (LONG)fd.ftLastWriteTime.dwHighDateTime;
    st->st_mtim = timespec_of(t);
    st->st_ctim = st->st_mtim;
    t.LowPart = fd.ftLastAccessTime.dwLowDateTime;
    t.HighPart = (LONG)fd.ftLastAccessTime.dwHighDateTime;
    st->st_atim = timespec_of(t);
    t.LowPart = fd.ftCreationTime.dwLowDateTime;
    t.HighPart = (LONG)fd.ftCreationTime.dwHighDateTime;
    st->st_birthtim = timespec_of(t);
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && symlink_tag(fd.dwReserved0))
    {
        st->st_reparse_tag = fd.dwReserved0;
        st->st_mode = S_IFLNK | 0777;
    } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
    {
        st->st_mode = S_IFDIR | 0755;
    } else
    {
        st->st_mode = S_IFREG | 0644;
    }
    st->st_blksize = 4096;
    st->st_blocks = (st->st_size + 511) / 512;
    return 0;
}

static int stat_path(const char *path, struct rs_win_stat *st, bool follow)
{
    wchar_t *w = native(path);
    HANDLE   h;
    int      r;

    if (!w)
    {
        return -1;
    }
    h = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | (follow ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE)
    {
        DWORD e = GetLastError();

        if (e == ERROR_SHARING_VIOLATION || e == ERROR_ACCESS_DENIED)
        {
            return stat_found(path, st);
        }
        return fail();
    }
    r = stat_handle(h, st);
    CloseHandle(h);
    if (r == 0 && S_ISREG(st->st_mode) && program_name(path))
    {
        st->st_mode |= 0111;
    }
    return r;
}

int rs_win_stat(const char *path, struct rs_win_stat *st)
{
    return stat_path(path, st, true);
}

int rs_win_lstat(const char *path, struct rs_win_stat *st)
{
    return stat_path(path, st, false);
}

int rs_win_fstat(int fd, struct rs_win_stat *st)
{
    HANDLE h = handle_of(fd);

    int    r;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    r = stat_handle(h, st);
    if (r == 0 && (S_ISREG(st->st_mode) || S_ISDIR(st->st_mode)))
    {
        /* Of a file restate has open -- a key, a token, a job -- who else
         * may read and write it, which is what it asks of one. */
        st->st_mode = (st->st_mode & ~077U) | acl_bits(h);
    }
    if (r == 0 && S_ISREG(st->st_mode) && fd >= 0 && fd < MAX_FDS)
    {
        AcquireSRWLockShared(&fds_lock);
        if (program_name(fds[fd].path))
        {
            st->st_mode |= 0111;
        }
        ReleaseSRWLockShared(&fds_lock);
    }
    return r;
}

int rs_win_fstatat(int dirfd, const char *path, struct rs_win_stat *st, int flags)
{
    char *p;
    int   r;

    if ((flags & AT_EMPTY_PATH) && path[0] == '\0')
    {
        return rs_win_fstat(dirfd, st);
    }
    p = at(dirfd, path);
    if (!p)
    {
        return -1;
    }
    r = stat_path(p, st, !(flags & AT_SYMLINK_NOFOLLOW));
    free(p);
    return r;
}

/* ---- Making and removing ---------------------------------------------- */

/* A read-only attribute is in the way of removing and replacing on
 * Windows, as a mode is not elsewhere: taken off first. */
static void writable(const wchar_t *w)
{
    DWORD a = GetFileAttributesW(w);

    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_READONLY))
    {
        (void)SetFileAttributesW(w, a & ~(DWORD)FILE_ATTRIBUTE_READONLY);
    }
}

int rs_win_unlink(const char *path)
{
    wchar_t *w = native(path);
    DWORD    a;
    BOOL     ok;

    if (!w)
    {
        return -1;
    }
    a = GetFileAttributesW(w);
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) &&
        !(a & FILE_ATTRIBUTE_REPARSE_POINT))
    {
        free(w);
        errno = EISDIR;
        return -1;
    }
    ok = (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY))
             ? RemoveDirectoryW(w) /* a link to a directory */
             : DeleteFileW(w);
    if (!ok && GetLastError() == ERROR_ACCESS_DENIED)
    {
        writable(w);
        ok = (a & FILE_ATTRIBUTE_DIRECTORY) ? RemoveDirectoryW(w) : DeleteFileW(w);
    }
    free(w);
    return ok ? 0 : fail();
}

int rs_win_rmdir(const char *path)
{
    wchar_t *w = native(path);
    BOOL     ok;

    if (!w)
    {
        return -1;
    }
    ok = RemoveDirectoryW(w);
    if (!ok && GetLastError() == ERROR_ACCESS_DENIED)
    {
        writable(w);
        ok = RemoveDirectoryW(w);
    }
    free(w);
    return ok ? 0 : fail();
}

int rs_win_unlinkat(int dirfd, const char *path, int flags)
{
    char *p = at(dirfd, path);
    int   r;

    if (!p)
    {
        return -1;
    }
    r = (flags & AT_REMOVEDIR) ? rs_win_rmdir(p) : rs_win_unlink(p);
    free(p);
    return r;
}

int rs_win_mkdir(const char *path, unsigned int mode)
{
    wchar_t             *w = native(path);
    SECURITY_ATTRIBUTES  sa = { sizeof(sa), NULL, FALSE };
    PSECURITY_DESCRIPTOR sd = NULL;
    BOOL                 ok;

    if (!w)
    {
        return -1;
    }
    if (((mode & ~mask) & 077) == 0 && private_sd(&sd, true))
    {
        sa.lpSecurityDescriptor = sd;
    }
    ok = CreateDirectoryW(w, sd ? &sa : NULL);
    if (sd)
    {
        LocalFree(sd);
    }
    free(w);
    return ok ? 0 : fail();
}

int rs_win_mkdirat(int dirfd, const char *path, unsigned int mode)
{
    char *p = at(dirfd, path);
    int   r;

    if (!p)
    {
        return -1;
    }
    r = rs_win_mkdir(p, mode);
    free(p);
    return r;
}

/* How often, and how long apart, a rename another program stands in the way
 * of is tried: a virus scanner or the search indexer, which opens what was
 * just written -- a directory with a file in it open cannot be renamed --
 * and lets go of it a moment later. */
#define RENAME_TRIES 40
#define RENAME_NAP_MS 50

int rs_win_rename(const char *from, const char *to)
{
    wchar_t *a = native(from);
    wchar_t *b = native(to);
    BOOL     ok = FALSE;
    int      tries;

    for (tries = 0; a && b && !ok; tries++)
    {
        DWORD e;

        ok = MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING);
        if (!ok && GetLastError() == ERROR_ACCESS_DENIED)
        {
            DWORD t = GetFileAttributesW(b);

            if (t != INVALID_FILE_ATTRIBUTES && (t & FILE_ATTRIBUTE_DIRECTORY) &&
                RemoveDirectoryW(b))
            {
                /* POSIX replaces an empty directory; Windows has it removed
                 * first. */
                ok = MoveFileExW(a, b, 0);
            } else
            {
                writable(b);
                ok = MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING);
            }
        }
        if (ok)
        {
            break;
        }
        e = GetLastError();
        if ((e != ERROR_ACCESS_DENIED && e != ERROR_SHARING_VIOLATION) ||
            tries + 1 >= RENAME_TRIES || GetFileAttributesW(a) == INVALID_FILE_ATTRIBUTES)
        {
            SetLastError(e);
            break;
        }
        Sleep(RENAME_NAP_MS);
    }
    free(a);
    free(b);
    if (!a || !b)
    {
        return -1;
    }
    return ok ? 0 : fail();
}

int rs_win_renameat(int fromfd, const char *from, int tofd, const char *to)
{
    char *a = at(fromfd, from);
    char *b = at(tofd, to);
    int   r = -1;

    if (a && b)
    {
        r = rs_win_rename(a, b);
    }
    free(a);
    free(b);
    return r;
}

int rs_win_link(const char *from, const char *to)
{
    wchar_t *a = native(from);
    wchar_t *b = native(to);
    BOOL     ok = a && b && CreateHardLinkW(b, a, NULL);
    int      r = ok ? 0 : (a && b ? fail() : -1);

    free(a);
    free(b);
    return r;
}

int rs_win_linkat(int fromfd, const char *from, int tofd, const char *to, int flags)
{
    char *a = at(fromfd, from);
    char *b = at(tofd, to);
    int   r = -1;

    (void)flags;
    if (a && b)
    {
        r = rs_win_link(a, b);
    }
    free(a);
    free(b);
    return r;
}

/* A link's target as Windows writes it: "C:\x" for restate's "/C:/x", and
 * '\' for '/' in a relative one, which is relative still. */
static wchar_t *target_native(const char *target)
{
    char    *d;
    wchar_t *w;

    if (target[0] == '/')
    {
        d = rs_win_to_display(target);
    } else
    {
        size_t i;

        d = rs_xstrdup(target);
        for (i = 0; d[i]; i++)
        {
            d[i] = d[i] == '/' ? '\\' : d[i];
        }
    }
    w = wide(d);
    free(d);
    return w;
}

int rs_win_symlink(const char *target, const char *path)
{
    wchar_t *t = target_native(target);
    wchar_t *w = native(path);
    DWORD    flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    int      r;

    if (!t || !w)
    {
        free(t);
        free(w);
        return -1;
    }
    {
        /* A link to a directory is made as one: Windows tells the two. */
        struct rs_win_stat st;
        char              *full = NULL;

        if (target[0] == '/')
        {
            full = rs_xstrdup(target);
        } else
        {
            const char *slash = strrchr(path, '/');

            full = slash ? rs_xasprintf("%.*s/%s", (int)(slash - path), path, target)
                         : rs_xstrdup(target);
        }
        if (rs_win_stat(full, &st) == 0 && S_ISDIR(st.st_mode))
        {
            flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
        }
        free(full);
    }
    r = CreateSymbolicLinkW(w, t, flags) ? 0 : fail();
    if (r != 0 && errno == EACCES)
    {
        /* Before Windows 10's developer mode, the privilege, which an
         * administrator has, alone. */
        r = CreateSymbolicLinkW(w, t, flags & ~(DWORD)SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)
                ? 0
                : fail();
    }
    free(t);
    free(w);
    return r;
}

int rs_win_symlinkat(const char *target, int dirfd, const char *path)
{
    char *p = at(dirfd, path);
    int   r;

    if (!p)
    {
        return -1;
    }
    r = rs_win_symlink(target, p);
    free(p);
    return r;
}

/* The reparse data FSCTL_GET_REPARSE_POINT gives, as ntifs.h has it. */
struct reparse {
    ULONG  tag;
    USHORT length;
    USHORT reserved;
    USHORT sub_offset;
    USHORT sub_length;
    USHORT print_offset;
    USHORT print_length;
    /* symlinks: ULONG flags, then the names; mount points: the names */
    WCHAR  rest[1];
};
#define SYMLINK_FLAG_RELATIVE 1

ssize_t rs_win_readlink(const char *path, char *buf, size_t size)
{
    wchar_t        *w = native(path);
    HANDLE          h;
    union {
        struct reparse r;
        BYTE           bytes[MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    } data;
    DWORD           got = 0;
    const WCHAR    *names;
    const WCHAR    *name;
    USHORT          len;
    wchar_t        *t;
    char           *s;
    char           *r;
    size_t          n;

    if (!w)
    {
        return -1;
    }
    h = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE)
    {
        return fail();
    }
    if (!DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, &data, sizeof(data), &got, NULL))
    {
        DWORD e = GetLastError();

        CloseHandle(h);
        errno = e == ERROR_NOT_A_REPARSE_POINT ? EINVAL : errno_of(e);
        return -1;
    }
    CloseHandle(h);
    {
        /* The names, after the fixed part -- and a symlink's flags -- and
         * each inside what Windows gave back. */
        size_t start = offsetof(struct reparse, rest) +
                       (data.r.tag == REPARSE_TAG_SYMLINK ? sizeof(ULONG) : 0);
        size_t print_end = start + (size_t)data.r.print_offset + data.r.print_length;
        size_t sub_end = start + (size_t)data.r.sub_offset + data.r.sub_length;

        if ((data.r.tag != REPARSE_TAG_SYMLINK && data.r.tag != REPARSE_TAG_MOUNTPOINT) ||
            print_end > got || sub_end > got)
        {
            errno = EINVAL;
            return -1;
        }
        names = (const WCHAR *)(const void *)(data.bytes + start);
    }
    /* The name to print, which is the one the link was made with; the
     * substitute, \??\C:\x, where it is missing. */
    name = names + data.r.print_offset / sizeof(WCHAR);
    len = (USHORT)(data.r.print_length / sizeof(WCHAR));
    if (len == 0)
    {
        name = names + data.r.sub_offset / sizeof(WCHAR);
        len = (USHORT)(data.r.sub_length / sizeof(WCHAR));
        if (len >= 4 && name[0] == L'\\' && name[1] == L'?' && name[2] == L'?' &&
            name[3] == L'\\')
        {
            name += 4;
            len = (USHORT)(len - 4);
        }
    }
    t = rs_xreallocarray(NULL, (size_t)len + 1, sizeof(wchar_t));
    memcpy(t, name, (size_t)len * sizeof(wchar_t));
    t[len] = L'\0';
    s = narrow(t);
    free(t);
    r = rs_win_from_native(s);
    free(s);
    n = strlen(r);
    if (n > size)
    {
        n = size;
    }
    memcpy(buf, r, n);
    free(r);
    return (ssize_t)n;
}

ssize_t rs_win_readlinkat(int dirfd, const char *path, char *buf, size_t size)
{
    char   *p = at(dirfd, path);
    ssize_t r;

    if (!p)
    {
        return -1;
    }
    r = rs_win_readlink(p, buf, size);
    free(p);
    return r;
}

int rs_win_access(const char *path, int mode)
{
    wchar_t *w = native(path);
    DWORD    a;

    if (!w)
    {
        return -1;
    }
    a = GetFileAttributesW(w);
    free(w);
    if (a == INVALID_FILE_ATTRIBUTES)
    {
        return fail();
    }
    if ((mode & W_OK) && (a & FILE_ATTRIBUTE_READONLY) && !(a & FILE_ATTRIBUTE_DIRECTORY))
    {
        errno = EACCES;
        return -1;
    }
    return 0;
}

int rs_win_faccessat(int dirfd, const char *path, int mode, int flags)
{
    char *p = at(dirfd, path);
    int   r;

    (void)flags;
    if (!p)
    {
        return -1;
    }
    r = rs_win_access(p, mode);
    free(p);
    return r;
}

/* A mode, on Windows: no write for anyone is the read-only attribute, on a
 * file; the rest has no meaning there (the security descriptor says who may
 * do what). */
int rs_win_chmod(const char *path, unsigned int mode)
{
    wchar_t *w = native(path);
    DWORD    a;
    BOOL     ok = TRUE;

    if (!w)
    {
        return -1;
    }
    a = GetFileAttributesW(w);
    if (a == INVALID_FILE_ATTRIBUTES)
    {
        free(w);
        return fail();
    }
    if (!(a & FILE_ATTRIBUTE_DIRECTORY))
    {
        DWORD want = (mode & 0222) ? (a & ~(DWORD)FILE_ATTRIBUTE_READONLY)
                                   : (a | FILE_ATTRIBUTE_READONLY);

        if (want != a)
        {
            ok = SetFileAttributesW(w, want);
        }
    }
    free(w);
    return ok ? 0 : fail();
}

int rs_win_fchmod(int fd, unsigned int mode)
{
    HANDLE          h = handle_of(fd);
    FILE_BASIC_INFO b;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof(b)))
    {
        /* A descriptor opened for reading alone cannot change it: its path,
         * then. */
        char *p = NULL;
        int   r;

        AcquireSRWLockShared(&fds_lock);
        p = fd >= 0 && fd < MAX_FDS && fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
        ReleaseSRWLockShared(&fds_lock);
        if (!p)
        {
            return 0;
        }
        r = rs_win_chmod(p, mode);
        free(p);
        return r;
    }
    if (b.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)
    {
        return 0;
    }
    if (mode & 0222)
    {
        b.FileAttributes &= ~(DWORD)FILE_ATTRIBUTE_READONLY;
    } else
    {
        b.FileAttributes |= FILE_ATTRIBUTE_READONLY;
    }
    if (b.FileAttributes == 0)
    {
        b.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    }
    memset(&b.CreationTime, 0, sizeof(b.CreationTime));
    memset(&b.LastAccessTime, 0, sizeof(b.LastAccessTime));
    memset(&b.LastWriteTime, 0, sizeof(b.LastWriteTime));
    memset(&b.ChangeTime, 0, sizeof(b.ChangeTime));
    if (!SetFileInformationByHandle(h, FileBasicInfo, &b, sizeof(b)))
    {
        /* Opened without the right to: by its path. */
        char *p = NULL;
        int   r;

        AcquireSRWLockShared(&fds_lock);
        p = fd >= 0 && fd < MAX_FDS && fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
        ReleaseSRWLockShared(&fds_lock);
        if (!p)
        {
            return 0;
        }
        r = rs_win_chmod(p, mode);
        free(p);
        return r;
    }
    return 0;
}

int rs_win_fchmodat(int dirfd, const char *path, unsigned int mode, int flags)
{
    char *p = at(dirfd, path);
    int   r;

    (void)flags;
    if (!p)
    {
        return -1;
    }
    r = rs_win_chmod(p, mode);
    free(p);
    return r;
}

/* Owners are a security descriptor's on Windows, and set with it. */
int rs_win_chown(const char *path, uid_t uid, gid_t gid)
{
    (void)path;
    (void)uid;
    (void)gid;
    return 0;
}

int rs_win_fchown(int fd, uid_t uid, gid_t gid)
{
    (void)fd;
    (void)uid;
    (void)gid;
    return 0;
}

int rs_win_fchownat(int dirfd, const char *path, uid_t uid, gid_t gid, int flags)
{
    (void)dirfd;
    (void)path;
    (void)uid;
    (void)gid;
    (void)flags;
    return 0;
}

int rs_win_lchown(const char *path, uid_t uid, gid_t gid)
{
    return rs_win_chown(path, uid, gid);
}

static int set_times(HANDLE h, const struct timespec t[2])
{
    FILE_BASIC_INFO b;

    memset(&b, 0, sizeof(b));
    if (!t)
    {
        GetSystemTimeAsFileTime((FILETIME *)&b.LastWriteTime);
        b.LastAccessTime = b.LastWriteTime;
    } else
    {
        if (t[0].tv_nsec != UTIME_OMIT)
        {
            if (t[0].tv_nsec == UTIME_NOW)
            {
                GetSystemTimeAsFileTime((FILETIME *)&b.LastAccessTime);
            } else
            {
                b.LastAccessTime = filetime_of(&t[0]);
            }
        }
        if (t[1].tv_nsec != UTIME_OMIT)
        {
            if (t[1].tv_nsec == UTIME_NOW)
            {
                GetSystemTimeAsFileTime((FILETIME *)&b.LastWriteTime);
            } else
            {
                b.LastWriteTime = filetime_of(&t[1]);
            }
        }
    }
    return SetFileInformationByHandle(h, FileBasicInfo, &b, sizeof(b)) ? 0 : fail();
}

int rs_win_utimensat(int dirfd, const char *path, const struct timespec t[2], int flags)
{
    char    *p = at(dirfd, path);
    wchar_t *w;
    HANDLE   h;
    int      r;

    if (!p)
    {
        return -1;
    }
    w = native(p);
    free(p);
    if (!w)
    {
        return -1;
    }
    h = CreateFileW(w, FILE_WRITE_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS |
                        ((flags & AT_SYMLINK_NOFOLLOW) ? FILE_FLAG_OPEN_REPARSE_POINT : 0),
                    NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE)
    {
        return fail();
    }
    r = set_times(h, t);
    CloseHandle(h);
    return r;
}

int rs_win_futimens(int fd, const struct timespec t[2])
{
    char *p = NULL;
    int   r;

    /* By its path: a descriptor opened for reading may not set them. */
    AcquireSRWLockShared(&fds_lock);
    p = fd >= 0 && fd < MAX_FDS && fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
    ReleaseSRWLockShared(&fds_lock);
    if (!p)
    {
        HANDLE h = handle_of(fd);

        return h == INVALID_HANDLE_VALUE ? -1 : set_times(h, t);
    }
    r = rs_win_utimensat(AT_FDCWD, p, t, 0);
    free(p);
    return r;
}

int rs_win_mknodat(int dirfd, const char *path, unsigned int mode, dev_t dev)
{
    (void)dirfd;
    (void)path;
    (void)mode;
    (void)dev;
    errno = ENOTSUP;
    return -1;
}

int rs_win_mkfifoat(int dirfd, const char *path, unsigned int mode)
{
    (void)dirfd;
    (void)path;
    (void)mode;
    errno = ENOTSUP;
    return -1;
}

int rs_win_fsync(int fd)
{
    HANDLE h = handle_of(fd);

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    if (!FlushFileBuffers(h))
    {
        DWORD e = GetLastError();

        /* A directory, or a descriptor opened only to read: nothing of it
         * waits to be written. */
        if (e == ERROR_ACCESS_DENIED || e == ERROR_INVALID_HANDLE || e == ERROR_INVALID_FUNCTION)
        {
            return 0;
        }
        errno = errno_of(e);
        return -1;
    }
    return 0;
}

int rs_win_ftruncate(int fd, int64_t length)
{
    HANDLE                h = handle_of(fd);
    FILE_END_OF_FILE_INFO e;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    e.EndOfFile.QuadPart = length;
    return SetFileInformationByHandle(h, FileEndOfFileInfo, &e, sizeof(e)) ? 0 : fail();
}

/* pread and pwrite leave the descriptor's offset where it was, which
 * ReadFile and WriteFile at an offset do not: it is put back. */
ssize_t rs_win_pread(int fd, void *buf, size_t n, int64_t at_)
{
    HANDLE        h = handle_of(fd);
    OVERLAPPED    o;
    DWORD         got = 0;
    LARGE_INTEGER here;
    LARGE_INTEGER zero;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    zero.QuadPart = 0;
    (void)SetFilePointerEx(h, zero, &here, FILE_CURRENT);
    memset(&o, 0, sizeof(o));
    o.Offset = (DWORD)((uint64_t)at_ & 0xffffffffU);
    o.OffsetHigh = (DWORD)((uint64_t)at_ >> 32);
    if (!ReadFile(h, buf, n > 0x7fffffffU ? 0x7fffffffU : (DWORD)n, &got, &o))
    {
        DWORD e = GetLastError();

        (void)SetFilePointerEx(h, here, NULL, FILE_BEGIN);
        if (e == ERROR_HANDLE_EOF)
        {
            return 0;
        }
        errno = errno_of(e);
        return -1;
    }
    (void)SetFilePointerEx(h, here, NULL, FILE_BEGIN);
    return (ssize_t)got;
}

ssize_t rs_win_pwrite(int fd, const void *buf, size_t n, int64_t at_)
{
    HANDLE        h = handle_of(fd);
    OVERLAPPED    o;
    DWORD         put = 0;
    LARGE_INTEGER here;
    LARGE_INTEGER zero;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    zero.QuadPart = 0;
    (void)SetFilePointerEx(h, zero, &here, FILE_CURRENT);
    memset(&o, 0, sizeof(o));
    o.Offset = (DWORD)((uint64_t)at_ & 0xffffffffU);
    o.OffsetHigh = (DWORD)((uint64_t)at_ >> 32);
    if (!WriteFile(h, buf, n > 0x7fffffffU ? 0x7fffffffU : (DWORD)n, &put, &o))
    {
        (void)SetFilePointerEx(h, here, NULL, FILE_BEGIN);
        return fail();
    }
    (void)SetFilePointerEx(h, here, NULL, FILE_BEGIN);
    return (ssize_t)put;
}

int64_t rs_win_lseek(int fd, int64_t at_, int whence)
{
    return _lseeki64(fd, at_, whence);
}

char *rs_win_realpath(const char *path, char *resolved)
{
    wchar_t *w = native(path);
    HANDLE   h;
    wchar_t  buf[32768];
    DWORD    n;
    char    *s;
    char    *r;

    if (!w)
    {
        return NULL;
    }
    h = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE)
    {
        (void)fail();
        return NULL;
    }
    n = GetFinalPathNameByHandleW(h, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])),
                                  FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0]))
    {
        (void)fail();
        return NULL;
    }
    s = narrow(buf);
    r = rs_win_from_native(s);
    free(s);
    if (resolved)
    {
        size_t len = strlen(r);

        if (len >= PATH_MAX)
        {
            free(r);
            errno = ENAMETOOLONG;
            return NULL;
        }
        memcpy(resolved, r, len + 1);
        free(r);
        return resolved;
    }
    return r;
}

int rs_win_chdir(const char *path)
{
    wchar_t *w = native(path);
    int      r;

    if (!w)
    {
        return -1;
    }
    r = SetCurrentDirectoryW(w) ? 0 : fail();
    free(w);
    return r;
}

char *rs_win_getcwd(char *buf, size_t size)
{
    wchar_t w[32768];
    DWORD   n = GetCurrentDirectoryW((DWORD)(sizeof(w) / sizeof(w[0])), w);
    char   *s;
    char   *r;
    size_t  len;

    if (n == 0 || n >= sizeof(w) / sizeof(w[0]))
    {
        (void)fail();
        return NULL;
    }
    s = narrow(w);
    r = rs_win_from_native(s);
    free(s);
    len = strlen(r);
    if (!buf)
    {
        return r;
    }
    if (len >= size)
    {
        free(r);
        errno = ERANGE;
        return NULL;
    }
    memcpy(buf, r, len + 1);
    free(r);
    return buf;
}

/* ---- Temporary files --------------------------------------------------- */

static void random_letters(char *at_, size_t n)
{
    static const char letters[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    size_t            i;

    for (i = 0; i < n; i++)
    {
        unsigned int r = 0;

        (void)rand_s(&r);
        at_[i] = letters[r % (sizeof(letters) - 1)];
    }
}

int rs_win_mkstemps(char *tmpl, int suffix)
{
    size_t len = strlen(tmpl);
    char  *x;
    int    tries;

    if (suffix < 0 || len < (size_t)suffix + 6)
    {
        errno = EINVAL;
        return -1;
    }
    x = tmpl + len - (size_t)suffix - 6;
    if (strncmp(x, "XXXXXX", 6) != 0)
    {
        errno = EINVAL;
        return -1;
    }
    for (tries = 0; tries < 100; tries++)
    {
        int fd;

        random_letters(x, 6);
        fd = rs_win_open(tmpl, O_RDWR | O_CREAT | O_EXCL, 0600);
        if (fd >= 0 || errno != EEXIST)
        {
            return fd;
        }
    }
    errno = EEXIST;
    return -1;
}

int rs_win_mkstemp(char *tmpl)
{
    return rs_win_mkstemps(tmpl, 0);
}

char *rs_win_mkdtemp(char *tmpl)
{
    size_t len = strlen(tmpl);
    int    tries;

    if (len < 6 || strcmp(tmpl + len - 6, "XXXXXX") != 0)
    {
        errno = EINVAL;
        return NULL;
    }
    for (tries = 0; tries < 100; tries++)
    {
        random_letters(tmpl + len - 6, 6);
        if (rs_win_mkdir(tmpl, 0700) == 0)
        {
            return tmpl;
        }
        if (errno != EEXIST)
        {
            return NULL;
        }
    }
    errno = EEXIST;
    return NULL;
}

FILE *rs_win_tmpfile(void)
{
    wchar_t dir[MAX_PATH + 1];
    wchar_t name[MAX_PATH + 16];
    HANDLE  h;
    int     fd;
    FILE   *f;
    int     tries;

    if (GetTempPathW(MAX_PATH + 1, dir) == 0)
    {
        (void)fail();
        return NULL;
    }
    for (tries = 0; tries < 100; tries++)
    {
        char x[9];

        random_letters(x, 8);
        x[8] = '\0';
        (void)_snwprintf(name, sizeof(name) / sizeof(name[0]), L"%lsrestate-%hs.tmp", dir, x);
        h = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                        NULL, CREATE_NEW,
                        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_EXISTS)
        {
            break;
        }
    }
    if (h == INVALID_HANDLE_VALUE)
    {
        (void)fail();
        return NULL;
    }
    fd = _open_osfhandle((intptr_t)h, _O_BINARY | _O_NOINHERIT);
    if (fd < 0)
    {
        CloseHandle(h);
        return NULL;
    }
    f = _fdopen(fd, "w+b");
    if (!f)
    {
        _close(fd);
    }
    return f;
}

/* ---- Streams ------------------------------------------------------------ */

static int flags_of_mode(const char *mode)
{
    int  flags = 0;
    bool plus = strchr(mode, '+') != NULL;

    switch (mode[0])
    {
    case 'r':
        flags = plus ? O_RDWR : O_RDONLY;
        break;
    case 'w':
        flags = (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
        break;
    case 'a':
        flags = (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
        break;
    default:
        return -1;
    }
    if (strchr(mode, 'x'))
    {
        flags |= O_EXCL;
    }
    if (strchr(mode, 'e'))
    {
        flags |= O_CLOEXEC;
    }
    return flags;
}

/* The runtime's spelling of a mode: binary, always, so that a '\n' is one
 * byte on Windows as everywhere; and none of glibc's 'e' and 'x'. */
static void crt_mode(const char *mode, char out[8])
{
    size_t i;
    size_t k = 0;

    for (i = 0; mode[i] && k < 6; i++)
    {
        if (mode[i] == 'r' || mode[i] == 'w' || mode[i] == 'a' || mode[i] == '+')
        {
            out[k++] = mode[i];
        }
    }
    out[k++] = 'b';
    out[k] = '\0';
}

FILE *rs_win_fopen(const char *path, const char *mode)
{
    int   flags = flags_of_mode(mode);
    int   fd;
    char  m[8];
    FILE *f;

    if (flags < 0)
    {
        errno = EINVAL;
        return NULL;
    }
    fd = rs_win_open(path, flags, 0666);
    if (fd < 0)
    {
        return NULL;
    }
    crt_mode(mode, m);
    f = _fdopen(fd, m);
    if (!f)
    {
        rs_win_close(fd);
    }
    return f;
}

FILE *rs_win_fdopen(int fd, const char *mode)
{
    char m[8];

    crt_mode(mode, m);
    return _fdopen(fd, m);
}

ssize_t rs_win_getline(char **line, size_t *size, FILE *f)
{
    size_t n = 0;
    int    c;

    if (!*line || *size == 0)
    {
        *size = 128;
        *line = rs_xrealloc(*line, *size);
    }
    while ((c = getc(f)) != EOF)
    {
        if (n + 2 > *size)
        {
            *size *= 2;
            *line = rs_xrealloc(*line, *size);
        }
        (*line)[n++] = (char)c;
        if (c == '\n')
        {
            break;
        }
    }
    if (n == 0 && c == EOF)
    {
        return -1;
    }
    (*line)[n] = '\0';
    return (ssize_t)n;
}

char *rs_win_strndup(const char *s, size_t n)
{
    size_t len = strnlen(s, n);
    char  *d = rs_xmalloc(len + 1);

    memcpy(d, s, len);
    d[len] = '\0';
    return d;
}

size_t rs_win_strnlen(const char *s, size_t n)
{
    return strnlen(s, n);
}

void rs_win_explicit_bzero(void *p, size_t n)
{
    SecureZeroMemory(p, n);
}

/* ---- Control ------------------------------------------------------------ */

int rs_win_fcntl(int fd, int cmd, ...)
{
    va_list ap;
    long    arg = 0;
    void   *ptr = NULL;

    va_start(ap, cmd);
    if (cmd == F_SETLK || cmd == F_SETLKW || cmd == F_GETLK)
    {
        ptr = va_arg(ap, void *);
    } else if (cmd == F_SETFD || cmd == F_SETFL || cmd == F_DUPFD_CLOEXEC)
    {
        arg = va_arg(ap, long);
    }
    va_end(ap);
    if (fd < 0 || fd >= MAX_FDS || handle_of(fd) == INVALID_HANDLE_VALUE)
    {
        errno = EBADF;
        return -1;
    }
    switch (cmd)
    {
    case F_GETFD:
        return fds[fd].cloexec ? FD_CLOEXEC : 0;
    case F_SETFD:
        fds[fd].cloexec = (arg & FD_CLOEXEC) != 0;
        return 0;
    case F_GETFL:
        return fds[fd].nonblock ? O_NONBLOCK : 0;
    case F_SETFL:
        fds[fd].nonblock = (arg & O_NONBLOCK) != 0;
        return 0;
    case F_DUPFD_CLOEXEC:
        return rs_win_dup(fd);
    case F_SETLK:
    case F_SETLKW:
    {
        struct flock *l = ptr;
        HANDLE        h = handle_of(fd);
        OVERLAPPED    o;
        DWORD         lo = l->l_len ? (DWORD)((uint64_t)l->l_len & 0xffffffffU) : MAXDWORD;
        DWORD         hi = l->l_len ? (DWORD)((uint64_t)l->l_len >> 32) : MAXDWORD;

        memset(&o, 0, sizeof(o));
        o.Offset = (DWORD)((uint64_t)l->l_start & 0xffffffffU);
        o.OffsetHigh = (DWORD)((uint64_t)l->l_start >> 32);
        if (l->l_type == F_UNLCK)
        {
            return UnlockFileEx(h, 0, lo, hi, &o) ? 0 : fail();
        }
        if (LockFileEx(h,
                       (l->l_type == F_WRLCK ? LOCKFILE_EXCLUSIVE_LOCK : 0) |
                           (cmd == F_SETLK ? LOCKFILE_FAIL_IMMEDIATELY : 0),
                       0, lo, hi, &o))
        {
            return 0;
        }
        if (GetLastError() == ERROR_LOCK_VIOLATION || GetLastError() == ERROR_IO_PENDING)
        {
            errno = EAGAIN;
            return -1;
        }
        return fail();
    }
    case F_GETLK:
    {
        struct flock *l = ptr;

        l->l_type = F_UNLCK;
        return 0;
    }
    default:
        errno = EINVAL;
        return -1;
    }
}

int rs_win_flock(int fd, int op)
{
    HANDLE     h = handle_of(fd);
    OVERLAPPED o;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    memset(&o, 0, sizeof(o));
    if (op & LOCK_UN)
    {
        return UnlockFileEx(h, 0, MAXDWORD, MAXDWORD, &o) ? 0 : fail();
    }
    if (LockFileEx(h,
                   ((op & LOCK_EX) ? LOCKFILE_EXCLUSIVE_LOCK : 0) |
                       ((op & LOCK_NB) ? LOCKFILE_FAIL_IMMEDIATELY : 0),
                   0, MAXDWORD, MAXDWORD, &o))
    {
        return 0;
    }
    if (GetLastError() == ERROR_LOCK_VIOLATION)
    {
        errno = EWOULDBLOCK;
        return -1;
    }
    return fail();
}

int rs_win_fchflags(int fd, unsigned long flags)
{
    static const DWORD settable = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                                  FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE |
                                  FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
    HANDLE          h = handle_of(fd);
    FILE_BASIC_INFO b;
    char           *p = NULL;
    HANDLE          w;
    BOOL            ok;

    if (h == INVALID_HANDLE_VALUE)
    {
        return -1;
    }
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof(b)))
    {
        return fail();
    }
    b.FileAttributes = (b.FileAttributes & ~settable) | ((DWORD)flags & settable);
    if (b.FileAttributes == 0)
    {
        b.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    }
    memset(&b.CreationTime, 0, sizeof(b.CreationTime));
    memset(&b.LastAccessTime, 0, sizeof(b.LastAccessTime));
    memset(&b.LastWriteTime, 0, sizeof(b.LastWriteTime));
    memset(&b.ChangeTime, 0, sizeof(b.ChangeTime));
    if (SetFileInformationByHandle(h, FileBasicInfo, &b, sizeof(b)))
    {
        return 0;
    }
    /* A descriptor opened to read cannot: a handle of its own to write the
     * attributes with, from its path. */
    AcquireSRWLockShared(&fds_lock);
    p = fd >= 0 && fd < MAX_FDS && fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
    ReleaseSRWLockShared(&fds_lock);
    if (!p)
    {
        return fail();
    }
    {
        wchar_t *wp = native(p);

        free(p);
        if (!wp)
        {
            return -1;
        }
        w = CreateFileW(wp, FILE_WRITE_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                        NULL);
        free(wp);
    }
    if (w == INVALID_HANDLE_VALUE)
    {
        return fail();
    }
    ok = SetFileInformationByHandle(w, FileBasicInfo, &b, sizeof(b));
    CloseHandle(w);
    return ok ? 0 : fail();
}

/* Four times the largest read restate makes of a pipe (gzip's thread reads
 * 64 KiB at a time): a read waiting on an empty pipe leaves room to write
 * all the same, and pipe_room can trust write_available. */
#define PIPE_SIZE (4U * 65536U)

int rs_win_pipe(int p[2])
{
    if (_pipe(p, PIPE_SIZE, _O_BINARY | _O_NOINHERIT) != 0)
    {
        return -1;
    }
    remember(p[0], NULL, 0);
    remember(p[1], NULL, 0);
    return 0;
}

char *rs_win_child_fd(int fd)
{
    intptr_t h = _get_osfhandle(fd);

    if (fd >= 0 && fd < MAX_FDS && h != -1 && h != -2)
    {
        AcquireSRWLockExclusive(&fds_lock);
        fds[fd].child = true;
        ReleaseSRWLockExclusive(&fds_lock);
    }
    return rs_xasprintf("%lld", (long long)h);
}

size_t rs_win_take_child_fds(intptr_t *out, size_t max)
{
    size_t n = 0;
    int    fd;

    AcquireSRWLockExclusive(&fds_lock);
    for (fd = 3; fd < MAX_FDS; fd++)
    {
        if (fds[fd].child)
        {
            intptr_t h = _get_osfhandle(fd);

            fds[fd].child = false;
            if (n < max && h != -1 && h != -2)
            {
                out[n++] = h;
            }
        }
    }
    ReleaseSRWLockExclusive(&fds_lock);
    return n;
}

int rs_win_isatty(int fd)
{
    return _isatty(fd);
}

/* ---- Pipes ---------------------------------------------------------------- */

/* What NtQueryInformationFile says of a pipe (FilePipeLocalInformation),
 * as ntifs.h has it: how much may be written to it now without blocking. */
struct pipe_local {
    ULONG type;
    ULONG configuration;
    ULONG max_instances;
    ULONG instances;
    ULONG inbound_quota;
    ULONG read_available;
    ULONG outbound_quota;
    ULONG write_available;
    ULONG state;
    ULONG end;
};
struct io_status {
    union {
        LONG  status;
        PVOID pointer;
    } u;
    ULONG_PTR information;
};
typedef LONG(NTAPI *nt_query_file)(HANDLE, struct io_status *, PVOID, ULONG, int);
#define PIPE_LOCAL_INFORMATION 24
#define PIPE_CLOSING_STATE     4

/* The room in a pipe for writing, or -1 where its reader has gone. */
static long pipe_room(HANDLE h)
{
    static nt_query_file query = NULL;
    struct pipe_local    info;
    struct io_status     io;

    if (!query)
    {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        FARPROC p = nt ? GetProcAddress(nt, "NtQueryInformationFile") : NULL;

        memcpy(&query, &p, sizeof(query));
        if (!query)
        {
            return 1;
        }
    }
    if (query(h, &io, &info, sizeof(info), PIPE_LOCAL_INFORMATION) < 0)
    {
        return 1;
    }
    if (info.state == PIPE_CLOSING_STATE)
    {
        return -1;
    }
    /* write_available: the buffer's size less what it holds, less the size
     * of any read waiting on it. Never more than there is room for, so a
     * write of it never blocks. read_available is no use here: asked of
     * the write end it is always 0, which once made a full pipe look empty
     * -- a write into it blocked, and with gzip blocked writing what it
     * had made into a pipe its caller was to drain, neither moved again.
     * A read waiting may take all of a pipe's room only if it asks for as
     * much as the pipe holds, which is why pipes are made larger than any
     * read restate makes of them (PIPE_SIZE). */
    return (long)info.write_available;
}

static bool nonblocking_pipe(int fd, HANDLE *h)
{
    bool nb;

    if (fd < 0 || fd >= MAX_FDS)
    {
        return false;
    }
    AcquireSRWLockShared(&fds_lock);
    nb = fds[fd].nonblock;
    ReleaseSRWLockShared(&fds_lock);
    if (!nb)
    {
        return false;
    }
    *h = handle_of(fd);
    return *h != INVALID_HANDLE_VALUE && GetFileType(*h) == FILE_TYPE_PIPE;
}

/* read() and write() as the runtime does them, but on a pipe set
 * O_NONBLOCK: what can be done now, or EAGAIN -- Windows' anonymous pipes
 * block, and a loop that polls one and writes another stops for good
 * where both are full. */
ssize_t rs_win_read(int fd, void *buf, size_t n)
{
    HANDLE h;

    if (nonblocking_pipe(fd, &h))
    {
        DWORD avail = 0;

        if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL))
        {
            return 0; /* its writer has gone: the end */
        }
        if (avail == 0)
        {
            errno = EAGAIN;
            return -1;
        }
        if (n > avail)
        {
            n = avail;
        }
    }
    return _read(fd, buf, n > 0x7fffffffU ? 0x7fffffffU : (unsigned)n);
}

ssize_t rs_win_write(int fd, const void *buf, size_t n)
{
    HANDLE h;

    if (nonblocking_pipe(fd, &h))
    {
        long room = pipe_room(h);

        if (room < 0)
        {
            errno = EPIPE;
            return -1;
        }
        if (room == 0)
        {
            errno = EAGAIN;
            return -1;
        }
        if (n > (size_t)room)
        {
            n = (size_t)room;
        }
    }
    return _write(fd, buf, n > 0x7fffffffU ? 0x7fffffffU : (unsigned)n);
}

int rs_win_poll(struct pollfd *pfd, nfds_t n, int timeout)
{
    ULONGLONG start = GetTickCount64();

    for (;;)
    {
        int    ready = 0;
        nfds_t i;

        for (i = 0; i < n; i++)
        {
            HANDLE h;

            pfd[i].revents = 0;
            if (pfd[i].fd < 0)
            {
                continue;
            }
            h = handle_of(pfd[i].fd);
            if (h == INVALID_HANDLE_VALUE)
            {
                pfd[i].revents = POLLNVAL;
            } else if (GetFileType(h) == FILE_TYPE_PIPE)
            {
                DWORD avail = 0;

                if (pfd[i].events & POLLIN)
                {
                    if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL))
                    {
                        pfd[i].revents |= POLLHUP;
                    } else if (avail > 0)
                    {
                        pfd[i].revents |= POLLIN;
                    }
                }
                if (pfd[i].events & POLLOUT)
                {
                    long room = pipe_room(h);

                    if (room < 0)
                    {
                        pfd[i].revents |= POLLERR;
                    } else if (room > 0)
                    {
                        pfd[i].revents |= POLLOUT;
                    }
                }
            } else
            {
                pfd[i].revents = (short)(pfd[i].events & (POLLIN | POLLOUT));
            }
            if (pfd[i].revents)
            {
                ready++;
            }
        }
        if (ready > 0)
        {
            return ready;
        }
        if (timeout == 0 || (timeout > 0 && GetTickCount64() - start >= (ULONGLONG)timeout))
        {
            return 0;
        }
        Sleep(n == 0 && timeout > 0 ? (DWORD)timeout : 2);
        if (n == 0)
        {
            return 0;
        }
    }
}

/* ---- Directories -------------------------------------------------------- */

struct rs_win_dir {
    HANDLE               find;
    char                *path;
    int                  fd;     /* the descriptor fdopendir() was given, or -1 */
    bool                 first;  /* `data` holds the first entry, not yet given */
    bool                 done;
    WIN32_FIND_DATAW     data;
    struct rs_win_dirent entry;
};

static bool dir_start(rs_win_DIR *d)
{
    char    *pattern = rs_xasprintf("%s%s*", d->path,
                                    d->path[0] && d->path[strlen(d->path) - 1] == '/' ? "" : "/");
    wchar_t *w = native(pattern);

    free(pattern);
    if (!w)
    {
        return false;
    }
    d->find = FindFirstFileExW(w, FindExInfoBasic, &d->data, FindExSearchNameMatch, NULL,
                               FIND_FIRST_EX_LARGE_FETCH);
    free(w);
    if (d->find == INVALID_HANDLE_VALUE)
    {
        DWORD e = GetLastError();

        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_NO_MORE_FILES)
        {
            /* Empty: a volume's root has no "." of its own. */
            d->done = true;
            return true;
        }
        errno = errno_of(e);
        return false;
    }
    d->first = true;
    d->done = false;
    return true;
}

rs_win_DIR *rs_win_opendir(const char *path)
{
    rs_win_DIR        *d;
    struct rs_win_stat st;

    if (rs_win_stat(path, &st) != 0)
    {
        return NULL;
    }
    if (!S_ISDIR(st.st_mode))
    {
        errno = ENOTDIR;
        return NULL;
    }
    d = rs_xcalloc(1, sizeof(*d));
    d->path = absolute(path);
    d->fd = -1;
    d->find = INVALID_HANDLE_VALUE;
    if (!dir_start(d))
    {
        free(d->path);
        free(d);
        return NULL;
    }
    return d;
}

rs_win_DIR *rs_win_fdopendir(int fd)
{
    char       *p = NULL;
    rs_win_DIR *d;

    if (fd >= 0 && fd < MAX_FDS)
    {
        AcquireSRWLockShared(&fds_lock);
        p = fds[fd].path ? rs_xstrdup(fds[fd].path) : NULL;
        ReleaseSRWLockShared(&fds_lock);
    }
    if (!p)
    {
        errno = EBADF;
        return NULL;
    }
    d = rs_win_opendir(p);
    free(p);
    if (d)
    {
        d->fd = fd;
    }
    return d;
}

struct rs_win_dirent *rs_win_readdir(rs_win_DIR *d)
{
    char *name;

    if (d->done)
    {
        return NULL;
    }
    if (!d->first)
    {
        if (!FindNextFileW(d->find, &d->data))
        {
            d->done = true;
            return NULL;
        }
    }
    d->first = false;
    name = narrow(d->data.cFileName);
    memset(&d->entry, 0, sizeof(d->entry));
    (void)snprintf(d->entry.d_name, sizeof(d->entry.d_name), "%s", name);
    free(name);
    if ((d->data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        symlink_tag(d->data.dwReserved0))
    {
        d->entry.d_type = DT_LNK;
    } else if (d->data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
    {
        d->entry.d_type = DT_DIR;
    } else
    {
        d->entry.d_type = DT_REG;
    }
    return &d->entry;
}

int rs_win_closedir(rs_win_DIR *d)
{
    if (!d)
    {
        errno = EBADF;
        return -1;
    }
    if (d->find != INVALID_HANDLE_VALUE)
    {
        FindClose(d->find);
    }
    if (d->fd >= 0)
    {
        (void)rs_win_close(d->fd);
    }
    free(d->path);
    free(d);
    return 0;
}

void rs_win_rewinddir(rs_win_DIR *d)
{
    if (d->find != INVALID_HANDLE_VALUE)
    {
        FindClose(d->find);
        d->find = INVALID_HANDLE_VALUE;
    }
    (void)dir_start(d);
}

int rs_win_dirfd(rs_win_DIR *d)
{
    if (d->fd < 0)
    {
        d->fd = rs_win_open(d->path, O_RDONLY | O_DIRECTORY);
    }
    return d->fd;
}

#endif /* _WIN32 */
