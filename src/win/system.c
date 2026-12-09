/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * The rest of POSIX on Windows (compat.h): programs started and waited for,
 * the user, signals, and what the system is.
 */
#include "compat.h"

#ifdef _WIN32

/* Windows' headers, windows.h first: the others need what it declares. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <shellapi.h>

#include "../mounts.h"
#include "../util.h"
#include "include/arpa/inet.h"
#include "include/grp.h"
#include "include/pwd.h"

/* compat.c's, shared. */
static int errno_now(void)
{
    switch (GetLastError())
    {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        return ENOENT;
    case ERROR_ACCESS_DENIED:
        return EACCES;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return ENOMEM;
    case ERROR_BAD_EXE_FORMAT:
        return ENOEXEC;
    default:
        return EIO;
    }
}

static wchar_t *to_wide(const char *s)
{
    int      n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    wchar_t *w;

    if (n <= 0)
    {
        return NULL;
    }
    w = rs_xreallocarray(NULL, (size_t)n, sizeof(*w));
    (void)MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static char *to_utf8(const wchar_t *w)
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

/* ---- Children ----------------------------------------------------------- */

/* Each child started, by the id waitpid() is given: its handle, and how it
 * was ended if kill() ended it. A thread run in place of a fork is one too. */
#define MAX_CHILDREN 256
struct child {
    pid_t  pid;
    HANDLE h;
    bool   thread;
    int    killed; /* the signal kill() sent, or 0 */
};
static struct child children[MAX_CHILDREN];
static SRWLOCK      children_lock = SRWLOCK_INIT;
static LONG         thread_ids = 0x70000000;

static bool add_child(pid_t pid, HANDLE h, bool thread)
{
    size_t i;
    bool   ok = false;

    AcquireSRWLockExclusive(&children_lock);
    for (i = 0; i < MAX_CHILDREN && !ok; i++)
    {
        if (!children[i].h)
        {
            children[i].pid = pid;
            children[i].h = h;
            children[i].thread = thread;
            children[i].killed = 0;
            ok = true;
        }
    }
    ReleaseSRWLockExclusive(&children_lock);
    return ok;
}

static struct child *find_child(pid_t pid)
{
    size_t i;

    for (i = 0; i < MAX_CHILDREN; i++)
    {
        if (children[i].h && children[i].pid == pid)
        {
            return &children[i];
        }
    }
    return NULL;
}

/* One argument as CommandLineToArgvW and the runtime read it back:
 * quoted where it has a space, a tab or a quote, with the backslashes
 * before a quote doubled. */
static void quote_arg(struct rs_buf *b, const char *a)
{
    size_t i;
    bool   plain = *a != '\0' && strpbrk(a, " \t\n\v\"") == NULL;

    if (plain)
    {
        rs_buf_addstr(b, a);
        return;
    }
    rs_buf_addc(b, '"');
    for (i = 0; a[i]; i++)
    {
        size_t slashes = 0;

        while (a[i] == '\\')
        {
            slashes++;
            i++;
        }
        if (a[i] == '\0')
        {
            while (slashes--)
            {
                rs_buf_addstr(b, "\\\\");
            }
            break;
        }
        if (a[i] == '"')
        {
            while (slashes--)
            {
                rs_buf_addstr(b, "\\\\");
            }
            rs_buf_addstr(b, "\\\"");
        } else
        {
            while (slashes--)
            {
                rs_buf_addc(b, '\\');
            }
            rs_buf_addc(b, a[i]);
        }
    }
    rs_buf_addc(b, '"');
}

/* What a Windows program needs of an environment besides what restate
 * gives it, which is written for POSIX: without SystemRoot, a program that
 * opens a socket fails. */
static const char *const kept_env[] = { "SystemRoot", "windir", "SystemDrive", "TEMP", "TMP",
                                        "ProgramData", "ProgramFiles", "COMPUTERNAME",
                                        "LOCALAPPDATA", "APPDATA", "USERPROFILE" };

static wchar_t *environment(char *const envp[])
{
    struct rs_buf b;
    size_t        i;
    char          sys[MAX_PATH] = "";
    wchar_t      *w;
    size_t        n;

    rs_buf_init(&b);
    (void)GetSystemDirectoryA(sys, sizeof(sys));
    for (i = 0; envp && envp[i]; i++)
    {
        /* POSIX's PATH means nothing here: the system's own, in its place. */
        if (strncmp(envp[i], "PATH=", 5) == 0)
        {
            continue;
        }
        rs_buf_addstr(&b, envp[i]);
        rs_buf_addc(&b, '\0');
    }
    rs_buf_addf(&b, "PATH=%s;%s\\..", sys, sys);
    rs_buf_addc(&b, '\0');
    for (i = 0; i < sizeof(kept_env) / sizeof(kept_env[0]); i++)
    {
        const char *v = getenv(kept_env[i]); /* Flawfinder: ignore */
        size_t      k;
        bool        given = false;

        for (k = 0; envp && envp[k] && !given; k++)
        {
            size_t len = strlen(kept_env[i]);

            given = _strnicmp(envp[k], kept_env[i], len) == 0 && envp[k][len] == '=';
        }
        if (v && !given)
        {
            rs_buf_addf(&b, "%s=%s", kept_env[i], v);
            rs_buf_addc(&b, '\0');
        }
    }
    rs_buf_addc(&b, '\0');
    /* Each string with its NUL, and the NUL that ends them. */
    n = (size_t)MultiByteToWideChar(CP_UTF8, 0, b.data, (int)b.len, NULL, 0);
    w = rs_xreallocarray(NULL, n + 1, sizeof(*w));
    (void)MultiByteToWideChar(CP_UTF8, 0, b.data, (int)b.len, w, (int)n);
    w[n] = L'\0';
    rs_buf_free(&b);
    return w;
}

int posix_spawn_file_actions_init(posix_spawn_file_actions_t *a)
{
    memset(a, 0, sizeof(*a));
    return 0;
}

int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *a)
{
    (void)a;
    return 0;
}

int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *a, int fd, int to)
{
    if (a->n >= 8)
    {
        return ENOMEM;
    }
    a->fd[a->n] = fd;
    a->to[a->n] = to;
    a->path[a->n][0] = '\0';
    a->n++;
    return 0;
}

int posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *a, int to, const char *path,
                                     int oflag, unsigned int mode)
{
    (void)mode;
    if (a->n >= 8 || strlen(path) >= sizeof(a->path[0]))
    {
        return ENOMEM;
    }
    a->fd[a->n] = -1;
    a->to[a->n] = to;
    (void)snprintf(a->path[a->n], sizeof(a->path[0]), "%s", path);
    a->oflag[a->n] = oflag;
    a->n++;
    return 0;
}

int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *a, int fd)
{
    (void)a;
    (void)fd;
    return 0;
}

int posix_spawnattr_init(posix_spawnattr_t *a)
{
    a->flags = 0;
    return 0;
}

int posix_spawnattr_destroy(posix_spawnattr_t *a)
{
    (void)a;
    return 0;
}

int posix_spawnattr_setflags(posix_spawnattr_t *a, short flags)
{
    a->flags = flags;
    return 0;
}

int posix_spawnattr_setsigdefault(posix_spawnattr_t *a, const sigset_t *s)
{
    (void)a;
    (void)s;
    return 0;
}

int posix_spawnattr_setsigmask(posix_spawnattr_t *a, const sigset_t *s)
{
    (void)a;
    (void)s;
    return 0;
}

int posix_spawnattr_setpgroup(posix_spawnattr_t *a, pid_t g)
{
    (void)a;
    (void)g;
    return 0;
}

/* A handle for descriptor 0, 1 or 2 of the child, made inheritable: the
 * parent's own descriptor's, the one an action names, or the parent's. */
static HANDLE std_handle(const posix_spawn_file_actions_t *a, int to, HANDLE *opened)
{
    int    i;
    HANDLE src = INVALID_HANDLE_VALUE;
    HANDLE dup = INVALID_HANDLE_VALUE;

    *opened = INVALID_HANDLE_VALUE;
    for (i = 0; a && i < a->n; i++)
    {
        if (a->to[i] != to)
        {
            continue;
        }
        if (a->fd[i] >= 0)
        {
            intptr_t h = _get_osfhandle(a->fd[i]);

            src = h == -1 || h == -2 ? INVALID_HANDLE_VALUE : (HANDLE)h;
        } else
        {
            bool                write = (a->oflag[i] & (O_WRONLY | O_RDWR)) != 0;
            SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };

            *opened = CreateFileW(L"NUL", write ? GENERIC_WRITE : GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
            return *opened;
        }
    }
    if (src == INVALID_HANDLE_VALUE)
    {
        intptr_t h = _get_osfhandle(to);

        src = h == -1 || h == -2 ? INVALID_HANDLE_VALUE : (HANDLE)h;
    }
    if (src == INVALID_HANDLE_VALUE ||
        !DuplicateHandle(GetCurrentProcess(), src, GetCurrentProcess(), &dup, 0, TRUE,
                         DUPLICATE_SAME_ACCESS))
    {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };

        *opened = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
        return *opened;
    }
    *opened = dup;
    return dup;
}

int posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                const posix_spawnattr_t *attr, char *const argv[], char *const envp[])
{
    struct rs_buf                cmd;
    STARTUPINFOEXW               si;
    PROCESS_INFORMATION          pi;
    HANDLE                       h[3];
    HANDLE                       opened[3];
    SIZE_T                       size = 0;
    LPPROC_THREAD_ATTRIBUTE_LIST list = NULL;
    HANDLE                       unique[3 + RS_WIN_CHILD_FDS]; /* the list points at it */
    intptr_t                     extra[RS_WIN_CHILD_FDS];
    size_t                       nextra;
    wchar_t                     *wcmd;
    wchar_t                     *wexe;
    wchar_t                     *wenv;
    char                        *exe = rs_win_to_display(path);
    size_t                       i;
    BOOL                         ok;
    int                          e = 0;
    DWORD                        flags = CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;

    rs_buf_init(&cmd);
    for (i = 0; argv[i]; i++)
    {
        if (i > 0)
        {
            rs_buf_addc(&cmd, ' ');
        }
        if (i > 0 && argv[i][0] == '/')
        {
            /* A path, given a Windows program as Windows writes it. */
            char *d = rs_win_to_display(argv[i]);

            quote_arg(&cmd, d);
            free(d);
        } else
        {
            quote_arg(&cmd, i == 0 ? exe : argv[i]);
        }
    }
    wcmd = to_wide(cmd.data ? cmd.data : "");
    wexe = to_wide(exe);
    wenv = environment(envp);
    rs_buf_free(&cmd);
    free(exe);
    for (i = 0; i < 3; i++)
    {
        h[i] = std_handle(actions, (int)i, &opened[i]);
    }
    /* And the descriptors rs_win_child_fd named, by their own handles,
     * whose numbers the program was told: inheritable until it starts. */
    nextra = rs_win_take_child_fds(extra, RS_WIN_CHILD_FDS);
    for (i = 0; i < nextra; i++)
    {
        (void)SetHandleInformation((HANDLE)extra[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    }
    memset(&si, 0, sizeof(si));
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = h[0];
    si.StartupInfo.hStdOutput = h[1];
    si.StartupInfo.hStdError = h[2];
    /* Only those inherited, whatever else is inheritable. */
    (void)InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    list = rs_xmalloc(size);
    if (InitializeProcThreadAttributeList(list, 1, 0, &size))
    {
        size_t nunique = 0;
        size_t k;

        for (i = 0; i < 3; i++)
        {
            bool seen = h[i] == INVALID_HANDLE_VALUE;

            for (k = 0; k < nunique && !seen; k++)
            {
                seen = unique[k] == h[i];
            }
            if (!seen)
            {
                unique[nunique++] = h[i];
            }
        }
        for (i = 0; i < nextra; i++)
        {
            unique[nunique++] = (HANDLE)extra[i];
        }
        if (nunique > 0 &&
            UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unique,
                                      nunique * sizeof(HANDLE), NULL, NULL))
        {
            si.lpAttributeList = list;
        } else
        {
            DeleteProcThreadAttributeList(list);
        }
    }
    if (!si.lpAttributeList)
    {
        /* No list to give it: every inheritable handle, as before Vista. */
        flags &= ~(DWORD)EXTENDED_STARTUPINFO_PRESENT;
        si.StartupInfo.cb = sizeof(si.StartupInfo);
    }
    if (attr && (attr->flags & POSIX_SPAWN_SETPGROUP))
    {
        flags |= CREATE_NEW_PROCESS_GROUP;
    }
    ok = wcmd && wexe && wenv &&
         CreateProcessW(wexe, wcmd, NULL, NULL, TRUE, flags, wenv, NULL, &si.StartupInfo, &pi);
    if (!ok)
    {
        e = errno_now();
    }
    for (i = 0; i < nextra; i++)
    {
        (void)SetHandleInformation((HANDLE)extra[i], HANDLE_FLAG_INHERIT, 0);
    }
    if (si.lpAttributeList)
    {
        DeleteProcThreadAttributeList(list);
    }
    free(list);
    for (i = 0; i < 3; i++)
    {
        if (opened[i] != INVALID_HANDLE_VALUE)
        {
            CloseHandle(opened[i]);
        }
    }
    free(wcmd);
    free(wexe);
    free(wenv);
    if (!ok)
    {
        return e;
    }
    CloseHandle(pi.hThread);
    if (!add_child((pid_t)pi.dwProcessId, pi.hProcess, false))
    {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hProcess);
        return EAGAIN;
    }
    *pid = (pid_t)pi.dwProcessId;
    return 0;
}

struct thread_start {
    void (*fn)(void *);
    void *arg;
};

static unsigned __stdcall thread_main(void *p)
{
    struct thread_start t = *(struct thread_start *)p;

    free(p);
    t.fn(t.arg);
    return 0;
}

pid_t rs_win_thread(void (*fn)(void *), void *arg)
{
    struct thread_start *t = rs_xmalloc(sizeof(*t));
    uintptr_t            h;
    pid_t                id = (pid_t)InterlockedIncrement(&thread_ids);

    t->fn = fn;
    t->arg = arg;
    h = _beginthreadex(NULL, 0, thread_main, t, 0, NULL);
    if (h == 0)
    {
        free(t);
        return -1;
    }
    if (!add_child(id, (HANDLE)h, true))
    {
        /* Left to run, and to end, unwaited for. */
        CloseHandle((HANDLE)h);
        return -1;
    }
    return id;
}

pid_t rs_win_waitpid(pid_t pid, int *status, int options)
{
    struct child *c = NULL;
    HANDLE        h;
    DWORD         code = 0;
    int           killed;
    bool          thread;
    DWORD         r;

    AcquireSRWLockShared(&children_lock);
    if (pid == -1)
    {
        size_t i;

        for (i = 0; i < MAX_CHILDREN && !c; i++)
        {
            if (children[i].h && WaitForSingleObject(children[i].h, 0) == WAIT_OBJECT_0)
            {
                c = &children[i];
            }
        }
        if (!c)
        {
            for (i = 0; i < MAX_CHILDREN && !c; i++)
            {
                c = children[i].h ? &children[i] : NULL;
            }
        }
    } else
    {
        c = find_child(pid);
    }
    h = c ? c->h : NULL;
    pid = c ? c->pid : pid;
    ReleaseSRWLockShared(&children_lock);
    if (!h)
    {
        errno = ECHILD;
        return -1;
    }
    r = WaitForSingleObject(h, (options & WNOHANG) ? 0 : INFINITE);
    if (r == WAIT_TIMEOUT)
    {
        return 0;
    }
    if (r != WAIT_OBJECT_0)
    {
        errno = EINVAL;
        return -1;
    }
    AcquireSRWLockExclusive(&children_lock);
    c = find_child(pid);
    killed = c ? c->killed : 0;
    thread = c ? c->thread : false;
    if (c)
    {
        c->h = NULL;
    }
    ReleaseSRWLockExclusive(&children_lock);
    if (thread)
    {
        (void)GetExitCodeThread(h, &code);
    } else
    {
        (void)GetExitCodeProcess(h, &code);
    }
    CloseHandle(h);
    if (status)
    {
        *status = killed ? (0x10000 | (killed & 0x7f)) : (int)(code & 0xff);
    }
    return pid;
}

int rs_win_kill(pid_t pid, int sig)
{
    struct child *c;
    int           r = 0;

    AcquireSRWLockExclusive(&children_lock);
    c = find_child(pid);
    if (!c)
    {
        r = -1;
        errno = ESRCH;
    } else if (sig != 0 && !c->thread)
    {
        /* SIGTERM and the rest alike: Windows has no asking a console
         * program to stop that it does not share a console for. */
        if (TerminateProcess(c->h, 128U + (unsigned)sig))
        {
            c->killed = sig;
        } else if (WaitForSingleObject(c->h, 0) != WAIT_OBJECT_0)
        {
            r = -1;
            errno = EPERM;
        }
    }
    ReleaseSRWLockExclusive(&children_lock);
    return r;
}

/* ---- The user ------------------------------------------------------------ */

uid_t rs_win_geteuid(void)
{
    static int elevated = -1;

    if (elevated < 0)
    {
        HANDLE          token;
        TOKEN_ELEVATION e;
        DWORD           n = 0;

        elevated = 0;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        {
            if (GetTokenInformation(token, TokenElevation, &e, sizeof(e), &n))
            {
                elevated = e.TokenIsElevated ? 1 : 0;
            }
            CloseHandle(token);
        }
    }
    /* An administrator's elevated process is "root"; anyone else, a user. */
    return elevated ? 0 : 1000;
}

static char *home_of(void)
{
    const char *h = getenv("USERPROFILE"); /* Flawfinder: ignore */
    char       *r;

    if (!h || !*h)
    {
        return rs_xstrdup("/C:/Windows/Temp");
    }
    r = rs_win_from_native(h);
    return r;
}

struct passwd *rs_win_getpwuid(uid_t uid)
{
    static struct passwd pw;
    static char          name[] = "Administrators";
    static char          shell[] = "cmd.exe";
    static char         *home = NULL;

    /* Every file is uid 0's here (compat.h); no other uid is anyone. */
    if (uid != 0)
    {
        return NULL;
    }
    if (!home)
    {
        home = home_of();
    }
    pw.pw_name = name;
    pw.pw_dir = home;
    pw.pw_shell = shell;
    pw.pw_uid = uid;
    pw.pw_gid = 0;
    return &pw;
}

struct passwd *rs_win_getpwnam(const char *name)
{
    (void)name;
    return NULL;
}

struct group *rs_win_getgrgid(gid_t gid)
{
    static struct group gr;
    static char         name[] = "Administrators";
    static char        *none[] = { NULL };

    if (gid != 0)
    {
        return NULL;
    }
    gr.gr_name = name;
    gr.gr_gid = gid;
    gr.gr_mem = none;
    return &gr;
}

struct group *rs_win_getgrnam(const char *name)
{
    (void)name;
    return NULL;
}

bool rs_win_privileges(void)
{
    static const wchar_t *const names[] = { L"SeBackupPrivilege", L"SeRestorePrivilege",
                                            L"SeSecurityPrivilege", L"SeTakeOwnershipPrivilege",
                                            L"SeCreateSymbolicLinkPrivilege",
                                            L"SeManageVolumePrivilege" };
    HANDLE                      token;
    size_t                      i;
    bool                        any = false;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
    {
        return false;
    }
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        TOKEN_PRIVILEGES tp;

        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (LookupPrivilegeValueW(NULL, names[i], &tp.Privileges[0].Luid) &&
            AdjustTokenPrivileges(token, FALSE, &tp, 0, NULL, NULL) &&
            GetLastError() == ERROR_SUCCESS)
        {
            any = true;
        }
    }
    CloseHandle(token);
    return any;
}

/* ---- Signals ------------------------------------------------------------ */

static void (*handlers[32])(int);

static BOOL WINAPI on_console(DWORD what)
{
    int sig = what == CTRL_C_EVENT ? SIGINT : SIGTERM;
    void (*h)(int) = handlers[sig];

    if (h == SIG_IGN)
    {
        return TRUE;
    }
    if (!h || h == SIG_DFL)
    {
        return FALSE;
    }
    h(sig);
    /* Windows ends a process whose handler returns for a close, a log off
     * or a shut down; it is given what restate's handler did first. */
    return TRUE;
}

int rs_win_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
{
    if (sig <= 0 || sig >= 32)
    {
        errno = EINVAL;
        return -1;
    }
    if (old)
    {
        memset(old, 0, sizeof(*old));
        old->sa_handler = handlers[sig] ? handlers[sig] : SIG_DFL;
    }
    if (act)
    {
        static bool installed = false;

        handlers[sig] = act->sa_handler;
        if ((sig == SIGINT || sig == SIGTERM || sig == SIGHUP) && !installed)
        {
            (void)SetConsoleCtrlHandler(on_console, TRUE);
            installed = true;
        }
    }
    return 0;
}

int rs_win_sigprocmask(int how, const sigset_t *set, sigset_t *old)
{
    (void)how;
    (void)set;
    if (old)
    {
        *old = 0;
    }
    return 0;
}

int rs_win_setenv(const char *name, const char *value, int overwrite)
{
    if (!overwrite && getenv(name)) /* Flawfinder: ignore */
    {
        return 0;
    }
    return _putenv_s(name, value) == 0 ? 0 : -1;
}

int rs_win_unsetenv(const char *name)
{
    /* An empty value removes it, on Windows. */
    return _putenv_s(name, "") == 0 ? 0 : -1;
}

void rs_win_syslog(int pri, const char *fmt, ...)
{
    (void)pri;
    (void)fmt;
}

/* ---- The system ----------------------------------------------------------- */

typedef LONG(WINAPI *rtl_get_version)(OSVERSIONINFOW *);

int rs_win_uname(struct utsname *u)
{
    OSVERSIONINFOW  v;
    HMODULE         nt = GetModuleHandleW(L"ntdll.dll");
    rtl_get_version get = NULL;
    USHORT          process = 0;
    USHORT          machine = 0;
    char            host[256];
    DWORD           n = sizeof(host);

    memset(u, 0, sizeof(*u));
    (void)snprintf(u->sysname, sizeof(u->sysname), "Windows");
    if (GetComputerNameExA(ComputerNameDnsHostname, host, &n))
    {
        (void)snprintf(u->nodename, sizeof(u->nodename), "%s", host);
    }
    memset(&v, 0, sizeof(v));
    v.dwOSVersionInfoSize = sizeof(v);
    if (nt)
    {
        FARPROC p = GetProcAddress(nt, "RtlGetVersion");

        memcpy(&get, &p, sizeof(get));
    }
    if (get && get(&v) == 0)
    {
        (void)snprintf(u->release, sizeof(u->release), "%lu.%lu.%lu",
                       (unsigned long)v.dwMajorVersion, (unsigned long)v.dwMinorVersion,
                       (unsigned long)v.dwBuildNumber);
        (void)snprintf(u->version, sizeof(u->version), "%lu", (unsigned long)v.dwBuildNumber);
    }
    /* The machine's own processor, not this program's: an x64 build runs
     * on Arm under emulation. Named as Linux names them, as arch.c reads. */
    if (IsWow64Process2(GetCurrentProcess(), &process, &machine))
    {
        switch (machine)
        {
        case IMAGE_FILE_MACHINE_ARM64:
            (void)snprintf(u->machine, sizeof(u->machine), "aarch64");
            break;
        case IMAGE_FILE_MACHINE_AMD64:
            (void)snprintf(u->machine, sizeof(u->machine), "x86_64");
            break;
        case IMAGE_FILE_MACHINE_I386:
            (void)snprintf(u->machine, sizeof(u->machine), "i686");
            break;
        default:
            (void)snprintf(u->machine, sizeof(u->machine), "unknown");
            break;
        }
    }
    return 0;
}

static wchar_t *volume_root(const char *path)
{
    char    *d = rs_win_to_display(path);
    wchar_t *w = to_wide(d);
    wchar_t  root[MAX_PATH + 1];

    free(d);
    if (!w)
    {
        return NULL;
    }
    if (!GetVolumePathNameW(w, root, MAX_PATH + 1))
    {
        free(w);
        return NULL;
    }
    free(w);
    w = rs_xreallocarray(NULL, wcslen(root) + 1, sizeof(wchar_t));
    memcpy(w, root, (wcslen(root) + 1) * sizeof(wchar_t));
    return w;
}

int rs_win_statvfs(const char *path, struct statvfs *s)
{
    wchar_t       *root = volume_root(path);
    ULARGE_INTEGER avail;
    ULARGE_INTEGER total;
    ULARGE_INTEGER free_;
    DWORD          serial = 0;
    DWORD          maxlen = 255;
    DWORD          fsflags = 0;

    if (!root)
    {
        errno = ENOENT;
        return -1;
    }
    if (!GetDiskFreeSpaceExW(root, &avail, &total, &free_))
    {
        free(root);
        errno = errno_now();
        return -1;
    }
    (void)GetVolumeInformationW(root, NULL, 0, &serial, &maxlen, &fsflags, NULL, 0);
    free(root);
    memset(s, 0, sizeof(*s));
    s->f_bsize = 4096;
    s->f_frsize = 4096;
    s->f_blocks = total.QuadPart / 4096;
    s->f_bfree = free_.QuadPart / 4096;
    s->f_bavail = avail.QuadPart / 4096;
    s->f_files = 0xffffffffULL;
    s->f_ffree = 0xffffffffULL;
    s->f_favail = 0xffffffffULL;
    s->f_fsid = serial;
    s->f_flag = (fsflags & FILE_READ_ONLY_VOLUME) ? ST_RDONLY : 0;
    s->f_namemax = maxlen;
    return 0;
}

int rs_win_fstatvfs(int fd, struct statvfs *s)
{
    intptr_t h = _get_osfhandle(fd);
    wchar_t  buf[32768];
    char    *u;
    char    *p;
    int      r;

    if (h == -1 || h == -2 ||
        GetFinalPathNameByHandleW((HANDLE)h, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])),
                                  VOLUME_NAME_DOS) == 0)
    {
        errno = EBADF;
        return -1;
    }
    u = to_utf8(buf);
    p = rs_win_from_native(u);
    free(u);
    r = rs_win_statvfs(p, s);
    free(p);
    return r;
}

int rs_win_gethostname(char *name, size_t len)
{
    DWORD n = (DWORD)(len > 0xffff ? 0xffff : len);

    if (!GetComputerNameExA(ComputerNameDnsHostname, name, &n))
    {
        errno = errno_now();
        return -1;
    }
    return 0;
}

long rs_win_sysconf(int name)
{
    switch (name)
    {
    case _SC_OPEN_MAX:
        return 8192;
    case _SC_NPROCESSORS_ONLN:
        return (long)GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    case _SC_PAGESIZE:
    {
        SYSTEM_INFO si;

        GetSystemInfo(&si);
        return (long)si.dwPageSize;
    }
    default:
        errno = EINVAL;
        return -1;
    }
}

struct tm *rs_win_gmtime_r(const time_t *t, struct tm *out)
{
    return gmtime_s(out, t) == 0 ? out : NULL;
}

struct tm *rs_win_localtime_r(const time_t *t, struct tm *out)
{
    return localtime_s(out, t) == 0 ? out : NULL;
}

time_t rs_win_timegm(struct tm *tm)
{
    return _mkgmtime(tm);
}

/* ---- Addresses ---------------------------------------------------------- */

static int ipv4(const char *s, unsigned char out[4])
{
    int i;

    for (i = 0; i < 4; i++)
    {
        unsigned long v = 0;
        int           digits = 0;

        while (*s >= '0' && *s <= '9' && digits < 4)
        {
            v = v * 10 + (unsigned long)(*s - '0');
            s++;
            digits++;
        }
        if (digits == 0 || digits > 3 || v > 255 || (digits > 1 && s[-digits] == '0'))
        {
            return 0;
        }
        out[i] = (unsigned char)v;
        if (i < 3 && *s++ != '.')
        {
            return 0;
        }
    }
    return *s == '\0';
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

static int ipv6(const char *s, unsigned char out[16])
{
    unsigned char b[16];
    int           n = 0;
    int           gap = -1;

    memset(b, 0, sizeof(b));
    if (s[0] == ':' && s[1] == ':')
    {
        gap = 0;
        s += 2;
        if (*s == '\0')
        {
            memcpy(out, b, 16);
            return 1;
        }
    }
    while (*s)
    {
        const char *start = s;
        unsigned    v = 0;
        int         digits = 0;

        while (hexval(*s) >= 0 && digits < 5)
        {
            v = v * 16 + (unsigned)hexval(*s);
            s++;
            digits++;
        }
        if (*s == '.' && n <= 12)
        {
            if (!ipv4(start, b + n))
            {
                return 0;
            }
            n += 4;
            break;
        }
        if (digits == 0 || digits > 4 || n > 14)
        {
            return 0;
        }
        b[n++] = (unsigned char)(v >> 8);
        b[n++] = (unsigned char)v;
        if (*s == ':')
        {
            s++;
            if (*s == ':')
            {
                if (gap >= 0)
                {
                    return 0;
                }
                gap = n;
                s++;
            } else if (*s == '\0')
            {
                return 0;
            }
        } else if (*s != '\0')
        {
            return 0;
        }
    }
    if (gap >= 0)
    {
        int move = n - gap;

        if (n == 16)
        {
            return 0;
        }
        memmove(b + 16 - move, b + gap, (size_t)move);
        memset(b + gap, 0, (size_t)(16 - n));
    } else if (n != 16)
    {
        return 0;
    }
    memcpy(out, b, 16);
    return 1;
}

int rs_win_inet_pton(int af, const char *src, void *dst)
{
    if (af == AF_INET)
    {
        return ipv4(src, dst);
    }
    if (af == AF_INET6)
    {
        return ipv6(src, dst);
    }
    errno = EAFNOSUPPORT;
    return -1;
}

/* ---- Arguments ---------------------------------------------------------- */

/* Whether an argument is a Windows path, to be made restate's: a drive's
 * (C:\x, C:/x, C:), a share's (\\srv\x), or one relative with a backslash
 * (.\x, ..\x). An option's value after its '=' is looked at the same way. */
static bool native_path(const char *a)
{
    return (((a[0] >= 'A' && a[0] <= 'Z') || (a[0] >= 'a' && a[0] <= 'z')) && a[1] == ':' &&
            (a[2] == '\0' || a[2] == '\\' || a[2] == '/')) ||
           (a[0] == '\\' && a[1] == '\\') ||
           (a[0] == '.' && a[1] == '\\') || (a[0] == '.' && a[1] == '.' && a[2] == '\\');
}

static char *restate_form(const char *a)
{
    const char *eq;

    if (native_path(a))
    {
        if (a[0] == '.')
        {
            struct rs_buf b;
            size_t        i;

            rs_buf_init(&b);
            for (i = 0; a[i]; i++)
            {
                rs_buf_addc(&b, a[i] == '\\' ? '/' : a[i]);
            }
            return rs_buf_detach(&b);
        }
        return rs_win_from_native(a);
    }
    eq = a[0] == '-' && a[1] == '-' ? strchr(a, '=') : NULL;
    if (eq && native_path(eq + 1))
    {
        char *v = restate_form(eq + 1);
        char *r = rs_xasprintf("%.*s=%s", (int)(eq + 1 - a - 1), a, v);

        free(v);
        return r;
    }
    return rs_xstrdup(a);
}

/* Where restate makes its temporary files, as TMPDIR, in restate's form:
 * Windows' own place for them where TMPDIR does not say, and a TMPDIR given
 * as Windows writes it ("D:\a\_temp") made "/D:/a/_temp". */
/* Windows' place for temporary files, as a wide path: GetTempPath2W where
 * Windows has it (SYSTEM's is then C:\Windows\SystemTemp, which only it can
 * write), GetTempPathW where not. */
static bool temp_path(wchar_t *tmp)
{
    typedef DWORD(WINAPI * temp_fn)(DWORD, LPWSTR);
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    temp_fn two = k ? (temp_fn)(void (*)(void))GetProcAddress(k, "GetTempPath2W") : NULL;
    DWORD   len = two ? two(MAX_PATH + 1, tmp) : GetTempPathW(MAX_PATH + 1, tmp);

    return len > 0 && len <= MAX_PATH;
}

const char *rs_win_temp_root(void)
{
    static char *root;

    if (!root)
    {
        wchar_t tmp[MAX_PATH + 1];
        size_t  n;

        if (temp_path(tmp))
        {
            char *u = to_utf8(tmp);

            root = rs_win_from_native(u);
            free(u);
        } else
        {
            root = rs_xstrdup("/Windows/Temp");
        }
        n = strlen(root);
        while (n > 1 && root[n - 1] == '/')
        {
            root[--n] = '\0';
        }
    }
    return root;
}

void rs_win_tmpdir(void)
{
    const char *given = getenv("TMPDIR"); /* Flawfinder: ignore */

    if (given && *given == '/')
    {
        return;
    }
    if (given && *given)
    {
        char *r = rs_win_from_native(given);

        (void)_putenv_s("TMPDIR", r);
        free(r);
        return;
    }
    (void)_putenv_s("TMPDIR", rs_win_temp_root());
}

void rs_win_args(int *argc, char ***argv)
{
    int       n = 0;
    wchar_t **w = CommandLineToArgvW(GetCommandLineW(), &n);
    char    **out;
    int       i;

    if (!w)
    {
        return;
    }
    out = rs_xcalloc((size_t)n + 1, sizeof(*out));
    for (i = 0; i < n; i++)
    {
        char *u = to_utf8(w[i]);

        out[i] = i == 0 ? u : restate_form(u);
        if (i > 0)
        {
            free(u);
        }
    }
    LocalFree(w);
    *argc = n;
    *argv = out;
    rs_win_tmpdir();
    /* Binary, as a descriptor is everywhere else, and UTF-8 on the console. */
    (void)_setmode(0, _O_BINARY);
    (void)_setmode(1, _O_BINARY);
    (void)_setmode(2, _O_BINARY);
    (void)SetConsoleOutputCP(CP_UTF8);
}

/* ---- Drives ------------------------------------------------------------ */

void rs_win_drives(bool all, struct rs_mount **out, size_t *n)
{
    DWORD       letters = GetLogicalDrives();
    const char *sys = rs_win_system_drive();
    int         i;

    for (i = 0; i < 26; i++)
    {
        wchar_t root[4] = { (wchar_t)(L'A' + i), L':', L'\\', L'\0' };
        wchar_t fs[MAX_PATH + 1] = L"";
        wchar_t vol[MAX_PATH + 1] = L"";
        UINT    type;
        char   *name;
        char   *lower;
        size_t  k;

        if (!(letters & (1UL << i)))
        {
            continue;
        }
        type = GetDriveTypeW(root);
        if (type == DRIVE_NO_ROOT_DIR || type == DRIVE_UNKNOWN)
        {
            continue;
        }
        if (type == DRIVE_REMOTE)
        {
            name = rs_xstrdup("cifs");
        } else
        {
            /* An empty card reader or optical drive says nothing: left out. */
            if (!GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fs, MAX_PATH + 1))
            {
                continue;
            }
            name = to_utf8(fs);
        }
        if (!all && type != DRIVE_REMOTE)
        {
            free(name);
            continue;
        }
        lower = name;
        for (k = 0; lower[k]; k++)
        {
            lower[k] = (char)tolower((unsigned char)lower[k]);
        }
        *out = rs_xreallocarray(*out, *n + 1, sizeof(**out));
        (*out)[*n].path = (char)('A' + i) == sys[1] ? rs_xstrdup("/")
                                                    : rs_xasprintf("/%c:", 'A' + i);
        (*out)[*n].type = lower;
        (*out)[*n].source = GetVolumeNameForVolumeMountPointW(root, vol, MAX_PATH + 1)
                                ? to_utf8(vol)
                                : rs_xasprintf("%c:", 'A' + i);
        (*out)[*n].part = false;
        (*n)++;
    }
}

#endif /* _WIN32 */
