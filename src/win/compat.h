/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * The POSIX restate is written to, on Windows: included before everything
 * else in every file of a Windows build (-include src/win/compat.h), with
 * src/win/include for the headers Windows does not have.
 *
 * Paths stay as restate writes them everywhere else, with '/': the system
 * drive is "/" itself -- C:\Users\me is "/Users/me", as a Unix system's
 * root is "/" -- another drive's is "/D:/x", a share's "//server/share/x",
 * and restate's own places keep their POSIX names -- /etc/restate is
 * %ProgramData%\restate, /dev/null is NUL; TMPDIR is set to Windows' own
 * temporary directory -- so the code that builds and compares them is the
 * same code. Only here are they made Windows' own: UTF-16, backslashes, and
 * the \\?\ prefix that lifts MAX_PATH. main() turns the arguments it is
 * given ("C:\Users\me", "C:/x") into that form first (rs_win_args).
 *
 * A descriptor is the C runtime's, over a handle opened with
 * FILE_FLAG_BACKUP_SEMANTICS, which with the backup privilege an
 * administrator has reads past every file's ACL, as backup software does.
 * A directory opened for openat() and the like is remembered by its path:
 * Windows has no calls relative to a directory handle that the runtime's
 * descriptors can use, so each is made from the path.
 *
 * What has no Windows meaning is made to say what is true of Windows:
 * every file is root's (uid 0) and no one else may write it -- a Windows
 * file's owner and ACL are recorded from its security descriptor instead --
 * geteuid() is 0 in an elevated process, signals are Ctrl-C and Ctrl-Break,
 * and syslog() writes nothing.
 */
#ifndef RESTATE_COMPAT_H
#define RESTATE_COMPAT_H

#ifdef _WIN32

/* Every header the runtime has that the code uses, before anything here
 * renames what they declare. */
/* rand_s(), which compat.c makes its temporary names with. */
#define _CRT_RAND_S

/* The runtime's io.h has a tell() and an eof() of its own, names restate
 * gives functions of its own: its are declared under others. */
#define tell rs_win_crt_tell
#define eof  rs_win_crt_eof
#include <io.h>
#undef tell
#undef eof

#include <ctype.h>
#include <direct.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <process.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* ---- Types ------------------------------------------------------------ */

typedef uint32_t rs_win_uid_t;
#define uid_t   rs_win_uid_t
#define gid_t   rs_win_uid_t
typedef uint64_t nlink_t;
typedef int64_t  blksize_t;
typedef int64_t  blkcnt_t;
typedef unsigned long nfds_t;
typedef unsigned long sigset_t;

/* The runtime's mode_t is 16 bits and its ino_t is too; restate's are wider. */
#define mode_t  unsigned int
#define ino_t   uint64_t
#define dev_t   uint64_t

/* ---- Files ------------------------------------------------------------ */

#ifndef O_CLOEXEC
#define O_CLOEXEC   0x100000
#endif
#define O_NOFOLLOW  0x200000
#define O_DIRECTORY 0x400000
#define O_NONBLOCK  0x800000
#define O_NOCTTY    0
#define O_NOATIME   0
#define O_SYNC      0

#define AT_FDCWD            (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR        0x200
#define AT_SYMLINK_FOLLOW   0x400
#define AT_NO_AUTOMOUNT     0
#define AT_EMPTY_PATH       0x1000

#define UTIME_NOW  ((1L << 30) - 1L)
#define UTIME_OMIT ((1L << 30) - 2L)

#undef S_IFMT
#undef S_IFBLK
#undef S_IFDIR
#undef S_IFREG
#undef S_IFCHR
#undef S_IFIFO
#define S_IFMT   0170000
#define S_IFSOCK 0140000
#define S_IFLNK  0120000
#define S_IFREG  0100000
#define S_IFBLK  0060000
#define S_IFDIR  0040000
#define S_IFCHR  0020000
#define S_IFIFO  0010000
#define S_ISUID  04000
#define S_ISGID  02000
#define S_ISVTX  01000
#undef S_ISDIR
#undef S_ISREG
#undef S_ISCHR
#undef S_ISFIFO
#undef S_ISBLK
#define S_ISDIR(m)  (((m) & S_IFMT) == S_IFDIR)
#define S_ISREG(m)  (((m) & S_IFMT) == S_IFREG)
#define S_ISLNK(m)  (((m) & S_IFMT) == S_IFLNK)
#define S_ISCHR(m)  (((m) & S_IFMT) == S_IFCHR)
#define S_ISBLK(m)  (((m) & S_IFMT) == S_IFBLK)
#define S_ISFIFO(m) (((m) & S_IFMT) == S_IFIFO)
#define S_ISSOCK(m) (((m) & S_IFMT) == S_IFSOCK)
#undef S_IRWXU
#undef S_IRUSR
#undef S_IWUSR
#undef S_IXUSR
#undef S_IRWXG
#undef S_IRGRP
#undef S_IWGRP
#undef S_IXGRP
#undef S_IRWXO
#undef S_IROTH
#undef S_IWOTH
#undef S_IXOTH
#define S_IRWXU 0700
#define S_IRUSR 0400
#define S_IWUSR 0200
#define S_IXUSR 0100
#define S_IRWXG 0070
#define S_IRGRP 0040
#define S_IWGRP 0020
#define S_IXGRP 0010
#define S_IRWXO 0007
#define S_IROTH 0004
#define S_IWOTH 0002
#define S_IXOTH 0001

/*
 * A file's stat, as restate reads one: a 64-bit file id (NTFS's) for its
 * inode and the volume's serial number for its device, times to 100 ns,
 * and what Windows says of it besides: its attributes (FILE_ATTRIBUTE_*)
 * and, for a reparse point, its tag.
 */
struct rs_win_stat {
    uint64_t        st_dev;
    uint64_t        st_ino;
    unsigned int    st_mode;
    uint64_t        st_nlink;
    uint32_t        st_uid;
    uint32_t        st_gid;
    uint64_t        st_rdev;
    int64_t         st_size;
    int64_t         st_blksize;
    int64_t         st_blocks;
    struct timespec st_atim;
    struct timespec st_mtim;
    struct timespec st_ctim;
    struct timespec st_birthtim;
    uint32_t        st_attributes;
    uint32_t        st_reparse_tag;
};
#define stat  rs_win_stat
/* The flags chflags.c reads: Windows' attributes (FILE_ATTRIBUTE_*). */
#define st_flags st_attributes
#define st_atime st_atim.tv_sec
#define st_mtime st_mtim.tv_sec
#define st_ctime st_ctim.tv_sec

int rs_win_stat(const char *path, struct rs_win_stat *st);
int rs_win_lstat(const char *path, struct rs_win_stat *st);
int rs_win_fstat(int fd, struct rs_win_stat *st);
int rs_win_fstatat(int dirfd, const char *path, struct rs_win_stat *st, int flags);
#define fstat(fd, st)          rs_win_fstat(fd, st)
#define lstat(p, st)           rs_win_lstat(p, st)
#define fstatat(d, p, st, f)   rs_win_fstatat(d, p, st, f)

int     rs_win_open(const char *path, int flags, ...);
int     rs_win_openat(int dirfd, const char *path, int flags, ...);
int     rs_win_close(int fd);
int     rs_win_dup(int fd);
int     rs_win_dup2(int fd, int to);
int     rs_win_unlink(const char *path);
int     rs_win_unlinkat(int dirfd, const char *path, int flags);
int     rs_win_rmdir(const char *path);
int     rs_win_mkdir(const char *path, unsigned int mode);
int     rs_win_mkdirat(int dirfd, const char *path, unsigned int mode);
int     rs_win_rename(const char *from, const char *to);
int     rs_win_renameat(int fromfd, const char *from, int tofd, const char *to);
int     rs_win_link(const char *from, const char *to);
int     rs_win_linkat(int fromfd, const char *from, int tofd, const char *to, int flags);
int     rs_win_symlink(const char *target, const char *path);
int     rs_win_symlinkat(const char *target, int dirfd, const char *path);
ssize_t rs_win_readlink(const char *path, char *buf, size_t size);
ssize_t rs_win_readlinkat(int dirfd, const char *path, char *buf, size_t size);
int     rs_win_access(const char *path, int mode);
int     rs_win_faccessat(int dirfd, const char *path, int mode, int flags);
int     rs_win_chmod(const char *path, unsigned int mode);
int     rs_win_fchmod(int fd, unsigned int mode);
int     rs_win_fchmodat(int dirfd, const char *path, unsigned int mode, int flags);
int     rs_win_chown(const char *path, uid_t uid, gid_t gid);
int     rs_win_fchown(int fd, uid_t uid, gid_t gid);
int     rs_win_fchownat(int dirfd, const char *path, uid_t uid, gid_t gid, int flags);
int     rs_win_lchown(const char *path, uid_t uid, gid_t gid);
int     rs_win_utimensat(int dirfd, const char *path, const struct timespec t[2], int flags);
int     rs_win_futimens(int fd, const struct timespec t[2]);
int     rs_win_mknodat(int dirfd, const char *path, unsigned int mode, dev_t dev);
int     rs_win_mkfifoat(int dirfd, const char *path, unsigned int mode);
int     rs_win_fsync(int fd);
int     rs_win_ftruncate(int fd, int64_t length);
ssize_t rs_win_pread(int fd, void *buf, size_t n, int64_t at);
ssize_t rs_win_pwrite(int fd, const void *buf, size_t n, int64_t at);
int64_t rs_win_lseek(int fd, int64_t at, int whence);
char   *rs_win_realpath(const char *path, char *resolved);
int     rs_win_chdir(const char *path);
char   *rs_win_getcwd(char *buf, size_t size);
int     rs_win_mkstemp(char *tmpl);
int     rs_win_mkstemps(char *tmpl, int suffix);
char   *rs_win_mkdtemp(char *tmpl);
FILE   *rs_win_fopen(const char *path, const char *mode);
FILE   *rs_win_fdopen(int fd, const char *mode);
int     rs_win_fcntl(int fd, int cmd, ...);
int     rs_win_flock(int fd, int op);
/* Sets the attributes of chflags.c's that Windows lets be set (read-only,
 * hidden, system, archive, offline); the rest of `flags` is let be. */
int     rs_win_fchflags(int fd, unsigned long flags);
#define fchflags(fd, f) rs_win_fchflags(fd, f)
int     rs_win_pipe(int p[2]);
/* The descriptor `fd` given to the next program started (posix_spawn) as
 * well as its standard three, and what to name it to that program by: on
 * Windows a program such as gpg takes a handle's number where POSIX's takes
 * a descriptor's (--status-fd N). Freed by the caller. */
char   *rs_win_child_fd(int fd);
#define RS_WIN_CHILD_FDS 8    /* the most given one program */
/* The handles rs_win_child_fd named since the last program was started,
 * into `out` (up to `max`), each then forgotten: for posix_spawn. */
size_t  rs_win_take_child_fds(intptr_t *out, size_t max);
int     rs_win_isatty(int fd);
FILE   *rs_win_tmpfile(void);

ssize_t rs_win_read(int fd, void *buf, size_t n);
ssize_t rs_win_write(int fd, const void *buf, size_t n);
#define read(fd, b, n)               rs_win_read(fd, b, n)
#define write(fd, b, n)              rs_win_write(fd, b, n)
#define open(...)                    rs_win_open(__VA_ARGS__)
#define openat(...)                  rs_win_openat(__VA_ARGS__)
#define close(fd)                    rs_win_close(fd)
#define dup(fd)                      rs_win_dup(fd)
#define dup2(fd, to)                 rs_win_dup2(fd, to)
#define unlink(p)                    rs_win_unlink(p)
#define unlinkat(d, p, f)            rs_win_unlinkat(d, p, f)
#define rmdir(p)                     rs_win_rmdir(p)
#define mkdir(p, m)                  rs_win_mkdir(p, m)
#define mkdirat(d, p, m)             rs_win_mkdirat(d, p, m)
#define rename(a, b)                 rs_win_rename(a, b)
#define renameat(fd, a, td, b)       rs_win_renameat(fd, a, td, b)
#define link(a, b)                   rs_win_link(a, b)
#define linkat(fd, a, td, b, f)      rs_win_linkat(fd, a, td, b, f)
#define symlink(t, p)                rs_win_symlink(t, p)
#define symlinkat(t, d, p)           rs_win_symlinkat(t, d, p)
#define readlink(p, b, n)            rs_win_readlink(p, b, n) /* Flawfinder: ignore -- a name */
#define readlinkat(d, p, b, n)       rs_win_readlinkat(d, p, b, n)
#define access(p, m)                 rs_win_access(p, m) /* Flawfinder: ignore -- a name */
#define faccessat(d, p, m, f)        rs_win_faccessat(d, p, m, f)
#define chmod(p, m)                  rs_win_chmod(p, m) /* Flawfinder: ignore -- a name */
#define fchmod(fd, m)                rs_win_fchmod(fd, m)
#define fchmodat(d, p, m, f)         rs_win_fchmodat(d, p, m, f)
#define chown(p, u, g)               rs_win_chown(p, u, g) /* Flawfinder: ignore -- a name */
#define fchown(fd, u, g)             rs_win_fchown(fd, u, g)
#define fchownat(d, p, u, g, f)      rs_win_fchownat(d, p, u, g, f)
#define lchown(p, u, g)              rs_win_lchown(p, u, g)
#define utimensat(d, p, t, f)        rs_win_utimensat(d, p, t, f)
#define futimens(fd, t)              rs_win_futimens(fd, t)
#define mknodat(d, p, m, dev)        rs_win_mknodat(d, p, m, dev)
#define mkfifoat(d, p, m)            rs_win_mkfifoat(d, p, m)
#define fsync(fd)                    rs_win_fsync(fd)
#define fdatasync(fd)                rs_win_fsync(fd)
#define ftruncate(fd, n)             rs_win_ftruncate(fd, n)
#define pread(fd, b, n, at)          rs_win_pread(fd, b, n, at)
#define pwrite(fd, b, n, at)         rs_win_pwrite(fd, b, n, at)
#define lseek(fd, at, w)             rs_win_lseek(fd, at, w)
#define realpath(p, r)               rs_win_realpath(p, r) /* Flawfinder: ignore -- a name */
#define chdir(p)                     rs_win_chdir(p)
#define getcwd(b, n)                 rs_win_getcwd(b, n)
#define mkstemp(t)                   rs_win_mkstemp(t)
#define mkstemps(t, s)               rs_win_mkstemps(t, s)
#define mkdtemp(t)                   rs_win_mkdtemp(t)
#define fopen(p, m)                  rs_win_fopen(p, m)
#define fdopen(fd, m)                rs_win_fdopen(fd, m)
#define fcntl(...)                   rs_win_fcntl(__VA_ARGS__)
#define flock(fd, op)                rs_win_flock(fd, op)
#define pipe(p)                      rs_win_pipe(p)
#define isatty(fd)                   rs_win_isatty(fd)
#define tmpfile()                    rs_win_tmpfile()

#define F_GETFD         1
#define F_SETFD         2
#define F_GETFL         3
#define F_SETFL         4
#define F_DUPFD_CLOEXEC 1030
#define F_SETLK         6
#define F_SETLKW        7
#define F_GETLK         5
#define F_RDLCK         0
#define F_WRLCK         1
#define F_UNLCK         2
#define FD_CLOEXEC      1
struct flock {
    short   l_type;
    short   l_whence;
    int64_t l_start;
    int64_t l_len;
    int     l_pid;
};

#define LOCK_SH 1
#define LOCK_EX 2
#define LOCK_NB 4
#define LOCK_UN 8

#ifndef ESTALE
#define ESTALE 116
#endif
#ifndef ELOOP
#define ELOOP 114
#endif
#ifndef ENOTSUP
#define ENOTSUP 129
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP 130
#endif

/* Directories: read with FindFirstFileExW, names in UTF-8. */
struct rs_win_dirent {
    uint64_t      d_ino;
    unsigned char d_type;
    char          d_name[1024];
};
typedef struct rs_win_dir rs_win_DIR;
#define dirent    rs_win_dirent
#define DIR       rs_win_DIR
#define DT_UNKNOWN 0
#define DT_DIR     4
#define DT_REG     8
#define DT_LNK     10
rs_win_DIR           *rs_win_opendir(const char *path);
rs_win_DIR           *rs_win_fdopendir(int fd);
struct rs_win_dirent *rs_win_readdir(rs_win_DIR *d);
int                   rs_win_closedir(rs_win_DIR *d);
void                  rs_win_rewinddir(rs_win_DIR *d);
int                   rs_win_dirfd(rs_win_DIR *d);
#define opendir(p)    rs_win_opendir(p)
#define fdopendir(fd) rs_win_fdopendir(fd)
#define readdir(d)    rs_win_readdir(d)
#define closedir(d)   rs_win_closedir(d)
#define rewinddir(d)  rs_win_rewinddir(d)
#define dirfd(d)      rs_win_dirfd(d)

/* ---- Processes ---------------------------------------------------------- */

/* A child's status as waitpid() gives it: its exit code, or the signal
 * TerminateProcess stood for. */
#define WNOHANG         1
#define WIFEXITED(s)    (((s) & 0x10000) == 0)
#define WEXITSTATUS(s)  ((s) & 0xff)
#define WIFSIGNALED(s)  (((s) & 0x10000) != 0)
#define WTERMSIG(s)     ((s) & 0x7f)
#define WIFSTOPPED(s)   0

pid_t rs_win_waitpid(pid_t pid, int *status, int options);
/* In place of a fork that does not exec: `fn` run on a thread of its own,
 * waited for with waitpid() as a child is. */
pid_t rs_win_thread(void (*fn)(void *), void *arg);
int   rs_win_kill(pid_t pid, int sig);
#define waitpid(p, s, o) rs_win_waitpid(p, s, o)
#define kill(p, s)       rs_win_kill(p, s)

/* posix_spawn, as restate uses it: descriptors 0, 1 and 2 set, the rest
 * not inherited, an environment of its own. */
typedef struct {
    int  n;
    int  fd[8];
    int  to[8];
    char path[8][64];
    int  oflag[8];
} posix_spawn_file_actions_t;
typedef struct {
    short flags;
} posix_spawnattr_t;
#define POSIX_SPAWN_SETSIGDEF  1
#define POSIX_SPAWN_SETSIGMASK 2
#define POSIX_SPAWN_SETPGROUP  4
int posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                const posix_spawnattr_t *attr, char *const argv[], char *const envp[]);
int posix_spawn_file_actions_init(posix_spawn_file_actions_t *a);
int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *a);
int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *a, int fd, int to);
int posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *a, int to, const char *path,
                                     int oflag, unsigned int mode);
int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *a, int fd);
int posix_spawnattr_init(posix_spawnattr_t *a);
int posix_spawnattr_destroy(posix_spawnattr_t *a);
int posix_spawnattr_setflags(posix_spawnattr_t *a, short flags);
int posix_spawnattr_setsigdefault(posix_spawnattr_t *a, const sigset_t *s);
int posix_spawnattr_setsigmask(posix_spawnattr_t *a, const sigset_t *s);
int posix_spawnattr_setpgroup(posix_spawnattr_t *a, pid_t g);

/* poll(), for what restate waits on: pipes (PeekNamedPipe), files and
 * sockets (always ready), and nothing at all (a sleep). */
struct pollfd {
    int   fd;
    short events;
    short revents;
};
#define POLLIN   0x001
#define POLLPRI  0x002
#define POLLOUT  0x004
#define POLLERR  0x008
#define POLLHUP  0x010
#define POLLNVAL 0x020
int rs_win_poll(struct pollfd *fds, nfds_t n, int timeout);
#define poll(f, n, t) rs_win_poll(f, n, t)

/* ---- Users ----------------------------------------------------------- */

uid_t rs_win_geteuid(void);
#define geteuid()  rs_win_geteuid()
#define getuid()   rs_win_geteuid()
#define getegid()  ((gid_t)0)
#define getgid()   ((gid_t)0)
#define getppid()  0
#define setsid()   0
unsigned int rs_win_umask(unsigned int mask);
#define umask(m)   rs_win_umask(m)
/* struct passwd and struct group, and what looks them up, are in the
 * <pwd.h> and <grp.h> of src/win/include: restate has a struct group of its
 * own in files that do not include <grp.h>. */

/* ---- Signals ------------------------------------------------------------ */

#define SIGHUP  1
#define SIGQUIT 3
#define SIGKILL 9
#define SIGUSR1 10
#define SIGPIPE 13
#define SIGALRM 14
#define SIGCHLD 17
#define SIGCONT 18
#define SIGSTOP 19
#define SIGTSTP 20
#define SIG_BLOCK   0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SA_RESTART  0
#define SA_RESETHAND 0
struct sigaction {
    void (*sa_handler)(int);
    sigset_t sa_mask;
    int      sa_flags;
};
int rs_win_sigaction(int sig, const struct sigaction *act, struct sigaction *old);
#define sigaction(s, a, o)   rs_win_sigaction(s, a, o)
#define sigemptyset(s)       (*(s) = 0, 0)
#define sigfillset(s)        (*(s) = ~0UL, 0)
#define sigaddset(s, n)      (*(s) |= 1UL << (n), 0)
#define sigdelset(s, n)      (*(s) &= ~(1UL << (n)), 0)
#define sigismember(s, n)    ((*(s) >> (n)) & 1UL ? 1 : 0)
int rs_win_sigprocmask(int how, const sigset_t *set, sigset_t *old);
#define sigprocmask(h, s, o) rs_win_sigprocmask(h, s, o)
#define sigpending(s)        (*(s) = 0, 0)

/* ---- The system ---------------------------------------------------------- */

struct utsname {
    char sysname[65];
    char nodename[257];
    char release[65];
    char version[65];
    char machine[65];
};
int rs_win_uname(struct utsname *u);
#define uname(u) rs_win_uname(u)

struct statvfs {
    unsigned long      f_bsize;
    unsigned long      f_frsize;
    unsigned long long f_blocks;
    unsigned long long f_bfree;
    unsigned long long f_bavail;
    unsigned long long f_files;
    unsigned long long f_ffree;
    unsigned long long f_favail;
    unsigned long      f_fsid;
    unsigned long      f_flag;
    unsigned long      f_namemax;
};
#define ST_RDONLY 1
#define ST_NOSUID 2
int rs_win_statvfs(const char *path, struct statvfs *s);
int rs_win_fstatvfs(int fd, struct statvfs *s);
#define statvfs(p, s)  rs_win_statvfs(p, s)
#define fstatvfs(f, s) rs_win_fstatvfs(f, s)

int  rs_win_gethostname(char *name, size_t len);
#define gethostname(n, l) rs_win_gethostname(n, l)

#define _SC_OPEN_MAX     4
#define _SC_NPROCESSORS_ONLN 84
#define _SC_PAGESIZE     30
long rs_win_sysconf(int name);
#define sysconf(n) rs_win_sysconf(n)

struct tm *rs_win_gmtime_r(const time_t *t, struct tm *out);
struct tm *rs_win_localtime_r(const time_t *t, struct tm *out);
#define gmtime_r(t, o)    rs_win_gmtime_r(t, o)
#define localtime_r(t, o) rs_win_localtime_r(t, o)
time_t rs_win_timegm(struct tm *tm);
#define timegm(t) rs_win_timegm(t)

ssize_t rs_win_getline(char **line, size_t *size, FILE *f);
#define getline(l, s, f) rs_win_getline(l, s, f)

int  rs_win_setenv(const char *name, const char *value, int overwrite);
int  rs_win_unsetenv(const char *name);
#define setenv(n, v, o) rs_win_setenv(n, v, o)
#define unsetenv(n)     rs_win_unsetenv(n)
#define getgroups(n, g) ((void)(n), (void)(g), 0)
#define mkfifo(p, m)    ((void)(p), (void)(m), errno = ENOTSUP, -1)

char *rs_win_strndup(const char *s, size_t n);
#define strndup(s, n) rs_win_strndup(s, n)
size_t rs_win_strnlen(const char *s, size_t n);
#define strcasecmp  _stricmp
#define strncasecmp _strnicmp
#define explicit_bzero(p, n) rs_win_explicit_bzero(p, n)
void rs_win_explicit_bzero(void *p, size_t n);

/* syslog: nothing. Windows' event log is not where a backup's lines go. */
#define LOG_ERR     3
#define LOG_WARNING 4
#define LOG_NOTICE  5
#define LOG_INFO    6
#define LOG_DEBUG   7
#define LOG_PID     1
#define LOG_DAEMON  (3 << 3)
#define LOG_USER    (1 << 3)
#define openlog(i, o, f) ((void)(i), (void)(o), (void)(f))
#define closelog()       ((void)0)
void rs_win_syslog(int pri, const char *fmt, ...);
#define syslog rs_win_syslog /* Flawfinder: ignore -- a name */

/* A file's security descriptor as SDDL, "O:...G:...D:...": its owner, its
 * group and its ACL's own entries -- not those it inherits, which a restore
 * has its new directory give it again -- newly allocated; NULL, errno set,
 * where it cannot be read. */
char *rs_win_acl_read(int fd);
/* The file `fd` is given the security descriptor `sddl` (rs_win_acl_read's):
 * its owner, its group and its entries, inheriting what its directory
 * gives, unless the descriptor says it is protected. 0, or -1 with errno. */
int rs_win_acl_set(int fd, const char *sddl);

/* A file's alternate data streams -- "Zone.Identifier", what a download is
 * marked with, and the like -- by name, the file's own unnamed one left out:
 * how many, their names newly allocated in *names; -1 with errno. */
int     rs_win_streams(int fd, char ***names);
/* Stream `name` of the file `fd` is: up to `n` bytes of it, or -1 with
 * errno (E2BIG where it is longer). */
ssize_t rs_win_stream_read(int fd, const char *name, void *buf, size_t n);
/* Stream `name` of the file, made `value` whole. */
int     rs_win_stream_write(int fd, const char *name, const void *value, size_t n);

/* The arguments main() was given, as UTF-8 in restate's form of a path
 * (see the top): Windows gives them in UTF-16. */
void rs_win_args(int *argc, char ***argv);
/* TMPDIR in restate's form, Windows' own place where it is not set (rs_win_args
 * does this; the tests' main calls it itself). */
void rs_win_tmpdir(void);
/* Windows' own place for temporary files, in restate's form (rs_tmp_root). */
const char *rs_win_temp_root(void);
/* Turns on the privileges a backup and a restore need (backup, restore,
 * security, ownership); false if the process has none of them. */
bool rs_win_privileges(void);
/* A Windows path, "C:\x" or "C:/x", in restate's form: "/C:/x". */
char *rs_win_from_native(const char *path);
/* restate's form of a path as Windows writes it, for messages: "C:\x". */
char *rs_win_to_display(const char *path);
/* The system drive, in restate's form: "/C:". */
const char *rs_win_system_drive(void);

#endif /* _WIN32 */
#endif /* RESTATE_COMPAT_H */
