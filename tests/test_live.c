/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hooks.h"
#include "live.h"
#include "packages.h"
#include "run.h"
#include "test.h"

static void mkdirs(const char *base, const char *rel)
{
    char *path = rs_xasprintf("%s/%s", base, rel);
    char *p;

    for (p = path + strlen(base) + 1; *p; p++)
    {
        if (*p == '/')
        {
            *p = '\0';
            (void)mkdir(path, 0755);
            *p = '/';
        }
    }
    (void)mkdir(path, 0755);
    free(path);
}

static void link_to(const char *base, const char *rel, const char *target)
{
    char *path = rs_xasprintf("%s/%s", base, rel);

    CHECK(symlink(target, path) == 0);
    free(path);
}

/* A file with embedded NULs, as a cmdline is. */
static void write_bytes(const char *base, const char *rel, const char *data, size_t len)
{
    char *path = rs_xasprintf("%s/%s", base, rel);
    int   fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);

    CHECK(fd >= 0 && write(fd, data, len) == (ssize_t)len);
    if (fd >= 0)
    {
        (void)close(fd);
    }
    free(path);
}

/* One process under the fake /proc: its status, comm and cmdline. */
static void process(const char *proc, long pid, long ppid, unsigned uid, const char *comm,
                    const char *cmdline, size_t cmdlen)
{
    char *dir = rs_xasprintf("%ld", pid);
    char *rel;
    char *text;

    mkdirs(proc, dir);
    rel = rs_xasprintf("%s/status", dir);
    text = rs_xasprintf("Name:\t%s\nUmask:\t0022\nPPid:\t%ld\nUid:\t%u\t%u\t%u\t%u\n", comm,
                        ppid, uid, uid, uid, uid);
    rs_test_write(proc, rel, text, 0644);
    free(text);
    free(rel);
    rel = rs_xasprintf("%s/comm", dir);
    text = rs_xasprintf("%s\n", comm);
    rs_test_write(proc, rel, text, 0644);
    free(text);
    free(rel);
    rel = rs_xasprintf("%s/cmdline", dir);
    write_bytes(proc, rel, cmdline, cmdlen);
    free(rel);
    free(dir);
}

#define ARGS(s) s, sizeof(s)

/* A command line from its arguments, each NUL-terminated, into `b`. */
static void args(struct rs_buf *b, const char *a0, const char *a1, const char *a2)
{
    rs_buf_init(b);
    rs_buf_add(b, a0, strlen(a0) + 1);
    if (a1)
    {
        rs_buf_add(b, a1, strlen(a1) + 1);
    }
    if (a2)
    {
        rs_buf_add(b, a2, strlen(a2) + 1);
    }
}

static const struct rs_live *find(const struct rs_live *l, size_t n, const char *kind,
                                  const char *name)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        if (strcmp(l[i].kind, kind) == 0 && strcmp(l[i].name, name) == 0)
        {
            return &l[i];
        }
    }
    return NULL;
}

static char *hint_of(const struct rs_live *l)
{
    struct rs_buf b;

    rs_buf_init(&b);
    rs_live_hint(l, &b);
    return rs_buf_detach(&b);
}

static int run_env(const void *arg)
{
    char         *argv[] = { (char *)(uintptr_t)"env", NULL };
    char         *env[] = { (char *)(uintptr_t)"RESTATE_TEST=yes", NULL };
    int           code = -1;
    bool          ok;
    struct rs_buf err;

    (void)arg;
    rs_buf_init(&err);
    ok = rs_run_hook("/usr/bin/env", argv, env, 30, -1, &code, &err);
    rs_buf_free(&err);
    return ok ? code : -1;
}

/*
 * The test directory as realpath() gives it, since that is how detection
 * reports paths: on macOS the temporary directory is under /var, a link to
 * /private/var, and $TMPDIR ends in a slash.
 */
static char *real_tmpdir(void)
{
    char *dir = rs_test_tmpdir();
    char *real = realpath(dir, NULL);

    if (real == NULL)
    {
        return dir;
    }
    free(dir);
    return real;
}

/* Where true and false are, both of them usable as hooks: /usr/bin, or /bin
 * where there is no /usr/bin/true, as on Alpine. */
static const char *bin_of_true(void)
{
    return rs_hook_usable("/usr/bin/true") && rs_hook_usable("/usr/bin/false") ? "/usr/bin"
                                                                               : "/bin";
}

void test_live(void)
{
    char           *dir = real_tmpdir();
    const char     *bin = bin_of_true();
    char           *bin_true = rs_xasprintf("%s/true", bin);
    char           *bin_false = rs_xasprintf("%s/false", bin);
    char           *proc = rs_xasprintf("%s/proc", dir);
    struct rs_live *l = NULL;
    size_t          n = 0;

    TEST_CASE("live: what /proc says, piece by piece");
    {
        char        **argv;
        size_t        argc;
        unsigned long uid = 0;
        unsigned long flags = 0;
        long          ppid = 0;
        char         *path;

        rs_live_split_args("a\0bc\0\0d", 7, &argv, &argc);
        CHECK_INT(argc, 4);
        CHECK_STR(argc == 4 ? argv[1] : "", "bc");
        CHECK_STR(argc == 4 ? argv[2] : "x", "");
        CHECK_STR(argc == 4 ? argv[3] : "", "d");
        while (argc > 0)
        {
            free(argv[--argc]);
        }
        free(argv);
        rs_live_split_args("", 0, &argv, &argc);
        CHECK_INT(argc, 0);
        free(argv);

        CHECK(rs_live_parse_status("Name:\tx\nPPid:\t7\nUid:\t133\t133\t133\t133\n", &uid, &ppid));
        CHECK_INT(uid, 133);
        CHECK_INT(ppid, 7);
        CHECK(!rs_live_parse_status("PPid:\t7\n", &uid, &ppid));
        CHECK(!rs_live_parse_status("Uid:\tx\nPPid:\t1\n", &uid, &ppid));
        CHECK(!rs_live_parse_status("Uid:\t1\nPPid:\t99999999999999999999999\n", &uid, &ppid));
        CHECK(rs_live_parse_fdflags("pos:\t0\nflags:\t0100002\nmnt_id:\t9\n", &flags));
        CHECK_INT(flags, 0100002);
        CHECK(!rs_live_parse_fdflags("pos:\t0\n", &flags));
        CHECK(!rs_live_parse_fdflags("flags:\t9\n", &flags));

        path = rs_live_mongo_dbpath("storage:\n  dbPath: /var/lib/mongo  \n");
        CHECK_STR(path ? path : "", "/var/lib/mongo");
        free(path);
        path = rs_live_mongo_dbpath("storage:\n  dbPath: \"/srv/db\"\r\n");
        CHECK_STR(path ? path : "", "/srv/db");
        free(path);
        CHECK(rs_live_mongo_dbpath("storage:\n  dbPath:\n") == NULL);
        CHECK(rs_live_mongo_dbpath("net:\n  port: 1\n") == NULL);
    }

    TEST_CASE("live: no /proc, nothing running");
    rs_live_detect("/nonexistent/proc", &l, &n);
    CHECK_INT(n, 0);
    rs_live_free(l, n);

    TEST_CASE("live: every kind found, with its files, and nothing else");
    mkdirs(dir, "pg/main/pg_tblspc");
    mkdirs(dir, "ts1");
    mkdirs(dir, "mysql");
    mkdirs(dir, "maria");
    mkdirs(dir, "mongo");
    mkdirs(dir, "redis");
    mkdirs(dir, "pool/c1");
    mkdirs(dir, "containers");
    mkdirs(dir, "docker/volumes");
    rs_test_write(dir, "disk.qcow2", "disk", 0644);
    rs_test_write(dir, "vars.fd", "nvram", 0644);
    rs_test_write(dir, "install.iso", "iso", 0644);
    {
        char *t = rs_xasprintf("%s/ts1", dir);
        char *c = rs_xasprintf("%s/pool/c1", dir);
        char *conf = rs_xasprintf("storage:\n  dbPath: %s/mongo\n", dir);

        link_to(dir, "pg/main/pg_tblspc/16384", t);
        link_to(dir, "containers/c1", c);
        rs_test_write(dir, "mongod.conf", conf, 0644);
        free(conf);
        free(c);
        free(t);
    }
    mkdirs(dir, "proc");
    process(proc, 1, 0, 0, "systemd", ARGS("/sbin/init\0splash"));
    {
        struct rs_buf cmd;

        /* The postmaster, by -D; a child of it, passed over. */
        {
            char *d = rs_xasprintf("%s/pg/main", dir);

            args(&cmd, "/usr/lib/postgresql/18/bin/postgres", "-D", d);
            process(proc, 100, 1, 133, "postgres", cmd.data, cmd.len);
            rs_buf_free(&cmd);
            free(d);
        }
        process(proc, 101, 100, 133, "postgres", ARGS("postgres: checkpointer"));

        /* MySQL by where it runs; MariaDB by --datadir=. */
        process(proc, 200, 1, 110, "mysqld", ARGS("/usr/sbin/mysqld"));
        {
            char *target = rs_xasprintf("%s/mysql", dir);

            link_to(proc, "200/cwd", target);
            free(target);
        }
        {
            char *d = rs_xasprintf("--datadir=%s/maria", dir);

            args(&cmd, "/usr/sbin/mariadbd", d, NULL);
            process(proc, 201, 1, 110, "mariadbd", cmd.data, cmd.len);
            rs_buf_free(&cmd);
            free(d);
        }

        /* mongod by the dbPath in its --config. */
        {
            char *d = rs_xasprintf("%s/mongod.conf", dir);

            args(&cmd, "/usr/bin/mongod", "--config", d);
            /* This user's: the file is read only by a user who could reach
             * it, and the directory the tests make is theirs alone. */
            process(proc, 300, 1, (unsigned)getuid(), "mongod", cmd.data, cmd.len);
            rs_buf_free(&cmd);
            free(d);
        }

        /* Redis where it runs; one with no "dir" set runs in /. */
        process(proc, 400, 1, 121, "redis-server", ARGS("/usr/bin/redis-server 127.0.0.1:6379"));
        {
            char *target = rs_xasprintf("%s/redis", dir);

            link_to(proc, "400/cwd", target);
            free(target);
        }
        process(proc, 401, 1, 121, "redis-server", ARGS("/usr/bin/redis-server *:6380"));
        link_to(proc, "401/cwd", "/");

        /* A user's VM: its disk and NVRAM open for writing, an ISO read. */
        process(proc, 500, 1, 1000, "qemu-system-x86",
                ARGS("/usr/bin/qemu-system-x86_64\0-name\0guest=vm1,debug-threads=on\0-S"));
        mkdirs(proc, "500/fd");
        mkdirs(proc, "500/fdinfo");
        {
            char *disk = rs_xasprintf("%s/disk.qcow2", dir);
            char *vars = rs_xasprintf("%s/vars.fd", dir);
            char *iso = rs_xasprintf("%s/install.iso", dir);

            link_to(proc, "500/fd/3", disk);
            rs_test_write(proc, "500/fdinfo/3", "pos:\t0\nflags:\t02100002\n", 0644);
            link_to(proc, "500/fd/4", vars);
            rs_test_write(proc, "500/fdinfo/4", "pos:\t0\nflags:\t02100002\n", 0644);
            link_to(proc, "500/fd/5", iso);
            rs_test_write(proc, "500/fdinfo/5", "pos:\t0\nflags:\t02100000\n", 0644);
            link_to(proc, "500/fd/6", "/dev/null");
            rs_test_write(proc, "500/fdinfo/6", "pos:\t0\nflags:\t02\n", 0644);
            link_to(proc, "500/fd/7", "pipe:[1234]");
            free(iso);
            free(vars);
            free(disk);
        }
        /* A VM of the system's libvirt, whose QEMU runs as libvirt-qemu:
         * root's, because libvirt keeps its pid in /run/libvirt/qemu. A
         * stale pid file for vm1 names some other process. */
        process(proc, 502, 1, 64055, "qemu-system-x86",
                ARGS("/usr/bin/qemu-system-x86_64\0-name\0guest=sys1,debug-threads=on\0-S"));
        mkdirs(proc, "502/fd");
        mkdirs(proc, "502/fdinfo");
        {
            char *disk = rs_xasprintf("%s/sys1.qcow2", dir);

            rs_test_write(dir, "sys1.qcow2", "", 0644);
            link_to(proc, "502/fd/3", disk);
            rs_test_write(proc, "502/fdinfo/3", "pos:\t0\nflags:\t02100002\n", 0644);
            free(disk);
        }
        mkdirs(dir, "run/libvirt/qemu");
        rs_test_write(dir, "run/libvirt/qemu/sys1.pid", "502\n", 0644);
        rs_test_write(dir, "run/libvirt/qemu/vm1.pid", "999\n", 0644);

        /* A QEMU with no name is not one libvirt could pause. */
        process(proc, 501, 1, 0, "qemu-system-x86", ARGS("/usr/bin/qemu-system-x86_64\0-S"));

        /* An LXD container, through the symlink to its storage pool. */
        rs_buf_init(&cmd);
        rs_buf_addf(&cmd, "[lxc monitor] %s/containers c1", dir);
        process(proc, 600, 1, 0, "lxd", cmd.data, cmd.len + 1);
        rs_buf_free(&cmd);
        process(proc, 601, 1, 0, "lxd", ARGS("[lxc monitor] /x/containers a/b"));

        /* dockerd, which matters only with a container running. */
        {
            char *d = rs_xasprintf("%s/docker", dir);

            args(&cmd, "/usr/bin/dockerd", "--data-root", d);
            process(proc, 700, 1, 0, "dockerd", cmd.data, cmd.len);
            rs_buf_free(&cmd);
            free(d);
        }
        process(proc, 701, 1, 0, "containerd-shim",
                ARGS("/usr/bin/containerd-shim-runc-v2\0-namespace\0moby\0-id\0abc"));
    }
    /* A process whose status is not what /proc writes is passed over. */
    mkdirs(proc, "800");
    rs_test_write(proc, "800/status", "nothing\n", 0644);
    mkdirs(proc, "self");

    rs_live_detect(proc, &l, &n);
    CHECK_INT(n, 9);
    {
        const struct rs_live *pg = find(l, n, "postgresql", "main");
        const struct rs_live *my = find(l, n, "mysql", "mysql");
        const struct rs_live *ma = find(l, n, "mysql", "mariadb");
        const struct rs_live *mo = find(l, n, "mongodb", "mongod");
        const struct rs_live *re = find(l, n, "redis", "redis-server");
        const struct rs_live *vm = find(l, n, "libvirt", "vm1");
        const struct rs_live *ct = find(l, n, "lxd", "c1");
        const struct rs_live *dk = find(l, n, "docker", "docker");
        char                 *want;
        char                 *hint;

        CHECK(pg && my && ma && mo && re && vm && ct && dk);
        CHECK_STR(n == 9 ? l[0].kind : "", "docker");
        CHECK_STR(n == 9 ? l[8].kind : "", "redis");
        if (pg)
        {
            CHECK_INT(pg->pid, 100);
            CHECK_INT(pg->uid, 133);
            CHECK_INT(pg->npaths, 2);
            want = rs_xasprintf("%s/pg/main", dir);
            CHECK_STR(pg->npaths == 2 ? pg->paths[0] : "", want);
            free(want);
            want = rs_xasprintf("%s/ts1", dir);
            CHECK_STR(pg->npaths == 2 ? pg->paths[1] : "", want);
            free(want);
            CHECK_STR(rs_live_what(pg), "PostgreSQL");
            hint = hint_of(pg);
            CHECK_STR(hint, "systemctl stop postgresql");
            free(hint);
        }
        if (vm)
        {
            CHECK_INT(vm->npaths, 2);
            CHECK_INT(vm->uid, 1000);
            want = rs_xasprintf("%s/disk.qcow2", dir);
            CHECK_STR(vm->npaths == 2 ? vm->paths[0] : "", want);
            free(want);
            hint = hint_of(vm);
            CHECK_STR(hint, "virsh -c qemu:///session suspend vm1");
            free(hint);
            CHECK_STR(rs_live_what(vm), "the VM");
        }
        {
            const struct rs_live *sys = find(l, n, "libvirt", "sys1");

            CHECK(sys != NULL);
            if (sys)
            {
                CHECK_INT(sys->uid, 0);
                CHECK_INT(sys->pid, 502);
                hint = hint_of(sys);
                CHECK_STR(hint, "virsh suspend sys1");
                free(hint);
            }
        }
        if (ct)
        {
            want = rs_xasprintf("%s/pool/c1", dir);
            CHECK_STR(ct->npaths == 1 ? ct->paths[0] : "", want);
            free(want);
            hint = hint_of(ct);
            CHECK_STR(hint, "lxc pause c1");
            free(hint);
        }
        if (dk)
        {
            want = rs_xasprintf("%s/docker/volumes", dir);
            CHECK_STR(dk->npaths == 1 ? dk->paths[0] : "", want);
            free(want);
            hint = hint_of(dk);
            CHECK_STR(hint, "docker pause $(docker ps -q)");
            free(hint);
            CHECK_STR(rs_live_what(dk), "Docker");
        }
        if (mo)
        {
            want = rs_xasprintf("%s/mongo", dir);
            CHECK_STR(mo->npaths == 1 ? mo->paths[0] : "", want);
            free(want);
            hint = hint_of(mo);
            CHECK_STR(hint, "systemctl stop mongod");
            free(hint);
        }
        if (ma && my && re)
        {
            CHECK_STR(rs_live_what(ma), "MariaDB");
            CHECK_STR(rs_live_what(my), "MySQL");
            CHECK_STR(rs_live_what(re), "Redis");
            hint = hint_of(ma);
            CHECK_STR(hint, "systemctl stop mariadb");
            free(hint);
            hint = hint_of(re);
            CHECK_STR(hint, "systemctl stop redis-server");
            free(hint);
        }
    }
    rs_live_free(l, n);

    TEST_CASE("live: a mongod's --config is read only if its own user could read it");
    {
        char         *proc2 = rs_xasprintf("%s/proc2", dir);
        char         *conf = rs_xasprintf("storage:\n  dbPath: %s/mongo\n", dir);
        char         *d = rs_xasprintf("%s/private.conf", dir);
        char         *want = rs_xasprintf("%s/mongo", dir);
        int           pass;
        struct rs_buf cmd;

        rs_test_write(dir, "private.conf", conf, 0600);
        /* Another user's mongod, then this user's own. */
        for (pass = 0; pass < 2; pass++)
        {
            const struct rs_live *mo;
            unsigned long         uid = pass == 0 ? (unsigned long)getuid() + 4242
                                                  : (unsigned long)getuid();
            mkdirs(dir, "proc2");
            args(&cmd, "/usr/bin/mongod", "--config", d);
            process(proc2, 10, 1, (unsigned)uid, "mongod", cmd.data, cmd.len);
            rs_buf_free(&cmd);
            rs_live_detect(proc2, &l, &n);
            mo = find(l, n, "mongodb", "mongod");
            /* Not read, it is looked for in the default place, which is
             * not where the file says -- and here is not there at all. */
            if (pass == 0)
            {
                CHECK(!mo || mo->npaths == 0 || strcmp(mo->paths[0], want) != 0);
            } else
            {
                CHECK_STR(mo && mo->npaths == 1 ? mo->paths[0] : "", want);
            }
            rs_live_free(l, n);
            rs_test_rmtree(proc2);
        }
        /* A device, a symlink and a file that is not there are not read --
         * a device not even opened to be read, which can do something. */
        {
            static const char *const not_read[] = { "/dev/null", "link.conf", "gone.conf" };
            char                    *link = rs_xasprintf("%s/link.conf", dir);
            size_t                   i;

            CHECK(symlink(d, link) == 0);
            free(link);
            for (i = 0; i < sizeof(not_read) / sizeof(not_read[0]); i++)
            {
                const struct rs_live *mo;
                char                 *c = not_read[i][0] == '/'
                                              ? rs_xstrdup(not_read[i])
                                              : rs_xasprintf("%s/%s", dir, not_read[i]);

                mkdirs(dir, "proc2");
                args(&cmd, "/usr/bin/mongod", "--config", c);
                process(proc2, 10, 1, (unsigned)getuid(), "mongod", cmd.data, cmd.len);
                rs_buf_free(&cmd);
                rs_live_detect(proc2, &l, &n);
                mo = find(l, n, "mongodb", "mongod");
                CHECK(!mo || mo->npaths == 0 || strcmp(mo->paths[0], want) != 0);
                rs_live_free(l, n);
                rs_test_rmtree(proc2);
                free(c);
            }
        }
        /* A file readable by all, in a directory its user could not enter,
         * and one reached through a symlinked directory, are not read; the
         * same file is, by the directory's owner, the straight way. */
        {
            static const char *const via[] = { "locked/open.conf", "around/open.conf",
                                               "locked/open.conf" };
            char                    *locked = rs_xasprintf("%s/locked", dir);
            char                    *around = rs_xasprintf("%s/around", dir);
            size_t                   i;

            mkdirs(dir, "locked");
            rs_test_write(locked, "open.conf", conf, 0644);
            CHECK(chmod(locked, 0700) == 0);
            CHECK(symlink(locked, around) == 0);
            for (i = 0; i < sizeof(via) / sizeof(via[0]); i++)
            {
                const struct rs_live *mo;
                char                 *c = rs_xasprintf("%s/%s", dir, via[i]);
                unsigned              uid = (unsigned)getuid() + (i == 0 ? 4242U : 0U);

                mkdirs(dir, "proc2");
                args(&cmd, "/usr/bin/mongod", "--config", c);
                process(proc2, 10, 1, uid, "mongod", cmd.data, cmd.len);
                rs_buf_free(&cmd);
                rs_live_detect(proc2, &l, &n);
                mo = find(l, n, "mongodb", "mongod");
                if (i < 2)
                {
                    CHECK(!mo || mo->npaths == 0 || strcmp(mo->paths[0], want) != 0);
                } else
                {
                    CHECK_STR(mo && mo->npaths == 1 ? mo->paths[0] : "", want);
                }
                rs_live_free(l, n);
                rs_test_rmtree(proc2);
                free(c);
            }
            free(around);
            free(locked);
        }
        free(want);
        free(d);
        free(conf);
        free(proc2);
    }

    TEST_CASE("live: a Debian cluster is named as its unit is, a root VM by system");
    {
        struct rs_live one;
        char          *paths[1] = { NULL };
        char          *hint;

        memset(&one, 0, sizeof(one));
        one.kind = "postgresql";
        one.name = (char *)(uintptr_t)"18-main";
        one.paths = paths;
        hint = hint_of(&one);
        CHECK_STR(hint, "systemctl stop postgresql@18-main");
        free(hint);
        one.kind = "libvirt";
        one.name = (char *)(uintptr_t)"my vm";
        hint = hint_of(&one);
        CHECK_STR(hint, "virsh suspend 'my vm'");
        free(hint);
        one.kind = "something";
        CHECK_STR(rs_live_what(&one), "something");
    }

    TEST_CASE("hooks: found only where root alone could have put them");
    {
        static const char *const none[] = { "/nonexistent" };
        const char *const        usr[] = { "/nonexistent", bin };
        char                    *hook;

        rs_hooks_set_dirs(none, 1);
        CHECK(rs_hook_find("true") == NULL);
        rs_hooks_set_dirs(usr, 2);
        hook = rs_hook_find("true");
        CHECK_STR(hook ? hook : "", bin_true);
        free(hook);
        CHECK(rs_hook_find("../bin/true") == NULL);
        CHECK(rs_hook_find(".hidden") == NULL);
        CHECK(rs_hook_find("") == NULL);

        TEST_CASE("live: the hooks there are, listed");
        {
            size_t nh = 0;
            size_t i;
            bool   found = false;
            char **names = rs_hooks_list(&nh);

            for (i = 0; i < nh; i++)
            {
                found = found || strcmp(names[i], "true") == 0;
                free(names[i]);
            }
            free(names);
            CHECK(found);
            CHECK(nh >= 2);
        }
        rs_hooks_set_dirs(none, 1);
        {
            size_t nh = 7;
            char **names = rs_hooks_list(&nh);

            CHECK(nh == 0 && names == NULL);
        }
        rs_hooks_set_dirs(NULL, 0);
        {
            size_t nh = 0;
            size_t i;
            char **names = rs_hooks_list(&nh);

            for (i = 0; i < nh; i++)
            {
                free(names[i]);
            }
            free(names);
        }

        TEST_CASE("live: the paths a hook named by --quiesce-with covers");
        {
            char        **paths = NULL;
            size_t        nh = 5;
            struct rs_buf perr;
            const char   *t = rs_hook_usable("/usr/bin/true") ? "/usr/bin/true" : "/bin/true";
            const char   *f = rs_hook_usable("/usr/bin/false") ? "/usr/bin/false" : "/bin/false";

            rs_buf_init(&perr);
            /* None said: paused for the whole walk. */
            CHECK(rs_hook_paths(t, "x", &paths, &nh, &perr));
            CHECK(nh == 0 && paths == NULL);
            /* A hook that does not know the question has none either. */
            CHECK(rs_hook_paths(f, "x", &paths, &nh, &perr));
            CHECK(nh == 0);
            /* One that cannot be run. */
            CHECK(!rs_hook_paths("/nonexistent/hook", "x", &paths, &nh, &perr));
            CHECK_CONTAINS(perr.data ? perr.data : "", "not run");
            rs_buf_reset(&perr);
            /* cat, asked "paths x" where those are files that each hold an
             * absolute path, prints two: as a hook's would be. A program
             * stands in for a hook because a hook has to be root's. */
            {
                const char *cat = rs_hook_usable("/bin/cat") ? "/bin/cat" : "/usr/bin/cat";
                char       *here = realpath(".", NULL); /* Flawfinder: ignore */
                char       *in = rs_test_tmpdir();
                char       *want = rs_xasprintf("%s/paths\n", in);
                char       *other = rs_xasprintf("%s/x\n", in);

                rs_test_write(in, "paths", want, 0644);
                rs_test_write(in, "x", other, 0644);
                free(want);
                {
                    char *real = realpath(in, NULL); /* Flawfinder: ignore */

                    /* Canonical, as rs_hook_paths makes what a hook says. */
                    want = real ? rs_xasprintf("%s/paths", real) : NULL;
                    free(real);
                }
                if (want && rs_hook_usable(cat) && here && chdir(in) == 0)
                {
                    CHECK(rs_hook_paths(cat, "x", &paths, &nh, &perr));
                    CHECK_INT(nh, 2);
                    CHECK_STR(nh == 2 ? paths[0] : NULL, want);
                    if (nh == 2)
                    {
                        free(paths[0]);
                        free(paths[1]);
                    }
                    free(paths);
                    CHECK(chdir(here) == 0);
                }
                free(other);
                free(want);
                free(here);
                rs_test_rmtree(in);
                free(in);
            }
            rs_buf_free(&perr);
        }
        TEST_CASE("live: whether what a hook pauses is on this host");
        {
            const char *t = rs_hook_usable("/usr/bin/true") ? "/usr/bin/true" : "/bin/true";
            const char *f = rs_hook_usable("/usr/bin/false") ? "/usr/bin/false" : "/bin/false";
            const char *cat = rs_hook_usable("/bin/cat") ? "/bin/cat" : "/usr/bin/cat";
            char       *here = realpath(".", NULL); /* Flawfinder: ignore */
            char       *in = rs_test_tmpdir();

            /* Saying nothing, failing, or not there to run: it does not know. */
            CHECK(rs_hook_present(t, "x") == RS_HOOK_UNKNOWN);
            CHECK(rs_hook_present(f, "x") == RS_HOOK_UNKNOWN);
            CHECK(rs_hook_present("/nonexistent/hook", "x") == RS_HOOK_UNKNOWN);
            /* cat, asked "present x", prints the files present and x: as a
             * hook would print its answer. */
            rs_test_write(in, "x", "", 0644);
            if (rs_hook_usable(cat) && here && chdir(in) == 0)
            {
                rs_test_write(in, "present", "absent\n", 0644);
                CHECK(rs_hook_present(cat, "x") == RS_HOOK_ABSENT);
                rs_test_write(in, "present", "present\n", 0644);
                CHECK(rs_hook_present(cat, "x") == RS_HOOK_PRESENT);
                rs_test_write(in, "present", "present", 0644);
                CHECK(rs_hook_present(cat, "x") == RS_HOOK_PRESENT);
                rs_test_write(in, "present", "presently\n", 0644);
                CHECK(rs_hook_present(cat, "x") == RS_HOOK_UNKNOWN);
                rs_test_write(in, "present", "usage: present|pause|resume\n", 0644);
                CHECK(rs_hook_present(cat, "x") == RS_HOOK_UNKNOWN);
                CHECK(chdir(here) == 0);
            }
            free(here);
            rs_test_rmtree(in);
            free(in);
        }

        TEST_CASE("live: what lies within what a named hook covers");
        {
            char          *unifi_paths[] = { (char *)(uintptr_t)"/var/lib/unifi",
                                             (char *)(uintptr_t)"/usr/lib/unifi" };
            char          *mongo_paths[] = { (char *)(uintptr_t)"/var/lib/unifi/db" };
            char          *system_paths[] = { (char *)(uintptr_t)"/var/lib/mongodb" };
            char          *both_paths[] = { (char *)(uintptr_t)"/var/lib/unifi/db",
                                            (char *)(uintptr_t)"/var/lib/mongodb" };
            char          *near_paths[] = { (char *)(uintptr_t)"/var/lib/unifi-other" };
            char          *root_paths[] = { (char *)(uintptr_t)"/" };
            struct rs_live unifi;
            struct rs_live inner;

            memset(&unifi, 0, sizeof(unifi));
            memset(&inner, 0, sizeof(inner));
            unifi.paths = unifi_paths;
            unifi.npaths = 2;
            inner.paths = mongo_paths;
            inner.npaths = 1;
            CHECK(rs_live_within(&inner, &unifi));
            inner.paths = unifi_paths;
            CHECK(rs_live_within(&inner, &unifi));
            inner.paths = system_paths;
            CHECK(!rs_live_within(&inner, &unifi));
            /* Every one of its paths, not some. */
            inner.paths = both_paths;
            inner.npaths = 2;
            CHECK(!rs_live_within(&inner, &unifi));
            /* A name that begins the same is not beneath it. */
            inner.paths = near_paths;
            inner.npaths = 1;
            CHECK(!rs_live_within(&inner, &unifi));
            unifi.paths = root_paths;
            unifi.npaths = 1;
            CHECK(rs_live_within(&inner, &unifi));
            /* Nothing is within what names no paths, nor holds what has none. */
            unifi.npaths = 0;
            CHECK(!rs_live_within(&inner, &unifi));
            unifi.npaths = 1;
            inner.npaths = 0;
            CHECK(!rs_live_within(&inner, &unifi));
        }
        rs_hooks_set_dirs(NULL, 0);
        /* The real directories: nothing called this is installed. */
        CHECK(rs_hook_find("restate-no-such-hook") == NULL);
    }

    TEST_CASE("live: programs, by the file each runs, where only root could have put it");
    {
        char                 *proc3 = rs_xasprintf("%s/proc3", dir);
        char                 *mine = rs_xasprintf("%s/true", dir);
        struct rs_live       *progs = NULL;
        size_t                np = 0;
        size_t                i;
        bool                  has_true = false;
        bool                  others = false;

        rs_test_write(dir, "true", "#!/bin/sh\nexit 0\n", 0755);
        if (geteuid() == 0)
        {
            CHECK(chown(mine, 1, (gid_t)-1) == 0);
        }
        mkdirs(dir, "proc3");
        /* Twice, once calling itself sshd: one, named for its file. */
        process(proc3, 20, 1, 0, "true", ARGS("true"));
        link_to(proc3, "20/exe", bin_true);
        process(proc3, 21, 1, 0, "sshd", ARGS("sshd"));
        link_to(proc3, "21/exe", bin_true);
        /* A copy of its own, by the same name; a kind's own process; and one
         * whose file is not to be had. */
        process(proc3, 22, 1, 1000, "true", ARGS("true"));
        link_to(proc3, "22/exe", mine);
        process(proc3, 23, 1, 0, "postgres", ARGS("postgres"));
        link_to(proc3, "23/exe", "/usr/bin/env");
        process(proc3, 24, 1, 0, "gone", ARGS("gone"));
        rs_live_programs(proc3, &progs, &np);
        for (i = 0; i < np; i++)
        {
            if (strcmp(progs[i].name, "true") == 0)
            {
                has_true = true;
                CHECK_STR(progs[i].kind, "true");
                CHECK_INT(progs[i].pid, 20);
                CHECK_INT(progs[i].npaths, 0);
            } else
            {
                others = true;
            }
        }
        CHECK(has_true && !others);
        CHECK_INT(np, 1);
        rs_live_free(progs, np);
        rs_live_programs("/nonexistent", &progs, &np);
        CHECK(progs == NULL && np == 0);
        rs_test_rmtree(proc3);
        free(proc3);
        free(mine);
    }

    TEST_CASE("hooks: a program's, in the site's directory and only there");
    {
        const char *const        site[] = { bin };
        const char *const        both[] = { bin, bin };
        static const char *const none[] = { "/nonexistent" };
        char                    *hook;

        rs_hooks_set_dirs(site, 1);
        hook = rs_hook_for_program("true");
        CHECK_STR(hook ? hook : "", bin_true);
        free(hook);
        /* A kind's name is that kind, whatever program shares it. */
        CHECK(!rs_live_kind("true") && rs_live_kind("docker"));
        CHECK(rs_hook_for_program("docker") == NULL);
        CHECK(rs_hook_for_program("../bin/true") == NULL);
        CHECK(rs_hook_for_program("") == NULL);
        /* Nor is a shipped hook's: one by that name restate ships. */
        rs_hooks_set_dirs(both, 2);
        CHECK(rs_hook_for_program("true") == NULL);
        rs_hooks_set_dirs(none, 1);
        CHECK(rs_hook_for_program("true") == NULL);
        rs_hooks_set_dirs(NULL, 0);
        CHECK(rs_hook_for_program("restate-no-such-hook") == NULL);
    }

    TEST_CASE("hooks: run, with what they need, and stopped if they hang");
    {
        struct rs_live one;
        char          *paths[2];
        struct rs_buf  err;
        char          *mine = rs_xasprintf("%s/mine", dir);
        char          *out = NULL;
        char          *errs = NULL;

        memset(&one, 0, sizeof(one));
        paths[0] = rs_xstrdup("/var/lib/x");
        paths[1] = rs_xstrdup("/var/lib/y");
        one.kind = "postgresql";
        one.name = rs_xstrdup("18-main");
        one.uid = 0;
        one.pid = 42;
        one.paths = paths;
        one.npaths = 2;
        rs_buf_init(&err);
        {
            struct rs_hook_call c = { "/var/lib/restate/dumps/x", true, NULL, 0 };
            bool                leave = true;

            CHECK(rs_hook_run(bin_true, "pause", &one, &c, &leave, &err));
            CHECK(!leave);
        }
        CHECK(!rs_hook_run(bin_false, "resume", &one, NULL, NULL, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "resume 18-main exited 1");
        rs_buf_reset(&err);
        /* Anyone's file is not run, however executable. */
        rs_test_write(dir, "mine", "#!/bin/sh\nexit 0\n", 0755);
        /* Run as root, as on the BSD runners, the file would be root's. */
        if (geteuid() == 0)
        {
            CHECK(chown(mine, 1, (gid_t)-1) == 0);
        }
        CHECK(!rs_hook_run(mine, "pause", &one, NULL, NULL, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "not run");
        rs_buf_reset(&err);
        /*
         * Its settings, and its reply. /bin/sh is a hook restate would run,
         * root's; run as "/bin/sh pause 18-main", it reads the script
         * "pause" from where the tests are, which may be anyone's.
         */
        if (rs_hook_usable("/bin/sh"))
        {
            static const char *const settings[] = { "sh.stop=never", "postgresql.dump=always",
                                                    "sh.label=a = b # c" };
            struct rs_hook_call      c = { NULL, false, settings, 3 };
            char                    *here = getcwd(NULL, 0);
            char                    *got;
            bool                     leave = false;

            rs_test_write(dir, "pause", "printf '%s\\n' \"$RESTATE_SETTINGS\" > settings.out\n"
                                        "echo leave-out > \"$RESTATE_REPLY\"\nexit 1\n", 0644);
            CHECK(chdir(dir) == 0);
            CHECK(!rs_hook_run("/bin/sh", "pause", &one, &c, &leave, &err));
            CHECK(leave);
            got = rs_test_slurp("settings.out");
            CHECK_STR(got, "stop=never\nlabel=a = b # c\n");
            free(got);
            /* A reply of anything else is not one, and resume has none to give. */
            rs_test_write(dir, "pause", "echo keep > \"$RESTATE_REPLY\"\n", 0644);
            CHECK(rs_hook_run("/bin/sh", "pause", &one, &c, &leave, &err));
            CHECK(!leave);
            rs_test_write(dir, "resume", "test -z \"$RESTATE_REPLY\"\n", 0644);
            CHECK(rs_hook_run("/bin/sh", "resume", &one, &c, NULL, &err));
            CHECK(here && chdir(here) == 0);
            free(here);
            rs_buf_reset(&err);
        }
        {
            char *argv[] = { (char *)(uintptr_t)"sleep", (char *)(uintptr_t)"10", NULL };
            int   code = -1;

            /* /bin/sleep on the BSDs and macOS, which have no /usr/bin/sleep. */
            CHECK(!rs_run_hook(rs_hook_usable("/bin/sleep") ? "/bin/sleep" : "/usr/bin/sleep", argv,
                               NULL, 1, -1, &code, &err));
            CHECK_CONTAINS(err.data ? err.data : "", "longer than 1 seconds");
            CHECK_INT(code, 128 + 15);
        }
        rs_buf_reset(&err);
        CHECK_INT(rs_test_capture(run_env, NULL, &out, &errs), 0);
        CHECK_CONTAINS(out, "RESTATE_TEST=yes\n");
        CHECK_CONTAINS(out, "LC_ALL=C\n");
        CHECK_CONTAINS(out, ":/snap/bin:/usr/pkg/sbin:/usr/pkg/bin\n");
        CHECK(strstr(out, "HOME=") == NULL);
        free(out);
        free(errs);
        rs_buf_free(&err);
        free(paths[0]);
        free(paths[1]);
        free(one.name);
        free(mine);
    }

    TEST_CASE("hooks: a dump directory, root's alone, never through a symlink");
    {
        struct rs_live one;
        struct rs_buf  err;
        char          *tree = NULL;
        char          *root = rs_xasprintf("%s/root", dir);
        char          *full;
        struct stat    st;

        memset(&one, 0, sizeof(one));
        one.kind = "libvirt";
        one.name = rs_xstrdup("my vm/1");
        rs_buf_init(&err);
        mkdirs(dir, "root/var/lib");
        CHECK(rs_hook_dump_dir(root, &one, &tree, &err));
        CHECK_STR(tree ? tree : "", "/var/lib/restate/dumps/libvirt-my_vm_1");
        full = rs_xasprintf("%s%s", root, tree ? tree : "");
        CHECK(stat(full, &st) == 0 && (st.st_mode & 07777) == 0700);
        {
            struct rs_buf mark;
            char         *at = rs_xasprintf("%s/%s", tree ? tree : "", RS_HOOKS_MARKER);

            /* Which hook it is for, for a restore to ask. */
            CHECK(rs_read_beneath(root, at, 1024, &mark));
            CHECK_STR(mark.data ? mark.data : "", "libvirt\nmy vm/1\n");
            CHECK(rs_hook_is_marker(at));
            rs_buf_free(&mark);
            free(at);
        }
        /* Made already: the same again. */
        free(tree);
        tree = NULL;
        CHECK(rs_hook_dump_dir(root, &one, &tree, &err));
        free(tree);
        tree = NULL;
        /* Its marker a symlink: not written through. */
        {
            char *mark = rs_xasprintf("%s/var/lib/restate/dumps/libvirt-my_vm_1/%s", root,
                                      RS_HOOKS_MARKER);

            CHECK(unlink(mark) == 0);
            CHECK(symlink("/nonexistent/x", mark) == 0);
            CHECK(!rs_hook_dump_dir(root, &one, &tree, &err));
            CHECK_CONTAINS(err.data ? err.data : "", RS_HOOKS_MARKER);
            CHECK(tree == NULL);
            CHECK(unlink(mark) == 0);
            rs_buf_reset(&err);
            free(mark);
        }
        free(full);
        /* /var a symlink: refused. */
        full = rs_xasprintf("%s/root2", dir);
        mkdirs(dir, "root2");
        link_to(dir, "root2/var", root);
        CHECK(!rs_hook_dump_dir(full, &one, &tree, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "/var/lib/restate/dumps/libvirt-my_vm_1");
        CHECK(tree == NULL);
        free(full);
        rs_buf_free(&err);
        free(one.name);
        free(root);
    }

    TEST_CASE("hooks: a dump directory's marker, and restored");
    {
        static const char *const not_markers[] = {
            "/var/lib/restate/dumps/.restate-hook", "/var/lib/restate/dumps//.restate-hook",
            "/var/lib/restate/dumps/x/y/.restate-hook", "/var/lib/restate/dumps/x/.restate-hookx",
            "/var/lib/restate/x/.restate-hook", "/var/lib/restate/dumps/x",
        };
        struct rs_buf err;
        char         *kind;
        char         *name;
        char         *word = rs_xcalloc(RS_HOOKS_MARKER_WORD + 2, 1);
        char         *text;
        size_t        i;
        int           code;

        CHECK(rs_hook_is_marker("/var/lib/restate/dumps/nextcloud-nextcloud/.restate-hook"));
        for (i = 0; i < sizeof(not_markers) / sizeof(not_markers[0]); i++)
        {
            CHECK(!rs_hook_is_marker(not_markers[i]));
        }
        CHECK(rs_hook_marker_parse("nextcloud\nnextcloud\n", 20, &kind, &name));
        CHECK_STR(kind ? kind : "", "nextcloud");
        CHECK_STR(name ? name : "", "nextcloud");
        free(kind);
        free(name);
        CHECK(rs_hook_marker_parse("libvirt\nmy vm/1\n", 16, &kind, &name));
        CHECK_STR(name ? name : "", "my vm/1");
        free(kind);
        free(name);
        CHECK(!rs_hook_marker_parse(NULL, 0, &kind, &name));
        CHECK(kind == NULL && name == NULL);
        CHECK(!rs_hook_marker_parse("nextcloud", 9, &kind, &name));
        CHECK(!rs_hook_marker_parse("nextcloud\nx", 11, &kind, &name));
        CHECK(!rs_hook_marker_parse("nextcloud\nx\ny\n", 14, &kind, &name));
        CHECK(!rs_hook_marker_parse("\nx\n", 3, &kind, &name));
        CHECK(!rs_hook_marker_parse("a\n\n", 3, &kind, &name));
        CHECK(!rs_hook_marker_parse("../x\nx\n", 7, &kind, &name));
        CHECK(!rs_hook_marker_parse("-x\nx\n", 5, &kind, &name));
        CHECK(!rs_hook_marker_parse(".x\nx\n", 5, &kind, &name));
        CHECK(!rs_hook_marker_parse("a b\nx\n", 6, &kind, &name));
        CHECK(!rs_hook_marker_parse("a\nx\ty\n", 6, &kind, &name));
        CHECK(!rs_hook_marker_parse("a\nx\x7fy\n", 6, &kind, &name));
        memset(word, 'k', RS_HOOKS_MARKER_WORD + 1);
        text = rs_xasprintf("%s\nx\n", word);
        CHECK(!rs_hook_marker_parse(text, strlen(text), &kind, &name));
        free(text);
        word[RS_HOOKS_MARKER_WORD] = '\0';
        text = rs_xasprintf("%s\nx\n", word);
        CHECK(rs_hook_marker_parse(text, strlen(text), &kind, &name));
        free(kind);
        free(name);
        free(text);
        free(word);
        rs_buf_init(&err);
        CHECK(rs_hook_restored(bin_true, "nextcloud", "nextcloud", "/", "/var/lib/restate/dumps/x",
                               &code, &err));
        CHECK_INT(code, 0);
        CHECK(rs_hook_restored(bin_false, "nextcloud", "nextcloud", "/mnt", "/mnt/x", &code,
                               &err));
        CHECK_INT(code, 1);
        rs_buf_free(&err);
    }

    free(proc);
    free(bin_true);
    free(bin_false);
    rs_test_rmtree(dir);
    free(dir);
}
