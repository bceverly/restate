/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/un.h>
#endif
#include <unistd.h>

#include "json.h"
#include "mounts.h"
#include "restate.h"
#include "result.h"
#include "scan.h"
#include "test.h"

/* Builds a small tree that exercises every kind of entry. */
static void build_tree(const char *root)
{
    char *p;

    p = rs_xasprintf("%s/etc", root);
    (void)mkdir(p, 0755);
    free(p);
    p = rs_xasprintf("%s/usr", root);
    (void)mkdir(p, 0755);
    free(p);
    p = rs_xasprintf("%s/tmp", root);
    (void)mkdir(p, 01777);
    free(p);
    p = rs_xasprintf("%s/var", root);
    (void)mkdir(p, 0755);
    free(p);
    p = rs_xasprintf("%s/var/cache", root);
    (void)mkdir(p, 0755);
    free(p);
    rs_test_write(root, "etc/hosts", "127.0.0.1 localhost\n", 0644);
    rs_test_write(root, "etc/empty", "", 0600);
    rs_test_write(root, "usr/tool", "#!/bin/sh\n", 0755);
    rs_test_write(root, "tmp/junk", "junk", 0644);
    rs_test_write(root, "var/cache/blob", "blob", 0644);
    rs_test_write(root, "etc/daemon.pid", "123\n", 0644);
    p = rs_xasprintf("%s/etc/link", root);
    CHECK(symlink("hosts", p) == 0);
    free(p);
    p = rs_xasprintf("%s/etc/fifo", root);
    CHECK(mkfifo(p, 0600) == 0);
    free(p);
}

static struct rs_rules test_rules_set(void)
{
    struct rs_rules rs;
    struct rs_buf   err;
    const char     *text = "baseline /usr\n"
                           "ephemeral /tmp\n"
                           "expendable /var/cache\n"
                           "ephemeral *.pid\n";

    rs_rules_init(&rs);
    rs_buf_init(&err);
    (void)rs_rules_parse(&rs, text, strlen(text), "test", &err);
    rs_buf_free(&err);
    return rs;
}

/* Each call of the scan's `around`, in order, and how many entries the index
 * had when it came: "b0:N" before group 0, "a0:N" after. */
struct around_log {
    const struct rs_index *ix;
    struct rs_buf         *calls;
    bool                   stop;
    bool                   leave_out_first;
};

static enum rs_around log_around(const void *ctx, size_t group, bool before)
{
    const struct around_log *l = ctx;

    rs_buf_addf(l->calls, "%s%zu:%zu ", before ? "b" : "a", group, l->ix->count);
    if (before && l->stop)
    {
        return RS_AROUND_STOP;
    }
    return before && group == 0 && l->leave_out_first ? RS_AROUND_LEAVE_OUT : RS_AROUND_WALK;
}

static int quiet_scan(const void *arg)
{
    const struct rs_scan_opts *o = arg;
    struct rs_index            m;
    struct rs_scan_stats       st;
    struct rs_buf              err;
    int                        unreadable;

    rs_index_init(&m);
    rs_buf_init(&err);
    (void)rs_scan(o, &m, &st, &err);
    unreadable = (int)st.unreadable;
    rs_buf_free(&err);
    rs_index_free(&m);
    return unreadable;
}

/* A store that pretends each file's copy went one of the ways it can go,
 * chosen by name, so the walk's reporting of each can be checked. */
static bool pretend_store(void *ctx, struct rs_entry *e, int fd, const struct stat *st,
                          struct rs_buf *err)
{
    (void)ctx;
    (void)fd;
    (void)st;
    (void)err;
    if (e->type != 'f')
    {
        return true;
    }
    e->hash_state = RS_HASH_PRESENT;
    e->copy = RS_COPY_OK;
    if (strstr(e->path, "hosts"))
    {
        e->copy = RS_COPY_GREW;
    } else if (strstr(e->path, "empty"))
    {
        e->hash_state = RS_HASH_UNREADABLE;
        e->copy = RS_COPY_SHRANK;
    } else if (strstr(e->path, "tool"))
    {
        e->hash_state = RS_HASH_UNREADABLE;
        e->copy = RS_COPY_READ_ERROR;
        e->copy_errno = EIO;
    }
    return true;
}

static int scan_pretending(const void *arg)
{
    struct rs_scan_opts  o = *(const struct rs_scan_opts *)arg;
    struct rs_scan_stats st;
    struct rs_index      m;
    struct rs_buf        err;
    bool                 ok;

    o.store = pretend_store;
    o.store_baseline = true;
    rs_index_init(&m);
    rs_buf_init(&err);
    ok = rs_scan(&o, &m, &st, &err);
    rs_index_free(&m);
    rs_buf_free(&err);
    return ok && st.grew == 1 && st.unreadable == 2 ? 1 : 0;
}

/* A tree whose files are removed as the walk reaches them, the way a
 * database's journal comes and goes: see vanish_store and vanish_have. */
struct vanishing {
    const char *root;
    char        journal_hash[RS_SHA256_HEX_SIZE];
};

/* The tree vanish_store removes from. */
static const char *vanishing_root;

/* Storing either of /pair's two files removes the other, which the walk has
 * listed by then, whichever it lists first; storing /app/sub, a directory,
 * removes it before the walk opens it. */
static bool vanish_store(void *ctx, struct rs_entry *e, int fd, const struct stat *st,
                         struct rs_buf *err)
{
    char *other = NULL;

    (void)ctx;
    (void)fd;
    (void)st;
    (void)err;
    e->hash_state = e->type == 'f' ? RS_HASH_PRESENT : e->hash_state;
    e->copy = RS_COPY_OK;
    if (strcmp(e->path, "/pair/p") == 0)
    {
        other = rs_xasprintf("%s/pair/q", vanishing_root);
    } else if (strcmp(e->path, "/pair/q") == 0)
    {
        other = rs_xasprintf("%s/pair/p", vanishing_root);
    }
    if (other)
    {
        (void)unlink(other);
        free(other);
    }
    if (strcmp(e->path, "/app/sub") == 0)
    {
        char *dir = rs_xasprintf("%s/app/sub", vanishing_root);

        CHECK(rmdir(dir) == 0);
        free(dir);
    }
    return true;
}

/* Asked whether the store has /app/journal's content -- after its stat, and
 * before it is opened -- removes it, and says no, so the walk opens it. */
static bool vanish_have(const void *ctx, const char hash[RS_SHA256_HEX_SIZE])
{
    const struct vanishing *v = ctx;

    if (strcmp(hash, v->journal_hash) == 0)
    {
        char *journal = rs_xasprintf("%s/app/journal", v->root);

        (void)unlink(journal);
        free(journal);
    }
    return false;
}

static void test_vanished(void)
{
    char                  *root = rs_test_tmpdir();
    struct rs_rules        rules;
    struct rs_scan_opts    o;
    struct rs_scan_stats   st;
    struct rs_index        prev;
    struct rs_index        m;
    struct rs_buf          err;
    struct vanishing       v;
    const struct rs_entry *e;
    char                  *p;

    TEST_CASE("scan: what is removed before it is read is left out, not unreadable");
    rs_rules_init(&rules);
    rs_buf_init(&err);
    p = rs_xasprintf("%s/app", root);
    CHECK(mkdir(p, 0755) == 0);
    free(p);
    p = rs_xasprintf("%s/app/sub", root);
    CHECK(mkdir(p, 0755) == 0);
    free(p);
    p = rs_xasprintf("%s/pair", root);
    CHECK(mkdir(p, 0755) == 0);
    free(p);
    rs_test_write(root, "app/db", "the database\n", 0644);
    rs_test_write(root, "app/journal", "a write half done\n", 0644);
    rs_test_write(root, "pair/p", "p\n", 0644);
    rs_test_write(root, "pair/q", "q\n", 0644);
    memset(&o, 0, sizeof(o));
    o.root = root;
    o.rules = &rules;
    o.hash = true;

    /* The last capture, which had them all: the walk asks the store about
     * what it recorded then. */
    rs_index_init(&prev);
    CHECK(rs_scan(&o, &prev, &st, &err));
    e = rs_index_find(&prev, "/app/journal");
    CHECK(e != NULL && e->hash_state == RS_HASH_PRESENT);
    memset(&v, 0, sizeof(v));
    v.root = root;
    vanishing_root = root;
    if (e)
    {
        memcpy(v.journal_hash, e->hash, sizeof(v.journal_hash));
    }

    o.prev = &prev;
    o.store = vanish_store;
    o.store_ctx = &v;
    o.store_baseline = true;
    o.have = vanish_have;
    rs_index_init(&m);
    rs_result_begin("capture");
    CHECK(rs_scan(&o, &m, &st, &err));
    /* The journal, between its stat and its open; one of the pair, between
     * the listing and its stat; the directory, between its stat and its
     * open. */
    CHECK_INT(st.vanished, 3);
    CHECK_INT(st.unreadable, 0);
    CHECK_INT(rs_result_unreadable_count(), 0);
    CHECK(rs_index_find(&m, "/app/db") != NULL);
    CHECK(rs_index_find(&m, "/app/journal") == NULL);
    CHECK((rs_index_find(&m, "/pair/p") == NULL) != (rs_index_find(&m, "/pair/q") == NULL));
    /* Recorded before it went, as it was then: empty. */
    e = rs_index_find(&m, "/app/sub");
    CHECK(e != NULL && e->type == 'd');
    rs_result_end();
    rs_index_free(&m);
    rs_index_free(&prev);

    TEST_CASE("scan: a path that cannot be read for another reason is still unreadable");
    if (geteuid() != 0)
    {
        p = rs_xasprintf("%s/app/locked", root);
        rs_test_write(root, "app/locked", "secret\n", 0000);
        o.prev = NULL;
        o.store = NULL;
        o.have = NULL;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK_INT(st.unreadable, 1);
        CHECK_INT(st.refused, 0);   /* EACCES, a mode's: not the system's */
        CHECK_INT(st.vanished, 0);
        rs_index_free(&m);
        (void)chmod(p, 0644);
        free(p);
    }

    rs_buf_free(&err);
    rs_rules_free(&rules);
    rs_test_rmtree(root);
    free(root);
}

/* Each repository a walk left out, a line apiece. */
static void said_path(void *ctx, const char *path)
{
    rs_buf_addf(ctx, "%s\n", path);
}

static void test_mounts(const char *dir)
{
    static const char info[] =
        "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n"
        "30 22 0:53 / /home/b/dev/RAMBOUILLET/productions rw shared:9 - nfs4 nas:/p rw\n"
        "31 22 0:54 / /home/b/rambo\\040copy rw - cifs //100.78.140.20/r rw\n"
        "32 22 0:55 / /home/b/dev/RAMBOUILLET-backup rw shared:3 - autofs systemd-1 rw\n"
        "33 32 0:56 / /home/b/dev/RAMBOUILLET-backup rw - nfs4 nas:/zfs-pool/gdr rw\n"
        "34 22 0:57 / /mnt/s rw - fuse.sshfs u@h: rw\n"
        "35 22 0:58 / /boot/efi rw - vfat /dev/nvme0n1p1 rw\n"
        "36 22 0:59 / /x rw - fuse.portal portal rw\n"
        "37 22 0:60 / relative rw - nfs x:/y rw\n"
        "short line\n"
        "38 22 0:61 / /nodash rw nfs\n"
        "39 22 0:62 / /m rw - fusefs.sshfs h: rw";
    struct rs_mount *m;
    size_t           n;
    char            *path;

    TEST_CASE("mounts: network filesystems and automounts, by their type");
    CHECK(rs_mount_remote_type("nfs4") && rs_mount_remote_type("autofs"));
    CHECK(rs_mount_remote_type("fuse.rclone") && rs_mount_remote_type("fusefs.sshfs"));
    CHECK(rs_mount_remote_type("smbfs") && rs_mount_remote_type("9p"));
    CHECK(!rs_mount_remote_type("ext4") && !rs_mount_remote_type("fuse.portal"));
    CHECK(!rs_mount_remote_type("fuse.") && !rs_mount_remote_type("fuseblk"));
    rs_mounts_parse_mountinfo(info, sizeof(info) - 1, &m, &n);
    CHECK_INT(n, 6);
    CHECK_STR(n > 1 ? m[1].path : "", "/home/b/rambo copy");
    CHECK_STR(n > 1 ? m[1].type : "", "cifs");
    CHECK_STR(n > 5 ? m[5].path : "", "/m");
    rs_mounts_free(m, n);
    rs_mounts_parse_mountinfo(NULL, 0, &m, &n);
    CHECK(m == NULL && n == 0);
    rs_test_write(dir, "mountinfo", info, 0644);
    path = rs_xasprintf("%s/mountinfo", dir);
    rs_mounts_set_mountinfo(path);
    rs_mounts_remote(&m, &n);
    /* Sorted, and the automount and what it mounted there once. */
    CHECK_INT(n, 5);
    CHECK_STR(n > 0 ? m[0].path : "", "/home/b/dev/RAMBOUILLET-backup");
    CHECK_STR(n > 1 ? m[1].path : "", "/home/b/dev/RAMBOUILLET/productions");
    CHECK_STR(n > 4 ? m[4].path : "", "/mnt/s");
    rs_mounts_free(m, n);
    rs_mounts_set_mountinfo("/nonexistent/mountinfo");
    rs_mounts_remote(&m, &n);
    CHECK(m == NULL && n == 0);
    rs_mounts_set_mountinfo(NULL);
    /* This machine's own, whatever they are: each one remote, from /. */
    rs_mounts_remote(&m, &n);
    {
        size_t i;

        for (i = 0; i < n; i++)
        {
            CHECK(m[i].path[0] == '/' && rs_mount_remote_type(m[i].type));
        }
    }
    rs_mounts_free(m, n);

    TEST_CASE("mounts: every one, with what is mounted there");
    {
        static const char all[] =
            "22 1 0:21 / / rw - zfs rpool/ROOT/ubuntu rw\n"
            "23 22 0:22 / /home rw - zfs rpool/USERDATA/home rw\n"
            "24 22 259:1 / /boot/efi rw - vfat /dev/nvme0n1p1 rw\n"
            "25 22 0:23 /data /srv/bound rw - zfs rpool/data rw\n"
            "26 22 0:24 / /home rw - tmpfs tmpfs rw\n"
            "27 22 0:25 / /lonely rw -\n";

        rs_test_write(dir, "mountinfo", all, 0644);
        rs_mounts_parse_all(all, sizeof(all) - 1, &m, &n);
        CHECK_INT(n, 5);
        CHECK_STR(n > 0 ? m[0].source : "", "rpool/ROOT/ubuntu");
        CHECK(n > 3 && m[3].part && !m[0].part);
        rs_mounts_free(m, n);
        rs_mounts_set_mountinfo(path);
        rs_mounts_all(&m, &n);
        /* Sorted, and at /home the later mount, the one seen there. */
        CHECK_INT(n, 4);
        CHECK_STR(n > 2 ? m[2].path : "", "/home");
        CHECK_STR(n > 2 ? m[2].type : "", "tmpfs");
        CHECK_STR(n > 3 ? m[3].path : "", "/srv/bound");
        rs_mounts_free(m, n);
    }
    rs_mounts_set_mountinfo(NULL);
    rs_mounts_all(&m, &n);
    CHECK(n > 0);   /* this machine's: / is mounted, at least */
    rs_mounts_free(m, n);
    free(path);
}

/* A store that counts each file it is handed open, and says each named
 * "secret" was refused it as macOS refuses what it keeps from everyone. */
struct opened {
    unsigned files;
    unsigned cloud; /* of those, ones only in the cloud: never */
};

static bool opened_store(void *ctx, struct rs_entry *e, int fd, const struct stat *st,
                         struct rs_buf *err)
{
    struct opened *o = ctx;

    (void)st;
    (void)err;
    if (e->type != 'f' || fd < 0)
    {
        return true;
    }
    o->files++;
    o->cloud += strstr(e->path, "remote") != NULL;
    e->hash_state = RS_HASH_PRESENT;
    e->copy = RS_COPY_OK;
    if (strstr(e->path, "secret"))
    {
        e->hash_state = RS_HASH_UNREADABLE;
        e->copy = RS_COPY_READ_ERROR;
        e->copy_errno = EPERM;
    }
    return true;
}

/* The result as it would be written, read back. */
static bool result_back(const char *dir, struct rs_jval *v)
{
    char                 *path = rs_xasprintf("%s/result.json", dir);
    char                 *text;
    struct rs_json_parser jp;
    struct rs_buf         err;
    bool                  ok;

    memset(v, 0, sizeof(*v));
    ok = rs_result_write(RESTATE_EXIT_OK, path, NULL);
    text = ok ? rs_test_slurp(path) : NULL;
    rs_buf_init(&err);
    if (text)
    {
        rs_json_init(&jp, text, strlen(text), &err);
        ok = rs_json_value(&jp, v) && rs_json_at_end(&jp) && v->type == RS_JOBJECT;
    }
    rs_buf_free(&err);
    (void)unlink(path);
    free(path);
    ok = ok && text != NULL;
    free(text);
    return ok;
}

static void test_cloud_and_protected(void)
{
    char                  *root = rs_test_tmpdir();
    char                  *drive = rs_xasprintf("%s/Users/a/Library/CloudStorage/OneDrive-Home",
                                                root);
    struct rs_rules        rules;
    struct rs_scan_opts    o;
    struct rs_scan_stats   st;
    struct rs_index        m;
    struct rs_buf          err;
    struct opened          seen;
    struct rs_jval         v;
    const struct rs_entry *e;
    char                  *p;

    TEST_CASE("scan: the folder a file only in the cloud is kept in");
    p = rs_scan_cloud_provider("/Users/a/Library/CloudStorage/OneDrive-Home/x/r.docx");
    CHECK_STR(p, "/Users/a/Library/CloudStorage/OneDrive-Home");
    free(p);
    p = rs_scan_cloud_provider("/Users/a/Library/Mobile Documents/com~apple~CloudDocs/n.txt");
    CHECK_STR(p, "/Users/a/Library/Mobile Documents/com~apple~CloudDocs");
    free(p);
    p = rs_scan_cloud_provider("/C/Users/a/OneDrive - Home/Docs/r.docx");
    CHECK_STR(p, "/C/Users/a/OneDrive - Home");
    free(p);
    p = rs_scan_cloud_provider("/Users/a/r.docx");
    CHECK_STR(p, "/Users/a");
    free(p);
    p = rs_scan_cloud_provider("/srv/sync/r.docx");
    CHECK_STR(p, "/srv/sync");
    free(p);
    p = rs_scan_cloud_provider("/r.docx");
    CHECK_STR(p, "/");
    free(p);

    rs_rules_init(&rules);
    rs_buf_init(&err);
    {
        static const char *const parts[] = { "Users", "Users/a", "Users/a/Library",
                                              "Users/a/Library/CloudStorage",
                                              "Users/a/Library/CloudStorage/OneDrive-Home" };
        size_t                   i;

        for (i = 0; i < sizeof(parts) / sizeof(parts[0]); i++)
        {
            p = rs_xasprintf("%s/%s", root, parts[i]);
            CHECK(mkdir(p, 0755) == 0);
            free(p);
        }
    }
    p = rs_xasprintf("%s/Folder", drive);
    CHECK(mkdir(p, 0755) == 0);
    free(p);
    rs_test_write(drive, "local.txt", "here\n", 0644);
    rs_test_write(drive, "remote.docx", "only a placeholder's worth\n", 0644);
    rs_test_write(drive, "Folder/inner.txt", "in a folder\n", 0644);
    rs_test_write(root, "secret", "macOS's own\n", 0644);
    memset(&o, 0, sizeof(o));
    o.root = root;
    o.rules = &rules;
    o.hash = true;
    o.store = opened_store;
    o.store_ctx = &seen;
    o.store_baseline = true;

    TEST_CASE("scan: a file only in the cloud is recorded, not read, and not unreadable");
    rs_scan_pretend_cloud("remote.docx");
    memset(&seen, 0, sizeof(seen));
    rs_index_init(&m);
    rs_result_begin("capture");
    CHECK(rs_scan(&o, &m, &st, &err));
    CHECK_INT(seen.cloud, 0);
    CHECK(seen.files >= 3);
    CHECK_INT(st.skipped_cloud_only, 1);
    CHECK_INT(st.unreadable, 1);   /* the secret: no Full Disk Access said */
    CHECK_INT(st.refused, 1);
    CHECK_INT(st.skipped_protected, 0);
    e = rs_index_find(&m, "/Users/a/Library/CloudStorage/OneDrive-Home/remote.docx");
    CHECK(e != NULL);
    CHECK_INT(e ? (int)e->hash_state : -1, RS_HASH_CLOUD);
    CHECK_INT(e ? e->size : 0, 27);
    CHECK(rs_result_unreadable_count() == 1);
    CHECK(result_back(root, &v));
    {
        const struct rs_jval *c = rs_jobject_get(&v, "skipped_cloud_only");
        const struct rs_jval *pv = c ? rs_jobject_get(c, "providers") : NULL;
        const struct rs_jval *first = c ? rs_jobject_get(c, "first") : NULL;
        uint64_t              n = 0;

        CHECK(rs_jval_u64(c ? rs_jobject_get(c, "count") : NULL, &n) && n == 1);
        CHECK(pv && pv->n == 1);
        CHECK_STR(pv && pv->n ? pv->items[0].s : NULL,
                  "/Users/a/Library/CloudStorage/OneDrive-Home");
        CHECK_STR(first && first->n ? first->items[0].s : NULL,
                  "/Users/a/Library/CloudStorage/OneDrive-Home/remote.docx");
    }
    rs_jval_free(&v);
    rs_result_end();
    rs_index_free(&m);

    TEST_CASE("scan: a counting pass leaves out what only the cloud has");
    {
        struct rs_scan_opts  c = o;
        struct rs_scan_stats all;

        c.count_only = true;
        rs_scan_pretend_cloud(NULL);
        rs_index_init(&m);
        CHECK(rs_scan(&c, &m, &all, &err));
        rs_index_free(&m);
        rs_scan_pretend_cloud("remote.docx");
        rs_index_init(&m);
        CHECK(rs_scan(&c, &m, &st, &err));
        rs_index_free(&m);
        CHECK_INT(all.bytes_hashed - st.bytes_hashed, 27);
        CHECK_INT(st.skipped_cloud_only, 0);   /* the walk after it says, once */
    }

    TEST_CASE("scan: a folder only in the cloud is recorded and not entered");
    rs_scan_pretend_cloud("Folder");
    rs_index_init(&m);
    CHECK(rs_scan(&o, &m, &st, &err));
    CHECK_INT(st.skipped_cloud_only, 1);
    e = rs_index_find(&m, "/Users/a/Library/CloudStorage/OneDrive-Home/Folder");
    CHECK(e != NULL && e->type == 'd');
    CHECK(rs_index_find(&m, "/Users/a/Library/CloudStorage/OneDrive-Home/Folder/inner.txt") ==
          NULL);
    rs_index_free(&m);
    rs_scan_pretend_cloud(NULL);

    TEST_CASE("scan: with Full Disk Access, what macOS still refuses is protected, not unreadable");
    o.eperm_protected = true;
    rs_index_init(&m);
    rs_result_begin("capture");
    CHECK(rs_scan(&o, &m, &st, &err));
    CHECK_INT(st.unreadable, 0);
    CHECK_INT(st.refused, 0);
    CHECK_INT(st.skipped_protected, 1);
    CHECK_INT(rs_result_unreadable_count(), 0);
    CHECK(result_back(root, &v));
    {
        const struct rs_jval *g = rs_jobject_get(&v, "skipped_protected");
        const struct rs_jval *first = g ? rs_jobject_get(g, "first") : NULL;
        uint64_t              n = 0;

        CHECK(rs_jval_u64(g ? rs_jobject_get(g, "count") : NULL, &n) && n == 1);
        CHECK_STR(first && first->n ? rs_jobject_str(&first->items[0], "path") : NULL,
                  "/secret");
    }
    rs_jval_free(&v);
    rs_result_end();
    rs_index_free(&m);

    rs_buf_free(&err);
    rs_rules_free(&rules);
    rs_test_rmtree(root);
    free(drive);
    free(root);
}

void test_scan(void)
{
    char                  *root = rs_test_tmpdir();
    struct rs_rules        rules = test_rules_set();
    struct rs_scan_opts    o;
    struct rs_scan_stats   st;
    struct rs_index        m;
    struct rs_buf          err;
    const struct rs_entry *e;

    test_mounts(root);
    test_vanished();
    test_cloud_and_protected();
    build_tree(root);
    rs_buf_init(&err);
    memset(&o, 0, sizeof(o));
    o.root = root;
    o.rules = &rules;
    o.hash = true;

    TEST_CASE("scan: every kind of entry, classified");
    rs_index_init(&m);
    CHECK(rs_scan(&o, &m, &st, &err));
    CHECK_INT(st.unreadable, 0);
    CHECK(rs_index_find(&m, "/") != NULL);
    e = rs_index_find(&m, "/etc/hosts");
    CHECK(e != NULL);
    if (e)
    {
        CHECK_INT(e->type, 'f');
        CHECK_INT(e->mode, 0644);
        CHECK_INT(e->size, 20);
        CHECK_INT(e->hash_state, RS_HASH_PRESENT);
        CHECK_INT(e->cls, RS_CLASS_STATE);
    }
    e = rs_index_find(&m, "/etc/empty");
    CHECK(e && strcmp(e->hash, "e3b0c44298fc1c149afbf4c8996fb924"
                               "27ae41e4649b934ca495991b7852b855") == 0);
    e = rs_index_find(&m, "/etc/link");
    CHECK(e && e->type == 'l' && e->target && strcmp(e->target, "hosts") == 0);
    e = rs_index_find(&m, "/etc/fifo");
    CHECK(e && e->type == 'p' && e->hash_state == RS_HASH_NONE);
    e = rs_index_find(&m, "/usr/tool");
    CHECK(e && e->cls == RS_CLASS_BASELINE);
    CHECK(rs_index_find(&m, "/tmp") == NULL);
    CHECK(rs_index_find(&m, "/tmp/junk") == NULL);
    CHECK(rs_index_find(&m, "/var/cache") == NULL);
    CHECK(rs_index_find(&m, "/etc/daemon.pid") == NULL);
    CHECK(rs_index_find(&m, "/var") != NULL);
    CHECK_INT(st.skipped_ephemeral, 2);
    CHECK_INT(st.skipped_expendable, 1);
    CHECK_INT(st.by_class[RS_CLASS_BASELINE], 2);
    CHECK(st.bytes_hashed > 0);
    rs_index_free(&m);

    TEST_CASE("scan: a file written to while copied is kept; one cut short is not");
    {
        char *out = NULL;
        char *errs = NULL;
        /* In the C library's words: musl's are not glibc's. */
        char *eio = rs_xasprintf("/usr/tool: %s", strerror(EIO));

        CHECK_INT(rs_test_capture(scan_pretending, &o, &out, &errs), 1);
        CHECK_CONTAINS(errs, "/etc/hosts: written to while it was being copied; kept as it was");
        CHECK_CONTAINS(errs, "/etc/empty: cut short while it was being copied");
        CHECK_CONTAINS(errs, eio);
        free(eio);
        free(out);
        free(errs);
    }

    TEST_CASE("scan: --all keeps expendable paths, --no-hash keeps no digests");
    o.all = true;
    o.hash = false;
    rs_index_init(&m);
    CHECK(rs_scan(&o, &m, &st, &err));
    e = rs_index_find(&m, "/var/cache/blob");
    CHECK(e && e->cls == RS_CLASS_EXPENDABLE && e->hash_state == RS_HASH_NONE);
    CHECK_INT(st.bytes_hashed, 0);
    rs_index_free(&m);
    o.all = false;
    o.hash = true;

    TEST_CASE("scan: kept paths are recorded as state, under a directory left out");
    {
        const char *keep[] = { "/var/cache/blob", "/etc/hosts", "/var/cache/missing",
                               "/etc/link/through", "/etc/../etc/hosts", "/" };
        char       *dir = rs_xasprintf("%s/var/cache/sub", root);
        char       *ln = rs_xasprintf("%s/var/cache/sub/escape", root);

        o.keep = keep;
        o.nkeep = sizeof(keep) / sizeof(keep[0]);
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        e = rs_index_find(&m, "/var/cache/blob");
        CHECK(e && e->cls == RS_CLASS_STATE && e->hash_state == RS_HASH_PRESENT);
        /* Recorded once, by the walk, not again. */
        CHECK(rs_index_find(&m, "/etc/hosts") != NULL);
        CHECK(rs_index_find(&m, "/var/cache/missing") == NULL);
        CHECK_INT(st.unreadable, 0);
        CHECK(rs_index_find(&m, "/etc/link/through") == NULL);
        CHECK(rs_index_find(&m, "/var/cache") == NULL);
        rs_index_free(&m);

        /* Never through a symlink on the way. */
        CHECK(mkdir(dir, 0755) == 0);
        CHECK(symlink("/etc", ln) == 0);
        keep[0] = "/var/cache/sub/escape/hosts";
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/var/cache/sub/escape/hosts") == NULL);
        rs_index_free(&m);

        /* Counted, for a progress total, as the walk would read it. */
        keep[0] = "/var/cache/blob";
        o.count_only = true;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(st.bytes_hashed >= 4);
        rs_index_free(&m);
        o.count_only = false;
        o.keep = NULL;
        o.nkeep = 0;
        CHECK(unlink(ln) == 0);
        CHECK(rmdir(dir) == 0);
        free(ln);
        free(dir);
    }

    TEST_CASE("scan: deferred paths walked last, each group between its two calls");
    {
        const char *const          g0[] = { "/etc/hosts", "/usr", "/etc/missing" };
        const char *const          g1[] = { "/var/cache/blob", "/tmp/junk" };
        const struct rs_scan_group groups[] = { { g0, 3, 1 }, { g1, 2, 0 } };
        struct around_log          log;
        struct rs_buf              calls;
        size_t                     before;

        rs_index_init(&m);
        log.ix = &m;
        log.stop = false;
        log.leave_out_first = false;
        rs_buf_init(&calls);
        log.calls = &calls;
        o.defer = groups;
        o.ndefer = 2;
        o.around = log_around;
        o.around_ctx = &log;
        CHECK(rs_scan(&o, &m, &st, &err));
        /* The rest first; then /etc/hosts, /usr and /usr/tool; then nothing,
         * since the walk would not have gone into /var/cache or /tmp. */
        before = m.count - 3;
        {
            char *want = rs_xasprintf("b0:%zu a0:%zu b1:%zu a1:%zu ", before, before + 3,
                                      before + 3, before + 3);

            CHECK_STR(calls.data, want);
            free(want);
        }
        e = rs_index_find(&m, "/usr/tool");
        CHECK(e && e->cls == RS_CLASS_BASELINE);
        CHECK(rs_index_find(&m, "/etc/hosts") != NULL);
        CHECK(rs_index_find(&m, "/var/cache/blob") == NULL);
        CHECK(rs_index_find(&m, "/tmp/junk") == NULL);
        rs_index_free(&m);

        /* With --all the expendable one is reached too. */
        o.all = true;
        rs_index_init(&m);
        rs_buf_reset(&calls);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/var/cache/blob") != NULL);
        rs_index_free(&m);
        o.all = false;

        /* A group left out: none of its paths recorded but the last, which
         * it says is always walked; the next group walked. */
        rs_index_init(&m);
        rs_buf_reset(&calls);
        log.leave_out_first = true;
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/etc/hosts") == NULL);
        CHECK(rs_index_find(&m, "/usr/tool") == NULL);
        CHECK(strstr(calls.data ? calls.data : "", " a0:") != NULL);
        CHECK(strstr(calls.data ? calls.data : "", "b1:") != NULL);
        rs_index_free(&m);

        /* Stopped before a group: it is resumed anyway, and nothing after. */
        rs_index_init(&m);
        rs_buf_reset(&calls);
        log.stop = true;
        CHECK(!rs_scan(&o, &m, &st, &err));
        CHECK_CONTAINS(err.data ? err.data : "", "interrupted");
        CHECK(strncmp(calls.data ? calls.data : "", "b0:", 3) == 0);
        CHECK(strstr(calls.data ? calls.data : "", " a0:") != NULL);
        CHECK(strstr(calls.data ? calls.data : "", "b1:") == NULL);
        CHECK(rs_index_find(&m, "/etc/hosts") == NULL);
        rs_index_free(&m);
        rs_buf_reset(&err);

        /* Counting walks everything in place: there is nothing to pause, and
         * `around` is not called, stop or not. */
        o.count_only = true;
        rs_index_init(&m);
        rs_buf_reset(&calls);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(calls.data == NULL || calls.len == 0);
        rs_index_free(&m);
        o.count_only = false;

        o.defer = NULL;
        o.ndefer = 0;
        o.around = NULL;
        rs_buf_free(&calls);
    }

    TEST_CASE("scan: --one-file-system on a single filesystem changes nothing");
    o.one_fs = true;
    rs_index_init(&m);
    CHECK(rs_scan(&o, &m, &st, &err));
    CHECK_INT(st.skipped_mounts, 0);
    CHECK(rs_index_find(&m, "/etc/hosts") != NULL);
    rs_index_free(&m);
    o.one_fs = false;

    TEST_CASE("scan: a network filesystem's mount point, recorded and not walked");
    {
        const char *const remote[] = { "/etc", "/zz/not-here" };
        bool              reached[2] = { false, false };
        const char *const keep[] = { "/etc/hosts" };

        o.remote = remote;
        o.nremote = 2;
        o.remote_reached = reached;
        o.keep = keep;
        o.nkeep = 1;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/etc") != NULL);
        CHECK(rs_index_find(&m, "/etc/hosts") == NULL);
        CHECK_INT(st.skipped_remote, 1);
        CHECK(reached[0] && !reached[1]);
        rs_index_free(&m);
        o.remote_reached = NULL;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/etc/hosts") == NULL);
        rs_index_free(&m);
        o.remote = NULL;
        o.nremote = 0;
        o.keep = NULL;
        o.nkeep = 0;
    }

    TEST_CASE("scan: a restate repository, recorded and not walked");
    {
        char             *srv = rs_xasprintf("%s/srv", root);
        char             *dir;
        const char *const include[] = { "/srv/repo/" };
        const char *const keep[] = { "/srv/repo/packs/p" };
        struct rs_buf     said;

        CHECK(mkdir(srv, 0755) == 0);
        dir = rs_xasprintf("%s/repo", srv);
        CHECK(mkdir(dir, 0700) == 0);
        free(dir);
        dir = rs_xasprintf("%s/repo/packs", srv);
        CHECK(mkdir(dir, 0700) == 0);
        free(dir);
        rs_test_write(srv, "repo/restate-repository", "restate-repository 2\nid 0123\n", 0644);
        rs_test_write(srv, "repo/packs/p", "pack", 0600);
        /* Old repositories say "restate-repository 1", and a later format
         * another number: each is one. */
        dir = rs_xasprintf("%s/old", srv);
        CHECK(mkdir(dir, 0700) == 0);
        free(dir);
        rs_test_write(srv, "old/restate-repository", "restate-repository 1\n", 0644);
        rs_test_write(srv, "old/data", "x", 0600);
        /* A file of that name that does not say so, or a directory of it,
         * is not. */
        dir = rs_xasprintf("%s/notes", srv);
        CHECK(mkdir(dir, 0700) == 0);
        free(dir);
        rs_test_write(srv, "notes/restate-repository", "restate-repositoryish\n", 0644);
        rs_test_write(srv, "notes/todo", "x", 0600);
        dir = rs_xasprintf("%s/odd", srv);
        CHECK(mkdir(dir, 0700) == 0);
        free(dir);
        dir = rs_xasprintf("%s/odd/restate-repository", srv);
        CHECK(mkdir(dir, 0700) == 0);
        free(dir);
        rs_test_write(srv, "odd/data", "x", 0600);

        rs_buf_init(&said);
        o.repository = said_path;
        o.repository_ctx = &said;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/srv/repo") != NULL);
        CHECK(rs_index_find(&m, "/srv/repo/restate-repository") == NULL);
        CHECK(rs_index_find(&m, "/srv/repo/packs/p") == NULL);
        CHECK(rs_index_find(&m, "/srv/old") != NULL);
        CHECK(rs_index_find(&m, "/srv/old/data") == NULL);
        CHECK(rs_index_find(&m, "/srv/notes/todo") != NULL);
        CHECK(rs_index_find(&m, "/srv/odd/data") != NULL);
        CHECK_INT(st.skipped_repositories, 2);
        /* In the order the directory lists them, which is the filesystem's. */
        CHECK(said.data && (strcmp(said.data, "/srv/old\n/srv/repo\n") == 0 ||
                            strcmp(said.data, "/srv/repo\n/srv/old\n") == 0));
        rs_index_free(&m);

        /* A walk that only counts says none: the walk after it does. */
        rs_buf_reset(&said);
        o.count_only = true;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK_INT(st.skipped_repositories, 2);
        CHECK(said.len == 0);
        rs_index_free(&m);
        o.count_only = false;

        /* One named, trailing slash and all, is walked; the other is not. */
        o.include_repositories = include;
        o.ninclude_repositories = 1;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/srv/repo/packs/p") != NULL);
        CHECK(rs_index_find(&m, "/srv/old/data") == NULL);
        CHECK_INT(st.skipped_repositories, 1);
        rs_index_free(&m);
        o.include_repositories = NULL;
        o.ninclude_repositories = 0;

        /* An index from before: walked, as it was. */
        o.walk_repositories = true;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/srv/old/data") != NULL);
        CHECK_INT(st.skipped_repositories, 0);
        rs_index_free(&m);
        o.walk_repositories = false;

        /* A kept path inside one is reached all the same. */
        o.keep = keep;
        o.nkeep = 1;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/srv/repo/packs/p") != NULL);
        rs_index_free(&m);
        o.keep = NULL;
        o.nkeep = 0;

        o.repository = NULL;
        o.repository_ctx = NULL;
        rs_buf_free(&said);
        rs_test_rmtree(srv);
        free(srv);
    }

#ifndef _WIN32
    /* Unix's alone. */
    TEST_CASE("scan: sockets are never recorded");
    {
        struct sockaddr_un sun;
        char              *sock = rs_xasprintf("%s/etc/s", root);
        int                fd = socket(AF_UNIX, SOCK_STREAM, 0);

        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        if (fd >= 0 && strlen(sock) < sizeof(sun.sun_path))
        {
            memcpy(sun.sun_path, sock, strlen(sock));
            if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0)
            {
                rs_index_init(&m);
                CHECK(rs_scan(&o, &m, &st, &err));
                CHECK_INT(st.skipped_sockets, 1);
                CHECK(rs_index_find(&m, "/etc/s") == NULL);
                rs_index_free(&m);
                (void)unlink(sock);
            }
        }
        if (fd >= 0)
        {
            (void)close(fd);
        }
        free(sock);
    }

#endif
    TEST_CASE("scan: --verbose names what it skips");
    {
        char *out;
        char *errtext;

        o.verbose = true;
        CHECK_INT(rs_test_capture(quiet_scan, &o, &out, &errtext), 0);
        CHECK_CONTAINS(errtext, "skipped /tmp (ephemeral)");
        CHECK_CONTAINS(errtext, "skipped /var/cache (expendable)");
        free(out);
        free(errtext);
        o.verbose = false;
    }

    TEST_CASE("scan: unreadable paths are counted, not fatal");
    if (geteuid() != 0)
    {
        char *locked = rs_xasprintf("%s/etc/locked", root);
        char *secret = rs_xasprintf("%s/etc/secret", root);
        char *out;
        char *errtext;

        (void)mkdir(locked, 0700);
        rs_test_write(root, "etc/locked/inside", "x", 0644);
        (void)chmod(locked, 0);
        rs_test_write(root, "etc/secret", "s", 0600);
        (void)chmod(secret, 0);
        CHECK_INT(rs_test_capture(quiet_scan, &o, &out, &errtext), 2);
        CHECK_CONTAINS(errtext, "/etc/locked");
        CHECK_CONTAINS(errtext, "/etc/secret");
        free(out);
        free(errtext);
        rs_index_init(&m);
        rs_quiet = true;
        CHECK(rs_scan(&o, &m, &st, &err));
        rs_quiet = false;
        e = rs_index_find(&m, "/etc/secret");
        CHECK(e && e->hash_state == RS_HASH_UNREADABLE);
        CHECK(rs_index_find(&m, "/etc/locked") != NULL);
        rs_index_free(&m);
        (void)chmod(locked, 0700);
        (void)chmod(secret, 0600);
        free(locked);
        free(secret);
    }

    TEST_CASE("scan: hashing refuses anything but the file it was promised");
    {
        char        hex[RS_SHA256_HEX_SIZE];
        char       *etc = rs_xasprintf("%s/etc", root);
        int         dirfd = open(etc, O_RDONLY);
        struct stat st_hosts;
        struct stat st_empty;
        uint64_t    bytes = 0;

        CHECK(dirfd >= 0);
        CHECK(fstatat(dirfd, "hosts", &st_hosts, AT_SYMLINK_NOFOLLOW) == 0);
        CHECK(fstatat(dirfd, "empty", &st_empty, AT_SYMLINK_NOFOLLOW) == 0);
        CHECK(rs_hash_file_at(dirfd, "hosts", &st_hosts, hex, &bytes));
        CHECK_INT(bytes, 20);
        CHECK(rs_hash_file_at(dirfd, "hosts", NULL, hex, NULL));
        /* A different file than the stat described: swapped under us. */
        CHECK(!rs_hash_file_at(dirfd, "hosts", &st_empty, hex, NULL));
        CHECK_INT(errno, ESTALE);
        /* A symlink is not followed. */
        CHECK(!rs_hash_file_at(dirfd, "link", NULL, hex, NULL));
        /* A FIFO opens without blocking and is then refused. */
        CHECK(!rs_hash_file_at(dirfd, "fifo", NULL, hex, NULL));
        CHECK(!rs_hash_file_at(dirfd, "missing", NULL, hex, NULL));
        (void)close(dirfd);
        free(etc);
    }

    TEST_CASE("scan: nesting deeper than the limit is reported, not followed");
    {
        char *deep = rs_xasprintf("%s/etc/d1", root);
        char *p;
        char *errtext;
        char *out;

        (void)mkdir(deep, 0755);
        p = rs_xasprintf("%s/d2", deep);
        (void)mkdir(p, 0755);
        free(p);
        p = rs_xasprintf("%s/d2/d3", deep);
        (void)mkdir(p, 0755);
        free(p);
        /* Two levels below the root are entered -- /etc and /etc/d1 -- and the
         * directory at the third, /etc/d1/d2, is recorded but not entered. */
        o.max_depth = 2;
        CHECK_INT(rs_test_capture(quiet_scan, &o, &out, &errtext), 1);
        CHECK_CONTAINS(errtext, "/etc/d1/d2");
        free(out);
        free(errtext);
        rs_index_init(&m);
        rs_quiet = true;
        CHECK(rs_scan(&o, &m, &st, &err));
        rs_quiet = false;
        CHECK(rs_index_find(&m, "/etc/d1/d2") != NULL);
        CHECK(rs_index_find(&m, "/etc/d1/d2/d3") == NULL);
        rs_index_free(&m);
        o.max_depth = 0;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        CHECK(rs_index_find(&m, "/etc/d1/d2/d3") != NULL);
        rs_index_free(&m);
        free(deep);
    }

    TEST_CASE("scan: through a directory left out, to what a later rule keeps below it");
    {
        char           *tree = rs_test_tmpdir();
        struct rs_rules through;
        const char     *text = "ephemeral /**\n"
                               "expendable /home/*/Downloads\n"
                               "state /home/*/Downloads/contracts\n"
                               "state /home/*/Notes/**/keep\n"
                               "state stray\n";

        {
            static const char *const dirs[] = { "home", "home/bob", "home/bob/Downloads",
                                                "home/bob/Downloads/contracts",
                                                "home/bob/Notes", "home/bob/Notes/a",
                                                "home/bob/Notes/a/b", "home/bob/stray",
                                                "proc", "proc/1" };
            size_t                   k;

            for (k = 0; k < sizeof(dirs) / sizeof(dirs[0]); k++)
            {
                char *d = rs_xasprintf("%s/%s", tree, dirs[k]);

                CHECK(mkdir(d, 0755) == 0);
                free(d);
            }
        }
        rs_test_write(tree, "home/bob/Downloads/contracts/c.pdf", "c", 0644);
        rs_test_write(tree, "home/bob/Downloads/junk.iso", "j", 0644);
        rs_test_write(tree, "home/bob/Downloads/contracts.txt", "t", 0644);
        rs_test_write(tree, "home/bob/Notes/a/b/keep", "k", 0644);
        rs_test_write(tree, "home/bob/stray/x", "s", 0644);
        rs_test_write(tree, "proc/1/stray", "p", 0644);
        rs_rules_init(&through);
        CHECK(rs_rules_parse(&through, text, strlen(text), "t", &err));
        o.root = tree;
        o.rules = &through;
        rs_index_init(&m);
        CHECK(rs_scan(&o, &m, &st, &err));
        /* The way there, recorded as what it is, and what is kept. */
        e = rs_index_find(&m, "/home/bob/Downloads");
        CHECK(e && e->type == 'd' && e->cls == RS_CLASS_EXPENDABLE);
        e = rs_index_find(&m, "/home");
        CHECK(e && e->cls == RS_CLASS_EPHEMERAL);
        e = rs_index_find(&m, "/home/bob/Downloads/contracts/c.pdf");
        CHECK(e && e->cls == RS_CLASS_STATE && e->hash_state == RS_HASH_PRESENT);
        CHECK(rs_index_find(&m, "/home/bob/Notes/a/b/keep") != NULL);
        /* What a rule at any depth keeps, met on the way, is kept. */
        CHECK(rs_index_find(&m, "/home/bob/stray/x") != NULL);
        /* Nothing else: not the rest of it, not a file named like the way,
         * and not what only a rule at any depth would keep. */
        CHECK(rs_index_find(&m, "/home/bob/Downloads/junk.iso") == NULL);
        CHECK(rs_index_find(&m, "/home/bob/Downloads/contracts.txt") == NULL);
        CHECK(rs_index_find(&m, "/proc") == NULL);
        CHECK_INT(st.by_class[RS_CLASS_STATE], 5);
        rs_index_free(&m);

        /* A kept path reached the same way, ahead of the walk. */
        {
            const char *keep[] = { "/home/bob/Downloads/contracts/c.pdf" };

            o.keep = keep;
            o.nkeep = 1;
            o.count_only = true;
            rs_index_init(&m);
            CHECK(rs_scan(&o, &m, &st, &err));
            CHECK(st.bytes_hashed >= 2);
            rs_index_free(&m);
            o.count_only = false;
            o.keep = NULL;
            o.nkeep = 0;
        }
        o.rules = &rules;
        rs_rules_free(&through);
        rs_test_rmtree(tree);
        free(tree);
    }

    TEST_CASE("scan: a root that is not there, or not a directory");
    {
        char *file = rs_xasprintf("%s/etc/hosts", root);

        o.root = "/nonexistent/restate-root";
        rs_index_init(&m);
        rs_buf_reset(&err);
        CHECK(!rs_scan(&o, &m, &st, &err));
        CHECK_CONTAINS(err.data, "/nonexistent/restate-root");
        rs_index_free(&m);
        o.root = file;
        rs_buf_reset(&err);
        CHECK(!rs_scan(&o, &m, &st, &err));
        rs_index_free(&m);
        free(file);
    }

    rs_buf_free(&err);
    rs_rules_free(&rules);
    rs_test_rmtree(root);
    free(root);
}
