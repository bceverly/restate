/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "acl.h"
#include "chflags.h"
#include "fstab.h"
#include "glob.h"
#include "image.h"
#include "index.h"
#include "meta.h"
#include "packages.h"
#include "restore.h"
#include "rules.h"
#include "scan.h"
#include "test.h"

/* Writes `text` to dir/rel, making the directories on the way. */
static void put(const char *dir, const char *rel, const char *text)
{
    char  *path = rs_xasprintf("%s/%s", dir, rel);
    size_t i;
    int    fd;

    (void)mkdir(dir, 0755);
    for (i = strlen(dir) + 1; path[i] != '\0'; i++)
    {
        if (path[i] == '/')
        {
            path[i] = '\0';
            (void)mkdir(path, 0755);
            path[i] = '/';
        }
    }
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    if (fd >= 0)
    {
        CHECK(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
        (void)close(fd);
    }
    free(path);
}

static char *at(const char *dir, const char *rel)
{
    return rs_xasprintf("%s/%s", dir, rel);
}

/* Captures `tree` into `img`, and reads its index back as restore will. */
static void capture(const char *tree, const char *img, struct rs_index *ix)
{
    struct rs_rules        rules;
    struct rs_scan_opts    so;
    struct rs_scan_stats   st;
    struct rs_image_writer iw;
    struct rs_index        m;
    struct rs_buf          err;

    rs_rules_init(&rules);
    rs_buf_init(&err);
    rs_index_init(&m);
    memset(&so, 0, sizeof(so));
    so.root = tree;
    so.rules = &rules;
    so.hash = true;
    CHECK(rs_image_begin(&iw, img, &err));
    /* The accounts in the kit, as capture puts them there. */
    {
        static const char *const kit[] = { "/etc/passwd", "/etc/group", "/etc/shadow",
                                           "/etc/gshadow", "/etc/apt/" };

        iw.kit = kit;
        iw.nkit = sizeof(kit) / sizeof(kit[0]);
    }
    so.store = rs_image_store;
    so.store_ctx = &iw;
    CHECK(rs_scan(&so, &m, &st, &err));
    m.root = rs_xstrdup("/");
    CHECK(rs_image_finish(&iw, &m, &err));
    rs_index_free(&m);
    rs_index_init(ix);
    CHECK(rs_index_load(ix, img, &err));
    CHECK_STR(err.data ? err.data : "", "");
    rs_rules_free(&rules);
    rs_buf_free(&err);
}

/* An entry added to a loaded index, kept sorted. */
static struct rs_entry *add(struct rs_index *ix, const char *path, char type)
{
    struct rs_entry e;
    struct rs_buf   err;

    memset(&e, 0, sizeof(e));
    e.path = rs_xstrdup(path);
    e.type = type;
    e.mode = 0644;
    e.uid = (uint64_t)getuid();
    e.gid = (uint64_t)getgid();
    rs_index_add(ix, &e);
    rs_buf_init(&err);
    CHECK(rs_index_sort(ix, &err));
    rs_buf_free(&err);
    return (struct rs_entry *)(uintptr_t)rs_index_find(ix, path);
}

struct run {
    const char             *img;
    const struct rs_index  *ix;
    struct rs_restore_opts  o;
    struct rs_restore_stats st;
    bool                    ok;
    struct rs_buf           err;
};

static int run_restore(const void *arg)
{
    struct run *r = (struct run *)(uintptr_t)arg;

    rs_buf_init(&r->err);
    r->ok = rs_restore(r->img, r->ix, &r->o, &r->st, &r->err);
    return r->ok ? 0 : 1;
}

/* Restores `img` into `root` with `o`, what it printed in `out` and `errs`. */
static void restore_into(struct run *r, const char *img, const struct rs_index *ix,
                         const char *root, char **out, char **errs)
{
    r->img = img;
    r->ix = ix;
    r->o.root = root;
    (void)rs_test_capture(run_restore, r, out, errs);
}

static void parse(const char *text, struct rs_jval *v)
{
    struct rs_json_parser jp;
    struct rs_buf         err;

    memset(v, 0, sizeof(*v));
    rs_buf_init(&err);
    rs_json_init(&jp, text, strlen(text), &err);
    CHECK(rs_json_value(&jp, v));
    rs_buf_free(&err);
}

/* Which of the disks an image's fstab and crypttab name a machine has: one
 * whose /dev has a disk by UUID AAAA, and an LVM volume vg-root. */
static void test_fstab(void)
{
    static const char tables[] =
        "{\"fstab\": ["
        "{\"spec\": \"UUID=AAAA\", \"file\": \"/\", \"options\": \"defaults\"},"
        "{\"spec\": \"UUID=\\\"AAAA\\\"\", \"file\": \"/quoted\"},"
        "{\"spec\": \"UUID=D01E-8437\", \"file\": \"/boot/efi\", \"options\": \"umask=0077\"},"
        "{\"spec\": \"LABEL=gone\", \"file\": \"/data\", \"options\": \"rw,nofail\"},"
        "{\"spec\": \"PARTUUID=gone\", \"file\": \"/x\", \"options\": \"noauto\"},"
        "{\"spec\": \"PARTLABEL=gone\", \"file\": \"/y\", \"options\": \"nofailing\"},"
        "{\"spec\": \"/dev/mapper/vg-root\", \"file\": \"/srv\"},"
        "{\"spec\": \"/dev/mapper/cryptroot\", \"file\": \"/home\"},"
        "{\"spec\": \"/dev/sdz9\", \"file\": \"/old\"},"
        "{\"spec\": \"/dev/../etc/passwd\", \"file\": \"/p\"},"
        "{\"spec\": \"UUID=a/b\"},"
        "{\"spec\": \"server:/export\", \"file\": \"/mnt\", \"type\": \"nfs\"},"
        "{\"spec\": \"/swapfile\", \"file\": \"none\", \"type\": \"swap\"},"
        "{\"spec\": \"tmpfs\", \"file\": \"/tmp\"},"
        "{\"file\": \"/nospec\"}],"
        "\"crypttab\": ["
        "{\"name\": \"cryptroot\", \"device\": \"UUID=BBBB\", \"options\": \"luks\"},"
        "{\"name\": \"other\", \"device\": \"/dev/disk/by-uuid/AAAA\"},"
        "{\"name\": \"spare\", \"device\": \"UUID=CCCC\", \"options\": \"luks,noauto\"}]}";
    char          *dev = rs_test_tmpdir();
    struct rs_jval machine;
    struct rs_buf  why;

    TEST_CASE("restore: which disks an image's fstab and crypttab name that are not here");
    put(dev, "disk/by-uuid/AAAA", "");
    put(dev, "mapper/vg-root", "");
    parse(tables, &machine);
    rs_buf_init(&why);
    CHECK(rs_fstab_foreign(&machine, dev, &why));
    CHECK_STR(why.data ? why.data : "",
              "UUID=D01E-8437 (/boot/efi), PARTLABEL=gone (/y), /dev/sdz9 (/old), "
              "/dev/../etc/passwd (/p), UUID=a/b (?), UUID=BBBB (cryptroot)");
    rs_buf_free(&why);
    rs_jval_free(&machine);

    TEST_CASE("restore: an fstab and crypttab whose disks are all here");
    parse("{\"fstab\": [{\"spec\": \"UUID=AAAA\", \"file\": \"/\"},"
          "{\"spec\": \"/dev/mapper/open\", \"file\": \"/home\"}],"
          "\"crypttab\": [{\"name\": \"open\", \"device\": \"UUID=AAAA\"}]}", &machine);
    rs_buf_init(&why);
    CHECK(!rs_fstab_foreign(&machine, dev, &why));
    CHECK_INT(why.len, 0);
    rs_buf_free(&why);
    rs_jval_free(&machine);

    TEST_CASE("restore: a machine description with neither table");
    parse("{\"notes\": []}", &machine);
    rs_buf_init(&why);
    CHECK(!rs_fstab_foreign(&machine, dev, &why));
    rs_jval_free(&machine);
    parse("{\"fstab\": {}, \"crypttab\": \"x\"}", &machine);
    CHECK(!rs_fstab_foreign(&machine, dev, &why));
    rs_buf_free(&why);
    rs_jval_free(&machine);
    rs_test_rmtree(dev);
    free(dev);
}

/*
 * Whether fstat here says what utimensat set, to the nanosecond. QEMU's
 * s390x user-mode emulation, which CI runs the big-endian tests under, has
 * it drop the nanoseconds -- lstat and statx keep them -- so a file put back
 * with the very time captured never looks it to the restore that checks it
 * through its descriptor. A real kernel's fstat keeps them.
 */
static bool fstat_keeps_ns(const char *dir)
{
    char           *path = at(dir, "ns-probe");
    struct timespec ts[2] = { { 1000, 123456789 }, { 2000, 987654321 } };
    struct stat     st;
    struct rs_time  a;
    struct rs_time  m;
    struct rs_time  c;
    int             fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    bool            keeps = true;

    if (fd >= 0 && futimens(fd, ts) == 0 && fstat(fd, &st) == 0)
    {
        rs_stat_times(&st, &a, &m, &c);
        keeps = m.nsec == 987654321;
    }
    if (fd >= 0)
    {
        (void)close(fd);
        (void)unlink(path);
    }
    free(path);
    return keeps;
}

/* The files of `tree` the tests below put back over themselves, to whole
 * seconds: what is then captured is a time even a lossy fstat reads right. */
static void whole_seconds(const char *tree)
{
    static const char *const files[] = { "etc/hosts", "etc/app/key", "home/u/doc", "var/x/one" };
    size_t                   i;

    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++)
    {
        char           *path = at(tree, files[i]);
        struct timespec ts[2] = { { 1700000000, 0 }, { 1700000000, 0 } };

        CHECK(utimensat(AT_FDCWD, path, ts, 0) == 0);
        free(path);
    }
}

/* A symlink, in an index made by hand. */
static void add_link(struct rs_index *ix, const char *path, const char *target)
{
    struct rs_entry *e = add(ix, path, 'l');

    e->target = rs_xstrdup(target);
}

static void check_follow(const struct rs_index *ix, const char *pattern, const char *want,
                         size_t through)
{
    struct rs_restore_followed f;
    bool                       went = rs_restore_follow(ix, pattern, &f);

    CHECK(went == (want != NULL));
    CHECK_STR(f.pattern ? f.pattern : "(none)", want ? want : "(none)");
    CHECK_INT(f.nthrough, through);
    rs_restore_followed_free(&f);
}

static void test_follow(void)
{
    struct rs_index ix;
    char           *lit;

    TEST_CASE("restore: an include through the snapshot's symlinks");
    rs_index_init(&ix);
    (void)add(&ix, "/", 'd');
    (void)add(&ix, "/srv", 'd');
    (void)add(&ix, "/srv/a*b", 'd');
    (void)add(&ix, "/srv/a*b/f", 'f');
    add_link(&ix, "/srv/odd", "a*b");
    add_link(&ix, "/srv/up", "../srv/./odd");
    add_link(&ix, "/srv/top", "../../..");
    add_link(&ix, "/srv/empty", "");
    add_link(&ix, "/srv/self", "self");
    check_follow(&ix, "/srv/odd/f", "/srv/a\\*b/f", 1);
    check_follow(&ix, "/srv/up/*", "/srv/a\\*b/*", 2);
    check_follow(&ix, "/srv/odd/", NULL, 0);
    check_follow(&ix, "/srv/odd/**", "/srv/a\\*b/**", 1);
    check_follow(&ix, "/srv/./odd/../odd/f", "/srv/a\\*b/f", 1);
    check_follow(&ix, "/srv/top/srv", "/srv", 1);
    check_follow(&ix, "/srv/top/*", "/*", 1);
    check_follow(&ix, "/srv/empty/f", NULL, 0);
    check_follow(&ix, "/srv/self/f", NULL, 0);
    check_follow(&ix, "srv/odd/f", NULL, 0);
    check_follow(&ix, "/srv/od?/f", NULL, 0);
    check_follow(&ix, "/", NULL, 0);
    CHECK(rs_restore_matches(&ix, "/srv/a\\*b/f"));
    CHECK(!rs_restore_matches(&ix, "/srv/odd/f"));
    lit = rs_restore_literal("/a?b\\c*");
    CHECK_STR(lit, "/a\\?b\\\\c\\*");
    CHECK(rs_glob_match(lit, "/a?b\\c*"));
    CHECK(!rs_glob_match(lit, "/axb\\cd"));
    free(lit);
    rs_index_free(&ix);
}

void test_restore(void)
{
    char           *dir = rs_test_tmpdir();
    char           *tree = at(dir, "tree");
    char           *img = at(dir, "img.tar");
    struct rs_index ix;
    struct run      r;
    char           *out = NULL;
    char           *errs = NULL;
    char           *p;

    test_follow();
    put(tree, "etc/hosts", "127.0.0.1 localhost\n");
    put(tree, "etc/app/key", "secret\n");
    put(tree, "home/u/doc", "doc\n");
    put(tree, "var/x/one", "shared\n");
    p = at(tree, "var/x/one");
    {
        char *two = at(tree, "var/x/two");

        CHECK(link(p, two) == 0);
        free(two);
    }
    free(p);
    p = at(tree, "home/u/link");
    CHECK(symlink("../../etc/hosts", p) == 0);
    free(p);
    if (!fstat_keeps_ns(dir))
    {
        whole_seconds(tree);
    }
    capture(tree, img, &ix);

    TEST_CASE("restore: verbose, into an empty root");
    {
        char *root = at(dir, "a");

        CHECK(mkdir(root, 0755) == 0);
        memset(&r, 0, sizeof(r));
        r.o.verbose = true;
        restore_into(&r, img, &ix, root, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.files, 5);
        CHECK_INT(r.st.links, 1);
        CHECK_INT(r.st.symlinks, 1);
        CHECK_CONTAINS(out, "restore /etc/app/key\n");
        CHECK_CONTAINS(out, "link /var/x/two\n");
        p = at(root, "etc/app/key");
        CHECK(access(p, F_OK) == 0);
        free(p);
        rs_buf_free(&r.err);
        free(out);
        free(errs);

        TEST_CASE("restore: again, over what is there");
        {
            char                  *hosts = at(root, "etc/hosts");
            char                  *key = at(root, "etc/app/key");
            const struct rs_entry *ke = rs_index_find(&ix, "/etc/app/key");
            struct timespec        ts[2];
            struct stat            before;
            struct stat            after;
            struct stat            linked;
            struct rs_buf          text;
            int                    fd;

            CHECK(stat(hosts, &before) == 0);
            {
                char *one = at(root, "var/x/one");

                CHECK(stat(one, &linked) == 0);
                free(one);
            }
            /* /etc/app/key changed, but its size and time kept: the time
             * alone is no proof, so it is put back. /etc/hosts given another
             * mode: in place, its mode put back. */
            fd = open(key, O_WRONLY);
            CHECK(fd >= 0);
            CHECK(write(fd, "SECRET\n", 7) == 7);
            (void)close(fd);
            ts[0].tv_sec = 0;
            ts[0].tv_nsec = UTIME_OMIT;
            ts[1].tv_sec = (time_t)ke->mtime.sec;
            ts[1].tv_nsec = (long)ke->mtime.nsec;
            CHECK(utimensat(AT_FDCWD, key, ts, 0) == 0);
            CHECK(chmod(hosts, 0600) == 0);
            memset(&r, 0, sizeof(r));
            r.o.verbose = true;
            restore_into(&r, img, &ix, root, &out, &errs);
            CHECK(r.ok);
            CHECK_INT(r.st.files, 5);
            CHECK_INT(r.st.failed, 0);
            /* /etc/hosts, /home/u/doc, and /var/x/one and /var/x/two, which
             * are one file with both its names already; not the key, of
             * another content. */
            CHECK_INT(r.st.unchanged, 4);
            CHECK_CONTAINS(out, "leave as it is /etc/hosts\n");
            CHECK_CONTAINS(out, "restore /etc/app/key\n");
            CHECK_CONTAINS(out, "leave as it is /var/x/two\n");
            CHECK(strstr(out, "link /var/x/two\n") == NULL);
            {
                char       *one = at(root, "var/x/one");
                char       *two = at(root, "var/x/two");
                struct stat a;
                struct stat b;

                CHECK(stat(one, &a) == 0 && stat(two, &b) == 0);
                CHECK(a.st_ino == b.st_ino);
                CHECK(a.st_ino == linked.st_ino);
                CHECK_INT(a.st_nlink, 2);
                free(one);
                free(two);
            }
            CHECK(stat(hosts, &after) == 0);
            CHECK(after.st_ino == before.st_ino);
            CHECK_INT(after.st_mode & 07777, 0644);
            rs_buf_init(&text);
            CHECK(rs_read_beneath(root, "/etc/app/key", 64, &text));
            CHECK_STR(text.data ? text.data : "", "secret\n");
            rs_buf_free(&text);
            rs_buf_free(&r.err);
            free(out);
            free(errs);
            free(hosts);
            free(key);
        }

        TEST_CASE("restore: again, over a linked file with a name the image does not give it");
        {
            char       *one = at(root, "var/x/one");
            char       *two = at(root, "var/x/two");
            char       *three = at(root, "var/x/three");
            struct stat a;
            struct stat b;
            struct stat c;

            /* A third name: the file is not the image's as it stands, and
             * the third, not in the image, keeps what it had. */
            CHECK(link(one, three) == 0);
            memset(&r, 0, sizeof(r));
            r.o.verbose = true;
            restore_into(&r, img, &ix, root, &out, &errs);
            CHECK(r.ok);
            CHECK_INT(r.st.failed, 0);
            CHECK_INT(r.st.unchanged, 3);
            CHECK_CONTAINS(out, "restore /var/x/two\n");
            CHECK_CONTAINS(out, "link /var/x/two\n");
            CHECK(stat(one, &a) == 0 && stat(two, &b) == 0 && stat(three, &c) == 0);
            CHECK(a.st_ino == b.st_ino);
            CHECK(a.st_ino != c.st_ino);
            CHECK_INT(a.st_nlink, 2);
            CHECK_INT(c.st_nlink, 1);
            rs_buf_free(&r.err);
            free(out);
            free(errs);
            free(one);
            free(two);
            free(three);
        }
        free(root);
    }

    TEST_CASE("restore: a dry run where nothing exists yet");
    {
        char *root = at(dir, "dry");

        CHECK(mkdir(root, 0755) == 0);
        memset(&r, 0, sizeof(r));
        r.o.dry_run = true;
        restore_into(&r, img, &ix, root, &out, &errs);
        CHECK(r.ok);
        CHECK_CONTAINS(out, "would restore /home/u/link\n");
        CHECK_CONTAINS(out, "would link /var/x/two\n");
        CHECK_CONTAINS(out, "would restore /etc\n");
        p = at(root, "etc");
        CHECK(access(p, F_OK) != 0);
        free(p);
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        free(root);
    }

    TEST_CASE("restore: programs of another processor, a package's left as this one's has it");
    {
        char            *root = at(dir, "arch");
        struct rs_entry *key = (struct rs_entry *)(uintptr_t)rs_index_find(&ix, "/etc/app/key");
        struct rs_entry *doc = (struct rs_entry *)(uintptr_t)rs_index_find(&ix, "/home/u/doc");

        CHECK(mkdir(root, 0755) == 0 && key && doc);
        if (key && doc)
        {
            /* As the index would say of programs captured on IBM Z, one of
             * them a package's. */
            key->arch = "s390x";
            doc->arch = "s390x";
            doc->package = rs_xstrdup("docs");
            memset(&r, 0, sizeof(r));
            r.o.verbose = true;
            r.o.arch = "x86_64";
            restore_into(&r, img, &ix, root, &out, &errs);
            CHECK(r.ok);
            CHECK_INT(r.st.other_arch, 1);
            CHECK_INT(r.st.other_arch_left, 1);
            CHECK_CONTAINS(out, "leave as this processor's package has it /home/u/doc\n");
            CHECK_CONTAINS(out, "restore /etc/app/key\n");
            p = at(root, "home/u/doc");
            CHECK(access(p, F_OK) != 0);
            free(p);
            rs_buf_free(&r.err);
            free(out);
            free(errs);
            /* The same processor in another spelling is no other. */
            memset(&r, 0, sizeof(r));
            r.o.dry_run = true;
            r.o.arch = "s390x";
            restore_into(&r, img, &ix, root, &out, &errs);
            CHECK_INT(r.st.other_arch + r.st.other_arch_left, 0);
            rs_buf_free(&r.err);
            free(out);
            free(errs);
            key->arch = NULL;
            doc->arch = NULL;
            free(doc->package);
            doc->package = NULL;
        }
        free(root);
    }

    TEST_CASE("restore: identity left out, a hard link to it too");
    {
        char  *root = at(dir, "as");
        bool  *leave = rs_xcalloc(ix.count, sizeof(*leave));
        size_t i;

        for (i = 0; i < ix.count; i++)
        {
            leave[i] = strcmp(ix.entries[i].path, "/etc/app/key") == 0 ||
                       strcmp(ix.entries[i].path, "/var/x/two") == 0;
        }
        CHECK(mkdir(root, 0755) == 0);
        memset(&r, 0, sizeof(r));
        r.o.leave = leave;
        restore_into(&r, img, &ix, root, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.identity, 2);
        CHECK_INT(r.st.excluded, 0);
        CHECK_INT(r.st.links, 0);
        p = at(root, "etc/app/key");
        CHECK(access(p, F_OK) != 0);
        free(p);
        p = at(root, "var/x/two");
        CHECK(access(p, F_OK) != 0);
        free(p);
        p = at(root, "var/x/one");
        CHECK(access(p, F_OK) == 0);
        free(p);
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        free(leave);
        free(root);
    }

    TEST_CASE("restore: what is in the way");
    {
        char *root = at(dir, "way");
        char *hosts = at(root, "etc/hosts");
        char *home = at(root, "home");

        /* A directory where a file goes stays; a file where a directory
         * goes is replaced. */
        put(root, "etc/hosts/inside", "x");
        CHECK(mkdir(root, 0755) == 0 || access(root, F_OK) == 0);
        put(root, "placeholder", "x");
        {
            int fd = open(home, O_WRONLY | O_CREAT, 0644);

            CHECK(fd >= 0);
            if (fd >= 0)
            {
                (void)close(fd);
            }
        }
        memset(&r, 0, sizeof(r));
        restore_into(&r, img, &ix, root, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.failed, 1);
        CHECK_CONTAINS(errs, "/etc/hosts: a directory is in the way; left as it is");
        {
            struct stat st;

            CHECK(stat(home, &st) == 0 && S_ISDIR(st.st_mode));
        }
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        free(hosts);
        free(home);
        free(root);
    }

    if (geteuid() != 0)
    {
        TEST_CASE("restore: a directory it cannot write to");
        {
            char *root = at(dir, "ro");
            char *etc = at(root, "etc");

            put(root, "etc/placeholder", "x");
            CHECK(chmod(etc, 0500) == 0);
            memset(&r, 0, sizeof(r));
            restore_into(&r, img, &ix, root, &out, &errs);
            CHECK(r.ok);
            CHECK(r.st.failed >= 1);
            CHECK_CONTAINS(errs, "/etc/hosts: Permission denied");
            CHECK(chmod(etc, 0755) == 0);
            rs_buf_free(&r.err);
            free(out);
            free(errs);
            free(etc);
            free(root);
        }
    }

    TEST_CASE("restore: what the index says that the image does not bear out");
    {
        char            *root = at(dir, "odd");
        struct rs_entry *e;

        CHECK(mkdir(root, 0755) == 0);
        /* Unreadable when it was captured: what is stored is not the file. */
        e = (struct rs_entry *)(uintptr_t)rs_index_find(&ix, "/home/u/doc");
        CHECK(e != NULL);
        if (e)
        {
            e->hash_state = RS_HASH_UNREADABLE;
        }
        /* Stored, says the index; not in the image. */
        e = add(&ix, "/home/u/ghost", 'f');
        e->stored = rs_xstrdup("restate/files/home/u/ghost");
        e->hash_state = RS_HASH_PRESENT;
        /* An owner only root can give, where this is not root. */
        e = (struct rs_entry *)(uintptr_t)rs_index_find(&ix, "/etc/hosts");
        if (e && geteuid() != 0)
        {
            e->uid = 0;
        }
        /* Only in the cloud when it was captured: its provider's to put
         * back, neither refused nor missing. */
        e = add(&ix, "/home/u/remote.docx", 'f');
        e->hash_state = RS_HASH_CLOUD;
        e->size = 27;
        /* A device node, which only root can make. */
        e = add(&ix, "/home/u/dev", 'c');
        e->rdev = 0x0103;
        memset(&r, 0, sizeof(r));
        restore_into(&r, img, &ix, root, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.refused, 1);
        CHECK_CONTAINS(errs, "/home/u/doc: it could not be read when it was captured; "
                             "not put back");
        CHECK_INT(r.st.missing, 1);
        CHECK_CONTAINS(errs, "/home/u/ghost: the index says the image holds it, and it does not");
        CHECK_INT(r.st.cloud_only, 1);
        CHECK(strstr(errs, "remote.docx") == NULL);
        if (geteuid() != 0)
        {
            CHECK(r.st.owners >= 1);
            CHECK(r.st.failed >= 1);
        }
        rs_buf_free(&r.err);
        free(out);
        free(errs);

        TEST_CASE("restore: excluded, and an excluded hard link");
        memset(&r, 0, sizeof(r));
        {
            static const char *const ex[] = { "/home/u", "/var/x/two" };

            r.o.exclude = ex;
            r.o.nexclude = 2;
            restore_into(&r, img, &ix, root, &out, &errs);
        }
        CHECK(r.ok);
        CHECK_INT(r.st.links, 0);
        CHECK(r.st.excluded >= 3);
        CHECK_INT(r.st.missing, 0);
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        free(root);
    }

    TEST_CASE("restore: one directory back, and the directories it is in, with the plan");
    {
        /* /etc/app, which the cases above leave as captured. */
        static const char *const in[] = { "/etc/app" };
        char                    *root = at(dir, "inc");
        struct rs_jval           plan;
        size_t                   i;
        bool                     has_doc = false;
        bool                     has_hosts = false;

        CHECK(mkdir(root, 0755) == 0);
        memset(&r, 0, sizeof(r));
        memset(&plan, 0, sizeof(plan));
        rs_jval_set_array(&plan);
        r.o.include = in;
        r.o.ninclude = 1;
        r.o.plan = &plan;
        r.o.plan_max = 2;
        r.o.dry_run = true;
        restore_into(&r, img, &ix, root, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.missing, 0);
        CHECK(r.st.planned >= 3);
        CHECK_INT(plan.n, 2);
        free(out);
        free(errs);
        rs_buf_free(&r.err);
        rs_jval_free(&plan);
        memset(&r, 0, sizeof(r));
        memset(&plan, 0, sizeof(plan));
        rs_jval_set_array(&plan);
        r.o.include = in;
        r.o.ninclude = 1;
        r.o.plan = &plan;
        r.o.plan_max = 100;
        restore_into(&r, img, &ix, root, &out, &errs);
        CHECK(r.ok);
        for (i = 0; i < plan.n; i++)
        {
            has_doc = has_doc || strcmp(plan.items[i].s, "/etc/app/key") == 0;
            has_hosts = has_hosts || strcmp(plan.items[i].s, "/etc/hosts") == 0;
        }
        CHECK(has_doc && !has_hosts);
        CHECK(r.st.excluded >= 4);
        CHECK_INT(r.st.missing, 0);
        p = at(root, "etc/app/key");
        CHECK(access(p, F_OK) == 0);
        free(p);
        p = at(root, "etc/hosts");
        CHECK(access(p, F_OK) != 0);
        free(p);
        rs_jval_free(&plan);
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        free(root);
    }

    TEST_CASE("restore: a plan, from the index alone, says what a dry run does");
    {
        static const char *const in[] = { "/etc/app" };
        char                    *root = at(dir, "planned");
        char                    *gone = at(dir, "no-such-image.tar");
        struct rs_restore_stats  dry;
        struct rs_entry         *key = (struct rs_entry *)rs_index_find(&ix, "/etc/app/key");

        CHECK(mkdir(root, 0755) == 0);
        memset(&r, 0, sizeof(r));
        r.o.include = in;
        r.o.ninclude = 1;
        r.o.dry_run = true;
        restore_into(&r, img, &ix, root, &out, &errs);
        CHECK(r.ok);
        dry = r.st;
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        /* The image is not even opened: there is none. */
        memset(&r, 0, sizeof(r));
        r.o.include = in;
        r.o.ninclude = 1;
        r.o.dry_run = true;
        r.o.index_only = true;
        restore_into(&r, gone, &ix, root, &out, &errs);
        CHECK(r.ok);
        CHECK(dry.files > 0);
        CHECK_INT(r.st.files, dry.files);
        CHECK_INT(r.st.bytes, dry.bytes);
        CHECK_INT(r.st.planned, dry.planned);
        /* And /home/u/ghost, which the index has and the image does not:
         * what only reading the image finds, a plan cannot know. */
        CHECK_INT(r.st.excluded, dry.excluded + 1);
        CHECK_INT(r.st.missing, 0);
        CHECK(!r.st.merged);
        CHECK_CONTAINS(out ? out : "", "would restore /etc/app/key");
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        /* A file the capture could not read is not planned. */
        CHECK(key != NULL);
        if (key)
        {
            key->hash_state = RS_HASH_UNREADABLE;
            memset(&r, 0, sizeof(r));
            r.o.include = in;
            r.o.ninclude = 1;
            r.o.dry_run = true;
            r.o.index_only = true;
            restore_into(&r, gone, &ix, root, &out, &errs);
            CHECK(r.ok);
            CHECK_INT(r.st.refused, 1);
            CHECK_INT(r.st.files, dry.files - 1);
            CHECK_CONTAINS(errs ? errs : "", "could not be read when it was captured");
            key->hash_state = RS_HASH_PRESENT;
            rs_buf_free(&r.err);
            free(out);
            free(errs);
        }
        p = at(root, "etc");
        CHECK(access(p, F_OK) != 0);
        free(p);
        free(gone);
        free(root);
    }

    TEST_CASE("restore: owners by name, through merged accounts");
    {
        char            *atree = at(dir, "atree");
        char            *aimg = at(dir, "aimg.tar");
        char            *root = at(dir, "aroot");
        char            *text;
        char            *doc = at(root, "home/u/doc");
        struct rs_index  aix;
        struct rs_entry *e;
        struct stat      st;
        const char      *me = getenv("USER") ? getenv("USER") : "nobody"; /* Flawfinder: ignore */

        /* The image's accounts give this user 4242; the system's, its own. */
        text = rs_xasprintf("root:x:0:0:root:/root:/bin/sh\n%s:x:4242:4242::/home/u:/bin/sh\n", me);
        put(atree, "etc/passwd", text);
        free(text);
        put(atree, "etc/group", "root:x:0:\n");
        put(atree, "etc/apt/sources.list", "deb http://archive.example.com/ubuntu stable main\n");
        put(atree, "home/u/doc", "doc\n");
        capture(atree, aimg, &aix);
        text = rs_xasprintf("root:x:0:0:root:/root:/bin/sh\n%s:x:%lu:%lu::/home/u:/bin/sh\n", me,
                            (unsigned long)getuid(), (unsigned long)getgid());
        put(root, "etc/passwd", text);
        free(text);
        put(root, "etc/group", "root:x:0:\n");
        e = (struct rs_entry *)(uintptr_t)rs_index_find(&aix, "/home/u/doc");
        CHECK(e != NULL);
        if (e)
        {
            free(e->user);
            e->user = rs_xstrdup(me);
            e->uid = 4242;
        }
        memset(&r, 0, sizeof(r));
        restore_into(&r, aimg, &aix, root, &out, &errs);
        CHECK(r.ok);
        CHECK(r.st.merged);
        CHECK(stat(doc, &st) == 0 && st.st_uid == getuid());
        rs_buf_free(&r.err);
        free(out);
        free(errs);

        /* By number, 4242: only root can give a file to it. */
        if (geteuid() != 0)
        {
            memset(&r, 0, sizeof(r));
            r.o.numeric_owner = true;
            restore_into(&r, aimg, &aix, root, &out, &errs);
            CHECK(r.ok);
            CHECK(!r.st.merged);
            CHECK(r.st.owners >= 1);
            rs_buf_free(&r.err);
            free(out);
            free(errs);
        }

        TEST_CASE("restore: the kit alone, before the packages: not the accounts");
        {
            char *kroot = at(dir, "kroot");
            char *f;

            CHECK(mkdir(kroot, 0755) == 0);
            memset(&r, 0, sizeof(r));
            r.o.kit = true;
            restore_into(&r, aimg, &aix, kroot, &out, &errs);
            CHECK(r.ok);
            CHECK_INT(r.st.files, 1);
            CHECK_INT(r.st.missing, 0);
            CHECK_INT(r.st.refused, 0);
            f = at(kroot, "etc/apt/sources.list");
            CHECK(access(f, F_OK) == 0);
            free(f);
            f = at(kroot, "etc/passwd");
            CHECK(access(f, F_OK) != 0);
            free(f);
            f = at(kroot, "home/u/doc");
            CHECK(access(f, F_OK) != 0);
            free(f);
            rs_buf_free(&r.err);
            free(out);
            free(errs);
            free(kroot);
        }
        rs_index_free(&aix);
        free(doc);
        free(root);
        free(aimg);
        free(atree);
    }

    TEST_CASE("restore: extended attributes, an ACL's users mapped by name");
    {
        char            *xtree = at(dir, "xtree");
        char            *ximg = at(dir, "ximg.tar");
        char            *root = at(dir, "xroot");
        char            *file = at(xtree, "home/u/doc");
        char            *text;
        struct rs_index  xix;
        struct rs_entry *e;
        const char      *me = getenv("USER") ? getenv("USER") : "nobody"; /* Flawfinder: ignore */
        /* version 2; USER_OBJ, USER 4242, GROUP_OBJ, MASK, OTHER */
        unsigned char    acl[] = {
            2, 0, 0, 0,
            0x01, 0, 6, 0, 0xff, 0xff, 0xff, 0xff,
            0x02, 0, 4, 0, 0x92, 0x10, 0, 0,
            0x04, 0, 4, 0, 0xff, 0xff, 0xff, 0xff,
            0x10, 0, 4, 0, 0xff, 0xff, 0xff, 0xff,
            0x20, 0, 4, 0, 0xff, 0xff, 0xff, 0xff,
        };
        struct rs_xattr  set[2];
        size_t           failed;
        int              fd;

        text = rs_xasprintf("root:x:0:0:root:/root:/bin/sh\n%s:x:4242:4242::/home/u:/bin/sh\n", me);
        put(xtree, "etc/passwd", text);
        free(text);
        put(xtree, "etc/group", "root:x:0:\n");
        put(xtree, "home/u/doc", "doc\n");
        set[0].name = (char *)(uintptr_t)"user.color";
        set[0].value = (unsigned char *)(uintptr_t)"blue";
        set[0].len = 4;
        set[1].name = (char *)(uintptr_t)"system.posix_acl_access";
        set[1].value = acl;
        set[1].len = sizeof(acl);
        fd = open(file, O_RDONLY);
        failed = fd >= 0 ? rs_xattr_write(fd, set, 2) : 2;
        if (fd >= 0)
        {
            (void)close(fd);
        }
        capture(xtree, ximg, &xix);
        e = (struct rs_entry *)(uintptr_t)rs_index_find(&xix, "/home/u/doc");
        CHECK(e != NULL);
        /* Where this filesystem keeps attributes at all, they are recorded. */
        CHECK(e && e->nxattrs == 2 - failed);
        if (e)
        {
            free(e->user);
            e->user = rs_xstrdup(me);
            e->uid = 4242;
        }
        text = rs_xasprintf("root:x:0:0:root:/root:/bin/sh\n%s:x:%lu:%lu::/home/u:/bin/sh\n", me,
                            (unsigned long)getuid(), (unsigned long)getgid());
        put(root, "etc/passwd", text);
        free(text);
        put(root, "etc/group", "root:x:0:\n");
        memset(&r, 0, sizeof(r));
        restore_into(&r, ximg, &xix, root, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.xattrs, 0);
        {
            char            *doc = at(root, "home/u/doc");
            struct rs_xattr *got = NULL;
            size_t           n = 0;
            size_t           i;

            fd = open(doc, O_RDONLY);
            CHECK(fd >= 0 && rs_xattr_read(fd, &got, &n));
            CHECK_INT(n, 2 - failed);
            for (i = 0; i < n; i++)
            {
                if (rs_xattr_is_acl(got[i].name) && got[i].len == sizeof(acl))
                {
                    /* 4242 was this user's number in the image's accounts;
                     * the system's gives the user its own. */
                    unsigned long id = (unsigned long)got[i].value[16] |
                                       ((unsigned long)got[i].value[17] << 8) |
                                       ((unsigned long)got[i].value[18] << 16) |
                                       ((unsigned long)got[i].value[19] << 24);

                    CHECK_INT(id, (unsigned long)getuid());
                }
            }
            rs_xattr_free(got, n);
            if (fd >= 0)
            {
                (void)close(fd);
            }
            free(doc);
        }
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        rs_index_free(&xix);
        free(file);
        free(root);
        free(ximg);
        free(xtree);
    }

    TEST_CASE("restore: file flags, set last");
    {
        char            *ft = at(dir, "flagtree");
        char            *fimg = at(dir, "flags.tar");
        char            *froot = at(dir, "flagroot");
        char            *fp;
        struct rs_index  fix;
        struct stat      fst;
        int              fd;

        CHECK(mkdir(ft, 0755) == 0);
        put(ft, "etc/locked", "kept as it is\n");
        put(ft, "var/empty/.keep", "");
        rs_chflags_pretend(true);
        fp = at(ft, "etc/locked");
        fd = open(fp, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0 && rs_chflags_set(fd, RS_CHF_SCHG | RS_CHF_NODUMP) == 0);
        (void)close(fd);
        free(fp);
        fp = at(ft, "var/empty");
        fd = open(fp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        CHECK(fd >= 0 && rs_chflags_set(fd, RS_CHF_SCHG) == 0);
        (void)close(fd);
        free(fp);
        capture(ft, fimg, &fix);
        CHECK(fix.records_flags);
        CHECK_INT(rs_index_find(&fix, "/etc/locked")->flags, RS_CHF_SCHG | RS_CHF_NODUMP);
        CHECK_INT(rs_index_find(&fix, "/var/empty")->flags, RS_CHF_SCHG);
        CHECK_INT(rs_index_find(&fix, "/etc")->flags, 0);

        CHECK(mkdir(froot, 0755) == 0);
        memset(&r, 0, sizeof(r));
        restore_into(&r, fimg, &fix, froot, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.flags, 0);
        fp = at(froot, "etc/locked");
        CHECK(stat(fp, &fst) == 0);
        CHECK_INT(rs_chflags_of(&fst), RS_CHF_SCHG | RS_CHF_NODUMP);
        free(fp);
        fp = at(froot, "var/empty");
        CHECK(stat(fp, &fst) == 0);
        CHECK_INT(rs_chflags_of(&fst), RS_CHF_SCHG);
        free(fp);
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        rs_chflags_pretend(false);

#if !defined(__FreeBSD__) && !defined(__OpenBSD__) && !defined(__NetBSD__) && \
    !defined(__APPLE__)
        TEST_CASE("restore: file flags, where the system has none");
        rs_test_rmtree(froot);
        CHECK(mkdir(froot, 0755) == 0);
        memset(&r, 0, sizeof(r));
        restore_into(&r, fimg, &fix, froot, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.flags, 2);
        CHECK(r.st.flags_none);
        rs_buf_free(&r.err);
        free(out);
        free(errs);
#endif
        rs_index_free(&fix);
        free(ft);
        free(fimg);
        free(froot);
    }

    TEST_CASE("restore: NFSv4 and macOS ACLs, after the mode");
    {
        char           *at_ = at(dir, "acltree");
        char           *aimg = at(dir, "acl.tar");
        char           *aroot = at(dir, "aclroot");
        char           *fp;
        char           *text = NULL;
        struct rs_index aix;
        int             fd;

        CHECK(mkdir(at_, 0755) == 0);
        put(at_, "srv/share/report", "quarterly\n");
        put(at_, "srv/share/plain", "no ACL\n");
        rs_acl_pretend(true);
        fp = at(at_, "srv/share/report");
        fd = open(fp, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0 && rs_acl_set(fd, "group:=4242:read_data::allow,everyone@::write_data::deny",
                                    NULL, NULL) == 0);
        (void)close(fd);
        free(fp);
        fp = at(at_, "srv/share");
        fd = open(fp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        CHECK(fd >= 0 && rs_acl_set(fd, "owner@::read_data/write_data:file_inherit:allow", NULL,
                                    NULL) == 0);
        (void)close(fd);
        free(fp);
        capture(at_, aimg, &aix);
        CHECK(aix.records_acls);
        CHECK_STR(rs_index_find(&aix, "/srv/share/report")->acl,
                  "group:=4242:read_data::allow,everyone@::write_data::deny");
        CHECK_STR(rs_index_find(&aix, "/srv/share")->acl,
                  "owner@::read_data/write_data:file_inherit:allow");
        CHECK(rs_index_find(&aix, "/srv/share/plain")->acl == NULL);

        /* One there already, as a directory's might have passed on, is
         * taken off where the image's had none. */
        CHECK(mkdir(aroot, 0755) == 0);
        put(aroot, "srv/share/plain", "no ACL\n");
        fp = at(aroot, "srv/share/plain");
        fd = open(fp, O_RDONLY | O_CLOEXEC);
        CHECK(fd >= 0 && rs_acl_set(fd, "everyone@::read_data:inherited:allow", NULL, NULL) == 0);
        (void)close(fd);
        free(fp);
        memset(&r, 0, sizeof(r));
        restore_into(&r, aimg, &aix, aroot, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.acls, 0);
        fp = at(aroot, "srv/share/report");
        fd = open(fp, O_RDONLY | O_CLOEXEC);
        text = NULL;
        CHECK(fd >= 0 && rs_acl_read(fd, &text));
        CHECK_STR(text ? text : "", "group:=4242:read_data::allow,everyone@::write_data::deny");
        free(text);
        (void)close(fd);
        free(fp);
        fp = at(aroot, "srv/share");
        fd = open(fp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        text = NULL;
        CHECK(fd >= 0 && rs_acl_read(fd, &text));
        CHECK_STR(text ? text : "", "owner@::read_data/write_data:file_inherit:allow");
        free(text);
        (void)close(fd);
        free(fp);
        fp = at(aroot, "srv/share/plain");
        fd = open(fp, O_RDONLY | O_CLOEXEC);
        text = NULL;
        text = NULL;
        CHECK(fd >= 0 && rs_acl_read(fd, &text));
        CHECK(text == NULL);
        free(text);
        (void)close(fd);
        free(fp);
        rs_buf_free(&r.err);
        free(out);
        free(errs);

        TEST_CASE("restore: an ACL that cannot be set is counted");
        rs_test_rmtree(aroot);
        CHECK(mkdir(aroot, 0755) == 0);
        free(rs_index_find(&aix, "/srv/share/report")->acl);
        ((struct rs_entry *)(uintptr_t)rs_index_find(&aix, "/srv/share/report"))->acl =
            rs_xstrdup("owner@::fly::allow");
        memset(&r, 0, sizeof(r));
        r.o.verbose = true;
        restore_into(&r, aimg, &aix, aroot, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.acls, 1);
        CHECK(!r.st.acls_none);
        CHECK(strstr(errs, "srv/share/report: its ACL could not be set") != NULL);
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        rs_acl_pretend(false);

#if !defined(__FreeBSD__) && !defined(__NetBSD__) && !defined(__APPLE__)
        TEST_CASE("restore: ACLs, where the system has none");
        rs_test_rmtree(aroot);
        CHECK(mkdir(aroot, 0755) == 0);
        memset(&r, 0, sizeof(r));
        restore_into(&r, aimg, &aix, aroot, &out, &errs);
        CHECK(r.ok);
        CHECK_INT(r.st.acls, 2);
        CHECK(r.st.acls_none);
        rs_buf_free(&r.err);
        free(out);
        free(errs);
#endif
        rs_index_free(&aix);
        free(at_);
        free(aimg);
        free(aroot);
    }

    TEST_CASE("restore: images it cannot read");
    {
        char *root = at(dir, "bad");
        char *cut = at(dir, "cut.tar");
        char *bare = at(dir, "bare.tar");
        char *cmd;

        CHECK(mkdir(root, 0755) == 0);
        memset(&r, 0, sizeof(r));
        restore_into(&r, "/nonexistent/img.tar", &ix, root, &out, &errs);
        CHECK(!r.ok);
        CHECK_CONTAINS(r.err.data, "/nonexistent/img.tar");
        rs_buf_free(&r.err);
        free(out);
        free(errs);

        memset(&r, 0, sizeof(r));
        restore_into(&r, img, &ix, "/nonexistent/root", &out, &errs);
        CHECK(!r.ok);
        CHECK_CONTAINS(r.err.data, "/nonexistent/root");
        rs_buf_free(&r.err);
        free(out);
        free(errs);

        /* Cut short in the files part: copied here, not with head -c, which
         * OpenBSD's head does not have. */
        {
            struct stat st;
            int         in = open(img, O_RDONLY);
            int         to = open(cut, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            char        chunk[4096];
            off_t       left;

            CHECK(stat(img, &st) == 0 && in >= 0 && to >= 0);
            left = st.st_size - 2048;
            while (in >= 0 && to >= 0 && left > 0)
            {
                size_t  want = left < (off_t)sizeof(chunk) ? (size_t)left : sizeof(chunk);
                ssize_t n = read(in, chunk, want);

                if (n <= 0 || write(to, chunk, (size_t)n) != n)
                {
                    break;
                }
                left -= n;
            }
            if (in >= 0)
            {
                (void)close(in);
            }
            if (to >= 0)
            {
                (void)close(to);
            }
        }
        memset(&r, 0, sizeof(r));
        restore_into(&r, cut, &ix, root, &out, &errs);
        CHECK(!r.ok);
        rs_buf_free(&r.err);
        free(out);
        free(errs);

        /* An outer archive with no files part. */
        cmd = rs_xasprintf("cd '%s' && mkdir -p b && cd b && tar -xf ../img.tar && "
                           "tar -cf ../bare.tar restate/index.json.gz", dir);
        CHECK(system(cmd) == 0);
        free(cmd);
        memset(&r, 0, sizeof(r));
        restore_into(&r, bare, &ix, root, &out, &errs);
        CHECK(!r.ok);
        CHECK_CONTAINS(r.err.data, "there is no restate/files.tar.gz in it");
        rs_buf_free(&r.err);
        free(out);
        free(errs);
        free(cut);
        free(bare);
        free(root);
    }

    rs_index_free(&ix);
    rs_test_rmtree(dir);
    free(tree);
    free(img);
    free(dir);
    test_fstab();
}
