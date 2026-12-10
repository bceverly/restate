/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cmd.h"
#include "image.h"
#include "index.h"
#include "json.h"
#include "mounts.h"
#include "repo.h"
#include "restore.h"
#include "rules.h"
#include "run.h"
#include "scan.h"
#include "test.h"

static int run(const void *arg)
{
    return rs_cmd_run(arg);
}

/* Runs a command with its output captured; `out` and `err` are freed by the
 * next call, or by run_done. */
static char *out_text;
static char *err_text;

static int run_cmd(const struct rs_options *o)
{
    free(out_text);
    free(err_text);
    return rs_test_capture(run, o, &out_text, &err_text);
}

/* The text of `path`, to free; "" if it cannot be read. */
static char *text_of(const char *path)
{
    FILE         *fp = fopen(path, "r");
    struct rs_buf b;
    char          chunk[4096];
    size_t        n;

    rs_buf_init(&b);
    while (fp && (n = fread(chunk, 1, sizeof(chunk), fp)) > 0)
    {
        rs_buf_add(&b, chunk, n);
    }
    if (fp)
    {
        (void)fclose(fp);
    }
    return b.data ? b.data : rs_xstrdup("");
}

static void run_done(void)
{
    free(out_text);
    free(err_text);
    out_text = NULL;
    err_text = NULL;
}

/* A snapshot of `root` with a machine description, as a capture of a
 * machine's own root has, into the repository `repo`; its name, to free. */
static char *snapshot_with_machine(const char *repo, const char *root, const char *machine)
{
    static const char *const kit[] = { "/etc/" };
    struct rs_rules          rules;
    struct rs_scan_opts      so;
    struct rs_scan_stats     st;
    struct rs_index          ix;
    struct rs_repo          *r;
    struct rs_repo_writer   *w;
    struct rs_repo_written   done;
    struct rs_json_parser    jp;
    struct rs_buf            err;
    bool                     busy;
    char                    *name = NULL;

    rs_rules_init(&rules);
    rs_index_init(&ix);
    rs_buf_init(&err);
    memset(&so, 0, sizeof(so));
    memset(&st, 0, sizeof(st));
    CHECK(rs_repo_init(repo, false, &err));
    r = rs_repo_open(repo, RS_REPO_WRITE, &busy, &err);
    CHECK(r != NULL);
    w = r ? rs_repo_writer_begin(r, &err) : NULL;
    if (w)
    {
        rs_repo_writer_kit(w, kit, 1);
        so.root = root;
        so.rules = &rules;
        so.hash = true;
        so.store = rs_repo_store;
        so.store_ctx = w;
        so.have = rs_repo_have;
        CHECK(rs_scan(&so, &ix, &st, &err));
        ix.created = rs_xstrdup("2026-11-03T12:00:00Z");
        ix.root = rs_xstrdup("/");
        ix.host = rs_xstrdup("store");
        ix.version = rs_xstrdup(RESTATE_VERSION);
        ix.content = rs_xstrdup("state");
        ix.hashed = true;
        rs_json_init(&jp, machine, strlen(machine), &err);
        CHECK(rs_json_value(&jp, &ix.machine));
        CHECK(rs_repo_writer_finish(w, &ix, NULL, NULL, &done, &err));
        name = done.name;
    }
    CHECK_STR(err.data ? err.data : "", "");
    rs_repo_close(r);
    rs_index_free(&ix);
    rs_rules_free(&rules);
    rs_buf_free(&err);
    return name;
}

/* A build sheet made from a snapshot where it is, in its repository: it says
 * how to export the image its commands unpack. */
static void buildsheet_snapshot_cases(const char *root, const char *work)
{
    static const char machine[] =
        "{\"system\": {\"id\": \"ubuntu\", \"version_id\": \"26.04\", \"hostname\": \"store\"},"
        " \"firmware\": {\"mode\": \"uefi\"},"
        " \"disks\": [{\"name\": \"vda\", \"size\": 21474836480, \"table\": {\"type\": \"gpt\"},"
        "   \"partitions\": [{\"name\": \"vda1\", \"number\": 1, \"start\": 1048576,"
        "     \"size\": 20000000000, \"type\": \"0fc63daf-8483-4772-8e79-3d69d8477de4\","
        "     \"content\": {\"type\": \"ext4\", \"usage\": \"filesystem\", \"uuid\": \"r\"}}]},"
        "  {\"name\": \"vdb\", \"size\": 107374182400, \"table\": {\"type\": \"gpt\"},"
        "   \"partitions\": [{\"name\": \"vdb1\", \"number\": 1, \"start\": 1048576,"
        "     \"size\": 107355308032, \"type\": \"6a898cc3-1dd2-11b2-99a6-080020736631\","
        "     \"content\": {\"type\": \"zfs_member\", \"usage\": \"filesystem\"}}]}],"
        " \"fstab\": [{\"spec\": \"UUID=r\", \"file\": \"/\", \"type\": \"ext4\"}]}";
    char             *repo = rs_xasprintf("%s/sheetrepo", work);
    char             *name = snapshot_with_machine(repo, root, machine);
    char             *ref = rs_xasprintf("%s::%s", repo, name ? name : "");
    char             *want;
    char             *args[1];
    struct rs_options o;

    TEST_CASE("cmd: buildsheet from a repository, for its newest snapshot");
    memset(&o, 0, sizeof(o));
    o.command = CMD_BUILDSHEET;
    args[0] = repo;
    o.args = args;
    o.nargs = 1;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    want = rs_xasprintf("restate export %s -o %s.tar", ref, name ? name : "");
    CHECK_CONTAINS(out_text, want);
    free(want);
    want = rs_xasprintf("Made by    restate %s from %s", RESTATE_VERSION, ref);
    CHECK_CONTAINS(out_text, want);
    free(want);
    CHECK_CONTAINS(out_text, "# $DISK2 (was vdb): ZFS, left alone");
    CHECK(strstr(out_text, "--decrypt-with") == NULL);

    TEST_CASE("cmd: buildsheet from a named snapshot");
    args[0] = ref;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    want = rs_xasprintf("%s.tar", name ? name : "");
    CHECK_CONTAINS(out_text, want);
    free(want);

    TEST_CASE("cmd: buildsheet from a snapshot that is not there");
    want = rs_xasprintf("%s::19990101T000000Z", repo);
    args[0] = want;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err_text, "19990101T000000Z");
    free(want);

    TEST_CASE("cmd: autoinstall from a snapshot still asks for an image");
    o.command = CMD_AUTOINSTALL;
    args[0] = ref;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err_text, "export it first");

    free(ref);
    free(name);
    free(repo);
}

void test_cmd(void)
{
    char             *root = rs_test_tmpdir();
    char             *work = rs_test_tmpdir();
    char             *m1 = rs_xasprintf("%s/m1", work);
    char             *m2 = rs_xasprintf("%s/m2", work);
    char             *rules = rs_xasprintf("%s/site.rules", work);
    char             *etc = rs_xasprintf("%s/etc", root);
    char             *args[4];
    const char       *rules_files[1];
    struct rs_options o;
    struct stat       st;

    (void)mkdir(etc, 0755);
    rs_test_write(root, "etc/conf", "one\n", 0644);
    rs_test_write(work, "site.rules", "ephemeral /etc/skip\n", 0644);
    rs_test_write(root, "etc/skip", "x", 0644);
    (void)setenv("SOURCE_DATE_EPOCH", "1700000000", 1);

    TEST_CASE("cmd: scan writes a private index");
    memset(&o, 0, sizeof(o));
    o.command = CMD_SCAN;
    o.root = root;
    o.output = m1;
    o.os = "linux";
    rules_files[0] = rules;
    o.rules_files = rules_files;
    o.nrules_files = 1;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    CHECK_CONTAINS(err_text, "recorded 3 paths");
    CHECK(rs_test_private(m1, 0600));
    {
        struct rs_index m;
        struct rs_buf   err;

        rs_index_init(&m);
        rs_buf_init(&err);
        CHECK(rs_index_load(&m, m1, &err));
        CHECK_STR(m.created, "2023-11-14T22:13:20.000000000Z");
        CHECK_STR(m.os, "linux");
        CHECK(m.root && m.root[0] == '/');
        CHECK(rs_index_find(&m, "/etc/conf") != NULL);
        CHECK(rs_index_find(&m, "/etc/skip") == NULL);
        rs_index_free(&m);
        rs_buf_free(&err);
    }

    TEST_CASE("cmd: scan to standard output, quietly");
    o.output = NULL;
    o.quiet = true;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    CHECK_CONTAINS(out_text, "\"format\": \"restate-index\"");
    CHECK_STR(err_text, "");
    o.quiet = false;

    TEST_CASE("cmd: scan records a network filesystem's mount point, and walks it if told");
    {
        char       *real = realpath(root, NULL); /* Flawfinder: ignore */
        char       *info = rs_xasprintf("%s/mountinfo", work);
        char       *at = rs_xasprintf("%s/etc", real ? real : root);
        const char *mounts[2];
        FILE       *fp = fopen(info, "w");

        CHECK(fp != NULL);
        if (fp)
        {
            (void)fprintf(fp, "30 22 0:53 / %s rw - nfs4 nas:/p rw\n"
                              "31 22 0:54 / %s rw - nfs4 nas:/q rw\n", at, real ? real : root);
            (void)fclose(fp);
        }
        rs_mounts_set_mountinfo(info);
        o.output = m2;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(err_text, "recorded 1 network filesystem and automount as mount points "
                                 "alone, walking nothing on it: /etc (nfs4)");
        CHECK_CONTAINS(err_text, "1 network filesystems and automounts");
        {
            char *text = text_of(m2);

            CHECK_CONTAINS(text, "\"/etc\"");
            CHECK(strstr(text, "/etc/conf") == NULL);
            free(text);
        }
        mounts[0] = at;
        mounts[1] = "/nonexistent/share";
        o.include_mounts = mounts;
        o.ninclude_mounts = 2;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(err_text, "--include-mount /nonexistent/share: no network filesystem");
        CHECK(strstr(err_text, "walking nothing") == NULL);
        {
            char *text = text_of(m2);

            CHECK_CONTAINS(text, "/etc/conf");
            CHECK_CONTAINS(text, "\"include_mounts\": [");
            free(text);
        }
        o.include_mounts = NULL;
        o.ninclude_mounts = 0;
        o.output = NULL;
        rs_mounts_set_mountinfo(NULL);
        free(at);
        free(info);
        free(real);
    }

    TEST_CASE("cmd: scan reports a bad root and a bad output path");
    o.root = "/nonexistent/restate";
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    o.root = root;
    o.output = "/nonexistent/dir/m";
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err_text, "/nonexistent/dir/m");

    TEST_CASE("cmd: a missing rules file is trouble, not a silent default");
    rules_files[0] = "/nonexistent/site.rules";
    o.output = NULL;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err_text, "/nonexistent/site.rules");
    rules_files[0] = rules;

    TEST_CASE("cmd: verify an unchanged tree, then a changed one");
    memset(&o, 0, sizeof(o));
    o.command = CMD_VERIFY;
    o.os = "linux";
    o.rules_files = rules_files;
    o.nrules_files = 1;
    args[0] = m1;
    o.args = args;
    o.nargs = 1;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    CHECK_STR(out_text, "");
    CHECK_CONTAINS(err_text, "0 added, 0 deleted, 0 modified");
    rs_test_write(root, "etc/conf", "two\n", 0644);
    rs_test_write(root, "etc/new", "n", 0644);
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_DIFFERENT);
    CHECK_CONTAINS(out_text, "M\t/etc/conf\tcontent\n");
    CHECK_CONTAINS(out_text, "A\t/etc/new\n");
    args[0] = (char *)"/nonexistent/m";
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    args[0] = m1;
    o.root = "/nonexistent/restate";
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    o.root = NULL;

    TEST_CASE("cmd: diff two indexes");
    memset(&o, 0, sizeof(o));
    o.command = CMD_SCAN;
    o.root = root;
    o.output = m2;
    o.os = "linux";
    o.quiet = true;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    memset(&o, 0, sizeof(o));
    o.command = CMD_DIFF;
    args[0] = m1;
    args[1] = m2;
    o.args = args;
    o.nargs = 2;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_DIFFERENT);
    CHECK_CONTAINS(out_text, "M\t/etc/conf\tcontent");
    CHECK_CONTAINS(out_text, "A\t/etc/skip");
    args[1] = m1;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    args[0] = (char *)"-";
    args[1] = (char *)"-";
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err_text, "only one of the two");
    args[0] = m1;
    args[1] = rules;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err_text, "not a restate index");

    TEST_CASE("cmd: capture writes an image that verify and diff read");
    {
        char *img = rs_xasprintf("%s/img.tgz", work);

        memset(&o, 0, sizeof(o));
        o.command = CMD_CAPTURE;
        o.root = root;
        o.os = "linux";
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err_text, "give one with -o");
        o.output = img;
        o.no_hash = true;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(err_text, "--no-hash is ignored");
        CHECK_CONTAINS(err_text, "kept the content of");
        CHECK(rs_test_private(img, 0600));
        o.no_hash = false;
        o.baseline_content = true;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        o.output = "/nonexistent/dir/img.tgz";
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        o.output = img;
        o.root = "/nonexistent/restate";
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);

        memset(&o, 0, sizeof(o));
        o.command = CMD_VERIFY;
        o.os = "linux";
        args[0] = img;
        o.args = args;
        o.nargs = 1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        o.command = CMD_DIFF;
        args[1] = m2;
        o.nargs = 2;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        free(img);
    }

    TEST_CASE("cmd: classify explains each answer");
    memset(&o, 0, sizeof(o));
    o.command = CMD_CLASSIFY;
    o.os = "linux";
    args[0] = (char *)"/etc/passwd";
    args[1] = (char *)"/srv/x";
    args[2] = (char *)"/nowhere";
    o.args = args;
    o.nargs = 3;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    CHECK_CONTAINS(out_text, "state\t/etc/passwd\tstate /etc (built-in (linux))\n");
    CHECK_CONTAINS(out_text, "state\t/nowhere\t(no rule matched; state by default)\n");
    args[1] = (char *)"relative/path";
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err_text, "not a clean absolute path");
    o.nargs = 1;
    o.no_default_rules = true;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    CHECK_CONTAINS(out_text, "no rule matched");

    TEST_CASE("cmd: rules prints the rule set, to a file if asked");
    memset(&o, 0, sizeof(o));
    o.command = CMD_RULES;
    o.os = "openbsd";
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    CHECK_CONTAINS(out_text, "# from built-in (openbsd)");
    CHECK_CONTAINS(out_text, "/var/db/pkg");
    o.output = m2;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
    CHECK(stat(m2, &st) == 0 && st.st_size > 0);
    rules_files[0] = "/nonexistent/x.rules";
    o.rules_files = rules_files;
    o.nrules_files = 1;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    o.nrules_files = 0;
    o.output = "/nonexistent/dir/r";
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);

    TEST_CASE("cmd: classify cannot write to a missing directory");
    o.command = CMD_CLASSIFY;
    args[0] = (char *)"/etc";
    o.args = args;
    o.nargs = 1;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    o.output = NULL;
    o.rules_files = rules_files;
    o.nrules_files = 1;
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);

    TEST_CASE("cmd: packages, by package: diff, baseline, restore --packages");
    {
        char *proot = rs_xasprintf("%s/proot", work);
        char *img1 = rs_xasprintf("%s/p1.tar", work);
        char *img2 = rs_xasprintf("%s/p2.tar", work);
        char *into = rs_xasprintf("%s/into", work);
        char *cache = rs_xasprintf("%s/bl", work);
        int   status;

        (void)mkdir(proot, 0755);
        (void)mkdir(into, 0755);
        {
            static const char *const dirs[] = { "var", "var/lib", "var/lib/dpkg", "etc" };
            size_t                   i;

            for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
            {
                char *d = rs_xasprintf("%s/%s", proot, dirs[i]);

                (void)mkdir(d, 0755);
                free(d);
            }
        }
        rs_test_write(proot, "var/lib/dpkg/status",
                      "Package: dpkg\nStatus: install ok installed\nArchitecture: amd64\n"
                      "Version: 1.22\n\n"
                      "Package: hello\nStatus: install ok installed\nArchitecture: amd64\n"
                      "Version: 1\n", 0644);
        rs_test_write(proot, "etc/hello.conf", "hi\n", 0644);
        memset(&o, 0, sizeof(o));
        o.command = CMD_CAPTURE;
        o.root = proot;
        o.os = "linux";
        o.quiet = true;
        o.output = img1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        rs_test_write(proot, "var/lib/dpkg/status",
                      "Package: dpkg\nStatus: install ok installed\nArchitecture: amd64\n"
                      "Version: 1.22\n\n"
                      "Package: hello\nStatus: install ok installed\nArchitecture: amd64\n"
                      "Version: 2\n", 0644);
        o.output = img2;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);

        memset(&o, 0, sizeof(o));
        o.command = CMD_DIFF;
        o.packages = true;
        args[0] = img1;
        args[1] = img2;
        o.args = args;
        o.nargs = 2;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_DIFFERENT);
        CHECK_CONTAINS(out_text, "U\tapt:hello\t1 -> 2\n");
        CHECK_CONTAINS(err_text, "1 packages changed");

        /* baseline: listing an image's needs no signature; fetching does. */
        memset(&o, 0, sizeof(o));
        o.command = CMD_BASELINE;
        o.cache = cache;
        args[0] = img2;
        o.args = args;
        o.nargs = 1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(out_text, "hello 2 amd64\tto fetch\n");
        CHECK_CONTAINS(err_text, "2 packages in the baseline, 0 of them cached");
        args[0] = (char *)"fetch";
        args[1] = img2;
        o.nargs = 2;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_UNVERIFIED);
        CHECK_CONTAINS(err_text, "not fetching its packages");
        o.allow_unverified = true;
        o.quiet = true;
        status = run_cmd(&o);
        /* Nothing says where they came from, so nothing can be fetched. */
        CHECK(status == RESTATE_EXIT_INCOMPLETE || status == RESTATE_EXIT_TROUBLE);
        args[0] = img2;
        o.nargs = 2;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err_text, "usage: restate baseline [fetch] [IMAGE]");
        /* This tree's own, and one with no apt at all. */
        o.nargs = 0;
        o.root = proot;
        o.quiet = false;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(out_text, "hello 2 amd64");
        o.root = root;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err_text, "this system has no apt packages to fetch");
        args[0] = rules;
        o.nargs = 1;
        o.root = NULL;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);

        /* restore --packages: dry, the script; for real, root onto "/". */
        memset(&o, 0, sizeof(o));
        o.command = CMD_RESTORE;
        o.packages = true;
        o.allow_unverified = true;
        o.dry_run = true;
        o.root = into;
        o.quiet = true;
        args[0] = img2;
        o.args = args;
        o.nargs = 1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(out_text, "#!/bin/sh\n");
        CHECK_CONTAINS(out_text, "apt-get update");
        CHECK_CONTAINS(out_text, "manual hello:amd64\n");
        /* The baseline's cache: only a directory, and only root's alone. */
        o.quiet = false;
        o.cache = rules;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(err_text, "not a directory; the packages are fetched instead");
        if (geteuid() != 0)
        {
            o.cache = work;
            CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
            CHECK_CONTAINS(err_text, "not root's alone");
        }
        o.cache = NULL;
        o.quiet = true;
        o.dry_run = false;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err_text, "installs onto the running system");
        if (geteuid() != 0)
        {
            o.root = NULL;
            CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
            CHECK_CONTAINS(err_text, "needs root");
        }
        args[0] = m1;   /* a bare index: no inventory */
        o.root = into;
        o.dry_run = true;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);

        /* --firmware is for a rebuild elsewhere. */
        memset(&o, 0, sizeof(o));
        o.command = CMD_BUILDSHEET;
        o.firmware = "uefi";
        args[0] = img2;
        o.args = args;
        o.nargs = 1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err_text, "--firmware needs --target");
        o.command = CMD_AUTOINSTALL;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        free(proot);
        free(img1);
        free(img2);
        free(into);
        free(cache);
    }

#ifndef _WIN32
    /* Unix's alone. */
    TEST_CASE("cmd: a prune a signal stops says so, in its result too, and its record follows");
    {
        char         *repo = rs_xasprintf("%s/repo", work);
        char         *result = rs_xasprintf("%s/prune.json", work);
        char         *record = rs_xasprintf("%s/prune.record", work);
        char         *text;
        struct rs_buf err;
        sigset_t      term;
        sigset_t      was;
        int           sig = 0;

        rs_buf_init(&err);
        CHECK(rs_repo_init(repo, false, &err));
        rs_buf_free(&err);
        memset(&o, 0, sizeof(o));
        o.command = CMD_CAPTURE;
        o.root = root;
        o.os = "linux";
        o.output = repo;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        memset(&o, 0, sizeof(o));
        o.command = CMD_PRUNE;
        args[0] = repo;
        o.args = args;
        o.nargs = 1;
        o.keep_last = 1;
        o.record = record;
        o.result = result;
        /* A TERM that came already, held here so that it ends only the
         * prune's run and not the tests: the prune stops at its first chance. */
        (void)sigemptyset(&term);
        (void)sigaddset(&term, SIGTERM);
        (void)sigprocmask(SIG_BLOCK, &term, &was);
        (void)kill(getpid(), SIGTERM);
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_INCOMPLETE);
        CHECK(sigwait(&term, &sig) == 0 && sig == SIGTERM);
        (void)sigprocmask(SIG_SETMASK, &was, NULL);
        CHECK_CONTAINS(err_text, "prune: stopped by SIGTERM");
        text = text_of(result);
        CHECK_CONTAINS(text, "\"status\": \"incomplete\"");
        CHECK_CONTAINS(text, "\"errors\": [\"prune: stopped by SIGTERM");
        free(text);
        memset(&o, 0, sizeof(o));
        o.command = CMD_CHECK;
        o.args = args;
        o.nargs = 1;
        o.metadata_only = true;
        o.record = record;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        free(repo);
        free(result);
        free(record);
    }
#endif

    TEST_CASE("cmd: rekey says what it needs, counts with --dry-run, and stops when told");
    {
        char         *repo = rs_xasprintf("%s/pqrepo", work);
        char         *plain = rs_xasprintf("%s/plainrepo", work);
        char         *base = rs_xasprintf("%s/rk", work);
        char         *pub = rs_xasprintf("%s/rk.pub", work);
        char         *notkey = rs_xasprintf("%s/rk.txt", work);
        const char   *recips[1];
        struct rs_buf err;
        FILE         *fp;

        rs_buf_init(&err);
        memset(&o, 0, sizeof(o));
        o.command = CMD_KEYGEN;
        args[0] = base;
        o.args = args;
        o.nargs = 1;
        o.quiet = true;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        fp = fopen(notkey, "w");
        if (fp)
        {
            (void)fputs("not a key\n", fp);
            (void)fclose(fp);
        }
        recips[0] = pub;
        memset(&o, 0, sizeof(o));
        o.command = CMD_INIT;
        args[0] = repo;
        o.args = args;
        o.nargs = 1;
        o.quiet = true;
        o.recipients = recips;
        o.nrecipients = 1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        memset(&o, 0, sizeof(o));
        o.command = CMD_CAPTURE;
        o.root = root;
        o.os = "linux";
        o.output = repo;
        o.quiet = true;
        o.recipients = recips;
        o.nrecipients = 1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);

        /* No keys, or keys that are not post-quantum ones. */
        memset(&o, 0, sizeof(o));
        o.command = CMD_REKEY;
        args[0] = repo;
        o.args = args;
        o.nargs = 1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err_text, "give the post-quantum public keys");
        recips[0] = notkey;
        o.recipients = recips;
        o.nrecipients = 1;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err_text, "give the post-quantum public keys");
        recips[0] = pub;

        /* A dry run: nothing in it is OpenPGP's, all sealed already. */
        o.dry_run = true;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(out_text, "would rekey 0 files");
        o.json = true;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        CHECK_CONTAINS(out_text, "\"dry_run\": true");
        CHECK_CONTAINS(out_text, "\"min_days\": 180");
        CHECK(strstr(out_text, "\"already_post_quantum\": 0") == NULL);
        o.json = false;

        /* One that is not encrypted, and one that is not there. */
        CHECK(rs_repo_init(plain, false, &err));
        args[0] = plain;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err_text, "not encrypted");
        args[0] = notkey;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
        args[0] = repo;
        o.dry_run = false;

        if (rs_program_path(RS_PROG_GPG))
        {
            CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
            CHECK_CONTAINS(err_text, "rekeyed 0 files");
#ifndef _WIN32
            {
                sigset_t term;
                sigset_t was;
                int      sig = 0;

                (void)sigemptyset(&term);
                (void)sigaddset(&term, SIGTERM);
                (void)sigprocmask(SIG_BLOCK, &term, &was);
                (void)kill(getpid(), SIGTERM);
                CHECK_INT(run_cmd(&o), RESTATE_EXIT_INCOMPLETE);
                CHECK(sigwait(&term, &sig) == 0 && sig == SIGTERM);
                (void)sigprocmask(SIG_SETMASK, &was, NULL);
                CHECK_CONTAINS(err_text, "rekey: stopped by SIGTERM");
            }
#endif
        }
        rs_buf_free(&err);
        free(repo);
        free(plain);
        free(base);
        free(pub);
        free(notkey);
    }

    buildsheet_snapshot_cases(root, work);

    TEST_CASE("cmd: check --read-all reads each content once over the snapshots");
    {
        char             *repo = rs_xasprintf("%s/allrepo", work);
        char             *ref;
        char            **names;
        size_t            n = 0;
        struct rs_repo   *r;
        struct rs_index   ix;
        struct rs_buf     err;
        bool              busy;
        bool             *known;
        size_t            i;
        size_t            files = 0;

        rs_buf_init(&err);
        CHECK(rs_repo_init(repo, false, &err));
        memset(&o, 0, sizeof(o));
        o.command = CMD_CAPTURE;
        o.root = root;
        o.os = "linux";
        o.output = repo;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        (void)setenv("SOURCE_DATE_EPOCH", "1700000100", 1);
        rs_test_write(root, "etc/new", "two\n", 0644);
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        (void)setenv("SOURCE_DATE_EPOCH", "1700000000", 1);
        memset(&o, 0, sizeof(o));
        o.command = CMD_CHECK;
        args[0] = repo;
        o.args = args;
        o.nargs = 1;
        o.read_all = true;
        CHECK_INT(run_cmd(&o), RESTATE_EXIT_OK);
        /* Every file of both counted, though the second's unchanged ones
         * are not read again (below). */
        CHECK_CONTAINS(err_text, "read 2 snapshots in full, as restore would: ");
        CHECK_CONTAINS(err_text, " files, 0 not as their indexes say");

        /* What restore makes of it: the files known left out, and counted. */
        r = rs_repo_open(repo, RS_REPO_LOOK, &busy, &err);
        names = r ? rs_repo_snapshots(r, &n) : NULL;
        CHECK_INT(n, 2);
        rs_repo_close(r);
        rs_index_init(&ix);
        ref = rs_xasprintf("%s::%s", repo, n ? names[n - 1] : "");
        CHECK(rs_index_load(&ix, ref, &err));
        known = rs_xcalloc(ix.count + 1, sizeof(*known));
        for (i = 0; i < ix.count; i++)
        {
            known[i] = ix.entries[i].type == 'f' && strcmp(ix.entries[i].path, "/etc/new") != 0;
            files += known[i];
        }
        {
            struct rs_restore_opts  ro;
            struct rs_restore_stats rst;
            char                   *empty = rs_test_tmpdir();

            memset(&ro, 0, sizeof(ro));
            memset(&rst, 0, sizeof(rst));
            ro.root = empty;
            ro.dry_run = true;
            ro.quiet = true;
            ro.numeric_owner = true;
            ro.known = known;
            CHECK(rs_restore(ref, &ix, &ro, &rst, &err));
            CHECK_INT(rst.known, files);
            CHECK_INT(rst.files, 1);
            CHECK_INT(rst.missing, 0);
            CHECK_INT(rst.refused, 0);
            rs_test_rmtree(empty);
            free(empty);
        }
        free(known);
        free(ref);
        rs_index_free(&ix);
        rs_repo_free_names(names, n);
        rs_buf_free(&err);
        ref = rs_xasprintf("%s/etc/new", root);
        (void)unlink(ref);
        free(ref);
        free(repo);
    }

    TEST_CASE("cmd: no command is trouble");
    memset(&o, 0, sizeof(o));
    CHECK_INT(run_cmd(&o), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err_text, "no command given");

    run_done();
    (void)unsetenv("SOURCE_DATE_EPOCH");
    rs_test_rmtree(root);
    rs_test_rmtree(work);
    free(root);
    free(work);
    free(m1);
    free(m2);
    free(rules);
    free(etc);
}
