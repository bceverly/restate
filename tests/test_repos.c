/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "restate.h"

#include "fsflags.h"
#include "repo.h"
#include "repos.h"
#include "test.h"
#include "util.h"

static bool there(const char *path)
{
    struct stat st;

    return lstat(path, &st) == 0;
}

/* A repository at `dir`/`name`, as restate init leaves one; its identity
 * into `id`. */
static char *make_repo(const char *dir, const char *name, char id[RS_REPO_ID_SIZE])
{
    char         *path = rs_xasprintf("%s/%s", dir, name);
    char         *marker;
    char         *text;
    struct rs_buf err;
    int           version = 0;
    bool          encrypted = true;
    bool          pq = true;

    rs_buf_init(&err);
    CHECK(rs_repo_init(path, false, &err));
    marker = rs_xasprintf("%s/%s", path, RS_REPO_MARKER);
    text = rs_test_slurp(marker);
    CHECK(rs_repo_parse_marker_id(text, &version, &encrypted, &pq, id));
    CHECK_INT(version, 2);
    CHECK(!encrypted);
    CHECK(!pq);
    CHECK_INT(strlen(id), RS_REPO_ID_SIZE - 1);
    free(text);
    free(marker);
    rs_buf_free(&err);
    return path;
}

/* A finished snapshot `name` in the repository `repo`, whose summary names
 * `host` (NULL: a sealed summary, as an encrypted repository's is). */
static char *make_snapshot(const char *repo, const char *name, const char *host)
{
    char *dir = rs_xasprintf("%s/snapshots/%s", repo, name);
    char *info;

    CHECK(mkdir(dir, 0750) == 0);
    rs_test_write(dir, "index.json.gz", "x", 0640);
    info = host ? rs_xasprintf("{\"format\": 1, \"host\": \"%s\"}", host) : rs_xstrdup("sealed");
    rs_test_write(dir, "info", info, 0640);
    free(info);
    return dir;
}

static void survey(const char *dir)
{
    char                  id[RS_REPO_ID_SIZE];
    char                 *repo = make_repo(dir, "web01", id);
    char                 *grants = rs_xasprintf("%s/grants", dir);
    char                 *s1;
    char                 *s2;
    char                 *s3;
    char                 *text;
    struct rs_repos_entry e;
    struct rs_buf         err;

    TEST_CASE("repos: one repository surveyed");
    s1 = make_snapshot(repo, "20261201T000000Z", "web01");
    s2 = make_snapshot(repo, "20261203T000000Z", "web01b");
    s3 = make_snapshot(repo, "20261202T000000Z", NULL);
    /* Not finished, or not a snapshot: none of them counted. */
    text = rs_xasprintf("%s/snapshots/.tmp-20261204T000000Z", repo);
    CHECK(mkdir(text, 0750) == 0);
    free(text);
    text = rs_xasprintf("%s/snapshots/20261205T000000Z", repo);
    CHECK(mkdir(text, 0750) == 0);
    free(text);
    CHECK(mkdir(grants, 0750) == 0);
    text = rs_xasprintf("# web01's\r\n  repository\t=  %s \r\noperations = append\n", repo);
    rs_test_write(grants, "web01.conf", text, 0640);
    free(text);
    rs_test_write(grants, "elsewhere.conf", "repository = /nowhere/at/all\n", 0640);
    rs_test_write(grants, "noeq.conf", "repository /x\nrepositoryish = 1\n", 0640);
    rs_test_write(grants, "README", "repository = x\n", 0640);
    rs_test_write(grants, ".hidden.conf", "repository = x\n", 0640);
    text = rs_xasprintf("%s/dir.conf", grants);
    CHECK(mkdir(text, 0750) == 0);
    free(text);

    rs_buf_init(&err);
    CHECK(rs_repos_survey(repo, grants, &e, &err));
    CHECK_STR(e.id, id);
    CHECK_INT(e.snapshots, 3);
    CHECK_STR(e.oldest, "20261201T000000Z");
    CHECK_STR(e.newest, "20261203T000000Z");
    CHECK_STR(e.newest_host, "web01b");
    CHECK_INT(e.nhosts, 2);
    CHECK_STR(e.hosts[0], "web01");
    CHECK_STR(e.hosts[1], "web01b");
    CHECK_INT(e.summaries_unread, 1);
    CHECK_INT(e.ngrants, 1);
    CHECK_STR(e.ngrants ? e.grants[0] : "", "web01");
    CHECK_INT(e.protected_snapshots, 0);
    CHECK(!e.append_only);
    CHECK(e.files >= 7);
    CHECK(e.bytes > 0);
    rs_repos_entry_free(&e);

    TEST_CASE("repos: protect's flags and a read-only snapshot seen");
    rs_fsflags_pretend(RS_FSFLAGS_PRETEND);
    {
        int fd = open(repo, O_RDONLY | O_DIRECTORY);

        CHECK(fd >= 0 && rs_fsflags_set(fd, RS_FSFLAGS_APPEND) == 0);
        (void)close(fd);
        fd = open(s1, O_RDONLY | O_DIRECTORY);
        CHECK(fd >= 0 && rs_fsflags_set(fd, RS_FSFLAGS_IMMUTABLE) == 0);
        (void)close(fd);
    }
    CHECK(chmod(s2, 0550) == 0);
    CHECK(rs_repos_survey(repo, NULL, &e, &err));
    CHECK(e.append_only);
    CHECK_INT(e.protected_snapshots, 2);
    CHECK_INT(e.ngrants, 0);
    rs_repos_entry_free(&e);

    TEST_CASE("destroy: a protected repository refused, then removed when told");
    {
        struct rs_repos_destroyed d;

        rs_buf_reset(&err);
        CHECK_INT(rs_repos_destroy(repo, id, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
        CHECK_CONTAINS(err.data, "--even-protected");
        CHECK_CONTAINS(err.data, "append-only");
        CHECK(there(repo));
        CHECK(!d.removed);
        rs_repos_destroyed_free(&d);
        rs_buf_reset(&err);
        CHECK_INT(rs_repos_destroy(repo, id, true, true, &d, &err), RESTATE_EXIT_OK);
        CHECK_INT(d.snapshots, 3);
        CHECK_INT(d.protected_snapshots, 2);
        CHECK(!d.removed);
        CHECK(there(repo));
        rs_repos_destroyed_free(&d);
        CHECK_INT(rs_repos_destroy(repo, id, true, false, &d, &err), RESTATE_EXIT_OK);
        CHECK(d.removed);
        CHECK(!d.resumed);
        CHECK_CONTAINS(d.staged, RS_REPOS_STAGING);
        CHECK(!there(repo));
        CHECK(!there(d.staged));
        rs_repos_destroyed_free(&d);
    }
    rs_fsflags_pretend(RS_FSFLAGS_REAL);

    rs_buf_free(&err);
    free(s1);
    free(s2);
    free(s3);
    free(grants);
    free(repo);
}

static void refusals(const char *dir)
{
    char                      id[RS_REPO_ID_SIZE];
    char                      other[RS_REPO_ID_SIZE];
    char                     *repo = make_repo(dir, "r", id);
    char                     *b = make_repo(dir, "b", other);
    char                     *link = rs_xasprintf("%s/link", dir);
    char                     *file = rs_xasprintf("%s/file", dir);
    char                     *plain = rs_xasprintf("%s/plain", dir);
    char                     *staged = rs_xasprintf("%s/%s%s", dir, RS_REPOS_STAGING, id);
    char                     *bad = rs_xasprintf("%s/bad", dir);
    struct rs_repos_destroyed d;
    struct rs_repos_entry     e;
    struct rs_buf             err;

    TEST_CASE("destroy: what it refuses, removing nothing");
    rs_buf_init(&err);
    CHECK_INT(rs_repos_destroy("https://h/r", id, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err.data, "restate-proxy");
    rs_buf_reset(&err);
    CHECK_INT(rs_repos_destroy(repo, NULL, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err.data, "--confirm");
    rs_buf_reset(&err);
    CHECK_INT(rs_repos_destroy(repo, other, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err.data, "not ");
    rs_buf_reset(&err);
    CHECK(symlink(repo, link) == 0);
    CHECK_INT(rs_repos_destroy(link, id, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err.data, "symbolic link");
    rs_buf_reset(&err);
    CHECK_INT(rs_repos_destroy(file, id, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    rs_buf_reset(&err);
    CHECK(mkdir(plain, 0750) == 0);
    CHECK_INT(rs_repos_destroy(plain, id, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err.data, "not a repository");
    rs_buf_reset(&err);
    CHECK(mkdir(bad, 0750) == 0);
    rs_test_write(bad, RS_REPO_MARKER, "restate-repository 99\n", 0640);
    CHECK_INT(rs_repos_destroy(bad, id, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err.data, "not one this restate reads");
    rs_buf_reset(&err);
    CHECK(!rs_repos_survey(bad, NULL, &e, &err));
    rs_repos_entry_free(&e);
    rs_buf_reset(&err);
    /* A removal of the same repository cut off before is in the way. */
    CHECK(mkdir(staged, 0750) == 0);
    CHECK_INT(rs_repos_destroy(repo, id, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err.data, "there already");
    CHECK(there(repo));
    rs_buf_reset(&err);
    /* And finishing that one wants its own identity. */
    CHECK_INT(rs_repos_destroy(staged, other, false, false, &d, &err), RESTATE_EXIT_TROUBLE);
    CHECK_CONTAINS(err.data, "what is left of");
    rs_buf_reset(&err);
    CHECK_INT(rs_repos_destroy(staged, id, false, true, &d, &err), RESTATE_EXIT_OK);
    CHECK(d.resumed);
    CHECK(!d.removed);
    CHECK(there(staged));
    rs_repos_destroyed_free(&d);
    CHECK_INT(rs_repos_destroy(staged, id, false, false, &d, &err), RESTATE_EXIT_OK);
    CHECK(d.resumed);
    CHECK(d.removed);
    CHECK(!there(staged));
    rs_repos_destroyed_free(&d);

    TEST_CASE("destroy: a repository given with a trailing slash, by a relative name");
    {
        char *slash = rs_xasprintf("%s/", repo);

        CHECK_INT(rs_repos_destroy(slash, id, false, false, &d, &err), RESTATE_EXIT_OK);
        CHECK(!there(repo));
        rs_repos_destroyed_free(&d);
        free(slash);
    }
    {
        char *cwd = getcwd(NULL, 0);

        CHECK(cwd && chdir(dir) == 0);
        CHECK_INT(rs_repos_destroy("b", other, false, false, &d, &err), RESTATE_EXIT_OK);
        CHECK_CONTAINS(d.staged, "./" RS_REPOS_STAGING);
        CHECK(!there(b));
        rs_repos_destroyed_free(&d);
        CHECK(cwd && chdir(cwd) == 0);
        free(cwd);
    }
    rs_buf_free(&err);
    free(bad);
    free(staged);
    free(plain);
    free(file);
    free(link);
    free(b);
    free(repo);
}

static void finding(const char *dir)
{
    char                  id[RS_REPO_ID_SIZE];
    char                 *root = rs_xasprintf("%s/store", dir);
    char                 *p;
    struct rs_repos_found f;
    struct rs_buf         err;
    size_t                i;
    bool                  deep = false;

    TEST_CASE("repos: every repository under a root, and nothing else");
    CHECK(mkdir(root, 0750) == 0);
    free(make_repo(root, "a", id));
    p = rs_xasprintf("%s/site", root);
    CHECK(mkdir(p, 0750) == 0);
    free(make_repo(p, "b", id));
    free(p);
    /* Not looked in: a hidden directory, a symlink, a repository's own. */
    p = rs_xasprintf("%s/.zfs", root);
    CHECK(mkdir(p, 0750) == 0);
    free(make_repo(p, "c", id));
    free(p);
    p = rs_xasprintf("%s/a/snapshots/inner", root);
    CHECK(mkdir(p, 0750) == 0);
    free(make_repo(p, "d", id));
    free(p);
    p = rs_xasprintf("%s/alias", root);
    CHECK(symlink(dir, p) == 0);
    free(p);
    rs_test_write(root, "afile", "x", 0640);
    /* Deeper than it looks. */
    p = rs_xasprintf("%s/1/2/3/4/5/6/7/8/9", root);
    {
        char *q;

        for (q = p + strlen(root) + 1; *q; q++)
        {
            if (*q == '/')
            {
                *q = '\0';
                (void)mkdir(p, 0750);
                *q = '/';
            }
        }
        (void)mkdir(p, 0750);
    }
    free(make_repo(p, "z", id));
    free(p);
    /* A removal cut off. */
    p = rs_xasprintf("%s/%s0123", root, RS_REPOS_STAGING);
    CHECK(mkdir(p, 0750) == 0);
    free(p);
    /* A directory it may not look in, where it is not root. */
    p = rs_xasprintf("%s/locked", root);
    CHECK(mkdir(p, 0) == 0);
    free(p);

    rs_buf_init(&err);
    CHECK(rs_repos_find(root, "/nonexistent/grants", &f, &err));
    CHECK(!f.grants_read);
    CHECK_INT(f.nrepos, 2);
    CHECK_CONTAINS(f.nrepos > 0 ? f.repos[0].path : "", "/store/a");
    CHECK_CONTAINS(f.nrepos > 1 ? f.repos[1].path : "", "/store/site/b");
    for (i = 0; i < f.nrepos; i++)
    {
        deep = deep || strstr(f.repos[i].path, "/9/") != NULL;
    }
    CHECK(!deep);
    CHECK_INT(f.nleftovers, 1);
    CHECK_STR(f.nleftovers ? f.leftovers[0].id : "", "0123");
    if (geteuid() != 0)
    {
        CHECK_INT(f.nunread, 1);
        CHECK_CONTAINS(f.nunread ? f.unread[0].path : "", "locked");
    }
    rs_repos_found_free(&f);
    p = rs_xasprintf("%s/locked", root);
    CHECK(chmod(p, 0750) == 0);
    free(p);

    TEST_CASE("repos: a root that is itself a repository, or none");
    p = rs_xasprintf("%s/a", root);
    CHECK(rs_repos_find(p, NULL, &f, &err));
    CHECK_INT(f.nrepos, 1);
    rs_repos_found_free(&f);
    free(p);
    p = rs_xasprintf("%s/alias", root);
    CHECK(!rs_repos_find(p, NULL, &f, &err));
    CHECK_CONTAINS(err.data, "symbolic link");
    rs_buf_reset(&err);
    free(p);
    CHECK(!rs_repos_find("/nonexistent/store", NULL, &f, &err));
    rs_buf_reset(&err);
    CHECK(!rs_repos_find("https://host/store", NULL, &f, &err));
    CHECK_CONTAINS(err.data, "restate-proxy");
    rs_buf_reset(&err);
    /* A marker it cannot make sense of: listed as what could not be read. */
    p = rs_xasprintf("%s/site/b", root);
    rs_test_write(p, RS_REPO_MARKER, "not a marker\n", 0640);
    free(p);
    CHECK(rs_repos_find(root, NULL, &f, &err));
    CHECK_INT(f.nrepos, 1);
    CHECK_INT(f.nunread, 1);
    CHECK_CONTAINS(f.nunread ? f.unread[0].why : "", "not one this restate reads");
    rs_repos_found_free(&f);
    rs_buf_free(&err);
    free(root);
}

void test_repos(void)
{
    char *dir = rs_test_tmpdir();
    char *sub;

    sub = rs_xasprintf("%s/survey", dir);
    CHECK(mkdir(sub, 0750) == 0);
    survey(sub);
    free(sub);
    sub = rs_xasprintf("%s/refusals", dir);
    CHECK(mkdir(sub, 0750) == 0);
    refusals(sub);
    free(sub);
    sub = rs_xasprintf("%s/finding", dir);
    CHECK(mkdir(sub, 0750) == 0);
    finding(sub);
    free(sub);
    rs_test_rmtree(dir);
    free(dir);
}
