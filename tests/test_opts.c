/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <stdlib.h>

#include "opts.h"
#include "test.h"

/* Parses a NULL-terminated argument list; argv[0] is supplied. The vector is
 * static because the parsed options point into it, as they point into the
 * real argv. */
static bool parse_args(struct rs_options *o, struct rs_buf *err, const char *const *args)
{
    static char *argv[32];
    int    argc = 0;

    argv[argc++] = (char *)"restate";
    while (*args && argc < 31)
    {
        argv[argc++] = (char *)*args++;
    }
    argv[argc] = NULL;
    rs_options_free(o);
    rs_buf_reset(err);
    return rs_options_parse(argc, argv, o, err);
}

#define ARGS(...) ((const char *const[]){ __VA_ARGS__, NULL })

static int print_help(const void *arg)
{
    (void)arg;
    rs_print_help(stdout);
    rs_print_version(stdout);
    rs_print_usage_hint(stdout);
    return 0;
}

void test_opts(void)
{
    struct rs_options o;
    struct rs_buf     err;
    char             *out;
    char             *errtext;

    memset(&o, 0, sizeof(o));
    rs_buf_init(&err);

    TEST_CASE("opts: a command and its options, in either order");
    CHECK(parse_args(&o, &err, ARGS("scan", "-r", "/mnt", "-o", "m", "-n", "-a", "-x", "-v")));
    CHECK_INT(o.command, CMD_SCAN);
    CHECK_STR(o.root, "/mnt");
    CHECK_STR(o.output, "m");
    CHECK(o.no_hash && o.all && o.one_fs && o.verbose);
    CHECK_INT(o.nargs, 0);
    CHECK(parse_args(&o, &err, ARGS("--root=/mnt", "--quiet", "diff", "a", "b")));
    CHECK_INT(o.command, CMD_DIFF);
    CHECK_INT(o.nargs, 2);
    CHECK_STR(o.args[0], "a");
    CHECK_STR(o.args[1], "b");
    CHECK(o.quiet);

    TEST_CASE("opts: --sign-with twice, for one key of each kind, and no more");
    CHECK(parse_args(&o, &err, ARGS("capture", "--sign-with", "a.sec", "-o", "r")));
    CHECK_STR(o.sign_with, "a.sec");
    CHECK(o.sign_with_also == NULL);
    CHECK(parse_args(&o, &err, ARGS("capture", "--sign-with", "a.sec", "--sign-with=b.sec")));
    CHECK_STR(o.sign_with, "a.sec");
    CHECK_STR(o.sign_with_also, "b.sec");
    CHECK(!parse_args(&o, &err,
                      ARGS("sign", "--sign-with", "a", "--sign-with", "b", "--sign-with", "c")));
    CHECK_CONTAINS(err.data, "given more than twice");

    TEST_CASE("opts: rules files accumulate");
    CHECK(parse_args(&o, &err, ARGS("-N", "-R", "a.rules", "--rules=b.rules", "--os=freebsd",
                                    "rules")));
    CHECK(o.no_default_rules);
    CHECK_INT(o.nrules_files, 2);
    CHECK_STR(o.rules_files[1], "b.rules");
    CHECK_STR(o.os, "freebsd");
    CHECK_INT(o.command, CMD_RULES);

    TEST_CASE("opts: help and version need no command");
    CHECK(parse_args(&o, &err, ARGS("--help")));
    CHECK(o.help);
    CHECK(parse_args(&o, &err, ARGS("-V")));
    CHECK(o.version);

    TEST_CASE("opts: usage errors say what is wrong");
    CHECK(!parse_args(&o, &err, ARGS("-r")));
    CHECK_CONTAINS(err.data, "option -r needs an argument");
    CHECK(!parse_args(&o, &err, ARGS("scan", "--root")));
    CHECK_CONTAINS(err.data, "--root needs an argument");
    CHECK(!parse_args(&o, &err, ARGS("-Z", "scan")));
    CHECK_CONTAINS(err.data, "unknown option -Z");
    CHECK(!parse_args(&o, &err, ARGS("--bogus", "scan")));
    CHECK_CONTAINS(err.data, "unknown option --bogus");
    CHECK(!parse_args(&o, &err, ARGS("--os=plan9", "scan")));
    CHECK_CONTAINS(err.data, "plan9");
    CHECK(!parse_args(&o, &err, ARGS("-q", "-v", "scan")));
    CHECK_CONTAINS(err.data, "contradict");
    CHECK(!parse_args(&o, &err, ARGS("-n")));
    CHECK_CONTAINS(err.data, "no command given");
    CHECK(!parse_args(&o, &err, ARGS("frobnicate")));
    CHECK_CONTAINS(err.data, "unknown command \"frobnicate\"");
    CHECK(!parse_args(&o, &err, ARGS("restore")));
    CHECK_CONTAINS(err.data, "usage: restate restore IMAGE");
    CHECK(!parse_args(&o, &err, ARGS("scan", "extra")));
    CHECK_CONTAINS(err.data, "scan takes no arguments");
    CHECK(!parse_args(&o, &err, ARGS("diff", "one")));
    CHECK_CONTAINS(err.data, "usage: restate diff OLD NEW");
    CHECK(!parse_args(&o, &err, ARGS("buildsheet", "--firmware", "efi")));
    CHECK_CONTAINS(err.data, "--firmware: \"efi\" is not uefi or bios");
    CHECK(parse_args(&o, &err, ARGS("buildsheet", "--target", "vm", "--firmware", "bios")));
    CHECK_STR(o.firmware, "bios");
    CHECK(parse_args(&o, &err, ARGS("installer", "--arch", "arm64")));
    CHECK_STR(o.arch, "arm64");
    CHECK(!parse_args(&o, &err, ARGS("installer", "--arch", "vax")));
    CHECK_CONTAINS(err.data, "--arch: \"vax\" is not a processor restate knows");
    CHECK(parse_args(&o, &err, ARGS("restore", "--packages", "img.tar")));
    CHECK(o.packages);
    CHECK(parse_args(&o, &err, ARGS("restore", "--as", "web-1.lab", "img.tar")));
    CHECK_STR(o.as, "web-1.lab");
    CHECK(!parse_args(&o, &err, ARGS("restore", "--as", "web_1", "img.tar")));
    CHECK_CONTAINS(err.data, "--as: \"web_1\" is not a host name");
    CHECK(parse_args(&o, &err, ARGS("autoinstall", "--clones", "lab.csv")));
    CHECK_STR(o.clones, "lab.csv");
    CHECK(parse_args(&o, &err, ARGS("baseline", "fetch", "img.tar")));
    CHECK_INT(o.command, CMD_BASELINE);
    CHECK_INT(o.nargs, 2);
    CHECK(!parse_args(&o, &err, ARGS("classify")));
    CHECK_CONTAINS(err.data, "usage: restate classify PATH...");
    CHECK(parse_args(&o, &err, ARGS("classify", "/a", "/b", "/c")));
    CHECK_INT(o.nargs, 3);

    TEST_CASE("opts: what a program running restate asks for");
    CHECK(parse_args(&o, &err, ARGS("capture", "-o", "/r", "--result", "/r.json", "--report-group",
                                    "adm", "--progress=json", "--quiesce-with", "unifi",
                                    "--quiesce-with=nextcloud", "--append-only", "--tmpdir",
                                    "/var/tmp", "--passphrase-fd", "0")));
    CHECK_STR(o.result, "/r.json");
    CHECK_STR(o.report_group, "adm");
    CHECK(o.progress_json && !o.progress);
    CHECK_INT(o.nquiesce_with, 2);
    CHECK_STR(o.nquiesce_with == 2 ? o.quiesce_with[1] : NULL, "nextcloud");
    CHECK(o.append_only);
    CHECK_STR(o.tmpdir, "/var/tmp");
    CHECK(o.passphrase_given && o.passphrase_fd == 0);
    CHECK(parse_args(&o, &err, ARGS("-P", "--progress-file", "/p", "check", "--metadata-only",
                                    "--record", "/rec", "--json", "/r")));
    CHECK(o.progress && !o.progress_json && o.metadata_only && o.json);
    CHECK_STR(o.progress_file, "/p");
    CHECK_STR(o.record, "/rec");
    CHECK(parse_args(&o, &err, ARGS("prune", "--whole-packs", "--keep-last", "2", "/r")));
    CHECK(o.whole_packs);
    CHECK(parse_args(&o, &err, ARGS("restore", "--include", "/home/bob", "--include=/etc", "/r")));
    CHECK_INT(o.nincludes, 2);
    CHECK(parse_args(&o, &err, ARGS("copy", "/r::x", "/s")));
    CHECK_INT(o.command, CMD_COPY);
    CHECK(parse_args(&o, &err, ARGS("run", "/etc/restate/jobs.d/n.conf")));
    CHECK_INT(o.command, CMD_RUN);
    CHECK(parse_args(&o, &err, ARGS("features", "--json")));
    CHECK(parse_args(&o, &err, ARGS("estimate")));
    CHECK(parse_args(&o, &err, ARGS("du", "/r")));
    CHECK(!parse_args(&o, &err, ARGS("--progress=yes", "scan")));
    CHECK_CONTAINS(err.data, "--progress: \"yes\" is not json");
    CHECK(!parse_args(&o, &err, ARGS("--quiesce-with", "../x", "capture")));
    CHECK_CONTAINS(err.data, "is not a hook's name");
    CHECK(!parse_args(&o, &err, ARGS("--quiesce-with", "Big", "capture")));
    CHECK(parse_args(&o, &err, ARGS("--hook-option", "postgresql.stop=never",
                                    "--hook-option=openbao.token_file=/etc/a=b", "capture")));
    CHECK_INT(o.nhook_options, 2);
    CHECK_STR(o.nhook_options == 2 ? o.hook_options[1] : NULL, "openbao.token_file=/etc/a=b");
    CHECK(!parse_args(&o, &err, ARGS("--hook-option", "stop=never", "capture")));
    CHECK_CONTAINS(err.data, "is not HOOK.KEY=VALUE");
    CHECK(!rs_hook_setting_ok("postgresql.stop") && !rs_hook_setting_ok(".stop=x") &&
          !rs_hook_setting_ok("postgresql.=x") && !rs_hook_setting_ok("Big.stop=x") &&
          !rs_hook_setting_ok("postgresql.Stop=x") && !rs_hook_setting_ok("pg.a=b\nc") &&
          !rs_hook_setting_ok("pg=a.b") && rs_hook_setting_ok("pg.a="));
    CHECK(!parse_args(&o, &err, ARGS("--tmpdir", "tmp", "capture")));
    CHECK_CONTAINS(err.data, "--tmpdir: \"tmp\" is not an absolute path");
    CHECK(!parse_args(&o, &err, ARGS("--passphrase-fd", "x", "sign", "a")));
    CHECK_CONTAINS(err.data, "is not a file descriptor");
    CHECK(!parse_args(&o, &err, ARGS("--passphrase-fd", "5000", "sign", "a")));
    CHECK(!rs_hook_name_ok(NULL) && !rs_hook_name_ok("") && !rs_hook_name_ok("-x"));
    CHECK(rs_hook_name_ok("my_hook-2"));

    TEST_CASE("opts: command names");
    CHECK_STR(rs_command_name(CMD_VERIFY), "verify");
    CHECK_STR(rs_command_name(CMD_NONE), "(none)");
    CHECK_STR(rs_command_name_at(0), "capture");
    CHECK(rs_command_name_at(1000) == NULL);
    CHECK_STR(rs_option_name(0), "root");
    CHECK(rs_option_name(1000) == NULL);

    TEST_CASE("opts: the help lists every command and option");
    CHECK_INT(rs_test_capture(print_help, NULL, &out, &errtext), 0);
    CHECK_CONTAINS(out, "Usage: restate [OPTION]... COMMAND");
    CHECK_CONTAINS(out, "  scan ");
    CHECK_CONTAINS(out, "  diff OLD NEW");
    CHECK_CONTAINS(out, "      --os=NAME");
    CHECK_CONTAINS(out, "  -x, --one-file-system");
    CHECK_CONTAINS(out, "Exit status:");
    CHECK_CONTAINS(out, RESTATE_COPYRIGHT);
    CHECK_CONTAINS(out, "Try 'restate --help'");
    {
        /* Nothing in the help is wider than a terminal. */
        const char *line = out;

        while (line && *line)
        {
            const char *nl = strchr(line, '\n');
            size_t      len = nl ? (size_t)(nl - line) : strlen(line);

            CHECK(len <= 80);
            line = nl ? nl + 1 : NULL;
        }
    }
    free(out);
    free(errtext);

    rs_options_free(&o);
    rs_buf_free(&err);
}
