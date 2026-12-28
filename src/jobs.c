/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "jobs.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "arch.h"
#include "bsdrebuild.h"
#include "identity.h"
#include "remote.h"
#include "repo.h"
#include "restate.h"
#include "result.h"
#include "vmspec.h"

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

/* The commands a job can be. */
enum {
    J_CAPTURE   = 1u << 0,
    J_PRUNE     = 1u << 1,
    J_CHECK     = 1u << 2,
    J_COPY      = 1u << 3,
    J_SNAPSHOTS = 1u << 4,
    J_RESTORE   = 1u << 5,
    J_ESTIMATE  = 1u << 6,
    J_DU        = 1u << 7,
    J_REPACK    = 1u << 8,
    J_PROTECT   = 1u << 9,
    J_STATUS    = 1u << 10,
    J_LIST      = 1u << 11,
    J_SIGN      = 1u << 12,
    J_DIFF      = 1u << 13,
    J_MACHINE   = 1u << 14,
    J_SHEET     = 1u << 15,
    J_AUTO      = 1u << 16,
    J_REKEY     = 1u << 17,
    J_ANY       = 0x3ffffu,
    /* What describes a machine and its rebuild, from an image or this one. */
    J_REBUILD   = J_SHEET | J_AUTO,
    /* Every one that can read what is encrypted, and so may need a key. */
    J_DECRYPTS  = J_ANY & ~(J_ESTIMATE | J_PROTECT | J_SIGN)
};

static const struct {
    const char     *name;
    enum rs_command cmd;
    unsigned        bit;
} job_commands[] = {
    { "capture", CMD_CAPTURE, J_CAPTURE },       { "prune", CMD_PRUNE, J_PRUNE },
    { "check", CMD_CHECK, J_CHECK },             { "copy", CMD_COPY, J_COPY },
    { "snapshots", CMD_SNAPSHOTS, J_SNAPSHOTS }, { "restore", CMD_RESTORE, J_RESTORE },
    { "estimate", CMD_ESTIMATE, J_ESTIMATE },    { "du", CMD_DU, J_DU },
    { "repack", CMD_REPACK, J_REPACK },          { "protect", CMD_PROTECT, J_PROTECT },
    { "status", CMD_STATUS, J_STATUS },          { "list", CMD_LIST, J_LIST },
    { "sign", CMD_SIGN, J_SIGN },               { "diff", CMD_DIFF, J_DIFF },
    { "machine", CMD_MACHINE, J_MACHINE },       { "buildsheet", CMD_BUILDSHEET, J_SHEET },
    { "autoinstall", CMD_AUTOINSTALL, J_AUTO },  { "rekey", CMD_REKEY, J_REKEY },
};

enum kind {
    K_COMMAND = 0,
    K_BOOL,
    K_COUNT,
    K_PATH,       /* absolute, with no "." or ".." in it */
    K_PATTERN,    /* as a rules file writes one */
    K_NAME,       /* a hook's or a group's */
    K_SETTING,    /* a hook's: HOOK.KEY=VALUE */
    K_SNAPSHOT,   /* NAME, or REPO::NAME */
    K_REPOSITORY, /* as K_PATH, or https://HOST[:PORT]/v1/CLIENT */
    K_PIN,        /* a public key's SHA-256, in base64 */
    /* A snapshot's name alone, as a repository has it. */
    K_SNAPSHOT_NAME,
    K_HOST,       /* a host name, as --as takes it */
    K_TARGET,     /* vm or metal */
    K_ARCH,       /* a processor restate knows */
    K_FIRMWARE,   /* uefi or bios */
    K_URL,        /* a repository behind restate-proxy alone */
    K_VM_NAME,    /* a virtual machine's name, as --name takes it */
    K_MEMORY,     /* MiB, or GiB ending in G */
    K_CPUS,       /* 1 to 512 */
    K_NETWORK,    /* a libvirt network, or bridge=NAME */
    K_MAC,        /* keep or new */
    K_SETS_URL    /* http[s]://HOST[:PORT]/DIR */
};

enum key_id {
    KEY_COMMAND = 0,
    KEY_REPOSITORY,
    KEY_SNAPSHOT,
    KEY_PATH,
    KEY_ROOT,
    KEY_RESTORE_ROOT,
    KEY_RULES,
    KEY_ALL,
    KEY_BASELINE_CONTENT,
    KEY_ONE_FILE_SYSTEM,
    KEY_QUIESCE,
    KEY_QUIESCE_WITH,
    KEY_HOOK_OPTION,
    KEY_ENCRYPT_TO,
    KEY_SIGN_WITH,
    KEY_DECRYPT_WITH,
    KEY_PASSPHRASE_FILE,
    KEY_TRUSTED_KEY,
    KEY_ALLOW_UNVERIFIED,
    KEY_APPEND_ONLY,
    KEY_CREATE,
    KEY_FROM_SNAPSHOT,
    KEY_KEEP_LAST,
    KEY_KEEP_DAILY,
    KEY_KEEP_WEEKLY,
    KEY_KEEP_MONTHLY,
    KEY_KEEP_YEARLY,
    KEY_KEEP_SNAPSHOT,
    KEY_WHOLE_PACKS,
    KEY_READ_ALL,
    KEY_METADATA_ONLY,
    KEY_RECORD,
    KEY_COPY_TO,
    KEY_INCLUDE,
    KEY_EXCLUDE,
    KEY_DRY_RUN,
    KEY_CHECK_FIRST,
    KEY_KEEP_NETWORK,
    KEY_PLAN,
    KEY_TMPDIR,
    KEY_SYSLOG,
    KEY_RESULT,
    KEY_PROGRESS,
    KEY_REPORT_GROUP,
    KEY_GROUP,
    KEY_FROM,
    KEY_TO,
    KEY_PACKAGES,
    KEY_OUTPUT,
    KEY_INCLUDE_MOUNT,
    KEY_INCLUDE_REPOSITORY,
    KEY_IMAGE,
    KEY_AS,
    KEY_TARGET,
    KEY_ARCH,
    KEY_FIRMWARE,
    KEY_EXACT_VERSIONS,
    KEY_IMAGE_AT,
    KEY_CLONES,
    KEY_FIRST_BOOT,
    KEY_IMAGE_FROM,
    KEY_IMAGE_TOKEN_FILE,
    KEY_IMAGE_CA_FILE,
    KEY_IMAGE_PIN_SHA256,
    KEY_IMAGE_DECRYPT_WITH,
    KEY_NO_LOCK,
    KEY_REPOSITORY_TOKEN_FILE,
    KEY_REPOSITORY_CA_FILE,
    KEY_REPOSITORY_PIN_SHA256,
    KEY_DROP_UNDO,
    KEY_DROP_SIGNATURES,
    KEY_REWRAP,
    KEY_NAME,
    KEY_MEMORY,
    KEY_CPUS,
    KEY_NETWORK,
    KEY_MAC,
    KEY_APPLY,
    KEY_SITE_SET,
    KEY_SETS_URL,
    KEY_COUNT
};

static const struct key {
    const char *name;
    enum kind   kind;
    bool        repeat;
    unsigned    commands;
} keys[KEY_COUNT] = {
    [KEY_COMMAND] = { "command", K_COMMAND, false, J_ANY },
    /* autoinstall's only with image_from: otherwise the file it writes
     * unpacks an image, exported (rebuild_args). */
    [KEY_REPOSITORY] = { "repository", K_REPOSITORY, false, J_ANY & ~J_ESTIMATE },
    [KEY_SNAPSHOT] = { "snapshot", K_SNAPSHOT, false,
                       J_RESTORE | J_COPY | J_STATUS | J_LIST | J_SIGN | J_MACHINE | J_SHEET |
                           J_AUTO },
    [KEY_PATH] = { "path", K_PATH, false, J_LIST },
    [KEY_ROOT] = { "root", K_PATH, false, J_CAPTURE | J_ESTIMATE | J_STATUS },
    [KEY_RESTORE_ROOT] = { "restore_root", K_PATH, false, J_RESTORE },
    [KEY_RULES] = { "rules", K_PATH, true, J_CAPTURE | J_ESTIMATE | J_RESTORE | J_STATUS },
    [KEY_ALL] = { "all", K_BOOL, false, J_CAPTURE | J_ESTIMATE | J_STATUS },
    [KEY_BASELINE_CONTENT] = { "baseline_content", K_BOOL, false, J_CAPTURE | J_ESTIMATE },
    [KEY_ONE_FILE_SYSTEM] = { "one_file_system", K_BOOL, false,
                              J_CAPTURE | J_ESTIMATE | J_STATUS },
    [KEY_QUIESCE] = { "quiesce", K_BOOL, false, J_CAPTURE },
    [KEY_QUIESCE_WITH] = { "quiesce_with", K_NAME, true, J_CAPTURE },
    [KEY_HOOK_OPTION] = { "hook_option", K_SETTING, true, J_CAPTURE },
    [KEY_ENCRYPT_TO] = { "encrypt_to", K_PATH, true, J_CAPTURE | J_PRUNE | J_REKEY },
    [KEY_SIGN_WITH] = { "sign_with", K_PATH, true, J_CAPTURE | J_SIGN | J_REKEY },
    [KEY_DECRYPT_WITH] = { "decrypt_with", K_PATH, true, J_DECRYPTS },
    [KEY_PASSPHRASE_FILE] = { "passphrase_file", K_PATH, false, J_DECRYPTS | J_SIGN },
    [KEY_TRUSTED_KEY] = { "trusted_key", K_PATH, true,
                          J_RESTORE | J_CHECK | J_STATUS | J_LIST | J_SNAPSHOTS | J_DIFF |
                              J_REBUILD },
    [KEY_ALLOW_UNVERIFIED] = { "allow_unverified", K_BOOL, false, J_RESTORE },
    [KEY_APPEND_ONLY] = { "append_only", K_BOOL, false, J_CAPTURE },
    [KEY_CREATE] = { "create", K_BOOL, false, J_CAPTURE },
    [KEY_FROM_SNAPSHOT] = { "from_snapshot", K_BOOL, false, J_CAPTURE },
    [KEY_KEEP_LAST] = { "keep_last", K_COUNT, false, J_PRUNE },
    [KEY_KEEP_DAILY] = { "keep_daily", K_COUNT, false, J_PRUNE },
    [KEY_KEEP_WEEKLY] = { "keep_weekly", K_COUNT, false, J_PRUNE },
    [KEY_KEEP_MONTHLY] = { "keep_monthly", K_COUNT, false, J_PRUNE },
    [KEY_KEEP_YEARLY] = { "keep_yearly", K_COUNT, false, J_PRUNE },
    [KEY_KEEP_SNAPSHOT] = { "keep_snapshot", K_SNAPSHOT_NAME, true, J_PRUNE },
    [KEY_WHOLE_PACKS] = { "whole_packs", K_BOOL, false, J_PRUNE },
    [KEY_READ_ALL] = { "read_all", K_BOOL, false, J_CHECK },
    [KEY_METADATA_ONLY] = { "metadata_only", K_BOOL, false, J_CHECK },
    [KEY_RECORD] = { "record", K_PATH, false, J_CHECK | J_PRUNE | J_REPACK },
    [KEY_COPY_TO] = { "copy_to", K_REPOSITORY, false, J_COPY },
    [KEY_INCLUDE] = { "include", K_PATTERN, true, J_RESTORE },
    [KEY_EXCLUDE] = { "exclude", K_PATTERN, true, J_RESTORE },
    [KEY_DRY_RUN] = { "dry_run", K_BOOL, false, J_RESTORE | J_PRUNE | J_REPACK | J_REKEY },
    [KEY_CHECK_FIRST] = { "check_first", K_BOOL, false, J_RESTORE },
    [KEY_KEEP_NETWORK] = { "keep_network", K_BOOL, false, J_RESTORE },
    [KEY_PLAN] = { "plan", K_BOOL, false, J_RESTORE },
    [KEY_TMPDIR] = { "tmpdir", K_PATH, false, J_CAPTURE },
    [KEY_SYSLOG] = { "syslog", K_BOOL, false,
                     J_CAPTURE | J_PRUNE | J_CHECK | J_COPY | J_REPACK | J_PROTECT | J_REKEY },
    [KEY_RESULT] = { "result", K_PATH, false, J_ANY },
    [KEY_PROGRESS] = { "progress", K_PATH, false, J_ANY },
    [KEY_REPORT_GROUP] = { "report_group", K_NAME, false, J_ANY },
    [KEY_GROUP] = { "group", K_NAME, false, J_PROTECT },
    [KEY_FROM] = { "from", K_SNAPSHOT, false, J_DIFF },
    [KEY_TO] = { "to", K_SNAPSHOT, false, J_DIFF },
    [KEY_PACKAGES] = { "packages", K_BOOL, false, J_DIFF | J_RESTORE },
    [KEY_OUTPUT] = { "output", K_PATH, false, J_DIFF | J_MACHINE | J_REBUILD },
    [KEY_INCLUDE_MOUNT] = { "include_mount", K_PATH, true, J_CAPTURE | J_ESTIMATE | J_STATUS },
    [KEY_INCLUDE_REPOSITORY] = { "include_repository", K_PATH, true,
                                 J_CAPTURE | J_ESTIMATE | J_STATUS },
    [KEY_IMAGE] = { "image", K_PATH, false, J_MACHINE | J_REBUILD },
    [KEY_AS] = { "as", K_HOST, false, J_RESTORE },
    /* machine's too from 6.0: --target vm adds the virtual machine. */
    [KEY_TARGET] = { "target", K_TARGET, false, J_REBUILD | J_MACHINE },
    [KEY_ARCH] = { "arch", K_ARCH, false, J_REBUILD | J_RESTORE | J_MACHINE },
    [KEY_FIRMWARE] = { "firmware", K_FIRMWARE, false, J_REBUILD | J_MACHINE },
    [KEY_EXACT_VERSIONS] = { "exact_versions", K_BOOL, false, J_REBUILD | J_RESTORE },
    [KEY_IMAGE_AT] = { "image_at", K_PATH, false, J_AUTO },
    [KEY_CLONES] = { "clones", K_PATH, false, J_AUTO | J_MACHINE },
    [KEY_FIRST_BOOT] = { "first_boot", K_PATH, true, J_AUTO },
    [KEY_IMAGE_FROM] = { "image_from", K_URL, false, J_AUTO },
    [KEY_IMAGE_TOKEN_FILE] = { "image_token_file", K_PATH, false, J_AUTO },
    [KEY_IMAGE_CA_FILE] = { "image_ca_file", K_PATH, false, J_AUTO },
    [KEY_IMAGE_PIN_SHA256] = { "image_pin_sha256", K_PIN, true, J_AUTO },
    [KEY_IMAGE_DECRYPT_WITH] = { "image_decrypt_with", K_PATH, false, J_AUTO },
    [KEY_NO_LOCK] = { "no_lock", K_BOOL, false,
                      J_RESTORE | J_CHECK | J_COPY | J_DIFF | J_LIST | J_SNAPSHOTS | J_STATUS },
    [KEY_REPOSITORY_TOKEN_FILE] = { "repository_token_file", K_PATH, false, J_ANY & ~J_ESTIMATE },
    [KEY_REPOSITORY_CA_FILE] = { "repository_ca_file", K_PATH, false, J_ANY & ~J_ESTIMATE },
    [KEY_REPOSITORY_PIN_SHA256] = { "repository_pin_sha256", K_PIN, true, J_ANY & ~J_ESTIMATE },
    [KEY_DROP_UNDO] = { "drop_undo", K_PATH, false, J_REKEY },
    [KEY_DROP_SIGNATURES] = { "drop_signatures", K_BOOL, false, J_REKEY },
    [KEY_REWRAP] = { "rewrap", K_BOOL, false, J_REKEY },
    [KEY_NAME] = { "name", K_VM_NAME, false, J_REBUILD | J_MACHINE },
    [KEY_MEMORY] = { "memory", K_MEMORY, false, J_REBUILD | J_MACHINE },
    [KEY_CPUS] = { "cpus", K_CPUS, false, J_REBUILD | J_MACHINE },
    [KEY_NETWORK] = { "network", K_NETWORK, true, J_REBUILD | J_MACHINE },
    [KEY_MAC] = { "mac", K_MAC, false, J_REBUILD | J_MACHINE },
    /* rekey --apply DIR (6.0): as drop_undo, the storage host's. */
    [KEY_APPLY] = { "apply", K_PATH, false, J_REKEY },
    [KEY_SITE_SET] = { "site_set", K_PATH, false, J_AUTO },
    [KEY_SETS_URL] = { "sets_url", K_SETS_URL, false, J_AUTO },
};

const char *const *rs_job_keys(size_t *n)
{
    static const char *names[KEY_COUNT];
    size_t             i;

    for (i = 0; i < KEY_COUNT; i++)
    {
        names[i] = keys[i].name;
    }
    *n = KEY_COUNT;
    return names;
}

const char *const *rs_job_commands(size_t *n)
{
    static const char *names[sizeof(job_commands) / sizeof(job_commands[0])];
    size_t             i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        names[i] = job_commands[i].name;
    }
    *n = sizeof(names) / sizeof(names[0]);
    return names;
}

const char *const *rs_job_command_keys(size_t which, size_t *n)
{
    static const char *names[KEY_COUNT];
    size_t             i;

    *n = 0;
    for (i = 0; i < KEY_COUNT; i++)
    {
        if (keys[i].commands & job_commands[which].bit)
        {
            names[(*n)++] = keys[i].name;
        }
    }
    return names;
}

void rs_job_init(struct rs_job *job)
{
    memset(job, 0, sizeof(*job));
    job->opts.passphrase_fd = -1;
}

void rs_job_free(struct rs_job *job)
{
    size_t i;

    rs_options_free(&job->opts);
    for (i = 0; i < job->nstrings; i++)
    {
        free(job->strings[i]);
    }
    free(job->strings);
    free(job->ref);
    rs_job_init(job);
}

/* A copy of `s` that lives as long as the job. On Windows, a path written
 * as Windows writes one -- C:\x, \\server\share -- is taken in restate's
 * form (src/win/compat.h), as one on the command line is. */
static char *keep(struct rs_job *job, const char *s, size_t len)
{
    char *copy = rs_xstrndup(s, len);

#ifdef _WIN32
    if ((len >= 3 && copy[1] == ':' && (copy[2] == '\\' || copy[2] == '/') &&
         ((copy[0] >= 'A' && copy[0] <= 'Z') || (copy[0] >= 'a' && copy[0] <= 'z'))) ||
        (len >= 2 && copy[0] == '\\' && copy[1] == '\\'))
    {
        char *form = rs_win_from_native(copy);

        free(copy);
        copy = form;
    }
#endif

    job->strings = rs_xreallocarray(job->strings, job->nstrings + 1, sizeof(*job->strings));
    job->strings[job->nstrings++] = copy;
    return copy;
}

/* Appends `v` to a list of options. */
static void add(const char ***list, size_t *n, const char *v)
{
    *list = rs_xreallocarray(*list, *n + 1, sizeof(**list));
    (*list)[(*n)++] = v;
}

/* A path a job can give: absolute, printable, with no "." or ".." in it,
 * and no "//". */
static bool path_ok(const char *v)
{
    size_t i;

    if (v[0] != '/' || strlen(v) >= 4096)
    {
        return false;
    }
    for (i = 0; v[i]; i++)
    {
        if ((unsigned char)v[i] < 0x20 || v[i] == 0x7f)
        {
            return false;
        }
        if (v[i] == '/' &&
            (v[i + 1] == '/' ||
             (v[i + 1] == '.' && (v[i + 2] == '/' || v[i + 2] == '\0' ||
                                  (v[i + 2] == '.' && (v[i + 3] == '/' || v[i + 3] == '\0'))))))
        {
            return false;
        }
    }
    return true;
}

/* A group's or a hook's name: letters, digits, '.', '-' and '_'. */
static bool name_ok(const char *v)
{
    size_t i;

    if (v[0] == '\0' || v[0] == '-' || v[0] == '.' || strlen(v) > 64)
    {
        return false;
    }
    for (i = 0; v[i]; i++)
    {
        char c = v[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-' || c == '_'))
        {
            return false;
        }
    }
    return true;
}

static bool printable(const char *v)
{
    size_t i;

    for (i = 0; v[i]; i++)
    {
        if ((unsigned char)v[i] < 0x20 || v[i] == 0x7f)
        {
            return false;
        }
    }
    return v[0] != '\0';
}

/* A snapshot's name alone, or REPO::NAME with REPO a path. */
static bool repository_ok(const char *v)
{
    struct rs_buf ignore;
    bool          ok;

    if (!rs_remote_is(v))
    {
        return path_ok(v);
    }
    rs_buf_init(&ignore);
    ok = rs_remote_url_ok(v, &ignore);
    rs_buf_free(&ignore);
    return ok;
}

static bool snapshot_ok(const char *v)
{
    const char *sep = strstr(rs_remote_sep_from(v), "::");
    size_t      i;

    if (sep)
    {
        char *repo = rs_xstrndup(v, (size_t)(sep - v));
        bool  ok = repository_ok(repo) && !strstr(sep + 2, "::");

        free(repo);
        v = sep + 2;
        if (!ok)
        {
            return false;
        }
    }
    if (v[0] == '\0' || v[0] == '.' || strlen(v) > 64)
    {
        return false;
    }
    for (i = 0; v[i]; i++)
    {
        char c = v[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '-' || c == '_'))
        {
            return false;
        }
    }
    return true;
}

static bool bool_value(const char *v, bool *out)
{
    if (strcmp(v, "true") == 0 || strcmp(v, "yes") == 0)
    {
        *out = true;
        return true;
    }
    if (strcmp(v, "false") == 0 || strcmp(v, "no") == 0)
    {
        *out = false;
        return true;
    }
    return false;
}

static bool count_value(const char *v, unsigned *out)
{
    unsigned long n = 0;
    size_t        i;

    if (v[0] == '\0' || strlen(v) > 6 || (v[0] == '0' && v[1] != '\0'))
    {
        return false;
    }
    for (i = 0; v[i]; i++)
    {
        if (v[i] < '0' || v[i] > '9')
        {
            return false;
        }
        n = n * 10 + (unsigned long)(v[i] - '0');
    }
    if (n > 100000)
    {
        return false;
    }
    *out = (unsigned)n;
    return true;
}

/* The value `v` checked as `kind` says. */
static bool value_ok(enum kind kind, const char *v)
{
    bool     b;
    unsigned u;

    switch (kind)
    {
    case K_BOOL:
        return bool_value(v, &b);
    case K_COUNT:
        return count_value(v, &u);
    case K_PATH:
        return path_ok(v);
    case K_PATTERN:
        return printable(v);
    case K_NAME:
        return name_ok(v);
    case K_SETTING:
        return rs_hook_setting_ok(v);
    case K_SNAPSHOT:
        return snapshot_ok(v);
    case K_REPOSITORY:
        return repository_ok(v);
    case K_PIN:
        return rs_remote_pin_ok(v);
    case K_SNAPSHOT_NAME:
        return rs_repo_name_valid(v);
    case K_HOST:
        return rs_identity_name_ok(v);
    case K_TARGET:
        return strcmp(v, "vm") == 0 || strcmp(v, "metal") == 0;
    case K_ARCH:
        return rs_arch_find(v) != NULL;
    case K_FIRMWARE:
        return strcmp(v, "uefi") == 0 || strcmp(v, "bios") == 0;
    case K_VM_NAME:
        return rs_vm_name_ok(v);
    case K_MEMORY:
    {
        uint64_t mib;

        return rs_vm_memory_parse(v, &mib);
    }
    case K_CPUS:
        return rs_vm_cpus_parse(v, &u);
    case K_NETWORK:
        return rs_vm_network_ok(v);
    case K_MAC:
        return strcmp(v, "keep") == 0 || strcmp(v, "new") == 0;
    case K_SETS_URL:
        return rs_bsd_sets_url_ok(v);
    case K_URL:
    {
        struct rs_buf why;
        bool          ok;

        rs_buf_init(&why);
        ok = rs_remote_url_ok(v, &why);
        rs_buf_free(&why);
        return ok;
    }
    case K_COMMAND:
    default:
        return true;
    }
}

static const char *kind_words(enum kind kind)
{
    switch (kind)
    {
    case K_BOOL:
        return "true or false";
    case K_COUNT:
        return "a number from 0 to 100000";
    case K_PATH:
        return "an absolute path, with no \".\" or \"..\" in it";
    case K_PATTERN:
        return "a pattern";
    case K_NAME:
        return "a name of letters, digits, '.', '-' and '_'";
    case K_SETTING:
        return "HOOK.KEY=VALUE: a hook's name, a key of lowercase letters, digits and '_', "
               "and a value";
    case K_SNAPSHOT:
        return "a snapshot's name, or REPO::NAME";
    case K_REPOSITORY:
        return "an absolute path, with no \".\" or \"..\" in it, or a repository behind "
               "restate-proxy, https://HOST[:PORT]/v1/CLIENT";
    case K_PIN:
        return "a public key's SHA-256 in base64, as openssl prints it";
    case K_SNAPSHOT_NAME:
        return "a snapshot's name, as restate snapshots lists it";
    case K_HOST:
        return "a host name: letters, digits and hyphens, in labels of at most 63 separated "
               "by dots";
    case K_TARGET:
        return "vm or metal";
    case K_ARCH:
        return "a processor restate knows (x86_64, aarch64, ppc64le, riscv64, s390x, ppc64, "
               "i686, armv7l)";
    case K_FIRMWARE:
        return "uefi or bios";
    case K_URL:
        return "a repository behind restate-proxy, https://HOST[:PORT]/v1/CLIENT";
    case K_VM_NAME:
        return "a virtual machine's name: 1 to 64 letters, digits, '.', '-' and '_', not "
               "starting with '.' or '-'";
    case K_MEMORY:
        return "MiB, or GiB ending in G, from 512 MiB to 16 TiB";
    case K_CPUS:
        return "a number from 1 to 512";
    case K_NETWORK:
        return "a libvirt network's name, or bridge=NAME";
    case K_MAC:
        return "keep or new";
    case K_SETS_URL:
        return "where the installer gets its sets, http[s]://HOST[:PORT]/DIR";
    case K_COMMAND:
    default:
        return "a command";
    }
}

/* Sets what key `k` says in the job's options. The value is checked. */
static void apply(struct rs_job *job, enum key_id k, const char *v)
{
    struct rs_options *o = &job->opts;
    bool               b = false;
    unsigned           u = 0;

    (void)bool_value(v, &b);
    (void)count_value(v, &u);
    switch (k)
    {
    case KEY_REPOSITORY:
    case KEY_SNAPSHOT:
    case KEY_PATH:
    case KEY_COPY_TO:
    case KEY_COMMAND:
        break;   /* made into arguments once the whole job is read */
    case KEY_ROOT:
    case KEY_RESTORE_ROOT:
        o->root = v;
        break;
    case KEY_RULES:
        add(&o->rules_files, &o->nrules_files, v);
        break;
    case KEY_ALL:
        o->all = b;
        break;
    case KEY_BASELINE_CONTENT:
        o->baseline_content = b;
        break;
    case KEY_ONE_FILE_SYSTEM:
        o->one_fs = b;
        break;
    case KEY_QUIESCE:
        o->quiesce = b;
        break;
    case KEY_QUIESCE_WITH:
        add(&o->quiesce_with, &o->nquiesce_with, v);
        break;
    case KEY_HOOK_OPTION:
        add(&o->hook_options, &o->nhook_options, v);
        break;
    case KEY_ENCRYPT_TO:
        add(&o->recipients, &o->nrecipients, v);
        break;
    case KEY_SIGN_WITH:
        if (o->sign_with)
        {
            o->sign_with_also = v;
        } else
        {
            o->sign_with = v;
        }
        break;
    case KEY_DECRYPT_WITH:
        add(&o->decrypt_with, &o->ndecrypt_with, v);
        break;
    case KEY_PASSPHRASE_FILE:
        o->passphrase_file = v;
        break;
    case KEY_REPOSITORY_TOKEN_FILE:
        o->repository_token_file = v;
        break;
    case KEY_REPOSITORY_CA_FILE:
        o->repository_ca_file = v;
        break;
    case KEY_REPOSITORY_PIN_SHA256:
        add(&o->repository_pins, &o->nrepository_pins, v);
        break;
    case KEY_APPLY:
        o->rekey_apply = v;
        break;
    case KEY_SITE_SET:
        o->site_set = v;
        break;
    case KEY_SETS_URL:
        o->sets_url = v;
        break;
    case KEY_DROP_UNDO:
        o->drop_undo = v;
        break;
    case KEY_DROP_SIGNATURES:
        o->drop_signatures = b;
        break;
    case KEY_REWRAP:
        o->rewrap = b;
        break;
    case KEY_TRUSTED_KEY:
        add(&o->trusted, &o->ntrusted, v);
        break;
    case KEY_ALLOW_UNVERIFIED:
        o->allow_unverified = b;
        break;
    case KEY_NO_LOCK:
        o->no_lock = b;
        break;
    case KEY_APPEND_ONLY:
        o->append_only = b;
        break;
    case KEY_CREATE:
        o->create = b;
        break;
    case KEY_FROM_SNAPSHOT:
        o->from_snapshot = b;
        break;
    case KEY_KEEP_LAST:
        o->keep_last = u;
        break;
    case KEY_KEEP_DAILY:
        o->keep_daily = u;
        break;
    case KEY_KEEP_WEEKLY:
        o->keep_weekly = u;
        break;
    case KEY_KEEP_MONTHLY:
        o->keep_monthly = u;
        break;
    case KEY_KEEP_YEARLY:
        o->keep_yearly = u;
        break;
    case KEY_KEEP_SNAPSHOT:
        add(&o->keep_snapshots, &o->nkeep_snapshots, v);
        break;
    case KEY_IMAGE:
        break;   /* made into the argument once the whole job is read */
    case KEY_AS:
        o->as = v;
        break;
    case KEY_TARGET:
        o->target = v;
        break;
    case KEY_ARCH:
        o->arch = v;
        break;
    case KEY_FIRMWARE:
        o->firmware = v;
        break;
    case KEY_NAME:
        o->vm_name = v;
        break;
    case KEY_MEMORY:
        (void)rs_vm_memory_parse(v, &o->vm_memory_mib);
        break;
    case KEY_CPUS:
        (void)rs_vm_cpus_parse(v, &o->vm_cpus);
        break;
    case KEY_NETWORK:
        add(&o->vm_networks, &o->nvm_networks, v);
        break;
    case KEY_MAC:
        o->vm_mac = v;
        break;
    case KEY_EXACT_VERSIONS:
        o->exact_versions = b;
        break;
    case KEY_IMAGE_AT:
        o->image_at = v;
        break;
    case KEY_CLONES:
        o->clones = v;
        break;
    case KEY_FIRST_BOOT:
        add(&o->first_boot, &o->nfirst_boot, v);
        break;
    case KEY_IMAGE_FROM:
        o->image_from = v;
        break;
    case KEY_IMAGE_TOKEN_FILE:
        o->image_token_file = v;
        break;
    case KEY_IMAGE_CA_FILE:
        o->image_ca_file = v;
        break;
    case KEY_IMAGE_PIN_SHA256:
        add(&o->image_pins, &o->nimage_pins, v);
        break;
    case KEY_IMAGE_DECRYPT_WITH:
        o->image_decrypt_with = v;
        break;
    case KEY_WHOLE_PACKS:
        o->whole_packs = b;
        break;
    case KEY_READ_ALL:
        o->read_all = b;
        break;
    case KEY_METADATA_ONLY:
        o->metadata_only = b;
        break;
    case KEY_RECORD:
        o->record = v;
        break;
    case KEY_INCLUDE:
        add(&o->includes, &o->nincludes, v);
        break;
    case KEY_INCLUDE_MOUNT:
        add(&o->include_mounts, &o->ninclude_mounts, v);
        break;
    case KEY_INCLUDE_REPOSITORY:
        add(&o->include_repositories, &o->ninclude_repositories, v);
        break;
    case KEY_EXCLUDE:
        add(&o->excludes, &o->nexcludes, v);
        break;
    case KEY_DRY_RUN:
        o->dry_run = b;
        break;
    case KEY_CHECK_FIRST:
        o->check_first = b;
        break;
    case KEY_KEEP_NETWORK:
        o->keep_network = b;
        break;
    case KEY_PLAN:
        /* A plan is a dry run; "plan = false" leaves dry_run as it was. */
        o->plan_only = b;
        o->dry_run = o->dry_run || b;
        break;
    case KEY_TMPDIR:
        o->tmpdir = v;
        break;
    case KEY_SYSLOG:
        o->log_outcome = b;
        break;
    case KEY_RESULT:
        o->result = v;
        break;
    case KEY_PROGRESS:
        o->progress_file = v;
        break;
    case KEY_REPORT_GROUP:
        o->report_group = v;
        break;
    case KEY_GROUP:
        o->group = v;
        break;
    case KEY_FROM:
    case KEY_TO:
        break;   /* made into arguments once the whole job is read */
    case KEY_PACKAGES:
        o->packages = b;
        break;
    case KEY_OUTPUT:
        /* A diff's whole, as JSON (the result has the first changes); a
         * machine's description, a build sheet, an autoinstall file. */
        o->output = v;
        o->json = o->command == CMD_DIFF;
        break;
    case KEY_COUNT:
    default:
        break;
    }
}

/* `snap` (NAME or REPO::NAME) as a reference, in `repo` if it names none;
 * NULL, saying why, if neither does. */
static char *diff_ref(struct rs_job *job, const char *repo, const char *snap, const char *key,
                      const char *name, struct rs_buf *err)
{
    char *made;
    char *ref;

    if (snap && strstr(snap, "::"))
    {
        made = rs_xstrdup(snap);
    } else if (repo)
    {
        made = snap ? rs_xasprintf("%s::%s", repo, snap) : rs_xstrdup(repo);
    } else
    {
        rs_buf_addf(err, "%s: a diff job needs repository, or %s as REPO::NAME", name, key);
        return NULL;
    }
    ref = keep(job, made, strlen(made));
    free(made);
    return ref;
}

/* A diff's two: `to`, or the repository's newest; `from`, or else NULL for
 * the snapshot before `to` (rs_cmd_diff). */
static bool diff_args(struct rs_job *job, const char *const *vals, const char *name,
                      struct rs_buf *err)
{
    const char *repo = vals[KEY_REPOSITORY];
    char       *to = diff_ref(job, repo, vals[KEY_TO], "to", name, err);

    if (!to)
    {
        return false;
    }
    job->args[0] = NULL;
    if (vals[KEY_FROM])
    {
        job->args[0] = diff_ref(job, repo, vals[KEY_FROM], "from", name, err);
        if (!job->args[0])
        {
            return false;
        }
    }
    job->args[1] = to;
    job->opts.nargs = 2;
    job->opts.args = job->args;
    return true;
}

/* What a machine, buildsheet or autoinstall job describes: the image it
 * names, a snapshot in a repository (not autoinstall's: the file it writes
 * unpacks an exported image), or else this machine. */
static bool rebuild_args(struct rs_job *job, const char *const *vals, const char *name,
                         struct rs_buf *err)
{
    struct rs_options *o = &job->opts;
    const char        *repo = vals[KEY_REPOSITORY];
    const char        *snap = vals[KEY_SNAPSHOT];
    const char        *image = vals[KEY_IMAGE];

    if (o->command == CMD_AUTOINSTALL && (repo || snap) && !vals[KEY_IMAGE_FROM])
    {
        rs_buf_addf(err, "%s: an autoinstall job's file unpacks an image: it takes image, or "
                    "repository and snapshot with image_from, for the installer to read the "
                    "snapshot from", name);
        return false;
    }
    if (image && (repo || snap))
    {
        rs_buf_addf(err, "%s: image names what to describe, and %s does as well; give one of "
                    "them", name, repo ? "repository" : "snapshot");
        return false;
    }
    if (snap && strstr(snap, "::"))
    {
        if (repo)
        {
            rs_buf_addf(err, "%s: snapshot names its repository (REPO::NAME), and repository "
                        "is given as well; give one of them", name);
            return false;
        }
        job->ref = rs_xstrdup(snap);
    } else if (snap)
    {
        if (!repo)
        {
            rs_buf_addf(err, "%s: snapshot needs repository, or to be REPO::NAME", name);
            return false;
        }
        job->ref = rs_xasprintf("%s::%s", repo, snap);
    } else if (repo)
    {
        job->ref = rs_xstrdup(repo);
    } else if (image)
    {
        job->ref = rs_xstrdup(image);
    }
    job->args[0] = job->ref;
    o->nargs = job->ref ? 1 : 0;
    o->args = job->args;
    return true;
}

/* The arguments the command takes, from the keys that make them. */
static bool make_args(struct rs_job *job, const char *const *vals, const char *name,
                      struct rs_buf *err)
{
    struct rs_options *o = &job->opts;
    const char        *repo = vals[KEY_REPOSITORY];
    const char        *snap = vals[KEY_SNAPSHOT];

    switch (o->command)
    {
    case CMD_CAPTURE:
        o->output = repo;
        break;
    case CMD_PRUNE:
    case CMD_REPACK:
    case CMD_REKEY:
    case CMD_PROTECT:
    case CMD_CHECK:
    case CMD_SNAPSHOTS:
    case CMD_DU:
        job->args[0] = repo ? keep(job, repo, strlen(repo)) : NULL;
        o->nargs = 1;
        break;
    case CMD_COPY:
    case CMD_RESTORE:
    case CMD_STATUS:
    case CMD_LIST:
    case CMD_SIGN:
        if (snap && strstr(snap, "::"))
        {
            if (repo)
            {
                rs_buf_addf(err, "%s: snapshot names its repository (REPO::NAME), and "
                            "repository is given as well; give one of them", name);
                return false;
            }
            job->ref = rs_xstrdup(snap);
        } else if (repo)
        {
            job->ref = snap ? rs_xasprintf("%s::%s", repo, snap) : rs_xstrdup(repo);
        }
        job->args[0] = job->ref;
        job->args[1] = vals[KEY_COPY_TO] ? keep(job, vals[KEY_COPY_TO], strlen(vals[KEY_COPY_TO]))
                                         : NULL;
        o->nargs = o->command == CMD_COPY ? 2 : 1;
        if (o->command == CMD_LIST)
        {
            job->args[1] = vals[KEY_PATH] ? keep(job, vals[KEY_PATH], strlen(vals[KEY_PATH]))
                                          : NULL;
            o->nargs = vals[KEY_PATH] ? 2 : 1;
        }
        if (o->command == CMD_COPY && !vals[KEY_COPY_TO])
        {
            rs_buf_addf(err, "%s: a copy job needs copy_to, the repository to copy to", name);
            return false;
        }
        break;
    case CMD_DIFF:
        return diff_args(job, vals, name, err);
    case CMD_MACHINE:
    case CMD_BUILDSHEET:
    case CMD_AUTOINSTALL:
        return rebuild_args(job, vals, name, err);
    case CMD_ESTIMATE:
    default:
        break;
    }
    if (o->command != CMD_ESTIMATE && !repo && !job->ref)
    {
        rs_buf_addf(err, "%s: a %s job needs repository%s", name, rs_command_name(o->command),
                    o->command == CMD_RESTORE || o->command == CMD_COPY ||
                            o->command == CMD_STATUS || o->command == CMD_LIST ||
                            o->command == CMD_SIGN
                        ? ", or snapshot as REPO::NAME"
                        : "");
        return false;
    }
    o->args = job->args;
    return true;
}

/* One line of a job, from *p, which is moved past it: false at the end.
 * Otherwise its key in [*ks, *ke) and its value in [*vs, *ve), each without
 * the spaces around them, and *eq NULL if it is not "key = value". A blank
 * line or a comment has *ks == *ve. */
static bool next_line(const char **p, const char *end, const char **ks, const char **ke,
                      const char **eq, const char **vs, const char **ve)
{
    const char *nl;
    const char *stop;

    if (*p >= end)
    {
        return false;
    }
    nl = memchr(*p, '\n', (size_t)(end - *p));
    stop = nl ? nl : end;
    *ks = *p;
    while (*ks < stop && (**ks == ' ' || **ks == '\t'))
    {
        (*ks)++;
    }
    *ve = stop;
    while (*ve > *ks && ((*ve)[-1] == ' ' || (*ve)[-1] == '\t' || (*ve)[-1] == '\r'))
    {
        (*ve)--;
    }
    *p = nl ? nl + 1 : end;
    if (*ks == *ve || **ks == '#')
    {
        *ks = *ve;
        *eq = NULL;
        return true;
    }
    *eq = memchr(*ks, '=', (size_t)(*ve - *ks));
    if (!*eq)
    {
        return true;
    }
    *ke = *eq;
    while (*ke > *ks && ((*ke)[-1] == ' ' || (*ke)[-1] == '\t'))
    {
        (*ke)--;
    }
    *vs = *eq + 1;
    while (*vs < *ve && (**vs == ' ' || **vs == '\t'))
    {
        (*vs)++;
    }
    return true;
}

/* Whether [ks, ke) is the key `name`. */
static bool is_key(const char *ks, const char *ke, const char *name)
{
    return (size_t)(ke - ks) == strlen(name) && memcmp(ks, name, (size_t)(ke - ks)) == 0;
}

void rs_job_reporting(const char *text, size_t len, struct rs_job *job)
{
    const char *p = text;
    const char *end = text + len;
    const char *ks;
    const char *ke = NULL;
    const char *eq;
    const char *vs = NULL;
    const char *ve;
    size_t      i;

    rs_job_free(job);
    if (len > RS_JOB_MAX || memchr(text, '\0', len))
    {
        return;
    }
    while (next_line(&p, end, &ks, &ke, &eq, &vs, &ve))
    {
        const char *value;

        if (!eq)
        {
            continue;
        }
        value = keep(job, vs, (size_t)(ve - vs));
        if (is_key(ks, ke, "result") && !job->opts.result && value_ok(K_PATH, value))
        {
            job->opts.result = value;
        } else if (is_key(ks, ke, "report_group") && !job->opts.report_group &&
                   value_ok(K_NAME, value))
        {
            job->opts.report_group = value;
        } else if (is_key(ks, ke, "command") && job->opts.command == CMD_NONE)
        {
            for (i = 0; i < sizeof(job_commands) / sizeof(job_commands[0]); i++)
            {
                if (strcmp(job_commands[i].name, value) == 0)
                {
                    job->opts.command = job_commands[i].cmd;
                }
            }
        }
    }
}

bool rs_job_parse(const char *text, size_t len, const char *name, struct rs_job *job,
                  struct rs_buf *err)
{
    const char *vals[KEY_COUNT];
    unsigned    lines[KEY_COUNT];
    unsigned    cmd = 0;
    const char *p = text;
    const char *end = text + len;
    unsigned    lineno = 0;
    size_t      i;
    size_t      k;

    rs_job_free(job);
    memset(vals, 0, sizeof(vals));
    memset(lines, 0, sizeof(lines));
    if (len > RS_JOB_MAX)
    {
        rs_buf_addf(err, "%s: larger than a job can be", name);
        return false;
    }
    if (memchr(text, '\0', len))
    {
        rs_buf_addf(err, "%s: it has a NUL byte in it: not a job", name);
        return false;
    }
    for (;;)
    {
        const char *eq;
        const char *ks;
        const char *ke = NULL;
        const char *vs = NULL;
        const char *ve;
        char       *key;
        char       *value;

        if (!next_line(&p, end, &ks, &ke, &eq, &vs, &ve))
        {
            break;
        }
        lineno++;
        if (ks == ve)
        {
            continue;
        }
        if (!eq)
        {
            rs_buf_addf(err, "%s:%u: not \"key = value\"", name, lineno);
            return false;
        }
        key = rs_xstrndup(ks, (size_t)(ke - ks));
        for (k = 0; k < KEY_COUNT && strcmp(keys[k].name, key) != 0; k++)
        {
        }
        if (k == KEY_COUNT)
        {
            rs_buf_addf(err, "%s:%u: \"%.40s\" is not a key a job can have", name, lineno, key);
            free(key);
            return false;
        }
        free(key);
        if (lines[k] && !keys[k].repeat)
        {
            rs_buf_addf(err, "%s:%u: %s is given already, on line %u", name, lineno, keys[k].name,
                        lines[k]);
            return false;
        }
        value = keep(job, vs, (size_t)(ve - vs));
        if (k == KEY_COMMAND)
        {
            for (i = 0; i < sizeof(job_commands) / sizeof(job_commands[0]); i++)
            {
                if (strcmp(job_commands[i].name, value) == 0)
                {
                    cmd = job_commands[i].bit;
                    job->opts.command = job_commands[i].cmd;
                }
            }
            if (!cmd)
            {
                rs_buf_addf(err, "%s:%u: command: \"%.40s\" is not one a job can run (capture, "
                            "prune, check, copy, snapshots, restore, estimate, du, repack, "
                            "protect, status, list, sign, diff, machine, buildsheet, "
                            "autoinstall)", name, lineno, value);
                return false;
            }
        } else if (!value_ok(keys[k].kind, value))
        {
            rs_buf_addf(err, "%s:%u: %s: not %s", name, lineno, keys[k].name,
                        kind_words(keys[k].kind));
            return false;
        }
        if (k == KEY_SIGN_WITH && job->opts.sign_with_also)
        {
            rs_buf_addf(err, "%s:%u: sign_with: given more than twice (one OpenPGP key and one "
                        "post-quantum key at most)", name, lineno);
            return false;
        }
        if (keys[k].repeat)
        {
            apply(job, (enum key_id)k, value);
        }
        vals[k] = value;
        lines[k] = lineno;
    }
    if (!cmd)
    {
        rs_buf_addf(err, "%s: no command: say which, with \"command = capture\" or another", name);
        return false;
    }
    /* Every key is checked against the command once it is known, wherever in
     * the file it came. */
    for (k = 0; k < KEY_COUNT; k++)
    {
        if (!lines[k])
        {
            continue;
        }
        if (!(keys[k].commands & cmd))
        {
            rs_buf_addf(err, "%s:%u: %s means nothing to a %s job", name, lines[k], keys[k].name,
                        rs_command_name(job->opts.command));
            return false;
        }
        if (!keys[k].repeat)
        {
            apply(job, (enum key_id)k, vals[k]);
        }
    }
    return make_args(job, vals, name, err);
}

/* Whether `st` is what only its owner can change: root's, or the user's
 * running it, and writable by no one else. */
static bool owned_safely(const struct stat *st)
{
    return (st->st_uid == 0 || st->st_uid == geteuid()) && (st->st_mode & 022) == 0;
}

/* Whether the command line says nothing but how much to say and where:
 * all a job takes from it. Every other option is here, so that a new one is
 * refused until it is thought about; test_jobs.c tries every option in the
 * table to hold it to that. It is a boundary: a sudoers rule can admit
 * `restate run FILE` for root-owned jobs and rely on nothing more getting in. */
static bool only_reporting(const struct rs_options *o)
{
    bool said = o->root || o->output || o->nrules_files || o->no_default_rules || o->os ||
                o->cache || o->mirror || o->target || o->firmware || o->arch || o->nrecipients ||
                o->sign_with || o->ndecrypt_with || o->ntrusted || o->allow_unverified ||
                o->no_lock ||
                o->all || o->rules_only ||
                o->baseline_content || o->keep_local || o->quiesce || o->from_snapshot ||
                o->keep_last ||
                o->keep_daily || o->keep_weekly || o->keep_monthly || o->keep_yearly ||
                o->nkeep_snapshots ||
                o->exact_versions ||
                o->fetch_sources || o->ndebs || o->nexcludes || o->dry_run || o->check_first ||
                o->plan_only ||
                o->packages || o->numeric_owner || o->image_fstab || o->offline || o->image_at ||
                o->as || o->keep_network ||
                o->clones || o->nfirst_boot || o->image_from || o->image_token_file ||
                o->image_ca_file || o->nimage_pins || o->image_decrypt_with || o->read_all ||
                o->metadata_only ||
                o->record ||
                o->whole_packs || o->nquiesce_with || o->nhook_options || o->append_only ||
                o->create || o->json ||
                o->nincludes || o->tmpdir || o->one_fs || o->no_hash || o->group ||
                o->ninclude_mounts || o->ninclude_repositories || o->repository_token_file ||
                o->repository_ca_file || o->nrepository_pins || o->undo || o->drop_undo ||
                o->signing || o->drop_signatures || o->rewrap || o->confirm ||
                o->even_protected ||
                o->grants || o->vm_name || o->vm_memory_mib || o->vm_cpus ||
                o->nvm_networks || o->vm_mac || o->rekey_apply || o->site_set ||
                o->sets_url;

    return !said;
}

/*
 * A job not run, for `why` (which is freed): said, and written as a failed
 * run's result to the result the job names -- `job` holding what
 * rs_job_reporting found in it, or nothing if it was not read -- or else the
 * command line's, if either names one. Whoever reads results learns why,
 * as from a run that failed later.
 */
static int refused(const struct rs_options *given, const char *path, struct rs_job *job,
                   char *why)
{
    const char *to = job->opts.result ? job->opts.result : given->result;
    const char *group = job->opts.report_group ? job->opts.report_group : given->report_group;

    if (to)
    {
        rs_result_begin(job->opts.command != CMD_NONE ? rs_command_name(job->opts.command)
                                                      : "run");
        rs_jobj_str(rs_result(), "job", path);
    }
    rs_error("%s", why);
    free(why);
    if (to)
    {
        (void)rs_result_write(RESTATE_EXIT_TROUBLE, to, group);
    }
    rs_job_free(job);
    return RESTATE_EXIT_TROUBLE;
}

/* The directory `path` is in. */
static char *dir_of(const char *path)
{
    const char *slash = strrchr(path, '/');

    return slash ? (slash == path ? rs_xstrdup("/") : rs_xstrndup(path, (size_t)(slash - path)))
                 : rs_xstrdup(".");
}

/*
 * Why the file a job's `key` names for a secret -- its decrypt_with,
 * sign_with or passphrase_file -- is not taken, or NULL if it is: it has to be a regular
 * file, not a symlink, root's or the user's and readable and writable by no
 * one else, in a directory only its owner can change, as the job is.
 */
static char *secret_refused(const char *job, const char *key, const char *path)
{
    char       *dir = dir_of(path);
    struct stat st;
    struct stat dst;
    char       *why = NULL;

    if (rs_lstat_secure(path, &st) != 0)
    {
        why = rs_xasprintf("run %s: %s %s: %s", job, key, path, strerror(errno));
    } else if (!S_ISREG(st.st_mode) || !owned_safely(&st) || (st.st_mode & 077) != 0 ||
               rs_lstat_secure(dir, &dst) != 0 || !S_ISDIR(dst.st_mode) ||
               !owned_safely(&dst))
    {
        why = rs_xasprintf("run %s: not run: %s %s has to be a regular file, root's (or yours) "
                           "and readable and writable by no one else, in a directory only its "
                           "owner can change (%s)", job, key, path, dir);
    }
    free(dir);
    return why;
}

int rs_job_load(const struct rs_options *given, struct rs_job *job)
{
    const char   *path = given->args[0];
    char         *dir;
    char         *why;
    size_t        i;
    struct stat   st;
    struct stat   dst;
    struct rs_buf text;
    struct rs_buf err;
    char          chunk[4096];
    ssize_t       n;
    int           fd;
    bool          ok;

    rs_job_init(job);
    if (!only_reporting(given))
    {
        return refused(given, path, job,
                       rs_xasprintf("run %s: what to do is the job's to say; the command line "
                                    "can add only -q, -v, -P, --syslog, --result, "
                                    "--progress-file, --report-group and --passphrase-fd", path));
    }
    dir = dir_of(path);
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
    {
        int saved = errno;

        /* Asked by lstat, not by errno: O_NOFOLLOW's is ELOOP on Linux and
         * OpenBSD, EMLINK on FreeBSD and EFTYPE on NetBSD. */
        free(dir);
        return refused(given, path, job,
                       rs_xasprintf("run %s: %s", path,
                                    lstat(path, &st) == 0 && S_ISLNK(st.st_mode)
                                        ? "a symlink; a job has to be the file itself"
                                        : strerror(saved)));
    }
    ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && owned_safely(&st) &&
         rs_lstat_secure(dir, &dst) == 0 && S_ISDIR(dst.st_mode) && owned_safely(&dst);
    if (!ok)
    {
        /* Not read, so nothing in it is taken: not even where to report. */
        why = rs_xasprintf("run %s: not run: it has to be a regular file, and it and %s have "
                           "to be root's (or yours) and writable by no one else", path, dir);
        (void)close(fd);
        free(dir);
        return refused(given, path, job, why);
    }
    free(dir);
    rs_buf_init(&text);
    rs_buf_add(&text, "", 0);
    while ((n = read(fd, chunk, sizeof(chunk))) != 0)
    {
        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        if (n < 0 || text.len + (size_t)n > RS_JOB_MAX)
        {
            why = rs_xasprintf("run %s: %s", path,
                               n < 0 ? strerror(errno) : "larger than a job can be");
            (void)close(fd);
            rs_buf_free(&text);
            return refused(given, path, job, why);
        }
        rs_buf_add(&text, chunk, (size_t)n);
    }
    (void)close(fd);
    rs_buf_init(&err);
    ok = rs_job_parse(text.data, text.len, path, job, &err);
    if (!ok)
    {
        /* Its own file, safely owned, so where it says to report is taken
         * from it even though the rest is refused. */
        rs_job_reporting(text.data, text.len, job);
        rs_buf_free(&text);
        return refused(given, path, job, rs_buf_detach(&err));
    }
    rs_buf_free(&text);
    rs_buf_free(&err);
    why = NULL;
    for (i = 0; !why && i < job->opts.ndecrypt_with; i++)
    {
        why = secret_refused(path, "decrypt_with", job->opts.decrypt_with[i]);
    }
    if (!why && job->opts.sign_with)
    {
        why = secret_refused(path, "sign_with", job->opts.sign_with);
    }
    if (!why && job->opts.sign_with_also)
    {
        why = secret_refused(path, "sign_with", job->opts.sign_with_also);
    }
    if (!why && job->opts.passphrase_file)
    {
        why = given->passphrase_given
                  ? rs_xasprintf("run %s: passphrase_file and --passphrase-fd both give the "
                                 "passphrase; give it one way", path)
                  : secret_refused(path, "passphrase_file", job->opts.passphrase_file);
    }
    if (!why && job->opts.repository_token_file)
    {
        why = secret_refused(path, "repository_token_file", job->opts.repository_token_file);
    }
    if (!why && job->opts.image_token_file)
    {
        why = secret_refused(path, "image_token_file", job->opts.image_token_file);
    }
    if (!why && job->opts.image_decrypt_with)
    {
        why = secret_refused(path, "image_decrypt_with", job->opts.image_decrypt_with);
    }
    if (!why && job->opts.nimage_pins > 2)
    {
        why = rs_xasprintf("run %s: image_pin_sha256 is given at most twice", path);
    }
    if (!why && job->opts.nrepository_pins > 2)
    {
        why = rs_xasprintf("run %s: repository_pin_sha256 is given at most twice: the key in "
                           "use, and the one replacing it", path);
    }
    if (why)
    {
        return refused(given, path, job, why);
    }
    /* What the command line adds: how much to say, and where to say it. */
    job->opts.quiet = given->quiet;
    job->opts.verbose = given->verbose;
    job->opts.progress = given->progress;
    job->opts.progress_json = given->progress_json;
    job->opts.log_outcome = job->opts.log_outcome || given->log_outcome;
    job->opts.passphrase_fd = given->passphrase_fd;
    job->opts.passphrase_given = given->passphrase_given;
    if (!job->opts.result)
    {
        job->opts.result = given->result;
    }
    if (!job->opts.progress_file)
    {
        job->opts.progress_file = given->progress_file;
    }
    if (!job->opts.report_group)
    {
        job->opts.report_group = given->report_group;
    }
    return RESTATE_EXIT_OK;
}
