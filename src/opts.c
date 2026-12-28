/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "opts.h"

#include <getopt.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "arch.h"
#include "bsdrebuild.h"
#include "crypto.h"
#include "identity.h"
#include "remote.h"
#include "rules.h"
#include "vmspec.h"

/* Descriptions start at this column in --help, and wrap to fit 80. */
#define HELP_COLUMN 26
#define HELP_WIDTH  79

static const struct option long_options[] = {
#define RS_OPT(code, name, arg, argname, help) { name, arg, NULL, code },
#include "options.def"
#undef RS_OPT
    { NULL, 0, NULL, 0 }
};

struct option_help {
    const char *name;
    const char *argname;
    const char *help;
    int         code;
    int         arg;
};

static const struct option_help option_help[] = {
#define RS_OPT(code, name, arg, argname, help) { name, argname, help, code, arg },
#include "options.def"
#undef RS_OPT
};

struct command_info {
    enum rs_command id;
    const char     *name;
    const char     *args;
    int             min;
    int             max;
    const char     *help;
};

static const struct command_info commands[] = {
#define RS_CMD(id, name, args, min, max, help) { id, name, args, min, max, help },
#include "commands.def"
#undef RS_CMD
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* "r:o:R:Na..." built from the table, so it cannot disagree with it. */
static void short_options(char *out, size_t size)
{
    size_t n = 0;
    size_t i;

    /* The leading ':' makes getopt report a missing argument as ':' rather
     * than '?', so the two errors can be told apart. */
    out[n++] = ':';
    for (i = 0; i < COUNT(option_help) && n + 4 < size; i++)
    {
        int code = option_help[i].code;

        if (code > 0 && code < 256)
        {
            out[n++] = (char)code;
            if (option_help[i].arg != no_argument)
            {
                out[n++] = ':';
            }
            if (option_help[i].arg == optional_argument)
            {
                out[n++] = ':';
            }
        }
    }
    out[n] = '\0';
}

/*
 * Rewinds getopt so the parser can run more than once in one process, which
 * the unit tests do. glibc and musl reset on optind = 0; the BSDs and macOS
 * have optreset for it instead.
 */
static void reset_getopt(void)
{
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__OpenBSD__) || defined(__DragonFly__)
    optreset = 1;
    optind = 1;
#else
    optind = 0;
#endif
}

const char *rs_option_name(size_t i)
{
    return i < COUNT(option_help) ? option_help[i].name : NULL;
}

const char *rs_command_name_at(size_t i)
{
    return i < COUNT(commands) ? commands[i].name : NULL;
}

const char *rs_command_name(enum rs_command cmd)
{
    size_t i;

    for (i = 0; i < COUNT(commands); i++)
    {
        if (commands[i].id == cmd)
        {
            return commands[i].name;
        }
    }
    return "(none)";
}

/*
 * The option getopt just rejected, spelled the way the user typed it.
 *
 * optopt alone cannot do this: for a long option glibc sets it to the short
 * letter the option maps to, so "--root" with no argument came out as "-r".
 * The argument getopt last looked at is argv[optind - 1], and when that is a
 * "--" option it is the right thing to show -- minus any "=value", which may
 * be long or private.
 */
static const char *offending(char **argv, int code)
{
    static char shown[64];
    const char *arg = optind > 0 ? argv[optind - 1] : NULL;

    if (arg && arg[0] == '-' && arg[1] == '-')
    {
        size_t n = strcspn(arg, "=");

        if (n >= sizeof(shown))
        {
            n = sizeof(shown) - 1;
        }
        memcpy(shown, arg, n);
        shown[n] = '\0';
        return shown;
    }
    if (code > 0 && code < 256)
    {
        shown[0] = '-';
        shown[1] = (char)code;
        shown[2] = '\0';
        return shown;
    }
    return arg ? arg : "?";
}

void rs_options_free(struct rs_options *o)
{
    free(o->vm_networks);
    o->vm_networks = NULL;
    o->nvm_networks = 0;
    free(o->rules_files);
    o->rules_files = NULL;
    o->nrules_files = 0;
    free(o->recipients);
    o->recipients = NULL;
    o->nrecipients = 0;
    free(o->keep_snapshots);
    o->keep_snapshots = NULL;
    o->nkeep_snapshots = 0;
    free(o->first_boot);
    o->first_boot = NULL;
    o->nfirst_boot = 0;
    free(o->image_pins);
    o->image_pins = NULL;
    o->nimage_pins = 0;
    free(o->trusted);
    o->trusted = NULL;
    o->ntrusted = 0;
    free(o->decrypt_with);
    o->decrypt_with = NULL;
    o->ndecrypt_with = 0;
    free(o->repository_pins);
    o->repository_pins = NULL;
    o->nrepository_pins = 0;
    free(o->debs);
    o->debs = NULL;
    o->ndebs = 0;
    free(o->excludes);
    o->excludes = NULL;
    o->nexcludes = 0;
    free(o->includes);
    o->includes = NULL;
    o->nincludes = 0;
    free(o->include_mounts);
    o->include_mounts = NULL;
    o->ninclude_mounts = 0;
    free(o->include_repositories);
    o->include_repositories = NULL;
    o->ninclude_repositories = 0;
    free(o->quiesce_with);
    o->quiesce_with = NULL;
    o->nquiesce_with = 0;
    free(o->hook_options);
    o->hook_options = NULL;
    o->nhook_options = 0;
}

/* A hook's name: what a file in hooks.d can be called. */
bool rs_hook_name_ok(const char *name)
{
    size_t i;

    if (!name || name[0] == '\0' || name[0] == '.' || name[0] == '-' || strlen(name) > 64)
    {
        return false;
    }
    for (i = 0; name[i]; i++)
    {
        char c = name[i];

        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
        {
            return false;
        }
    }
    return true;
}

bool rs_hook_setting_ok(const char *s)
{
    const char *dot = strchr(s, '.');
    const char *eq = strchr(s, '=');
    const char *p;
    char       *hook;
    bool        ok;

    if (!dot || !eq || eq < dot || dot == s || eq == dot + 1)
    {
        return false;
    }
    hook = rs_xstrndup(s, (size_t)(dot - s));
    ok = rs_hook_name_ok(hook);
    free(hook);
    for (p = dot + 1; ok && p < eq; p++)
    {
        ok = (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_';
    }
    /* The value: anything printable, which a hook reads as one line. */
    for (p = eq + 1; ok && *p; p++)
    {
        ok = (unsigned char)*p >= 0x20 && *p != 0x7f;
    }
    return ok;
}

/* The most of anything prune is told to keep: far more than anyone means. */
#define COUNT_MAX 100000u

/* A count: decimal digits alone, at most COUNT_MAX. */
static bool count_arg(const char *s, unsigned *out)
{
    unsigned long v = 0;
    size_t        i;

    if (s[0] == '\0' || strlen(s) > 6)
    {
        return false;
    }
    for (i = 0; s[i]; i++)
    {
        if (s[i] < '0' || s[i] > '9')
        {
            return false;
        }
        v = v * 10 + (unsigned long)(s[i] - '0');
    }
    if (v > COUNT_MAX)
    {
        return false;
    }
    *out = (unsigned)v;
    return true;
}

bool rs_options_parse(int argc, char **argv, struct rs_options *o, struct rs_buf *err)
{
    char                       shortopts[3 * COUNT(option_help) + 2];
    int                        c;
    size_t                     i;
    const struct command_info *cmd = NULL;

    memset(o, 0, sizeof(*o));
    short_options(shortopts, sizeof(shortopts));
    reset_getopt();
    opterr = 0;   /* the errors below say it better */

    /* flawfinder recalls getopt implementations that overflowed on long
     * arguments decades ago; this is the system libc's, and the arguments are
     * only ever pointed at, never copied. */
    /* Flawfinder: ignore */
    while ((c = getopt_long(argc, argv, shortopts, long_options, NULL)) != -1)
    {
        switch (c)
        {
        case 'r':
            o->root = optarg;
            break;
        case 'o':
            o->output = optarg;
            break;
        case 'R':
            o->rules_files = rs_xreallocarray(o->rules_files, o->nrules_files + 1,
                                              sizeof(*o->rules_files));
            o->rules_files[o->nrules_files++] = optarg;
            break;
        case 'N':
            o->no_default_rules = true;
            break;
        case OPT_OS:
            if (!rs_rules_known_os(optarg))
            {
                rs_buf_addf(err, "--os: no built-in rules for \"%s\" (linux, freebsd, "
                            "openbsd, netbsd or darwin)", optarg);
                return false;
            }
            o->os = optarg;
            break;
        case OPT_CACHE:
            o->cache = optarg;
            break;
        case OPT_MIRROR:
            if (!rs_starts_with(optarg, "https://") && !rs_starts_with(optarg, "file://"))
            {
                rs_buf_addf(err, "--mirror: \"%s\" is not an https:// or file:// URL", optarg);
                return false;
            }
            o->mirror = optarg;
            break;
        case OPT_KEEP_SNAPSHOT:
            o->keep_snapshots = rs_xreallocarray(o->keep_snapshots, o->nkeep_snapshots + 1,
                                                 sizeof(*o->keep_snapshots));
            o->keep_snapshots[o->nkeep_snapshots++] = optarg;
            break;
        case OPT_ENCRYPT_TO:
            o->recipients = rs_xreallocarray(o->recipients, o->nrecipients + 1,
                                             sizeof(*o->recipients));
            o->recipients[o->nrecipients++] = optarg;
            break;
        case OPT_SIGN_WITH:
            /* Twice at most: an OpenPGP key and a post-quantum one, each
             * signature in a file of its own (rs_sign_pair sorts them). */
            if (o->sign_with_also)
            {
                rs_buf_addstr(err, "--sign-with: given more than twice (one OpenPGP key and "
                                   "one post-quantum key at most)");
                return false;
            }
            if (o->sign_with)
            {
                o->sign_with_also = optarg;
            } else
            {
                o->sign_with = optarg;
            }
            break;
        case OPT_DECRYPT_WITH:
            o->decrypt_with = rs_xreallocarray(o->decrypt_with, o->ndecrypt_with + 1,
                                               sizeof(*o->decrypt_with));
            o->decrypt_with[o->ndecrypt_with++] = optarg;
            break;
        case OPT_TRUSTED_KEY:
            o->trusted = rs_xreallocarray(o->trusted, o->ntrusted + 1, sizeof(*o->trusted));
            o->trusted[o->ntrusted++] = optarg;
            break;
        case OPT_NO_LOCK:
            o->no_lock = true;
            break;
        case OPT_ALLOW_UNVERIFIED:
            o->allow_unverified = true;
            break;
        case OPT_TARGET:
            if (strcmp(optarg, "vm") != 0 && strcmp(optarg, "metal") != 0)
            {
                rs_buf_addf(err, "--target: \"%s\" is not vm or metal", optarg);
                return false;
            }
            o->target = optarg;
            break;
        case OPT_FIRMWARE:
            if (strcmp(optarg, "uefi") != 0 && strcmp(optarg, "bios") != 0)
            {
                rs_buf_addf(err, "--firmware: \"%s\" is not uefi or bios", optarg);
                return false;
            }
            o->firmware = optarg;
            break;
        case OPT_NAME:
            if (!rs_vm_name_ok(optarg))
            {
                rs_buf_addf(err, "--name: \"%s\" is not a virtual machine's name: 1 to 64 "
                            "letters, digits, '.', '-' and '_', not starting with '.' or '-'",
                            optarg);
                return false;
            }
            o->vm_name = optarg;
            break;
        case OPT_MEMORY:
            if (!rs_vm_memory_parse(optarg, &o->vm_memory_mib))
            {
                rs_buf_addf(err, "--memory: \"%s\" is not MiB, or GiB ending in G, from 512 "
                            "MiB to 16 TiB", optarg);
                return false;
            }
            break;
        case OPT_CPUS:
            if (!rs_vm_cpus_parse(optarg, &o->vm_cpus))
            {
                rs_buf_addf(err, "--cpus: \"%s\" is not a number from 1 to 512", optarg);
                return false;
            }
            break;
        case OPT_NETWORK:
            if (!rs_vm_network_ok(optarg))
            {
                rs_buf_addf(err, "--network: \"%s\" is not a libvirt network's name or "
                            "bridge=NAME", optarg);
                return false;
            }
            if (o->nvm_networks >= RS_VM_MAX_NETWORKS)
            {
                rs_buf_addf(err, "--network: at most %d", RS_VM_MAX_NETWORKS);
                return false;
            }
            o->vm_networks = rs_xreallocarray(o->vm_networks, o->nvm_networks + 1,
                                              sizeof(*o->vm_networks));
            o->vm_networks[o->nvm_networks++] = optarg;
            break;
        case OPT_REKEY_APPLY:
            o->rekey_apply = optarg;
            break;
        case OPT_SITE_SET:
            o->site_set = optarg;
            break;
        case OPT_SETS_URL:
            if (!rs_bsd_sets_url_ok(optarg))
            {
                rs_buf_addf(err, "--sets-url: \"%s\" is not http[s]://HOST[:PORT]/DIR", optarg);
                return false;
            }
            o->sets_url = optarg;
            break;
        case OPT_MAC:
            if (strcmp(optarg, "keep") != 0 && strcmp(optarg, "new") != 0)
            {
                rs_buf_addf(err, "--mac: \"%s\" is not keep or new", optarg);
                return false;
            }
            o->vm_mac = optarg;
            break;
        case OPT_ARCH:
            if (!rs_arch_find(optarg))
            {
                rs_buf_addf(err, "--arch: \"%s\" is not a processor restate knows "
                            "(x86_64, aarch64, ppc64le, riscv64, s390x, ppc64, i686, armv7l)",
                            optarg);
                return false;
            }
            o->arch = optarg;
            break;
        case OPT_PACKAGES:
            o->packages = true;
            break;
        case OPT_KEEP_LOCAL:
            o->keep_local = true;
            break;
        case OPT_EXCLUDE:
            o->excludes = rs_xreallocarray(o->excludes, o->nexcludes + 1, sizeof(*o->excludes));
            o->excludes[o->nexcludes++] = optarg;
            break;
        case OPT_CHECK_FIRST:
            o->check_first = true;
            break;
        case OPT_DRY_RUN:
            o->dry_run = true;
            break;
        case OPT_PLAN:
            o->plan_only = true;
            o->dry_run = true;
            break;
        case OPT_IMAGE_FSTAB:
            o->image_fstab = true;
            break;
        case OPT_OFFLINE:
            o->offline = true;
            break;
        case OPT_NUMERIC_OWNER:
            o->numeric_owner = true;
            break;
        case OPT_RULES_ONLY:
            o->rules_only = true;
            break;
        case OPT_QUIESCE:
            o->quiesce = true;
            break;
        case OPT_KEEP_LAST:
        case OPT_KEEP_DAILY:
        case OPT_KEEP_WEEKLY:
        case OPT_KEEP_MONTHLY:
        case OPT_KEEP_YEARLY:
        {
            unsigned *to = c == OPT_KEEP_LAST      ? &o->keep_last
                           : c == OPT_KEEP_DAILY   ? &o->keep_daily
                           : c == OPT_KEEP_WEEKLY  ? &o->keep_weekly
                           : c == OPT_KEEP_MONTHLY ? &o->keep_monthly
                                                   : &o->keep_yearly;

            if (!count_arg(optarg, to))
            {
                rs_buf_addf(err, "%s: \"%s\" is not a number from 0 to %u", offending(argv, c),
                            optarg, COUNT_MAX);
                return false;
            }
            break;
        }
        case OPT_SYSLOG:
            o->log_outcome = true;
            break;
        case OPT_EXACT_VERSIONS:
            o->exact_versions = true;
            break;
        case OPT_FETCH_SOURCES:
            o->fetch_sources = true;
            break;
        case OPT_DEB:
            o->debs = rs_xreallocarray(o->debs, o->ndebs + 1, sizeof(*o->debs));
            o->debs[o->ndebs++] = optarg;
            break;
        case OPT_AS:
            if (!rs_identity_name_ok(optarg))
            {
                rs_buf_addf(err, "--as: \"%s\" is not a host name (letters, digits and "
                            "hyphens, in labels of at most 63 separated by dots)", optarg);
                return false;
            }
            o->as = optarg;
            break;
        case OPT_KEEP_NETWORK:
            o->keep_network = true;
            break;
        case OPT_CLONES:
            o->clones = optarg;
            break;
        case OPT_IMAGE_FROM:
        {
            struct rs_buf why;

            rs_buf_init(&why);
            if (!rs_remote_url_ok(optarg, &why))
            {
                rs_buf_addf(err, "--image-from: %s", why.data ? why.data : optarg);
                rs_buf_free(&why);
                return false;
            }
            rs_buf_free(&why);
            o->image_from = optarg;
            break;
        }
        case OPT_IMAGE_TOKEN_FILE:
            o->image_token_file = optarg;
            break;
        case OPT_IMAGE_CA_FILE:
            o->image_ca_file = optarg;
            break;
        case OPT_IMAGE_PIN_SHA256:
            if (!rs_remote_pin_ok(optarg) || o->nimage_pins >= 2)
            {
                rs_buf_addf(err, "--image-pin-sha256: \"%s\" is not a public key's SHA-256 in "
                            "base64, or a third one", optarg);
                return false;
            }
            o->image_pins = rs_xreallocarray(o->image_pins, o->nimage_pins + 1,
                                             sizeof(*o->image_pins));
            o->image_pins[o->nimage_pins++] = optarg;
            break;
        case OPT_IMAGE_DECRYPT_WITH:
            o->image_decrypt_with = optarg;
            break;
        case OPT_FIRST_BOOT:
            o->first_boot = rs_xreallocarray(o->first_boot, o->nfirst_boot + 1,
                                             sizeof(*o->first_boot));
            o->first_boot[o->nfirst_boot++] = optarg;
            break;
        case OPT_READ_ALL:
            o->read_all = true;
            break;
        case OPT_METADATA_ONLY:
            o->metadata_only = true;
            break;
        case OPT_RECORD:
            o->record = optarg;
            break;
        case OPT_WHOLE_PACKS:
            o->whole_packs = true;
            break;
        case OPT_QUIESCE_WITH:
            if (!rs_hook_name_ok(optarg))
            {
                rs_buf_addf(err, "--quiesce-with: \"%s\" is not a hook's name (lowercase letters, "
                            "digits, '-' and '_')", optarg);
                return false;
            }
            o->quiesce_with = rs_xreallocarray(o->quiesce_with, o->nquiesce_with + 1,
                                               sizeof(*o->quiesce_with));
            o->quiesce_with[o->nquiesce_with++] = optarg;
            break;
        case OPT_HOOK_OPTION:
            if (!rs_hook_setting_ok(optarg))
            {
                rs_buf_addf(err, "--hook-option: \"%s\" is not HOOK.KEY=VALUE (a hook's name, a "
                            "key of lowercase letters, digits and '_', and a value on one line)",
                            optarg);
                return false;
            }
            o->hook_options = rs_xreallocarray(o->hook_options, o->nhook_options + 1,
                                               sizeof(*o->hook_options));
            o->hook_options[o->nhook_options++] = optarg;
            break;
        case OPT_APPEND_ONLY:
            o->append_only = true;
            break;
        case OPT_CREATE:
            o->create = true;
            break;
        case OPT_FROM_SNAPSHOT:
            o->from_snapshot = true;
            break;
        case OPT_RESULT:
            o->result = optarg;
            break;
        case OPT_REPORT_GROUP:
            o->report_group = optarg;
            break;
        case OPT_GROUP:
            o->group = optarg;
            break;
        case OPT_JSON:
            o->json = true;
            break;
        case OPT_INCLUDE:
            o->includes = rs_xreallocarray(o->includes, o->nincludes + 1, sizeof(*o->includes));
            o->includes[o->nincludes++] = optarg;
            break;
        case OPT_INCLUDE_MOUNT:
            if (optarg[0] != '/')
            {
                rs_buf_addf(err, "--include-mount: \"%s\" is not an absolute path", optarg);
                return false;
            }
            o->include_mounts = rs_xreallocarray(o->include_mounts, o->ninclude_mounts + 1,
                                                 sizeof(*o->include_mounts));
            o->include_mounts[o->ninclude_mounts++] = optarg;
            break;
        case OPT_INCLUDE_REPOSITORY:
            if (optarg[0] != '/')
            {
                rs_buf_addf(err, "--include-repository: \"%s\" is not an absolute path", optarg);
                return false;
            }
            o->include_repositories =
                rs_xreallocarray(o->include_repositories, o->ninclude_repositories + 1,
                                 sizeof(*o->include_repositories));
            o->include_repositories[o->ninclude_repositories++] = optarg;
            break;
        case OPT_PROGRESS_FILE:
            o->progress_file = optarg;
            break;
        case OPT_REPOSITORY_TOKEN_FILE:
            o->repository_token_file = optarg;
            break;
        case OPT_REPOSITORY_CA_FILE:
            o->repository_ca_file = optarg;
            break;
        case OPT_REPOSITORY_PIN_SHA256:
            if (!rs_remote_pin_ok(optarg))
            {
                rs_buf_addf(err, "--repository-pin-sha256: \"%s\" is not a key's SHA-256 in "
                            "base64, as openssl prints it (44 characters, the last '=')",
                            optarg);
                return false;
            }
            if (o->nrepository_pins == 2)
            {
                rs_buf_addstr(err, "--repository-pin-sha256: at most two, the key in use and "
                                   "the one replacing it");
                return false;
            }
            o->repository_pins = rs_xreallocarray(o->repository_pins, o->nrepository_pins + 1,
                                                  sizeof(*o->repository_pins));
            o->repository_pins[o->nrepository_pins++] = optarg;
            break;
        case OPT_UNDO:
            if (optarg[0] != '/')
            {
                rs_buf_addf(err, "--undo: \"%s\" is not an absolute path", optarg);
                return false;
            }
            o->undo = optarg;
            break;
        case OPT_DROP_UNDO:
            if (optarg[0] != '/')
            {
                rs_buf_addf(err, "--drop-undo: \"%s\" is not an absolute path", optarg);
                return false;
            }
            o->drop_undo = optarg;
            break;
        case OPT_SIGNING:
            o->signing = true;
            break;
        case OPT_DROP_SIGNATURES:
            o->drop_signatures = true;
            break;
        case OPT_REWRAP:
            o->rewrap = true;
            break;
        case OPT_CONFIRM:
            o->confirm = optarg;
            break;
        case OPT_EVEN_PROTECTED:
            o->even_protected = true;
            break;
        case OPT_GRANTS:
            o->grants = optarg;
            break;
        case OPT_TMPDIR:
            if (optarg[0] != '/')
            {
                rs_buf_addf(err, "--tmpdir: \"%s\" is not an absolute path", optarg);
                return false;
            }
            o->tmpdir = optarg;
            break;
        case OPT_PASSPHRASE_FD:
        {
            unsigned fd = 0;

            if (!count_arg(optarg, &fd) || fd > 1023)
            {
                rs_buf_addf(err, "--passphrase-fd: \"%s\" is not a file descriptor", optarg);
                return false;
            }
            o->passphrase_fd = (int)fd;
            o->passphrase_given = true;
            break;
        }
        case OPT_IMAGE_AT:
            if (optarg[0] != '/')
            {
                rs_buf_addf(err, "--image-at: \"%s\" is not an absolute path", optarg);
                return false;
            }
            o->image_at = optarg;
            break;
        case 'a':
            o->all = true;
            break;
        case 'B':
            o->baseline_content = true;
            break;
        case 'x':
            o->one_fs = true;
            break;
        case 'n':
            o->no_hash = true;
            break;
        case 'P':
            if (optarg && strcmp(optarg, "json") != 0)
            {
                rs_buf_addf(err, "--progress: \"%s\" is not json; give --progress alone for "
                            "lines people read", optarg);
                return false;
            }
            o->progress = !optarg;
            o->progress_json = optarg != NULL;
            break;
        case 'q':
            o->quiet = true;
            break;
        case 'v':
            o->verbose = true;
            break;
        case 'h':
            o->help = true;
            break;
        case 'V':
            o->version = true;
            break;
        case ':':
            rs_buf_addf(err, "option %s needs an argument", offending(argv, optopt));
            return false;
        case '?':
        default:
            rs_buf_addf(err, "unknown option %s", offending(argv, optopt));
            return false;
        }
    }

    if (o->quiet && o->verbose)
    {
        rs_buf_addstr(err, "--quiet and --verbose contradict each other");
        return false;
    }
    if (o->help || o->version)
    {
        return true;
    }
    if (optind >= argc)
    {
        rs_buf_addstr(err, "no command given");
        return false;
    }
    for (i = 0; i < COUNT(commands); i++)
    {
        if (strcmp(commands[i].name, argv[optind]) == 0)
        {
            cmd = &commands[i];
            break;
        }
    }
    if (!cmd)
    {
        rs_buf_addf(err, "unknown command \"%s\"", argv[optind]);
        return false;
    }
    o->command = cmd->id;
    o->args = argv + optind + 1;
    o->nargs = (size_t)(argc - optind - 1);
    if (o->nargs < (size_t)cmd->min ||
        (cmd->max >= 0 && o->nargs > (size_t)cmd->max))
    {
        if (cmd->args[0] == '\0')
        {
            rs_buf_addf(err, "%s takes no arguments", cmd->name);
        } else
        {
            rs_buf_addf(err, "usage: restate %s %s", cmd->name, cmd->args);
        }
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */

/* Prints `text` from the current column `col`, wrapping at HELP_WIDTH with a
 * hanging indent of HELP_COLUMN. */
static void wrap(FILE *out, size_t col, const char *text)
{
    const char *p = text;

    if (col >= HELP_COLUMN - 1)
    {
        (void)fputc('\n', out);
        col = 0;
    }
    (void)fprintf(out, "%*s", (int)(HELP_COLUMN - col), "");
    col = HELP_COLUMN;
    while (*p != '\0')
    {
        const char *word = p;
        size_t      len;

        while (*p != '\0' && *p != ' ')
        {
            p++;
        }
        len = (size_t)(p - word);
        if (col > HELP_COLUMN && col + 1 + len > HELP_WIDTH)
        {
            (void)fprintf(out, "\n%*s", HELP_COLUMN, "");
            col = HELP_COLUMN;
        } else if (col > HELP_COLUMN)
        {
            (void)fputc(' ', out);
            col++;
        }
        (void)fwrite(word, 1, len, out);
        col += len;
        while (*p == ' ')
        {
            p++;
        }
    }
    (void)fputc('\n', out);
}

void rs_print_help(FILE *out)
{
    size_t i;

    (void)fprintf(out, "Usage: restate [OPTION]... COMMAND [ARGUMENT]...\n"
                       "\n"
                       "Records what makes this machine different from a fresh install of its\n"
                       "operating system, so that after a reinstall the difference can be put\n"
                       "back. Every path is classified by a set of rules as ephemeral (never\n"
                       "kept), expendable (kept only with --all), baseline (supplied by the\n"
                       "operating system or its packages) or state (always kept). An image is a\n"
                       ".tar holding index.json -- every recorded path with its owner, mode,\n"
                       "times and SHA-256 -- and the content of everything kept.\n"
                       "\n"
                       "Commands:\n");
    for (i = 0; i < COUNT(commands); i++)
    {
        int n = fprintf(out, "  %s%s%s", commands[i].name,
                        commands[i].args[0] ? " " : "", commands[i].args);

        wrap(out, n > 0 ? (size_t)n : 0, commands[i].help);
    }
    (void)fprintf(out, "\nOptions:\n");
    for (i = 0; i < COUNT(option_help); i++)
    {
        const struct option_help *h = &option_help[i];
        int                       n;

        if (h->arg == optional_argument)
        {
            n = fprintf(out, "  -%c, --%s[=%s]", h->code, h->name, h->argname);
        } else if (h->code > 0 && h->code < 256)
        {
            n = fprintf(out, "  -%c, --%s%s%s", h->code, h->name,
                        h->argname ? "=" : "", h->argname ? h->argname : "");
        } else
        {
            n = fprintf(out, "      --%s%s%s", h->name,
                        h->argname ? "=" : "", h->argname ? h->argname : "");
        }
        wrap(out, n > 0 ? (size_t)n : 0, h->help);
    }
    (void)fprintf(out, "\n"
                       "Exit status:\n"
                       "  0  success; for diff and verify, no differences\n"
                       "  1  differences were found\n"
                       "  2  trouble: a usage error, a bad image, index or rules file, an I/O "
                       "error\n"
                       "  3  incomplete: files unread or not put back; check: repository damaged\n"
                       "  4  the image is not signed by a --trusted-key, and was not used\n"
                       "  5  busy: another capture or prune is running, and nothing was done\n"
                       "\n"
                       "Examples:\n"
                       "  restate capture -o /var/backups/web01.tar\n"
                       "  restate capture --progress -o /var/backups/web01.tar\n"
                       "  restate scan -o web01.json\n"
                       "  restate diff monday.tar tuesday.tar\n"
                       "  restate verify /var/backups/web01.tar\n"
                       "  restate init /var/backups/repo && restate capture -o /var/backups/repo\n"
                       "  restate prune --keep-daily 7 --keep-weekly 4 /var/backups/repo\n"
                       "  restate check --read-all /var/backups/repo\n"
                       "  restate check --metadata-only --record /var/lib/repo.record /srv/repo\n"
                       "  restate copy /var/backups/repo /mnt/offsite/repo\n"
                       "  restate run /etc/restate/jobs.d/nightly.conf\n"
                       "  restate restore --as web02 --packages /var/backups/repo\n"
                       "  restate classify /etc/passwd /var/cache/apt /usr/bin/ls\n"
                       "  restate rules > site.rules && restate -N -R site.rules scan\n"
                       "\n"
                       "Report bugs at https://github.com/bceverly/restate/issues\n");
}

void rs_print_version(FILE *out)
{
    struct rs_buf err;
    bool          ok;

    /* The cryptography it was built with, tried: a build whose OpenSSL
     * cannot do what an encrypted repository will ask of it says so here,
     * where every package's check reads it, not at a capture. */
    rs_buf_init(&err);
    ok = rs_crypto_selftest(&err);
    (void)fprintf(out, "restate %s\n"
                       "%s\n"
                       "License: BSD 2-Clause <https://opensource.org/license/bsd-2-clause>\n"
                       "Cryptography: %s, %s %s\n",
                  RESTATE_VERSION, RESTATE_COPYRIGHT, rs_crypto_library(), RS_CRYPTO_KEM,
                  ok ? "self-test passed" : "SELF-TEST FAILED");
    if (!ok)
    {
        (void)fprintf(out, "  %s\n", err.data ? err.data : "");
    }
    rs_buf_free(&err);
}

void rs_print_usage_hint(FILE *out)
{
    (void)fprintf(out, "Try 'restate --help' for more information.\n");
}
