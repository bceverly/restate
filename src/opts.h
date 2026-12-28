/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * The command line: `restate [OPTION]... COMMAND [ARGUMENT]...`
 *
 * Options may come before or after the command, so `restate scan -o m` and
 * `restate -o m scan` mean the same thing.
 */
#ifndef RESTATE_OPTS_H
#define RESTATE_OPTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "util.h"

/* Long-only options, numbered above any character. */
enum {
    OPT_OS = 256,
    OPT_CACHE,
    OPT_MIRROR,
    OPT_TARGET,
    OPT_ENCRYPT_TO,
    OPT_KEEP_LOCAL,
    OPT_IMAGE_AT,
    OPT_DEB,
    OPT_EXCLUDE,
    OPT_DRY_RUN,
    OPT_CHECK_FIRST,
    OPT_PLAN,
    OPT_NUMERIC_OWNER,
    OPT_RULES_ONLY,
    OPT_QUIESCE,
    OPT_SIGN_WITH,
    OPT_TRUSTED_KEY,
    OPT_ALLOW_UNVERIFIED,
    OPT_NO_LOCK,
    OPT_KEEP_LAST,
    OPT_KEEP_DAILY,
    OPT_KEEP_WEEKLY,
    OPT_KEEP_MONTHLY,
    OPT_KEEP_YEARLY,
    OPT_KEEP_SNAPSHOT,
    OPT_SYSLOG,
    OPT_EXACT_VERSIONS,
    OPT_FETCH_SOURCES,
    OPT_PACKAGES,
    OPT_FIRMWARE,
    OPT_ARCH,
    OPT_IMAGE_FSTAB,
    OPT_OFFLINE,
    OPT_AS,
    OPT_KEEP_NETWORK,
    OPT_CLONES,
    OPT_FIRST_BOOT,
    OPT_IMAGE_FROM,
    OPT_IMAGE_TOKEN_FILE,
    OPT_IMAGE_CA_FILE,
    OPT_IMAGE_PIN_SHA256,
    OPT_IMAGE_DECRYPT_WITH,
    OPT_READ_ALL,
    OPT_QUIESCE_WITH,
    OPT_HOOK_OPTION,
    OPT_APPEND_ONLY,
    OPT_CREATE,
    OPT_FROM_SNAPSHOT,
    OPT_RESULT,
    OPT_GROUP,
    OPT_REPORT_GROUP,
    OPT_JSON,
    OPT_INCLUDE,
    OPT_METADATA_ONLY,
    OPT_RECORD,
    OPT_WHOLE_PACKS,
    OPT_PROGRESS_FILE,
    OPT_TMPDIR,
    OPT_PASSPHRASE_FD,
    OPT_DECRYPT_WITH,
    OPT_INCLUDE_MOUNT,
    OPT_INCLUDE_REPOSITORY,
    OPT_REPOSITORY_TOKEN_FILE,
    OPT_REPOSITORY_CA_FILE,
    OPT_REPOSITORY_PIN_SHA256,
    OPT_UNDO,
    OPT_DROP_UNDO,
    OPT_SIGNING,
    OPT_DROP_SIGNATURES,
    OPT_REWRAP,
    OPT_CONFIRM,
    OPT_EVEN_PROTECTED,
    OPT_GRANTS,
    OPT_NAME,
    OPT_MEMORY,
    OPT_CPUS,
    OPT_NETWORK,
    OPT_MAC,
    OPT_REKEY_APPLY,
    OPT_SITE_SET,
    OPT_SETS_URL
};

enum rs_command {
    CMD_NONE = 0,
#define RS_CMD(id, name, args, min, max, help) id,
#include "commands.def"
#undef RS_CMD
    CMD_COUNT
};

struct rs_options {
    enum rs_command command;
    char          **args;         /* the command's arguments, into argv */
    size_t          nargs;
    const char     *root;         /* NULL: "/", or the index's for verify */
    const char     *output;       /* NULL: standard output */
    const char    **rules_files;
    size_t          nrules_files;
    bool            no_default_rules;
    const char     *os;
    const char     *cache;
    const char     *mirror;
    const char     *target;       /* "vm" or "metal", or NULL: the same machine */
    const char     *firmware;     /* "uefi" or "bios", or NULL: the machine's own */
    const char     *arch;         /* --arch: rebuilt for this processor, or NULL */
    /* --target vm's machine (vmspec.h), 6.0: --name, --memory (MiB, or 0),
     * --cpus (or 0), --network, each, and --mac ("keep" or "new", or NULL). */
    const char     *vm_name;
    uint64_t        vm_memory_mib;
    unsigned        vm_cpus;
    const char    **vm_networks;
    size_t          nvm_networks;
    const char     *vm_mac;
    const char    **recipients;   /* --encrypt-to: public key files */
    size_t          nrecipients;
    const char     *sign_with;    /* --sign-with: a secret key file */
    const char     *sign_with_also; /* a second --sign-with, of the other kind (5.4) */
    const char    **decrypt_with; /* --decrypt-with: secret key files */
    size_t          ndecrypt_with;
    const char    **trusted;      /* --trusted-key: public key files */
    size_t          ntrusted;
    bool            allow_unverified;
    bool            no_lock;        /* --no-lock: read without the readers lock */
    bool            all;
    bool            rules_only;     /* --rules-only */
    bool            baseline_content;
    bool            keep_local;     /* --keep-local-packages */
    bool            quiesce;        /* --quiesce */
    bool            from_snapshot;  /* --from-snapshot */
    unsigned        keep_last;      /* prune --keep-last N, and the rest */
    unsigned        keep_daily;
    unsigned        keep_weekly;
    unsigned        keep_monthly;
    unsigned        keep_yearly;
    const char    **keep_snapshots;   /* --keep-snapshot: held, whatever the rest say */
    size_t          nkeep_snapshots;
    bool            log_outcome;    /* --syslog */
    bool            exact_versions; /* --exact-versions */
    bool            fetch_sources;  /* --fetch-sources */
    const char    **debs;           /* --deb NAME=FILE, each */
    size_t          ndebs;
    const char    **excludes;       /* --exclude PATTERN, each */
    size_t          nexcludes;
    bool            dry_run;
    bool            check_first;    /* restore: read it all first */
    bool            plan_only;      /* restore --plan: dry, from the index alone */
    bool            packages;       /* --packages: diff by package, restore them */
    bool            numeric_owner;
    bool            image_fstab;    /* restore: the image's, whatever disks
                                     * they name */
    bool            offline;        /* restore --packages: no network */
    const char     *image_at;       /* --image-at */
    const char     *as;             /* restore --as: the copy's host name */
    bool            keep_network;   /* restore: the machine's own network */
    const char     *clones;         /* autoinstall --clones: the CSV of copies */
    const char    **first_boot;     /* autoinstall --first-boot: run at the first boot */
    size_t          nfirst_boot;
    /* autoinstall --image-from: the repository as the installer reaches it,
     * and what it reaches it with (docs/rebuild-from-proxy.md). */
    const char     *image_from;
    const char     *image_token_file;
    const char     *image_ca_file;
    const char    **image_pins;
    size_t          nimage_pins;
    const char     *image_decrypt_with;
    bool            read_all;       /* check: every snapshot read, as restore would */
    bool            metadata_only;  /* check: no index read, no key needed */
    const char     *record;         /* check, prune: what was there at the last check */
    bool            whole_packs;    /* prune: no index read, whole packs only */
    const char    **quiesce_with;   /* --quiesce-with NAME, each */
    size_t          nquiesce_with;
    const char    **hook_options;   /* --hook-option HOOK.KEY=VALUE, each */
    size_t          nhook_options;
    bool            append_only;    /* capture: add files only */
    bool            create;         /* capture: init the repository if need be */
    const char     *result;         /* --result FILE */
    const char     *report_group;   /* --report-group GROUP */
    const char     *group;          /* --group GROUP, for protect */
    bool            json;           /* --json */
    const char    **includes;       /* restore --include PATTERN, each */
    size_t          nincludes;
    const char    **include_mounts; /* --include-mount PATH, each */
    size_t          ninclude_mounts;
    const char    **include_repositories; /* --include-repository PATH, each */
    size_t          ninclude_repositories;
    bool            progress_json;  /* --progress=json */
    const char     *progress_file;  /* --progress-file FILE */
    const char     *tmpdir;         /* --tmpdir DIR */
    const char     *undo;           /* --undo DIR: rekey */
    const char     *drop_undo;      /* --drop-undo DIR: rekey */
    const char     *rekey_apply;    /* --apply DIR: rekey (6.0) */
    const char     *site_set;       /* autoinstall --site-set FILE: OpenBSD's */
    const char     *sets_url;       /* autoinstall --sets-url URL: the BSDs' sets */
    bool            drop_signatures; /* --drop-signatures: rekey (5.5) */
    bool            rewrap;         /* --rewrap: rekey, from one post-quantum key to another */
    bool            signing;        /* --signing: keygen */
    const char     *confirm;        /* --confirm ID: destroy (5.6) */
    bool            even_protected; /* --even-protected: destroy (5.6) */
    const char     *grants;         /* --grants DIR: repos (5.6) */
    /* A repository behind restate-proxy: --repository-token-file and the
     * rest, or a job's keys of those names. */
    const char     *repository_token_file;
    const char     *repository_ca_file;
    const char    **repository_pins; /* --repository-pin-sha256, at most two */
    size_t          nrepository_pins;
    int             passphrase_fd;  /* --passphrase-fd N, where passphrase_given */
    bool            passphrase_given;
    const char     *passphrase_file; /* a job's passphrase_file; no option sets it */
    bool            one_fs;
    bool            no_hash;
    bool            quiet;
    bool            progress;
    bool            verbose;
    bool            help;
    bool            version;

    /* verify, status: the index's classification (index.h), classified by
     * instead of the rules options. Set by them, never by an option. */
    const struct rs_jval *classified;
};

/*
 * Fills `o` from the command line. Returns false with a one-line reason in
 * `err` on a usage error. `o` must be released with rs_options_free whatever
 * the result.
 */
bool rs_options_parse(int argc, char **argv, struct rs_options *o, struct rs_buf *err);
void rs_options_free(struct rs_options *o);

const char *rs_command_name(enum rs_command cmd);
/* The i'th option's long name, and the i'th command's name, in the order
 * --help lists them; NULL past the last. */
const char *rs_option_name(size_t i);
const char *rs_command_name_at(size_t i);
/* Whether `name` can be a hook's (--quiesce-with): lowercase letters, digits,
 * '-' and '_', not starting with '-'. */
bool rs_hook_name_ok(const char *name);
/* Whether `s` is a setting for a hook (--hook-option): "HOOK.KEY=VALUE", with
 * HOOK a hook's name, KEY lowercase letters, digits and '_', and VALUE
 * printable, on one line. */
bool rs_hook_setting_ok(const char *s);

void rs_print_help(FILE *out);
void rs_print_version(FILE *out);
void rs_print_usage_hint(FILE *out);

#endif /* RESTATE_OPTS_H */
