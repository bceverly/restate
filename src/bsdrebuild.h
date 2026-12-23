/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * FreeBSD's and OpenBSD's unattended restore: what an autoinstall file puts
 * on the new system for its first boots, after the installer is done.
 *
 * The installers install the system and stop; neither is a place to restore
 * from (bsdinstall's script runs in the new system with no network it can
 * count on, and OpenBSD's installer runs nothing but a site set's
 * install.site). So the restore runs at the new system's first boot, where
 * the network is up: a script, rebuild.sh, under RS_BSD_REBUILD_DIR, run by an
 * rc.d script on FreeBSD (from bsdinstall's script) and from /etc/rc.firsttime
 * on OpenBSD (from the site set's install.site).
 *
 * At the first boot it gets the image -- exported from the repository behind
 * restate-proxy by the restate of the snapshot's own kit (--image-from), or
 * read where --image-at says -- then puts back the package manager's
 * settings, installs the packages, restores the files (keeping the new
 * /etc/fstab), removes the token, the key and the image whatever happened,
 * and reboots. At the next boot, in the restored system, it runs each
 * --first-boot file in order. A failed restore runs none of them.
 *
 * Its state, in RS_BSD_REBUILD_DIR/state, says what it is to do: "pending"
 * restores, "restored" runs the --first-boot files; it is set to "running" or
 * "first-boot" before either begins, and either found at a boot becomes
 * "interrupted", never begun again. So the restore cannot run twice, nor the
 * first-boot files. What each step did is in RS_BSD_REBUILD_DIR/status.json
 * and RS_BSD_REBUILD_LOG.
 */
#ifndef RESTATE_BSDREBUILD_H
#define RESTATE_BSDREBUILD_H

#include <stdbool.h>

#include "autoinstall.h"
#include "json.h"
#include "util.h"

#define RS_BSD_REBUILD_DIR    "/var/db/restate-rebuild"
#define RS_BSD_REBUILD_LOG    "/var/log/restate-rebuild.log"
#define RS_BSD_REBUILD_STATUS RS_BSD_REBUILD_DIR "/status.json"
/* FreeBSD's rc.d script that runs it. */
#define RS_BSD_REBUILD_RCD    "/usr/local/etc/rc.d/restate_rebuild"

enum rs_bsd_os {
    RS_BSD_FREEBSD,
    RS_BSD_OPENBSD
};

/*
 * Whether `url` is a place an installer can get its sets from:
 * http[s]://HOST[:PORT] and a directory, of letters, digits and
 * "._~-/" alone, so that it can be said in install.conf and in a shell
 * word without quoting.
 */
bool rs_bsd_sets_url_ok(const char *url);

/* Whether the options ask for anything after the install: an image to
 * restore from (--image-at, --image-from) or --first-boot files. */
bool rs_bsd_rebuild_wanted(const struct rs_auto_opts *ao);

/*
 * Whether `name` is a package name the script may carry unquoted: letters,
 * digits and "._+@-", not beginning with "-". The others are left out, and
 * said in the script's comments.
 */
bool rs_bsd_package_word(const char *name);

/* The script, rebuild.sh, into `out`. */
void rs_bsd_rebuild_script(enum rs_bsd_os os, const struct rs_jval *machine,
                           const struct rs_auto_opts *ao, struct rs_buf *out);

/*
 * FreeBSD: the commands, for the script part of bsdinstall's script (which
 * it runs in the new system), that put rebuild.sh, what it reads and the
 * rc.d script in place. False, saying why, if something given cannot be.
 */
bool rs_bsd_rebuild_freebsd(const struct rs_jval *machine, const struct rs_auto_opts *ao,
                            struct rs_buf *out, struct rs_buf *err);

/*
 * OpenBSD: the site set, an uncompressed ustar archive, into `tar`; the
 * installer unpacks it over the new system and runs its install.site there,
 * which sets the first boot going. False, saying why, if something given
 * cannot be.
 */
bool rs_bsd_rebuild_site(const struct rs_jval *machine, const struct rs_auto_opts *ao,
                         struct rs_buf *tar, struct rs_buf *err);

/*
 * The system an ELF program was built for, by its notes ("FreeBSD",
 * "OpenBSD", "NetBSD", "GNU" for Linux), or by its header's OS ABI where it
 * has no note of one; NULL where `head`, its first `n` bytes, does not say.
 */
const char *rs_bsd_elf_os(const unsigned char *head, size_t n);

/* OpenBSD's site set's name for the release `version` ("7.9": site79.tgz),
 * or NULL where `version` is not N.N. */
char *rs_bsd_site_name(const char *version);

#endif /* RESTATE_BSDREBUILD_H */
