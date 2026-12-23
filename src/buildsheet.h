/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * The build sheet: a plain-text runbook for rebuilding a machine.
 *
 * It is written for a person at a console with the installer booted: what
 * hardware is needed, the commands that recreate the partitions, encryption,
 * RAID, LVM, filesystems and swap -- with the same UUIDs, so the /etc/fstab
 * and /etc/crypttab that come back with the files still name the right
 * volumes -- then how to point the installer at that layout, what to do after
 * it, how to install the packages again -- repositories and keys first,
 * then each package at the version that was installed -- and how to put the
 * files back.
 *
 * Nothing is run. Every command is printed for the person to read, check
 * against `lsblk`, and run, because every one of them destroys data.
 *
 * On the BSDs the steps to the first boot are each system's own (bsdsheet.h);
 * the packages and the restore after them are the same as on Linux.
 */
#ifndef RESTATE_BUILDSHEET_H
#define RESTATE_BUILDSHEET_H

#include <stdbool.h>

#include "json.h"
#include "layout.h"
#include "util.h"
#include "vmspec.h"

struct rs_sheet_opts {
    enum rs_target        target;
    const char           *image;      /* the image the sheet was made from, or NULL */
    const char           *version;    /* restate's, for the heading */
    const struct rs_jval *packages;   /* the package inventory (packages.h), or NULL */
    bool                  old_image;  /* the image is one stream, from before 1.1 */
    /* restore's say in whom to trust, as it goes on its command line, or
     * NULL for the restate of an image too old to know (autoinstall.h). */
    const char           *trust;
    /* As rs_auto_opts.snapshot. */
    const char           *snapshot;
    const char           *firmware;   /* "uefi" or "bios" to boot by, or NULL: as it did */
    /* The snapshot, "REPO::NAME", `image` is to be exported from before the
     * rebuild -- the sheet says how -- or NULL: `image` is a file already. */
    const char           *export_from;
    bool                  export_sealed;  /* that repository is encrypted */
    /* --target vm: --name, --memory, --cpus, --network, --mac (vmspec.h),
     * or NULL for restate's choices. */
    const struct rs_vm_opts *vm;
};

/* The sheet's "What you need" line for the image to restore -- and, for a
 * snapshot, the export that makes it one -- added to `out`; the BSDs' sheets
 * (bsdsheet.h) say it as Linux's does. */
void rs_sheet_image_needs(const struct rs_sheet_opts *o, struct rs_buf *out);

/* Writes the build sheet for `machine` (a machine.h description) to `out`:
 * Linux's, or FreeBSD's, OpenBSD's or NetBSD's (bsdsheet.h). */
bool rs_buildsheet(const struct rs_jval *machine, const struct rs_sheet_opts *o,
                   struct rs_buf *out, struct rs_buf *err);

#endif /* RESTATE_BUILDSHEET_H */
