/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * An Ubuntu autoinstall file that rebuilds a machine without anyone at it.
 *
 * Ubuntu's installer reads a YAML file -- from a CIDATA volume, or over HTTP --
 * and installs without asking anything. This writes one from a machine
 * description: the storage layout in curtin's terms (the same graph the build
 * sheet walks: partitions, LUKS, RAID, LVM, filesystems and mounts, with the
 * filesystem UUIDs kept where curtin can keep them), the locale, keyboard and
 * time zone, the host name, the network interfaces, and the SSH server.
 *
 * Two things cannot come from a description and are left as CHANGE-ME for the
 * person to fill in: a LUKS passphrase, which curtin needs in the file, and a
 * password for the first account, which the restore replaces anyway.
 *
 * With a package inventory (packages.h), the snaps go in the installer's own
 * snaps section. With the image's path as the installer will see it, too,
 * the late-commands put the rest back as the build sheet does, packages
 * before files: /etc/apt and the keys outside it, the packages installed by
 * hand at their versions, the ones the image keeps, holds, flatpaks,
 * system-wide pip, npm and gems, the alternatives chosen by hand -- then the
 * image's files, and the initramfs and boot loader rebuilt over them.
 *
 * With copies (clones.h), one file installs any of them. The installer runs
 * its early-commands before anything else and then reads its configuration
 * again, so the file's one early-command finds which copy the machine is --
 * by a MAC address the copy lists, or a disk serial -- and writes that copy's
 * configuration where the installer reads it: the same as the others', but
 * for its host name and its network (DHCP, or the copy's static address),
 * and with the restore made with --as, so the copy comes up with an identity
 * of its own and the network the installer gave it. A machine that is none of
 * them stops the install before anything is touched.
 */
#ifndef RESTATE_AUTOINSTALL_H
#define RESTATE_AUTOINSTALL_H

#include <stdbool.h>

#include "clones.h"
#include "json.h"
#include "layout.h"
#include "util.h"

/*
 * With --image-from, what the installer reads the snapshot with
 * (docs/rebuild-from-proxy.md): each file's content in base64, as the
 * autoinstall file carries it.
 */
struct rs_auto_from {
    const char         *ref;       /* URL::NAME, as the installer reaches it */
    const char         *restate;   /* the kit's restate, gzip-compressed */
    const char         *token;     /* the token file */
    const char         *ca;        /* the certificate authorities, or NULL */
    const char *const  *pins;      /* the proxy's public keys, as given */
    size_t              npins;
    const char         *key;       /* the secret key to decrypt with, or NULL */
};

/* Where the installer keeps what --image-from gives it, root's alone, and
 * the image it exports onto the new disk. The kit's restate is kept apart,
 * in /tmp: the installer may mount /run noexec (Ubuntu 26.04 does), and
 * /target is what the export writes to. */
#define RS_AUTO_FROM_DIR   "/run/restate-installer"
#define RS_AUTO_FROM_BIN   "/tmp/restate-installer"
#define RS_AUTO_FROM_IMAGE "/target/var/tmp/restate-image.tar"
/* The kit's restate as the live system's cloud-init writes it, from the
 * file's top-level write_files, before the install begins: one file, not
 * late-commands the installer echoes to its console. Not run from there
 * (/run is noexec): installed into RS_AUTO_FROM_BIN. */
#define RS_AUTO_KIT_DIR    "/run/restate-installer-kit"
#define RS_AUTO_KIT_FILE   RS_AUTO_KIT_DIR "/restate"

/* A --first-boot file, read. */
struct rs_first_boot {
    const char *name;
    char       *text;
};

struct rs_auto_opts {
    enum rs_target        target;
    const char           *image;      /* the image it was made from, or NULL */
    const char           *version;    /* restate's, for the header */
    const struct rs_jval *packages;   /* the package inventory, or NULL */
    const char           *image_at;   /* the image as the installer sees it, or NULL */
    bool                  old_image;  /* the image is one stream, from before 1.1 */
    /* restore's say in whom to trust, as it is put on its command line
     * ("--trusted-key /tmp/restate-trusted.gpg", "--allow-unverified"), or
     * NULL for the restate of an image too old to know; and the keyring
     * that --trusted-key names, in base64, written there first. */
    const char           *trust;
    const char           *trust_keyring;
    /* With --exact-versions, the apt snapshot ID to take versions the
     * archive has moved on from from (packages.h), or NULL. */
    const char           *snapshot;
    const char           *firmware;   /* "uefi" or "bios" to boot by, or NULL: as it did */
    /* With --clones, the copies to install, and what to call where they came
     * from in the file's header; NULL for the one machine. */
    const struct rs_clones *clones;
    const char             *clones_from;
    /* With --first-boot, what the new system runs at its first boot, after
     * the restore and its snaps, in this order: each file's name, and what
     * is in it. */
    const struct rs_first_boot *first_boot;
    size_t                      nfirst_boot;
    /* With --image-from, the snapshot as the installer reads it, in place
     * of image_at; NULL otherwise. */
    const struct rs_auto_from  *from;
    /* --target vm --mac keep: the VM has the original's NICs and MACs, so
     * its network matches them by MAC, with their old names. */
    bool                        keep_macs;
    /* FreeBSD's and OpenBSD's restore at the first boot (bsdrebuild.h):
     * whether the key or keyring the image is read with is OpenPGP's, so
     * gpg is installed first; where the installer gets its sets (OpenBSD's
     * HTTP server, FreeBSD's BSDINSTALL_DISTSITE), or NULL for the
     * project's; and, for OpenBSD, where the site set is written, and its
     * name, or NULL where --site-set was not given. */
    bool                        gpg_needed;
    const char                 *sets_url;
    struct rs_buf              *site_set;
    struct rs_buf              *site_name;
};

/*
 * The longest command the file gives the installer, in bytes. The installer
 * runs each early- and late-command as one argument of an exec (systemd-cat
 * ... sh -c COMMAND), and Linux takes no argument longer than 128 KiB
 * (MAX_ARG_STRLEN): anything bigger -- the restate --image-from carries, the
 * configuration of the copies -- is given in parts of RS_AUTO_PART, well
 * under it, each appending to a file that the next command reads whole.
 */
#define RS_AUTO_ARG_MAX ((size_t)128 * 1024)
#define RS_AUTO_PART    ((size_t)48 * 1024)

/* Where base64 too long for one command is put together, root's alone; and
 * where the configuration of the copies is. */
#define RS_AUTO_B64_FILE   "/run/restate-installer.b64"
#define RS_AUTO_COPIES_DIR "/run/restate-copies"

/* What the configuration of the copies says where the copy's own name goes,
 * until the installer knows which copy it is installing. */
#define RS_AUTO_COPY "RESTATE-COPY"

/* Where the autoinstall file puts the keyring restore checks the image
 * against, in the installer's own filesystem. */
#define RS_AUTO_TRUSTED_KEYRING "/tmp/restate-trusted.gpg"

/* Writes the autoinstall file for `machine` to `out`. */
bool rs_autoinstall(const struct rs_jval *machine, const struct rs_auto_opts *o,
                    struct rs_buf *out, struct rs_buf *err);

#endif /* RESTATE_AUTOINSTALL_H */
