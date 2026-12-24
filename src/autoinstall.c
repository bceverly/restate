/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "autoinstall.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arch.h"
#include "bsdsheet.h"
#include "image.h"
#include "packages.h"
#include "winauto.h"

#define MIB ((uint64_t)1024 * 1024)

struct gen {
    const struct rs_jval      *machine;
    const struct rs_jval      *sys;
    const struct rs_auto_opts *o;
    struct rs_layout           l;
    struct rs_buf             *out;
    bool                       keep_table;  /* another system shares the disk */
    bool                      *made;        /* per volume: in the config already */
    bool                      *vg_made;
    struct rs_buf              late;        /* the late-commands, as YAML lines */
};

static bool eq(const char *a, const char *b)
{
    return a && b && strcmp(a, b) == 0;
}

/* A YAML double-quoted scalar. */
static void q(struct rs_buf *b, const char *s)
{
    rs_buf_addc(b, '"');
    for (; s && *s; s++)
    {
        unsigned char c = (unsigned char)*s;

        if (c == '"' || c == '\\')
        {
            rs_buf_addc(b, '\\');
            rs_buf_addc(b, (char)c);
        } else if (c < 0x20)
        {
            rs_buf_addf(b, "\\x%02x", c);
        } else
        {
            rs_buf_addc(b, (char)c);
        }
    }
    rs_buf_addc(b, '"');
}

/* "key: "value"\n" at an indent. */
static void kv(struct gen *g, int indent, const char *key, const char *value)
{
    rs_buf_addf(g->out, "%*s%s: ", indent, "", key);
    q(g->out, value);
    rs_buf_addc(g->out, '\n');
}

/* An id curtin accepts: the kind, then the name with anything odd as "-". */
static char *id_for(const char *kind, const char *name)
{
    char  *id = rs_xasprintf("%s-%s", kind, name ? name : "x");
    size_t i;

    for (i = 0; id[i] != '\0'; i++)
    {
        char c = id[i];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
        {
            id[i] = '-';
        }
    }
    return id;
}

static char *vol_id(const struct gen *g, size_t i)
{
    const struct rs_vol *v = &g->l.vols[i];

    switch (v->kind)
    {
    case RS_VOL_DISK:
        return id_for("disk", v->name);
    case RS_VOL_PART:
        return id_for("part", v->name);
    case RS_VOL_LUKS:
    case RS_VOL_CRYPT:
        return id_for("crypt", v->name);
    case RS_VOL_MD:
        return id_for("md", v->name);
    case RS_VOL_LV:
        return id_for("lv", v->name);
    case RS_VOL_OTHER:
    default:
        return id_for("vol", v->name);
    }
}

static bool is_esp(const struct rs_vol *v)
{
    return rs_ptype_is(v->ptype, "c12a7328-f81f-11d2-ba4b-00a0c93ec93b") ||
           rs_ptype_is(v->ptype, "0xef");
}

static const char *part_flag(const struct rs_vol *v)
{
    static const struct {
        const char *type;
        const char *flag;
    } flags[] = {
        { "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "boot" },
        { "21686148-6449-6e6f-744e-656564454649", "bios_grub" },
        { "9e1a2d38-c612-4316-aa26-8b49521e5a8b", "prep" },
        { "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f", "swap" },
        { "e3c9e316-0b5c-4db8-817d-f92df00215ae", "msftres" },
        { "e6d6d379-f507-44c2-a23c-238f2a3df928", "lvm" },
        { "a19d880f-05fc-4d3b-a006-743f0f84911e", "raid" },
        { "0xef", "boot" }, { "0x82", "swap" }, { "0x8e", "lvm" }, { "0xfd", "raid" },
        { "0x05", "extended" }, { "0x0f", "extended" }, { "0x41", "prep" },
    };
    size_t i;

    for (i = 0; v->ptype && i < sizeof(flags) / sizeof(flags[0]); i++)
    {
        if (rs_ptype_is(v->ptype, flags[i].type))
        {
            return flags[i].flag;
        }
    }
    return NULL;
}

/* Rebuilt for another processor (--arch): what the image keeps that no
 * package installed, and is built for the old one, said for someone to
 * build again -- the packages are the new processor's builds already. */
static void other_processor(struct gen *g)
{
    const struct rs_jval *progs = rs_jobject_get(g->machine, "programs");
    const char           *was = rs_jobject_str(g->sys, "rebuilt_from");
    const struct rs_arch *now = rs_arch_of_machine(g->machine);
    bool                  any = false;
    size_t                i;

    if (!was)
    {
        return;
    }
    rs_buf_addf(g->out, "#\n# Rebuilt for %s; the old machine was %s. Each package is installed\n"
                        "# as its build for %s.",
                now ? now->name : "another processor", was, now ? now->name : "this one");
    for (i = 0; progs && progs->type == RS_JARRAY && i < progs->n; i++)
    {
        const struct rs_jval *p = &progs->items[i];
        const char           *path = rs_jobject_str(p, "path");

        if (!rs_arch_same(rs_jobject_str(p, "arch"), was) || rs_jobject_str(p, "package") ||
            !path || strchr(path, '\n'))
        {
            continue;
        }
        if (!any)
        {
            rs_buf_addf(g->out, " These programs no package installed are built for\n"
                                "# %s and will not run here; build them again after the "
                                "install:\n", was);
            any = true;
        }
        rs_buf_addf(g->out, "#   %s\n", path);
    }
    if (!any)
    {
        rs_buf_addstr(g->out, "\n");
    }
}

static void header(struct gen *g)
{
    const char *host = rs_jobject_str(g->sys, "hostname");
    static const char *const targets[] = {
        "this machine, or one like it, on the same storage layout",
        "a virtual machine, its Linux volumes sized to what they use",
        "other hardware, its Linux volumes at their original sizes"
    };

    rs_buf_addstr(g->out, "#cloud-config\n");
    rs_buf_addf(g->out, "# restate autoinstall: %s, rebuilt as %s.\n",
                host ? host : "(no host name)", targets[g->o->target]);
    rs_buf_addf(g->out, "# Made by restate %s from %s.\n", g->o->version ? g->o->version : "",
                g->o->image ? g->o->image : "the running system");
    rs_buf_addstr(g->out,
                  "#\n"
                  "# Before using it, replace every CHANGE-ME below. Each LUKS passphrase has "
                  "to be\n"
                  "# in this file -- the installer formats the volume with it -- so keep the file\n"
                  "# as private as the passphrase, and change the passphrase after the install\n"
                  "# (cryptsetup luksChangeKey) if the file is shared.\n"
                  "#\n"
                  "# To use it: save it as user-data beside an empty meta-data file on a volume\n"
                  "# labeled CIDATA (or serve both over HTTP), and boot the installer with\n"
                  "# \"autoinstall\" added to the kernel command line. It ERASES the disks it\n"
                  "# names: try it in a VM first (restate autoinstall --target vm).\n"
                  "#\n"
                  "# The installer formats the volumes itself, so the restore keeps its\n"
                  "# /etc/fstab and /etc/crypttab rather than the old ones.\n");
    other_processor(g);
    if (g->o->packages && g->o->from)
    {
        rs_buf_addf(g->out,
                    "#\n"
                    "# The late-commands read the snapshot from %s\n"
                    "# through restate-proxy, export it onto the new disk, install the packages\n"
                    "# and restore the files from it, then remove it. They carry the restate\n"
                    "# that does it -- the snapshot's own -- the proxy's token%s; so whoever can\n"
                    "# fetch this file can read them. The token is a rebuild's, good for one\n"
                    "# restore of this snapshot alone (restate-proxy --restore-grant).\n",
                    g->o->from->ref, g->o->from->key ? " and the key that decrypts it" : "");
    } else if (g->o->packages && g->o->image_at)
    {
        rs_buf_addf(g->out,
                    "#\n"
                    "# The late-commands install the packages and restore the files from the\n"
                    "# image at %s, so it has to be there when the installer gets to them:\n"
                    "# a disk or share mounted there by an early-command, or by the installer's\n"
                    "# environment. Without it, the install stops with that said in its log.\n",
                    g->o->image_at);
    } else
    {
        rs_buf_addstr(g->out,
                      "#\n"
                      "# After the first boot, install the packages and put the files back as the\n"
                      "# build sheet describes (restate buildsheet) -- or make this file with\n"
                      "# --image-at PATH, where the installer will find the image, and it does\n"
                      "# both itself.\n");
    }
    if (g->keep_table)
    {
        rs_buf_addstr(g->out,
                      "#\n"
                      "# Another operating system shares the disk. Its partitions, the partition\n"
                      "# table and the EFI system partition are kept (preserve: true); only the\n"
                      "# Linux volumes are formatted.\n");
    }
}

static void identity(struct gen *g)
{
    const char           *locale = rs_jobject_str(g->sys, "locale");
    const char           *layout = rs_jobject_str(g->sys, "keyboard_layout");
    const char           *variant = rs_jobject_str(g->sys, "keyboard_variant");
    const char           *tz = rs_jobject_str(g->sys, "timezone");
    const char           *host = rs_jobject_str(g->sys, "hostname");
    const struct rs_jval *ssh = rs_jobject_get(g->sys, "ssh_server");

    rs_buf_addstr(g->out, "autoinstall:\n  version: 1\n");
    kv(g, 2, "locale", locale ? locale : "en_US.UTF-8");
    rs_buf_addstr(g->out, "  keyboard:\n");
    kv(g, 4, "layout", layout ? layout : "us");
    kv(g, 4, "variant", variant ? variant : "");
    if (tz)
    {
        kv(g, 2, "timezone", tz);
    }
    rs_buf_addstr(g->out, "  identity:\n");
    kv(g, 4, "hostname", g->o->clones ? RS_AUTO_COPY : host ? host : "restored");
    {
        /* The old machine's first person, as the install's own account: the
         * restore's merged accounts then give them back their password,
         * groups and home, with no installer account on their number. */
        const struct rs_jval *users = rs_jobject_get(g->sys, "users");
        const struct rs_jval *first = NULL;
        size_t                i;
        uint64_t              best = UINT64_MAX;

        for (i = 0; users && users->type == RS_JARRAY && i < users->n; i++)
        {
            uint64_t    uid = 0;
            const char *name = rs_jobject_str(&users->items[i], "name");

            if (name && rs_jval_u64(rs_jobject_get(&users->items[i], "uid"), &uid) && uid < best &&
                strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789_-.") == strlen(name) &&
                name[0] >= 'a' && name[0] <= 'z')
            {
                best = uid;
                first = &users->items[i];
            }
        }
        if (first)
        {
            const char *gecos = rs_jobject_str(first, "gecos");
            char       *real = rs_xstrndup(gecos ? gecos : "", gecos ? strcspn(gecos, ",") : 0);

            kv(g, 4, "realname", real[0] ? real : rs_jobject_str(first, "name"));
            kv(g, 4, "username", rs_jobject_str(first, "name"));
            free(real);
        } else
        {
            kv(g, 4, "realname", "restate");
            kv(g, 4, "username", "restate");
        }
    }
    rs_buf_addstr(g->out,
                  "    # Locked until the restore brings back /etc/shadow and the real accounts.\n"
                  "    # To log in before that, replace it with a hash from "
                  "`mkpasswd -m sha-512`.\n");
    kv(g, 4, "password", "!CHANGE-ME");
    if (ssh && ssh->type == RS_JBOOL && ssh->b)
    {
        rs_buf_addstr(g->out, "  ssh:\n    install-server: true\n    allow-pw: false\n");
    }
}

/* Where the copies' configuration has the copy's own network. */
#define NETWORK_HERE "@RESTATE-NETWORK@"

static void network(struct gen *g)
{
    const struct rs_jval *hw = rs_jobject_get(g->machine, "hardware");
    const struct rs_jval *net = rs_jobject_get(hw, "network");
    bool                  any = false;

    if (g->o->clones)
    {
        rs_buf_addstr(g->out, "  " NETWORK_HERE "\n");
        return;
    }
    rs_buf_addstr(g->out, "  network:\n    version: 2\n");
    if (eq(rs_jobject_str(g->sys, "type"), "desktop"))
    {
        rs_buf_addstr(g->out, "    renderer: NetworkManager\n");
    }
    rs_buf_addstr(g->out, "    ethernets:\n");
    if (g->o->target == RS_TARGET_SAME || (g->o->target == RS_TARGET_VM && g->o->keep_macs))
    {
        size_t i;

        /* The same interfaces, by MAC, with their old names -- a VM's too,
         * given the original's MACs (--mac keep). Wireless needs a
         * passphrase this file does not have; it comes back with the restore. */
        for (i = 0; net && net->type == RS_JARRAY && i < net->n; i++)
        {
            const char *name = rs_jobject_str(&net->items[i], "name");
            const char *mac = rs_jobject_str(&net->items[i], "mac");

            if (!name || !mac || rs_starts_with(name, "wl"))
            {
                continue;
            }
            rs_buf_addf(g->out, "      %s:\n        match:\n", name);
            kv(g, 10, "macaddress", mac);
            kv(g, 8, "set-name", name);
            rs_buf_addstr(g->out, "        dhcp4: true\n");
            any = true;
        }
    }
    if (!any)
    {
        /* New interfaces whose names are not known yet: every wired one. */
        rs_buf_addstr(g->out, "      wired:\n        match:\n          name: \"en*\"\n"
                              "        dhcp4: true\n");
    }
}

static void put_disk(struct gen *g, size_t d)
{
    const struct rs_disk *disk = &g->l.disks[d];
    char                 *id = id_for("disk", disk->name);
    bool                  bios = eq(g->l.firmware, "bios");
    size_t                n = 0;
    size_t                i;

    for (i = 0; i < g->l.ndisks; i++)
    {
        n += g->l.disks[i].removable ? 0 : 1;
    }
    rs_buf_addstr(g->out, "      - type: disk\n");
    kv(g, 8, "id", id);
    if (g->o->target == RS_TARGET_VM)
    {
        char *path = rs_xasprintf("/dev/vd%c", (char)('a' + d % 26));

        kv(g, 8, "path", path);
        free(path);
    } else if (g->o->target == RS_TARGET_METAL && n == 1)
    {
        rs_buf_addstr(g->out, "        match:\n          size: largest\n");
    } else if (g->o->target == RS_TARGET_METAL)
    {
        rs_buf_addstr(g->out, "        # CHANGE-ME: the new machine's disk, from lsblk\n");
        kv(g, 8, "path", "/dev/CHANGE-ME");
    } else
    {
        char *path = rs_xasprintf("/dev/%s", disk->name);

        kv(g, 8, "path", path);
        if (disk->serial)
        {
            kv(g, 8, "serial", disk->serial);
        }
        free(path);
    }
    /* A DASD's own volume table is curtin's "vtoc"; a DASD rebuilt as a
     * virtual machine's disk is a virtio one, and GPT. */
    if (disk->table)
    {
        bool vtoc = strcmp(disk->table, "dasd") == 0 && g->o->target != RS_TARGET_VM;

        kv(g, 8, "ptable", strcmp(disk->table, "dos") == 0 ? "msdos" : vtoc ? "vtoc" : "gpt");
    }
    if (g->keep_table)
    {
        rs_buf_addstr(g->out, "        preserve: true\n");
    } else
    {
        rs_buf_addstr(g->out, "        preserve: false\n        wipe: superblock-recursive\n");
    }
    if (bios)
    {
        rs_buf_addstr(g->out, "        grub_device: true\n");
    }
    free(id);
}

static void put_partitions(struct gen *g, size_t d)
{
    char    *disk_id = id_for("disk", g->l.disks[d].name);
    size_t   i;
    size_t   last = SIZE_MAX;
    unsigned num = 0;

    for (i = 0; i < g->l.nvols; i++)
    {
        if (g->l.vols[i].disk == d && g->l.vols[i].kind == RS_VOL_PART &&
            rs_layout_fit(&g->l, i, g->o->target) > 0)
        {
            last = i;
        }
    }
    for (i = 0; i < g->l.nvols; i++)
    {
        const struct rs_vol *v = &g->l.vols[i];
        uint64_t             fit = rs_layout_fit(&g->l, i, g->o->target);
        const char          *flag = part_flag(v);
        char                *id;

        if (v->disk != d || v->kind != RS_VOL_PART || fit == 0)
        {
            continue;
        }
        num++;
        id = vol_id(g, i);
        rs_buf_addstr(g->out, "      - type: partition\n");
        kv(g, 8, "id", id);
        kv(g, 8, "device", disk_id);
        rs_buf_addf(g->out, "        number: %u\n",
                    g->o->target == RS_TARGET_SAME ? v->number : num);
        if (g->o->target == RS_TARGET_SAME)
        {
            rs_buf_addf(g->out, "        offset: %" PRIu64 "\n        size: %" PRIu64 "\n",
                        v->start, v->size);
        } else if (i == last)
        {
            rs_buf_addstr(g->out, "        size: -1    # the rest of the disk\n");
        } else
        {
            rs_buf_addf(g->out, "        size: %" PRIu64 "\n", (fit + MIB - 1) / MIB * MIB);
        }
        if (flag)
        {
            kv(g, 8, "flag", flag);
        }
        if (v->ptype && !rs_starts_with(v->ptype, "0x"))
        {
            kv(g, 8, "partition_type", v->ptype);
        }
        /* GRUB's place: the ESP for UEFI, the PReP partition for Open
         * Firmware. IBM Z's zipl and POWER's petitboot need neither. */
        if ((is_esp(v) && (!g->l.firmware || eq(g->l.firmware, "uefi"))) ||
            (eq(flag, "prep") && eq(g->l.firmware, "ieee1275")))
        {
            rs_buf_addstr(g->out, "        grub_device: true\n");
        }
        /* Kept as they are: another system's, and the ESP it boots from. */
        rs_buf_addf(g->out, "        preserve: %s\n", g->keep_table ? "true" : "false");
        if (v->foreign)
        {
            rs_buf_addf(g->out, "        # %s: left alone\n", v->foreign_why);
        }
        g->made[i] = true;
        free(id);
    }
    free(disk_id);
}

static void put_format(struct gen *g, size_t i)
{
    const struct rs_vol *v = &g->l.vols[i];
    char                *id = vol_id(g, i);
    char                *fid = id_for("fmt", id + 0);
    bool                 keep = g->keep_table && is_esp(v);

    if (!v->fstype || (!eq(v->usage, "filesystem") && !eq(v->fstype, "swap")) || v->foreign)
    {
        free(id);
        free(fid);
        return;
    }
    rs_buf_addstr(g->out, "      - type: format\n");
    kv(g, 8, "id", fid);
    kv(g, 8, "volume", id);
    kv(g, 8, "fstype", eq(v->fstype, "vfat") ? "fat32" : v->fstype);
    if (v->label)
    {
        kv(g, 8, "label", v->label);
    }
    if (v->uuid && (rs_starts_with(v->fstype, "ext") || eq(v->fstype, "xfs") ||
                    eq(v->fstype, "btrfs") || eq(v->fstype, "swap")))
    {
        kv(g, 8, "uuid", v->uuid);
    }
    rs_buf_addf(g->out, "        preserve: %s\n", keep ? "true" : "false");
    if (keep)
    {
        rs_buf_addstr(g->out, "        # not reformatted: the other system boots from it too\n");
    }
    if (v->mountpoint)
    {
        char *mid = id_for("mnt", id);

        rs_buf_addstr(g->out, "      - type: mount\n");
        kv(g, 8, "id", mid);
        kv(g, 8, "device", fid);
        kv(g, 8, "path", eq(v->mountpoint, "[swap]") ? "none" : v->mountpoint);
        if (v->options && !eq(v->options, "defaults") && !eq(v->mountpoint, "[swap]"))
        {
            kv(g, 8, "options", v->options);
        }
        free(mid);
    }
    free(id);
    free(fid);
}

static void put_luks(struct gen *g, size_t i)
{
    size_t kids[2];
    char  *vol = vol_id(g, i);
    char  *id;

    if (rs_layout_children(&g->l, i, kids, 2) == 0)
    {
        free(vol);
        return;
    }
    id = vol_id(g, kids[0]);
    rs_buf_addstr(g->out, "      - type: dm_crypt\n");
    kv(g, 8, "id", id);
    kv(g, 8, "volume", vol);
    kv(g, 8, "dm_name", g->l.vols[kids[0]].name);
    kv(g, 8, "key", "CHANGE-ME");
    rs_buf_addstr(g->out, "        preserve: false\n");
    g->made[kids[0]] = true;
    free(id);
    free(vol);
}

static void put_raid(struct gen *g, size_t md)
{
    const struct rs_vol *v = &g->l.vols[md];
    char                *id = vol_id(g, md);
    size_t               k;

    rs_buf_addstr(g->out, "      - type: raid\n");
    kv(g, 8, "id", id);
    kv(g, 8, "name", v->name);
    kv(g, 8, "raidlevel", v->level ? v->level : "raid1");
    if (v->metadata)
    {
        kv(g, 8, "metadata", v->metadata);
    }
    rs_buf_addstr(g->out, "        devices:\n");
    for (k = 0; k < v->nparents; k++)
    {
        char *p = vol_id(g, v->parents[k]);

        rs_buf_addstr(g->out, "          - ");
        q(g->out, p);
        rs_buf_addc(g->out, '\n');
        free(p);
    }
    rs_buf_addstr(g->out, "        preserve: false\n");
    g->made[md] = true;
    free(id);
}

static void put_vg(struct gen *g, size_t vgi)
{
    const struct rs_vg *vg = &g->l.vgs[vgi];
    char               *id = id_for("vg", vg->name);
    size_t              k;
    size_t              i;

    rs_buf_addstr(g->out, "      - type: lvm_volgroup\n");
    kv(g, 8, "id", id);
    kv(g, 8, "name", vg->name);
    rs_buf_addstr(g->out, "        devices:\n");
    for (k = 0; k < vg->npvs; k++)
    {
        char *p = vg->pvs[k].vol != SIZE_MAX ? vol_id(g, vg->pvs[k].vol) : rs_xstrdup("CHANGE-ME");

        rs_buf_addstr(g->out, "          - ");
        q(g->out, p);
        rs_buf_addc(g->out, '\n');
        free(p);
    }
    rs_buf_addstr(g->out, "        preserve: false\n");
    for (i = 0; i < g->l.nvols; i++)
    {
        const struct rs_vol *v = &g->l.vols[i];
        char                *lid;

        if (v->vg != vgi || !v->lvname || v->foreign)
        {
            continue;
        }
        lid = vol_id(g, i);
        rs_buf_addstr(g->out, "      - type: lvm_partition\n");
        kv(g, 8, "id", lid);
        kv(g, 8, "name", v->lvname);
        kv(g, 8, "volgroup", id);
        rs_buf_addf(g->out, "        size: %" PRIu64 "\n",
                    (rs_layout_fit(&g->l, i, g->o->target) + MIB - 1) / MIB * MIB);
        rs_buf_addstr(g->out, "        preserve: false\n");
        g->made[i] = true;
        free(lid);
    }
    g->vg_made[vgi] = true;
    free(id);
}

static bool all_made(const struct gen *g, const struct rs_vol *v)
{
    size_t k;

    for (k = 0; k < v->nparents; k++)
    {
        if (!g->made[v->parents[k]])
        {
            return false;
        }
    }
    return true;
}

static void storage(struct gen *g)
{
    bool  *handled = rs_xcalloc(g->l.nvols + 1, sizeof(*handled));
    bool   progress = true;
    size_t d;
    size_t i;

    rs_buf_addstr(g->out, "  storage:\n    config:\n");
    for (d = 0; d < g->l.ndisks; d++)
    {
        bool used = false;

        for (i = 0; i < g->l.nvols; i++)
        {
            used = used || (g->l.vols[i].disk == d && rs_layout_fit(&g->l, i, g->o->target) > 0);
        }
        if (!used || g->l.disks[d].removable)
        {
            continue;
        }
        /* A disk wholly another's -- a ZFS pool's -- is not named at all:
         * curtin then never touches it. */
        if (rs_layout_disk_left(&g->l, d))
        {
            rs_buf_addf(g->out, "      # %s: %s, left alone\n", g->l.disks[d].name,
                        rs_layout_disk_left(&g->l, d));
            continue;
        }
        put_disk(g, d);
        put_partitions(g, d);
    }
    for (i = 0; i < g->l.nvols; i++)
    {
        if (g->l.vols[i].kind == RS_VOL_DISK && !g->l.vols[i].foreign)
        {
            g->made[i] = true;
        }
    }
    /* Then what sits on what, each once everything under it exists. */
    while (progress)
    {
        progress = false;
        for (i = 0; i < g->l.nvols; i++)
        {
            const struct rs_vol *v = &g->l.vols[i];

            if (handled[i] || !g->made[i] || v->foreign)
            {
                continue;
            }
            if (eq(v->fstype, "crypto_LUKS"))
            {
                put_luks(g, i);
            } else if (eq(v->fstype, "linux_raid_member"))
            {
                size_t kids[2];

                if (rs_layout_children(&g->l, i, kids, 2) > 0 && !g->made[kids[0]])
                {
                    if (!all_made(g, &g->l.vols[kids[0]]))
                    {
                        continue;
                    }
                    put_raid(g, kids[0]);
                }
            } else if (eq(v->fstype, "LVM2_member"))
            {
                size_t vgi;
                bool   wait = false;

                for (vgi = 0; vgi < g->l.nvgs; vgi++)
                {
                    size_t k;
                    bool   mine = false;
                    bool   ready = true;

                    for (k = 0; k < g->l.vgs[vgi].npvs; k++)
                    {
                        size_t pv = g->l.vgs[vgi].pvs[k].vol;

                        mine = mine || pv == i;
                        ready = ready && (pv == SIZE_MAX || g->made[pv]);
                    }
                    if (mine && !g->vg_made[vgi])
                    {
                        if (ready)
                        {
                            put_vg(g, vgi);
                        } else
                        {
                            wait = true;
                        }
                    }
                }
                if (wait)
                {
                    continue;
                }
            } else
            {
                put_format(g, i);
            }
            handled[i] = true;
            progress = true;
        }
    }
    free(handled);
    /* curtin makes a swap file of its own unless told; the machine's own swap
     * file (or partition) comes back through /etc/fstab and the build sheet. */
    rs_buf_addstr(g->out, "    swap:\n      size: 0\n");
}

/* ------------------------------------------------------------------------- */
/* After the install: the packages, then the files                           */
/* ------------------------------------------------------------------------- */

/* A late-command: run by the installer with sh -c, on the installer's side,
 * the new system mounted at /target. */
/* The image the late-commands restore from: --image-at's, or the one
 * --image-from exports onto the new disk; NULL for none. */
static const char *source_image(const struct gen *g)
{
    return g->o->from ? RS_AUTO_FROM_IMAGE : g->o->image_at;
}

static void late(struct gen *g, const char *cmd)
{
    rs_buf_addstr(&g->late, "    - ");
    q(&g->late, cmd);
    rs_buf_addc(&g->late, '\n');
}

static void late_comment(struct gen *g, const char *text)
{
    rs_buf_addf(&g->late, "    # %s\n", text);
}

/*
 * The late-command BEFORE "echo B64 | base64 -d" AFTER: base64 decoded into
 * where AFTER says ("> FILE", "| gzip -dc > FILE"). Base64 too long for one
 * command (RS_AUTO_ARG_MAX) is written to RS_AUTO_B64_FILE in parts first,
 * and decoded from there.
 */
static void late_b64(struct gen *g, const char *before, const char *b64, const char *after)
{
    struct rs_buf cmd;
    size_t        len = b64 ? strlen(b64) : 0;
    size_t        at;

    rs_buf_init(&cmd);
    if (len <= RS_AUTO_PART)
    {
        rs_buf_addf(&cmd, "%secho %s | base64 -d %s", before, b64 ? b64 : "", after);
        late(g, cmd.data);
        rs_buf_free(&cmd);
        return;
    }
    for (at = 0; at < len; at += RS_AUTO_PART)
    {
        size_t n = len - at < RS_AUTO_PART ? len - at : RS_AUTO_PART;

        rs_buf_reset(&cmd);
        rs_buf_addf(&cmd, "umask 077 && printf %%s %.*s %s " RS_AUTO_B64_FILE, (int)n, b64 + at,
                    at == 0 ? ">" : ">>");
        late(g, cmd.data);
    }
    rs_buf_reset(&cmd);
    rs_buf_addf(&cmd, "%sbase64 -d < " RS_AUTO_B64_FILE " %s", before, after);
    late(g, cmd.data);
    late(g, "rm -f " RS_AUTO_B64_FILE);
    rs_buf_free(&cmd);
}

/* A file written into the new system, carried as base64 so that nothing in
 * it is ever read by the shell or YAML. */
static void late_file(struct gen *g, const char *path, const char *content, const char *mode)
{
    struct rs_buf b64;
    const char   *slash = strrchr(path, '/');
    char         *before;
    char         *after;

    rs_buf_init(&b64);
    rs_base64_encode(&b64, content, strlen(content));
    before = rs_xasprintf("mkdir -p /target%.*s && ", (int)(slash - path), path);
    after = rs_xasprintf("> /target%s && chmod %s /target%s", path, mode, path);
    late_b64(g, before, b64.data, after);
    free(before);
    free(after);
    rs_buf_free(&b64);
}

/* "curtin in-target -- " COMMAND WORDS..., then "|| echo ... >&2" with
 * `failed`: a package that will not install is said in the installer's log,
 * and the restore goes on, because the files are worth more than any one
 * package. */
static void late_in_target(struct gen *g, const char *command, char *const *words, size_t n,
                           const char *failed)
{
    struct rs_buf b;
    size_t        i;

    if (n == 0)
    {
        return;
    }
    rs_buf_init(&b);
    rs_buf_addf(&b, "curtin in-target -- %s", command);
    for (i = 0; i < n; i++)
    {
        rs_buf_addc(&b, ' ');
        rs_shell_word(&b, words[i]);
    }
    rs_buf_addf(&b, " || echo 'restate: %s' >&2", failed);
    late(g, b.data);
    rs_buf_free(&b);
}

static bool flag_set(const struct rs_jval *obj, const char *key)
{
    const struct rs_jval *v = rs_jobject_get(obj, key);

    return v && v->type == RS_JBOOL && v->b;
}

/* The words of one language package manager's system-wide inventory. */
static char **system_words(const struct rs_jval *arr, const char *sep, const char *not_where,
                           size_t *n)
{
    char **words = NULL;
    size_t i;

    *n = 0;
    for (i = 0; arr && arr->type == RS_JARRAY && i < arr->n; i++)
    {
        const char *name = rs_jobject_str(&arr->items[i], "name");
        const char *version = rs_jobject_str(&arr->items[i], "version");
        const char *where = rs_jobject_str(&arr->items[i], "where");

        if (!name || !where || rs_starts_with(where, "/home/") || rs_starts_with(where, "/root") ||
            (not_where && eq(where, not_where)))
        {
            continue;
        }
        words = rs_xreallocarray(words, *n + 1, sizeof(*words));
        words[(*n)++] = version ? rs_xasprintf("%s%s%s", name, sep, version) : rs_xstrdup(name);
    }
    return words;
}

static void free_words(char **words, size_t n)
{
    size_t i;

    for (i = 0; words && i < n; i++)
    {
        free(words[i]);
    }
    free(words);
}

/* Whether a snap's name or channel from the inventory is what snapd allows. */
static bool snap_word(const char *s)
{
    return s && s[0] != '\0' &&
           strspn(s, "abcdefghijklmnopqrstuvwxyz0123456789-./_") == strlen(s);
}

/* A --first-boot file's name as the new system keeps it: its own, with
 * anything but letters, digits, '.', '-' and '_' made '_'. */
static char *first_boot_name(size_t i, const char *name)
{
    const char *base = strrchr(name, '/') ? strrchr(name, '/') + 1 : name;
    char       *out = rs_xasprintf("/var/lib/restate/first-boot/%02zu-%s", i + 1,
                                   base[0] && base[0] != '.' ? base : "file");
    char       *p;

    for (p = out + strlen("/var/lib/restate/first-boot/"); *p; p++)
    {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              *p == '.' || *p == '-' || *p == '_'))
        {
            *p = '_';
        }
    }
    return out;
}

/*
 * What is left to the new system's first boot: the snaps, and the
 * --first-boot files. The snaps are not in the installer's snaps section:
 * the desktop installer ignores it ("not interactive for desktop"), and
 * snapd does not run in the installer's chroot. So a service is left in the
 * new system that installs them once snapd has seeded, then runs each
 * --first-boot file in the order given, then removes itself; what they say
 * goes to the journal (journalctl -u restate-firstboot).
 */
static void first_boot_service(struct gen *g)
{
    static const char *const implied[] = { "base", "core", "os", "snapd", "gadget", "kernel" };
    static const char        unit[] =
        "[Unit]\n"
        "Description=restate: finish the rebuild at the first boot\n"
        "Wants=network-online.target\n"
        "After=network-online.target snapd.seeded.service\n"
        "ConditionPathExists=/usr/local/sbin/restate-firstboot\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/sbin/restate-firstboot\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n";
    const struct rs_jval *arr = g->o->packages ? rs_jobject_get(g->o->packages, "snap") : NULL;
    struct rs_buf         sh;
    struct rs_buf         copies;   /* late-commands copying kept snaps */
    size_t                i;
    size_t                j;
    size_t                any = 0;

    rs_buf_init(&sh);
    rs_buf_init(&copies);
    for (i = 0; arr && arr->type == RS_JARRAY && i < arr->n; i++)
    {
        const struct rs_jval *sn = &arr->items[i];
        const char           *name = rs_jobject_str(sn, "name");
        const char           *type = rs_jobject_str(sn, "type");
        const char           *channel = rs_jobject_str(sn, "channel");
        const char           *kept = rs_jobject_str(sn, "kept");
        bool                  skip = !snap_word(name);

        for (j = 0; type && j < sizeof(implied) / sizeof(implied[0]); j++)
        {
            skip = skip || eq(type, implied[j]);
        }
        if (!type && name)
        {
            skip = skip || eq(name, "snapd") || eq(name, "bare") ||
                   (rs_starts_with(name, "core") &&
                    strspn(name + 4, "0123456789") == strlen(name + 4));
        }
        if (skip || (flag_set(sn, "local") && !kept))
        {
            continue;
        }
        if (flag_set(sn, "local"))
        {
            /* Not from snapd's own directory, which snapd clears of files
             * it does not know before this runs: from restate's, where the
             * late-commands copy it. */
            const char   *base = strrchr(kept, '/') ? strrchr(kept, '/') + 1 : kept;
            char         *held = rs_xasprintf("/var/lib/restate/snaps/%s", base);
            struct rs_buf cp;

            rs_buf_init(&cp);
            rs_buf_addstr(&cp, "mkdir -p /target/var/lib/restate/snaps && ");
            rs_buf_addstr(&cp, "{ [ ! -f ");
            {
                char *from = rs_xasprintf("/target%s", kept);

                rs_shell_word(&cp, from);
                rs_buf_addstr(&cp, " ] || cp ");
                rs_shell_word(&cp, from);
                free(from);
            }
            rs_buf_addstr(&cp, " /target/var/lib/restate/snaps/; }");
            rs_buf_addc(&copies, '\n');
            rs_buf_addstr(&copies, cp.data);
            rs_buf_free(&cp);
            rs_buf_addstr(&sh, "snap install --dangerous ");
            rs_shell_word(&sh, held);
            free(held);
        } else
        {
            rs_buf_addf(&sh, "snap install %s", name);
            if (snap_word(channel))
            {
                rs_buf_addf(&sh, " --channel=%s", channel);
            }
            if (flag_set(sn, "classic"))
            {
                rs_buf_addstr(&sh, " --classic");
            }
            if (flag_set(sn, "devmode"))
            {
                rs_buf_addstr(&sh, " --devmode");
            }
        }
        rs_buf_addf(&sh, " || echo 'restate: the snap %s did not install' >&2\n", name);
        if (flag_set(sn, "disabled"))
        {
            rs_buf_addf(&sh, "snap disable %s\n", name);
        }
        any++;
    }
    if (any == 0 && g->o->nfirst_boot == 0)
    {
        rs_buf_free(&sh);
        rs_buf_free(&copies);
        return;
    }
    {
        struct rs_buf script;

        rs_buf_init(&script);
        rs_buf_addstr(&script, "#!/bin/sh\n"
                               "# Written by restate: what the old machine had that is put back\n"
                               "# once the new one is running -- its snaps, then each first-boot\n"
                               "# file, in order -- by restate-firstboot.service, which this then\n"
                               "# removes.\n");
        if (any > 0)
        {
            rs_buf_addstr(&script, "snap wait system seed.loaded\n");
            rs_buf_add(&script, sh.data, sh.len);
        }
        for (i = 0; i < g->o->nfirst_boot; i++)
        {
            char *kept = first_boot_name(i, g->o->first_boot[i].name);

            rs_buf_addstr(&script, "if ! ");
            rs_shell_word(&script, kept);
            rs_buf_addstr(&script, "; then echo 'restate: the first-boot file ");
            rs_buf_addstr(&script, kept + strlen("/var/lib/restate/first-boot/"));
            rs_buf_addstr(&script, " failed' >&2; fi\n");
            free(kept);
        }
        rs_buf_addstr(&script, "systemctl disable restate-firstboot.service\n"
                               "rm -rf /var/lib/restate/snaps /var/lib/restate/first-boot\n"
                               "rm -f /etc/systemd/system/restate-firstboot.service \"$0\"\n");
        rs_buf_free(&sh);
        sh = script;
    }
    {
        const char *says = "At the first boot, a service that runs the first-boot files, then "
                           "goes.";

        if (any > 0)
        {
            says = g->o->nfirst_boot > 0 ? "At the first boot, a service that installs the "
                                           "snaps, runs the first-boot files, then goes."
                                         : "The snaps, at the first boot: a service that "
                                           "installs them, then goes.";
        }
        late_comment(g, says);
        for (i = 0; i < g->o->nfirst_boot; i++)
        {
            char *kept = first_boot_name(i, g->o->first_boot[i].name);

            late_file(g, kept, g->o->first_boot[i].text, "0700");
            free(kept);
        }
        {
            const char *p = copies.data;

            while (p && *p)
            {
                const char *nl = strchr(p + 1, '\n');
                char       *one = rs_xstrndup(p + 1, nl ? (size_t)(nl - p - 1) : strlen(p + 1));

                late(g, one);
                free(one);
                p = nl;
            }
        }
        late_file(g, "/usr/local/sbin/restate-firstboot", sh.data, "0755");
        late_file(g, "/etc/systemd/system/restate-firstboot.service", unit, "0644");
        late(g, "mkdir -p /target/etc/systemd/system/multi-user.target.wants && "
                "ln -sf /etc/systemd/system/restate-firstboot.service "
                "/target/etc/systemd/system/multi-user.target.wants/restate-firstboot.service");
    }
    rs_buf_free(&sh);
    rs_buf_free(&copies);
}

/* The keys kept outside /etc, written into the new system from the inventory. */
static void late_keys(struct gen *g, const struct rs_jval *keys)
{
    size_t i;

    for (i = 0; keys && keys->type == RS_JARRAY && i < keys->n; i++)
    {
        const struct rs_jval *k = &keys->items[i];
        const char           *path = rs_jobject_str(k, "path");
        const char           *data = rs_jobject_str(k, "data");
        const char           *base;
        struct rs_buf         b;
        char                 *dir;
        char                 *target;

        if (!path || !data || rs_starts_with(path, "/etc/") ||
            strspn(data, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") !=
                strlen(data))
        {
            continue;
        }
        base = strrchr(path, '/');
        base = base ? base + 1 : path;
        if (rs_starts_with(base, "ubuntu-") || rs_starts_with(base, "debian-"))
        {
            continue;
        }
        dir = rs_xasprintf("/target%.*s", (int)(base - path), path);
        target = rs_xasprintf("/target%s", path);
        {
            struct rs_buf after;

            rs_buf_init(&b);
            rs_buf_init(&after);
            rs_buf_addstr(&b, "mkdir -p ");
            rs_shell_word(&b, dir);
            rs_buf_addstr(&b, " && ");
            rs_buf_addstr(&after, "> ");
            rs_shell_word(&after, target);
            late_b64(g, b.data, data, after.data);
            rs_buf_free(&after);
            rs_buf_free(&b);
        }
        free(dir);
        free(target);
    }
}

/* The .deb files the image keeps, extracted into the new system's apt cache
 * and installed from there. */
static void late_kept_debs(struct gen *g, const char *img, const struct rs_jval *pkgs)
{
    struct rs_buf tar;
    char        **files = NULL;
    size_t        n = 0;
    size_t        i;

    rs_buf_init(&tar);
    rs_buf_addstr(&tar, "tar -xpzf ");
    rs_shell_word(&tar, img);
    rs_buf_addstr(&tar, " --numeric-owner -C /target --strip-components=2");
    for (i = 0; pkgs && pkgs->type == RS_JARRAY && i < pkgs->n; i++)
    {
        const char *kept = rs_jobject_str(&pkgs->items[i], "kept");
        char       *member;

        if (!kept || !rs_starts_with(kept, "/") ||
            (g->o->old_image && !rs_starts_with(kept, "/var/cache/apt/archives/")))
        {
            continue;
        }
        member = rs_xasprintf("restate/files%s", kept);
        rs_buf_addc(&tar, ' ');
        rs_shell_word(&tar, member);
        free(member);
        files = rs_xreallocarray(files, n + 1, sizeof(*files));
        files[n++] = rs_xstrdup(kept);
    }
    if (n > 0)
    {
        late_comment(g, "the packages no repository has, kept in the image");
        /* From an image in parts the kit has put them in place already. */
        if (g->o->old_image)
        {
            late(g, tar.data);
        }
        late_in_target(g, "env DEBIAN_FRONTEND=noninteractive apt-get install -y", files, n,
                       "the kept packages did not all install");
    }
    free_words(files, n);
    rs_buf_free(&tar);
}

/* What a person has to do after the first boot: per-user installations, and
 * what neither a repository nor the image has. */
static void first_boot(struct gen *g)
{
    const struct rs_jval *pk = g->o->packages;
    const struct rs_jval *pkgs = rs_jobject_get(rs_jobject_get(pk, "apt"), "packages");
    const struct rs_jval *arr = rs_jobject_get(pk, "snap");
    size_t                i;
    bool                  listed = false;

    for (i = 0; arr && arr->type == RS_JARRAY && i < arr->n; i++)
    {
        const char *name = rs_jobject_str(&arr->items[i], "name");
        const char *kept = rs_jobject_str(&arr->items[i], "kept");

        /* A kept one the first-boot service installs. */
        if (!name || !flag_set(&arr->items[i], "local") || kept)
        {
            continue;
        }
        if (!listed)
        {
            late_comment(g, "Left for after the first boot (the build sheet has the commands):");
            listed = true;
        }
        rs_buf_addf(&g->late, "    #   the snap %s, from the file it was installed from\n", name);
    }
    for (i = 0; pkgs && pkgs->type == RS_JARRAY && i < pkgs->n; i++)
    {
        const struct rs_jval *p = &pkgs->items[i];

        if (flag_set(p, "manual") && eq(rs_jobject_str(p, "unavailable"), "local") &&
            !rs_jobject_str(p, "kept") && rs_jobject_str(p, "name"))
        {
            if (!listed)
            {
                late_comment(g, "Left for after the first boot (the build sheet has the "
                                "commands):");
                listed = true;
            }
            rs_buf_addf(&g->late, "    #   %s, from its .deb (no repository has it)\n",
                        rs_jobject_str(p, "name"));
        }
    }
    {
        static const char *const per_user[] = { "pip", "pipx", "cargo" };
        size_t                   k;

        for (k = 0; k < sizeof(per_user) / sizeof(per_user[0]); k++)
        {
            arr = rs_jobject_get(pk, per_user[k]);
            for (i = 0; arr && arr->type == RS_JARRAY && i < arr->n; i++)
            {
                const char *where = rs_jobject_str(&arr->items[i], "where");

                if (where && (rs_starts_with(where, "/home/") || rs_starts_with(where, "/root")))
                {
                    if (!listed)
                    {
                        late_comment(g, "Left for after the first boot (the build sheet has the "
                                        "commands):");
                        listed = true;
                    }
                    rs_buf_addf(&g->late, "    #   %s's packages in the home directories, each "
                                "by its owner\n", per_user[k]);
                    break;
                }
            }
        }
    }
}

static void late_packages(struct gen *g)
{
    const struct rs_jval *pk = g->o->packages;
    const struct rs_jval *apt = rs_jobject_get(pk, "apt");
    const struct rs_jval *pkgs = rs_jobject_get(apt, "packages");
    const struct rs_jval *fp = rs_jobject_get(pk, "flatpak");
    const struct rs_jval *alts = rs_jobject_get(pk, "alternatives");
    const struct rs_jval *skip = NULL;
    const char           *img = source_image(g);
    struct rs_buf         b;
    char                **words;
    size_t                n;
    size_t                i;

    if (g->o->target == RS_TARGET_VM)
    {
        skip = rs_jobject_get(g->sys, "hardware_packages");
    } else if (g->o->target == RS_TARGET_METAL)
    {
        skip = rs_jobject_get(g->sys, "guest_packages");
    }
    late_comment(g, "The packages, then the files, from the image -- as the build sheet does it.");
    rs_buf_init(&b);
    rs_buf_addstr(&b, "test -f ");
    rs_shell_word(&b, img);
    rs_buf_addstr(&b, " || { echo 'restate: the image is not at ");
    rs_buf_addstr(&b, img);
    rs_buf_addstr(&b, "' >&2; exit 1; }");
    late(g, b.data);
    rs_buf_reset(&b);
    if (apt)
    {
        if (g->o->old_image)
        {
            rs_buf_addstr(&b, "tar -xpzf ");
            rs_shell_word(&b, img);
            rs_buf_addstr(&b, " --numeric-owner -C /target --strip-components=2 "
                              "restate/files/etc/apt");
        } else
        {
            /* The kit: /etc/apt and the kept packages, in seconds. */
            rs_image_part_command(&b, img, RS_IMAGE_KIT_PART, "/target",
                                  RS_IMAGE_KIT_KEEP_ACCOUNTS);
        }
        late(g, b.data);
        late_keys(g, rs_jobject_get(apt, "keys"));
        late(g, "curtin in-target -- apt-get update || true");
        /* Each package looked up first, so one that cannot be had -- a
         * version gone, a repository refused -- does not sink the others. */
        rs_buf_reset(&b);
        rs_packages_apt_script(pk, skip, g->o->snapshot, &b);
        late_file(g, "/var/tmp/restate-packages.sh", b.data, "0700");
        late(g, "curtin in-target -- sh /var/tmp/restate-packages.sh; "
                "rm -f /target/var/tmp/restate-packages.sh");
        late_kept_debs(g, img, pkgs);
        words = NULL;
        n = 0;
        for (i = 0; pkgs && pkgs->type == RS_JARRAY && i < pkgs->n; i++)
        {
            if (flag_set(&pkgs->items[i], "hold") && rs_jobject_str(&pkgs->items[i], "name"))
            {
                words = rs_xreallocarray(words, n + 1, sizeof(*words));
                words[n++] = rs_xstrdup(rs_jobject_str(&pkgs->items[i], "name"));
            }
        }
        late_in_target(g, "apt-mark hold", words, n, "the holds were not all set");
        free_words(words, n);
    }
    {
        const struct rs_jval *remotes = rs_jobject_get(fp, "remotes");
        const struct rs_jval *apps = rs_jobject_get(fp, "apps");

        for (i = 0; remotes && remotes->type == RS_JARRAY && i < remotes->n; i++)
        {
            const struct rs_jval *r = &remotes->items[i];
            char                 *w[2];

            if (!eq(rs_jobject_str(r, "scope"), "system") || !rs_jobject_str(r, "name") ||
                !rs_jobject_str(r, "url"))
            {
                continue;
            }
            w[0] = rs_xstrdup(rs_jobject_str(r, "name"));
            w[1] = rs_xstrdup(rs_jobject_str(r, "url"));
            late_in_target(g, "flatpak remote-add --if-not-exists", w, 2,
                           "a flatpak remote was not added");
            free(w[0]);
            free(w[1]);
        }
        for (i = 0; apps && apps->type == RS_JARRAY && i < apps->n; i++)
        {
            const struct rs_jval *a = &apps->items[i];
            char                 *w[2];

            if (!eq(rs_jobject_str(a, "scope"), "system") || !rs_jobject_str(a, "remote") ||
                !rs_jobject_str(a, "id") || !rs_jobject_str(a, "branch"))
            {
                continue;
            }
            w[0] = rs_xstrdup(rs_jobject_str(a, "remote"));
            w[1] = rs_xasprintf("%s//%s", rs_jobject_str(a, "id"), rs_jobject_str(a, "branch"));
            late_in_target(g, "flatpak install -y --noninteractive", w, 2,
                           "a flatpak app did not install");
            free(w[0]);
            free(w[1]);
        }
    }
    words = system_words(rs_jobject_get(pk, "pip"), "==", NULL, &n);
    late_in_target(g, "pip install --break-system-packages", words, n,
                   "the Python packages did not all install");
    free_words(words, n);
    words = system_words(rs_jobject_get(pk, "npm"), "@", "/usr/lib/node_modules", &n);
    late_in_target(g, "npm install -g", words, n, "the npm packages did not all install");
    free_words(words, n);
    words = system_words(rs_jobject_get(pk, "gem"), ":", NULL, &n);
    late_in_target(g, "gem install", words, n, "the gems did not all install");
    free_words(words, n);
    for (i = 0; alts && alts->type == RS_JARRAY && i < alts->n; i++)
    {
        char *w[2];

        if (!rs_jobject_str(&alts->items[i], "name") || !rs_jobject_str(&alts->items[i], "path"))
        {
            continue;
        }
        w[0] = rs_xstrdup(rs_jobject_str(&alts->items[i], "name"));
        w[1] = rs_xstrdup(rs_jobject_str(&alts->items[i], "path"));
        late_in_target(g, "update-alternatives --set", w, 2, "an alternative was not set");
        free(w[0]);
        free(w[1]);
    }

    late_comment(g, "The files, over the packages' own; the installer's fstab and crypttab stay.");
    rs_buf_reset(&b);
    if (g->o->old_image)
    {
        rs_buf_addstr(&b, "tar -xpzf ");
        rs_shell_word(&b, img);
        rs_buf_addstr(&b, " --numeric-owner -C /target --strip-components=2 "
                          "--exclude=restate/files/etc/fstab --exclude=restate/files/etc/crypttab "
                          "restate/files");
    } else
    {
        /* restate restore, from the kit -- each file checked against the
         * index before it lands -- or tar, if the kit had no restate. */
        if (!g->o->from && g->o->trust_keyring)
        {
            late_comment(g, "The keys the image must be signed with, for restore to check.");
            late_b64(g, "", g->o->trust_keyring, "> " RS_AUTO_TRUSTED_KEYRING);
        } else if (!g->o->from && g->o->trust && strcmp(g->o->trust, "--allow-unverified") == 0)
        {
            late_comment(g, "Not checked for whom it was signed by: autoinstall was given no "
                            "--trusted-key.");
        }
        rs_image_restore_command(&b, img, "/target", true,
                                 g->o->from ? "--allow-unverified" : g->o->trust,
                                 g->o->clones ? RS_AUTO_COPY : NULL);
    }
    late(g, b.data);
    if (!g->o->clones &&
        (g->o->target == RS_TARGET_SAME || (g->o->target == RS_TARGET_VM && g->o->keep_macs)))
    {
        /* The machine keeps its identity, so its SSH host keys as well:
         * cloud-init's first boot of the new system would delete the ones
         * just restored and make new ones. It still makes any type that is
         * missing. */
        late_comment(g, "The restored SSH host keys kept at the first boot.");
        late(g, "mkdir -p /target/etc/cloud/cloud.cfg.d && printf 'ssh_deletekeys: false\\n' > "
                "/target/etc/cloud/cloud.cfg.d/99-restate-keep-host-keys.cfg");
    }
    late(g, "curtin in-target -- update-initramfs -u -k all");
    late(g, "curtin in-target -- update-grub");
    rs_buf_free(&b);
    first_boot(g);
}

static void extras(struct gen *g)
{
    const struct rs_jval *hwp = rs_jobject_get(g->sys, "hardware_packages");
    size_t                i;
    bool                  md = false;

    if (g->o->target == RS_TARGET_VM)
    {
        rs_buf_addstr(g->out, "  packages:\n    - \"qemu-guest-agent\"\n");
    } else if (g->o->target == RS_TARGET_METAL)
    {
        rs_buf_addstr(g->out, "  packages:\n    - \"intel-microcode\"    "
                              "# or amd64-microcode, for the new CPU\n");
    }
    for (i = 0; i < g->l.nvols; i++)
    {
        md = md || (!g->l.vols[i].foreign && g->l.vols[i].kind == RS_VOL_MD);
    }
    if (g->o->target == RS_TARGET_VM && hwp && hwp->type == RS_JARRAY)
    {
        bool any = false;

        for (i = 0; i < hwp->n; i++)
        {
            if (hwp->items[i].type != RS_JSTRING || (md && eq(hwp->items[i].s, "mdadm")))
            {
                continue;
            }
            if (!any)
            {
                late_comment(g, "real hardware's packages, of no use in a VM");
                any = true;
            }
            {
                struct rs_buf cmd;

                rs_buf_init(&cmd);
                rs_buf_addstr(&cmd, "curtin in-target -- apt-get purge -y ");
                rs_shell_word(&cmd, hwp->items[i].s);
                rs_buf_addstr(&cmd, " || true");
                late(g, cmd.data);
                rs_buf_free(&cmd);
            }
        }
    }
}

/* `name`, `b64` decoded into a file of its own under DIR. */
static void late_secret(struct gen *g, const char *dir, const char *name, const char *b64)
{
    char *after = rs_xasprintf("> %s/%s", dir, name);

    late_b64(g, "umask 077 && ", b64, after);
    free(after);
}

/*
 * --image-from: the snapshot exported from the repository onto the new disk,
 * by the restate in its own kit, with the token, certificate and key the file
 * carries, checked for whom it was signed by as it is: the image the rest of
 * the late-commands restore from.
 */
static void late_fetch(struct gen *g)
{
    const struct rs_auto_from *f = g->o->from;
    struct rs_buf              cmd;
    size_t                     i;

    late_comment(g, "The snapshot, from the repository through restate-proxy, by the restate "
                    "in its own kit.");
    late(g, "umask 077 && rm -rf " RS_AUTO_FROM_DIR " " RS_AUTO_FROM_BIN " && mkdir -p "
            RS_AUTO_FROM_DIR " && mkdir -m 0700 " RS_AUTO_FROM_BIN);
    /* Written by the live system's cloud-init (kit_file). */
    late(g, "install -m 0700 " RS_AUTO_KIT_FILE " " RS_AUTO_FROM_BIN "/restate && rm -rf "
            RS_AUTO_KIT_DIR " || { echo 'restate: the restate of the kit is not at "
            RS_AUTO_KIT_FILE ": the installer was not given this file as its cloud-init "
            "user-data, which writes it' >&2; exit 1; }");
    /* That it runs at all, said as such: not a failed export. */
    late(g, RS_AUTO_FROM_BIN "/restate --version > /dev/null || { echo 'restate: the restate in "
         "the kit does not run from " RS_AUTO_FROM_BIN " (is /tmp mounted noexec?)' >&2; "
         "exit 1; }");
    late_secret(g, RS_AUTO_FROM_DIR, "token", f->token);
    if (f->ca)
    {
        late_secret(g, RS_AUTO_FROM_DIR, "ca.pem", f->ca);
    }
    if (f->key)
    {
        late_secret(g, RS_AUTO_FROM_DIR, "key.gpg", f->key);
    }
    rs_buf_init(&cmd);
    if (g->o->trust_keyring)
    {
        late_b64(g, "umask 077 && ", g->o->trust_keyring, "> " RS_AUTO_TRUSTED_KEYRING);
    } else
    {
        late_comment(g, "Not checked for whom it was signed by: autoinstall was given no "
                        "--trusted-key.");
    }
    rs_buf_addstr(&cmd, "mkdir -p /target/var/tmp && " RS_AUTO_FROM_BIN "/restate export ");
    rs_shell_word(&cmd, f->ref);
    rs_buf_addstr(&cmd, " -o " RS_AUTO_FROM_IMAGE
                        " --repository-token-file " RS_AUTO_FROM_DIR "/token");
    if (f->ca)
    {
        rs_buf_addstr(&cmd, " --repository-ca-file " RS_AUTO_FROM_DIR "/ca.pem");
    }
    for (i = 0; i < f->npins; i++)
    {
        rs_buf_addstr(&cmd, " --repository-pin-sha256 ");
        rs_shell_word(&cmd, f->pins[i]);
    }
    if (f->key)
    {
        rs_buf_addstr(&cmd, " --decrypt-with " RS_AUTO_FROM_DIR "/key.gpg");
    }
    if (g->o->trust_keyring)
    {
        rs_buf_addstr(&cmd, " --trusted-key " RS_AUTO_TRUSTED_KEYRING);
    }
    rs_buf_addstr(&cmd, " || { echo 'restate: the snapshot could not be exported from the "
                        "repository' >&2; exit 1; }");
    late(g, cmd.data);
    rs_buf_free(&cmd);
}

/* What --image-from left: the image, and what the installer read it with. */
static void late_fetched(struct gen *g)
{
    late_comment(g, "The exported image, the token and the key, gone.");
    late(g, "rm -rf " RS_AUTO_FROM_IMAGE " " RS_AUTO_FROM_DIR " " RS_AUTO_FROM_BIN " "
            RS_AUTO_KIT_DIR " " RS_AUTO_TRUSTED_KEYRING);
}

/*
 * --image-from's restate, from the snapshot's kit, as a top-level
 * write_files entry, which the live system's cloud-init writes before the
 * installer starts: gzipped already, so cloud-init decodes it (gz+b64), in
 * lines of 76, none of them a command. Outside "autoinstall:", so a
 * --clones file has it once, not in the configuration it rewrites.
 */
static void kit_file(struct gen *g)
{
    const char *b64 = g->o->from ? g->o->from->restate : NULL;
    size_t      len = b64 ? strlen(b64) : 0;
    size_t      at;

    if (!g->o->packages || !b64)
    {
        return;
    }
    rs_buf_addstr(g->out, "# The restate of the snapshot's kit, which reads the snapshot from the "
                          "repository:\n# written by the live system's cloud-init, before the "
                          "install begins.\n"
                          "write_files:\n"
                          "  - path: " RS_AUTO_KIT_FILE "\n"
                          "    owner: root:root\n"
                          "    permissions: '0600'\n"
                          "    encoding: gz+b64\n"
                          "    content: |\n");
    for (at = 0; at < len; at += 76)
    {
        rs_buf_addstr(g->out, "      ");
        rs_buf_add(g->out, b64 + at, len - at < 76 ? len - at : 76);
        rs_buf_addc(g->out, '\n');
    }
}

/* Every late-command, under one key. */
static void late_commands(struct gen *g)
{
    if (g->o->packages && g->o->from)
    {
        late_fetch(g);
        late_packages(g);
        late_fetched(g);
    } else if (g->o->packages && g->o->image_at)
    {
        late_packages(g);
    }
    first_boot_service(g);
    if (g->late.len)
    {
        rs_buf_addstr(g->out, "  late-commands:\n");
        rs_buf_addstr(g->out, g->late.data);
    }
}

/* ------------------------------------------------------------------------- */
/* Copies                                                                    */
/* ------------------------------------------------------------------------- */

/* A copy's network, as the installer's configuration has it at its top
 * level: matched by the copy's MAC address where it has one, else every
 * wired interface; on DHCP, or at the copy's address. */
static void copy_network(const struct gen *g, const struct rs_clone *k, struct rs_buf *b)
{
    rs_buf_addstr(b, "network:\n  version: 2\n");
    if (eq(rs_jobject_str(g->sys, "type"), "desktop"))
    {
        rs_buf_addstr(b, "  renderer: NetworkManager\n");
    }
    rs_buf_addstr(b, "  ethernets:\n    restate:\n      match:\n");
    if (k->mac)
    {
        rs_buf_addstr(b, "        macaddress: ");
        q(b, k->mac);
    } else
    {
        rs_buf_addstr(b, "        name: \"en*\"");
    }
    rs_buf_addc(b, '\n');
    if (!k->address)
    {
        rs_buf_addstr(b, "      dhcp4: true\n");
    } else
    {
        rs_buf_addstr(b, "      dhcp4: false\n      dhcp6: false\n      addresses:\n        - ");
        q(b, k->address);
        rs_buf_addc(b, '\n');
        if (k->gateway)
        {
            rs_buf_addstr(b, "      routes:\n        - to: default\n          via: ");
            q(b, k->gateway);
            rs_buf_addc(b, '\n');
        }
    }
    if (k->ndns > 0)
    {
        size_t i;

        rs_buf_addstr(b, "      nameservers:\n        addresses:\n");
        for (i = 0; i < k->ndns; i++)
        {
            rs_buf_addstr(b, "          - ");
            q(b, k->dns[i]);
            rs_buf_addc(b, '\n');
        }
    }
}

/* `text` with each line indented by `n` more, into `out`. */
static void indented(struct rs_buf *out, const char *text, int n)
{
    const char *p = text;

    while (p && *p)
    {
        size_t len = strcspn(p, "\n");

        if (len > 0)
        {
            rs_buf_addf(out, "%*s", n, "");
        }
        rs_buf_add(out, p, len);
        rs_buf_addc(out, '\n');
        p += len;
        p += *p == '\n' ? 1 : 0;
    }
}

/*
 * The file for the copies: the header, the copies listed, and the
 * early-command that picks this machine's out of them and writes its
 * configuration over the installer's. `config` is that configuration, as
 * the rest of this file writes it under "autoinstall:", with RS_AUTO_COPY
 * for the copy's name and NETWORK_HERE for its network.
 */
/* Each PostgreSQL cluster the image keeps is, in every copy, the original's
 * to replication: its system identifier is the one initdb gave it, and
 * nothing after changes that. Said, for whoever sets copies to replicate. */
static void same_clusters(const struct gen *g)
{
    const struct rs_jval *pg = rs_jobject_get(g->machine, "postgresql_clusters");
    size_t                i;

    if (!pg || pg->type != RS_JARRAY || pg->n == 0)
    {
        return;
    }
    rs_buf_addstr(g->out,
                  "#\n"
                  "# Every copy's PostgreSQL cluster has the original's system identifier,\n"
                  "# which only initdb sets, so to replication each is the same cluster: a copy\n"
                  "# that is to replicate is made a standby with pg_basebackup from its\n"
                  "# primary, not restored from the image. The clusters:\n");
    for (i = 0; i < pg->n; i++)
    {
        if (pg->items[i].type == RS_JSTRING && !strchr(pg->items[i].s, '\n'))
        {
            rs_buf_addf(g->out, "#   %s\n", pg->items[i].s);
        }
    }
}

static void copies_file(struct gen *g, const struct rs_buf *config)
{
    const struct rs_clones *c = g->o->clones;
    const char             *body = config->data;
    size_t                  total = body ? config->len : 0;
    size_t                  at = 0;
    struct rs_buf           script;
    struct rs_buf           part;
    bool                    first = true;
    size_t                  i;

    rs_buf_init(&script);
    rs_buf_init(&part);
    rs_buf_addf(g->out,
                "#\n"
                "# One file for %zu copies of the machine, from %s. The installer finds which\n"
                "# copy the machine it is on is, by a MAC address or disk serial, and installs\n"
                "# that one: the configuration in the early-commands below, with the copy's\n"
                "# host name and network. A machine that is none of them stops the install\n"
                "# before anything is written. The CHANGE-ME values are in that\n"
                "# configuration.\n"
                "#\n"
                "%s"
                "#\n"
                "#   %-20s %-17s %-20s %s\n",
                c->count, g->o->clones_from ? g->o->clones_from : "a list",
                g->o->packages && source_image(g)
                    ? "# The restore is made with --as, so that each copy has an identity of its\n"
                      "# own, and keeps the network the installer gave it.\n"
                    : "# Restore each with restate restore --as NAME, so that it has an identity\n"
                      "# of its own, and with --exclude /etc/netplan, to keep its network.\n",
                "name", "mac", "serial", "address");
    for (i = 0; i < c->count; i++)
    {
        const struct rs_clone *k = &c->items[i];

        rs_buf_addf(g->out, "#   %-20s %-17s %-20s %s\n", k->name, k->mac ? k->mac : "-",
                    k->serial ? k->serial : "-", k->address ? k->address : "DHCP");
    }
    same_clusters(g);
    rs_buf_addstr(&script,
                  "# restate: which copy this machine is, and the installer's configuration\n"
                  "# for it, which the installer reads again once this has run.\n"
                  "set -u\n"
                  "conf=${RESTATE_AUTOINSTALL:-/autoinstall.yaml}\n"
                  "work=${RESTATE_COPIES:-" RS_AUTO_COPIES_DIR "}\n"
                  "sys=${RESTATE_SYS:-/sys}\n"
                  "macs=$(cat \"$sys\"/class/net/*/address 2>/dev/null | tr 'ABCDEF' 'abcdef')\n"
                  "serials=$(lsblk -dno SERIAL 2>/dev/null)\n"
                  "has() { [ \"$2\" != - ] && printf '%s\\n' \"$1\" | grep -qxF -- \"$2\"; }\n"
                  "name=\n"
                  "for copy in \\\n");
    for (i = 0; i < c->count; i++)
    {
        const struct rs_clone *k = &c->items[i];

        rs_buf_addf(&script, "  '%s %s %s' \\\n", k->name, k->mac ? k->mac : "-",
                    k->serial ? k->serial : "-");
    }
    rs_buf_addstr(&script,
                  "  ; do\n"
                  "  set -- $copy\n"
                  "  if has \"$macs\" \"$2\" || has \"$serials\" \"$3\"; then\n"
                  "    name=$1\n"
                  "    break\n"
                  "  fi\n"
                  "done\n"
                  "if [ -z \"$name\" ]; then\n"
                  "  echo 'restate: this machine is none of the copies this file installs; its MAC "
                  "addresses:' $macs '; its disk serials:' $serials >&2\n"
                  "  exit 1\n"
                  "fi\n"
                  "echo \"restate: installing the copy $name\"\n"
                  "case $name in\n");
    for (i = 0; i < c->count; i++)
    {
        struct rs_buf net;

        rs_buf_init(&net);
        copy_network(g, &c->items[i], &net);
        rs_buf_addf(&script, "%s)\n  cat > \"$work/network\" <<'RESTATE-NETWORK'\n%s"
                             "RESTATE-NETWORK\n  ;;\n",
                    c->items[i].name, net.data);
        rs_buf_free(&net);
    }
    rs_buf_addstr(&script,
                  "esac\n"
                  "awk -v name=\"$name\" -v net=\"$work/network\" '\n"
                  "  $0 == \"" NETWORK_HERE "\" { while ((getline line < net) > 0) "
                  "print line; next }\n"
                  "  { gsub(/" RS_AUTO_COPY "/, name); print }' \"$work/config\" > "
                  "\"$work/out\" &&\n"
                  "  cp \"$work/out\" \"$conf\" || exit 1\n"
                  "rm -rf \"$work\"\n");
    /*
     * The configuration first, as the installer reads it, without
     * "autoinstall:" above it -- each line two less indented -- into
     * $work/config: in parts, whole lines each, an early-command each, since
     * no command is to be longer than RS_AUTO_ARG_MAX (autoinstall.h). The
     * early-commands run one after another, in one installer, so each finds
     * what the one before it wrote; the last picks the copy.
     */
    rs_buf_addstr(g->out, "autoinstall:\n  version: 1\n  early-commands:\n");
    if (total > 0 && rs_starts_with(body, "autoinstall:\n"))
    {
        at = strlen("autoinstall:\n");
    }
    while (at < total)
    {
        rs_buf_reset(&part);
        rs_buf_addstr(&part, "# restate: the installer's configuration for the copy, in parts.\n"
                             "work=${RESTATE_COPIES:-" RS_AUTO_COPIES_DIR "}\n");
        if (first)
        {
            rs_buf_addstr(&part, "rm -rf \"$work\" && (umask 077 && mkdir -p \"$work\") || "
                                 "exit 1\n");
            first = false;
        }
        rs_buf_addstr(&part, "cat >> \"$work/config\" <<'RESTATE-CONFIG' || exit 1\n");
        do
        {
            const char *line = body + at;
            const char *nl = memchr(line, '\n', total - at);
            size_t      len = nl ? (size_t)(nl - line) : total - at;
            size_t      skip = (len >= 2 && line[0] == ' ' && line[1] == ' ') ? 2 : 0;

            rs_buf_add(&part, line + skip, len - skip);
            rs_buf_addc(&part, '\n');
            at += len + (nl ? 1 : 0);
        } while (at < total && part.len + strcspn(body + at, "\n") < RS_AUTO_PART);
        rs_buf_addstr(&part, "RESTATE-CONFIG\n");
        rs_buf_addstr(g->out, "    - |\n");
        indented(g->out, part.data, 6);
    }
    rs_buf_addstr(g->out, "    - |\n");
    indented(g->out, script.data, 6);
    rs_buf_free(&part);
    rs_buf_free(&script);
}

bool rs_autoinstall(const struct rs_jval *machine, const struct rs_auto_opts *o,
                    struct rs_buf *out, struct rs_buf *err)
{
    struct gen g;
    size_t     i;

    memset(&g, 0, sizeof(g));
    g.machine = machine;
    g.sys = rs_jobject_get(machine, "system");
    g.o = o;
    g.out = out;
    if (rs_bsdsheet_for(rs_jobject_str(g.sys, "kernel_name")))
    {
        /* FreeBSD's bsdinstall script, OpenBSD's install.conf: with the
         * restore at the first boot (bsdrebuild.h). */
        return rs_bsdsheet_autoinstall(machine, o, out, err);
    }
    if (eq(rs_jobject_str(g.sys, "kernel_name"), "Windows"))
    {
        /* Windows Setup's answer file, autounattend.xml (winauto.h). */
        return rs_winauto(machine, o, out, err);
    }
    if (!eq(rs_jobject_str(g.sys, "id"), "ubuntu"))
    {
        rs_buf_addf(err, "autoinstall files are for Ubuntu and Windows; this machine is %s",
                    rs_jobject_str(g.sys, "id") ? rs_jobject_str(g.sys, "id")
                                                : "of an unknown system");
        return false;
    }
    if (!rs_layout_build(machine, &g.l))
    {
        rs_buf_addstr(err, "the machine description has no disks to rebuild (it is made on "
                           "Linux, from the running system or an image captured from its root)");
        rs_layout_free(&g.l);
        return false;
    }
    if (o->firmware && !rs_layout_set_firmware(&g.l, o->firmware))
    {
        rs_buf_addf(err, "--firmware %s: the machine description has no disk with a partition "
                    "table to boot from", o->firmware);
        rs_layout_free(&g.l);
        return false;
    }
    for (i = 0; i < g.l.nvols; i++)
    {
        if (g.l.vols[i].foreign && g.l.vols[i].kind == RS_VOL_PART && o->target == RS_TARGET_SAME &&
            !g.l.disks[g.l.vols[i].disk].removable && !rs_layout_disk_left(&g.l, g.l.vols[i].disk))
        {
            g.keep_table = true;
        }
    }
    g.made = rs_xcalloc(g.l.nvols + 1, sizeof(*g.made));
    g.vg_made = rs_xcalloc(g.l.nvgs + 1, sizeof(*g.vg_made));
    header(&g);
    kit_file(&g);
    {
        /* The copies' configuration is written aside, to go in the
         * early-command that chooses between them. */
        struct rs_buf config;

        rs_buf_init(&config);
        if (o->clones)
        {
            g.out = &config;
        }
        identity(&g);
        network(&g);
        storage(&g);
        rs_buf_init(&g.late);
        extras(&g);
        late_commands(&g);
        rs_buf_free(&g.late);
        g.out = out;
        if (o->clones)
        {
            copies_file(&g, &config);
        }
        rs_buf_free(&config);
    }
    free(g.made);
    free(g.vg_made);
    rs_layout_free(&g.l);
    return true;
}
