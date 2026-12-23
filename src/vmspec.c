/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "vmspec.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "arch.h"
#include "installer.h"
#include "layout.h"

#define MIB ((uint64_t)1024 * 1024)
#define GIB (MIB * 1024)

/* A VM is a guest on someone's host, often the very machine it was taken
 * from: by default a modest share of it, never more than the original had. */
#define SHARE_MIB     8192
#define SHARE_CPUS    4
#define UNKNOWN_MIB   4096
#define UNKNOWN_CPUS  2
#define MIN_MIB       512
#define MAX_MIB       ((uint64_t)16 * 1024 * 1024)
#define MAX_CPUS      512

static bool name_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '.' || c == '-' || c == '_';
}

bool rs_vm_name_ok(const char *v)
{
    size_t i;

    if (!v || !v[0] || v[0] == '.' || v[0] == '-')
    {
        return false;
    }
    for (i = 0; v[i]; i++)
    {
        if (i >= 64 || !name_char(v[i]))
        {
            return false;
        }
    }
    return true;
}

bool rs_vm_memory_parse(const char *v, uint64_t *mib)
{
    uint64_t n = 0;
    size_t   i;

    for (i = 0; v && v[i] >= '0' && v[i] <= '9'; i++)
    {
        if (n > MAX_MIB)
        {
            return false;
        }
        n = n * 10 + (uint64_t)(v[i] - '0');
    }
    if (!v || i == 0)
    {
        return false;
    }
    if ((v[i] == 'G' || v[i] == 'g') && v[i + 1] == '\0')
    {
        if (n > MAX_MIB / 1024)
        {
            return false;
        }
        n *= 1024;
    } else if (!(v[i] == '\0' || ((v[i] == 'M' || v[i] == 'm') && v[i + 1] == '\0')))
    {
        return false;
    }
    if (n < MIN_MIB || n > MAX_MIB)
    {
        return false;
    }
    *mib = n;
    return true;
}

bool rs_vm_cpus_parse(const char *v, unsigned *n)
{
    unsigned u = 0;
    size_t   i;

    for (i = 0; v && v[i]; i++)
    {
        if (v[i] < '0' || v[i] > '9' || i >= 4)
        {
            return false;
        }
        u = u * 10 + (unsigned)(v[i] - '0');
    }
    if (!v || i == 0 || u < 1 || u > MAX_CPUS)
    {
        return false;
    }
    *n = u;
    return true;
}

bool rs_vm_network_ok(const char *v)
{
    if (v && strncmp(v, "bridge=", 7) == 0)
    {
        v += 7;
    }
    return rs_vm_name_ok(v);
}

/* The first `n` parts of a dotted version, "9.6.1" with 2 being "9.6". */
static char *version_parts(const char *v, int n)
{
    size_t i;
    int    dots = 0;

    for (i = 0; v[i]; i++)
    {
        if (v[i] == '.' && ++dots == n)
        {
            break;
        }
        if ((v[i] < '0' || v[i] > '9') && v[i] != '.')
        {
            return NULL;
        }
    }
    return i > 0 ? rs_xstrndup(v, i) : NULL;
}

char *rs_vm_os_variant(const struct rs_jval *machine)
{
    /* os-release's ID, how many parts of VERSION_ID libosinfo's ids keep,
     * and the id's prefix. */
    static const struct {
        const char *id;
        int         parts;
        const char *prefix;
    } known[] = {
        { "ubuntu", 2, "ubuntu" },
        { "debian", 1, "debian" },
        { "fedora", 1, "fedora" },
        { "rhel", 2, "rhel" },
        { "almalinux", 1, "almalinux" },
        { "rocky", 1, "rocky" },
        { "centos", 1, "centos-stream" },
        { "alpine", 2, "alpinelinux" },
        { "opensuse-leap", 2, "opensuse" },
    };
    const struct rs_jval *sys = rs_jobject_get(machine, "system");
    const char           *id = rs_jobject_str(sys, "id");
    const char           *ver = rs_jobject_str(sys, "version_id");
    size_t                i;

    if (id && strcmp(id, "arch") == 0)
    {
        return rs_xstrdup("archlinux");
    }
    for (i = 0; id && ver && i < sizeof(known) / sizeof(known[0]); i++)
    {
        if (strcmp(id, known[i].id) == 0)
        {
            char *v = version_parts(ver, known[i].parts);
            char *out = v ? rs_xasprintf("%s%s", known[i].prefix, v) : NULL;

            free(v);
            return out;
        }
    }
    return NULL;
}

/* QEMU's machine for a guest of `arch`, as virt-install's --machine names it.
 * q35's CD drives are SATA: on the older "pc" machine they are IDE, which
 * current installers' initrds cannot see. The others' are what QEMU calls
 * their general-purpose machines. */
static const char *qemu_machine(const char *arch)
{
    if (strcmp(arch, "aarch64") == 0 || strcmp(arch, "riscv64") == 0 ||
        strcmp(arch, "armv7l") == 0)
    {
        return "virt";
    }
    if (strncmp(arch, "ppc64", 5) == 0)
    {
        return "pseries";
    }
    if (strcmp(arch, "s390x") == 0)
    {
        return "s390-ccw-virtio";
    }
    return "q35";
}

static void arg(struct rs_jval *argv, const char *s)
{
    rs_jval_set_string(rs_jarr_add(argv), s);
}

static void arg_u64(struct rs_jval *argv, uint64_t u)
{
    char buf[24];

    (void)snprintf(buf, sizeof(buf), "%" PRIu64, u);
    arg(argv, buf);
}

/* One NIC: its network, from --network in NIC order with the last reused,
 * and its MAC, or null for libvirt's. */
static void nic(struct rs_jval *nets, struct rs_jval *argv, const struct rs_vm_opts *o, size_t i,
                const char *mac)
{
    const char     *net = o->nnetworks == 0 ? "default"
                          : o->networks[i < o->nnetworks ? i : o->nnetworks - 1];
    bool            bridge = strncmp(net, "bridge=", 7) == 0;
    struct rs_jval *n = rs_jarr_add(nets);
    char           *spec;

    rs_jval_set_object(n);
    rs_jobj_str(n, bridge ? "bridge" : "network", bridge ? net + 7 : net);
    rs_jobj_str(n, "model", "virtio");
    if (mac)
    {
        rs_jobj_str(n, "mac", mac);
    } else
    {
        (void)rs_jobj_add(n, "mac"); /* null */
    }
    spec = rs_xasprintf("%s%s,model=virtio%s%s", bridge ? "" : "network=", net, mac ? ",mac=" : "",
                        mac ? mac : "");
    arg(argv, "--network");
    arg(argv, spec);
    free(spec);
}

/* The original's wired interfaces with a MAC, for --mac keep: false if it
 * has none. Wireless is left out: a VM's NICs are wired. */
static bool kept_nics(const struct rs_jval *machine, struct rs_jval *nets, struct rs_jval *argv,
                      const struct rs_vm_opts *o, struct rs_buf *err)
{
    const struct rs_jval *net = rs_jobject_get(rs_jobject_get(machine, "hardware"), "network");
    size_t                n = 0;
    size_t                i;

    for (i = 0; net && net->type == RS_JARRAY && i < net->n; i++)
    {
        const char *name = rs_jobject_str(&net->items[i], "name");
        const char *mac = rs_jobject_str(&net->items[i], "mac");

        if (!name || !mac || rs_starts_with(name, "wl") || n >= RS_VM_MAX_NETWORKS)
        {
            continue;
        }
        nic(nets, argv, o, n++, mac);
    }
    if (n == 0)
    {
        rs_buf_addstr(err, "--mac keep: the machine description names no wired network "
                           "interface with a MAC address to keep");
        return false;
    }
    return true;
}

bool rs_vm_spec(const struct rs_jval *machine, const struct rs_vm_opts *o, struct rs_jval *vm,
                struct rs_buf *err)
{
    const struct rs_jval *sys = rs_jobject_get(machine, "system");
    const struct rs_jval *hw = rs_jobject_get(machine, "hardware");
    const struct rs_jval *mem = rs_jobject_get(hw, "memory");
    const struct rs_jval *cpus = rs_jobject_get(hw, "cpus");
    const struct rs_arch *a = rs_arch_of_machine(machine);
    const char           *arch = a ? a->name : "x86_64";
    /* Made by a restate of another processor than the guest's, the host is
     * likely that one's too: QEMU emulates the guest, and passes no CPU. */
    bool                  emulated = rs_arch_built() && strcmp(rs_arch_built()->name, arch) != 0;
    uint64_t              orig_mib = mem && mem->type == RS_JINT ? mem->u / MIB : 0;
    uint64_t              orig_cpus = cpus && cpus->type == RS_JINT ? cpus->u : 0;
    uint64_t              share_mib;
    uint64_t              share_cpus;
    uint64_t              vm_mib;
    uint64_t              vm_cpus;
    const struct rs_clone *copy = o->clones && o->clones->count == 1 ? &o->clones->items[0]
                                                                      : NULL;
    const char           *name;
    struct rs_layout      l;
    struct rs_installer   in;
    struct rs_buf         ierr;
    struct rs_jval       *x;
    struct rs_jval       *disks;
    struct rs_jval       *nets;
    struct rs_jval       *argv;
    bool                  uefi;
    bool                  capped;
    bool                  desktop;
    bool                  have_installer;
    char                 *variant;
    size_t                d;
    size_t                i;

    if (!rs_layout_build(machine, &l))
    {
        rs_buf_addstr(err, "a virtual machine is described from a Linux machine's disks, and "
                           "this description has none to size it by");
        rs_layout_free(&l);
        return false;
    }
    if (o->firmware && !rs_layout_set_firmware(&l, o->firmware))
    {
        rs_buf_addf(err, "--firmware %s: the machine description has no disk with a partition "
                    "table to boot from", o->firmware);
        rs_layout_free(&l);
        return false;
    }
    uefi = l.firmware && strcmp(l.firmware, "uefi") == 0;
    share_mib = orig_mib == 0 ? UNKNOWN_MIB : (orig_mib < SHARE_MIB ? orig_mib : SHARE_MIB);
    share_cpus = orig_cpus == 0 ? UNKNOWN_CPUS : (orig_cpus < SHARE_CPUS ? orig_cpus : SHARE_CPUS);
    vm_mib = o->memory_mib ? o->memory_mib : share_mib;
    vm_cpus = o->cpus ? o->cpus : share_cpus;
    name = o->name                    ? o->name
           : o->as                    ? o->as
           : copy                     ? copy->name
           : rs_jobject_str(sys, "hostname") ? rs_jobject_str(sys, "hostname")
                                      : "restored";
    rs_buf_init(&ierr);
    have_installer = rs_installer_resolve(machine, &in, &ierr);
    rs_buf_free(&ierr);
    desktop = have_installer && in.flavor && strcmp(in.flavor, "desktop") == 0 && !emulated;

    rs_jval_set_object(vm);
    rs_jobj_str(vm, "name", name);
    rs_jobj_str(vm, "arch", arch);
    rs_jobj_str(vm, "machine", qemu_machine(arch));
    rs_jobj_bool(vm, "emulated", emulated);
    rs_jobj_u64(vm, "memory_mib", vm_mib);
    rs_jobj_u64(vm, "cpus", vm_cpus);
    x = rs_jobj_add(vm, "original");
    rs_jval_set_object(x);
    if (orig_mib)
    {
        rs_jobj_u64(x, "memory_mib", orig_mib);
    } else
    {
        (void)rs_jobj_add(x, "memory_mib");
    }
    if (orig_cpus)
    {
        rs_jobj_u64(x, "cpus", orig_cpus);
    } else
    {
        (void)rs_jobj_add(x, "cpus");
    }
    /* Only restate's own share: figures the caller gave are theirs. */
    capped = (!o->memory_mib && share_mib < orig_mib) || (!o->cpus && share_cpus < orig_cpus);
    rs_jobj_bool(vm, "capped", capped);
    rs_jobj_str(vm, "firmware", uefi ? "uefi" : "bios");
    rs_jobj_bool(vm, "secure_boot", l.secure_boot);
    variant = rs_vm_os_variant(machine);
    if (variant)
    {
        rs_jobj_str(vm, "os_variant", variant);
    } else
    {
        (void)rs_jobj_add(vm, "os_variant");
    }
    rs_jobj_str(vm, "graphics", desktop ? "spice" : "none");
    if (have_installer && in.point)
    {
        char *iso = rs_xasprintf("%s/%s/%s/ubuntu-%s-%s-%s.iso", rs_installer_default_cache(),
                                 in.vendor, in.release, in.point, in.flavor, in.arch);

        rs_jobj_str(vm, "installer", iso);
        free(iso);
    } else
    {
        (void)rs_jobj_add(vm, "installer");
    }

    argv = rs_jobj_add(vm, "virt_install");
    rs_jval_set_array(argv);
    arg(argv, "virt-install");
    arg(argv, "--name");
    arg(argv, name);
    if (emulated)
    {
        arg(argv, "--arch");
        arg(argv, arch);
    }
    arg(argv, "--machine");
    arg(argv, qemu_machine(arch));
    arg(argv, "--memory");
    arg_u64(argv, vm_mib);
    arg(argv, "--vcpus");
    arg_u64(argv, vm_cpus);
    if (!emulated)
    {
        arg(argv, "--cpu");
        arg(argv, "host-passthrough");
    }
    disks = rs_jobj_add(vm, "disks");
    rs_jval_set_array(disks);
    for (d = 0; d < l.ndisks; d++)
    {
        uint64_t need = 0;

        for (i = 0; i < l.nvols; i++)
        {
            if (l.vols[i].disk == d &&
                (l.vols[i].kind == RS_VOL_PART || l.vols[i].kind == RS_VOL_DISK))
            {
                need += rs_layout_fit(&l, i, RS_TARGET_VM);
            }
        }
        if (need > 0)
        {
            uint64_t        gib = (need + 2 * MIB + GIB - 1) / GIB;
            struct rs_jval *disk = rs_jarr_add(disks);
            char           *spec = rs_xasprintf("size=%" PRIu64 ",bus=virtio,format=qcow2", gib);

            rs_jval_set_object(disk);
            rs_jobj_u64(disk, "size_gib", gib);
            rs_jobj_str(disk, "bus", "virtio");
            rs_jobj_str(disk, "format", "qcow2");
            arg(argv, "--disk");
            arg(argv, spec);
            free(spec);
        }
    }
    nets = rs_jobj_add(vm, "networks");
    rs_jval_set_array(nets);
    if (o->keep_macs)
    {
        if (!kept_nics(machine, nets, argv, o, err))
        {
            free(variant);
            if (have_installer)
            {
                rs_installer_free(&in);
            }
            rs_layout_free(&l);
            rs_jval_free(vm);
            return false;
        }
    } else
    {
        /* A NIC for each --network, at least one; the first a copy's own
         * MAC where --clones gives one copy with one. */
        for (i = 0; i == 0 || i < o->nnetworks; i++)
        {
            nic(nets, argv, o, i, i == 0 && copy ? copy->mac : NULL);
        }
    }
    if (uefi)
    {
        arg(argv, "--boot");
        arg(argv, "uefi");
    }
    if (desktop)
    {
        arg(argv, "--graphics");
        arg(argv, "spice");
        arg(argv, "--video");
        arg(argv, "virtio");
    } else
    {
        arg(argv, "--graphics");
        arg(argv, "none");
        arg(argv, "--console");
        arg(argv, "pty,target_type=serial");
    }
    arg(argv, "--osinfo");
    arg(argv, "detect=on,require=off");
    free(variant);
    if (have_installer)
    {
        rs_installer_free(&in);
    }
    rs_layout_free(&l);
    return true;
}
