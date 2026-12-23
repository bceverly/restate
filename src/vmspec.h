/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * The virtual machine a machine is rebuilt as (--target vm), as data: its
 * name, processor and QEMU machine, memory and CPUs, firmware, disks sized
 * from what the Linux volumes will hold, network interfaces and their MACs,
 * and the virt-install command that makes it -- without the installer to
 * boot or how to boot it, which whoever makes the VM chooses.
 *
 * `restate machine --target vm` gives it as the description's "vm" object;
 * the build sheet's "Create the virtual machine" step is written from the
 * same object, so the two never disagree.
 *
 * What a host can spare is its own business: by default the VM has a modest
 * share of one (at most 8 GiB and 4 CPUs, never more than the original),
 * and --memory and --cpus put the caller's figures in place of that cap.
 */
#ifndef RESTATE_VMSPEC_H
#define RESTATE_VMSPEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "clones.h"
#include "json.h"
#include "util.h"

/* The most --network may be given, and so NICs a VM is given. */
#define RS_VM_MAX_NETWORKS 16

struct rs_vm_opts {
    const char             *name;        /* --name, or NULL */
    uint64_t                memory_mib;  /* --memory, or 0: restate's share */
    unsigned                cpus;        /* --cpus, or 0: restate's share */
    const char *const      *networks;    /* --network, each: NAME or bridge=NAME */
    size_t                  nnetworks;
    bool                    keep_macs;   /* --mac keep: the original's NICs and MACs */
    const char             *as;          /* --as: the name when --name is not given */
    const struct rs_clones *clones;      /* --clones: one copy's name and MAC, or NULL */
    const char             *firmware;    /* "uefi" or "bios", or NULL: as it booted */
};

/* Whether `v` is a name libvirt takes for a VM, as --name does: 1 to 64
 * letters, digits, '.', '-' and '_', not starting with '.' or '-'. */
bool rs_vm_name_ok(const char *v);

/* --memory: MiB, or a number ending in M or G (MiB, GiB); at least 512 MiB
 * and at most 16 TiB. */
bool rs_vm_memory_parse(const char *v, uint64_t *mib);

/* --cpus: 1 to 512. */
bool rs_vm_cpus_parse(const char *v, unsigned *n);

/* --network: a libvirt network's name, or bridge=NAME for a host bridge. */
bool rs_vm_network_ok(const char *v);

/* The libvirt (libosinfo) id of the system the machine runs -- "ubuntu26.04",
 * "debian13", "rhel9.6" -- or NULL where restate does not know it. */
char *rs_vm_os_variant(const struct rs_jval *machine);

/*
 * Makes `vm` (unset, or freed by the caller) the object describing the
 * virtual machine `machine` (a machine.h description, retargeted as --arch
 * says) is rebuilt as. False, with `err` saying why, if it cannot be: the
 * description has no Linux disks to size the VM by, or --mac keep finds no
 * wired interface to keep.
 */
bool rs_vm_spec(const struct rs_jval *machine, const struct rs_vm_opts *o, struct rs_jval *vm,
                struct rs_buf *err);

#endif /* RESTATE_VMSPEC_H */
