/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * What Windows says of itself -- its edition and version, its hardware, its
 * disks, what is installed -- asked of PowerShell, which reads it from CIM
 * and the registry, as JSON. Elsewhere, nothing: the other systems are read
 * from their files (machine.c, packages.c).
 */
#ifndef RESTATE_WINFO_H
#define RESTATE_WINFO_H

#include <stdbool.h>

#include "json.h"
#include "util.h"

/* PowerShell's answer to `script`, which ends by printing one JSON value
 * (ConvertTo-Json), into *out; false, with why, where it cannot be had --
 * and always on a system that is not Windows. */
bool rs_winfo_json(const char *script, struct rs_jval *out, struct rs_buf *err);

/* This Windows machine, into the description `out` (rs_machine_describe's):
 * its system, hardware, firmware, disks and volumes, each as Windows says. */
void rs_winfo_machine(struct rs_jval *out);

#endif
