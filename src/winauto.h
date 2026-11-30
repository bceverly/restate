/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * Windows' answer file, autounattend.xml, for a machine described on
 * Windows: Windows Setup's own unattended install of the edition the
 * machine had, on its first disk, set up as it was -- its name, time zone,
 * locale, users -- and then, at the first sign-in, its optional features
 * turned on, restate installed from its package beside the answer file, and
 * the files restored, from an image or through restate-proxy.
 */
#ifndef RESTATE_WINAUTO_H
#define RESTATE_WINAUTO_H

#include <stdbool.h>

#include "autoinstall.h"
#include "json.h"
#include "util.h"

/* The answer file for `machine` (a Windows machine's description), with
 * what `o` says, into `out`; false, with why, where it cannot be made. */
bool rs_winauto(const struct rs_jval *machine, const struct rs_auto_opts *o, struct rs_buf *out,
                struct rs_buf *err);

#endif
