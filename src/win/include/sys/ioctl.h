/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * <sys/ioctl.h> on Windows, where a descriptor has no ioctl() to ask:
 * every one fails, ENOTTY.
 */
#ifndef RESTATE_IOCTL_H
#define RESTATE_IOCTL_H

#include "../../compat.h"

#define ioctl(fd, req, ...) ((void)(fd), errno = ENOTTY, -1)

#endif
