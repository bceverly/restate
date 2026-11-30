/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/* <netinet/in.h> on Windows. */
#ifndef RESTATE_IN_H
#define RESTATE_IN_H

#include "../../compat.h"

struct in_addr {
    uint32_t s_addr;
};
struct in6_addr {
    unsigned char s6_addr[16];
};

#endif
