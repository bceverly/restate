/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * <arpa/inet.h> on Windows: inet_pton(), for the addresses restate parses
 * (src/win/system.c).
 */
#ifndef RESTATE_INET_H
#define RESTATE_INET_H

#include "../../compat.h"

#include "../sys/socket.h"

int rs_win_inet_pton(int af, const char *src, void *dst);
#define inet_pton(af, s, d) rs_win_inet_pton(af, s, d)

#endif
