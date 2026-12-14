/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
/*
 * src/https.c's proxy settings, which need no server: on every system,
 * Windows' included. Its requests are tested against a server of the
 * test's own in tests/proxy/test_https.c.
 */
#include "test.h"

#include "https.h"

void test_httpsurl(void)
{
    char host[256];
    char port[8];
    char auth[64];

    TEST_CASE("https: an HTTP proxy's URL");
    CHECK(rs_https_proxy_parse("http://proxy.example:3128", host, sizeof(host), port,
                               sizeof(port), auth, sizeof(auth)));
    CHECK_STR(host, "proxy.example");
    CHECK_STR(port, "3128");
    CHECK_STR(auth, "");
    CHECK(rs_https_proxy_parse("http://me:pw@[fd00::1]:8080/", host, sizeof(host), port,
                               sizeof(port), auth, sizeof(auth)));
    CHECK_STR(host, "fd00::1");
    CHECK_STR(port, "8080");
    CHECK_STR(auth, "me:pw");
    CHECK(rs_https_proxy_parse("10.0.0.1", host, sizeof(host), port, sizeof(port), auth,
                               sizeof(auth)));
    CHECK_STR(port, "1080");
    /* A scheme is the same in any case (RFC 3986). */
    CHECK(rs_https_proxy_parse("HTTP://Proxy.Example:3128", host, sizeof(host), port,
                               sizeof(port), auth, sizeof(auth)));
    CHECK_STR(host, "Proxy.Example");
    CHECK_STR(port, "3128");

    TEST_CASE("https: what is not one");
    CHECK(!rs_https_proxy_parse("https://proxy.example:3128", host, sizeof(host), port,
                                sizeof(port), auth, sizeof(auth)));
    CHECK(!rs_https_proxy_parse("htt://proxy.example:3128", host, sizeof(host), port,
                                sizeof(port), auth, sizeof(auth)));
    CHECK(!rs_https_proxy_parse("socks5://10.0.0.1:1080", host, sizeof(host), port,
                                sizeof(port), auth, sizeof(auth)));
    CHECK(!rs_https_proxy_parse("http://", host, sizeof(host), port, sizeof(port), auth,
                                sizeof(auth)));
    CHECK(!rs_https_proxy_parse("http://a b:1", host, sizeof(host), port, sizeof(port), auth,
                                sizeof(auth)));
    CHECK(!rs_https_proxy_parse("http://proxy:port", host, sizeof(host), port, sizeof(port),
                                auth, sizeof(auth)));
    CHECK(!rs_https_proxy_parse("http://[fd00::1", host, sizeof(host), port, sizeof(port), auth,
                                sizeof(auth)));
    CHECK(!rs_https_proxy_parse("http://[zz]:1", host, sizeof(host), port, sizeof(port), auth,
                                sizeof(auth)));
    CHECK(!rs_https_proxy_parse("http://[fd00::1]x", host, sizeof(host), port, sizeof(port),
                                auth, sizeof(auth)));
    CHECK(!rs_https_proxy_parse("http://a-user-name-far-too-long-for-it@p:1", host,
                                sizeof(host), port, sizeof(port), auth, 8));

    TEST_CASE("https: no_proxy");
    CHECK(rs_https_no_proxy("*", "anything.example"));
    CHECK(rs_https_no_proxy("example.com", "example.com"));
    CHECK(rs_https_no_proxy("example.com", "backup.example.com"));
    CHECK(rs_https_no_proxy("a.test, .example.com", "backup.example.com"));
    CHECK(rs_https_no_proxy("10.0.0.5,localhost", "LOCALHOST"));
    CHECK(!rs_https_no_proxy("example.com", "notexample.com"));
    CHECK(!rs_https_no_proxy("example.com", "example.org"));
    CHECK(!rs_https_no_proxy("", "example.com"));
    CHECK(!rs_https_no_proxy(NULL, "example.com"));
}
