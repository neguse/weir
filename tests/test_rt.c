/* The runtime against real sockets on the loopback interface: UDP (dual stack, ECN, batches),
 * TCP framing, WebSocket, WebTransport, the handshake and data through each, and the pcap-ng writer.
 * The pumps also run over a transport of the test's own, which has room for as much as the test says. */
#include "../rt/rt_internal.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <poll.h>
#include <unistd.h>
#endif

#include "check.h"

#define MTU 1200

static void *alloc16(size_t size, void **raw)
{
    uint8_t *p = (uint8_t *)malloc(size + 16);
    *raw = p;
    return p ? (void *)(((uintptr_t)p + 15u) & ~(uintptr_t)15u) : NULL;
}

static void nap_ms(int ms)
{
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    poll(NULL, 0, ms);
#endif
}

static void test_addr(void)
{
    uint8_t a[WEIR_ADDR_MAX];
    char s[64];
    CHECK_EQ(weir_rt_addr_parse("127.0.0.1:5000", a, sizeof a), WEIR_RT_ADDR_V4);
    CHECK_EQ(a[0], 4);
    CHECK_EQ(a[1], 5000 >> 8);
    CHECK_EQ(a[2], 5000 & 255);
    CHECK_EQ(a[3], 127);
    CHECK_EQ(a[6], 1);
    CHECK_EQ(weir_rt_addr_format(a, WEIR_RT_ADDR_V4, s, sizeof s), strlen("127.0.0.1:5000"));
    CHECK_EQ(strcmp(s, "127.0.0.1:5000"), 0);
    CHECK_EQ(weir_rt_addr_parse("[::1]:65535", a, sizeof a), WEIR_RT_ADDR_V6);
    CHECK_EQ(a[0], 6);
    CHECK_EQ(a[18], 1);
    CHECK(weir_rt_addr_format(a, WEIR_RT_ADDR_V6, s, sizeof s) > 0);
    CHECK_EQ(strcmp(s, "[::1]:65535"), 0);
    CHECK_EQ(weir_rt_addr_parse("nohost:1", a, sizeof a), 0);
    CHECK_EQ(weir_rt_addr_parse("1.2.3.4", a, sizeof a), 0);
    CHECK_EQ(weir_rt_addr_parse("1.2.3.4:70000", a, sizeof a), 0);
    CHECK_EQ(weir_rt_addr_parse("[::1]", a, sizeof a), 0);
    CHECK_EQ(weir_rt_addr_parse("1.2.3.4:5", a, 3), 0);
    {
        uint8_t r[32];
        CHECK_EQ(weir_rt_random(r, sizeof r), 0);
        CHECK(weir_rt_now_us() > 0);
        CHECK(weir_rt_wall_s() > 1600000000u);
    }
}

static weir_rt *udp_on(const char *bind, int ecn)
{
    weir_rt_udp_config cfg;
    weir_rt_udp_config_default(&cfg);
    cfg.bind_len = (uint8_t)weir_rt_addr_parse(bind, cfg.bind_addr, sizeof cfg.bind_addr);
    cfg.ecn = (uint8_t)ecn;
    cfg.dscp = 46; /* EF, just to prove the option takes */
    cfg.mtu = MTU;
    return weir_rt_udp_open(&cfg);
}

/* v4 and v6 loopback datagrams, ECN marks read back, batches of both directions. */
static void test_udp(void)
{
    weir_rt *a = udp_on("127.0.0.1:0", 1), *b = udp_on("[::1]:0", 1);
    uint8_t aa[WEIR_ADDR_MAX], ba[WEIR_ADDR_MAX], from[WEIR_ADDR_MAX], buf[MTU];
    size_t alen, blen, flen = 0;
    uint32_t ecn;
    int i, r;
    CHECK(a && b);
    alen = weir_rt_local_addr(a, aa, sizeof aa);
    blen = weir_rt_local_addr(b, ba, sizeof ba);
    CHECK_EQ(alen, WEIR_RT_ADDR_V4);
    CHECK_EQ(blen, WEIR_RT_ADDR_V6);
    CHECK_EQ(weir_rt_mtu(a), MTU);
    CHECK(weir_rt_fd(a) >= 0);
    /* a v4-only socket cannot reach a v6 address; a dual-stack one reaches both */
    CHECK_EQ(weir_rt_send(a, "x", 1, ba, blen, WEIR_ECN_NONE), -1);
    {
        weir_rt *c = udp_on("[::]:0", 0);
        uint8_t ca[WEIR_ADDR_MAX];
        size_t clen = weir_rt_local_addr(c, ca, sizeof ca);
        CHECK(c != NULL);
        CHECK_EQ(clen, WEIR_RT_ADDR_V6);
        CHECK_EQ(weir_rt_send(c, "v4", 2, aa, alen, WEIR_ECN_NONE), 0);
        for (i = 0, r = 0; i < 50 && r == 0; i++) {
            r = weir_rt_recv(a, buf, sizeof buf, from, &flen, &ecn);
            if (r == 0) nap_ms(10);
        }
        CHECK_EQ(r, 2);
        CHECK_EQ(flen, WEIR_RT_ADDR_V4); /* the mapped sender comes back as v4 */
        CHECK_EQ(from[0], 4);
        CHECK_EQ(weir_rt_send(a, "back", 4, from, flen, WEIR_ECN_NONE), 0);
        for (i = 0, r = 0; i < 50 && r == 0; i++) {
            r = weir_rt_recv(c, buf, sizeof buf, from, &flen, &ecn);
            if (r == 0) nap_ms(10);
        }
        CHECK_EQ(r, 4);
        weir_rt_close(c);
    }
    /* ECN: a CE mark set on send is read on receive over loopback */
    CHECK_EQ(weir_rt_send(a, "ce", 2, aa, alen, WEIR_ECN_CE), 0);
    for (i = 0, r = 0; i < 50 && r == 0; i++) {
        r = weir_rt_recv(a, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, 2);
#ifndef _WIN32 /* marks are not read back on Windows (no control data with recvfrom) */
    CHECK_EQ(ecn, WEIR_ECN_CE);
#endif
    CHECK_EQ(weir_rt_send(b, "e0", 2, ba, blen, WEIR_ECN_ECT0), 0);
    for (i = 0, r = 0; i < 50 && r == 0; i++) {
        r = weir_rt_recv(b, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, 2);
#ifndef _WIN32
    CHECK_EQ(ecn, WEIR_ECN_ECT0);
#endif
    CHECK_EQ(flen, WEIR_RT_ADDR_V6);
    /* batches */
    {
        static uint8_t bufs[WEIR_ADDR_MAX > 0 ? 16 : 0][MTU];
        size_t lens[16], addr_lens[16], got = 0, k;
        uint8_t addrs[16][WEIR_ADDR_MAX];
        uint32_t ecns[16];
        for (k = 0; k < 10; k++) {
            memset(bufs[k], (int)k, 100 + k);
            lens[k] = 100 + k;
            memcpy(addrs[k], aa, alen);
            addr_lens[k] = alen;
        }
        CHECK_EQ(weir_rt_send_batch(a, &bufs[0][0], lens, &addrs[0][0], addr_lens, WEIR_ECN_ECT0, 10), 10);
        for (i = 0; i < 50 && got < 10; i++) {
            size_t n = weir_rt_recv_batch(a, &bufs[0][0], lens, &addrs[0][0], addr_lens, ecns, 16);
            for (k = 0; k < n; k++) {
                CHECK_EQ(lens[k], 100 + got);
                CHECK_EQ(bufs[k][0], (uint8_t)got);
#ifndef _WIN32
                CHECK_EQ(ecns[k], WEIR_ECN_ECT0);
#endif
                got++;
            }
            if (n == 0) nap_ms(10);
        }
        CHECK_EQ(got, 10);
    }
    /* equal sizes to one peer: one segmented send on Linux, the same datagrams either way */
    {
        static uint8_t bufs[16][MTU];
        size_t lens[16], addr_lens[16], got = 0, k;
        uint8_t addrs[16][WEIR_ADDR_MAX];
        uint32_t ecns[16];
        for (k = 0; k < 12; k++) {
            memset(bufs[k], (int)(0x40 + k), 500);
            lens[k] = 500;
            memcpy(addrs[k], aa, alen);
            addr_lens[k] = alen;
        }
        lens[11] = 123; /* a shorter tail segment */
        CHECK_EQ(weir_rt_send_batch(a, &bufs[0][0], lens, &addrs[0][0], addr_lens, WEIR_ECN_ECT0, 12), 12);
        for (i = 0; i < 100 && got < 12; i++) {
            size_t n = weir_rt_recv_batch(a, &bufs[0][0], lens, &addrs[0][0], addr_lens, ecns, 16);
            for (k = 0; k < n; k++) {
                CHECK_EQ(lens[k], got == 11 ? 123 : 500);
                CHECK_EQ(bufs[k][0], (uint8_t)(0x40 + got));
                got++;
            }
            if (n == 0) nap_ms(10);
        }
        CHECK_EQ(got, 12);
    }
    CHECK_EQ(weir_rt_recv(a, buf, sizeof buf, from, &flen, &ecn), 0);
    weir_rt_close(a);
    weir_rt_close(b);
}

/* A datagram that is longer than the receiver's buffer is nobody's error: the next one still arrives. */
static void test_udp_survives_a_long_datagram(void)
{
    static const uint8_t big[2 * MTU] = {0};
    weir_rt_udp_config cfg;
    weir_rt *a = udp_on("127.0.0.1:0", 0), *b;
    uint8_t aa[WEIR_ADDR_MAX], from[WEIR_ADDR_MAX], buf[MTU];
    size_t alen = weir_rt_local_addr(a, aa, sizeof aa), flen = 0;
    uint32_t ecn;
    int i, r = 0;
    weir_rt_udp_config_default(&cfg);
    cfg.mtu = sizeof big;
    b = weir_rt_udp_open(&cfg);
    CHECK(a && b);
    CHECK_EQ(weir_rt_send(b, big, sizeof big, aa, alen, WEIR_ECN_NONE), 0);
    CHECK_EQ(weir_rt_send(b, "next", 4, aa, alen, WEIR_ECN_NONE), 0);
    for (i = 0; i < 100 && r != 4; i++) {
        r = weir_rt_recv(a, buf, sizeof buf, from, &flen, &ecn);
        CHECK(r >= 0);
        if (r <= 0) nap_ms(10);
    }
    CHECK_EQ(r, 4);
    weir_rt_close(a);
    weir_rt_close(b);
}

/* An empty one is not the end of what waits: the pumps would stop there, and anybody can send one. */
static void test_udp_empty_datagram_hides_nothing(void)
{
    weir_rt *a = udp_on("127.0.0.1:0", 0), *b = udp_on("127.0.0.1:0", 0);
    uint8_t aa[WEIR_ADDR_MAX], from[WEIR_ADDR_MAX], buf[MTU];
    size_t alen = weir_rt_local_addr(a, aa, sizeof aa), flen = 0;
    uint32_t ecn;
    CHECK(a && b);
    CHECK_EQ(weir_rt_send(b, "", 0, aa, alen, WEIR_ECN_NONE), 0);
    CHECK_EQ(weir_rt_send(b, "next", 4, aa, alen, WEIR_ECN_NONE), 0);
    nap_ms(50);
    CHECK_EQ(weir_rt_recv(a, buf, sizeof buf, from, &flen, &ecn), 4);
    CHECK_EQ(weir_rt_recv(a, buf, sizeof buf, from, &flen, &ecn), 0);
    weir_rt_close(a);
    weir_rt_close(b);
}

/* Nor is a peer that is gone: what the network says about it does not end the socket for the others. */
static void test_udp_survives_a_peer_that_left(void)
{
    weir_rt *a = udp_on("127.0.0.1:0", 0), *b = udp_on("127.0.0.1:0", 0), *gone = udp_on("127.0.0.1:0", 0);
    uint8_t aa[WEIR_ADDR_MAX], ga[WEIR_ADDR_MAX], from[WEIR_ADDR_MAX], buf[MTU];
    size_t alen, glen, flen = 0;
    uint32_t ecn;
    int i, r = 0;
    CHECK(a && b && gone);
    alen = weir_rt_local_addr(a, aa, sizeof aa);
    glen = weir_rt_local_addr(gone, ga, sizeof ga);
    weir_rt_close(gone);
    for (i = 0; i < 3; i++) CHECK_EQ(weir_rt_send(a, "hello?", 6, ga, glen, WEIR_ECN_NONE), 0);
    nap_ms(50);
    CHECK_EQ(weir_rt_send(b, "next", 4, aa, alen, WEIR_ECN_NONE), 0);
    for (i = 0; i < 100 && r != 4; i++) {
        r = weir_rt_recv(a, buf, sizeof buf, from, &flen, &ecn);
        CHECK(r >= 0);
        if (r <= 0) nap_ms(10);
    }
    CHECK_EQ(r, 4);
    weir_rt_close(a);
    weir_rt_close(b);
}

/* What the link does not carry whole is refused and not cut into pieces, or mtu probes would prove nothing. The v4
 * address is for documentation: nobody is there. */
static void test_udp_never_fragments(void)
{
    static const uint8_t big[65507] = {0}; /* the most that UDP over v4 takes */
    static const char *const pairs[][2] = {
        {"0.0.0.0:0", "192.0.2.1:9"},
#ifndef __FreeBSD__ /* which has no way to ask for it */
        {"[::]:0", "192.0.2.1:9"},
#endif
#ifndef _WIN32 /* whose loopback has no limit */
        {"[::]:0", "[::1]:9"},
#endif
    };
    size_t i;
    int r;
    for (i = 0; i < sizeof pairs / sizeof pairs[0]; i++) {
        weir_rt *t = udp_on(pairs[i][0], 0);
        uint8_t to[WEIR_ADDR_MAX];
        size_t len = weir_rt_addr_parse(pairs[i][1], to, sizeof to);
        CHECK(t != NULL);
        r = weir_rt_send(t, big, sizeof big, to, len, WEIR_ECN_NONE);
        if (r == 0) fprintf(stderr, "%u bytes left %s for %s\n", (unsigned)sizeof big, pairs[i][0], pairs[i][1]);
        CHECK_EQ(r, -1);
        weir_rt_close(t);
    }
}

/* One that the system refuses, for its length as with an mtu probe or for its address, takes no other with it. */
static void test_udp_batch_loses_only_the_refused(void)
{
    static uint8_t bufs[4][65507];
    weir_rt_udp_config cfg;
    weir_rt *a, *b = udp_on("127.0.0.1:0", 0);
    uint8_t addrs[4][WEIR_ADDR_MAX], from[WEIR_ADDR_MAX], buf[MTU];
    size_t addr_lens[4], lens[4] = {5, sizeof bufs[1], 6, 7}, flen = 0, k;
    uint32_t ecn;
    int i, r;
    weir_rt_udp_config_default(&cfg);
    cfg.bind_len = (uint8_t)weir_rt_addr_parse("0.0.0.0:0", cfg.bind_addr, sizeof cfg.bind_addr);
    cfg.mtu = sizeof bufs[0];
    a = weir_rt_udp_open(&cfg);
    CHECK(a && b);
    addr_lens[0] = weir_rt_local_addr(b, addrs[0], sizeof addrs[0]);
    addr_lens[1] = weir_rt_addr_parse("192.0.2.1:9", addrs[1], sizeof addrs[1]);
    addr_lens[2] = weir_rt_addr_parse("[::1]:9", addrs[2], sizeof addrs[2]);
    addr_lens[3] = weir_rt_local_addr(b, addrs[3], sizeof addrs[3]);
    CHECK_EQ(weir_rt_send_batch(a, bufs[0], lens, addrs[0], addr_lens, WEIR_ECN_NONE, 4), 4);
    for (k = 0; k < 4; k += 3) {
        for (i = 0, r = 0; i < 100 && r == 0; i++) {
            r = weir_rt_recv(b, buf, sizeof buf, from, &flen, &ecn);
            if (r == 0) nap_ms(10);
        }
        CHECK_EQ(r, lens[k]);
    }
    weir_rt_close(a);
    weir_rt_close(b);
}

typedef struct endpoints {
    weir_server *sv;
    weir_client *cl;
    void *sv_raw, *cl_raw;
} endpoints;

static const uint8_t server_key[32] = {7, 7, 7};

static void endpoints_open(endpoints *e, uint32_t mtu, uint32_t client_max_mtu, uint64_t now)
{
    weir_server_config scfg;
    weir_client_config ccfg;
    uint8_t seed[32] = {1}, user[WEIR_USER_DATA] = {2}, random[88], token[WEIR_TOKEN_SIZE];
    size_t n;
    void *mem;
    CHECK_EQ(weir_rt_random(random, sizeof random), 0);
    CHECK_EQ(weir_token_write(token, sizeof token, server_key, 1, weir_rt_wall_s() + 60, 99, user, random),
             WEIR_TOKEN_SIZE);
    weir_server_config_default(&scfg);
    scfg.conn.mtu = (uint16_t)mtu;
    scfg.version = 1;
    scfg.max_clients = 2;
    memcpy(scfg.server_key, server_key, 32);
    n = weir_server_size(&scfg);
    mem = alloc16(n, &e->sv_raw);
    e->sv = weir_server_init(mem, n, &scfg, seed, now);
    CHECK(e->sv != NULL);
    weir_client_config_default(&ccfg);
    ccfg.conn.mtu = (uint16_t)mtu;
    ccfg.conn.max_mtu = (uint16_t)client_max_mtu;
    ccfg.conn.keepalive_us = 50000;
    ccfg.version = 1;
    ccfg.retry_interval_us = 50000;
    n = weir_client_size(&ccfg);
    mem = alloc16(n, &e->cl_raw);
    e->cl = weir_client_init(mem, n, &ccfg, token, sizeof token, now);
    CHECK(e->cl != NULL);
}

static void endpoints_close(endpoints *e)
{
    free(e->sv_raw);
    free(e->cl_raw);
}

static int send_text(weir_conn *c, const char *s)
{
    weir_msg m;
    memset(&m, 0, sizeof m);
    m.mode = WEIR_RELIABLE_ORDERED;
    return weir_send(c, &m, s, strlen(s));
}

static int got_text(weir_conn *c, const char *s)
{
    weir_event ev[16];
    size_t n = weir_poll(c, ev, 16), k;
    for (k = 0; k < n; k++)
        if (ev[k].type == WEIR_EV_MESSAGE && ev[k].length == strlen(s) &&
            memcmp(weir_recv_base(c) + ev[k].offset, s, ev[k].length) == 0)
            return 1;
    return 0;
}

/* Connect, exchange, close: the whole core over real sockets. srt / crt: the server's and
 * the client's transports (one UDP socket each, or one accepted and one connected stream). */
static void exchange(endpoints *e, weir_rt *srt, weir_rt *crt, const uint8_t *saddr, size_t slen, weir_pcap *pcap)
{
    uint64_t start = weir_rt_now_us(), now = start;
    uint32_t client = UINT32_MAX;
    weir_server_event sev[8];
    size_t n, k;
    int ok_in = 0, ok_out = 0, closed = 0;
    while (now < start + 5000000 && weir_client_state(e->cl) == WEIR_CLIENT_CONNECTING) {
        weir_rt_client_pump(e->cl, crt, saddr, slen, now);
        weir_rt_server_pump(e->sv, srt, now, weir_rt_wall_s());
        nap_ms(1);
        now = weir_rt_now_us();
    }
    CHECK_EQ(weir_client_state(e->cl), WEIR_CLIENT_CONNECTED);
    n = weir_server_poll(e->sv, sev, 8);
    for (k = 0; k < n; k++)
        if (sev[k].type == WEIR_SV_CONNECTED) client = sev[k].client;
    CHECK(client != UINT32_MAX);
    if (client == UINT32_MAX) return;
    CHECK_EQ(send_text(weir_client_conn(e->cl), "ping over sockets"), WEIR_OK);
    CHECK_EQ(send_text(weir_server_conn(e->sv, client), "pong over sockets"), WEIR_OK);
    while (now < start + 10000000 && !(ok_in && ok_out)) {
        weir_rt_client_pump(e->cl, crt, saddr, slen, now);
        weir_rt_server_pump(e->sv, srt, now, weir_rt_wall_s());
        ok_in |= got_text(weir_server_conn(e->sv, client), "ping over sockets");
        ok_out |= got_text(weir_client_conn(e->cl), "pong over sockets");
        nap_ms(1);
        now = weir_rt_now_us();
    }
    CHECK(ok_in && ok_out);
    if (pcap) {
        uint8_t ca[WEIR_ADDR_MAX];
        size_t cl = weir_rt_local_addr(crt, ca, sizeof ca);
        CHECK_EQ(weir_pcap_write(pcap, now, "fake", 4, ca, cl, saddr, slen), cl == slen ? 0 : -1);
    }
    weir_client_close(e->cl);
    while (now < start + 15000000 && !closed) {
        weir_rt_client_pump(e->cl, crt, saddr, slen, now);
        weir_rt_server_pump(e->sv, srt, now, weir_rt_wall_s());
        n = weir_server_poll(e->sv, sev, 8);
        for (k = 0; k < n; k++)
            if (sev[k].type == WEIR_SV_DISCONNECTED && sev[k].reason == WEIR_DC_CLOSED) closed = 1;
        nap_ms(1);
        now = weir_rt_now_us();
    }
    CHECK(closed);
    weir_server_release(e->sv, client);
}

static void test_udp_handshake(void)
{
    endpoints e;
    weir_rt *srt = udp_on("[::1]:0", 1), *crt = udp_on("[::1]:0", 1);
    uint8_t saddr[WEIR_ADDR_MAX];
    size_t slen;
    CHECK(srt && crt);
    slen = weir_rt_local_addr(srt, saddr, sizeof saddr);
    endpoints_open(&e, MTU, 0, weir_rt_now_us());
    exchange(&e, srt, crt, saddr, slen, NULL);
    endpoints_close(&e);
    weir_rt_close(srt);
    weir_rt_close(crt);
}

/* An mtu probe goes before all else that a client has to say, and the link may refuse it: the rest still goes in the
 * same pump. */
static void test_client_pump_goes_past_the_refused(void)
{
    static uint8_t buf[UINT16_MAX]; /* no UDP datagram is that long */
    endpoints e;
    weir_rt_udp_config cfg;
    weir_stats st;
    weir_rt *srt = udp_on("127.0.0.1:0", 0), *crt;
    uint8_t saddr[WEIR_ADDR_MAX];
    size_t slen = weir_rt_local_addr(srt, saddr, sizeof saddr);
    uint64_t now = weir_rt_now_us(), start = now;
    weir_rt_udp_config_default(&cfg);
    cfg.mtu = sizeof buf;
    crt = weir_rt_udp_open(&cfg);
    CHECK(srt && crt);
    endpoints_open(&e, MTU, sizeof buf, now);
    memset(&st, 0, sizeof st);
    while (now < start + 5000000 && st.mtu_probes == 0) {
        if (weir_client_state(e.cl) == WEIR_CLIENT_CONNECTED) {
            weir_set_rate_bounds(weir_client_conn(e.cl), 8000000000u, 0); /* the pacer lets more than the probe go */
            CHECK_EQ(send_text(weir_client_conn(e.cl), "behind the probe"), WEIR_OK);
        }
        weir_rt_server_pump(e.sv, srt, now, weir_rt_wall_s());
        nap_ms(1);
        now = weir_rt_now_us();
        weir_rt_client_pump(e.cl, crt, saddr, slen, now);
        if (weir_client_state(e.cl) == WEIR_CLIENT_CONNECTED) weir_stats_get(weir_client_conn(e.cl), &st);
    }
    CHECK_EQ(st.mtu_probes, 1);
    CHECK_EQ(weir_client_emit(e.cl, buf, sizeof buf, now), 0);
    endpoints_close(&e);
    weir_rt_close(srt);
    weir_rt_close(crt);
}

/* Both ends of a stream, connected. */
static void tcp_pair(weir_rt **srt, weir_rt **crt)
{
    uint8_t addr[WEIR_ADDR_MAX];
    size_t len = weir_rt_addr_parse("127.0.0.1:0", addr, sizeof addr);
    weir_rt_listener *l = weir_rt_tcp_listen(addr, len, MTU);
    int i;
    len = weir_rt_listener_addr(l, addr, sizeof addr);
    *crt = weir_rt_tcp_connect(addr, len, MTU);
    *srt = NULL;
    for (i = 0; i < 100 && !*srt; i++) {
        *srt = weir_rt_tcp_accept(l);
        if (!*srt) nap_ms(10);
    }
    for (i = 0; i < 100 && weir_rt_tcp_ready(*crt) == 0; i++) nap_ms(10);
    CHECK(*srt && *crt);
    weir_rt_listener_close(l);
}

/* A stream refuses an empty one and one above its mtu, and takes what comes behind them. */
static void test_tcp_batch_loses_only_the_refused(void)
{
    static const uint8_t bufs[4 * MTU] = {0}, addrs[4 * WEIR_ADDR_MAX] = {0};
    static const size_t lens[4] = {5, 0, MTU + 1, 7}, addr_lens[4] = {0};
    weir_rt *srt, *crt;
    uint8_t buf[MTU], from[WEIR_ADDR_MAX];
    size_t flen = 0, k;
    uint32_t ecn;
    int i, r;
    tcp_pair(&srt, &crt);
    CHECK_EQ(weir_rt_send_batch(crt, bufs, lens, addrs, addr_lens, WEIR_ECN_NONE, 4), 4);
    for (k = 0; k < 4; k += 3) {
        for (i = 0, r = 0; i < 100 && r == 0; i++) {
            r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
            if (r == 0) nap_ms(10);
        }
        CHECK_EQ(r, lens[k]);
    }
    weir_rt_close(srt);
    weir_rt_close(crt);
}

/* It takes as many datagrams as it is given room for, and its peer has them at once. */
typedef struct link_end {
    weir_rt t;
    struct link_end *peer;
    int room;
    uint8_t bufs[32][MTU];
    size_t lens[32];
    uint32_t head, count;
} link_end;

static int link_send(weir_rt *t, const void *data, size_t len, const uint8_t *addr, size_t addr_len, uint32_t ecn)
{
    link_end *e = (link_end *)t, *to = e->peer;
    uint32_t i = (to->head + to->count) % 32;
    (void)addr, (void)addr_len, (void)ecn;
    if (e->room == 0) return -1;
    CHECK(to->count < 32);
    e->room--;
    memcpy(to->bufs[i], data, len);
    to->lens[i] = len;
    to->count++;
    return 0;
}

static int link_recv(weir_rt *t, void *buf, size_t cap, uint8_t *addr, size_t *addr_len, uint32_t *ecn)
{
    link_end *e = (link_end *)t;
    uint32_t i = e->head;
    if (e->count == 0) return 0;
    CHECK(e->lens[i] <= cap);
    memcpy(buf, e->bufs[i], e->lens[i]);
    memset(addr, 1, WEIR_RT_ADDR_V4);
    *addr_len = WEIR_RT_ADDR_V4;
    *ecn = WEIR_ECN_NONE;
    e->head = (i + 1) % 32;
    e->count--;
    return (int)e->lens[i];
}

static void link_close(weir_rt *t) { (void)t; }

static link_end *link_open(void)
{
    static const weir_rt_ops ops = {link_send, link_recv, NULL, NULL, link_close};
    link_end *e = (link_end *)calloc(1, sizeof *e);
    CHECK(e != NULL);
    e->t.ops = &ops;
    e->t.mtu = MTU;
    e->room = INT_MAX;
    return e;
}

/* A client and a server connected over such a link; the server's side is client 0. Returns the time. */
static uint64_t connect_over(endpoints *e, link_end *s, link_end *c)
{
    uint64_t now = 1000000;
    int i;
    s->peer = c;
    c->peer = s;
    endpoints_open(e, MTU, 0, now);
    for (i = 0; i < 100 && weir_client_state(e->cl) != WEIR_CLIENT_CONNECTED; i++, now += 1000) {
        weir_rt_client_pump(e->cl, &c->t, NULL, 0, now);
        weir_rt_server_pump(e->sv, &s->t, now, weir_rt_wall_s());
    }
    CHECK_EQ(weir_client_state(e->cl), WEIR_CLIENT_CONNECTED);
    return now;
}

static void send_some(weir_conn *c, int count)
{
    static const uint8_t payload[1000] = {0};
    weir_msg m;
    memset(&m, 0, sizeof m);
    m.mode = WEIR_UNRELIABLE;
    weir_set_rate_bounds(c, 8000000000u, 0); /* the pacer lets all of them go at once */
    while (count-- > 0) CHECK_EQ(weir_send(c, &m, payload, sizeof payload), WEIR_OK);
}

/* What a pump finds no room for is not lost: it goes with a later one, whichever side sends. */
static void test_pumps_wait_for_room(void)
{
    int side, i, got;
    for (side = 0; side < 2; side++) {
        endpoints e;
        link_end *s = link_open(), *c = link_open();
        uint64_t now = connect_over(&e, s, c);
        weir_conn *from = side ? weir_client_conn(e.cl) : weir_server_conn(e.sv, 0);
        weir_conn *to = side ? weir_server_conn(e.sv, 0) : weir_client_conn(e.cl);
        weir_event ev[32];
        weir_stats st;
        size_t n;
        send_some(from, 20);
        (side ? c : s)->room = 5;
        for (i = 0; i < 3; i++) {
            if (side) weir_rt_client_pump(e.cl, &c->t, NULL, 0, now);
            else weir_rt_server_pump(e.sv, &s->t, now, weir_rt_wall_s());
        }
        /* a loop that waits for the next timeout sleeps until then */
        CHECK_EQ(weir_rt_wait_ms(side ? weir_client_next_timeout(e.cl) : weir_server_next_timeout(e.sv), now), 1);
        (side ? c : s)->room = INT_MAX;
        for (i = 0; i < 2; i++) {
            weir_rt_client_pump(e.cl, &c->t, NULL, 0, now);
            weir_rt_server_pump(e.sv, &s->t, now, weir_rt_wall_s());
        }
        n = weir_poll(to, ev, 32);
        for (got = 0; n > 0; n--) got += ev[n - 1].type == WEIR_EV_MESSAGE;
        CHECK_EQ(got, 20);
        weir_stats_get(from, &st);
        CHECK_EQ(st.packets_lost, 0);
        endpoints_close(&e);
        weir_rt_close(&s->t);
        weir_rt_close(&c->t);
    }
}

/* If the room never comes, the peer is found to be gone all the same. */
static void test_pumps_time_out_without_room(void)
{
    endpoints e;
    link_end *s = link_open(), *c = link_open();
    uint64_t now = connect_over(&e, s, c);
    weir_server_event ev[8];
    size_t n;
    int i, gone = 0;
    s->room = c->room = 0;
    send_some(weir_server_conn(e.sv, 0), 1);
    send_some(weir_client_conn(e.cl), 1);
    for (i = 0; i < 40; i++, now += 1000000) {
        weir_rt_server_pump(e.sv, &s->t, now, weir_rt_wall_s());
        weir_rt_client_pump(e.cl, &c->t, NULL, 0, now);
    }
    n = weir_server_poll(e.sv, ev, 8);
    for (; n > 0; n--) gone += ev[n - 1].type == WEIR_SV_DISCONNECTED && ev[n - 1].reason == WEIR_DC_TIMEOUT;
    CHECK_EQ(gone, 1);
    CHECK_EQ(weir_client_state(e.cl), WEIR_CLIENT_CLOSED);
    endpoints_close(&e);
    weir_rt_close(&s->t);
    weir_rt_close(&c->t);
}

/* The same core over a lossless stream: nothing in proto had to change for it. */
static void test_tcp(void)
{
    endpoints e;
    uint8_t laddr[WEIR_ADDR_MAX], saddr[WEIR_ADDR_MAX], buf[MTU], from[WEIR_ADDR_MAX];
    size_t llen, slen, flen = 0;
    weir_rt_listener *l;
    weir_rt *crt, *srt = NULL;
    uint32_t ecn;
    int i, r;
    llen = weir_rt_addr_parse("127.0.0.1:0", laddr, sizeof laddr);
    l = weir_rt_tcp_listen(laddr, llen, MTU);
    CHECK(l != NULL);
    slen = weir_rt_listener_addr(l, saddr, sizeof saddr);
    CHECK_EQ(slen, WEIR_RT_ADDR_V4);
    CHECK(weir_rt_tcp_accept(l) == NULL);
    crt = weir_rt_tcp_connect(saddr, slen, MTU);
    CHECK(crt != NULL);
    for (i = 0; i < 100 && !srt; i++) {
        srt = weir_rt_tcp_accept(l);
        if (!srt) nap_ms(10);
    }
    CHECK(srt != NULL);
    for (i = 0; i < 100 && weir_rt_tcp_ready(crt) == 0; i++) nap_ms(10);
    CHECK_EQ(weir_rt_tcp_ready(crt), 1);
    CHECK_EQ(weir_rt_error(crt), 0);
    /* framing: three datagrams of odd sizes come out whole and in order */
    CHECK_EQ(weir_rt_send(crt, "one", 3, saddr, slen, WEIR_ECN_NONE), 0);
    CHECK_EQ(weir_rt_send(crt, "", 0, saddr, slen, WEIR_ECN_NONE), -1); /* an empty frame would look like idle */
    memset(buf, 7, MTU);
    CHECK_EQ(weir_rt_send(crt, buf, MTU, saddr, slen, WEIR_ECN_NONE), 0);
    CHECK_EQ(weir_rt_send(crt, buf, MTU + 1, saddr, slen, WEIR_ECN_NONE), -1); /* above the mtu */
    for (i = 0, r = 0; i < 100 && r == 0; i++) {
        r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, 3);
    CHECK_EQ(memcmp(buf, "one", 3), 0);
    CHECK_EQ(flen, WEIR_RT_ADDR_V4);
    for (i = 0, r = 0; i < 100 && r == 0; i++) {
        r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, MTU);
    CHECK_EQ(buf[MTU - 1], 7);
    endpoints_open(&e, MTU, 0, weir_rt_now_us());
    exchange(&e, srt, crt, saddr, slen, NULL);
    endpoints_close(&e);
    weir_rt_close(crt);
    for (i = 0, r = 0; i < 100 && r >= 0; i++) { /* the peer went away: the stream says so after its last datagrams */
        r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, (uint64_t)-1);
    weir_rt_close(srt);
    weir_rt_listener_close(l);
}

/* A WebSocket stream carries the same datagrams: upgrade, masked client frames, pings. */
static void test_ws(void)
{
    endpoints e;
    uint8_t laddr[WEIR_ADDR_MAX], saddr[WEIR_ADDR_MAX], buf[MTU], from[WEIR_ADDR_MAX];
    size_t llen, slen, flen = 0;
    weir_rt_listener *l;
    weir_rt *crt, *srt = NULL;
    uint32_t ecn;
    int i, r, cr = 0, sr = 0;
    llen = weir_rt_addr_parse("127.0.0.1:0", laddr, sizeof laddr);
    l = weir_rt_tcp_listen(laddr, llen, MTU);
    CHECK(l != NULL);
    slen = weir_rt_listener_addr(l, saddr, sizeof saddr);
    crt = weir_rt_ws_connect(saddr, slen, "localhost", "/weir", MTU);
    CHECK(crt != NULL);
    for (i = 0; i < 200 && !(cr == 1 && sr == 1); i++) {
        if (!srt) srt = weir_rt_ws_accept(l);
        cr = weir_rt_ws_ready(crt);
        if (srt) sr = weir_rt_ws_ready(srt);
        if (cr == 0 || sr != 1) nap_ms(5);
    }
    CHECK_EQ(cr, 1);
    CHECK_EQ(sr, 1);
    CHECK_EQ(weir_rt_send(crt, "masked", 6, saddr, slen, WEIR_ECN_NONE), 0);
    for (i = 0, r = 0; i < 100 && r == 0; i++) {
        r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, 6);
    CHECK_EQ(memcmp(buf, "masked", 6), 0);
    CHECK_EQ(weir_rt_send(srt, "plain", 5, from, flen, WEIR_ECN_NONE), 0);
    for (i = 0, r = 0; i < 100 && r == 0; i++) {
        r = weir_rt_recv(crt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, 5);
    CHECK_EQ(memcmp(buf, "plain", 5), 0);
    endpoints_open(&e, MTU, 0, weir_rt_now_us());
    exchange(&e, srt, crt, saddr, slen, NULL);
    endpoints_close(&e);
    weir_rt_close(crt);
    for (i = 0, r = 0; i < 100 && r >= 0; i++) { /* the close frame ends the stream, after the last datagrams */
        r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, (uint64_t)-1);
    weir_rt_close(srt);
    weir_rt_listener_close(l);
}

/* WebTransport over loopback: a self-signed certificate the client pins, a wrong pin
 * refused, datagrams both ways up to the session's mtu, then the whole core through it.
 * Skipped where the QUIC, HTTP/3 and TLS libraries are not built in. */
static void test_wt(void)
{
    endpoints e;
    uint8_t laddr[WEIR_ADDR_MAX], saddr[WEIR_ADDR_MAX], buf[MTU], big[MTU], from[WEIR_ADDR_MAX], hash[32];
    static char cert[4096], key[4096];
    size_t llen, slen, flen = 0;
    weir_rt_wt_listener *l;
    weir_rt *crt, *srt = NULL;
    uint32_t ecn, mtu;
    int i, r, cr = 0;
    if (weir_rt_wt_selfsigned("localhost", cert, sizeof cert, key, sizeof key, hash) != 0) {
        printf("test_rt: WebTransport not built in, skipped\n");
        return;
    }
    llen = weir_rt_addr_parse("127.0.0.1:0", laddr, sizeof laddr);
    {
        /* what does not fit together is refused here, not when the first client comes: a key of another
         * kind (RFC 8410 10.3), and a certificate that breaks off after the first */
        static const char ed25519[] = "-----BEGIN PRIVATE KEY-----\n"
                                      "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n"
                                      "-----END PRIVATE KEY-----\n";
        static char broken[8192];
        snprintf(broken, sizeof broken, "%s%.*s", cert, (int)strlen(cert) / 2, cert);
        CHECK(weir_rt_wt_listen(laddr, llen, cert, ed25519, 0) == NULL);
        CHECK(weir_rt_wt_listen(laddr, llen, broken, key, 0) == NULL);
    }
    l = weir_rt_wt_listen(laddr, llen, cert, key, 0);
    CHECK(l != NULL);
    slen = weir_rt_wt_listener_addr(l, saddr, sizeof saddr);
    {
        uint8_t wrong[32] = {0};
        weir_rt *bad = weir_rt_wt_connect(saddr, slen, "localhost", "/weir", wrong, 0);
        CHECK(bad != NULL);
        for (i = 0, r = 0; i < 400 && r == 0; i++) {
            r = weir_rt_wt_ready(bad);
            CHECK(weir_rt_wt_accept(l) == NULL);
            if (r == 0) nap_ms(5);
        }
        CHECK_EQ(r, (uint64_t)-1);
        weir_rt_close(bad);
    }
    crt = weir_rt_wt_connect(saddr, slen, "localhost", "/weir", hash, 0);
    CHECK(crt != NULL);
    for (i = 0; i < 400 && !(cr == 1 && srt); i++) {
        if (!srt) srt = weir_rt_wt_accept(l);
        cr = weir_rt_wt_ready(crt);
        if (cr == 0 || !srt) nap_ms(5);
    }
    CHECK_EQ(cr, 1);
    CHECK(srt != NULL);
    mtu = weir_rt_mtu(crt);
    CHECK_EQ(mtu, 1100);
    CHECK_EQ(weir_rt_mtu(srt), 1100);
    CHECK_EQ(weir_rt_send(crt, "quic", 4, saddr, slen, WEIR_ECN_NONE), 0);
    memset(big, 0x5a, mtu);
    CHECK_EQ(weir_rt_send(crt, big, mtu, saddr, slen, WEIR_ECN_NONE), 0);
    for (i = 0, r = 0; i < 100 && r == 0; i++) {
        r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, 4);
    CHECK_EQ(memcmp(buf, "quic", 4), 0);
    for (i = 0, r = 0; i < 100 && r == 0; i++) {
        r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, mtu);
    CHECK_EQ(memcmp(buf, big, mtu), 0);
    CHECK_EQ(weir_rt_send(srt, "h3", 2, from, flen, WEIR_ECN_NONE), 0);
    for (i = 0, r = 0; i < 100 && r == 0; i++) {
        r = weir_rt_recv(crt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, 2);
    CHECK_EQ(memcmp(buf, "h3", 2), 0);
    endpoints_open(&e, mtu, 0, weir_rt_now_us());
    exchange(&e, srt, crt, saddr, slen, NULL);
    endpoints_close(&e);
    weir_rt_close(crt);
    for (i = 0, r = 0; i < 100 && r >= 0; i++) { /* the connection close ends the session, after what came before it */
        r = weir_rt_recv(srt, buf, sizeof buf, from, &flen, &ecn);
        if (r == 0) nap_ms(10);
    }
    CHECK_EQ(r, (uint64_t)-1);
    weir_rt_close(srt);
    weir_rt_wt_listener_close(l);
}

#ifdef __linux__
/* io_uring on a (Linux) carries both ways what b sees with the plain calls, for longer than it has slots, and goes past
 * a datagram that does not fit. Its fd says when to look, and after it the socket is a plain one again. */
static void test_uring(void)
{
    static uint8_t bufs[16][MTU], big[2 * MTU];
    weir_rt *a = udp_on("127.0.0.1:0", 1), *b = udp_on("127.0.0.1:0", 1), *wide;
    weir_rt_uring *u = weir_rt_uring_open(a, 8);
    struct pollfd p;
    weir_rt_udp_config cfg;
    uint8_t aa[WEIR_ADDR_MAX], ba[WEIR_ADDR_MAX], buf[MTU], from[WEIR_ADDR_MAX], addrs[16][WEIR_ADDR_MAX];
    size_t alen = weir_rt_local_addr(a, aa, sizeof aa), blen = weir_rt_local_addr(b, ba, sizeof ba), flen = 0;
    size_t lens[16], addr_lens[16], round, done, k, n;
    uint32_t ecns[16], ecn;
    int i, r;
    if (!u) {
        printf("test_rt: io_uring not here, skipped\n");
        weir_rt_close(a);
        weir_rt_close(b);
        return;
    }
    addr_lens[1] = weir_rt_addr_parse("[::1]:9", addrs[1], sizeof addrs[1]); /* not from this socket */
    memcpy(addrs[0], ba, blen);
    memcpy(addrs[2], ba, blen);
    addr_lens[0] = addr_lens[2] = blen;
    for (k = 0; k < 3; k++) lens[k] = 5 + k;
    CHECK_EQ(weir_rt_uring_send_batch(u, bufs[0], lens, addrs[0], addr_lens, 3), 3);
    for (k = 5; k <= 7; k += 2) {
        for (i = 0, r = 0; i < 100 && r == 0; i++) {
            r = weir_rt_recv(b, buf, sizeof buf, from, &flen, &ecn);
            if (r == 0) nap_ms(10);
        }
        CHECK_EQ(r, k);
    }
    for (round = 0; round < 10; round++) {
        for (k = 0; k < 4; k++) {
            lens[k] = 200 + k;
            memset(bufs[k], (int)(4 * round + k), lens[k]);
            memcpy(addrs[k], ba, blen);
            addr_lens[k] = blen;
        }
        for (i = 0, done = 0; i < 100 && done < 4; i++) {
            n = weir_rt_uring_send_batch(u, bufs[done], lens + done, addrs[done], addr_lens + done, 4 - done);
            done += n;
            if (n == 0) nap_ms(10);
        }
        CHECK_EQ(done, 4);
        for (i = 0, k = 0; i < 100 && k < 4; i++) {
            r = weir_rt_recv(b, buf, sizeof buf, from, &flen, &ecn);
            if (r <= 0) {
                nap_ms(10);
                continue;
            }
            CHECK_EQ(r, 200 + k);
            CHECK_EQ(buf[r - 1], 4 * round + k);
            CHECK(flen == alen && memcmp(from, aa, alen) == 0);
            k++;
        }
        CHECK_EQ(k, 4);
        for (k = 0; k < 4; k++) {
            memset(buf, (int)(100 + 4 * round + k), 300 + k);
            CHECK_EQ(weir_rt_send(b, buf, 300 + k, aa, alen, WEIR_ECN_ECT0), 0);
        }
        for (i = 0, done = 0; i < 100 && done < 4; i++) {
            n = weir_rt_uring_recv_batch(u, bufs[0], lens, addrs[0], addr_lens, ecns, 16);
            for (k = 0; k < n; k++, done++) {
                CHECK_EQ(lens[k], 300 + done);
                CHECK_EQ(bufs[k][lens[k] - 1], 100 + 4 * round + done);
                CHECK(addr_lens[k] == blen && memcmp(addrs[k], ba, blen) == 0);
                CHECK_EQ(ecns[k], WEIR_ECN_ECT0);
            }
            if (n == 0) nap_ms(10);
        }
        CHECK_EQ(done, 4);
    }
    weir_rt_udp_config_default(&cfg);
    cfg.mtu = sizeof big;
    wide = weir_rt_udp_open(&cfg);
    CHECK_EQ(weir_rt_send(wide, big, sizeof big, aa, alen, WEIR_ECN_NONE), 0);
    CHECK_EQ(weir_rt_send(wide, "next", 4, aa, alen, WEIR_ECN_NONE), 0);
    for (i = 0, n = 0; i < 100 && (n == 0 || lens[n - 1] != 4); i++) {
        n = weir_rt_uring_recv_batch(u, bufs[0], lens, addrs[0], addr_lens, ecns, 16);
        if (n == 0) nap_ms(10);
    }
    CHECK(n > 0 && lens[n - 1] == 4);
    weir_rt_close(wide);
    p.fd = weir_rt_uring_fd(u);
    p.events = POLLIN;
    CHECK_EQ(poll(&p, 1, 0), 0);
    CHECK_EQ(weir_rt_send(b, "look", 4, aa, alen, WEIR_ECN_NONE), 0);
    CHECK_EQ(poll(&p, 1, 1000), 1);
    weir_rt_uring_close(u);
    for (i = 0; i < 8; i++) CHECK_EQ(weir_rt_send(b, buf, (size_t)(20 + i), aa, alen, WEIR_ECN_NONE), 0);
    for (i = 0; i < 8; i++) CHECK_EQ(weir_rt_recv(a, buf, sizeof buf, from, &flen, &ecn), 20 + i);
    weir_rt_close(a);
    weir_rt_close(b);
}
#endif

/* A capture of one side's incoming datagrams replays into a fresh connection with the
 * recorded keys: the same messages come out. */
static void test_pcap_replay(void)
{
    const char *path = "test_rt_replay.pcapng";
    weir_config ca, cb;
    weir_conn *a, *b, *b2;
    void *ra, *rb, *rb2;
    size_t sa, sb;
    uint8_t buf[MTU], aaddr[WEIR_ADDR_MAX], baddr[WEIR_ADDR_MAX];
    size_t alen = weir_rt_addr_parse("10.1.1.1:4000", aaddr, sizeof aaddr);
    size_t blen = weir_rt_addr_parse("10.1.1.2:4000", baddr, sizeof baddr);
    weir_pcap *p = weir_pcap_open(path, "replay test");
    weir_pcap_reader *rd;
    uint64_t now = 1000000;
    int tick, delivered = 0;
    weir_event ev[16];
    size_t n, k, fed, accepted;
    CHECK(p != NULL);
    weir_config_default(&ca);
    weir_config_default(&cb);
    ca.mtu = cb.mtu = MTU;
    ca.local_cid_len = cb.remote_cid_len = 4;
    ca.remote_cid_len = cb.local_cid_len = 4;
    memset(ca.local_cid, 0xa, 4);
    memset(cb.remote_cid, 0xa, 4);
    memset(ca.remote_cid, 0xb, 4);
    memset(cb.local_cid, 0xb, 4);
    memset(ca.send_key, 1, 32);
    memset(cb.recv_key, 1, 32);
    memset(ca.recv_key, 2, 32);
    memset(cb.send_key, 2, 32);
    sa = weir_conn_size(&ca);
    sb = weir_conn_size(&cb);
    a = weir_conn_init(alloc16(sa, &ra), sa, &ca, now);
    b = weir_conn_init(alloc16(sb, &rb), sb, &cb, now);
    CHECK(a && b);
    CHECK_EQ(weir_pcap_keys(p, cb.send_key, cb.recv_key), 0); /* B's view: what it sends, what it opens */
    for (tick = 0; tick < 50; tick++) {
        now += 10000;
        if (tick < 10) {
            weir_msg m;
            memset(&m, 0, sizeof m);
            m.mode = WEIR_RELIABLE_ORDERED;
            m.tag = (uint64_t)tick;
            memset(buf, tick, 100 + (size_t)tick);
            CHECK_EQ(weir_send(a, &m, buf, 100 + (size_t)tick), WEIR_OK);
        }
        while ((n = weir_emit(a, buf, sizeof buf, now)) > 0) {
            CHECK_EQ(weir_pcap_write(p, now, buf, n, aaddr, alen, baddr, blen), 0);
            CHECK_EQ(weir_recv(b, buf, n, now), WEIR_OK);
        }
        while ((n = weir_emit(b, buf, sizeof buf, now)) > 0) {
            CHECK_EQ(weir_pcap_write(p, now, buf, n, baddr, blen, aaddr, alen), 0);
            CHECK_EQ(weir_recv(a, buf, n, now), WEIR_OK);
        }
        n = weir_poll(b, ev, 16);
        for (k = 0; k < n; k++) delivered += ev[k].type == WEIR_EV_MESSAGE;
        weir_poll(a, ev, 16);
    }
    CHECK_EQ(delivered, 10);
    weir_pcap_close(p);
    rd = weir_pcap_open_read(path);
    CHECK(rd != NULL);
    b2 = weir_conn_init(alloc16(sb, &rb2), sb, &cb, 1000000);
    CHECK(b2 != NULL);
    fed = weir_pcap_replay(rd, b2, baddr, blen, &accepted);
    CHECK_EQ(fed, 10); /* one datagram per message; B only ever answered with acks */
    CHECK_EQ(accepted, fed);
    {
        uint8_t k1[32], k2[32];
        CHECK_EQ(weir_pcap_reader_keys(rd, k1, k2), 1);
        CHECK_EQ(memcmp(k1, cb.send_key, 32), 0);
        CHECK_EQ(memcmp(k2, cb.recv_key, 32), 0);
    }
    weir_pcap_close_read(rd);
    delivered = 0;
    n = weir_poll(b2, ev, 16);
    for (k = 0; k < n; k++) {
        if (ev[k].type != WEIR_EV_MESSAGE) continue;
        CHECK_EQ(ev[k].length, 100 + delivered);
        CHECK_EQ(weir_recv_base(b2)[ev[k].offset], (uint8_t)delivered);
        delivered++;
    }
    CHECK_EQ(delivered, 10);
    remove(path);
    free(ra);
    free(rb);
    free(rb2);
}

/* A recorded session replays identically; a tampered recording is caught at its record. */
static void test_record_replay(void)
{
    const char *path = "test_rt_session.rec";
    weir_config ca, cb;
    weir_conn *a, *b;
    void *ra, *rb, *rm;
    size_t sa, sb, need;
    uint8_t buf[MTU];
    uint64_t now = 1000000, at;
    weir_rec *rec;
    weir_event ev[16];
    weir_msg m;
    int tick;
    size_t n;
    weir_config_default(&ca);
    weir_config_default(&cb);
    ca.mtu = cb.mtu = MTU;
    ca.local_cid_len = cb.remote_cid_len = 4;
    ca.remote_cid_len = cb.local_cid_len = 4;
    memset(ca.local_cid, 1, 4);
    memset(cb.remote_cid, 1, 4);
    memset(ca.remote_cid, 2, 4);
    memset(cb.local_cid, 2, 4);
    memset(ca.send_key, 3, 32);
    memset(cb.recv_key, 3, 32);
    memset(ca.recv_key, 4, 32);
    memset(cb.send_key, 4, 32);
    sa = weir_conn_size(&ca);
    sb = weir_conn_size(&cb);
    a = weir_conn_init(alloc16(sa, &ra), sa, &ca, now);
    b = weir_conn_init(alloc16(sb, &rb), sb, &cb, now);
    rec = weir_rec_open(path, &ca, now);
    CHECK(a && b && rec);
    memset(&m, 0, sizeof m);
    for (tick = 0; tick < 40; tick++) {
        now += 10000;
        if (tick < 8) {
            m.mode = tick & 1 ? WEIR_RELIABLE_ORDERED : WEIR_UNRELIABLE;
            m.tag = (uint64_t)tick;
            memset(buf, tick, 200);
            CHECK_EQ(weir_rec_send(rec, a, &m, buf, 200), WEIR_OK);
        }
        if (tick == 20) weir_rec_set_rate_bounds(rec, a, 0, 8000000);
        if (tick == 21) CHECK_EQ(weir_rec_probe(rec, a, 300), WEIR_OK);
        while ((n = weir_rec_emit(rec, a, buf, sizeof buf, now)) > 0) CHECK_EQ(weir_recv(b, buf, n, now), WEIR_OK);
        while ((n = weir_emit(b, buf, sizeof buf, now)) > 0) CHECK_EQ(weir_rec_recv(rec, a, buf, n, now), WEIR_OK);
        weir_rec_poll(rec, a, ev, 16);
        weir_poll(b, ev, 16);
    }
    weir_rec_conn_close(rec, a);
    while ((n = weir_rec_emit(rec, a, buf, sizeof buf, now)) > 0) {
    }
    weir_rec_poll(rec, a, ev, 16);
    weir_rec_close(rec);
    need = weir_replay_size(path);
    CHECK_EQ(need, sa);
    CHECK_EQ(weir_replay(path, alloc16(need, &rm), need, &at), 0);
    free(rm);
    /* flip a payload byte of one emitted datagram: the replay diverges there */
    {
        FILE *f = fopen(path, "r+b");
        long size;
        CHECK(f != NULL);
        if (f) {
            fseek(f, 0, SEEK_END);
            size = ftell(f);
            fseek(f, size / 2, SEEK_SET);
            fputc(0x5a, f);
            fclose(f);
        }
        CHECK(weir_replay(path, alloc16(need, &rm), need, &at) != 0);
        free(rm);
    }
    CHECK_EQ(weir_replay("no_such_file.rec", NULL, 0, &at), (uint64_t)-1);
    remove(path);
    free(ra);
    free(rb);
}

/* Registered I/O: only on Windows 8+ with the extension; elsewhere the open says no. */
static void test_rio(void)
{
    weir_rt *a = udp_on("127.0.0.1:0", 0);
    weir_rt_rio *r = weir_rt_rio_open(a, 32);
    if (r) {
        static uint8_t bufs[16][MTU];
        size_t lens[16], addr_lens[16], got = 0, k;
        uint8_t addrs[16][WEIR_ADDR_MAX], aa[WEIR_ADDR_MAX];
        uint32_t ecns[16];
        size_t alen = weir_rt_local_addr(a, aa, sizeof aa);
        int i;
        for (k = 0; k < 4; k++) {
            memset(bufs[k], (int)(0x30 + k), 100);
            lens[k] = 100;
            memcpy(addrs[k], aa, alen);
            addr_lens[k] = alen;
        }
        CHECK_EQ(weir_rt_rio_send_batch(r, &bufs[0][0], lens, &addrs[0][0], addr_lens, 4), 4);
        for (i = 0; i < 100 && got < 4; i++) {
            size_t n = weir_rt_rio_recv_batch(r, &bufs[0][0], lens, &addrs[0][0], addr_lens, ecns, 16);
            got += n;
            if (n == 0) nap_ms(10);
        }
        CHECK_EQ(got, 4);
        weir_rt_rio_close(r);
    }
    weir_rt_close(a);
}

static void test_pcap(void)
{
    const char *path = "test_rt.pcapng";
    weir_pcap *p = weir_pcap_open(path, "weir test");
    uint8_t a[WEIR_ADDR_MAX], b[WEIR_ADDR_MAX], k1[32] = {1}, k2[32] = {2};
    size_t al = weir_rt_addr_parse("10.0.0.1:1234", a, sizeof a), bl = weir_rt_addr_parse("10.0.0.2:5678", b, sizeof b);
    uint8_t a6[WEIR_ADDR_MAX], b6[WEIR_ADDR_MAX];
    size_t al6 = weir_rt_addr_parse("[fe80::1]:1", a6, sizeof a6), bl6 = weir_rt_addr_parse("[fe80::2]:2", b6, sizeof b6);
    FILE *f;
    uint8_t head[12];
    long size;
    CHECK(p != NULL);
    CHECK_EQ(weir_pcap_keys(p, k1, k2), 0);
    CHECK_EQ(weir_pcap_write(p, 1000, "hello", 5, a, al, b, bl), 0);
    CHECK_EQ(weir_pcap_write(p, 2000, "world!", 6, b, bl, a, al), 0);
    CHECK_EQ(weir_pcap_write(p, 3000, "six", 3, a6, al6, b6, bl6), 0);
    CHECK_EQ(weir_pcap_write(p, 4000, "mixed", 5, a, al, b6, bl6), (uint64_t)-1);
    weir_pcap_close(p);
    f = fopen(path, "rb");
    CHECK(f != NULL);
    if (f) {
        CHECK_EQ(fread(head, 1, 12, f), 12);
        CHECK_EQ(head[0], 0x0a);
        CHECK_EQ(head[1], 0x0d);
        CHECK_EQ(head[8], 0x4d); /* little-endian byte order magic */
        fseek(f, 0, SEEK_END);
        size = ftell(f);
        /* shb 28 + comment option 16 + end 4, idb 20, keys 76,
         * epb 32 + 4-aligned (20+8+5 -> 36), (20+8+6 -> 36), (40+8+3 -> 52) */
        CHECK_EQ(size, 48 + 20 + 76 + (32 + 36) + (32 + 36) + (32 + 52));
        fclose(f);
    }
    remove(path);
}

int main(void)
{
    test_addr();
    test_udp();
    test_udp_survives_a_long_datagram();
    test_udp_empty_datagram_hides_nothing();
    test_udp_survives_a_peer_that_left();
    test_udp_never_fragments();
    test_udp_batch_loses_only_the_refused();
    test_udp_handshake();
    test_client_pump_goes_past_the_refused();
    test_tcp_batch_loses_only_the_refused();
    test_pumps_wait_for_room();
    test_pumps_time_out_without_room();
    test_tcp();
    test_ws();
    test_wt();
#ifdef __linux__
    test_uring();
#endif
    test_pcap_replay();
    test_record_replay();
    test_rio();
    test_pcap();
    return check_done("test_rt");
}
