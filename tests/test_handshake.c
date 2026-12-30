/* Handshake, tokens, keys, coming back, changes of address and close between weir_client and weir_server
 * over a direct link whose datagrams can be dropped one at a time. */
#include <stdlib.h>
#include <string.h>

#include "../proto/weir_internal.h"
#include "check.h"

#define MTU 1200
#define VERSION 7

static void *alloc16(size_t size, void **raw)
{
    uint8_t *p = (uint8_t *)malloc(size + 16);
    *raw = p;
    return p ? (void *)(((uintptr_t)p + 15u) & ~(uintptr_t)15u) : NULL;
}

static const uint8_t server_key[32] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8, 7, 6, 5, 4,
                                       3, 2, 1, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8};
static uint8_t server_random[32] = {42};
static uint8_t client_random[32]; /* another number in both halves for each client */

typedef struct world {
    weir_server *sv;
    void *sv_raw;
    weir_client *cl[3];
    void *cl_raw[3];
    uint8_t addr[3][4];
    uint64_t now;
    uint64_t wall_s;
    /* link control */
    uint32_t drop_type;     /* first byte of the next datagram to drop, 0 for none */
    uint32_t drop_left;     /* how many of them to drop */
    uint64_t bytes_c2s[3];  /* before the client is connected */
    uint64_t bytes_s2c[3];
    uint32_t hs_s2c[3];     /* answers to datagrams, server -> client */
    uint8_t heard[8][4];    /* where a client has got one of those */
    int heard_n;
    uint8_t response[MTU];  /* the last RESPONSE on the wire */
    size_t response_len;
} world;

static void issue_token(uint8_t *tok, uint64_t client_id, uint64_t expire_s, uint32_t version, uint8_t salt)
{
    uint8_t user[WEIR_USER_DATA], random[88];
    size_t i;
    for (i = 0; i < sizeof user; i++) user[i] = (uint8_t)(client_id + i);
    for (i = 0; i < sizeof random; i++) random[i] = (uint8_t)(i * 7 + salt + client_id);
    CHECK_EQ(weir_token_write(tok, WEIR_TOKEN_SIZE, server_key, version, expire_s, client_id, user, random),
             WEIR_TOKEN_SIZE);
}

static void client_close_mem(world *w, int i)
{
    free(w->cl_raw[i]);
    w->cl[i] = NULL;
}

static void client_open_holding(world *w, int i, const uint8_t *tok, uint32_t version, uint32_t recv_bytes)
{
    weir_client_config cfg;
    size_t n;
    void *mem;
    if (w->cl[i]) client_close_mem(w, i);
    weir_client_config_default(&cfg);
    cfg.conn.mtu = MTU;
    cfg.conn.peer_timeout_us = 3000000;
    cfg.conn.keepalive_us = 200000;
    cfg.conn.recv_bytes = recv_bytes;
    cfg.conn.lane_count = 2;
    cfg.version = version;
    n = weir_client_size(&cfg);
    CHECK(n > 0);
    mem = alloc16(n, &w->cl_raw[i]);
    weir_st32(client_random, weir_ld32(client_random) + 1);
    weir_st32(client_random + 28, weir_ld32(client_random));
    w->cl[i] = weir_client_init(mem, n, &cfg, tok, WEIR_TOKEN_SIZE, client_random, w->now);
    CHECK(w->cl[i] != NULL);
    memset(w->addr[i], (uint8_t)(0x10 + i), 4);
    w->bytes_c2s[i] = w->bytes_s2c[i] = 0;
    w->hs_s2c[i] = 0;
}

static void client_open(world *w, int i, const uint8_t *tok, uint32_t version)
{
    client_open_holding(w, i, tok, version, 256u * 1024u);
}

/* Client i is through with its last connection or try. The server does not hear of it. */
static void client_ends(world *w, int i)
{
    uint8_t buf[MTU];
    weir_event ev[16];
    weir_client_close(w->cl[i]);
    while (weir_client_emit(w->cl[i], buf, sizeof buf, w->now) > 0) {}
    while (weir_poll(weir_client_conn(w->cl[i]), ev, 16) > 0) {}
}

/* The same client connects again, from where it is. */
static void client_back(world *w, int i)
{
    client_ends(w, i);
    weir_st32(client_random, weir_ld32(client_random) + 1);
    CHECK_EQ(weir_client_reconnect(w->cl[i], client_random, w->now), WEIR_OK);
    CHECK_EQ(weir_client_next_timeout(w->cl[i]), w->now);
    w->bytes_c2s[i] = w->bytes_s2c[i] = 0;
    w->hs_s2c[i] = 0;
}

static void world_open_with(world *w, uint32_t max_clients, uint32_t recv_bytes, uint32_t pto_backoff_max)
{
    weir_server_config cfg;
    size_t n;
    void *mem;
    memset(w, 0, sizeof *w);
    w->now = 1000000;
    w->wall_s = 1700000000;
    weir_server_config_default(&cfg);
    cfg.conn.mtu = MTU;
    cfg.conn.peer_timeout_us = 3000000;
    cfg.version = VERSION;
    cfg.conn.recv_bytes = recv_bytes;
    cfg.conn.pto_backoff_max = pto_backoff_max;
    cfg.conn.lane_count = 2;
    cfg.max_clients = max_clients;
    cfg.requests_per_second = 100;
    memcpy(cfg.server_key, server_key, 32);
    n = weir_server_size(&cfg);
    CHECK(n > 0);
    mem = alloc16(n, &w->sv_raw);
    w->sv = weir_server_init(mem, n, &cfg, server_random, w->now);
    CHECK(w->sv != NULL);
}

static void world_open_holding(world *w, uint32_t max_clients, uint32_t recv_bytes)
{
    world_open_with(w, max_clients, recv_bytes, 1);
}

static void world_open(world *w, uint32_t max_clients) { world_open_holding(w, max_clients, 256u * 1024u); }

static void world_close(world *w)
{
    int i;
    for (i = 0; i < 3; i++)
        if (w->cl[i]) client_close_mem(w, i);
    free(w->sv_raw);
}

static bool dropped(world *w, const uint8_t *d)
{
    if (w->drop_left && d[0] == w->drop_type) {
        w->drop_left--;
        return true;
    }
    return false;
}

static int heard_at(const world *w, const uint8_t *addr)
{
    int k;
    for (k = 0; k < w->heard_n; k++)
        if (memcmp(w->heard[k], addr, 4) == 0) return 1;
    return 0;
}

/* Hands client i, where it is now, the server's answer to a datagram of its own. */
static int answer_arrives(world *w, int i, const uint8_t *answer, size_t len)
{
    if (!heard_at(w, w->addr[i])) {
        CHECK(w->heard_n < 8);
        memcpy(w->heard[w->heard_n++ & 7], w->addr[i], 4);
    }
    return weir_client_recv(w->cl[i], answer, len, w->now);
}

/* One pass: every client's datagrams to the server (with replies back), then the server's. Those go to no address where
 * no client has got an answer yet. */
static void pump(world *w)
{
    uint8_t buf[MTU], reply[MTU], addr[WEIR_ADDR_MAX];
    size_t n, rn, alen;
    uint32_t client;
    int i;
    for (i = 0; i < 3; i++) {
        if (!w->cl[i]) continue;
        while ((n = weir_client_emit(w->cl[i], buf, sizeof buf, w->now)) > 0) {
            if (weir_client_state(w->cl[i]) != WEIR_CLIENT_CONNECTED) w->bytes_c2s[i] += n;
            if (buf[0] == WEIR_HS_RESPONSE) memcpy(w->response, buf, w->response_len = n);
            if (dropped(w, buf)) continue;
            CHECK(weir_server_recv(w->sv, buf, n, w->addr[i], 4, w->now, w->wall_s, reply, sizeof reply, &rn) >= -4);
            if (rn > 0) {
                w->bytes_s2c[i] += rn;
                w->hs_s2c[i]++;
                if (!dropped(w, reply)) answer_arrives(w, i, reply, rn);
            }
        }
    }
    while ((n = weir_server_emit(w->sv, buf, sizeof buf, addr, &alen, &client, w->now)) > 0) {
        CHECK(alen == 4 && heard_at(w, addr));
        if (dropped(w, buf)) continue;
        for (i = 0; i < 3; i++)
            if (w->cl[i] && alen == 4 && memcmp(addr, w->addr[i], 4) == 0) weir_client_recv(w->cl[i], buf, n, w->now);
    }
}

static void run(world *w, uint64_t duration_us)
{
    uint64_t end = w->now + duration_us;
    while (w->now < end) {
        w->now += 10000;
        if (w->now / 1000000 != (w->now - 10000) / 1000000) w->wall_s++;
        pump(w);
    }
}

static int connect_within(world *w, int i, uint64_t duration_us)
{
    uint64_t end = w->now + duration_us;
    while (w->now < end && weir_client_state(w->cl[i]) == WEIR_CLIENT_CONNECTING) {
        w->now += 10000;
        pump(w);
    }
    return weir_client_state(w->cl[i]) == WEIR_CLIENT_CONNECTED;
}

static int sv_events(world *w, uint32_t type, weir_server_event *out)
{
    weir_server_event ev[16];
    size_t n, k;
    int count = 0;
    if (out) memset(out, 0, sizeof *out); /* there may be none */
    n = weir_server_poll(w->sv, ev, 16);
    for (k = 0; k < n; k++)
        if (ev[k].type == type) {
            if (out) *out = ev[k];
            count++;
        }
    return count;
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

/* Hands the server client i's next datagram. Returns the length of the answer. */
static size_t ask(world *w, int i, uint8_t *answer)
{
    uint8_t buf[MTU];
    size_t rn, n = weir_client_emit(w->cl[i], buf, sizeof buf, w->now);
    CHECK(n > 0);
    CHECK_EQ(weir_server_recv(w->sv, buf, n, w->addr[i], 4, w->now, w->wall_s, answer, MTU, &rn), WEIR_OK);
    return rn;
}

/* Connect, exchange a message each way, check the token's user data and amplification. */
static void test_connect(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE];
    weir_server_event ev = {0, 0, 0, 0, 0};
    weir_conn *sc;
    world_open(&w, 4);
    issue_token(tok, 1001, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    CHECK_EQ(weir_client_next_timeout(w.cl[0]), w.now);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(w.hs_s2c[0], 2); /* challenge, accept: two round trips */
    CHECK(w.bytes_s2c[0] * 1 <= w.bytes_c2s[0] * 3);
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    CHECK_EQ(ev.client_id, 1001);
    CHECK_EQ(weir_server_client_id(w.sv, ev.client), 1001);
    CHECK_EQ(weir_server_user_data(w.sv, ev.client)[3], (1001 + 3) & 255);
    sc = weir_server_conn(w.sv, ev.client);
    CHECK(sc != NULL);
    CHECK_EQ(send_text(weir_client_conn(w.cl[0]), "hello"), WEIR_OK);
    CHECK_EQ(send_text(sc, "world"), WEIR_OK);
    run(&w, 100000);
    CHECK(got_text(sc, "hello"));
    CHECK(got_text(weir_client_conn(w.cl[0]), "world"));
    world_close(&w);
}

/* Connects a client in a world of its own. keys: the one it sends with, then the one for what it gets. */
static void keys_of_connection(const uint8_t *tok, uint8_t from_server, uint8_t from_client, uint8_t *keys)
{
    world w;
    weir_server_event ev;
    uint8_t at_server[64];
    server_random[1] = from_server;
    weir_st32(client_random, from_client);
    world_open(&w, 4);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    weir_conn_keys(weir_client_conn(w.cl[0]), keys, keys + 32);
    weir_conn_keys(weir_server_conn(w.sv, ev.client), at_server + 32, at_server);
    CHECK_EQ(memcmp(keys, at_server, 64), 0);
    world_close(&w);
}

/* A server that has started over takes a token that it took before. The connection has other keys than the first one
 * all the same, as long as one of the two ends draws other random bytes. None has the token's own. */
static void test_each_connection_has_its_own_keys(void)
{
    uint8_t tok[WEIR_TOKEN_SIZE], keys[4][64];
    int i, k;
    issue_token(tok, 1101, 1700000030, VERSION, 1);
    memcpy(keys[0], tok + WEIR_TOK_C2S, 64);
    keys_of_connection(tok, 0, 0, keys[1]);
    keys_of_connection(tok, 1, 0, keys[2]);
    keys_of_connection(tok, 0, 1, keys[3]);
    for (i = 0; i < 4; i++)
        for (k = 0; k < i; k++) {
            CHECK(memcmp(keys[i], keys[k], 32) != 0);
            CHECK(memcmp(keys[i] + 32, keys[k] + 32, 32) != 0);
        }
}

/* Who has recorded how a client connected can play it to the client when it connects again, to have it seal other data
 * with the same keys. The client takes none of it. */
static void test_an_answer_is_for_one_try(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], answer[2][MTU];
    size_t len[2];
    int i;
    world_open(&w, 4);
    issue_token(tok, 1201, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    for (i = 0; i < 2; i++) { /* CHALLENGE, ACCEPT */
        len[i] = ask(&w, 0, answer[i]);
        CHECK_EQ(answer_arrives(&w, 0, answer[i], len[i]), WEIR_OK);
    }
    CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CONNECTED);
    client_back(&w, 0);
    for (i = 0; i < 2; i++) CHECK_EQ(answer_arrives(&w, 0, answer[i], len[i]), WEIR_E_DROPPED);
    world_close(&w);
}

/* A client that has not heard anything for the retry interval asks again, so where the round trip is longer it gets two
 * CHALLENGEs. The connection has the keys of the first: when the second comes, the server may have made it already. */
static void test_a_second_challenge_changes_nothing(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], challenge[2][MTU], accept[MTU];
    weir_server_event ev;
    size_t len[2], n;
    int i;
    world_open(&w, 4);
    issue_token(tok, 1301, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    for (i = 0; i < 2; i++) {
        len[i] = ask(&w, 0, challenge[i]);
        w.now = weir_client_next_timeout(w.cl[0]);
    }
    answer_arrives(&w, 0, challenge[0], len[0]);
    n = ask(&w, 0, accept);
    answer_arrives(&w, 0, challenge[1], len[1]);
    answer_arrives(&w, 0, accept, n);
    CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CONNECTED);
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "here"), WEIR_OK);
    run(&w, 100000);
    CHECK(got_text(weir_client_conn(w.cl[0]), "here"));
    world_close(&w);
}

/* One REQUEST reaches the server before it starts over and after. Both answers are sealed with one key, so the numbers
 * that make their nonces differ, whether it is a CHALLENGE or a no. */
static void test_a_restart_repeats_no_nonce(void)
{
    static const uint8_t type[2] = {WEIR_HS_CHALLENGE, WEIR_HS_ACCEPT};
    uint8_t tok[WEIR_TOKEN_SIZE], request[MTU], answer[2][MTU];
    size_t n = 0, rn;
    int t, i;
    for (t = 0; t < 2; t++) {
        issue_token(tok, 1401, 1700000030, VERSION + (uint32_t)t, 1);
        for (i = 0; i < 2; i++) {
            world w;
            server_random[1] = (uint8_t)i;
            world_open(&w, 4);
            client_open(&w, 0, tok, VERSION + (uint32_t)t);
            if (i == 0) n = weir_client_emit(w.cl[0], request, sizeof request, w.now);
            CHECK_EQ(weir_server_recv(w.sv, request, n, w.addr[0], 4, w.now, w.wall_s, answer[i], MTU, &rn), WEIR_OK);
            CHECK(rn > 0 && answer[i][0] == type[t]);
            world_close(&w);
        }
        CHECK(memcmp(answer[0] + 5, answer[1] + 5, 8) != 0);
    }
}

/* Messages queued before the handshake completes go out after it. */
static void test_send_before_connected(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE];
    weir_server_event ev = {0, 0, 0, 0, 0};
    world_open(&w, 4);
    issue_token(tok, 1002, w.wall_s + 30, VERSION, 2);
    client_open(&w, 0, tok, VERSION);
    CHECK_EQ(send_text(weir_client_conn(w.cl[0]), "early"), WEIR_OK);
    CHECK(connect_within(&w, 0, 1000000));
    run(&w, 100000);
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    CHECK(got_text(weir_server_conn(w.sv, ev.client), "early"));
    world_close(&w);
}

/* Each handshake datagram lost twice, when a client comes and when it comes back: retries carry the handshake
 * through. */
static void test_lossy_handshake(void)
{
    static const uint32_t types[4] = {WEIR_HS_REQUEST, WEIR_HS_CHALLENGE, WEIR_HS_RESPONSE, WEIR_HS_ACCEPT};
    int t, i;
    for (t = 0; t < 4; t++) {
        world w;
        uint8_t tok[WEIR_TOKEN_SIZE];
        weir_server_event ev = {0, 0, 0, 0, 0};
        world_open(&w, 4);
        issue_token(tok, 2000 + (uint64_t)t, w.wall_s + 30, VERSION, (uint8_t)t);
        client_open(&w, 0, tok, VERSION);
        for (i = 0; i < 2; i++) {
            if (i > 0) client_back(&w, 0);
            w.drop_type = types[t];
            w.drop_left = 2;
            CHECK(connect_within(&w, 0, 3000000));
            CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1); /* a resent RESPONSE does not connect twice */
            CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "after"), WEIR_OK);
            run(&w, 100000);
            CHECK(got_text(weir_client_conn(w.cl[0]), "after"));
        }
        world_close(&w);
    }
}

/* Whatever the token, a request gets a challenge and nothing else. A connection that is there goes on, and nobody
 * connects from an address that has not answered. */
static void test_a_request_alone_connects_nobody(void)
{
    static const uint8_t elsewhere[4] = {9, 9, 9, 9};
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU], reply[MTU];
    weir_server_event ev = {0, 0, 0, 0, 0}, none[8];
    size_t n, rn;
    int i;
    world_open(&w, 4);
    issue_token(tok, 4101, w.wall_s + 30, VERSION, 1);
    for (i = 0; i < 2; i++) { /* before the token has made a connection, and after */
        client_open(&w, i, tok, VERSION);
        n = weir_client_emit(w.cl[i], buf, sizeof buf, w.now);
        CHECK_EQ(weir_server_recv(w.sv, buf, n, elsewhere, 4, w.now, w.wall_s, reply, sizeof reply, &rn), WEIR_OK);
        CHECK(rn > 0 && rn < n && reply[0] == WEIR_HS_CHALLENGE);
        CHECK_EQ(weir_server_poll(w.sv, none, 8), 0);
        if (i > 0) break;
        CHECK(connect_within(&w, 0, 1000000));
        CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    }
    client_close_mem(&w, 1);
    CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "still here"), WEIR_OK);
    run(&w, 100000);
    CHECK(got_text(weir_client_conn(w.cl[0]), "still here"));
    world_close(&w);
}

/* Somebody sends a client's RESPONSE on from elsewhere, before the server has it from the client, and after. What comes
 * back is shorter and asks who is there. No connection comes of it, and the client's own goes on. */
static void test_a_response_from_elsewhere_connects_nobody(void)
{
    static const uint8_t elsewhere[4] = {9, 9, 9, 9};
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU], reply[MTU];
    weir_server_event ev = {0, 0, 0, 0, 0}, none[8];
    size_t n, rn;
    int i;
    world_open(&w, 4);
    issue_token(tok, 4151, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    n = ask(&w, 0, buf);
    CHECK_EQ(answer_arrives(&w, 0, buf, n), WEIR_OK);
    n = weir_client_emit(w.cl[0], buf, sizeof buf, w.now);
    CHECK_EQ(n, WEIR_RESPONSE_SIZE);
    for (i = 0; i < 2; i++) {
        CHECK_EQ(weir_server_recv(w.sv, buf, n, elsewhere, 4, w.now, w.wall_s, reply, sizeof reply, &rn), WEIR_OK);
        CHECK(rn > 0 && rn < n && reply[0] == WEIR_HS_CHALLENGE);
        CHECK_EQ(weir_server_poll(w.sv, none, 8), 0);
        if (i > 0) break;
        CHECK(connect_within(&w, 0, 1000000));
        CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    }
    CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "still here"), WEIR_OK);
    run(&w, 100000);
    CHECK(got_text(weir_client_conn(w.cl[0]), "still here"));
    world_close(&w);
}

/* The client's address changes while it connects: before it has the CHALLENGE, before it answers, and when the server
 * has made a connection, but the ACCEPT did not get through. It connects from where it is as soon as it sends again. */
static void test_the_address_changes_on_the_way_in(void)
{
    int t;
    for (t = 0; t < 3; t++) {
        world w;
        uint8_t tok[WEIR_TOKEN_SIZE], answer[MTU];
        weir_server_event ev;
        const uint8_t *at;
        size_t n;
        world_open(&w, 4);
        issue_token(tok, 4161, w.wall_s + 30, VERSION, 1);
        client_open(&w, 0, tok, VERSION);
        n = ask(&w, 0, answer);
        if (t > 0) CHECK_EQ(answer_arrives(&w, 0, answer, n), WEIR_OK);
        if (t > 1) ask(&w, 0, answer);
        if (t != 1) w.now = weir_client_next_timeout(w.cl[0]);
        w.addr[0][3] = 99;
        CHECK(connect_within(&w, 0, 20000));
        CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), t > 1 ? 2 : 1);
        at = weir_server_client_addr(w.sv, ev.client, &n);
        CHECK(at && n == 4 && memcmp(at, w.addr[0], 4) == 0);
        CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "there you are"), WEIR_OK);
        CHECK_EQ(send_text(weir_client_conn(w.cl[0]), "here"), WEIR_OK);
        run(&w, 100000);
        CHECK(got_text(weir_client_conn(w.cl[0]), "there you are"));
        CHECK(got_text(weir_server_conn(w.sv, ev.client), "here"));
        world_close(&w);
    }
}

/* The client's own way out: it says so, and the application gives the slot back. */
static void client_leaves(world *w, int i)
{
    weir_server_event ev;
    weir_client_close(w->cl[i]);
    pump(w);
    CHECK_EQ(sv_events(w, WEIR_SV_DISCONNECTED, &ev), 1);
    weir_server_release(w->sv, ev.client);
}

/* Sends the server once more what it got from there before. Nothing comes of it, and nothing comes back. */
static void again(world *w, const uint8_t *datagram, size_t len, const uint8_t *addr)
{
    uint8_t reply[MTU];
    weir_server_event none[8];
    size_t rn;
    CHECK_EQ(weir_server_recv(w->sv, datagram, len, addr, 4, w->now, w->wall_s, reply, sizeof reply, &rn), WEIR_OK);
    CHECK_EQ(rn, 0);
    CHECK_EQ(weir_server_poll(w->sv, none, 8), 0);
}

/* Nobody can alter a RESPONSE on its way. Nor can the client send another cookie than it got, to be taken for somebody
 * else: it has the key that seals the RESPONSE, but not the one that seals the cookie. */
static void test_an_altered_response_connects_nobody(void)
{
    const weir_crypto *cr = weir_crypto_default();
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], challenge[MTU], response[MTU], cookie[WEIR_COOKIE_SIZE], key[32], nonce[12];
    uint8_t *sealed = challenge + WEIR_HS_HEADER, *tag = sealed + WEIR_COOKIE_SIZE;
    size_t n, i;
    world_open(&w, 4);
    issue_token(tok, 4901, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    n = ask(&w, 0, challenge);
    weir_hs_key(tok + WEIR_TOK_S2C, client_random, NULL, key);
    weir_hs_nonce(nonce, WEIR_NONCE_CHALLENGE, weir_ld64(challenge + 5));
    CHECK_EQ(cr->open(NULL, key, nonce, challenge, WEIR_HS_HEADER, sealed, sizeof cookie, tag, cookie), 0);
    for (i = 0; i <= sizeof cookie; i++) { /* the last time as it is */
        if (i < sizeof cookie) cookie[i] ^= 1;
        cr->seal(NULL, key, nonce, challenge, WEIR_HS_HEADER, cookie, sizeof cookie, sealed, tag);
        if (i < sizeof cookie) cookie[i] ^= 1;
        client_ends(&w, 0);
        CHECK_EQ(weir_client_reconnect(w.cl[0], client_random, w.now), WEIR_OK);
        CHECK_EQ(answer_arrives(&w, 0, challenge, n), WEIR_OK);
        CHECK_EQ(weir_client_emit(w.cl[0], response, sizeof response, w.now), WEIR_RESPONSE_SIZE);
        if (i < sizeof cookie) again(&w, response, WEIR_RESPONSE_SIZE, w.addr[0]);
    }
    for (i = 0; i < WEIR_HS_HEADER + WEIR_COOKIE_SIZE + WEIR_SALT_SIZE + WEIR_RESPONSE_BODY + 16; i++) {
        response[i] ^= 1;
        again(&w, response, WEIR_RESPONSE_SIZE, w.addr[0]);
        response[i] ^= 1;
    }
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, NULL), 1);
    world_close(&w);
}

/* However often its address changes, a client has handshake_timeout_us from its first CHALLENGE on. Else one that had a
 * good token once could keep the door open for as long as it liked. */
static void test_another_address_gives_no_more_time(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU];
    size_t n;
    world_open(&w, 4);
    issue_token(tok, 4171, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    n = ask(&w, 0, buf);
    CHECK_EQ(answer_arrives(&w, 0, buf, n), WEIR_OK);
    w.now += 9000000;
    w.addr[0][3] = 99;
    n = ask(&w, 0, buf);
    CHECK_EQ(buf[0], WEIR_HS_CHALLENGE);
    CHECK_EQ(answer_arrives(&w, 0, buf, n), WEIR_OK);
    n = weir_client_emit(w.cl[0], buf, sizeof buf, w.now);
    CHECK_EQ(n, WEIR_RESPONSE_SIZE);
    w.now += 2000000;
    again(&w, buf, n, w.addr[0]);
    world_close(&w);
}

/* The first data of the connection gets to the client, but the ACCEPT does not, and then the client's address changes.
 * It has begun with those keys and cannot take others, so it fails as soon as it knows, and connects again. */
static void test_the_address_changes_after_the_first_data(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU], addr[WEIR_ADDR_MAX];
    weir_server_event ev;
    size_t n, alen;
    uint32_t client;
    world_open(&w, 4);
    issue_token(tok, 4181, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    n = ask(&w, 0, buf);
    CHECK_EQ(answer_arrives(&w, 0, buf, n), WEIR_OK);
    ask(&w, 0, buf);
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "first"), WEIR_OK);
    n = weir_server_emit(w.sv, buf, sizeof buf, addr, &alen, &client, w.now);
    CHECK_EQ(weir_client_recv(w.cl[0], buf, n, w.now), WEIR_OK);
    w.addr[0][3] = 99;
    CHECK(!connect_within(&w, 0, 300000));
    CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_FAILED);
    client_back(&w, 0);
    CHECK(connect_within(&w, 0, 300000));
    world_close(&w);
}

/* A client comes back while the server still has its connection, and no slot besides: with the token that it has or,
 * after a crash, with another. It gets in once the application has released the old one. Only others are told that the
 * server is full. */
static void test_back_to_a_full_server(void)
{
    int another;
    for (another = 0; another < 2; another++) {
        world w;
        uint8_t tok[WEIR_TOKEN_SIZE];
        weir_server_event ev;
        world_open(&w, 1);
        issue_token(tok, 4201, w.wall_s + 30, VERSION, 1);
        client_open(&w, 0, tok, VERSION);
        CHECK(connect_within(&w, 0, 1000000));
        issue_token(tok, 4201, w.wall_s + 30, VERSION, 2);
        if (another) client_open(&w, 0, tok, VERSION);
        else client_back(&w, 0);
        CHECK(!connect_within(&w, 0, 1000000));
        CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, &ev), 1);
        CHECK_EQ(ev.reason, WEIR_DC_REPLACED);
        issue_token(tok, 4202, w.wall_s + 30, VERSION, 1);
        client_open(&w, 1, tok, VERSION);
        CHECK(!connect_within(&w, 1, 1000000));
        CHECK_EQ(weir_client_deny_reason(w.cl[1]), WEIR_DENY_FULL);
        CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CONNECTING);
        weir_server_release(w.sv, ev.client);
        CHECK(connect_within(&w, 0, 1000000));
        world_close(&w);
    }
}

/* Whoever saw a RESPONSE can send it again, with the client's address on it. No connection comes of that: not after the
 * client has left, and not in place of the one that it has made since. */
static void test_a_response_connects_once(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], old[MTU];
    weir_server_event ev;
    size_t len;
    world_open(&w, 4);
    issue_token(tok, 4201, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    memcpy(old, w.response, len = w.response_len);
    client_leaves(&w, 0);
    again(&w, old, len, w.addr[0]);
    client_back(&w, 0);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    again(&w, old, len, w.addr[0]);
    CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "still here"), WEIR_OK);
    run(&w, 100000);
    CHECK(got_text(weir_client_conn(w.cl[0]), "still here"));
    world_close(&w);
}

/* The server knows a RESPONSE for as long as it can come again, however many clients come and go, and however often
 * one of them does. */
static void test_a_response_is_remembered(void)
{
    int often;
    for (often = 0; often < 2; often++) {
        world w;
        uint8_t tok[WEIR_TOKEN_SIZE], old[MTU];
        size_t len = 0;
        uint64_t k;
        world_open_holding(&w, 80, 16384);
        for (k = 0; k < (often ? 400 : 4 * 80); k++) {
            issue_token(tok, k + 1, w.wall_s + 30, VERSION, 1);
            if (often && k > 1) client_back(&w, 0);
            else client_open(&w, 0, tok, VERSION);
            CHECK(connect_within(&w, 0, 1000000));
            if (k == 0) memcpy(old, w.response, len = w.response_len);
            client_leaves(&w, 0);
        }
        again(&w, old, len, w.addr[0]);
        world_close(&w);
    }
}

/* A client comes back with the token that it has as often as it likes, and from wherever it is. Each time it gets a new
 * connection, which replaces the old one where the server still has that. */
static void test_a_token_brings_its_client_back(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], keys[3][64];
    weir_server_event ev = {0, 0, 0, 0, 0}, evs[8];
    int i, k;
    world_open(&w, 4);
    issue_token(tok, 4001, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    for (i = 0; i < 3; i++) {
        if (i > 0) client_back(&w, 0);
        w.addr[0][3] = (uint8_t)i;
        CHECK(connect_within(&w, 0, 1000000));
        CHECK_EQ(w.hs_s2c[0], 2); /* challenge, accept */
        CHECK_EQ(weir_server_poll(w.sv, evs, 8), i == 0 ? 1 : 2);
        if (i > 0) {
            CHECK_EQ(evs[0].type, WEIR_SV_DISCONNECTED);
            CHECK_EQ(evs[0].reason, WEIR_DC_REPLACED);
            CHECK_EQ(evs[0].client, ev.client);
            CHECK(evs[1].client != ev.client);
            weir_server_release(w.sv, ev.client);
            CHECK(weir_server_conn(w.sv, ev.client) == NULL);
        }
        ev = evs[i > 0];
        CHECK_EQ(ev.type, WEIR_SV_CONNECTED);
        CHECK_EQ(ev.client_id, 4001);
        CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "back"), WEIR_OK);
        run(&w, 100000);
        CHECK(got_text(weir_client_conn(w.cl[0]), "back"));
        weir_conn_keys(weir_client_conn(w.cl[0]), keys[i], keys[i] + 32);
        for (k = 0; k < i; k++) CHECK(memcmp(keys[k], keys[i], 32) != 0);
    }
    world_close(&w);
}

/* A token that has expired brings its client back while the server has the connection, however old that is, and for
 * return_window_s after it ended. */
static void test_how_long_a_token_is_good(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE];
    uint32_t t;
    for (t = 0; t < 2; t++) {
        world_open(&w, 4);
        issue_token(tok, 4501, w.wall_s + (t ? 3600 : 30), VERSION, 1);
        client_open(&w, 0, tok, VERSION);
        CHECK(connect_within(&w, 0, 1000000));
        run(&w, 1200000000);
        client_back(&w, 0);
        CHECK(connect_within(&w, 0, 1000000));
        CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, NULL), 1);
        client_leaves(&w, 0);
        run(&w, 299000000);
        client_back(&w, 0);
        CHECK(connect_within(&w, 0, 1000000));
        client_leaves(&w, 0);
        run(&w, 301000000);
        client_back(&w, 0);
        CHECK_EQ(connect_within(&w, 0, 1000000), t);
        CHECK_EQ(weir_client_deny_reason(w.cl[0]), t ? 0 : WEIR_DENY_TOKEN);
        world_close(&w);
    }
}

static bool shows(const uint8_t *d, size_t len, const uint8_t *bytes, size_t n)
{
    size_t i;
    for (i = 0; i + n <= len; i++)
        if (memcmp(d + i, bytes, n) == 0) return true;
    return false;
}

/* A token is for the client that connected with it first. Whoever else has it, from a log for one, is refused: before
 * expire_s and after, while the client is there and when it has left. The client does not notice, and can come back.
 * What the server knows it by is not to be seen on the wire. */
static void test_a_token_is_for_one_client(void)
{
    int late, left;
    for (late = 0; late < 2; late++)
        for (left = 0; left < 2; left++) {
            world w;
            uint8_t tok[WEIR_TOKEN_SIZE];
            weir_server_event ev, none[8];
            world_open(&w, 4);
            issue_token(tok, 4801, w.wall_s + 30, VERSION, 1);
            client_open(&w, 0, tok, VERSION);
            CHECK(connect_within(&w, 0, 1000000));
            CHECK(!shows(w.response, w.response_len, client_random + WEIR_SALT_SIZE, WEIR_SECRET_SIZE));
            CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
            if (late) run(&w, 60000000);
            if (left) client_leaves(&w, 0);
            client_open(&w, 1, tok, VERSION);
            CHECK(!connect_within(&w, 1, 1000000));
            CHECK_EQ(weir_client_deny_reason(w.cl[1]), WEIR_DENY_TOKEN);
            CHECK_EQ(weir_server_poll(w.sv, none, 8), 0);
            if (!left) {
                CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "still here"), WEIR_OK);
                run(&w, 100000);
                CHECK(got_text(weir_client_conn(w.cl[0]), "still here"));
            }
            client_back(&w, 0);
            CHECK(connect_within(&w, 0, 1000000));
            world_close(&w);
        }
}

/* Whom the application has thrown out stays out, though the token has not expired: when it is back before the server
 * has told it, after that, and with a CHALLENGE that it got before. */
static void test_thrown_out_stays_out(void)
{
    int t;
    for (t = 0; t < 3; t++) {
        world w;
        uint8_t tok[WEIR_TOKEN_SIZE], challenge[MTU];
        weir_server_event ev;
        world_open(&w, 4);
        issue_token(tok, 4601, w.wall_s + 3600, VERSION, 1);
        client_open(&w, 0, tok, VERSION);
        CHECK(connect_within(&w, 0, 1000000));
        CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
        if (t == 2) {
            size_t n;
            client_back(&w, 0);
            n = ask(&w, 0, challenge);
            CHECK_EQ(answer_arrives(&w, 0, challenge, n), WEIR_OK);
        }
        weir_server_disconnect(w.sv, ev.client);
        if (t == 1) run(&w, 100000);
        if (t < 2) client_back(&w, 0);
        CHECK(!connect_within(&w, 0, 1000000));
        CHECK_EQ(weir_client_deny_reason(w.cl[0]), WEIR_DENY_TOKEN);
        world_close(&w);
    }
}

/* When somebody has connected with another token for the same client_id, after a new login for one, the client from
 * before does not come back, whether its connection had ended or not. Else two devices of one player would throw each
 * other out by turns. */
static void test_another_token_replaces_the_first(void)
{
    int ended;
    for (ended = 0; ended < 2; ended++) {
        world w;
        uint8_t tok[WEIR_TOKEN_SIZE];
        int i;
        world_open(&w, 4);
        for (i = 0; i < 2; i++) {
            issue_token(tok, 4701, w.wall_s + 3600, VERSION, (uint8_t)i);
            client_open(&w, i, tok, VERSION);
            CHECK(connect_within(&w, i, 1000000));
            if (ended && i == 0) client_leaves(&w, 0);
        }
        CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, NULL), !ended);
        client_back(&w, 0);
        CHECK(!connect_within(&w, 0, 1000000));
        CHECK_EQ(weir_client_deny_reason(w.cl[0]), WEIR_DENY_TOKEN);
        CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, NULL), 0);
        client_back(&w, 1);
        CHECK(connect_within(&w, 1, 1000000));
        world_close(&w);
    }
}

/* The client's next two datagrams and the answers to them: it connects, and the server has sent nothing else. */
static void connect_at_once(world *w, int i)
{
    uint8_t answer[MTU];
    int k;
    for (k = 0; k < 2; k++) CHECK_EQ(answer_arrives(w, i, answer, ask(w, i, answer)), WEIR_OK);
    CHECK_EQ(weir_client_state(w->cl[i]), WEIR_CLIENT_CONNECTED);
}

static void count_call(void *ctx, uint32_t kind, uint64_t now_us, uint64_t a, uint64_t b)
{
    (void)kind;
    (void)now_us;
    (void)a;
    (void)b;
    ++*(int *)ctx;
}

/* Another device comes with another token for the same client, again and again. Each time the application hears at once
 * what the one before did not get, and that one hears that it is out: also when somebody else has its slot before the
 * server has sent anything, when the server finds no room to send, and when two of the three datagrams are lost. What
 * the application had set on the connection is not used once it has released it. */
static void test_a_replaced_client_is_told(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU], addr[WEIR_ADDR_MAX];
    weir_server_event ev[4];
    weir_event got[4];
    uint32_t slot;
    size_t n;
    int round, k, calls = 0;
    world_open(&w, 2);
    issue_token(tok, 5201, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    connect_at_once(&w, 0);
    CHECK_EQ(weir_server_poll(w.sv, ev, 4), 1);
    slot = ev[0].client;
    for (round = 0; round < 5; round++) {
        int old = round & 1, next = 1 - old;
        weir_conn_set_trace(weir_server_conn(w.sv, slot), count_call, &calls);
        CHECK_EQ(send_text(weir_server_conn(w.sv, slot), "too late"), WEIR_OK);
        CHECK(weir_server_emit(w.sv, buf, sizeof buf, addr, &n, NULL, w.now) > 0); /* and lost on the way */
        issue_token(tok, 5201, w.wall_s + 30, VERSION, (uint8_t)(round + 2));
        client_open(&w, next, tok, VERSION);
        connect_at_once(&w, next);
        CHECK_EQ(weir_server_poll(w.sv, ev, 4), 2);
        CHECK_EQ(ev[0].type, WEIR_SV_DISCONNECTED);
        CHECK_EQ(ev[0].client, slot);
        CHECK_EQ(ev[0].reason, WEIR_DC_REPLACED);
        CHECK_EQ(weir_poll(weir_server_conn(w.sv, slot), got, 4), 1);
        CHECK_EQ(got[0].type, WEIR_EV_LOST);
        weir_server_release(w.sv, slot);
        calls = 0;
        issue_token(tok, 5202, w.wall_s + 30, VERSION, (uint8_t)round);
        client_open(&w, 2, tok, VERSION);
        connect_at_once(&w, 2);
        CHECK(weir_server_next_timeout(w.sv) <= w.now);
        CHECK_EQ(weir_server_emit(w.sv, NULL, 0, addr, &n, NULL, w.now), 0);
        CHECK(weir_server_next_timeout(w.sv) > w.now && weir_server_next_timeout(w.sv) < w.now + 10000);
        for (k = 0; k < 2; k++) {
            uint32_t whose = 99;
            CHECK(weir_server_emit(w.sv, buf, sizeof buf, addr, &n, &whose, w.now) > 0);
            CHECK(n == 4 && memcmp(addr, w.addr[old], 4) == 0);
            CHECK_EQ(whose, slot);
        }
        CHECK_EQ(weir_client_state(w.cl[old]), WEIR_CLIENT_CONNECTED);
        pump(&w);
        CHECK_EQ(weir_client_state(w.cl[old]), WEIR_CLIENT_CLOSED);
        CHECK_EQ(weir_client_state(w.cl[next]), WEIR_CLIENT_CONNECTED);
        CHECK_EQ(weir_client_state(w.cl[2]), WEIR_CLIENT_CONNECTED);
        CHECK(weir_server_next_timeout(w.sv) > w.now + 10000);
        CHECK_EQ(calls, 0);
        client_leaves(&w, 2);
        slot = ev[1].client;
    }
    world_close(&w);
}

/* A server with two slots replaces three connections before it sends anything. It tells the last two. */
static void test_only_the_last_replaced_are_told(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU], addr[WEIR_ADDR_MAX];
    weir_server_event ev = {0, 0, 0, 0, 0};
    size_t len, n;
    int i, sent[3] = {0, 0, 0};
    world_open(&w, 2);
    for (i = 0; i < 4; i++) {
        issue_token(tok, 5301, w.wall_s + 30, VERSION, (uint8_t)i);
        client_open(&w, i % 3, tok, VERSION);
        connect_at_once(&w, i % 3);
        CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, &ev), i > 0);
        if (i > 0) weir_server_release(w.sv, ev.client);
    }
    while ((len = weir_server_emit(w.sv, buf, sizeof buf, addr, &n, NULL, w.now)) > 0)
        for (i = 0; i < 3; i++)
            if (memcmp(addr, w.addr[i], 4) == 0 && ++sent[i] == 1) weir_client_recv(w.cl[i], buf, len, w.now);
    for (i = 1; i < 3; i++) {
        CHECK_EQ(sent[i], 3);
        CHECK_EQ(weir_client_state(w.cl[i]), WEIR_CLIENT_CLOSED);
    }
    CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CONNECTED);
    world_close(&w);
}

/* A client has answered a CHALLENGE, connects again and gets a connection. When the answer arrives only then, nothing
 * comes of it. */
static void test_a_late_answer_connects_nobody(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU];
    weir_server_event ev;
    size_t n;
    world_open(&w, 4);
    issue_token(tok, 4401, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    n = ask(&w, 0, buf);
    CHECK_EQ(answer_arrives(&w, 0, buf, n), WEIR_OK);
    n = weir_client_emit(w.cl[0], buf, sizeof buf, w.now);
    CHECK_EQ(n, WEIR_RESPONSE_SIZE);
    client_back(&w, 0);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    again(&w, buf, n, w.addr[0]);
    CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "still here"), WEIR_OK);
    run(&w, 100000);
    CHECK(got_text(weir_client_conn(w.cl[0]), "still here"));
    world_close(&w);
}

static void test_denials(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE];
    weir_server_event ev;
    weir_event got[4];
    world_open(&w, 1);
    /* version */
    issue_token(tok, 3001, w.wall_s + 30, VERSION + 1, 1);
    client_open(&w, 0, tok, VERSION + 1);
    CHECK(!connect_within(&w, 0, 1000000));
    CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_DENIED);
    CHECK_EQ(weir_client_deny_reason(w.cl[0]), WEIR_DENY_VERSION);
    CHECK_EQ(weir_client_server_version(w.cl[0]), VERSION);
    client_close_mem(&w, 0);
    /* expired */
    issue_token(tok, 3002, w.wall_s - 1, VERSION, 2);
    client_open(&w, 0, tok, VERSION);
    CHECK(!connect_within(&w, 0, 1000000));
    CHECK_EQ(weir_client_deny_reason(w.cl[0]), WEIR_DENY_TOKEN);
    client_close_mem(&w, 0);
    /* a token for another server never gets an answer */
    {
        uint8_t other[32], user[WEIR_USER_DATA] = {0}, random[88] = {1};
        memset(other, 0xee, 32);
        CHECK_EQ(weir_token_write(tok, WEIR_TOKEN_SIZE, other, VERSION, w.wall_s + 30, 3003, user, random),
                 WEIR_TOKEN_SIZE);
        client_open(&w, 0, tok, VERSION);
        CHECK(!connect_within(&w, 0, 500000));
        CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CONNECTING);
        CHECK_EQ(w.hs_s2c[0], 0);
        client_close_mem(&w, 0);
    }
    /* full */
    issue_token(tok, 3004, w.wall_s + 30, VERSION, 4);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    issue_token(tok, 3005, w.wall_s + 30, VERSION, 5);
    client_open(&w, 1, tok, VERSION);
    CHECK_EQ(send_text(weir_client_conn(w.cl[1]), "before"), WEIR_OK);
    CHECK(!connect_within(&w, 1, 1000000));
    CHECK_EQ(weir_client_deny_reason(w.cl[1]), WEIR_DENY_FULL);
    weir_client_close(w.cl[0]);
    run(&w, 100000);
    CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, &ev), 1);
    weir_server_release(w.sv, ev.client);
    client_back(&w, 1); /* there is room now, and the token is still good */
    CHECK_EQ(weir_client_deny_reason(w.cl[1]), 0);
    CHECK_EQ(weir_client_server_version(w.cl[1]), 0);
    CHECK_EQ(send_text(weir_client_conn(w.cl[1]), "after"), WEIR_OK);
    CHECK(connect_within(&w, 1, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    run(&w, 100000);
    CHECK_EQ(weir_poll(weir_server_conn(w.sv, ev.client), got, 4), 1); /* and not what was said before */
    CHECK_EQ(got[0].type, WEIR_EV_MESSAGE);
    CHECK_EQ(got[0].length, strlen("after"));
    /* the handshake timeout gives up on a silent server */
    {
        weir_client_config cfg;
        size_t n;
        void *mem, *raw;
        weir_client *cl;
        uint8_t buf[MTU];
        uint64_t now = 0;
        weir_client_config_default(&cfg);
        cfg.conn.mtu = MTU;
        cfg.version = VERSION;
        cfg.handshake_timeout_us = 2000000;
        n = weir_client_size(&cfg);
        mem = alloc16(n, &raw);
        cl = weir_client_init(mem, n, &cfg, tok, WEIR_TOKEN_SIZE, client_random, now);
        CHECK(cl != NULL);
        for (; now < 3000000; now += 50000) weir_client_emit(cl, buf, sizeof buf, now);
        CHECK_EQ(weir_client_state(cl), WEIR_CLIENT_FAILED);
        free(raw);
    }
    world_close(&w);
}

/* A world with one client, connected, where both sides know the rtt. Returns the client's number at the server. */
static uint32_t world_open_connected(world *w, uint64_t client_id)
{
    uint8_t tok[WEIR_TOKEN_SIZE];
    weir_server_event ev = {0, 0, 0, 0, 0};
    int i;
    world_open_with(w, 4, 256u * 1024u, 6);
    issue_token(tok, client_id, w->wall_s + 30, VERSION, 1);
    client_open(w, 0, tok, VERSION);
    CHECK(connect_within(w, 0, 1000000));
    CHECK_EQ(sv_events(w, WEIR_SV_CONNECTED, &ev), 1);
    for (i = 0; i < 10; i++) {
        CHECK_EQ(send_text(weir_client_conn(w->cl[0]), "a"), WEIR_OK);
        CHECK_EQ(send_text(weir_server_conn(w->sv, ev.client), "b"), WEIR_OK);
        run(w, 30000);
        CHECK(got_text(weir_client_conn(w->cl[0]), "b"));
        CHECK(got_text(weir_server_conn(w->sv, ev.client), "a"));
    }
    return ev.client;
}

static int client_is_at(const world *w, uint32_t client, const uint8_t *addr)
{
    size_t alen;
    const uint8_t *a = weir_server_client_addr(w->sv, client, &alen);
    return a != NULL && alen == 4 && memcmp(a, addr, 4) == 0;
}

/* The server goes on sending to the address where the client connected. When what the client sends comes from another
 * one, it arrives, and the client soon hears that the connection is over, whether it has a lot to say or only its
 * keepalives. It comes back from there with the token that it has. */
static void test_a_new_address_ends_the_connection(void)
{
    int busy;
    for (busy = 0; busy < 2; busy++) {
        world w;
        uint8_t before[4];
        weir_server_event ev[4];
        weir_event last;
        uint32_t client = world_open_connected(&w, 5001);
        uint64_t start = w.now;
        int unread = 0;
        memcpy(before, w.addr[0], 4);
        w.addr[0][3] = 99;
        while (weir_client_state(w.cl[0]) == WEIR_CLIENT_CONNECTED && w.now < start + 1000000) {
            CHECK_EQ(unread, 0);
            if (busy) CHECK_EQ(send_text(weir_client_conn(w.cl[0]), "moved"), WEIR_OK);
            CHECK_EQ(send_text(weir_server_conn(w.sv, client), "news"), WEIR_OK);
            run(&w, 10000);
            CHECK(client_is_at(&w, client, before));
            unread = busy && !got_text(weir_server_conn(w.sv, client), "moved");
        }
        CHECK(w.now <= start + (busy ? 100000 : 300000)); /* the keepalive is due after 200 ms */
        CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CLOSED);
        CHECK_EQ(weir_client_next_timeout(w.cl[0]), WEIR_NO_TIME);
        last.type = 0;
        while (weir_poll(weir_client_conn(w.cl[0]), &last, 1) == 1) CHECK(last.type != WEIR_EV_MESSAGE);
        CHECK_EQ(last.type, WEIR_EV_MOVED);
        client_back(&w, 0);
        CHECK(connect_within(&w, 0, 1000000));
        CHECK_EQ(weir_server_poll(w.sv, ev, 4), 2);
        CHECK_EQ(ev[0].type, WEIR_SV_DISCONNECTED);
        CHECK_EQ(ev[0].client, client);
        CHECK_EQ(ev[0].reason, WEIR_DC_REPLACED);
        CHECK_EQ(ev[1].type, WEIR_SV_CONNECTED);
        CHECK(client_is_at(&w, ev[1].client, w.addr[0]));
        world_close(&w);
    }
}

/* Whoever sees a client's datagrams can send them on from elsewhere, and what the server answers there on to the
 * client. The client hears from the server all the same, and nothing ends. */
static void test_a_copied_datagram_ends_nothing(void)
{
    static const uint8_t elsewhere[4] = {9, 9, 9, 9};
    int busy;
    for (busy = 0; busy < 2; busy++) {
        world w;
        uint8_t buf[MTU], reply[MTU], to[WEIR_ADDR_MAX];
        uint32_t client = world_open_connected(&w, 5002), who;
        size_t n, rn;
        int i, told = 0, got = 0;
        for (i = 0; i < 500; i++) {
            w.now += 10000;
            if (busy) {
                CHECK_EQ(send_text(weir_client_conn(w.cl[0]), "up"), WEIR_OK);
                CHECK_EQ(send_text(weir_server_conn(w.sv, client), "down"), WEIR_OK);
            }
            while ((n = weir_client_emit(w.cl[0], buf, sizeof buf, w.now)) > 0) {
                CHECK_EQ(weir_server_recv(w.sv, buf, n, elsewhere, 4, w.now, w.wall_s, reply, MTU, &rn), WEIR_OK);
                CHECK(rn > 0 && rn < 32);
                CHECK_EQ(weir_client_recv(w.cl[0], reply, rn, w.now), WEIR_OK);
                told++;
            }
            while ((n = weir_server_emit(w.sv, buf, sizeof buf, to, &rn, &who, w.now)) > 0) {
                CHECK(rn == 4 && memcmp(to, w.addr[0], 4) == 0);
                CHECK_EQ(weir_client_recv(w.cl[0], buf, n, w.now), WEIR_OK);
            }
            got += got_text(weir_client_conn(w.cl[0]), "down");
            got_text(weir_server_conn(w.sv, client), "up");
        }
        CHECK(told >= 20);
        CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CONNECTED);
        CHECK_EQ(got, busy ? 500 : 0);
        world_close(&w);
    }
}

/* CLOSE from either side ends the connection for both; silence ends it by timeout. */
static void test_close_and_timeout(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE];
    weir_server_event ev = {0, 0, 0, 0, 0};
    world_open(&w, 4);
    issue_token(tok, 6001, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    weir_client_close(w.cl[0]);
    CHECK_EQ(send_text(weir_client_conn(w.cl[0]), "x"), WEIR_E_CLOSED);
    run(&w, 100000);
    CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CLOSED);
    {
        weir_server_event d;
        CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, &d), 1);
        CHECK_EQ(d.reason, WEIR_DC_CLOSED);
        CHECK_EQ(d.client, ev.client);
        {
            weir_event evs[4];
            size_t n = weir_poll(weir_server_conn(w.sv, d.client), evs, 4);
            CHECK_EQ(n, 1);
            CHECK_EQ(evs[0].type, WEIR_EV_CLOSED);
        }
        weir_server_release(w.sv, d.client);
    }
    client_close_mem(&w, 0);
    /* server side close */
    issue_token(tok, 6002, w.wall_s + 30, VERSION, 2);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    weir_server_disconnect(w.sv, ev.client);
    run(&w, 100000);
    CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CLOSED);
    {
        weir_server_event d;
        CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, &d), 1);
        CHECK_EQ(d.reason, WEIR_DC_LOCAL);
        weir_server_release(w.sv, d.client);
    }
    client_close_mem(&w, 0);
    /* timeout: the client vanishes while the server has data for it */
    issue_token(tok, 6003, w.wall_s + 30, VERSION, 3);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    client_close_mem(&w, 0);
    CHECK_EQ(send_text(weir_server_conn(w.sv, ev.client), "anyone"), WEIR_OK);
    run(&w, 4000000);
    {
        weir_server_event d;
        CHECK_EQ(sv_events(&w, WEIR_SV_DISCONNECTED, &d), 1);
        CHECK_EQ(d.reason, WEIR_DC_TIMEOUT);
        CHECK_EQ(weir_server_next_timeout(w.sv), WEIR_NO_TIME);
    }
    world_close(&w);
}

/* The handshake carries each side's buffer credit: a client that floods a server with a
 * small buffer is held by flow control, not refused. */
/* However a connection ends, or a try for one, the client hears what became of every message that it gave to weir_send,
 * in any mode, and connects again only then. */
static void test_the_fate_of_every_message_is_known(void)
{
    enum { UNREACHED, REFUSED, GIVEN_UP, MOVED_EARLY, OUT_EARLY, LEFT, OUT, SILENT, MOVED, WAYS };
    static const uint32_t ends[WAYS] = {WEIR_CLIENT_FAILED, WEIR_CLIENT_DENIED, WEIR_CLIENT_CLOSED,
                                        WEIR_CLIENT_FAILED, WEIR_CLIENT_CLOSED, WEIR_CLIENT_CLOSED,
                                        WEIR_CLIENT_CLOSED, WEIR_CLIENT_CLOSED, WEIR_CLIENT_CLOSED};
    int way;
    for (way = 0; way < WAYS; way++) {
        world w;
        uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU], late[MTU], addr[WEIR_ADDR_MAX];
        weir_server_event sev = {0, 0, 0, 0, 0};
        weir_event ev;
        weir_conn *c;
        weir_msg m;
        size_t n, late_len = 0, alen;
        int lost = 0;
        memset(&m, 0, sizeof m);
        world_open(&w, 4);
        issue_token(tok, 5401, way == REFUSED ? w.wall_s - 1 : w.wall_s + 300, VERSION, 1);
        client_open(&w, 0, tok, VERSION);
        c = weir_client_conn(w.cl[0]);
        if (way == MOVED_EARLY || way == OUT_EARLY) { /* the server has made the connection, and the ACCEPT is late */
            n = ask(&w, 0, buf);
            CHECK_EQ(answer_arrives(&w, 0, buf, n), WEIR_OK);
            late_len = ask(&w, 0, late);
        }
        if (way >= LEFT) CHECK(connect_within(&w, 0, 1000000));
        CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &sev), way >= MOVED_EARLY);
        for (m.mode = 0; m.mode < 4; m.mode++) CHECK_EQ(weir_send(c, &m, "?", 1), WEIR_OK);
        CHECK_EQ(weir_client_reconnect(w.cl[0], client_random, w.now), WEIR_E_INVALID);
        if (way == GIVEN_UP || way == LEFT) weir_client_close(w.cl[0]);
        if (way == MOVED_EARLY) CHECK_EQ(send_text(weir_server_conn(w.sv, sev.client), "first"), WEIR_OK);
        if (way == OUT_EARLY || way == OUT) weir_server_disconnect(w.sv, sev.client);
        if (way == MOVED_EARLY || way == OUT_EARLY)
            while ((n = weir_server_emit(w.sv, buf, sizeof buf, addr, &alen, NULL, w.now)) > 0)
                weir_client_recv(w.cl[0], buf, n, w.now);
        if (way == MOVED_EARLY || way == MOVED) memset(w.addr[0], 0x77, 4);
        if (way == UNREACHED || way == SILENT)
            while (weir_client_state(w.cl[0]) <= WEIR_CLIENT_CONNECTED && w.now < 60000000) {
                w.now += 10000;
                weir_client_emit(w.cl[0], buf, sizeof buf, w.now);
            }
        else if (way != GIVEN_UP && way != OUT_EARLY) run(&w, 500000);
        if (late_len > 0) CHECK_EQ(weir_client_recv(w.cl[0], late, late_len, w.now), WEIR_E_DROPPED);
        CHECK_EQ(weir_client_state(w.cl[0]), ends[way]);
        CHECK_EQ(weir_client_emit(w.cl[0], buf, sizeof buf, w.now + 1000000), 0);
        CHECK_EQ(weir_client_next_timeout(w.cl[0]), UINT64_MAX);
        CHECK_EQ(send_text(c, "late"), WEIR_E_CLOSED);
        while (weir_client_reconnect(w.cl[0], client_random, w.now) != WEIR_OK && lost < 9) {
            CHECK_EQ(weir_poll(c, &ev, 1), 1);
            lost += ev.type == WEIR_EV_LOST;
        }
        CHECK_EQ(lost, 4);
        CHECK_EQ(weir_client_state(w.cl[0]), WEIR_CLIENT_CONNECTING);
        world_close(&w);
    }
}

static void test_handshake_credit(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], payload[1000];
    weir_server_event ev = {0, 0, 0, 0, 0};
    weir_stats st;
    weir_signals sg;
    int i;
    world_open(&w, 4);
    issue_token(tok, 9101, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    weir_signals_get(weir_client_conn(w.cl[0]), &sg);
    CHECK(sg.credit_bytes >= 256u * 1024u * 7 / 8 - 1000); /* the server's recv_bytes, not the 64 KB guess */
    memset(payload, 1, sizeof payload);
    for (i = 0; i < 400; i++)
        if (send_text(weir_client_conn(w.cl[0]), "") == WEIR_E_NOSPACE) break;
    world_close(&w);
    world_open_holding(&w, 2, 16384);
    issue_token(tok, 9102, w.wall_s + 30, VERSION, 2);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    weir_signals_get(weir_client_conn(w.cl[0]), &sg);
    CHECK(sg.credit_bytes <= 16384);
    {
        weir_msg m;
        memset(&m, 0, sizeof m);
        m.mode = WEIR_RELIABLE_ORDERED;
        for (i = 0; i < 60; i++) CHECK_EQ(weir_send(weir_client_conn(w.cl[0]), &m, payload, sizeof payload), WEIR_OK);
    }
    run(&w, 300000);
    weir_stats_get(weir_server_conn(w.sv, ev.client), &st);
    CHECK_EQ(st.packets_refused, 0);
    weir_signals_get(weir_client_conn(w.cl[0]), &sg);
    CHECK_EQ(sg.flow_blocked, 1);
    world_close(&w);
}

/* The server learns what the client can hold whenever it connects: the first time, when it comes back, and when it has
 * started over with another token and can hold more. */
static void test_client_credit(void)
{
    static const uint32_t holds[3] = {16384, 16384, 32768};
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE];
    weir_server_event ev;
    weir_signals sg;
    int i;
    world_open(&w, 4);
    for (i = 0; i < 3; i++) {
        issue_token(tok, 9201, w.wall_s + 30, VERSION, (uint8_t)i);
        if (i == 1) client_back(&w, 0);
        else client_open_holding(&w, 0, tok, VERSION, holds[i]);
        CHECK(connect_within(&w, 0, 1000000));
        CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
        weir_signals_get(weir_server_conn(w.sv, ev.client), &sg);
        CHECK_EQ(sg.credit_bytes, holds[i] / 8 * 7);
    }
    world_close(&w);
}

/* Unordered ones on lane 0, ordered ones on lane 1. */
static int send_long(weir_conn *c, uint32_t mode, size_t len, uint64_t tag)
{
    static const uint8_t bytes[15000] = {0};
    weir_msg m;
    memset(&m, 0, sizeof m);
    m.mode = mode;
    m.lane = mode == WEIR_RELIABLE_ORDERED;
    m.tag = tag;
    return weir_send(c, &m, bytes, len);
}

/* The next message c got: its length, or -1. */
static int64_t got_length(weir_conn *c)
{
    weir_event ev;
    while (weir_poll(c, &ev, 1) > 0)
        if (ev.type == WEIR_EV_MESSAGE) return ev.length;
    return -1;
}

/* A reliable message longer than the peer can ever hold is refused, by either side; one that fits exactly arrives. */
static void test_too_long_for_the_peer(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE];
    weir_server_event ev = {0, 0, 0, 0, 0};
    weir_conn *c[2];
    int i;
    world_open_holding(&w, 4, 16384);
    issue_token(tok, 9301, w.wall_s + 30, VERSION, 1);
    client_open_holding(&w, 0, tok, VERSION, 16384);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    c[0] = weir_client_conn(w.cl[0]);
    c[1] = weir_server_conn(w.sv, ev.client);
    for (i = 0; i < 2; i++) {
        CHECK_EQ(send_long(c[i], WEIR_RELIABLE_ORDERED, 14337, 1), WEIR_E_TOOBIG);
        CHECK_EQ(send_long(c[i], WEIR_RELIABLE_UNORDERED, 14337, 2), WEIR_E_TOOBIG);
        CHECK_EQ(send_long(c[i], WEIR_RELIABLE_ORDERED, 14336, 3), WEIR_OK);
        run(&w, 1000000);
        CHECK_EQ(got_length(c[i ^ 1]), 14336);
    }
    world_close(&w);
}

/* A request that found no room is due again at once, not a retry later. */
static void test_request_without_room(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU];
    world_open(&w, 1);
    issue_token(tok, 9401, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    CHECK_EQ(weir_client_emit(w.cl[0], NULL, 0, w.now), 0);
    CHECK_EQ(weir_client_next_timeout(w.cl[0]), w.now + 1000);
    w.now += 1000;
    CHECK(weir_client_emit(w.cl[0], buf, sizeof buf, w.now) > 0);
    CHECK(weir_client_next_timeout(w.cl[0]) > w.now + 1000);
    world_close(&w);
}

/* Queued before the client knew what the server holds, it is lost once connected, and nothing waits for it. */
static void test_too_long_before_connected(void)
{
    static const uint32_t mode[2] = {WEIR_RELIABLE_UNORDERED, WEIR_RELIABLE_ORDERED};
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE];
    weir_server_event sev = {0, 0, 0, 0, 0};
    weir_event ev[8];
    weir_signals sg;
    weir_conn *c;
    int i, got = 0;
    world_open_holding(&w, 4, 16384);
    issue_token(tok, 9302, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    c = weir_client_conn(w.cl[0]);
    for (i = 0; i < 2; i++) {
        CHECK_EQ(send_long(c, mode[i], 100, 1), WEIR_OK);
        CHECK_EQ(send_long(c, mode[i], 14337, 2), WEIR_OK);
        CHECK_EQ(send_long(c, mode[i], 200, 3), WEIR_OK);
    }
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &sev), 1);
    CHECK_EQ(weir_poll(c, ev, 8), 2);
    for (i = 0; i < 2; i++) {
        CHECK_EQ(ev[i].type, WEIR_EV_LOST);
        CHECK_EQ(ev[i].tag, 2);
        CHECK_EQ(ev[i].mode, mode[i]);
    }
    weir_signals_get(c, &sg);
    CHECK(sg.unsent_bytes <= 600);
    for (i = 0; i < 100; i++) CHECK_EQ(send_long(c, WEIR_RELIABLE_ORDERED, 300, 4), WEIR_OK);
    c = weir_server_conn(w.sv, sev.client);
    for (i = 0; i < 200; i++) {
        run(&w, 10000);
        while (got_length(c) > 0) got++;
    }
    CHECK_EQ(got, 4 + 100);
    world_close(&w);
}

/* CE marks on what the server receives come back to the client in acks. */
static void test_server_ecn(void)
{
    world w;
    uint8_t tok[WEIR_TOKEN_SIZE], buf[MTU], reply[MTU], addr[WEIR_ADDR_MAX];
    weir_server_event ev = {0, 0, 0, 0, 0};
    weir_signals sg;
    size_t n, rn, alen;
    uint32_t client;
    uint64_t end;
    world_open(&w, 4);
    issue_token(tok, 9001, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    CHECK(connect_within(&w, 0, 1000000));
    CHECK_EQ(sv_events(&w, WEIR_SV_CONNECTED, &ev), 1);
    end = w.now + 2000000;
    while (w.now < end) {
        w.now += 10000;
        if (w.now % 20000 == 0) send_text(weir_client_conn(w.cl[0]), "marked");
        while ((n = weir_client_emit(w.cl[0], buf, sizeof buf, w.now)) > 0) {
            CHECK_EQ(weir_server_recv_ecn(w.sv, buf, n, w.addr[0], 4, WEIR_ECN_CE, w.now, w.wall_s, reply, sizeof reply,
                                          &rn),
                     WEIR_OK);
        }
        while ((n = weir_server_emit(w.sv, buf, sizeof buf, addr, &alen, &client, w.now)) > 0)
            weir_client_recv(w.cl[0], buf, n, w.now);
        weir_poll(weir_server_conn(w.sv, ev.client), NULL, 0);
    }
    weir_signals_get(weir_client_conn(w.cl[0]), &sg);
    CHECK(sg.ecn_ce_permille > 0);
    CHECK(sg.rate_safe_bps < 512000);
    world_close(&w);
}

/* Garbage and stray handshake packets get nothing. */
static void test_junk(void)
{
    world w;
    uint8_t buf[MTU], reply[MTU], tok[WEIR_TOKEN_SIZE];
    size_t rn, n, i;
    world_open(&w, 4);
    for (i = 0; i < 300; i++) {
        size_t len = (i * 37) % MTU + 1;
        size_t k;
        for (k = 0; k < len; k++) buf[k] = (uint8_t)(i * 31 + k * 7);
        buf[0] = (uint8_t)(i % 16); /* every first byte class */
        CHECK(weir_server_recv(w.sv, buf, len, w.addr[0], 4, w.now, w.wall_s, reply, sizeof reply, &rn) != WEIR_OK ||
              rn == 0);
    }
    /* a genuine request padded short */
    issue_token(tok, 7001, w.wall_s + 30, VERSION, 1);
    client_open(&w, 0, tok, VERSION);
    n = weir_client_emit(w.cl[0], buf, sizeof buf, w.now);
    CHECK_EQ(n, WEIR_REQUEST_SIZE);
    CHECK_EQ(weir_server_recv(w.sv, buf, n - 1, w.addr[0], 4, w.now, w.wall_s, reply, sizeof reply, &rn), WEIR_OK);
    CHECK_EQ(rn, 0);
    world_close(&w);
}

/* An error leaves no answer: whoever calls looks at the length of the answer alone. */
static void test_an_error_leaves_no_answer(void)
{
    world w;
    uint8_t buf[MTU] = {0}, reply[MTU];
    size_t rn = 77;
    world_open(&w, 1);
    CHECK_EQ(weir_server_recv(w.sv, buf, 1, w.addr[0], 4, w.now, w.wall_s, reply, MTU - 1, &rn), WEIR_E_INVALID);
    CHECK_EQ(rn, 0);
    world_close(&w);
}

/* No more than requests_per_second CHALLENGEs go to one address, whether for a REQUEST or for a RESPONSE with a cookie
 * for another address. */
static void test_rate_limit(void)
{
    int t;
    for (t = 0; t < 2; t++) {
        world w;
        uint8_t buf[MTU], reply[MTU], tok[WEIR_TOKEN_SIZE];
        size_t rn, n;
        int answered = 0, i;
        world_open(&w, 4);
        issue_token(tok, 8001, w.wall_s + 30, VERSION, 1);
        client_open(&w, 0, tok, VERSION);
        if (t) {
            n = ask(&w, 0, reply);
            CHECK_EQ(answer_arrives(&w, 0, reply, n), WEIR_OK);
            w.addr[0][3] = 99;
        }
        n = weir_client_emit(w.cl[0], buf, sizeof buf, w.now);
        for (i = 0; i < 150; i++) {
            CHECK_EQ(weir_server_recv(w.sv, buf, n, w.addr[0], 4, w.now, w.wall_s, reply, sizeof reply, &rn), WEIR_OK);
            answered += rn > 0;
        }
        CHECK_EQ(answered, 100);
        w.now += 1000000;
        CHECK_EQ(weir_server_recv(w.sv, buf, n, w.addr[0], 4, w.now, w.wall_s, reply, sizeof reply, &rn), WEIR_OK);
        CHECK(rn > 0 && reply[0] == WEIR_HS_CHALLENGE);
        world_close(&w);
    }
}

int main(void)
{
    test_connect();
    test_each_connection_has_its_own_keys();
    test_an_answer_is_for_one_try();
    test_a_second_challenge_changes_nothing();
    test_a_restart_repeats_no_nonce();
    test_send_before_connected();
    test_lossy_handshake();
    test_a_request_alone_connects_nobody();
    test_a_response_from_elsewhere_connects_nobody();
    test_an_altered_response_connects_nobody();
    test_the_address_changes_on_the_way_in();
    test_another_address_gives_no_more_time();
    test_the_address_changes_after_the_first_data();
    test_back_to_a_full_server();
    test_a_response_connects_once();
    test_a_response_is_remembered();
    test_a_token_brings_its_client_back();
    test_how_long_a_token_is_good();
    test_a_token_is_for_one_client();
    test_thrown_out_stays_out();
    test_another_token_replaces_the_first();
    test_a_replaced_client_is_told();
    test_only_the_last_replaced_are_told();
    test_a_late_answer_connects_nobody();
    test_denials();
    test_a_new_address_ends_the_connection();
    test_a_copied_datagram_ends_nothing();
    test_close_and_timeout();
    test_the_fate_of_every_message_is_known();
    test_server_ecn();
    test_handshake_credit();
    test_client_credit();
    test_too_long_for_the_peer();
    test_too_long_before_connected();
    test_request_without_room();
    test_junk();
    test_an_error_leaves_no_answer();
    test_rate_limit();
    return check_done("test_handshake");
}
