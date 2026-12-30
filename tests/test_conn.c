/* Lossless loopback tests of the connection semantics. The sim is not used here;
 * datagrams are handed over directly so each case can control delivery order. */
#include <stdlib.h>
#include <string.h>

#include "../proto/weir_internal.h"
#include "check.h"

#define MTU 1200

static int sendx(weir_conn *c, uint32_t lane, uint32_t mode, const void *data, size_t len, uint64_t tag, uint32_t slot,
                 uint64_t deadline)
{
    weir_msg m;
    memset(&m, 0, sizeof m);
    m.lane = lane;
    m.mode = mode;
    m.tag = tag;
    m.slot = slot;
    m.deadline_us = deadline;
    return weir_send(c, &m, data, len);
}

/* Sends on lane 0 with no slot or deadline. */
static int send1(weir_conn *c, uint32_t mode, const void *data, size_t len, uint64_t tag)
{
    weir_msg m;
    memset(&m, 0, sizeof m);
    m.mode = mode;
    m.tag = tag;
    return weir_send(c, &m, data, len);
}

/* What the budget says to messages like that. */
static weir_budget budget_for(weir_conn *c, uint64_t now, uint32_t lane, uint32_t mode, size_t len)
{
    weir_msg m;
    weir_budget b;
    memset(&m, 0, sizeof m);
    m.lane = lane;
    m.mode = mode;
    weir_budget_get(c, now, &m, len, &b);
    return b;
}

/* C99 has no aligned_alloc; over-allocate and keep the original pointer for free(). */
static void *alloc16(size_t size, void **raw)
{
    uint8_t *p = (uint8_t *)malloc(size + 16);
    *raw = p;
    return p ? (void *)(((uintptr_t)p + 15u) & ~(uintptr_t)15u) : NULL;
}

typedef struct pair {
    weir_conn *a;
    weir_conn *b;
    void *ma;
    void *mb;
    uint64_t now;
    weir_config cfg;
} pair;

static void cfg_for(weir_config *cfg, uint8_t who)
{
    weir_config_default(cfg);
    cfg->mtu = MTU;
    cfg->local_cid_len = 8;
    cfg->remote_cid_len = 8;
    memset(cfg->local_cid, who, 8);
    memset(cfg->remote_cid, who ^ 1u, 8);
    memset(cfg->send_key, who, 32);
    memset(cfg->recv_key, who ^ 1u, 32);
    /* these cases move many datagrams at one instant; pacing has its own cases */
    cfg->initial_rate_bps = cfg->min_rate_bps = 800000000;
    cfg->pacing_quantum_us = 1000000;
}

/* Seals a hand-built packet in place as its sender would; returns the new length. */
static size_t seal_pkt(const weir_config *sender, uint8_t *pkt, size_t hdr, size_t len, uint64_t pn)
{
    const weir_crypto *cr = weir_crypto_default();
    uint8_t nonce[12] = {0};
    uint32_t i;
    for (i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(pn >> (8u * (7 - i)));
    cr->seal(cr->ctx, sender->send_key, nonce, pkt, hdr, pkt + hdr, len - hdr, pkt + hdr, pkt + len);
    return len + 16;
}

/* Opens an emitted packet with the receiver's key; returns the frame bytes in frames. */
static size_t open_pkt(const weir_config *receiver, const uint8_t *pkt, size_t len, uint8_t *frames)
{
    const weir_crypto *cr = weir_crypto_default();
    uint8_t nonce[12] = {0};
    uint32_t pn_len = (pkt[0] & WEIR_FIRST_PN_MASK) + 1, i;
    size_t hdr = 1u + receiver->local_cid_len + pn_len;
    uint64_t pn = weir_pn_read(pkt + 1 + receiver->local_cid_len, pn_len);
    for (i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(pn >> (8u * (7 - i)));
    CHECK(len >= hdr + 16);
    CHECK(cr->open(cr->ctx, receiver->recv_key, nonce, pkt, hdr, pkt + hdr, len - hdr - 16, pkt + len - 16, frames) ==
          0);
    return len - hdr - 16;
}

static void pair_open_cfg(pair *p, const weir_config *ca, const weir_config *cb)
{
    size_t sa = weir_conn_size(ca), sb = weir_conn_size(cb);
    CHECK(sa > 0 && sb > 0);
    void *ma = alloc16(sa, &p->ma);
    void *mb = alloc16(sb, &p->mb);
    p->now = 1000000;
    p->a = weir_conn_init(ma, sa, ca, p->now);
    p->b = weir_conn_init(mb, sb, cb, p->now);
    CHECK(p->a && p->b);
    p->cfg = *ca;
}

static void pair_open(pair *p)
{
    weir_config ca, cb;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    pair_open_cfg(p, &ca, &cb);
}

static void pair_close(pair *p)
{
    free(p->ma);
    free(p->mb);
}

/* Moves every pending datagram both ways. Returns the number moved. */
static int pump(pair *p)
{
    uint8_t buf[MTU];
    size_t n;
    int moved = 0;
    while ((n = weir_emit(p->a, buf, sizeof buf, p->now)) > 0) {
        CHECK_EQ(weir_recv(p->b, buf, n, p->now), WEIR_OK);
        moved++;
    }
    while ((n = weir_emit(p->b, buf, sizeof buf, p->now)) > 0) {
        CHECK_EQ(weir_recv(p->a, buf, n, p->now), WEIR_OK);
        moved++;
    }
    return moved;
}

/* Advances time in 1 ms steps, pumping each step. */
static int run(pair *p, uint64_t duration_us)
{
    uint64_t end = p->now + duration_us;
    int moved = 0;
    while (p->now < end) {
        p->now += 1000;
        moved += pump(p);
    }
    return moved;
}

static int count_events(weir_conn *c, uint32_t type, weir_event *out, size_t cap)
{
    weir_event ev[64];
    size_t n, i;
    int count = 0;
    n = weir_poll(c, ev, 64);
    for (i = 0; i < n; i++) {
        if (ev[i].type == type) count++;
        if (out && i < cap) out[i] = ev[i];
    }
    return count;
}

/* B tells A that its last datagram came from a new address. */
static void tell_moved(pair *p, int arrives)
{
    uint8_t d[MTU];
    size_t n = weir_conn_tell_moved(p->b, d, p->now);
    CHECK(n > 0 && n < 32);
    if (arrives) CHECK_EQ(weir_recv(p->a, d, n, p->now), WEIR_OK);
}

static void test_reliable_roundtrip(void)
{
    pair p;
    weir_event ev[8];
    size_t n;
    pair_open(&p);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "one", 3, 1), WEIR_OK);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "two", 3, 2), WEIR_OK);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "", 0, 3), WEIR_OK);
    CHECK_EQ(weir_next_timeout(p.a), 0);
    CHECK_EQ(pump(&p), 1); /* three messages share one packet; the ack is delayed */
    n = weir_poll(p.b, ev, 8);
    CHECK_EQ(n, 3);
    CHECK_EQ(ev[0].type, WEIR_EV_MESSAGE);
    CHECK_EQ(ev[0].mode, WEIR_RELIABLE_ORDERED);
    CHECK_EQ(ev[0].length, 3);
    CHECK(memcmp(weir_recv_base(p.b) + ev[0].offset, "one", 3) == 0);
    CHECK(memcmp(weir_recv_base(p.b) + ev[1].offset, "two", 3) == 0);
    CHECK_EQ(ev[2].length, 0);
    CHECK(weir_next_timeout(p.b) <= p.now + p.cfg.max_ack_delay_us);
    CHECK_EQ(count_events(p.a, WEIR_EV_ACKED, NULL, 0), 0);
    run(&p, p.cfg.max_ack_delay_us + 1000);
    n = weir_poll(p.a, ev, 8);
    CHECK_EQ(n, 3);
    CHECK_EQ(ev[0].type, WEIR_EV_ACKED);
    CHECK_EQ(ev[0].tag, 1);
    CHECK_EQ(ev[1].tag, 2);
    CHECK_EQ(ev[2].tag, 3);
    /* quiet afterwards: no ack ping-pong, no keepalive */
    CHECK_EQ(run(&p, 5000000), 0);
    CHECK_EQ(weir_next_timeout(p.a), UINT64_MAX);
    CHECK_EQ(weir_next_timeout(p.b), UINT64_MAX);
    pair_close(&p);
}

static void test_limits(void)
{
    pair p;
    uint8_t big[WEIR_MAX_FRAGMENTS * 1200];
    weir_config bad;
    pair_open(&p);
    memset(big, 0, sizeof big);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, big, 1200, 0), WEIR_E_TOOBIG);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE_SEQUENCED, big, 1200, 0), WEIR_E_TOOBIG);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, big, sizeof big, 0), WEIR_E_TOOBIG);
    CHECK_EQ(send1(p.a, 4, big, 1, 0), WEIR_E_INVALID);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, NULL, 1, 0), WEIR_E_INVALID);
    CHECK_EQ(weir_emit(p.a, big, MTU - 1, p.now), 0); /* buffer smaller than mtu */
    cfg_for(&bad, 1);
    bad.mtu = 255;
    CHECK_EQ(weir_conn_size(&bad), 0);
    cfg_for(&bad, 1);
    bad.local_cid_len = 9;
    CHECK_EQ(weir_conn_size(&bad), 0);
    {
        void *raw;
        size_t size = weir_conn_size(&p.cfg);
        uint8_t *mem = (uint8_t *)alloc16(size + 16, &raw);
        CHECK(weir_conn_init(mem + 1, size, &p.cfg, 0) == NULL); /* misaligned */
        free(raw);
    }
    pair_close(&p);
}

static void test_drops(void)
{
    pair p;
    uint8_t pkt[64];
    size_t n;
    pair_open(&p);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "x", 1, 0), WEIR_OK);
    n = weir_emit(p.a, pkt, sizeof pkt, p.now);
    CHECK(n == 0); /* cap below mtu refused */
    {
        uint8_t full[MTU];
        n = weir_emit(p.a, full, sizeof full, p.now);
        CHECK(n > 0 && n < sizeof pkt);
        memcpy(pkt, full, n);
    }
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_OK);
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_E_DROPPED); /* duplicate */
    pkt[0] = (uint8_t)(pkt[0] | WEIR_FIRST_KEY_PHASE);
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_E_DROPPED); /* reserved key phase */
    pkt[0] = WEIR_FIRST_LONG;
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_E_DROPPED); /* handshake form reserved */
    pkt[0] = 0x16;                                           /* DTLS first byte */
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_E_DROPPED);
    pkt[0] = WEIR_FIRST_SHORT;
    pkt[3] ^= 0xff; /* wrong connection id */
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_E_DROPPED);
    pkt[3] ^= 0xff;
    CHECK_EQ(weir_recv(p.b, pkt, 1 + 8, p.now), WEIR_E_DROPPED); /* truncated before pn */
    CHECK_EQ(weir_recv(p.b, pkt, 0, p.now), WEIR_E_DROPPED);
    CHECK_EQ(count_events(p.b, WEIR_EV_MESSAGE, NULL, 0), 1);
    pair_close(&p);
}

static void test_unknown_frame_is_skipped(void)
{
    pair p;
    uint8_t pkt[48], out[MTU], frames[MTU];
    size_t n, pos = 0;
    pair_open(&p);
    pkt[pos++] = WEIR_FIRST_SHORT; /* pn length 1 */
    memcpy(pkt + pos, p.cfg.remote_cid, 8);
    pos += 8;
    pkt[pos++] = 0;    /* pn 0 */
    pkt[pos++] = 0x7f; /* unknown frame type */
    pkt[pos++] = 3;
    pkt[pos++] = 'a';
    pkt[pos++] = 'b';
    pkt[pos++] = 'c';
    pkt[pos++] = WEIR_FR_PING;
    pkt[pos++] = 0;
    pkt[pos++] = WEIR_FR_PADDING;
    pkt[pos++] = 2;
    pkt[pos++] = 0;
    pkt[pos++] = 0;
    n = seal_pkt(&p.cfg, pkt, 1 + 8 + 1, pos, 0);
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_OK);
    CHECK(weir_next_timeout(p.b) <= p.now + p.cfg.max_ack_delay_us);
    p.now += p.cfg.max_ack_delay_us;
    n = weir_emit(p.b, out, sizeof out, p.now);
    CHECK(n > 1 + 8 + 1 + 16);
    CHECK_EQ(out[0] & WEIR_FIRST_SHORT_MASK, WEIR_FIRST_SHORT);
    CHECK(open_pkt(&p.cfg, out, n, frames) > 0);
    CHECK_EQ(frames[0], WEIR_FR_ACK);
    CHECK_EQ(weir_emit(p.b, out, sizeof out, p.now), 0);
    /* a truncated frame length is malformed */
    pkt[9] = 1; /* pn 1 */
    pkt[pos - 1] = 9;
    n = seal_pkt(&p.cfg, pkt, 1 + 8 + 1, pos, 1);
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_E_DROPPED);
    pair_close(&p);
}

/* Every datagram is authenticated: a wrong key, a flipped ciphertext byte, a flipped tag
 * byte and a missing tag are all dropped without side effects. */
static void test_aead(void)
{
    pair p;
    weir_config ca, cb;
    weir_stats st;
    uint8_t pkt[MTU], tmp[MTU];
    size_t n;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    cb.recv_key[5] ^= 1;
    pair_open_cfg(&p, &ca, &cb);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "x", 1, 7), WEIR_OK);
    n = weir_emit(p.a, pkt, sizeof pkt, p.now);
    CHECK(n > 16);
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_E_DROPPED); /* wrong key */
    memcpy(tmp, pkt, n);
    tmp[n - 17] ^= 1;
    CHECK_EQ(weir_recv(p.b, tmp, n, p.now), WEIR_E_DROPPED);
    pair_close(&p);
    pair_open(&p);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "x", 1, 7), WEIR_OK);
    n = weir_emit(p.a, pkt, sizeof pkt, p.now);
    memcpy(tmp, pkt, n);
    tmp[n - 17] ^= 1; /* ciphertext */
    CHECK_EQ(weir_recv(p.b, tmp, n, p.now), WEIR_E_DROPPED);
    memcpy(tmp, pkt, n);
    tmp[n - 1] ^= 1; /* tag */
    CHECK_EQ(weir_recv(p.b, tmp, n, p.now), WEIR_E_DROPPED);
    CHECK_EQ(weir_recv(p.b, pkt, n - 16, p.now), WEIR_E_DROPPED); /* tag cut off */
    weir_stats_get(p.b, &st);
    CHECK_EQ(st.packets_dropped, 3);
    CHECK_EQ(st.packets_received, 0);
    CHECK_EQ(count_events(p.b, WEIR_EV_MESSAGE, NULL, 0), 0);
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_OK); /* untouched: accepted */
    CHECK_EQ(count_events(p.b, WEIR_EV_MESSAGE, NULL, 0), 1);
    pair_close(&p);
}

static size_t emit_one(weir_conn *c, uint8_t *buf, uint64_t now)
{
    size_t n = weir_emit(c, buf, MTU, now);
    CHECK(n > 0);
    return n;
}

static void test_reordering_semantics(void)
{
    pair p;
    uint8_t p1[MTU], p2[MTU];
    size_t n1, n2;
    weir_event ev[8];
    pair_open(&p);

    /* unreliable sequenced: an older sequence number arriving late is dropped */
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE_SEQUENCED, "a", 1, 0), WEIR_OK);
    n1 = emit_one(p.a, p1, p.now);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE_SEQUENCED, "b", 1, 0), WEIR_OK);
    n2 = emit_one(p.a, p2, p.now);
    CHECK_EQ(weir_recv(p.b, p2, n2, p.now), WEIR_OK);
    CHECK_EQ(weir_recv(p.b, p1, n1, p.now), WEIR_OK);
    CHECK_EQ(weir_poll(p.b, ev, 8), 1);
    CHECK(memcmp(weir_recv_base(p.b) + ev[0].offset, "b", 1) == 0);

    /* reliable unordered: delivered as they arrive */
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, "c", 1, 0), WEIR_OK);
    n1 = emit_one(p.a, p1, p.now);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, "d", 1, 0), WEIR_OK);
    n2 = emit_one(p.a, p2, p.now);
    CHECK_EQ(weir_recv(p.b, p2, n2, p.now), WEIR_OK);
    CHECK_EQ(weir_recv(p.b, p1, n1, p.now), WEIR_OK);
    CHECK_EQ(weir_poll(p.b, ev, 8), 2);
    CHECK(memcmp(weir_recv_base(p.b) + ev[0].offset, "d", 1) == 0);
    CHECK(memcmp(weir_recv_base(p.b) + ev[1].offset, "c", 1) == 0);

    /* reliable ordered: held until the gap is filled */
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "e", 1, 0), WEIR_OK);
    n1 = emit_one(p.a, p1, p.now);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "f", 1, 0), WEIR_OK);
    n2 = emit_one(p.a, p2, p.now);
    CHECK_EQ(weir_recv(p.b, p2, n2, p.now), WEIR_OK);
    CHECK_EQ(weir_poll(p.b, ev, 8), 0);
    CHECK_EQ(weir_recv(p.b, p1, n1, p.now), WEIR_OK);
    CHECK_EQ(weir_poll(p.b, ev, 8), 2);
    CHECK(memcmp(weir_recv_base(p.b) + ev[0].offset, "e", 1) == 0);
    CHECK(memcmp(weir_recv_base(p.b) + ev[1].offset, "f", 1) == 0);
    pair_close(&p);
}

static void test_loss_notify_and_pto(void)
{
    pair p;
    uint8_t buf[MTU];
    weir_event ev[8];
    weir_stats st;
    size_t n, i;
    pair_open(&p);

    /* an unreliable message whose packet vanishes is reported lost once later packets are acked */
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 77), WEIR_OK);
    n = emit_one(p.a, buf, p.now); /* dropped on the floor */
    for (i = 0; i < 3; i++) {
        p.now += 1000;
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 100 + i), WEIR_OK);
        n = emit_one(p.a, buf, p.now);
        CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
    }
    run(&p, p.cfg.max_ack_delay_us + 2000);
    n = weir_poll(p.a, ev, 8);
    CHECK_EQ(n, 4);
    for (i = 0; i < 3; i++) { /* acks arrive in send order, the loss is reported after them */
        CHECK_EQ(ev[i].type, WEIR_EV_ACKED);
        CHECK_EQ(ev[i].tag, 100 + i);
    }
    CHECK_EQ(ev[3].type, WEIR_EV_LOST);
    CHECK_EQ(ev[3].tag, 77);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.packets_lost, 1);
    CHECK_EQ(st.packets_acked, 3);
    CHECK(st.smoothed_rtt_us > 0 && st.smoothed_rtt_us < 20000);

    /* a lone reliable packet lost with nothing after it is recovered by the PTO probe */
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "lonely", 6, 5), WEIR_OK);
    n = emit_one(p.a, buf, p.now); /* dropped */
    CHECK(weir_next_timeout(p.a) > p.now && weir_next_timeout(p.a) < p.now + 2000000);
    run(&p, 2000000);
    n = weir_poll(p.a, ev, 8);
    CHECK_EQ(n, 1);
    CHECK_EQ(ev[0].type, WEIR_EV_ACKED);
    CHECK_EQ(ev[0].tag, 5);
    n = weir_poll(p.b, ev, 8);
    CHECK_EQ(n, 4);
    CHECK_EQ(ev[3].length, 6);
    CHECK(memcmp(weir_recv_base(p.b) + ev[3].offset, "lonely", 6) == 0);
    weir_stats_get(p.a, &st);
    CHECK(st.pto_count >= 1);
    CHECK_EQ(st.queued_bytes, 0);
    pair_close(&p);
}

static void test_backpressure(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t data[1000];
    weir_event ev[8];
    int sent = 0;
    cfg_for(&ca, 0xB0);
    cfg_for(&cb, 0xB1);
    ca.send_bytes = 4096;
    ca.max_messages = 4;
    pair_open_cfg(&p, &ca, &cb);
    memset(data, 7, sizeof data);
    while (send1(p.a, WEIR_RELIABLE_ORDERED, data, sizeof data, (uint64_t)sent) == WEIR_OK) sent++;
    CHECK_EQ(sent, 4);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, data, sizeof data, 99), WEIR_E_NOSPACE);
    run(&p, p.cfg.max_ack_delay_us + 2000);
    CHECK_EQ(count_events(p.a, WEIR_EV_ACKED, NULL, 0), 4);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, data, sizeof data, 99), WEIR_OK);
    run(&p, p.cfg.max_ack_delay_us + 2000);
    CHECK_EQ(weir_poll(p.a, ev, 8), 1);
    CHECK_EQ(ev[0].tag, 99);
    CHECK_EQ(count_events(p.b, WEIR_EV_MESSAGE, NULL, 0), 5);
    pair_close(&p);
}

static void test_fragmentation(void)
{
    pair p;
    uint8_t data[5000];
    weir_event ev[4];
    size_t i;
    pair_open(&p);
    for (i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 13 + 1);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, data, sizeof data, 1), WEIR_OK);
    CHECK(pump(&p) >= 5); /* at least five fragments */
    CHECK_EQ(weir_poll(p.b, ev, 4), 1);
    CHECK_EQ(ev[0].length, sizeof data);
    CHECK(memcmp(weir_recv_base(p.b) + ev[0].offset, data, sizeof data) == 0);
    pair_close(&p);
}

/* Polls until empty, counting events of one type. */
static int drain(weir_conn *c, uint32_t type)
{
    weir_event ev[64];
    size_t n, i;
    int count = 0;
    while ((n = weir_poll(c, ev, 64)) > 0)
        for (i = 0; i < n; i++) count += ev[i].type == type;
    return count;
}

static void test_spurious_loss(void)
{
    pair p;
    uint8_t pk[4][MTU], buf[MTU];
    size_t n[4], m, i;
    weir_event ev[8];
    weir_stats st;
    pair_open(&p);
    for (i = 0; i < 4; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
        n[i] = emit_one(p.a, pk[i], p.now);
    }
    /* packet 0 is delayed; the three behind it arrive and trip the packet threshold */
    for (i = 1; i < 4; i++) CHECK_EQ(weir_recv(p.b, pk[i], n[i], p.now), WEIR_OK);
    p.now += p.cfg.max_ack_delay_us;
    m = emit_one(p.b, buf, p.now);
    CHECK_EQ(weir_recv(p.a, buf, m, p.now), WEIR_OK);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.packets_lost, 1);
    CHECK_EQ(st.packets_acked, 3);
    CHECK_EQ(weir_next_timeout(p.a), 0); /* its chunk is queued for resend */
    /* then packet 0 arrives after all: the resend is withdrawn and the loss counted as spurious */
    CHECK_EQ(weir_recv(p.b, pk[0], n[0], p.now), WEIR_OK);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 4);
    m = emit_one(p.b, buf, p.now);
    CHECK_EQ(weir_recv(p.a, buf, m, p.now), WEIR_OK);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.packets_lost_spurious, 1);
    CHECK_EQ(weir_emit(p.a, buf, MTU, p.now), 0);
    CHECK_EQ(weir_poll(p.a, ev, 8), 4);
    for (i = 0; i < 4; i++) CHECK_EQ(ev[i].type, WEIR_EV_ACKED);
    CHECK_EQ(ev[0].tag, 1);
    CHECK_EQ(ev[2].tag, 3);
    CHECK_EQ(ev[3].tag, 0);
    /* the same reordering again is now within the adapted thresholds */
    for (i = 0; i < 4; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 10 + i), WEIR_OK);
        n[i] = emit_one(p.a, pk[i], p.now);
    }
    for (i = 1; i < 4; i++) CHECK_EQ(weir_recv(p.b, pk[i], n[i], p.now), WEIR_OK);
    p.now += p.cfg.max_ack_delay_us;
    m = emit_one(p.b, buf, p.now);
    CHECK_EQ(weir_recv(p.a, buf, m, p.now), WEIR_OK);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.packets_lost, 1);
    CHECK_EQ(weir_recv(p.b, pk[0], n[0], p.now), WEIR_OK);
    run(&p, p.cfg.max_ack_delay_us + 2000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 4);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 4);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.packets_lost, 1);
    CHECK_EQ(st.packets_lost_spurious, 1);
    pair_close(&p);
}

/* Sends datagrams at once, of which the first arrive: a queue that is too short drops the last.
 * Returns the length of the last one dropped, which is left in lost. */
static size_t burst(pair *p, size_t count, size_t arrive, uint8_t *lost)
{
    static const uint8_t payload[1000] = {0};
    uint8_t buf[MTU];
    size_t n, i, len = 0;
    p->now += 1000;
    for (i = 0; i < count; i++) CHECK_EQ(send1(p->a, WEIR_UNRELIABLE, payload, sizeof payload, 0), WEIR_OK);
    for (i = 0; (n = weir_emit(p->a, buf, sizeof buf, p->now)) > 0; i++) {
        if (i < arrive) CHECK_EQ(weir_recv(p->b, buf, n, p->now), WEIR_OK);
        else memcpy(lost, buf, len = n);
    }
    CHECK_EQ(i, count);
    while ((n = weir_emit(p->b, buf, sizeof buf, p->now)) > 0) CHECK_EQ(weir_recv(p->a, buf, n, p->now), WEIR_OK);
    drain(p->a, WEIR_EV_ACKED);
    drain(p->b, WEIR_EV_MESSAGE);
    return len;
}

static uint32_t loss_told(const pair *p)
{
    weir_signals sg;
    weir_signals_get(p->a, &sg);
    return sg.loss_permille;
}

/* The first packets of a burst alone would tell of an empty queue. */
static void test_loss_is_told_of_the_whole_burst(void)
{
    pair p;
    uint8_t lost[MTU];
    int i;
    pair_open(&p);
    for (i = 0; i < 4; i++) burst(&p, 128, 96, lost);
    CHECK_EQ(loss_told(&p), 250);
    pair_close(&p);
}

/* A packet that comes when its loss has been told already is none of those counted since. */
static void test_a_late_packet_is_no_gain(void)
{
    pair p;
    uint8_t late[MTU], lost[MTU];
    size_t n;
    int i;
    pair_open(&p);
    n = burst(&p, 200, 199, late);
    burst(&p, 100, 100, lost);
    CHECK_EQ(loss_told(&p), 5);
    CHECK_EQ(weir_recv(p.b, late, n, p.now), WEIR_OK);
    for (i = 0; i < 4; i++) {
        burst(&p, 100, 100, lost);
        CHECK_EQ(loss_told(&p), 0);
    }
    pair_close(&p);
}

static void test_a_sleep_is_no_loss(void)
{
    pair p;
    uint8_t lost[MTU];
    int i;
    pair_open(&p);
    burst(&p, 100, 100, lost);
    burst(&p, 100, 50, lost); /* half of it while falling asleep */
    p.now += 30000000;
    weir_conn_resume(p.a, p.now);
    weir_conn_resume(p.b, p.now);
    for (i = 0; i < 4; i++) {
        burst(&p, 100, 100, lost);
        CHECK_EQ(loss_told(&p), 0);
    }
    pair_close(&p);
}

static void test_tracking_limits(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t pk[4][MTU], buf[MTU];
    size_t n[4], m, i;
    weir_stats st;

    /* every tracked packet in flight: sending stops until a probe evicts the oldest */
    cfg_for(&ca, 0xC0);
    cfg_for(&cb, 0xC1);
    ca.max_sent_packets = 4;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 4; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
        n[i] = emit_one(p.a, pk[i], p.now);
    }
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 4), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, buf, MTU, p.now), 0);
    CHECK(weir_next_timeout(p.a) > p.now && weir_next_timeout(p.a) != UINT64_MAX);
    while (weir_next_timeout(p.a) > p.now) p.now += 1000;
    m = emit_one(p.a, buf, p.now); /* the probe carries the evicted packet's data and the new message */
    CHECK_EQ(weir_recv(p.b, buf, m, p.now), WEIR_OK);
    for (i = 1; i < 4; i++) CHECK_EQ(weir_recv(p.b, pk[i], n[i], p.now), WEIR_OK);
    run(&p, p.cfg.max_ack_delay_us + 2000);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 5);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 5);
    weir_stats_get(p.a, &st);
    CHECK(st.packets_lost >= 1);
    CHECK(st.pto_count >= 1);
    pair_close(&p);

    /* every chunk reference in use: the fifth message waits for an ack */
    cfg_for(&ca, 0xC2);
    cfg_for(&cb, 0xC3);
    ca.max_sent_refs = 4;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 5; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
    m = emit_one(p.a, buf, p.now);
    CHECK_EQ(weir_recv(p.b, buf, m, p.now), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, buf, MTU, p.now), 0);
    CHECK(weir_next_timeout(p.a) > p.now);
    run(&p, 2 * p.cfg.max_ack_delay_us + 4000); /* two ack round trips */
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 5);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 5);
    pair_close(&p);
}

/* What goes without a message while every tracked packet is in flight takes the place of the oldest, and what became
 * of the message in that one is told all the same. */
static void test_a_ping_forgets_no_message(void)
{
    enum { KEEPALIVE, ROTATION, CASES };
    int what, i;
    for (what = 0; what < CASES; what++) {
        pair p;
        weir_config ca, cb;
        uint8_t buf[MTU];
        cfg_for(&ca, 0xC0);
        cfg_for(&cb, 0xC1);
        ca.max_sent_packets = 4;
        ca.keepalive_us = what == KEEPALIVE ? 10000 : 0;
        pair_open_cfg(&p, &ca, &cb);
        CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 1), WEIR_OK);
        run(&p, 2 * p.cfg.max_ack_delay_us);
        CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
        for (i = 0; i < 4; i++) {
            CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 1), WEIR_OK);
            emit_one(p.a, buf, p.now); /* lost */
        }
        if (what == KEEPALIVE) p.now += 10000;
        else CHECK_EQ(weir_conn_rotate_keys(p.a), WEIR_OK);
        emit_one(p.a, buf, p.now);
        run(&p, 1000000);
        CHECK_EQ(drain(p.a, WEIR_EV_LOST), 4);
        pair_close(&p);
    }
}

static void test_reliable_window(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t pk[4][MTU], buf[MTU];
    size_t n[4], m, i;
    weir_stats st;

    /* the window is measured from the oldest unacknowledged message, not the live count */
    cfg_for(&ca, 0xD0);
    cfg_for(&cb, 0xD1);
    ca.reliable_window = cb.reliable_window = 4;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 4; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
        n[i] = emit_one(p.a, pk[i], p.now);
    }
    for (i = 1; i < 4; i++) CHECK_EQ(weir_recv(p.b, pk[i], n[i], p.now), WEIR_OK);
    p.now += p.cfg.max_ack_delay_us;
    m = emit_one(p.b, buf, p.now);
    CHECK_EQ(weir_recv(p.a, buf, m, p.now), WEIR_OK);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 4), WEIR_E_NOSPACE);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, "u", 1, 9), WEIR_OK); /* other modes are unaffected */
    run(&p, 50000);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 4), WEIR_OK);
    run(&p, p.cfg.max_ack_delay_us + 2000);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 6);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 6);
    weir_stats_get(p.b, &st);
    CHECK_EQ(st.packets_refused, 0);
    pair_close(&p);

    /* a peer with a smaller window refuses what does not fit, drops the duplicate, and
     * still receives everything once the head arrives */
    cfg_for(&ca, 0xD2);
    cfg_for(&cb, 0xD3);
    ca.reliable_window = 8;
    cb.reliable_window = 2;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 3; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
        n[i] = emit_one(p.a, pk[i], p.now);
    }
    CHECK_EQ(weir_recv(p.b, pk[1], n[1], p.now), WEIR_OK);
    CHECK_EQ(weir_recv(p.b, pk[2], n[2], p.now), WEIR_E_NOSPACE);
    CHECK_EQ(weir_recv(p.b, pk[2], n[2], p.now), WEIR_E_DROPPED);
    CHECK_EQ(weir_recv(p.b, pk[0], n[0], p.now), WEIR_OK);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 2);
    run(&p, 2000000);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 1);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 3);
    weir_stats_get(p.b, &st);
    CHECK_EQ(st.packets_refused, 1);
    CHECK_EQ(st.packets_dropped, 1);
    pair_close(&p);
}

/* Does a datagram for this receiver carry the first reliable ordered message of a lane? */
static int carries_first(const weir_config *receiver, const uint8_t *pkt, size_t len)
{
    uint8_t frames[MTU];
    size_t n = open_pkt(receiver, pkt, len, frames), at = 0;
    while (at < n) {
        uint8_t type = frames[at++];
        uint64_t body, lane, seq;
        at += weir_varint_read(frames + at, n - at, &body);
        if (type == (WEIR_FR_MSG | WEIR_FR_MSG_ORDERED | WEIR_FR_MSG_RELIABLE)) {
            size_t k = weir_varint_read(frames + at, n - at, &lane);
            weir_varint_read(frames + at + k, n - at - k, &seq);
            if (seq == 0) return 1;
        }
        at += (size_t)body;
    }
    return 0;
}

/* Takes all that B has, one message at a time. Each was sent as one value repeated, and the ordered
 * ones count up. */
static void take_whole(pair *p, uint32_t *ordered)
{
    weir_event ev;
    while (weir_poll(p->b, &ev, 1) == 1) {
        const uint8_t *m = weir_recv_base(p->b) + ev.offset;
        uint32_t same = 0;
        while (same < ev.length && m[same] == m[0]) same++;
        CHECK_EQ(same, ev.length);
        if (ev.mode == WEIR_RELIABLE_ORDERED) CHECK_EQ(m[0], (*ordered)++);
    }
}

/* A message that waits for its acknowledgment holds its own bytes and no more. What was sent after it
 * and is acknowledged leaves room, which is offered and taken. The newest is always on its way, so
 * that room lies in between. */
static void test_unacked_holds_only_itself(void)
{
    pair p;
    weir_config ca, cb;
    weir_budget b;
    uint8_t m[1000], pk[MTU], ack[MTU];
    uint32_t i, len, ordered = 0;
    size_t n, ack_len = 0;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.send_bytes = 8192;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 100; i++) {
        len = 1000 - i % 3 * 300;
        memset(m, (int)i, sizeof m);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, len, 0), WEIR_OK);
        p.now += 10000;
        while ((n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0)
            if (!carries_first(&cb, pk, n)) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
        if (ack_len > 0) CHECK_EQ(weir_recv(p.a, ack, ack_len, p.now), WEIR_OK);
        ack_len = weir_emit(p.b, ack, sizeof ack, p.now + p.cfg.max_ack_delay_us);
        b = budget_for(p.a, p.now, 0, WEIR_RELIABLE_ORDERED, 100);
        CHECK_EQ(b.safe_bytes + b.probe_bytes, 6100 - 1000 - (i > 0 ? len : 0)); /* three quarters, in hundreds */
    }
    take_whole(&p, &ordered);
    CHECK_EQ(ordered, 0);
    run(&p, 2000000);
    take_whole(&p, &ordered);
    CHECK_EQ(ordered, 100);
    pair_close(&p);
}

/* Free room in two places is as good as in one, and what moves to join them arrives whole. */
static void test_free_room_in_pieces(void)
{
    static const uint32_t lens[] = {1000, 1000, 1000, 400, 1000, 1000, 1000, 1000, 700}; /* 92 are left */
    pair p;
    weir_config ca, cb;
    uint8_t m[1000], pk[MTU];
    uint32_t i, ordered = 0;
    size_t n;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.send_bytes = 8192;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 9; i++) {
        memset(m, (int)i, sizeof m);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, lens[i], 0), WEIR_OK);
        n = emit_one(p.a, pk, p.now);
        if (lens[i] == 400) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    }
    memset(m, 9, sizeof m);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, 450, 0), WEIR_E_NOSPACE);
    n = emit_one(p.b, pk, p.now + p.cfg.max_ack_delay_us);
    CHECK_EQ(weir_recv(p.a, pk, n, p.now), WEIR_OK);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, 450, 0), WEIR_OK);
    run(&p, 2000000);
    take_whole(&p, &ordered);
    CHECK_EQ(ordered, 10);
    pair_close(&p);
}

/* One message stays missing while the ones behind it fill all that the receiver allows them. What
 * comes between them and goes again leaves no gaps for good: unreliable messages still get in, and so
 * does the missing one in the end. */
static void test_waiting_leaves_bytes(void)
{
    pair p;
    weir_config ca, cb;
    weir_signals sg;
    weir_stats st;
    uint8_t m[1000], pk[MTU];
    uint32_t i, ordered = 0;
    size_t n;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.lane_count = cb.lane_count = 2;
    ca.lane_priority[1] = 1;
    cb.recv_bytes = 16384;
    ca.initial_peer_credit = 14336;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 100; i++) {
        memset(m, (int)i, sizeof m);
        CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, m, 1000, 0), WEIR_OK);
        CHECK_EQ(sendx(p.a, 1, WEIR_RELIABLE_ORDERED, m, i == 0 ? 1000 : 500, 0, 0, 0), WEIR_OK);
        CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, m, 20, 0), WEIR_OK);
        p.now += 10000;
        while ((n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0)
            if (!carries_first(&cb, pk, n)) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
        take_whole(&p, &ordered);
        while ((n = weir_emit(p.b, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.a, pk, n, p.now), WEIR_OK);
    }
    CHECK_EQ(ordered, 0);
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.flow_blocked, 1);
    CHECK(sg.credit_bytes < 500);
    for (i = 0; i < 100; i++) {
        run(&p, 20000);
        take_whole(&p, &ordered);
    }
    CHECK_EQ(ordered, 100);
    weir_stats_get(p.b, &st);
    CHECK_EQ(st.packets_refused, 0);
    pair_close(&p);
}

/* The same for the messages it can hold: every lane is a whole window behind a missing one. */
static void test_waiting_leaves_slots(void)
{
    pair p;
    weir_config ca, cb;
    weir_stats st;
    uint8_t pk[MTU];
    uint32_t lane;
    uint8_t i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.lane_count = cb.lane_count = 3;
    ca.reliable_window = cb.reliable_window = 16;
    cb.max_recv_messages = 1;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 16; i++) {
        size_t n;
        for (lane = 0; lane < 3; lane++) CHECK_EQ(sendx(p.a, lane, WEIR_RELIABLE_ORDERED, &i, 1, 0, 0, 0), WEIR_OK);
        while ((n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0)
            if (i > 0) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    }
    run(&p, 1000000);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 48);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 48);
    weir_stats_get(p.b, &st);
    CHECK_EQ(st.packets_refused, 0);
    pair_close(&p);
}

/* The receiver tells what it has, and all that comes for a second is lost. From then on nothing is, but it may
 * have to refuse. Returns how many messages it gets. */
static int arrive_after_outage(pair *p)
{
    uint8_t pk[MTU];
    uint32_t i;
    size_t n;
    int got = 0;
    n = emit_one(p->b, pk, p->now + p->cfg.max_ack_delay_us);
    CHECK_EQ(weir_recv(p->a, pk, n, p->now), WEIR_OK);
    for (i = 0; i < 120; i++) {
        p->now += 50000;
        while ((n = weir_emit(p->a, pk, sizeof pk, p->now)) > 0)
            if (i >= 20) weir_recv(p->b, pk, n, p->now);
        got += drain(p->b, WEIR_EV_MESSAGE);
        while ((n = weir_emit(p->b, pk, sizeof pk, p->now)) > 0) CHECK_EQ(weir_recv(p->a, pk, n, p->now), WEIR_OK);
    }
    return got;
}

/* There is no place for the first message, nor for two others, until one that is there in part is whole. */
static void test_the_rest_comes_before_the_oldest(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t m[1300] = {0}, pk[MTU];
    uint32_t i;
    size_t n;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.reliable_window = cb.reliable_window = 4;
    cb.max_recv_messages = 1;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 4; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, 1, 0), WEIR_OK);
        n = emit_one(p.a, pk, p.now);
        if (i > 0) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    }
    for (i = 0; i < 4; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, m, sizeof m, 0), WEIR_OK);
        emit_one(p.a, pk, p.now); /* the first of two pieces is lost */
        n = emit_one(p.a, pk, p.now);
        if (i > 1) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    }
    CHECK_EQ(arrive_after_outage(&p), 8);
    pair_close(&p);
}

/* A message torn into as many ranges as are tracked cannot take its first piece, which touches none. */
static void test_torn_message_becomes_whole(void)
{
    static const uint8_t m[40000] = {0};
    pair p;
    uint8_t pk[MTU];
    uint32_t i;
    size_t n;
    pair_open(&p);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 0), WEIR_OK);
    for (i = 0; (n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0; i++)
        if (i > 0 && i % 2 == 0 && i <= 32) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    CHECK_EQ(arrive_after_outage(&p), 1);
    pair_close(&p);
}

static void test_poll_small_cap(void)
{
    pair p;
    weir_event ev[2];
    size_t i;
    pair_open(&p);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "a", 1, 0), WEIR_OK);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "b", 1, 0), WEIR_OK);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "c", 1, 0), WEIR_OK);
    pump(&p);
    for (i = 0; i < 3; i++) {
        CHECK_EQ(weir_poll(p.b, ev, 1), 1);
        CHECK_EQ(ev[0].length, 1);
        CHECK_EQ(weir_recv_base(p.b)[ev[0].offset], 'a' + i);
    }
    CHECK_EQ(weir_poll(p.b, ev, 1), 0);
    CHECK_EQ(weir_event_capacity(p.b), p.cfg.max_messages + p.cfg.max_recv_messages + p.cfg.reliable_window + 1);
    pair_close(&p);
}

/* Every other packet of 2000 goes missing: far more gaps than an ACK frame tracks, so
 * the receiver forgets the oldest. A packet from the forgotten region must be dropped
 * rather than acknowledged blindly. With 1000 packets unacknowledged the sender uses
 * two-byte packet numbers, so the late packet still decodes to its true number. */
static void test_ack_range_overflow(void)
{
    pair p;
    weir_config ca, cb;
    static uint8_t held[1000][64];
    static size_t held_n[1000];
    uint8_t buf[MTU];
    size_t n, i;
    weir_stats st;
    cfg_for(&ca, 0xF0);
    cfg_for(&cb, 0xF1);
    ca.max_messages = ca.max_chunks = ca.max_sent_packets = ca.reliable_window = 4096;
    cb.reliable_window = cb.max_recv_messages = 4096;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 2000; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "x", 1, i), WEIR_OK);
        n = emit_one(p.a, buf, p.now);
        CHECK(n <= sizeof held[0]);
        if (i % 2 == 0) {
            CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
        } else {
            memcpy(held[i / 2], buf, n);
            held_n[i / 2] = n;
        }
    }
    run(&p, 2000000);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 2000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 2000);
    CHECK_EQ(weir_recv(p.b, held[500], held_n[500], p.now), WEIR_E_DROPPED); /* packet 1001 */
    weir_stats_get(p.b, &st);
    CHECK_EQ(st.packets_dropped, 1);
    CHECK_EQ(st.packets_refused, 0);
    pair_close(&p);
}

/* With no room to send, the wait is short but not zero, and nothing is lost by it. */
static void test_emit_without_room(void)
{
    pair p;
    uint8_t buf[MTU];
    pair_open(&p);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 1), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, NULL, 0, p.now), 0);
    CHECK_EQ(weir_next_timeout(p.a), p.now + 1000);
    CHECK_EQ(weir_emit(p.a, buf, MTU - 1, p.now), 0);
    CHECK_EQ(weir_next_timeout(p.a), p.now + 1000);
    emit_one(p.a, buf, p.now);
    CHECK_EQ(weir_emit(p.a, buf, MTU, p.now), 0);
    CHECK(weir_next_timeout(p.a) > p.now + 1000);
    pair_close(&p);
}

static void test_peer_timeout(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t buf[MTU];
    weir_event ev[8];
    cfg_for(&ca, 0xE0);
    cfg_for(&cb, 0xE1);
    ca.peer_timeout_us = 2000000;
    pair_open_cfg(&p, &ca, &cb);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 1), WEIR_OK);
    CHECK(emit_one(p.a, buf, p.now) > 0);
    CHECK(weir_next_timeout(p.a) <= p.now + 2000000);
    /* the peer never answers: probes stop, the unacknowledged message is reported lost and
     * the timeout is reported once */
    while (p.now < 1000000 + 3000000) {
        p.now += 10000;
        weir_emit(p.a, buf, MTU, p.now);
    }
    CHECK_EQ(weir_poll(p.a, ev, 8), 2);
    CHECK_EQ(ev[0].type, WEIR_EV_LOST);
    CHECK_EQ(ev[0].tag, 1);
    CHECK_EQ(ev[1].type, WEIR_EV_TIMEOUT);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 2), WEIR_E_CLOSED);
    CHECK_EQ(weir_emit(p.a, buf, MTU, p.now), 0);
    CHECK_EQ(weir_next_timeout(p.a), UINT64_MAX);
    CHECK_EQ(weir_next_timeout(p.b), UINT64_MAX); /* nothing outstanding: no timeout without data */
    pair_close(&p);
}

static void pair_open_lanes(pair *p, uint32_t lanes, const uint8_t *prio, const uint8_t *weight, uint32_t slots)
{
    weir_config ca, cb;
    uint32_t i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.lane_count = cb.lane_count = lanes;
    ca.max_slots = cb.max_slots = slots;
    for (i = 0; i < lanes; i++) {
        ca.lane_priority[i] = cb.lane_priority[i] = prio ? prio[i] : 0;
        ca.lane_weight[i] = cb.lane_weight[i] = weight ? weight[i] : 1;
    }
    pair_open_cfg(p, &ca, &cb);
}

/* Moves one datagram a -> b and returns the lanes of the messages it delivered, in order. */
static size_t step_lanes(pair *p, uint32_t *lanes_out, size_t cap)
{
    uint8_t buf[MTU];
    weir_event ev[64];
    size_t n, i, k = 0;
    n = weir_emit(p->a, buf, sizeof buf, p->now);
    if (n == 0) return 0;
    CHECK_EQ(weir_recv(p->b, buf, n, p->now), WEIR_OK);
    n = weir_poll(p->b, ev, 64);
    for (i = 0; i < n; i++)
        if (ev[i].type == WEIR_EV_MESSAGE && k < cap) lanes_out[k++] = ev[i].lane;
    return k;
}

/* A lower priority number goes first, whatever was queued earlier. */
static void test_lane_priority(void)
{
    pair p;
    static const uint8_t prio[2] = {1, 0};
    uint8_t payload[800];
    uint32_t lanes[64];
    size_t got = 0, i;
    pair_open_lanes(&p, 2, prio, NULL, 0);
    memset(payload, 0x5a, sizeof payload);
    for (i = 0; i < 8; i++) CHECK_EQ(sendx(p.a, 0, WEIR_RELIABLE_ORDERED, payload, sizeof payload, i, 0, 0), WEIR_OK);
    for (i = 0; i < 4; i++) CHECK_EQ(sendx(p.a, 1, WEIR_RELIABLE_ORDERED, payload, sizeof payload, i, 0, 0), WEIR_OK);
    while (got < 12) {
        size_t k = step_lanes(&p, lanes + got, 64 - got);
        CHECK(k > 0);
        got += k;
    }
    for (i = 0; i < 4; i++) CHECK_EQ(lanes[i], 1);
    for (i = 4; i < 12; i++) CHECK_EQ(lanes[i], 0);
    pair_close(&p);
}

/* Equal priority: bytes are shared by weight, 3:1 here, chunk by chunk. */
static void test_lane_weights(void)
{
    pair p;
    static const uint8_t weight[2] = {3, 1};
    uint8_t payload[500];
    uint32_t lanes[64], n0 = 0, n1 = 0;
    size_t got = 0, i;
    pair_open_lanes(&p, 2, NULL, weight, 0);
    memset(payload, 0x5a, sizeof payload);
    for (i = 0; i < 30; i++) {
        CHECK_EQ(sendx(p.a, 0, WEIR_RELIABLE_UNORDERED, payload, sizeof payload, i, 0, 0), WEIR_OK);
        CHECK_EQ(sendx(p.a, 1, WEIR_RELIABLE_UNORDERED, payload, sizeof payload, i, 0, 0), WEIR_OK);
    }
    while (got < 16) {
        size_t k = step_lanes(&p, lanes + got, 64 - got);
        CHECK(k > 0);
        got += k;
    }
    for (i = 0; i < 16; i++) {
        if (lanes[i] == 0) n0++;
        else n1++;
    }
    CHECK_EQ(n0, 12);
    CHECK_EQ(n1, 4);
    pair_close(&p);
}

/* A lane waiting for a lost head does not hold another lane's ordered messages. */
static void test_lane_independence(void)
{
    pair p;
    uint8_t buf[MTU];
    weir_event ev[8];
    size_t n;
    pair_open_lanes(&p, 2, NULL, NULL, 0);
    CHECK_EQ(sendx(p.a, 1, WEIR_RELIABLE_ORDERED, "A", 1, 1, 0, 0), WEIR_OK);
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK(n > 0); /* lost */
    CHECK_EQ(sendx(p.a, 1, WEIR_RELIABLE_ORDERED, "B", 1, 2, 0, 0), WEIR_OK);
    CHECK_EQ(sendx(p.a, 0, WEIR_RELIABLE_ORDERED, "x", 1, 3, 0, 0), WEIR_OK);
    CHECK_EQ(sendx(p.a, 0, WEIR_RELIABLE_ORDERED, "y", 1, 4, 0, 0), WEIR_OK);
    pump(&p);
    n = weir_poll(p.b, ev, 8);
    CHECK_EQ(n, 2);
    CHECK_EQ(ev[0].lane, 0);
    CHECK_EQ(ev[1].lane, 0);
    CHECK_EQ(weir_recv_base(p.b)[ev[0].offset], 'x');
    CHECK_EQ(weir_recv_base(p.b)[ev[1].offset], 'y');
    run(&p, 2000000);
    n = weir_poll(p.b, ev, 8);
    CHECK_EQ(n, 2);
    CHECK_EQ(ev[0].lane, 1);
    CHECK_EQ(weir_recv_base(p.b)[ev[0].offset], 'A');
    CHECK_EQ(weir_recv_base(p.b)[ev[1].offset], 'B');
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 4);
    pair_close(&p);
}

/* A slot holds one unsent value: a newer one expires the older before it goes out.
 * Once on the wire a message is past replacing. */
static void test_slot_replace(void)
{
    pair p;
    static const uint8_t prio[2] = {0, 1}; /* lane 0 first, so delivery order is fixed */
    uint8_t buf[MTU];
    weir_event ev[8];
    size_t n;
    pair_open_lanes(&p, 2, prio, NULL, 2);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "1", 1, 1, 1, 0), WEIR_OK);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "2", 1, 2, 1, 0), WEIR_OK);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE_SEQUENCED, "3", 1, 3, 2, 0), WEIR_OK); /* another slot */
    CHECK_EQ(sendx(p.a, 1, WEIR_UNRELIABLE, "4", 1, 4, 1, 0), WEIR_OK);           /* another lane */
    n = weir_poll(p.a, ev, 8);
    CHECK_EQ(n, 1);
    CHECK_EQ(ev[0].type, WEIR_EV_EXPIRED);
    CHECK_EQ(ev[0].tag, 1);
    CHECK_EQ(ev[0].lane, 0);
    CHECK_EQ(ev[0].mode, WEIR_UNRELIABLE);
    pump(&p);
    n = weir_poll(p.b, ev, 8);
    CHECK_EQ(n, 3);
    CHECK_EQ(weir_recv_base(p.b)[ev[0].offset], '2');
    CHECK_EQ(weir_recv_base(p.b)[ev[1].offset], '3');
    CHECK_EQ(weir_recv_base(p.b)[ev[2].offset], '4');
    run(&p, 20000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 3);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "5", 1, 5, 1, 0), WEIR_OK);
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK(n > 0);
    CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "6", 1, 6, 1, 0), WEIR_OK); /* 5 is in flight: both arrive */
    run(&p, 20000);
    CHECK_EQ(drain(p.a, WEIR_EV_EXPIRED), 0);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 2);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "7", 1, 7, 3, 0), WEIR_E_INVALID);        /* slot > max_slots */
    CHECK_EQ(sendx(p.a, 0, WEIR_RELIABLE_ORDERED, "7", 1, 7, 1, 0), WEIR_E_INVALID);  /* reliable */
    CHECK_EQ(sendx(p.a, 2, WEIR_UNRELIABLE, "7", 1, 7, 0, 0), WEIR_E_INVALID);        /* lane */
    pair_close(&p);
}

/* An unreliable message not on the wire by its deadline is expired, not sent. */
static void test_deadline(void)
{
    pair p;
    uint8_t buf[MTU];
    weir_event ev[8];
    size_t n;
    pair_open(&p);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "late", 4, 1, 0, p.now + 5000), WEIR_OK);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "ok", 2, 2, 0, p.now + 50000), WEIR_OK);
    CHECK_EQ(sendx(p.a, 0, WEIR_RELIABLE_ORDERED, "r", 1, 3, 0, p.now + 50000), WEIR_E_INVALID);
    p.now += 10000;
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK(n > 0);
    CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
    n = weir_poll(p.a, ev, 8);
    CHECK_EQ(n, 1);
    CHECK_EQ(ev[0].type, WEIR_EV_EXPIRED);
    CHECK_EQ(ev[0].tag, 1);
    n = weir_poll(p.b, ev, 8);
    CHECK_EQ(n, 1);
    CHECK_EQ(ev[0].length, 2);
    run(&p, 20000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    /* nothing but expired messages: emit sends nothing and reports them */
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "late", 4, 4, 0, p.now + 1), WEIR_OK);
    p.now += 10;
    CHECK_EQ(weir_emit(p.a, buf, sizeof buf, p.now), 0);
    CHECK_EQ(drain(p.a, WEIR_EV_EXPIRED), 1);
    CHECK_EQ(weir_next_timeout(p.a), WEIR_NO_TIME);
    pair_close(&p);
}

static void test_lane_config(void)
{
    weir_config cfg;
    cfg_for(&cfg, 1);
    cfg.lane_count = 0;
    CHECK_EQ(weir_conn_size(&cfg), 0);
    cfg.lane_count = WEIR_LANES_MAX + 1;
    CHECK_EQ(weir_conn_size(&cfg), 0);
    cfg.lane_count = 2;
    cfg.lane_weight[1] = 0;
    CHECK_EQ(weir_conn_size(&cfg), 0);
    cfg.lane_weight[1] = 1;
    CHECK(weir_conn_size(&cfg) > 0);
}

static void pair_open_rates(pair *p, uint64_t initial, uint64_t min, uint64_t max)
{
    weir_config ca, cb;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.initial_rate_bps = cb.initial_rate_bps = initial;
    ca.min_rate_bps = cb.min_rate_bps = min;
    ca.max_rate_bps = cb.max_rate_bps = max;
    ca.pacing_quantum_us = cb.pacing_quantum_us = 1000;
    pair_open_cfg(p, &ca, &cb);
}

/* Data leaves at the controlled rate plus a quarter, in quanta; acks are not held. */
static void test_pacing(void)
{
    pair p;
    uint8_t payload[1000], buf[MTU];
    uint64_t window_bytes = 0, window_end, total = 0, started;
    size_t n, i;
    pair_open_rates(&p, 800000, 800000, 800000); /* 100 KB/s, at max: pace at 125 KB/s */
    memset(payload, 1, sizeof payload);
    for (i = 0; i < 50; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, payload, sizeof payload, i), WEIR_OK);
    started = p.now;
    window_end = p.now + 100000;
    while (total < 50000 && p.now < started + 2000000) {
        while ((n = weir_emit(p.a, buf, sizeof buf, p.now)) > 0) {
            CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
            window_bytes += n;
            total += n;
        }
        {
            uint64_t t = weir_next_timeout(p.a);
            CHECK(t > p.now || total >= 50000 + 2000);
            CHECK(t <= p.now + 20000);
        }
        while ((n = weir_emit(p.b, buf, sizeof buf, p.now)) > 0) CHECK_EQ(weir_recv(p.a, buf, n, p.now), WEIR_OK);
        p.now += 1000;
        if (p.now >= window_end) {
            CHECK(window_bytes <= 12500 + 3 * MTU); /* one quantum of burst and one packet of overshoot */
            CHECK(window_bytes > 0);
            window_bytes = 0;
            window_end += 100000;
        }
    }
    CHECK(p.now - started >= 300000); /* 50 KB at 125 KB/s: not before 0.4 s minus the first burst */
    CHECK(p.now - started <= 600000);
    run(&p, 50000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 50);
    pair_close(&p);
}

/* Sends bytes in messages of len, on one lane after the other, until less than len is left or one is
 * refused. Returns what is left. */
static uint32_t use_up(pair *p, uint32_t bytes, uint32_t lanes, uint32_t mode, uint32_t len)
{
    static const uint8_t data[3000] = {0};
    uint32_t i;
    for (i = 0; bytes >= len && sendx(p->a, i % lanes, mode, data, len, 0, 0, 0) == WEIR_OK; i++) bytes -= len;
    return bytes;
}

/* What leaves in a second at 1 Mbit/s: called every step_us, or for 0 exactly when it asks to be. */
static uint64_t sent_in_a_second(uint64_t step_us, uint32_t *turns)
{
    static const uint8_t payload[1000] = {0};
    pair p;
    uint8_t buf[MTU];
    uint64_t end, next, bytes = 0;
    size_t n, i;
    pair_open_rates(&p, 1000000, 1000000, 1000000);
    for (i = 0; i < 200; i++) CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, payload, sizeof payload, 0), WEIR_OK);
    for (*turns = 0, end = p.now + 1000000; p.now < end; p.now = next, ++*turns) {
        while ((n = weir_emit(p.a, buf, sizeof buf, p.now)) > 0) {
            CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
            bytes += n;
        }
        while ((n = weir_emit(p.b, buf, sizeof buf, p.now)) > 0) CHECK_EQ(weir_recv(p.a, buf, n, p.now), WEIR_OK);
        drain(p.b, WEIR_EV_MESSAGE);
        next = weir_next_timeout(p.a) < weir_next_timeout(p.b) ? weir_next_timeout(p.a) : weir_next_timeout(p.b);
        if (step_us > 0 || next <= p.now) next = p.now + (step_us > 0 ? step_us : 1);
    }
    pair_close(&p);
    return bytes;
}

/* A loop that never sleeps sends as much as one that does: what the rate lets through between two
 * calls can be less than a byte. One that sleeps just as long as it may does not wake up for nothing. */
static void test_pacing_does_not_depend_on_the_calls(void)
{
    uint32_t turns;
    uint64_t slow = sent_in_a_second(1000, &turns), fast = sent_in_a_second(1, &turns);
    uint64_t told = sent_in_a_second(0, &turns);
    CHECK(slow >= 150000 && slow <= 160000); /* a quarter above the rate */
    CHECK(fast + 2 * MTU >= slow && fast <= slow + 2 * MTU);
    CHECK(told + 2 * MTU >= slow && told <= slow + 2 * MTU);
    CHECK(turns <= 3 * told / 1000); /* a datagram, its ack, and once for neither */
}

/* However often the budget is read, and however rarely, the same time gathers the same offer. */
static void test_budget_does_not_depend_on_the_reads(void)
{
    static const uint64_t step_us[] = {1, 1000, 100000, 200000};
    size_t i;
    for (i = 0; i < sizeof step_us / sizeof *step_us; i++) {
        pair p;
        weir_budget b = {0, 0};
        uint64_t end;
        pair_open_rates(&p, 64000, 64000, 0); /* 8 KB/s and a quarter to try: fifty milliseconds are 400 bytes */
        for (end = p.now + 200000; p.now < end;) {
            p.now += step_us[i];
            b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 100);
        }
        CHECK(b.safe_bytes >= 1300 && b.safe_bytes <= 1400); /* 1600 of datagrams, about 85% payload */
        CHECK(b.probe_bytes >= 80 && b.probe_bytes <= 180);  /* fifty milliseconds of it, or a tick */
        pair_close(&p);
    }
}

/* The budget is the rate times the time elapsed, in payload bytes, less what is already
 * queued; probe is a quarter of safe and nothing at max. */
static void test_budget(void)
{
    pair p;
    weir_budget b;
    weir_signals sg;
    uint8_t buf[MTU], payload[400];
    pair_open_rates(&p, 640000, 640000, 640000); /* 80 KB/s */
    b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 400);
    CHECK_EQ(b.safe_bytes, 0);
    p.now += 10000;
    b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 400); /* 800 bytes of datagrams, about 85% payload */
    CHECK(b.safe_bytes >= 600 && b.safe_bytes <= 700);
    CHECK_EQ(b.probe_bytes, 0);
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.at_max, 1);
    CHECK_EQ(sg.rate_safe_bps, 640000);
    CHECK_EQ(sg.rate_probe_bps, 0);
    memset(payload, 2, sizeof payload);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, payload, sizeof payload, 1), WEIR_OK);
    b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 400); /* queued but unsent: not offered twice */
    CHECK(b.safe_bytes >= 200 && b.safe_bytes <= 300);
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.unsent_bytes, 400);
    CHECK(weir_emit(p.a, buf, sizeof buf, p.now) > 0); /* the datagram is charged, overhead included */
    b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 400);
    CHECK(b.safe_bytes >= 250 && b.safe_bytes <= 350);
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.unsent_bytes, 0);
    p.now += 1000000; /* a quiet second accumulates only the cap, not a second's worth */
    b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 400);
    CHECK(b.safe_bytes <= 80000 * 50 / 1000 + 100);
    pair_close(&p);
    pair_open_rates(&p, 640000, 64000, 0); /* no ceiling: probe is offered */
    p.now += 10000;
    b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 425);
    CHECK(b.safe_bytes >= 600 && b.safe_bytes <= 700);
    CHECK(b.probe_bytes >= 150 && b.probe_bytes <= 175);
    CHECK_EQ(use_up(&p, 850, 1, WEIR_UNRELIABLE, 425), 0); /* what safe does not cover, probe does: */
    CHECK(weir_emit(p.a, buf, sizeof buf, p.now) > 0);
    p.now += 10000;
    b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 425); /* neither owes the other anything */
    CHECK(b.safe_bytes >= 600 && b.safe_bytes <= 700);
    CHECK(b.probe_bytes >= 150 && b.probe_bytes <= 280); /* overhead is taken off for full datagrams */
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.at_max, 0);
    CHECK_EQ(sg.rate_probe_bps, 160000);
    weir_set_rate_bounds(p.a, 0, 320000); /* a ceiling below the current rate clamps it */
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.rate_safe_bps, 320000);
    CHECK_EQ(sg.rate_probe_bps, 0);
    CHECK_EQ(sg.at_max, 1);
    weir_set_rate_bounds(p.a, 0, 0); /* back to the configured bounds */
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.at_max, 0);
    CHECK_EQ(sg.rate_probe_bps, 80000);
    pair_close(&p);
}

/* An offer covers the time to the next read, also in a slow tick, once it is seen to be one. What leaves
 * meanwhile does not shorten that time. */
static void test_offer_lasts_until_the_next_read(void)
{
    uint32_t tick_us, i;
    for (tick_us = 50000; tick_us <= 200000; tick_us += 50000) {
        pair p;
        weir_budget b;
        pair_open_rates(&p, 4000000, 4000000, 4000000); /* 500 KB/s */
        for (i = 0; i < 10; i++) {
            run(&p, tick_us);
            drain(p.b, WEIR_EV_MESSAGE);
            b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 1000);
            CHECK(b.safe_bytes >= (i < 3 ? 50000 : tick_us) / 5 * 2); /* 80%: about 85% is payload */
            use_up(&p, b.safe_bytes, 1, WEIR_UNRELIABLE, 1000);
        }
        pair_close(&p);
    }
}

/* So does what there is to try beyond it. */
static void test_a_slow_tick_has_its_share_to_try(void)
{
    pair p;
    weir_budget b = {0, 0};
    uint32_t i;
    pair_open_rates(&p, 4000000, 4000000, 0); /* 500 KB/s, and a quarter to try */
    for (i = 0; i < 10; i++) {
        p.now += 200000;
        b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 1000);
    }
    CHECK(b.probe_bytes >= 20000); /* 80% of 25000 */
    pair_close(&p);
}

/* What an application that uses up the budget has on its way when nothing has come back for half a second.
 * Its first frames took slow_us each, the next 16 ms, and the last before the silence pause_us more. */
static uint32_t unanswered(uint64_t slow_us, uint64_t pause_us)
{
    pair p;
    weir_signals sg;
    uint8_t buf[MTU];
    uint32_t i;
    pair_open_rates(&p, 8000000, 8000000, 8000000); /* 1 MB/s */
    for (i = 0; i < 180; i++) {
        use_up(&p, budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 1000).safe_bytes, 1, WEIR_UNRELIABLE, 1000);
        if (i < 150) run(&p, i < 10 ? slow_us : i < 149 ? 16000 : 16000 + pause_us);
        else p.now += 16000;
        while (weir_emit(p.a, buf, sizeof buf, p.now) > 0) {}
        drain(p.a, WEIR_EV_ACKED);
        drain(p.b, WEIR_EV_MESSAGE);
    }
    weir_signals_get(p.a, &sg);
    pair_close(&p);
    return sg.queued_bytes;
}

/* When the path stalls, the offer closes about as soon after one pause, which is not a slower tick, and
 * after a slower tick that is over. */
static void test_the_offer_closes_in_a_stall(void)
{
    uint32_t usual = unanswered(16000, 0), more = 50000; /* fifty milliseconds */
    CHECK(usual >= 16000);
    CHECK(unanswered(16000, 1000000) <= usual + more);
    CHECK(unanswered(200000, 0) <= usual + more);
}

/* What has arrived is taken, and what is acknowledged is forgotten. */
static void settle(pair *p, uint64_t duration_us)
{
    weir_event ev[64];
    run(p, duration_us);
    while (weir_poll(p->a, ev, 64) > 0) {}
    while (weir_poll(p->b, ev, 64) > 0) {}
}

/* The bits a second that leave over ten seconds, when each message of len goes as soon as the budget
 * covers least of it. */
static uint64_t sent_by_the_budget(uint64_t max_bps, uint32_t len, uint32_t least)
{
    static const uint8_t payload[45000] = {0};
    pair p;
    weir_stats st;
    weir_budget b;
    uint32_t frame;
    pair_open_rates(&p, max_bps, max_bps, max_bps);
    for (frame = 0; frame < 625; frame++) {
        while (b = budget_for(p.a, p.now, 0, WEIR_RELIABLE_UNORDERED, len), b.safe_bytes + b.probe_bytes >= least)
            CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, payload, len, 0), WEIR_OK);
        settle(&p, 16000);
    }
    weir_stats_get(p.a, &st);
    pair_close(&p);
    return st.bytes_sent * 8 / 10;
}

/* An application that sends as long as anything is left of the budget goes over it by a part of a
 * message each time. That comes off the next offers, so on average it stays within its ceiling. */
static void test_what_goes_over_the_budget_is_owed(void)
{
    uint64_t bps = sent_by_the_budget(1000000, 1000, 1);
    CHECK(bps >= 960000 && bps <= 1000000 + 3 * MTU * 8 / 10);
}

/* One message can be more than the credit ever holds. It is offered all the same, and all of it is
 * owed: the last one may still be a fifth ahead, as it leaves a quarter faster than the rate. */
static void test_long_messages_are_offered_and_owed(void)
{
    static const uint32_t max_bps[] = {64000, 500000, 2000000}, lens[] = {3000, 15000, 45000};
    uint32_t i, k;
    for (i = 0; i < 3; i++)
        for (k = 0; k < 3; k++) {
            uint64_t bps = sent_by_the_budget(max_bps[i], lens[k], lens[k]);
            CHECK(bps >= max_bps[i] / 10 * 9);
            CHECK(bps <= max_bps[i] + (lens[k] / 4 + 3 * MTU) * 8 / 10);
        }
}

/* What is owed has an end: whoever sent for a second without asking has a budget again soon after. That
 * a long message was owed in full before makes no difference. */
static void test_a_heedless_second_does_not_close_the_budget(void)
{
    static const uint8_t payload[45000] = {0};
    pair p;
    weir_budget b = {0, 0};
    weir_signals sg;
    uint32_t i;
    pair_open_rates(&p, 1000000, 1000000, 1000000);
    p.now += 50000;
    CHECK(budget_for(p.a, p.now, 0, WEIR_RELIABLE_UNORDERED, sizeof payload).safe_bytes >= sizeof payload);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, payload, sizeof payload, 0), WEIR_OK);
    for (i = 0; i < 60; i++) {
        settle(&p, 16000);
        b = budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 1000);
    }
    CHECK(b.safe_bytes > 0);
    for (i = 0; i < 150; i++) CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, payload, 1000, 0), WEIR_OK);
    do { /* paced a quarter above the rate, so a quarter of a second of it is too much */
        run(&p, 1000);
        weir_signals_get(p.a, &sg);
    } while (sg.unsent_bytes > 0);
    CHECK_EQ(budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 1000).safe_bytes, 0);
    p.now += 60000;
    CHECK(budget_for(p.a, p.now, 0, WEIR_UNRELIABLE, 1000).safe_bytes > 0);
    pair_close(&p);
}

/* One of the limits is small: on messages, on chunks, the reliable window, or the buffer. */
static void pair_open_few(pair *p, uint32_t limit, uint32_t few, uint32_t lanes)
{
    weir_config ca, cb;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.lane_count = cb.lane_count = lanes;
    *(limit == 0   ? &ca.max_messages
      : limit == 1 ? &ca.max_chunks
      : limit == 2 ? &ca.reliable_window
                   : &ca.send_bytes) = few;
    pair_open_cfg(p, &ca, &cb);
    p->now += 10000; /* the first offer takes time to gather */
}

static uint32_t offer(pair *p, uint32_t lane, uint32_t mode, uint32_t len)
{
    weir_budget b = budget_for(p->a, p->now, lane, mode, len);
    return b.safe_bytes + b.probe_bytes;
}

/* An offer is good for as many messages as it covers, whichever limit counts them, and leaves an eighth. */
static void test_offer_fits_by_number(void)
{
    uint32_t limit, len, bytes;
    for (limit = 0; limit < 3; limit++) {
        for (len = 100; len <= 3000; len += 2900) {
            pair p;
            pair_open_few(&p, limit, 32, 1);
            bytes = offer(&p, 0, WEIR_RELIABLE_UNORDERED, len);
            CHECK_EQ(bytes, (limit == 1 && len == 3000 ? 9u : 28u) * len); /* in three chunks each */
            CHECK_EQ(use_up(&p, bytes, 1, WEIR_RELIABLE_UNORDERED, len), 0);
            CHECK_EQ(offer(&p, 0, WEIR_RELIABLE_UNORDERED, len), 0);
            CHECK_EQ(use_up(&p, 400, 1, WEIR_RELIABLE_UNORDERED, 100), 0);
            pair_close(&p);
        }
    }
}

/* A window that is full closes the budget for its own lane and mode only. */
static void test_window_limits_its_own(void)
{
    pair p;
    pair_open_few(&p, 2, 32, 2);
    use_up(&p, offer(&p, 0, WEIR_RELIABLE_ORDERED, 100), 1, WEIR_RELIABLE_ORDERED, 100);
    CHECK_EQ(offer(&p, 0, WEIR_RELIABLE_ORDERED, 100), 0);
    CHECK_EQ(offer(&p, 0, WEIR_RELIABLE_UNORDERED, 100), 2800);
    CHECK_EQ(offer(&p, 1, WEIR_RELIABLE_ORDERED, 100), 2800);
    CHECK(offer(&p, 0, WEIR_UNRELIABLE, 100) >= 10000);
    pair_close(&p);
}

/* A message that needs more than the budget may fill goes when nothing else is there. */
static void test_limit_of_one_is_offered(void)
{
    uint32_t limit, round;
    for (limit = 0; limit < 4; limit++) {
        pair p;
        pair_open_few(&p, limit, limit == 3 ? 1000 : 1, 1);
        for (round = 0; round < 3; round++) {
            CHECK_EQ(offer(&p, 0, WEIR_RELIABLE_UNORDERED, 1000), 1000);
            CHECK_EQ(use_up(&p, 1000, 1, WEIR_RELIABLE_UNORDERED, 1000), 0);
            CHECK_EQ(offer(&p, 0, WEIR_RELIABLE_UNORDERED, 1000), 0);
            settle(&p, 100000);
        }
        pair_close(&p);
    }
}

/* Whatever went before and whatever was lost: what the budget covers, weir_send takes. */
static void test_what_is_offered_is_taken(void)
{
    static const uint8_t payload[3000] = {0};
    static const uint32_t few[] = {32, 32, 32, 16384};
    uint32_t limit, i, sent;
    for (limit = 0; limit < 4; limit++) {
        pair p;
        uint64_t rng = 1;
        pair_open_few(&p, limit, few[limit], 2);
        for (i = sent = 0; i < 20000; i++) {
            uint32_t r = (uint32_t)((rng = rng * 6364136223846793005u + 1442695040888963407u) >> 33);
            uint32_t mode = r % 4, lane = r / 4 % 2, tiny = r / 8 % 2;
            uint32_t len = r / 16 % (tiny ? 30 : mode >= WEIR_RELIABLE_UNORDERED ? 3000 : 1000) + 1;
            if (offer(&p, lane, mode, len) >= len) {
                CHECK_EQ(sendx(p.a, lane, mode, payload, len, 0, 0, 0), WEIR_OK);
                sent++;
            }
            if (r / 65536 % 64 == 0) {
                uint8_t buf[MTU];
                weir_event ev[64];
                size_t n;
                p.now += 5000;
                while ((n = weir_emit(p.a, buf, sizeof buf, p.now)) > 0)
                    if ((rng = rng * 6364136223846793005u + 1442695040888963407u) >> 62) weir_recv(p.b, buf, n, p.now);
                while ((n = weir_emit(p.b, buf, sizeof buf, p.now)) > 0) weir_recv(p.a, buf, n, p.now);
                while (weir_poll(p.a, ev, 64) > 0) {}
                while (weir_poll(p.b, ev, 64) > 0) {}
            }
        }
        CHECK(sent >= 2000 && sent < 18000); /* often enough, and often enough not */
        pair_close(&p);
    }
}

/* What weir_send never takes is covered too, so that it is the one to say what is wrong. */
static void test_the_budget_leaves_errors_to_send(void)
{
    static const uint8_t payload[200000] = {0};
    pair p;
    pair_open(&p);
    p.now += 50000;
    CHECK(offer(&p, UINT32_MAX, WEIR_RELIABLE_ORDERED, 100) >= 100);
    CHECK_EQ(sendx(p.a, UINT32_MAX, WEIR_RELIABLE_ORDERED, payload, 100, 0, 0, 0), WEIR_E_INVALID);
    CHECK(offer(&p, 0, WEIR_RELIABLE_ORDERED + 1, 100) >= 100);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED + 1, payload, 100, 0), WEIR_E_INVALID);
    CHECK(offer(&p, 0, WEIR_UNRELIABLE, 2000) >= 2000);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, payload, 2000, 0), WEIR_E_TOOBIG);
    CHECK(offer(&p, 0, WEIR_RELIABLE_ORDERED, sizeof payload) >= sizeof payload);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, sizeof payload, 0), WEIR_E_TOOBIG);
    pair_close(&p);
}

/* What could never fit is refused for good: for the lack of room, the application would try again forever. */
static void test_what_never_fits_is_too_big(void)
{
    static const uint8_t payload[3000] = {0};
    static const struct { uint32_t limit, few, fits; } cases[] = {{3, 2500, 2500}, {1, 2, 2000}}; /* bytes, chunks */
    size_t i;
    for (i = 0; i < sizeof cases / sizeof *cases; i++) {
        pair p;
        pair_open_few(&p, cases[i].limit, cases[i].few, 1);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, sizeof payload, 0), WEIR_E_TOOBIG);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, cases[i].fits, 0), WEIR_OK);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, 1, 0), WEIR_E_NOSPACE);
        pair_close(&p);
    }
}

/* weir_probe pads packets out; padding is acknowledged and counted apart from payload. */
static void test_probe_padding(void)
{
    pair p;
    weir_stats st;
    pair_open(&p);
    CHECK_EQ(weir_probe(p.a, 5000), WEIR_OK);
    CHECK_EQ(weir_next_timeout(p.a), 0);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "x", 1, 1), WEIR_OK);
    run(&p, 50000);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.padding_bytes_sent, 5000);
    CHECK(st.ping_bytes_sent > 0); /* padding alone travels with a PING */
    CHECK_EQ(st.payload_bytes_sent, 1);
    CHECK_EQ(st.packets_acked, st.packets_sent);
    CHECK_EQ(st.bytes_sent, st.payload_bytes_sent + st.retransmit_bytes_sent + st.header_bytes_sent +
                                st.ack_bytes_sent + st.ping_bytes_sent + st.padding_bytes_sent);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    CHECK_EQ(weir_next_timeout(p.a), WEIR_NO_TIME);
    pair_close(&p);
}

/* A resent chunk counts as retransmission, not payload. */
static void test_stats_split(void)
{
    pair p;
    weir_stats st;
    uint8_t buf[MTU], payload[300];
    size_t n;
    pair_open(&p);
    memset(payload, 3, sizeof payload);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, sizeof payload, 1), WEIR_OK);
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK(n > 0); /* lost */
    run(&p, 2000000);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.payload_bytes_sent, 300);
    CHECK(st.retransmit_bytes_sent >= 300);
    CHECK(st.header_bytes_sent > 0);
    CHECK_EQ(st.bytes_sent, st.payload_bytes_sent + st.retransmit_bytes_sent + st.header_bytes_sent +
                                st.ack_bytes_sent + st.ping_bytes_sent + st.padding_bytes_sent);
    weir_stats_get(p.b, &st);
    CHECK(st.ack_bytes_sent > 0);
    CHECK_EQ(st.bytes_sent, st.payload_bytes_sent + st.retransmit_bytes_sent + st.header_bytes_sent +
                                st.ack_bytes_sent + st.ping_bytes_sent + st.padding_bytes_sent);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    pair_close(&p);
}

static uint64_t trace_counts[8];

static void count_trace(void *ctx, uint32_t kind, uint64_t now_us, uint64_t a, uint64_t b)
{
    (void)ctx, (void)now_us, (void)a;
    if (kind < 8) trace_counts[kind]++;
    if (kind == WEIR_TR_DROPPED && b == 1) trace_counts[7]++;
}

static void test_trace(void)
{
    pair p;
    weir_stats sa, sb;
    uint8_t buf[MTU];
    size_t n;
    pair_open(&p);
    memset(trace_counts, 0, sizeof trace_counts);
    weir_conn_set_trace(p.a, count_trace, NULL);
    weir_conn_set_trace(p.b, count_trace, NULL);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "t", 1, 1), WEIR_OK);
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
    CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_E_DROPPED); /* duplicate */
    run(&p, 50000);
    weir_stats_get(p.a, &sa);
    weir_stats_get(p.b, &sb);
    CHECK_EQ(trace_counts[WEIR_TR_SENT], sa.packets_sent + sb.packets_sent);
    CHECK_EQ(trace_counts[WEIR_TR_RECEIVED], sa.packets_received + sb.packets_received);
    CHECK(trace_counts[WEIR_TR_ACKED] >= 1);
    CHECK_EQ(trace_counts[WEIR_TR_DROPPED], 1);
    CHECK_EQ(trace_counts[7], 1);
    weir_conn_set_trace(p.a, NULL, NULL);
    pair_close(&p);
}

/* CE marks on what B receives come back in its acks and cut A's rate. */
static void test_ecn(void)
{
    pair p;
    weir_signals sg;
    uint8_t buf[MTU], payload[500];
    size_t n;
    uint64_t end;
    int ce = 0;
    pair_open_rates(&p, 640000, 64000, 0);
    memset(payload, 4, sizeof payload);
    end = p.now + 1500000;
    while (p.now < end) {
        if (p.now % 10000 == 0) send1(p.a, WEIR_UNRELIABLE, payload, sizeof payload, 0);
        while ((n = weir_emit(p.a, buf, sizeof buf, p.now)) > 0) {
            CHECK_EQ(weir_recv_ecn(p.b, buf, n, p.now, p.now < end - 500000 ? WEIR_ECN_ECT0 : WEIR_ECN_CE), WEIR_OK);
            if (p.now >= end - 500000) ce++;
        }
        while ((n = weir_emit(p.b, buf, sizeof buf, p.now)) > 0) CHECK_EQ(weir_recv(p.a, buf, n, p.now), WEIR_OK);
        p.now += 1000;
        if (p.now == end - 500000) {
            weir_signals_get(p.a, &sg);
            CHECK_EQ(sg.ecn_ce_permille, 0);
            CHECK(sg.rate_safe_bps >= 640000); /* clean rounds never lower the rate */
        }
    }
    CHECK(ce > 0);
    weir_signals_get(p.a, &sg);
    CHECK(sg.ecn_ce_permille > 0);
    CHECK(sg.rate_safe_bps < 640000);
    {
        weir_stats st;
        weir_stats_get(p.b, &st);
        CHECK_EQ(st.packets_ce, (uint64_t)ce);
    }
    drain(p.a, WEIR_EV_ACKED);
    drain(p.b, WEIR_EV_MESSAGE);
    pair_close(&p);
}

static void pair_open_keepalive(pair *p, uint32_t ka, uint32_t timeout)
{
    weir_config ca, cb;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.keepalive_us = cb.keepalive_us = ka;
    ca.peer_timeout_us = cb.peer_timeout_us = timeout;
    pair_open_cfg(p, &ca, &cb);
}

/* An idle connection sends a PING every interval and nothing else; the peer acks it. */
static void test_keepalive(void)
{
    pair p;
    weir_stats sa, sb;
    pair_open_keepalive(&p, 100000, 1000000);
    CHECK_EQ(weir_next_timeout(p.a), p.now + 100000);
    run(&p, 1005000);
    weir_stats_get(p.a, &sa);
    weir_stats_get(p.b, &sb);
    CHECK(sa.packets_sent >= 9 && sa.packets_sent <= 11);
    CHECK_EQ(sa.ping_bytes_sent, (sa.packets_sent - 1) * 2); /* the first datagram is the credit advertisement */
    CHECK(sa.packets_acked >= 9);
    CHECK(sb.packets_sent >= 9); /* acks; B's own keepalives are not needed, it sent recently */
    CHECK_EQ(sb.ping_bytes_sent, 0);
    CHECK_EQ(count_events(p.a, WEIR_EV_TIMEOUT, NULL, 0), 0);
    pair_close(&p);
}

/* Told that it has moved, A asks B at once whether it still reaches it, though it has nothing to say. One answer can
 * get lost. When none comes at all, A takes the word for true, far ahead of peer_timeout_us, whether it goes on sending
 * or not. No message that has to get through is needed for that. */
static void test_a_move_takes_word_and_silence(void)
{
    static const int lost_answers[] = {0, 1, 1000};
    int k, busy;
    for (k = 0; k < 3; k++)
        for (busy = 0; busy < 2; busy++) {
            pair p;
            weir_event ev[64];
            uint8_t buf[MTU];
            uint64_t end;
            size_t n, i;
            int left = lost_answers[k], ends = 0, lost = 0;
            pair_open(&p);
            CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 0), WEIR_OK);
            run(&p, 100000);
            tell_moved(&p, 1);
            CHECK_EQ(weir_next_timeout(p.a), 0);
            for (end = p.now + 200000; p.now < end; p.now += 1000) {
                if (busy) send1(p.a, WEIR_UNRELIABLE, "u", 1, 1);
                while ((n = weir_emit(p.a, buf, sizeof buf, p.now)) > 0)
                    CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
                while ((n = weir_emit(p.b, buf, sizeof buf, p.now)) > 0)
                    if (left-- <= 0) CHECK_EQ(weir_recv(p.a, buf, n, p.now), WEIR_OK);
                drain(p.b, WEIR_EV_MESSAGE);
                n = weir_poll(p.a, ev, 64);
                for (i = 0; i < n; i++) {
                    ends += ev[i].type == WEIR_EV_MOVED;
                    lost += ev[i].type == WEIR_EV_LOST;
                    CHECK(ev[i].type != WEIR_EV_TIMEOUT);
                }
            }
            CHECK_EQ(ends, k == 2);
            CHECK_EQ(lost > 0, k == 2 && busy);
            CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 0), k == 2 ? WEIR_E_CLOSED : WEIR_OK);
            pair_close(&p);
        }
}

/* Whatever else comes from B refutes the word, even what A has no room for, and it does so for good: when B falls
 * silent later, that is a silence like any other. */
static void test_an_answer_refutes_word_of_a_move(void)
{
    enum { FULL = 100, WORD = 150, SILENCE = 300, END = 800 }; /* in ms; A does not read after FULL if it is full */
    int full, i, r;
    for (full = 0; full < 2; full++) {
        pair p;
        weir_config ca, cb;
        uint8_t buf[MTU], m[100] = {0};
        size_t n;
        cfg_for(&ca, 0xA0);
        cfg_for(&cb, 0xA1);
        ca.recv_bytes = 2048;
        pair_open_cfg(&p, &ca, &cb);
        for (i = 0; i < END; i++) {
            p.now += 1000;
            if (i == WORD) tell_moved(&p, 1);
            CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 0), WEIR_OK);
            CHECK_EQ(send1(p.b, WEIR_UNRELIABLE, m, sizeof m, 0), WEIR_OK);
            while ((n = weir_emit(p.a, buf, sizeof buf, p.now)) > 0) CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
            while ((n = weir_emit(p.b, buf, sizeof buf, p.now)) > 0) {
                if (i >= SILENCE) continue;
                r = weir_recv(p.a, buf, n, p.now);
                if (i >= WORD) CHECK_EQ(r, full ? WEIR_E_NOSPACE : WEIR_OK);
            }
            drain(p.b, WEIR_EV_MESSAGE);
            if (!full || i < FULL) CHECK_EQ(drain(p.a, WEIR_EV_MOVED), 0);
        }
        CHECK_EQ(drain(p.a, WEIR_EV_MOVED), 0);
        pair_close(&p);
    }
}

/* Word of a move may go where nobody listens: that is no loss, and it waits for no ack. */
static void test_word_of_a_move_is_not_tracked(void)
{
    pair p;
    weir_stats st;
    int i;
    pair_open(&p);
    for (i = 0; i < 20; i++) {
        tell_moved(&p, 0);
        CHECK_EQ(send1(p.b, WEIR_UNRELIABLE, "u", 1, 0), WEIR_OK);
        run(&p, 5000);
    }
    tell_moved(&p, 0);
    CHECK_EQ(weir_next_timeout(p.b), WEIR_NO_TIME);
    weir_stats_get(p.b, &st);
    CHECK_EQ(st.packets_lost, 0);
    pair_close(&p);
}

/* A silent peer times out even while nothing is in flight, after three intervals. */
static void test_idle_timeout(void)
{
    pair p;
    uint8_t buf[MTU];
    uint64_t end;
    pair_open_keepalive(&p, 100000, 200000);
    end = p.now + 320000;
    while (p.now < end) {
        p.now += 1000;
        while (weir_emit(p.a, buf, sizeof buf, p.now) > 0) {
        } /* B never hears, never answers */
    }
    CHECK_EQ(count_events(p.a, WEIR_EV_TIMEOUT, NULL, 0), 1);
    CHECK_EQ(weir_next_timeout(p.a), WEIR_NO_TIME);
    pair_close(&p);
    /* without keepalives an idle connection never times out */
    pair_open_keepalive(&p, 0, 200000);
    run(&p, 1000000);
    CHECK_EQ(count_events(p.a, WEIR_EV_TIMEOUT, NULL, 0), 0);
    CHECK_EQ(weir_next_timeout(p.a), WEIR_NO_TIME);
    pair_close(&p);
}

/* A clock jump across the peer timeout is a sleep, not a dead peer: timers restart and a
 * keepalive goes out at once. */
static void test_sleep_resume(void)
{
    pair p;
    uint8_t buf[MTU];
    weir_stats sa;
    pair_open_keepalive(&p, 100000, 1000000);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "z", 1, 1), WEIR_OK);
    run(&p, 50000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    p.now += 30000000; /* asleep for 30 s */
    CHECK(weir_emit(p.a, buf, sizeof buf, p.now) > 0); /* the keepalive */
    CHECK_EQ(count_events(p.a, WEIR_EV_TIMEOUT, NULL, 0), 0);
    weir_stats_get(p.a, &sa);
    CHECK_EQ(sa.ping_bytes_sent, 2);
    run(&p, 50000);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "y", 1, 2), WEIR_OK);
    run(&p, 50000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    /* the explicit form does the same with data in flight */
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "x", 1, 3), WEIR_OK);
    CHECK(weir_emit(p.a, buf, sizeof buf, p.now) > 0); /* lost during the sleep */
    p.now += 5000000;
    weir_conn_resume(p.a, p.now);
    run(&p, 1500000);
    {
        weir_event ev[8];
        size_t n = weir_poll(p.a, ev, 8);
        CHECK_EQ(n, 1);
        CHECK_EQ(ev[0].type, WEIR_EV_ACKED);
        CHECK_EQ(ev[0].tag, 3);
    }
    pair_close(&p);
}

/* When A falls asleep after it was told that it has moved, B's answers are still to be read when it wakes up. */
static void test_sleep_after_word_of_a_move(void)
{
    pair p;
    uint8_t buf[MTU];
    int i;
    pair_open(&p);
    run(&p, 100000);
    tell_moved(&p, 1);
    for (i = 0; i < 2; i++) {
        CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 0), WEIR_OK);
        emit_one(p.a, buf, p.now);
    }
    p.now += 30000000;
    run(&p, 100000);
    CHECK_EQ(count_events(p.a, WEIR_EV_MOVED, NULL, 0), 0);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 0), WEIR_OK);
    pair_close(&p);
}

/* Pumps with buffers large enough for probes; drops datagrams above path_max. */
static int pump_mtu(pair *p, uint32_t path_max)
{
    static uint8_t buf[65535];
    size_t n;
    int moved = 0;
    while ((n = weir_emit(p->a, buf, sizeof buf, p->now)) > 0) {
        if (n <= path_max) CHECK_EQ(weir_recv(p->b, buf, n, p->now), WEIR_OK);
        moved++;
    }
    while ((n = weir_emit(p->b, buf, sizeof buf, p->now)) > 0) {
        if (n <= path_max) CHECK_EQ(weir_recv(p->a, buf, n, p->now), WEIR_OK);
        moved++;
    }
    return moved;
}

static void run_mtu(pair *p, uint64_t duration_us, uint32_t path_max)
{
    uint64_t end = p->now + duration_us;
    while (p->now < end) {
        p->now += 1000;
        pump_mtu(p, path_max);
    }
}

/* Probes raise the datagram size to what the path carries; a black hole drops it back. */
static void test_pmtud(void)
{
    pair p;
    weir_config ca, cb;
    weir_stats st;
    uint8_t payload[100], buf[1500];
    size_t n, i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.max_mtu = cb.max_mtu = 1500;
    ca.keepalive_us = cb.keepalive_us = 50000; /* steady acks let losses be seen without probe timeouts */
    pair_open_cfg(&p, &ca, &cb);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.mtu_in_use, MTU);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "hi", 2, 1), WEIR_OK);
    run_mtu(&p, 100000, 1500);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.mtu_in_use, 1500);
    CHECK(st.mtu_probes >= 1);
    CHECK_EQ(st.packets_lost, 0);
    memset(payload, 9, sizeof payload);
    /* a larger datagram packs more small messages, and big ones are cut at the new size */
    for (i = 0; i < 40; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, sizeof payload, 2 + i), WEIR_OK);
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK(n > MTU);
    CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
    run_mtu(&p, 100000, 1500);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 41);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 41);
    {
        uint8_t big[3000];
        weir_event ev[4];
        memset(big, 7, sizeof big);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, big, sizeof big, 90), WEIR_OK);
        n = weir_emit(p.a, buf, sizeof buf, p.now);
        CHECK(n > MTU); /* the first chunk fills a 1500-byte datagram */
        CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
        run_mtu(&p, 100000, 1500);
        CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
        n = weir_poll(p.b, ev, 4);
        CHECK_EQ(n, 1);
        CHECK_EQ(ev[0].length, 3000);
        CHECK_EQ(weir_recv_base(p.b)[ev[0].offset + 2999], 7);
    }
    /* a smaller buffer from the caller caps the datagram without disturbing anything */
    for (i = 0; i < 40; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, sizeof payload, 100 + i), WEIR_OK);
    run(&p, 100000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 40);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.mtu_in_use, 1500);
    pair_close(&p);

    /* the path only carries 1300: the search settles just under it */
    pair_open_cfg(&p, &ca, &cb);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "hi", 2, 1), WEIR_OK);
    run_mtu(&p, 6000000, 1300);
    weir_stats_get(p.a, &st);
    CHECK(st.mtu_in_use <= 1300);
    CHECK(st.mtu_in_use > 1300 - 16);
    CHECK(st.mtu_probes >= 4);
    for (i = 0; i < 40; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, sizeof payload, 2 + i), WEIR_OK);
    run_mtu(&p, 500000, 1300);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 41);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 41);
    /* then the path shrinks under 1200: large data datagrams vanish until six losses in a row
     * bring the size back to mtu, and the chunks already cut for 1293 are re-cut to fit */
    {
        uint8_t big[4000];
        weir_event ev[8];
        size_t k, got = 0;
        memset(big, 5, sizeof big);
        for (i = 0; i < 4; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, big, sizeof big, 100 + i), WEIR_OK);
        for (i = 0; i < 40; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, sizeof payload, 200 + i), WEIR_OK);
        run_mtu(&p, 5000000, MTU);
        weir_stats_get(p.a, &st);
        CHECK_EQ(st.mtu_in_use, MTU);
        CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 44);
        while ((n = weir_poll(p.b, ev, 8)) > 0)
            for (k = 0; k < n; k++)
                if (ev[k].type == WEIR_EV_MESSAGE) {
                    if (got < 4) {
                        CHECK_EQ(ev[k].length, 4000);
                        CHECK_EQ(weir_recv_base(p.b)[ev[k].offset + 3999], 5);
                    }
                    got++;
                }
        CHECK_EQ(got, 44);
    }
    pair_close(&p);
    /* configuration: max_mtu below mtu is refused */
    ca.max_mtu = MTU - 1;
    CHECK_EQ(weir_conn_size(&ca), 0);
}

/* Padding of any size is a frame that the peer can read, and no longer than the datagram may be: above 16383 bytes its
 * length takes four of them. */
static void test_large_padding(void)
{
    static const uint16_t sizes[] = {16402, 16403, 16404, 16405, 16406, 16407, 16408, 16409, 16410, 20001, 65535};
    size_t i;
    for (i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        pair p;
        weir_config ca, cb;
        weir_stats st;
        cfg_for(&ca, 0xA0);
        cfg_for(&cb, 0xA1);
        ca.max_mtu = cb.max_mtu = sizes[i];
        pair_open_cfg(&p, &ca, &cb);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "hi", 2, 1), WEIR_OK);
        run_mtu(&p, 100000, sizes[i]);
        CHECK_EQ(weir_probe(p.a, 2u * sizes[i]), WEIR_OK);
        run_mtu(&p, 100000, sizes[i]);
        weir_stats_get(p.a, &st);
        CHECK(st.mtu_in_use > sizes[i] - 16u);
        CHECK_EQ(st.mtu_probes, 1);
        CHECK(st.padding_bytes_sent > 2u * sizes[i]);
        CHECK_EQ(st.packets_acked, st.packets_sent);
        pair_close(&p);
    }
}

static void test_a_probe_too_large_is_no_loss(void)
{
    pair p;
    weir_config ca, cb;
    weir_stats st;
    int i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.max_mtu = cb.max_mtu = 1500;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 100; i++) {
        CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 0), WEIR_OK);
        run_mtu(&p, 10000, MTU);
        drain(p.a, WEIR_EV_ACKED);
        drain(p.b, WEIR_EV_MESSAGE);
    }
    weir_stats_get(p.a, &st);
    CHECK(st.packets_lost >= 1);
    CHECK_EQ(st.packets_lost, st.mtu_probes);
    CHECK_EQ(loss_told(&p), 0);
    pair_close(&p);
}

/* A pair whose datagrams have grown to 1500 bytes. */
static void pair_open_grown(pair *p, uint32_t max_chunks)
{
    weir_config ca, cb;
    weir_stats st;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.max_mtu = cb.max_mtu = 1500;
    ca.max_chunks = max_chunks;
    pair_open_cfg(p, &ca, &cb);
    CHECK_EQ(send1(p->a, WEIR_RELIABLE_ORDERED, "hi", 2, 1), WEIR_OK);
    run_mtu(p, 100000, 1500);
    weir_stats_get(p->a, &st);
    CHECK_EQ(st.mtu_in_use, 1500);
    CHECK_EQ(drain(p->a, WEIR_EV_ACKED), 1);
    CHECK_EQ(drain(p->b, WEIR_EV_MESSAGE), 1);
}

/* All that p->a sends is lost, up to its second timeout in a row: the next probes have to fit any path. */
static void lose_first_probes(pair *p)
{
    uint8_t pk[1500];
    int i;
    for (i = 0; i < 2; i++) {
        while (weir_emit(p->a, pk, sizeof pk, p->now) > 0) {}
        p->now = weir_next_timeout(p->a);
    }
}

/* The path shrinks and all that is on the way is too large for it: no ack tells of a loss until a probe fits. */
static void test_path_shrinks_under_large_datagrams(void)
{
    static const uint8_t m[1280] = {0};
    pair p;
    weir_stats st;
    int i;
    pair_open_grown(&p, 2048);
    for (i = 0; i < 4; i++) {
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 2), WEIR_OK);
        run_mtu(&p, 1000000, MTU);
        CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
        CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 1);
    }
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.mtu_in_use, MTU);
    pair_close(&p);
}

/* Those probes carry the message: it arrives with them, before any ack is back. */
static void test_small_probes_carry_the_message(void)
{
    static const uint8_t m[1280] = {0};
    pair p;
    uint8_t pk[1500];
    size_t n;
    pair_open_grown(&p, 2048);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 2), WEIR_OK);
    lose_first_probes(&p);
    while ((n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0) {
        CHECK(n <= MTU);
        CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    }
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 1);
    pair_close(&p);
}

/* An unreliable message too large for a probe that has to fit goes after it, whole. */
static void test_small_probe_leaves_unreliable_whole(void)
{
    static const uint8_t m[1280] = {0};
    pair p;
    weir_event ev[4];
    uint8_t pk[1500];
    size_t n;
    int i;
    pair_open_grown(&p, 2048);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, 100, 2), WEIR_OK);
    lose_first_probes(&p);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, m, sizeof m, 0), WEIR_OK);
    for (i = 0; i < 2; i++) {
        n = weir_emit(p.a, pk, sizeof pk, p.now);
        CHECK(n > 0 && n <= MTU);
        CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    }
    n = weir_emit(p.a, pk, sizeof pk, p.now);
    CHECK(n > MTU);
    CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    n = weir_poll(p.b, ev, 4);
    CHECK(n >= 1);
    CHECK_EQ(ev[n - 1].mode, WEIR_UNRELIABLE);
    CHECK_EQ(ev[n - 1].length, sizeof m);
    pair_close(&p);
}

/* The path shrinks while every chunk is in use, sent or not, and none is free to split one into: all of it arrives. */
static void test_path_shrinks_with_all_chunks_in_use(void)
{
    static uint8_t m[16000];
    pair p;
    weir_event ev[8];
    size_t n, k, got = 0;
    int sent = 0;
    for (k = 0; k < sizeof m; k++) m[k] = (uint8_t)(k * 7 + (k >> 8));
    pair_open_grown(&p, 40);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 2), WEIR_OK);
    lose_first_probes(&p);
    while (send1(p.a, WEIR_RELIABLE_ORDERED, m, 1280, 2) == WEIR_OK) sent++;
    CHECK(sent >= 25); /* one chunk each */
    run_mtu(&p, 10000000, MTU);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1 + sent);
    while ((n = weir_poll(p.b, ev, 8)) > 0)
        for (k = 0; k < n; k++, got++) {
            CHECK_EQ(ev[k].length, got == 0 ? sizeof m : 1280);
            CHECK(memcmp(weir_recv_base(p.b) + ev[k].offset, m, ev[k].length) == 0);
        }
    CHECK_EQ(got, 1 + (size_t)sent);
    pair_close(&p);
}

/* However a chunk is cut, each byte is unsent until it first goes, and only that trip is not overhead. */
static void test_cut_chunks_count_each_byte_once(void)
{
    static const uint8_t m[1280] = {0};
    static const uint32_t max_chunks[2] = {2, 2048}; /* the rest waits for the first part, or goes on its own */
    pair p;
    weir_stats st;
    weir_signals sg;
    uint8_t pk[1500];
    size_t n;
    int i, k;
    for (k = 0; k < 2; k++) {
        pair_open_grown(&p, max_chunks[k]);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 2), WEIR_OK);
        lose_first_probes(&p);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 2), WEIR_OK);
        n = weir_emit(p.a, pk, sizeof pk, p.now);
        weir_signals_get(p.a, &sg);
        CHECK(n <= MTU && sg.unsent_bytes >= sizeof m - n); /* what did not fit */
        for (i = 0; i < 1000; i++) {
            run_mtu(&p, 1000, MTU);
            weir_stats_get(p.a, &st);
            weir_signals_get(p.a, &sg);
            CHECK_EQ(st.payload_bytes_sent + sg.unsent_bytes, 2 + 2 * sizeof m);
        }
        CHECK_EQ(sg.unsent_bytes, 0);
        pair_close(&p);
    }
}

/* A chunk that another was split into is not free for a message. */
static void test_split_takes_a_chunk(void)
{
    static const uint8_t m[1280] = {0};
    pair p;
    uint8_t pk[1500];
    pair_open_grown(&p, 2);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 2), WEIR_OK);
    lose_first_probes(&p);
    CHECK(weir_emit(p.a, pk, sizeof pk, p.now) > 0);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, 1, 2), WEIR_E_NOSPACE);
    pair_close(&p);
}

/* Datagram pk reaches p->b, and its ack p->a. */
static void deliver_with_ack(pair *p, const uint8_t *pk, size_t len)
{
    uint8_t back[1500];
    size_t n;
    CHECK_EQ(weir_recv(p->b, pk, len, p->now), WEIR_OK);
    if (weir_next_timeout(p->b) > p->now) p->now = weir_next_timeout(p->b);
    while ((n = weir_emit(p->b, back, sizeof back, p->now)) > 0) CHECK_EQ(weir_recv(p->a, back, n, p->now), WEIR_OK);
}

/* With one chunk for both parts of a message, a late ack for the first says nothing about the second. */
static void test_late_ack_of_a_first_part(void)
{
    static const uint8_t m[1280] = {0};
    pair p;
    uint8_t pk[2][1500], lost[1500];
    size_t n[2];
    int i;
    pair_open_grown(&p, 1);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 2), WEIR_OK);
    lose_first_probes(&p);
    for (i = 0; i < 2; i++) n[i] = weir_emit(p.a, pk[i], sizeof pk[i], p.now); /* the first part, twice */
    deliver_with_ack(&p, pk[1], n[1]);
    CHECK(weir_emit(p.a, lost, sizeof lost, p.now) > 0); /* the second */
    deliver_with_ack(&p, pk[0], n[0]);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 0);
    run_mtu(&p, 1000000, MTU);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 1);
    pair_close(&p);
}

/* A late ack for a part taken for lost covers no more than it, whether the chunk still waits to go again or has gone,
 * in a datagram with room for all of it. */
static void test_late_ack_of_a_part_taken_for_lost(void)
{
    static const uint8_t m[1280] = {0};
    pair p;
    uint8_t part[1500], pk[1500];
    weir_stats st;
    size_t part_len, n;
    uint64_t lost;
    uint32_t i;
    int gone;
    for (gone = 0; gone < 2; gone++) {
        pair_open_grown(&p, 2);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 2), WEIR_OK);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, m, 10, 2), WEIR_OK); /* leaves no chunk free */
        lose_first_probes(&p);
        part_len = weir_emit(p.a, part, sizeof part, p.now);
        CHECK(part_len > 1000 && part_len <= MTU);
        weir_stats_get(p.a, &st);
        lost = st.packets_lost;
        for (i = 0; i < p.cfg.packet_threshold; i++) {
            if (i > 0) CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, m, 10, 2), WEIR_OK);
            n = weir_emit(p.a, pk, sizeof pk, p.now);
            CHECK(n > 0 && n < 100);
            deliver_with_ack(&p, pk, n);
        }
        weir_stats_get(p.a, &st);
        CHECK(st.packets_lost > lost);
        while (gone && weir_emit(p.a, pk, sizeof pk, p.now) > 0) {}
        deliver_with_ack(&p, part, part_len);
        weir_stats_get(p.a, &st);
        CHECK_EQ(st.packets_lost_spurious, 1);
        CHECK_EQ(drain(p.a, WEIR_EV_ACKED), p.cfg.packet_threshold);
        run_mtu(&p, 1000000, 1500);
        CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
        CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 1 + p.cfg.packet_threshold);
        pair_close(&p);
    }
}

/* Fresh reliable data stops at the peer's buffer credit instead of being refused there, and
 * flows again as the peer's application drains its buffer. */
static void test_flow_control(void)
{
    pair p;
    weir_config ca, cb;
    weir_signals sg;
    weir_stats sb;
    uint8_t payload[1000];
    weir_event ev[64];
    size_t n, k, got = 0, i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    cb.recv_bytes = 16384; /* room for a dozen messages, not the sixty coming */
    ca.initial_peer_credit = 14336; /* agreed out of band here; the handshake carries it otherwise */
    pair_open_cfg(&p, &ca, &cb);
    memset(payload, 6, sizeof payload);
    for (i = 0; i < 60; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, payload, sizeof payload, i), WEIR_OK);
    run(&p, 200000); /* B's application is not polling */
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.flow_blocked, 1);
    CHECK(sg.unsent_bytes > 0);
    CHECK(sg.credit_bytes < 1000);
    weir_stats_get(p.b, &sb);
    CHECK_EQ(sb.packets_refused, 0);
    CHECK_EQ(sb.packets_dropped, 0);
    /* the application drains in rounds; each round frees credit and the rest follows */
    while (got < 60) {
        n = weir_poll(p.b, ev, 64);
        for (k = 0; k < n; k++) got += ev[k].type == WEIR_EV_MESSAGE;
        if (n == 0) break;
        run(&p, 100000); /* releases the previous batch, advertises, the peer fills again */
        n = weir_poll(p.b, ev, 64);
        for (k = 0; k < n; k++) got += ev[k].type == WEIR_EV_MESSAGE;
        run(&p, 100000);
    }
    CHECK_EQ(got, 60);
    weir_stats_get(p.b, &sb);
    CHECK_EQ(sb.packets_refused, 0);
    run(&p, 100000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 60);
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.flow_blocked, 0);
    CHECK_EQ(weir_next_timeout(p.a), WEIR_NO_TIME);
    pair_close(&p);
}

/* A has three messages more than B, whose application does not poll, gives credit for. */
static void pair_open_held(pair *p, uint32_t aggregate_us)
{
    weir_config ca, cb;
    uint8_t m[1000] = {0};
    int i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    cb.recv_bytes = 16384;
    ca.initial_peer_credit = 14336;
    ca.send_aggregate_us = aggregate_us;
    pair_open_cfg(p, &ca, &cb);
    for (i = 0; i < 17; i++) CHECK_EQ(send1(p->a, WEIR_RELIABLE_ORDERED, m, sizeof m, 0), WEIR_OK);
}

/* Only reliable messages wait for credit: an unreliable one behind them on the same lane goes at once. */
static void test_unreliable_passes_held(void)
{
    pair p;
    uint8_t pk[MTU];
    size_t n;
    pair_open_held(&p, 0);
    while (weir_emit(p.a, pk, sizeof pk, p.now) > 0) {
    } /* lost */
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 0), WEIR_OK);
    CHECK_EQ(weir_next_timeout(p.a), 0);
    n = emit_one(p.a, pk, p.now);
    CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 1);
    pair_close(&p);
}

/* Messages that wait for credit give a driver nothing to do before an ack comes or a timer is due. It is
 * not the application that bounds the rate meanwhile. */
static void test_held_is_quiet(void)
{
    pair p;
    weir_signals sg;
    uint8_t pk[MTU];
    pair_open_held(&p, 0);
    while (weir_emit(p.a, pk, sizeof pk, p.now) > 0) {
    }
    CHECK(weir_next_timeout(p.a) > p.now);
    weir_signals_get(p.a, &sg);
    CHECK_EQ(sg.flow_blocked, 1);
    CHECK_EQ(sg.app_limited, 0);
    pair_close(&p);
}

/* A ping asks for credit when nothing else would bring an ack, and not again before one could have come. */
static void test_credit_ping_only_when_needed(void)
{
    pair p;
    weir_stats st;
    uint8_t pk[MTU];
    size_t n;
    int i;
    pair_open_held(&p, 0);
    for (i = 0; (n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0; i++) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    CHECK_EQ(i, 14); /* their acks are to come */
    p.now += 50000;
    while ((n = weir_emit(p.b, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.a, pk, n, p.now), WEIR_OK);
    CHECK_EQ(weir_next_timeout(p.a), 0);
    CHECK(emit_one(p.a, pk, p.now) < 60);
    run(&p, 1000000); /* the peer answers each at once, with no more credit than before */
    weir_stats_get(p.a, &st);
    CHECK(st.ping_bytes_sent >= 2 * 2 && st.ping_bytes_sent <= 2 * 8);
    pair_close(&p);
}

/* Data that only waits for the pacer will bring the ack: no ping goes ahead of it. */
static void test_no_credit_ping_beside_data(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t m[1000] = {0}, pk[MTU];
    size_t n;
    int i, left = 14;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    cb.recv_bytes = 16384;
    cb.max_ack_delay_us = 0;
    ca.initial_peer_credit = 14336;
    ca.initial_rate_bps = ca.min_rate_bps = 800000; /* a datagram in 10 ms */
    ca.pacing_quantum_us = 1000;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 17; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, m, sizeof m, 0), WEIR_OK);
    for (i = 0; i < 300 && left > 0; i++, p.now += 1000)
        if ((n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0) {
            CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
            while ((n = weir_emit(p.b, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.a, pk, n, p.now), WEIR_OK);
            left--;
        }
    CHECK_EQ(left, 0);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "u", 1, 0), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0);
    CHECK(weir_next_timeout(p.a) > p.now);
    pair_close(&p);
}

/* What waits for credit does not count as new data to probe with: the oldest goes again. */
static void test_probe_carries_data_past_held(void)
{
    pair p;
    uint8_t pk[MTU];
    size_t n;
    pair_open_held(&p, 0);
    while (weir_emit(p.a, pk, sizeof pk, p.now) > 0) {
    } /* lost */
    p.now = weir_next_timeout(p.a);
    n = emit_one(p.a, pk, p.now);
    CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 1);
    pair_close(&p);
}

/* Aggregation holds data back once: what waited for credit longer than that goes as soon as credit comes. */
static void test_held_is_not_aggregated_again(void)
{
    pair p;
    uint8_t pk[MTU];
    size_t n;
    pair_open_held(&p, 50000);
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0);
    p.now += 50000;
    while ((n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 14);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 0); /* gives the room back */
    p.now += 1000;
    while ((n = weir_emit(p.b, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.a, pk, n, p.now), WEIR_OK);
    CHECK(weir_next_timeout(p.a) <= p.now);
    while ((n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 3);
    pair_close(&p);
}

/* Lanes to a peer that has room for 14336 bytes of reliable messages. */
static void pair_open_lanes_credit(pair *p, uint32_t lanes, const uint8_t *prio, const uint8_t *weight)
{
    weir_config ca, cb;
    uint32_t i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.lane_count = cb.lane_count = lanes;
    cb.recv_bytes = 16384;
    ca.initial_peer_credit = 14336;
    for (i = 0; i < lanes; i++) {
        ca.lane_priority[i] = cb.lane_priority[i] = prio ? prio[i] : 0;
        ca.lane_weight[i] = cb.lane_weight[i] = weight ? weight[i] : 1;
    }
    pair_open_cfg(p, &ca, &cb);
}

static void send_many(pair *p, uint32_t lane, uint32_t mode, size_t len, int count)
{
    static const uint8_t m[12000] = {0};
    while (count-- > 0) CHECK_EQ(sendx(p->a, lane, mode, m, len, 0, 0, 0), WEIR_OK);
}

/* B's application takes one message, once there is one; the room of the one before goes back to A. Returns the lane. */
static uint32_t take_one(pair *p, size_t *len)
{
    weir_event ev;
    int i;
    for (i = 0; weir_poll(p->b, &ev, 1) == 0; i++) {
        if (i == 100) return UINT32_MAX;
        run(p, 30000);
    }
    if (len) *len = ev.length;
    run(p, 30000);
    return ev.lane;
}

/* Credit goes by priority as well: a later lane does not take it from under a message that waits for enough of it. */
static void test_credit_goes_by_priority(void)
{
    static const uint8_t prio[2] = {1, 0};
    pair p;
    int i;
    pair_open_lanes_credit(&p, 2, prio, NULL);
    send_many(&p, 0, WEIR_RELIABLE_UNORDERED, 1000, 3);
    run(&p, 30000);
    send_many(&p, 1, WEIR_RELIABLE_UNORDERED, 12000, 2);
    send_many(&p, 0, WEIR_RELIABLE_UNORDERED, 1000, 20);
    for (i = 0; i < 3; i++) CHECK_EQ(take_one(&p, NULL), 0);
    for (i = 0; i < 2; i++) CHECK_EQ(take_one(&p, NULL), 1);
    CHECK_EQ(take_one(&p, NULL), 0);
    pair_close(&p);
}

/* Lanes of one priority share it by weight, large messages against small ones, to within a message. */
static void test_credit_is_shared_by_weight(void)
{
    static const uint8_t weight[2][2] = {{1, 3}, {3, 1}};
    int k;
    for (k = 0; k < 2; k++) {
        pair p;
        size_t len = 0, got[2] = {0, 0}, share = 24000u * weight[k][0];
        pair_open_lanes_credit(&p, 2, NULL, weight[k]);
        send_many(&p, 0, WEIR_RELIABLE_UNORDERED, 9000, 10);
        send_many(&p, 1, WEIR_RELIABLE_UNORDERED, 1000, 90);
        run(&p, 30000);
        while (got[0] + got[1] < 96000) {
            uint32_t lane = take_one(&p, &len);
            CHECK(lane < 2);
            if (lane >= 2) break;
            got[lane] += len;
        }
        CHECK(got[0] + 9000 >= share && got[0] <= share + 9000);
        pair_close(&p);
    }
}

/* A message that waits for credit holds its equals back for no more than its share of what there is. */
static void test_held_message_leaves_the_rest(void)
{
    static const uint8_t weight[2][2] = {{1, 1}, {3, 1}};
    static const int rest[2] = {5, 2};
    int k, n;
    for (k = 0; k < 2; k++) {
        pair p;
        pair_open_lanes_credit(&p, 2, NULL, weight[k]);
        send_many(&p, 1, WEIR_RELIABLE_UNORDERED, 1000, 3);
        run(&p, 30000);
        send_many(&p, 0, WEIR_RELIABLE_UNORDERED, 12000, 1); /* 11336 are left */
        send_many(&p, 1, WEIR_RELIABLE_UNORDERED, 1000, 20);
        run(&p, 30000);
        n = drain(p.b, WEIR_EV_MESSAGE) - 3;
        CHECK(n >= rest[k] - 1 && n <= rest[k] + 1);
        pair_close(&p);
    }
}

/* Nobody saves up turns: a lane that asked for no credit for a while then shares it with its equals. */
static void test_idle_lane_saves_no_credit(void)
{
    pair p;
    size_t len = 0, got[2] = {0, 0};
    int i;
    pair_open_lanes_credit(&p, 2, NULL, NULL);
    for (i = 0; i < 8; i++) {
        send_many(&p, 1, WEIR_RELIABLE_UNORDERED, 1000, 10);
        run(&p, 30000);
        CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 10);
        run(&p, 30000);
    }
    send_many(&p, 0, WEIR_RELIABLE_UNORDERED, 9000, 8);
    send_many(&p, 1, WEIR_RELIABLE_UNORDERED, 1000, 72);
    run(&p, 30000);
    while (got[0] + got[1] < 72000) {
        uint32_t lane = take_one(&p, &len);
        CHECK(lane < 2);
        if (lane >= 2) break;
        got[lane] += len;
    }
    CHECK(got[0] >= 27000 && got[0] <= 45000);
    pair_close(&p);
}

/* The same on the wire for a lane that waited for credit: it goes on side by side with the others. */
static void test_held_lane_saves_no_turns(void)
{
    pair p;
    uint8_t pk[MTU];
    uint32_t lanes[4];
    size_t n;
    int i, first = 0;
    pair_open_lanes_credit(&p, 2, NULL, NULL);
    send_many(&p, 0, WEIR_RELIABLE_UNORDERED, 1000, 24);
    run(&p, 30000);
    send_many(&p, 1, WEIR_UNRELIABLE, 1000, 40);
    while (weir_emit(p.a, pk, sizeof pk, p.now) > 0) {
    } /* lost */
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 14);
    while ((n = weir_emit(p.b, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.a, pk, n, p.now), WEIR_OK);
    send_many(&p, 1, WEIR_UNRELIABLE, 1000, 10);
    for (i = 0; i < 10; i++)
        for (n = step_lanes(&p, lanes, 4); n > 0; n--) first += lanes[n - 1] == 0;
    CHECK(first >= 4 && first <= 6);
    pair_close(&p);
}

/* Turns are counted among lanes of one priority: what a lane before them sends, all at once or in between, does not
 * set them apart. */
static void test_turns_count_within_a_priority(void)
{
    static const uint8_t prio[3] = {0, 1, 1};
    pair p;
    uint32_t lanes[4];
    int i, k, got[3] = {0, 0, 0};
    pair_open_lanes(&p, 3, prio, NULL, 0);
    send_many(&p, 1, WEIR_RELIABLE_UNORDERED, 1000, 40);
    send_many(&p, 0, WEIR_UNRELIABLE, 1000, 20);
    for (i = 0; i < 10; i++) CHECK_EQ(step_lanes(&p, lanes, 4), 1);
    send_many(&p, 2, WEIR_RELIABLE_UNORDERED, 1000, 20);
    for (i = 0; i < 10; i++) CHECK_EQ(step_lanes(&p, lanes, 4), 1);
    for (i = 0; i < 10; i++) {
        send_many(&p, 0, WEIR_UNRELIABLE, 1000, 2);
        for (k = 0; k < 3; k++) {
            CHECK_EQ(step_lanes(&p, lanes, 4), 1);
            got[lanes[0]]++;
        }
    }
    CHECK_EQ(got[0], 20);
    CHECK_EQ(got[1], 5);
    CHECK_EQ(got[2], 5);
    pair_close(&p);
}

/* A lane keeps its turn when its chunk does not fit in what is left of a datagram: large ones get their share too. */
static void test_share_does_not_depend_on_size(void)
{
    pair p;
    uint8_t pk[MTU];
    weir_event ev[64];
    size_t got[2] = {0, 0}, n, i;
    int k;
    pair_open_lanes(&p, 2, NULL, NULL, 0);
    send_many(&p, 0, WEIR_RELIABLE_UNORDERED, 700, 60);
    send_many(&p, 1, WEIR_RELIABLE_UNORDERED, 100, 420);
    for (k = 0; k < 30; k++) {
        n = emit_one(p.a, pk, p.now);
        CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
        n = weir_poll(p.b, ev, 64);
        for (i = 0; i < n; i++) got[ev[i].lane] += ev[i].length;
    }
    CHECK(got[0] * 10 > got[1] * 8 && got[1] * 10 > got[0] * 8);
    pair_close(&p);
}

/* On one lane, messages of any mode leave in the order they were sent. */
static void test_lane_keeps_send_order(void)
{
    static const char sent[] = "abcdef";
    pair p;
    weir_event ev[16];
    size_t i, n;
    pair_open(&p);
    for (i = 0; i < 6; i++)
        CHECK_EQ(send1(p.a, i % 2 ? WEIR_UNRELIABLE : WEIR_RELIABLE_UNORDERED, sent + i, 1, 0), WEIR_OK);
    run(&p, 1000);
    n = weir_poll(p.b, ev, 16);
    CHECK_EQ(n, 6);
    for (i = 0; i < n; i++) CHECK_EQ(weir_recv_base(p.b)[ev[i].offset], sent[i]);
    pair_close(&p);
}

/* A lane with a timeout of its own shortens the silence allowed while its data is in flight. */
static void test_lane_timeout(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t buf[MTU];
    uint64_t end;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.lane_count = cb.lane_count = 2;
    ca.peer_timeout_us = cb.peer_timeout_us = 2000000;
    ca.lane_timeout_us[0] = 200000;
    pair_open_cfg(&p, &ca, &cb);
    CHECK_EQ(sendx(p.a, 1, WEIR_RELIABLE_ORDERED, "slow", 4, 1, 0, 0), WEIR_OK);
    end = p.now + 500000;
    while (p.now < end) { /* the peer is dead */
        p.now += 1000;
        while (weir_emit(p.a, buf, sizeof buf, p.now) > 0) {
        }
    }
    CHECK_EQ(count_events(p.a, WEIR_EV_TIMEOUT, NULL, 0), 0); /* lane 1 lives with the 2 s default */
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "input", 5, 2, 0, 0), WEIR_OK);
    end = p.now + 500000;
    while (p.now < end) {
        p.now += 1000;
        while (weir_emit(p.a, buf, sizeof buf, p.now) > 0) {
        }
    }
    CHECK_EQ(count_events(p.a, WEIR_EV_TIMEOUT, NULL, 0), 1); /* lane 0's 200 ms applied */
    pair_close(&p);
}

/* When a connection ends, what was not acknowledged is reported lost: after our CLOSE, the
 * peer's CLOSE, and a timeout. */
static void test_unacked_reported_at_end(void)
{
    pair p;
    weir_event ev[16];
    uint8_t buf[MTU];
    size_t n, k, lost = 0, closed = 0;
    pair_open(&p);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "acked", 5, 1), WEIR_OK);
    run(&p, 20000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "never", 5, 2), WEIR_OK);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "neither", 7, 3), WEIR_OK);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, "unsent", 6, 4), WEIR_OK);
    CHECK(weir_emit(p.a, buf, sizeof buf, p.now) > 0); /* in flight, lost */
    weir_conn_close(p.a);
    while ((n = weir_emit(p.a, buf, sizeof buf, p.now)) > 0) {
    } /* CLOSE sent three times to nobody */
    n = weir_poll(p.a, ev, 16);
    for (k = 0; k < n; k++) lost += ev[k].type == WEIR_EV_LOST;
    CHECK_EQ(lost, 3);
    CHECK_EQ(n, 3);
    pair_close(&p);
    /* the peer's CLOSE: three datagrams, the second and third fall on a closed connection */
    pair_open(&p);
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "pending", 7, 5), WEIR_OK);
    weir_conn_close(p.b);
    while ((n = weir_emit(p.b, buf, sizeof buf, p.now)) > 0) weir_recv(p.a, buf, n, p.now);
    n = weir_poll(p.a, ev, 16);
    lost = closed = 0;
    for (k = 0; k < n; k++) {
        lost += ev[k].type == WEIR_EV_LOST && ev[k].tag == 5;
        closed += ev[k].type == WEIR_EV_CLOSED;
    }
    CHECK_EQ(lost, 1);
    CHECK_EQ(closed, 1);
    pair_close(&p);
    /* a timeout */
    {
        weir_config ca, cb;
        cfg_for(&ca, 0xA0);
        cfg_for(&cb, 0xA1);
        ca.peer_timeout_us = cb.peer_timeout_us = 200000;
        pair_open_cfg(&p, &ca, &cb);
        CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "void", 4, 6), WEIR_OK);
        {
            uint64_t end = p.now + 400000;
            while (p.now < end) {
                p.now += 1000;
                while (weir_emit(p.a, buf, sizeof buf, p.now) > 0) {
                }
            }
        }
        n = weir_poll(p.a, ev, 16);
        lost = closed = 0;
        for (k = 0; k < n; k++) {
            lost += ev[k].type == WEIR_EV_LOST && ev[k].tag == 6;
            closed += ev[k].type == WEIR_EV_TIMEOUT;
        }
        CHECK_EQ(lost, 1);
        CHECK_EQ(closed, 1);
        pair_close(&p);
    }
}

/* Rotating the keys moves both directions; late packets of the old key still open; a
 * second rotation waits for the first to be acknowledged; automatic rotation by count. */
static void test_key_rotation(void)
{
    pair p;
    weir_config ca, cb;
    weir_stats sa, sb;
    uint8_t old1[MTU], old2[MTU], buf[MTU];
    size_t n1, n2, n;
    pair_open(&p);
    CHECK_EQ(weir_conn_rotate_keys(p.a), WEIR_E_INVALID); /* nothing acknowledged yet */
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "a", 1, 1), WEIR_OK);
    run(&p, 20000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    /* two datagrams sealed with the old key, held back */
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "old1", 4, 2), WEIR_OK);
    n1 = weir_emit(p.a, old1, sizeof old1, p.now);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "old2", 4, 3), WEIR_OK);
    n2 = weir_emit(p.a, old2, sizeof old2, p.now);
    CHECK(n1 > 0 && n2 > 0);
    CHECK_EQ(weir_conn_rotate_keys(p.a), WEIR_OK);
    CHECK_EQ(weir_conn_rotate_keys(p.a), WEIR_E_NOSPACE); /* until the new key is acknowledged */
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "new", 3, 4), WEIR_OK);
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK(n > 0);
    CHECK(buf[0] & WEIR_FIRST_KEY_PHASE);
    CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK); /* B follows: its next packets carry the new phase */
    CHECK_EQ(weir_recv(p.b, old1, n1, p.now), WEIR_OK); /* late, old key: still opens */
    CHECK_EQ(weir_recv(p.b, old2, n2, p.now), WEIR_OK);
    run(&p, 20000);
    weir_stats_get(p.a, &sa);
    weir_stats_get(p.b, &sb);
    CHECK_EQ(sa.key_updates, 1);
    CHECK_EQ(sb.key_updates, 1);
    CHECK_EQ(sa.packets_dropped, 0);
    CHECK_EQ(sb.packets_dropped, 0);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 4); /* a, new, old1, old2 */
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 3);
    CHECK_EQ(weir_conn_rotate_keys(p.a), WEIR_OK); /* acknowledged: the next one may start */
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "again", 5, 5), WEIR_OK);
    run(&p, 20000);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 1);
    weir_stats_get(p.a, &sa);
    CHECK_EQ(sa.key_updates, 2);
    /* B can start one too */
    CHECK_EQ(weir_conn_rotate_keys(p.b), WEIR_OK);
    CHECK_EQ(send1(p.b, WEIR_RELIABLE_ORDERED, "from b", 6, 6), WEIR_OK);
    run(&p, 20000);
    CHECK_EQ(drain(p.a, WEIR_EV_MESSAGE), 1);
    weir_stats_get(p.a, &sa);
    weir_stats_get(p.b, &sb);
    CHECK_EQ(sa.key_updates, 3);
    CHECK_EQ(sb.key_updates, 3);
    CHECK_EQ(sa.packets_dropped, 0);
    pair_close(&p);
    /* automatic rotation every 20 packets */
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.key_update_packets = 20;
    pair_open_cfg(&p, &ca, &cb);
    {
        int i;
        for (i = 0; i < 100; i++) {
            CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "x", 1, (uint64_t)i), WEIR_OK);
            run(&p, 2000);
        }
    }
    run(&p, 50000);
    weir_stats_get(p.a, &sa);
    weir_stats_get(p.b, &sb);
    CHECK(sa.key_updates >= 3);
    CHECK_EQ(sb.key_updates, sa.key_updates);
    CHECK_EQ(sa.packets_dropped, 0);
    CHECK_EQ(sb.packets_dropped, 0);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 100);
    pair_close(&p);
}

/* Fresh data waits up to send_aggregate_us and leaves together; resends do not wait. */
static void test_send_aggregation(void)
{
    pair p;
    weir_config ca, cb;
    weir_stats st;
    uint8_t buf[MTU];
    size_t n;
    int i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.send_aggregate_us = 20000;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 5; i++) {
        CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "tick", 4, (uint64_t)i), WEIR_OK);
        CHECK_EQ(weir_emit(p.a, buf, sizeof buf, p.now), 0); /* held */
        CHECK(weir_next_timeout(p.a) > p.now);
        p.now += 2000;
    }
    p.now += 12000;
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK(n > 0);
    CHECK_EQ(weir_recv(p.b, buf, n, p.now), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, buf, sizeof buf, p.now), 0);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 5); /* all five in one datagram */
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.packets_sent, 1);
    run(&p, 20000);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 5);
    /* a resend goes out at once */
    CHECK_EQ(send1(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 10), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, buf, sizeof buf, p.now), 0); /* the wait starts here */
    p.now += 25000;
    n = weir_emit(p.a, buf, sizeof buf, p.now);
    CHECK(n > 0); /* lost */
    weir_stats_get(p.a, &st);
    {
        uint64_t sent_before = st.packets_sent;
        run(&p, 300000);
        weir_stats_get(p.a, &st);
        CHECK(st.packets_sent > sent_before);
    }
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 1);
    pair_close(&p);
}

/* Data found lost has waited once: it goes again without another wait. */
static void test_resend_skips_aggregation(void)
{
    pair p;
    weir_config ca, cb;
    weir_stats st;
    uint8_t m[1000] = {0}, pk[MTU];
    size_t n;
    int i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.send_aggregate_us = 20000;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 6; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, m, sizeof m, 0), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0);
    p.now += 20000;
    for (i = 0; (n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0; i++)
        if (i > 0) CHECK_EQ(weir_recv(p.b, pk, n, p.now + 1000), WEIR_OK); /* the first is lost */
    p.now += 2000;
    while ((n = weir_emit(p.b, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.a, pk, n, p.now), WEIR_OK);
    CHECK_EQ(weir_next_timeout(p.a), 0);
    CHECK(weir_emit(p.a, pk, sizeof pk, p.now) > 0);
    weir_stats_get(p.a, &st);
    CHECK_EQ(st.retransmit_bytes_sent, 1000);
    CHECK_EQ(st.pto_count, 0);
    pair_close(&p);
}

/* What piled up during the wait leaves together, however many datagrams it takes. */
static void test_aggregated_backlog_leaves_together(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t m[1000] = {0}, pk[MTU];
    size_t n;
    int i;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.send_aggregate_us = 20000;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < 10; i++) CHECK_EQ(send1(p.a, WEIR_RELIABLE_UNORDERED, m, sizeof m, 0), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0);
    CHECK_EQ(weir_next_timeout(p.a), p.now + 20000);
    p.now += 20000;
    while ((n = weir_emit(p.a, pk, sizeof pk, p.now)) > 0) CHECK_EQ(weir_recv(p.b, pk, n, p.now), WEIR_OK);
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 10);
    pair_close(&p);
}

/* The wait is counted from the first weir_emit that sees the data: what went before, sent or expired, does not
 * shorten it. */
static void test_aggregation_waits_anew(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t pk[MTU];
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.send_aggregate_us = 20000;
    pair_open_cfg(&p, &ca, &cb);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "a", 1, 0), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0);
    p.now += 20000;
    CHECK(weir_emit(p.a, pk, sizeof pk, p.now) > 0);
    CHECK_EQ(sendx(p.a, 0, WEIR_UNRELIABLE, "late", 4, 0, 0, p.now + 5000), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0);
    CHECK_EQ(weir_next_timeout(p.a), p.now + 20000);
    p.now += 20000;
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0); /* expired */
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "b", 1, 0), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0);
    CHECK_EQ(weir_next_timeout(p.a), p.now + 20000);
    pair_close(&p);
}

/* Data that the pacer holds back too waits for the later of the two, not for one after the other. */
static void test_aggregation_runs_while_paced(void)
{
    pair p;
    weir_config ca, cb;
    uint8_t m[1000] = {0}, pk[MTU];
    int i, left = 10;
    cfg_for(&ca, 0xA0);
    cfg_for(&cb, 0xA1);
    ca.send_aggregate_us = 20000;
    ca.initial_rate_bps = ca.min_rate_bps = 800000; /* a datagram in 10 ms */
    ca.pacing_quantum_us = 1000;
    pair_open_cfg(&p, &ca, &cb);
    for (i = 0; i < left; i++) CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, m, sizeof m, 0), WEIR_OK);
    for (i = 0; i < 200 && left > 0; i++, p.now += 1000) left -= weir_emit(p.a, pk, sizeof pk, p.now) > 0;
    CHECK_EQ(left, 0);
    CHECK_EQ(send1(p.a, WEIR_UNRELIABLE, "b", 1, 0), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, pk, sizeof pk, p.now), 0);
    CHECK_EQ(weir_next_timeout(p.a), p.now + 20000);
    pair_close(&p);
}

int main(void)
{
    test_flow_control();
    test_unreliable_passes_held();
    test_held_is_quiet();
    test_credit_ping_only_when_needed();
    test_no_credit_ping_beside_data();
    test_probe_carries_data_past_held();
    test_held_is_not_aggregated_again();
    test_credit_goes_by_priority();
    test_credit_is_shared_by_weight();
    test_held_message_leaves_the_rest();
    test_idle_lane_saves_no_credit();
    test_held_lane_saves_no_turns();
    test_turns_count_within_a_priority();
    test_share_does_not_depend_on_size();
    test_lane_keeps_send_order();
    test_lane_timeout();
    test_unacked_reported_at_end();
    test_key_rotation();
    test_send_aggregation();
    test_resend_skips_aggregation();
    test_aggregated_backlog_leaves_together();
    test_aggregation_waits_anew();
    test_aggregation_runs_while_paced();
    test_pmtud();
    test_large_padding();
    test_a_probe_too_large_is_no_loss();
    test_path_shrinks_under_large_datagrams();
    test_small_probes_carry_the_message();
    test_small_probe_leaves_unreliable_whole();
    test_path_shrinks_with_all_chunks_in_use();
    test_cut_chunks_count_each_byte_once();
    test_split_takes_a_chunk();
    test_late_ack_of_a_first_part();
    test_late_ack_of_a_part_taken_for_lost();
    test_keepalive();
    test_a_move_takes_word_and_silence();
    test_an_answer_refutes_word_of_a_move();
    test_word_of_a_move_is_not_tracked();
    test_idle_timeout();
    test_sleep_resume();
    test_sleep_after_word_of_a_move();
    test_pacing();
    test_pacing_does_not_depend_on_the_calls();
    test_budget_does_not_depend_on_the_reads();
    test_budget();
    test_offer_lasts_until_the_next_read();
    test_a_slow_tick_has_its_share_to_try();
    test_the_offer_closes_in_a_stall();
    test_what_goes_over_the_budget_is_owed();
    test_long_messages_are_offered_and_owed();
    test_a_heedless_second_does_not_close_the_budget();
    test_offer_fits_by_number();
    test_window_limits_its_own();
    test_limit_of_one_is_offered();
    test_what_is_offered_is_taken();
    test_the_budget_leaves_errors_to_send();
    test_what_never_fits_is_too_big();
    test_probe_padding();
    test_stats_split();
    test_trace();
    test_ecn();
    test_lane_priority();
    test_lane_weights();
    test_lane_independence();
    test_slot_replace();
    test_deadline();
    test_lane_config();
    test_reliable_roundtrip();
    test_limits();
    test_drops();
    test_unknown_frame_is_skipped();
    test_aead();
    test_reordering_semantics();
    test_loss_notify_and_pto();
    test_backpressure();
    test_fragmentation();
    test_spurious_loss();
    test_loss_is_told_of_the_whole_burst();
    test_a_late_packet_is_no_gain();
    test_a_sleep_is_no_loss();
    test_tracking_limits();
    test_a_ping_forgets_no_message();
    test_reliable_window();
    test_unacked_holds_only_itself();
    test_free_room_in_pieces();
    test_waiting_leaves_bytes();
    test_waiting_leaves_slots();
    test_the_rest_comes_before_the_oldest();
    test_torn_message_becomes_whole();
    test_poll_small_cap();
    test_ack_range_overflow();
    test_emit_without_room();
    test_peer_timeout();
    return check_done("test_conn");
}
