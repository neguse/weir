/* Lossless loopback tests of the connection semantics. The sim is not used here;
 * datagrams are handed over directly so each case can control delivery order. */
#include <stdlib.h>
#include <string.h>

#include "../proto/weir_internal.h"
#include "check.h"

#define MTU 1200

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

static void test_reliable_roundtrip(void)
{
    pair p;
    weir_event ev[8];
    size_t n;
    pair_open(&p);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "one", 3, 1), WEIR_OK);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "two", 3, 2), WEIR_OK);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "", 0, 3), WEIR_OK);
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
    CHECK_EQ(weir_send(p.a, WEIR_UNRELIABLE, big, 1200, 0), WEIR_E_TOOBIG);
    CHECK_EQ(weir_send(p.a, WEIR_UNRELIABLE_SEQUENCED, big, 1200, 0), WEIR_E_TOOBIG);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, big, sizeof big, 0), WEIR_E_TOOBIG);
    CHECK_EQ(weir_send(p.a, 4, big, 1, 0), WEIR_E_INVALID);
    CHECK_EQ(weir_send(p.a, WEIR_UNRELIABLE, NULL, 1, 0), WEIR_E_INVALID);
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
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "x", 1, 0), WEIR_OK);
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
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "x", 1, 7), WEIR_OK);
    n = weir_emit(p.a, pkt, sizeof pkt, p.now);
    CHECK(n > 16);
    CHECK_EQ(weir_recv(p.b, pkt, n, p.now), WEIR_E_DROPPED); /* wrong key */
    memcpy(tmp, pkt, n);
    tmp[n - 17] ^= 1;
    CHECK_EQ(weir_recv(p.b, tmp, n, p.now), WEIR_E_DROPPED);
    pair_close(&p);
    pair_open(&p);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "x", 1, 7), WEIR_OK);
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
    CHECK_EQ(weir_send(p.a, WEIR_UNRELIABLE_SEQUENCED, "a", 1, 0), WEIR_OK);
    n1 = emit_one(p.a, p1, p.now);
    CHECK_EQ(weir_send(p.a, WEIR_UNRELIABLE_SEQUENCED, "b", 1, 0), WEIR_OK);
    n2 = emit_one(p.a, p2, p.now);
    CHECK_EQ(weir_recv(p.b, p2, n2, p.now), WEIR_OK);
    CHECK_EQ(weir_recv(p.b, p1, n1, p.now), WEIR_OK);
    CHECK_EQ(weir_poll(p.b, ev, 8), 1);
    CHECK(memcmp(weir_recv_base(p.b) + ev[0].offset, "b", 1) == 0);

    /* reliable unordered: delivered as they arrive */
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_UNORDERED, "c", 1, 0), WEIR_OK);
    n1 = emit_one(p.a, p1, p.now);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_UNORDERED, "d", 1, 0), WEIR_OK);
    n2 = emit_one(p.a, p2, p.now);
    CHECK_EQ(weir_recv(p.b, p2, n2, p.now), WEIR_OK);
    CHECK_EQ(weir_recv(p.b, p1, n1, p.now), WEIR_OK);
    CHECK_EQ(weir_poll(p.b, ev, 8), 2);
    CHECK(memcmp(weir_recv_base(p.b) + ev[0].offset, "d", 1) == 0);
    CHECK(memcmp(weir_recv_base(p.b) + ev[1].offset, "c", 1) == 0);

    /* reliable ordered: held until the gap is filled */
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "e", 1, 0), WEIR_OK);
    n1 = emit_one(p.a, p1, p.now);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "f", 1, 0), WEIR_OK);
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
    CHECK_EQ(weir_send(p.a, WEIR_UNRELIABLE, "u", 1, 77), WEIR_OK);
    n = emit_one(p.a, buf, p.now); /* dropped on the floor */
    for (i = 0; i < 3; i++) {
        p.now += 1000;
        CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 100 + i), WEIR_OK);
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
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "lonely", 6, 5), WEIR_OK);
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
    while (weir_send(p.a, WEIR_RELIABLE_ORDERED, data, sizeof data, (uint64_t)sent) == WEIR_OK) sent++;
    CHECK_EQ(sent, 4);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, data, sizeof data, 99), WEIR_E_NOSPACE);
    run(&p, p.cfg.max_ack_delay_us + 2000);
    CHECK_EQ(count_events(p.a, WEIR_EV_ACKED, NULL, 0), 4);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, data, sizeof data, 99), WEIR_OK);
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
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, data, sizeof data, 1), WEIR_OK);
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
        CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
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
        CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 10 + i), WEIR_OK);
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
        CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
        n[i] = emit_one(p.a, pk[i], p.now);
    }
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 4), WEIR_OK);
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
    for (i = 0; i < 5; i++) CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
    m = emit_one(p.a, buf, p.now);
    CHECK_EQ(weir_recv(p.b, buf, m, p.now), WEIR_OK);
    CHECK_EQ(weir_emit(p.a, buf, MTU, p.now), 0);
    CHECK(weir_next_timeout(p.a) > p.now);
    run(&p, 2 * p.cfg.max_ack_delay_us + 4000); /* two ack round trips */
    CHECK_EQ(drain(p.b, WEIR_EV_MESSAGE), 5);
    CHECK_EQ(drain(p.a, WEIR_EV_ACKED), 5);
    pair_close(&p);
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
        CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
        n[i] = emit_one(p.a, pk[i], p.now);
    }
    for (i = 1; i < 4; i++) CHECK_EQ(weir_recv(p.b, pk[i], n[i], p.now), WEIR_OK);
    p.now += p.cfg.max_ack_delay_us;
    m = emit_one(p.b, buf, p.now);
    CHECK_EQ(weir_recv(p.a, buf, m, p.now), WEIR_OK);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 4), WEIR_E_NOSPACE);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_UNORDERED, "u", 1, 9), WEIR_OK); /* other modes are unaffected */
    run(&p, 50000);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 4), WEIR_OK);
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
        CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, i), WEIR_OK);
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

static void test_poll_small_cap(void)
{
    pair p;
    weir_event ev[2];
    size_t i;
    pair_open(&p);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "a", 1, 0), WEIR_OK);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "b", 1, 0), WEIR_OK);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "c", 1, 0), WEIR_OK);
    pump(&p);
    for (i = 0; i < 3; i++) {
        CHECK_EQ(weir_poll(p.b, ev, 1), 1);
        CHECK_EQ(ev[0].length, 1);
        CHECK_EQ(weir_recv_base(p.b)[ev[0].offset], 'a' + i);
    }
    CHECK_EQ(weir_poll(p.b, ev, 1), 0);
    CHECK_EQ(weir_event_capacity(p.b), p.cfg.max_messages + p.cfg.max_recv_messages + 1);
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
        CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "x", 1, i), WEIR_OK);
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
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 1), WEIR_OK);
    CHECK(emit_one(p.a, buf, p.now) > 0);
    CHECK(weir_next_timeout(p.a) <= p.now + 2000000);
    /* the peer never answers: probes stop and the timeout is reported once */
    while (p.now < 1000000 + 3000000) {
        p.now += 10000;
        weir_emit(p.a, buf, MTU, p.now);
    }
    CHECK_EQ(weir_poll(p.a, ev, 8), 1);
    CHECK_EQ(ev[0].type, WEIR_EV_TIMEOUT);
    CHECK_EQ(weir_send(p.a, WEIR_RELIABLE_ORDERED, "r", 1, 2), WEIR_E_CLOSED);
    CHECK_EQ(weir_emit(p.a, buf, MTU, p.now), 0);
    CHECK_EQ(weir_next_timeout(p.a), UINT64_MAX);
    CHECK_EQ(weir_next_timeout(p.b), UINT64_MAX); /* nothing outstanding: no timeout without data */
    pair_close(&p);
}

int main(void)
{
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
    test_tracking_limits();
    test_reliable_window();
    test_poll_small_cap();
    test_ack_range_overflow();
    test_peer_timeout();
    return check_done("test_conn");
}
