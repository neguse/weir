/* Milestone test: every reliable message arrives, in order where ordered, with the
 * link dropping half of all packets in both directions, plus reordering and a
 * bandwidth-limited queue in some scenarios. Fully deterministic. */
#include <stdlib.h>
#include <string.h>

#include "../ffi/weir.h"
#include "../sim/sim.h"
#include "check.h"

#define MTU 1200

/* Unreliable traffic rides lane 0 at the higher priority, reliable bulk rides lane 1. */
static uint32_t lane_of(uint32_t mode) { return mode >= WEIR_RELIABLE_UNORDERED ? 1u : 0u; }

static int send1(weir_conn *c, uint32_t mode, const void *data, size_t len, uint64_t tag)
{
    weir_msg m;
    memset(&m, 0, sizeof m);
    m.lane = lane_of(mode);
    m.mode = mode;
    m.tag = tag;
    return weir_send(c, &m, data, len);
}

/* C99 has no aligned_alloc; over-allocate and keep the original pointer for free(). */
static void *alloc16(size_t size, void **raw)
{
    uint8_t *p = (uint8_t *)malloc(size + 16);
    *raw = p;
    return p ? (void *)(((uintptr_t)p + 15u) & ~(uintptr_t)15u) : NULL;
}
#define N_ORDERED 2000   /* A -> B reliable ordered, sizes up to 3000 bytes (fragmented) */
#define N_UNORDERED 1000 /* B -> A reliable unordered */
#define N_UNREL 1500     /* A -> B unreliable, tagged, every tag resolves exactly once */
#define N_USEQ 1500      /* A -> B unreliable sequenced, delivered strictly increasing */
#define TICK_US 10000
#define MAX_TIME_US 600000000

typedef struct scenario {
    const char *name;
    uint64_t seed;
    sim_link_config link;
    uint32_t max_mtu;    /* probe the path up to this; 0 leaves the datagram size at MTU */
    uint32_t recv_bytes; /* 0: the default, as much as send_bytes */
} scenario;

static uint32_t current_max_mtu, current_recv_bytes;

static sim_link link_ab, link_ba;

static uint32_t msg_len(uint32_t mode, uint32_t idx)
{
    uint64_t s = idx * 0x9E3779B97F4A7C15ull + mode;
    uint32_t h = (uint32_t)(s >> 33);
    if (mode == WEIR_RELIABLE_ORDERED) return 4 + h % 3000;
    if (mode == WEIR_RELIABLE_UNORDERED) return 4 + h % 1500;
    return 4 + h % 900;
}

static void msg_fill(uint8_t *buf, uint32_t mode, uint32_t idx)
{
    uint32_t len = msg_len(mode, idx), i;
    buf[0] = (uint8_t)idx;
    buf[1] = (uint8_t)(idx >> 8);
    buf[2] = (uint8_t)(idx >> 16);
    buf[3] = (uint8_t)(idx >> 24);
    for (i = 4; i < len; i++) buf[i] = (uint8_t)(idx * 31 + i * 7 + mode);
}

static uint32_t msg_idx(const uint8_t *b) { return b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24); }

static int msg_check(const uint8_t *buf, uint32_t len, uint32_t mode, uint32_t idx)
{
    static uint8_t expect[4096];
    if (len != msg_len(mode, idx)) return 0;
    msg_fill(expect, mode, idx);
    return memcmp(buf, expect, len) == 0;
}

typedef struct side {
    weir_conn *c;
    void *mem;
    uint32_t sent[4];
    uint32_t delivered[4];
    uint32_t next_ordered; /* expected index for reliable ordered */
    uint32_t last_useq;
    int has_useq;
    uint8_t seen_unordered[N_UNORDERED];
    uint8_t unrel_resolved[N_UNREL];
    uint8_t useq_resolved[N_USEQ];
    uint32_t acked_reliable;
    uint32_t errors;
    uint32_t nospace; /* datagrams refused for lack of receive buffer */
} side;

static void side_open(side *s, uint8_t who)
{
    weir_config cfg;
    size_t size;
    void *mem;
    weir_config_default(&cfg);
    cfg.mtu = MTU;
    cfg.max_mtu = (uint16_t)current_max_mtu;
    if (current_recv_bytes) {
        cfg.recv_bytes = current_recv_bytes;
        cfg.initial_peer_credit = current_recv_bytes / 8 * 7; /* no handshake tells the peer */
    }
    /* A is the server: its id travels on every client packet; the server -> client
     * direction uses a zero-length id. */
    cfg.local_cid_len = who == 0 ? 8 : 0;
    cfg.remote_cid_len = who == 0 ? 0 : 8;
    cfg.lane_count = 2;
    cfg.lane_priority[1] = 1;
    memset(cfg.local_cid, who, 8);
    memset(cfg.remote_cid, who ^ 1u, 8);
    memset(cfg.send_key, who, 32);
    memset(cfg.recv_key, who ^ 1u, 32);
    size = weir_conn_size(&cfg);
    memset(s, 0, sizeof *s);
    mem = alloc16(size, &s->mem);
    s->c = weir_conn_init(mem, size, &cfg, 0);
    CHECK(s->c != NULL);
}

/* The first few errors are named, so a failure says what went wrong. */
static void side_error(side *s, uint32_t who, const char *what, uint64_t a, uint64_t b)
{
    if (s->errors < 5)
        fprintf(stderr, "side %c: %s (%llu, %llu)\n", who == 0 ? 'A' : 'B', what, (unsigned long long)a,
                (unsigned long long)b);
    s->errors++;
}

static void side_poll(side *s, uint32_t who)
{
    weir_event ev[256];
    size_t n, i;
    const uint8_t *base = weir_recv_base(s->c);
    n = weir_poll(s->c, ev, 256);
    for (i = 0; i < n; i++) {
        const weir_event *e = &ev[i];
        if (e->type != WEIR_EV_TIMEOUT && e->type != WEIR_EV_CLOSED && e->lane != lane_of(e->mode))
            side_error(s, who, "lane", e->lane, e->mode);
        if (e->type == WEIR_EV_MESSAGE) {
            const uint8_t *d = base + e->offset;
            uint32_t idx = e->length >= 4 ? msg_idx(d) : 0xffffffffu;
            if (!msg_check(d, e->length, e->mode, idx)) {
                side_error(s, who, "content", e->mode, idx);
                continue;
            }
            s->delivered[e->mode]++;
            switch (e->mode) {
            case WEIR_RELIABLE_ORDERED:
                if (idx != s->next_ordered) side_error(s, who, "order", idx, s->next_ordered);
                s->next_ordered = idx + 1;
                break;
            case WEIR_RELIABLE_UNORDERED:
                if (idx >= N_UNORDERED || s->seen_unordered[idx]) side_error(s, who, "unordered twice", idx, 0);
                else s->seen_unordered[idx] = 1;
                break;
            case WEIR_UNRELIABLE_SEQUENCED:
                if (s->has_useq && idx <= s->last_useq) side_error(s, who, "sequence", idx, s->last_useq);
                s->has_useq = 1;
                s->last_useq = idx;
                break;
            default:
                break;
            }
        } else if (e->type == WEIR_EV_ACKED || e->type == WEIR_EV_LOST) {
            if (e->mode == WEIR_UNRELIABLE) {
                if (e->tag >= N_UNREL || s->unrel_resolved[e->tag]) side_error(s, who, "unreliable twice", e->tag, 0);
                else s->unrel_resolved[e->tag] = 1;
            } else if (e->mode == WEIR_UNRELIABLE_SEQUENCED) {
                if (e->tag >= N_USEQ || s->useq_resolved[e->tag]) side_error(s, who, "sequenced twice", e->tag, 0);
                else s->useq_resolved[e->tag] = 1;
            } else if (e->mode >= WEIR_RELIABLE_UNORDERED) {
                if (e->type != WEIR_EV_ACKED) side_error(s, who, "reliable lost", e->tag, e->type);
                s->acked_reliable++;
            }
        } else if (e->type == WEIR_EV_TIMEOUT || e->type == WEIR_EV_CLOSED) {
            side_error(s, who, "connection ended", e->type, 0);
        }
    }
}

static void try_send(side *s, uint32_t mode, uint32_t limit, uint32_t per_tick)
{
    static uint8_t buf[4096];
    uint32_t k;
    for (k = 0; k < per_tick && s->sent[mode] < limit; k++) {
        uint32_t idx = s->sent[mode];
        msg_fill(buf, mode, idx);
        if (send1(s->c, mode, buf, msg_len(mode, idx), idx) != WEIR_OK) break;
        s->sent[mode]++;
    }
}

static void pump(side *from, sim_link *link, uint64_t now)
{
    uint8_t buf[SIM_PACKET_MAX];
    size_t n;
    while ((n = weir_emit(from->c, buf, sizeof buf, now)) > 0) CHECK(sim_link_push(link, now, buf, n) >= 0);
}

static void deliver(sim_link *link, side *to, uint64_t now)
{
    uint8_t buf[SIM_PACKET_MAX];
    size_t n;
    while ((n = sim_link_pop(link, now, buf, sizeof buf)) > 0)
        if (weir_recv(to->c, buf, n, now) == WEIR_E_NOSPACE) to->nospace++;
}

static int run_scenario(const scenario *sc)
{
    side a, b;
    uint64_t now = 0;
    uint32_t i, done = 0;
    weir_stats sa, sb;
    int before = check_failures;
    current_max_mtu = sc->max_mtu;
    current_recv_bytes = sc->recv_bytes;
    side_open(&a, 0);
    side_open(&b, 1);
    sim_link_init(&link_ab, &sc->link, sc->seed);
    sim_link_init(&link_ba, &sc->link, sc->seed ^ 0xABCDEFull);
    while (now < MAX_TIME_US) {
        now += TICK_US;
        try_send(&a, WEIR_RELIABLE_ORDERED, N_ORDERED, 4);
        try_send(&a, WEIR_UNRELIABLE, N_UNREL, 2);
        try_send(&a, WEIR_UNRELIABLE_SEQUENCED, N_USEQ, 2);
        try_send(&b, WEIR_RELIABLE_UNORDERED, N_UNORDERED, 2);
        pump(&a, &link_ab, now);
        pump(&b, &link_ba, now);
        deliver(&link_ab, &b, now);
        deliver(&link_ba, &a, now);
        side_poll(&a, 0);
        side_poll(&b, 1);
        done = b.delivered[WEIR_RELIABLE_ORDERED] == N_ORDERED && a.delivered[WEIR_RELIABLE_UNORDERED] == N_UNORDERED &&
               a.acked_reliable == N_ORDERED && b.acked_reliable == N_UNORDERED;
        if (done) {
            uint32_t resolved = 0;
            for (i = 0; i < N_UNREL; i++) resolved += a.unrel_resolved[i];
            for (i = 0; i < N_USEQ; i++) resolved += a.useq_resolved[i];
            if (resolved == N_UNREL + N_USEQ) break;
        }
    }
    weir_stats_get(a.c, &sa);
    weir_stats_get(b.c, &sb);
    printf("%-16s t=%6.1fs  A: sent=%llu acked=%llu lost=%llu spurious=%llu payload=%llu srtt=%llums mtu=%u  "
           "B: ordered=%u/%u refused=%u  A: unordered=%u/%u  link loss=%llu/%llu qdrop=%llu\n",
           sc->name, (double)now / 1e6, (unsigned long long)sa.packets_sent, (unsigned long long)sa.packets_acked,
           (unsigned long long)sa.packets_lost, (unsigned long long)sa.packets_lost_spurious,
           (unsigned long long)sa.payload_bytes_sent, (unsigned long long)sa.smoothed_rtt_us / 1000, sa.mtu_in_use,
           b.delivered[WEIR_RELIABLE_ORDERED], N_ORDERED, b.nospace, a.delivered[WEIR_RELIABLE_UNORDERED],
           N_UNORDERED, (unsigned long long)link_ab.lost, (unsigned long long)link_ab.pushed,
           (unsigned long long)link_ab.queue_dropped);
    CHECK(done);
    CHECK_EQ(a.errors, 0);
    CHECK_EQ(b.errors, 0);
    CHECK_EQ(b.delivered[WEIR_RELIABLE_ORDERED], N_ORDERED);
    CHECK_EQ(b.next_ordered, N_ORDERED);
    CHECK_EQ(a.delivered[WEIR_RELIABLE_UNORDERED], N_UNORDERED);
    CHECK_EQ(sa.queued_bytes, 0);
    CHECK_EQ(sb.queued_bytes, 0);
    /* the simulator never duplicates or corrupts: every datagram is accepted */
    CHECK_EQ(sa.packets_dropped, 0);
    CHECK_EQ(sb.packets_dropped, 0);
    CHECK_EQ(sa.packets_refused, 0);
    CHECK_EQ(sb.packets_refused, 0);
    CHECK_EQ(b.nospace, 0);
    CHECK(b.delivered[WEIR_UNRELIABLE] <= N_UNREL);
    CHECK(b.delivered[WEIR_UNRELIABLE_SEQUENCED] <= N_USEQ);
    if (sc->link.loss_permille == 0 && sc->link.bandwidth_bps == 0) {
        CHECK_EQ(b.delivered[WEIR_UNRELIABLE], N_UNREL);
        if (sc->link.jitter_us == 0) { /* reordering drops stale sequenced messages and may look like loss */
            CHECK_EQ(b.delivered[WEIR_UNRELIABLE_SEQUENCED], N_USEQ);
            CHECK_EQ(sa.packets_lost, 0);
        } else { /* reordering alone: the thresholds adapt and under 1% is declared lost */
            CHECK(sa.packets_lost * 100 < sa.packets_sent);
            CHECK(sa.packets_lost_spurious > 0);
        }
    } else {
        CHECK(sa.packets_lost > 0);
    }
    /* a bandwidth limit shows up as queueing delay before the queue overflows: the rate
     * control keeps the queue short, so the link drops next to nothing */
    if (sc->link.bandwidth_bps) CHECK(link_ab.queue_dropped * 100 < link_ab.pushed);
    /* the datagram size settles just under what the path carries, and never above it;
     * random loss can look like a black hole and is allowed to fall back */
    if (sc->max_mtu) {
        uint32_t path = sc->link.max_datagram ? sc->link.max_datagram : sc->max_mtu;
        CHECK(sa.mtu_in_use <= path);
        if (sc->link.loss_permille == 0) CHECK(sa.mtu_in_use + 16 > path);
        CHECK(sa.mtu_probes > 0);
    } else {
        CHECK_EQ(sa.mtu_in_use, MTU);
    }
    CHECK_EQ(sa.bytes_sent, sa.payload_bytes_sent + sa.retransmit_bytes_sent + sa.header_bytes_sent +
                                sa.ack_bytes_sent + sa.ping_bytes_sent + sa.padding_bytes_sent);
    /* Once the trailing probes for lost acks are done both sides report nothing pending
     * and the link goes quiet: no ack ping-pong, no keepalive traffic. */
    {
        uint64_t idle_deadline = now + 60000000, end;
        uint64_t sent_a, sent_b;
        while (now < idle_deadline &&
               (weir_next_timeout(a.c) != UINT64_MAX || weir_next_timeout(b.c) != UINT64_MAX || link_ab.count ||
                link_ba.count)) {
            now += TICK_US;
            pump(&a, &link_ab, now);
            pump(&b, &link_ba, now);
            deliver(&link_ab, &b, now);
            deliver(&link_ba, &a, now);
        }
        CHECK(now < idle_deadline);
        weir_stats_get(a.c, &sa);
        weir_stats_get(b.c, &sb);
        sent_a = sa.packets_sent;
        sent_b = sb.packets_sent;
        for (end = now + 3000000; now < end;) {
            now += TICK_US;
            pump(&a, &link_ab, now);
            pump(&b, &link_ba, now);
            deliver(&link_ab, &b, now);
            deliver(&link_ba, &a, now);
        }
        weir_stats_get(a.c, &sa);
        weir_stats_get(b.c, &sb);
        CHECK_EQ(sa.packets_sent, sent_a);
        CHECK_EQ(sb.packets_sent, sent_b);
    }
    free(a.mem);
    free(b.mem);
    return check_failures - before;
}

int main(void)
{
    static const scenario scenarios[] = {
        {"loss50", 1, {40000, 20000, 500, 0, 0, 0}, 0, 0},
        {"loss50-seed2", 2, {40000, 20000, 500, 0, 0, 0}, 0, 0},
        {"loss50-lan", 3, {1000, 500, 500, 0, 0, 0}, 0, 0},
        {"loss50-highrtt", 4, {150000, 50000, 500, 0, 0, 0}, 0, 0},
        {"loss30-bw2m", 5, {30000, 5000, 300, 2000000, 20000, 0}, 0, 0},
        {"reorder-only", 6, {40000, 20000, 0, 0, 0, 0}, 0, 0},
        {"lossless", 7, {40000, 0, 0, 0, 0, 0}, 0, 0},
        {"pmtu1500", 8, {40000, 0, 0, 0, 0, 0}, 1500, 0},
        {"pmtu-hole1300", 9, {40000, 20000, 0, 0, 0, 1300}, 1500, 0},
        {"loss50-pmtu", 10, {40000, 20000, 500, 0, 0, 1400}, 1500, 0},
        {"loss50-smallrecv", 11, {150000, 50000, 500, 0, 0, 0}, 0, 65536},
    };
    size_t i;
    uint64_t seed;
    for (i = 0; i < sizeof scenarios / sizeof scenarios[0]; i++) run_scenario(&scenarios[i]);
    /* More seeds of the two hardest links: a stall that one seed hides shows up here. */
    for (seed = 10; seed < 18; seed++) {
        scenario sc = scenarios[0];
        sc.name = "loss50-sweep";
        sc.seed = seed;
        run_scenario(&sc);
        sc = scenarios[3];
        sc.name = "highrtt-sweep";
        sc.seed = seed;
        run_scenario(&sc);
    }
    return check_done("test_loss");
}
