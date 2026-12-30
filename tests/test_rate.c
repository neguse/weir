/* What the budget is worth. An application sends what it is offered, frame by frame, over a
 * 10 Mbit/s path that misbehaves in one way at a time, and is judged over the last third of
 * the run. One property per test, named after it. Fully deterministic. */
#include <stdlib.h>
#include <string.h>

#include "../ffi/weir.h"
#include "../sim/sim.h"
#include "check.h"

#define MTU 1200
#define TICK_US 1000
#define FRAME_US 16000
#define DELAY_US 10000
#define MOVE_US 400000 /* from one radio network to another */
#define LINK_BPS 10000000u
#define RUN_US 12000000u
#define MSG_BYTES 1000
#define OTHER_BYTES 1300 /* above weir's mtu, which tells someone else's packets from ours */
#define STATE_BPS 200000 /* a game's state updates and nothing else */

typedef struct path {
    uint64_t run_us;   /* 0: RUN_US */
    uint32_t queue_ms; /* what the bottleneck can hold */
    uint32_t loss_permille;
    int loss_ends;           /* with the first third */
    uint32_t reorder_us;     /* every packet is late by up to this, on its own */
    uint32_t jitter_us;      /* the same, but none overtakes another */
    uint32_t jitter_rare;    /* only one in this many is, and holds up the rest; 0: all */
    uint64_t jitter_seed;    /* added to the first */
    uint32_t stall_every_us; /* the bottleneck sends nothing at all this often ... */
    uint32_t stall_us;       /* ... for this long */
    uint32_t outage_every;   /* the same in us, but all that is sent meanwhile is lost */
    uint32_t outage_us;
    uint32_t outage_spares;  /* permille of that, which gets through after all */
    uint32_t later_delay_us; /* one way from the middle third on, which begins with an outage; 0: as before */
    uint64_t middle_bps;     /* the bandwidth in the middle third, and in the last; 0: as before */
    uint64_t last_bps;
    uint32_t other_window; /* packets someone else keeps in flight, from the middle third on */
    int other_bursts;      /* not all the time: a twelfth of the second second, two of the third, ... */
    uint32_t other_every;  /* or this often in us ... */
    uint32_t other_us;     /* ... for this long */
} path;

typedef struct app {
    uint64_t start_bps;  /* the rate the connection begins with */
    uint64_t demand_bps; /* 0: all it is offered */
    uint32_t frame_us;   /* 0: FRAME_US */
    uint32_t reads;      /* of the budget for each message */
    int heedless;        /* sends its demand whatever the budget says */
    uint32_t updates;    /* bytes of state update in a frame besides, whatever the budget says */
    uint32_t events;     /* the same, but reliable */
    int unreliable;      /* sends nothing again */
    uint32_t msg_bytes;  /* the messages all but the updates go in; 0: MSG_BYTES */
    uint32_t max_chunks; /* of its connection; 0: the default */
} app;

typedef struct result {
    uint64_t safe_bps; /* the mean */
    uint64_t safe_max_bps;
    uint64_t short_us;      /* how long it was less than the application's demand */
    uint64_t got_bps;       /* payload that arrived */
    uint64_t wait_us;       /* the longest at the bottleneck */
    uint32_t loss_permille; /* the most the connection measured */
    uint64_t sent;          /* packets, over the whole run */
    uint64_t overflow;      /* of these, dropped by the bottleneck */
    uint64_t digest;        /* of the size and time of each */
    uint32_t refused;       /* messages weir_send did not take */
    uint32_t offered;       /* safe bytes, at the last reading */
} result;

/* C99 has no aligned_alloc; over-allocate and keep the original pointer for free(). */
static weir_conn *open_side(uint8_t who, const app *a, void **raw)
{
    weir_config cfg;
    size_t size;
    uint8_t *p;
    weir_config_default(&cfg);
    cfg.mtu = MTU;
    cfg.initial_rate_bps = a->start_bps;
    if (a->max_chunks) cfg.max_chunks = a->max_chunks;
    memset(cfg.send_key, who, 32);
    memset(cfg.recv_key, who ^ 1u, 32);
    size = weir_conn_size(&cfg);
    p = (uint8_t *)malloc(size + 16);
    *raw = p;
    return p ? weir_conn_init((void *)(((uintptr_t)p + 15u) & ~(uintptr_t)15u), size, &cfg, 0) : NULL;
}

static int send_message(weir_conn *c, uint32_t mode, size_t len)
{
    static const uint8_t payload[MSG_BYTES] = {0};
    weir_msg m;
    memset(&m, 0, sizeof m);
    m.mode = mode;
    return weir_send(c, &m, payload, len) == WEIR_OK;
}

static uint32_t frame_us(const app *a) { return a->frame_us ? a->frame_us : FRAME_US; }

/* What the budget says to a message like that. */
static weir_budget ask(weir_conn *c, const app *a, uint64_t now, size_t len)
{
    weir_msg m;
    weir_budget b = {0, 0};
    uint32_t i;
    memset(&m, 0, sizeof m);
    m.mode = a->unreliable ? WEIR_UNRELIABLE : WEIR_RELIABLE_UNORDERED;
    for (i = 0; i < a->reads; i++) weir_budget_get(c, now, &m, len, &b);
    return b;
}

static void app_frame(weir_conn *c, const app *a, uint64_t now, result *r)
{
    uint64_t left = a->demand_bps ? a->demand_bps / 8 * frame_us(a) / 1000000 : UINT64_MAX;
    size_t len = a->msg_bytes ? a->msg_bytes : MSG_BYTES;
    if (a->updates && !send_message(c, WEIR_UNRELIABLE_SEQUENCED, a->updates)) r->refused++;
    if (a->events && !send_message(c, WEIR_RELIABLE_UNORDERED, a->events)) r->refused++;
    if (a->reads) r->offered = ask(c, a, now, len).safe_bytes;
    for (; left > 0; left -= len) {
        weir_budget b;
        if (len > left) len = (size_t)left;
        b = ask(c, a, now, len);
        if (!a->heedless && (uint64_t)b.safe_bytes + b.probe_bytes < len) break;
        if (!send_message(c, a->unreliable ? WEIR_UNRELIABLE : WEIR_RELIABLE_UNORDERED, len)) {
            r->refused++;
            break;
        }
    }
}

static uint64_t payload_received(weir_conn *c)
{
    weir_event ev[256];
    uint64_t bytes = 0;
    size_t n = weir_poll(c, ev, 256), i;
    for (i = 0; i < n; i++)
        if (ev[i].type == WEIR_EV_MESSAGE) bytes += ev[i].length;
    return bytes;
}

/* The bottleneck stops for a while and goes on at bps, with what already waits there too. */
static void line_change(sim_link *l, uint64_t now, uint64_t stop_us, uint64_t bps)
{
    uint64_t old = l->cfg.bandwidth_bps;
    uint32_t i;
    for (i = 0; i < SIM_LINK_CAPACITY; i++) {
        uint64_t *arrive = &l->pk[i].arrive_us;
        if (l->pk[i].used && *arrive > now + DELAY_US)
            *arrive = now + stop_us + DELAY_US + (*arrive - now - DELAY_US) * old / bps;
    }
    l->busy_until_us = now + stop_us + (l->busy_until_us > now ? (l->busy_until_us - now) * old / bps : 0);
    l->cfg.bandwidth_bps = bps;
}

static int other_sends(const path *p, uint64_t now, uint64_t run_us)
{
    if (p->other_bursts) return now % 1000000 * 12 < now / 1000000 * 1000000;
    if (p->other_every) return now % p->other_every < p->other_us;
    return now > run_us / 3;
}

static result run(const char *name, const path *p, const app *a)
{
    static sim_link line, air, back;
    static uint64_t other_due[SIM_LINK_CAPACITY];
    sim_link_config cfg;
    result r;
    void *raw_a, *raw_b;
    weir_conn *ca = open_side(0, a, &raw_a), *cb = open_side(1, a, &raw_b);
    uint64_t now, run_us = p->run_us ? p->run_us : RUN_US, last_arrival = 0, rng = 1 + p->jitter_seed, samples = 0, got;
    uint32_t other_head = 0, other_n = 0;
    uint8_t buf[SIM_PACKET_MAX];
    size_t n;
    memset(&r, 0, sizeof r);
    memset(&cfg, 0, sizeof cfg);
    sim_link_init(&air, &cfg, 1);
    cfg.delay_us = DELAY_US;
    sim_link_init(&back, &cfg, 1);
    cfg.jitter_us = p->reorder_us;
    cfg.loss_permille = p->loss_permille;
    cfg.bandwidth_bps = LINK_BPS;
    cfg.queue_bytes = LINK_BPS / 8000 * p->queue_ms;
    sim_link_init(&line, &cfg, 1);
    CHECK(ca != NULL && cb != NULL);
    if (!ca || !cb) return r;
    for (now = TICK_US; now <= run_us; now += TICK_US) {
        int last = now > run_us / 3 * 2;
        uint64_t bps = last ? p->last_bps : now > run_us / 3 ? p->middle_bps : 0;
        if (p->loss_ends && now > run_us / 3) line.cfg.loss_permille = 0;
        if (bps && bps != line.cfg.bandwidth_bps) line_change(&line, now, 0, bps);
        if (p->stall_every_us && now % p->stall_every_us == 0)
            line_change(&line, now, p->stall_us, line.cfg.bandwidth_bps);
        if (p->outage_every)
            line.cfg.loss_permille =
                now % p->outage_every + p->outage_us >= p->outage_every ? 1000 - p->outage_spares : 0;
        if (p->later_delay_us && now > run_us / 3) {
            line.cfg.loss_permille = now > run_us / 3 + MOVE_US ? 0 : 1000;
            line.cfg.delay_us = back.cfg.delay_us = p->later_delay_us;
        }
        /* someone else: a fixed window, one more packet for each that is through or lost */
        for (; other_n > 0 && other_due[other_head] <= now; other_n--)
            other_head = (other_head + 1) % SIM_LINK_CAPACITY;
        for (; other_sends(p, now, run_us) && other_n < p->other_window; other_n++) {
            memset(buf, 0, OTHER_BYTES);
            CHECK(sim_link_push(&line, now, buf, OTHER_BYTES) >= 0);
            other_due[(other_head + other_n) % SIM_LINK_CAPACITY] = line.busy_until_us + 2 * DELAY_US;
        }
        if (now % frame_us(a) == 0) app_frame(ca, a, now, &r);
        while ((n = weir_emit(ca, buf, sizeof buf, now)) > 0) {
            r.overflow -= line.queue_dropped;
            CHECK(sim_link_push(&line, now, buf, n) >= 0);
            r.overflow += line.queue_dropped;
            r.sent++;
            r.digest = (((r.digest ^ now) * 0x100000001B3ull) ^ n) * 0x100000001B3ull;
        }
        if (last && line.busy_until_us > now + r.wait_us) r.wait_us = line.busy_until_us - now;
        while ((n = sim_link_pop(&line, now, buf, sizeof buf)) > 0) {
            uint64_t arrival = now;
            if (p->jitter_us && (!p->jitter_rare || sim_rand(&rng) % p->jitter_rare == 0))
                arrival += (sim_rand(&rng) % p->jitter_us + sim_rand(&rng) % p->jitter_us) / 2;
            if (arrival < last_arrival) arrival = last_arrival;
            last_arrival = arrival;
            air.cfg.delay_us = arrival - now;
            if (n != OTHER_BYTES) CHECK(sim_link_push(&air, now, buf, n) >= 0);
        }
        while ((n = sim_link_pop(&air, now, buf, sizeof buf)) > 0) weir_recv(cb, buf, n, now);
        while ((n = weir_emit(cb, buf, sizeof buf, now)) > 0) CHECK(sim_link_push(&back, now, buf, n) >= 0);
        while ((n = sim_link_pop(&back, now, buf, sizeof buf)) > 0) weir_recv(ca, buf, n, now);
        payload_received(ca);
        got = payload_received(cb);
        if (last) {
            weir_signals sg;
            r.got_bps += got * 8;
            weir_signals_get(ca, &sg);
            r.safe_bps += sg.rate_safe_bps;
            if (sg.rate_safe_bps > r.safe_max_bps) r.safe_max_bps = sg.rate_safe_bps;
            if (sg.rate_safe_bps < a->demand_bps) r.short_us += TICK_US;
            if (sg.loss_permille > r.loss_permille) r.loss_permille = sg.loss_permille;
            samples++;
        }
    }
    r.safe_bps /= samples;
    r.got_bps = r.got_bps * 1000 / (samples * TICK_US / 1000);
    printf("%-35s safe=%5llu kbps (at most %5llu) got=%5llu kbps wait=%4llu ms sent=%5llu overflow=%llu "
           "loss=%u/1000 refused=%u\n",
           name, (unsigned long long)r.safe_bps / 1000, (unsigned long long)r.safe_max_bps / 1000,
           (unsigned long long)r.got_bps / 1000, (unsigned long long)r.wait_us / 1000, (unsigned long long)r.sent,
           (unsigned long long)r.overflow, r.loss_permille, r.refused);
    if (!a->heedless) CHECK_EQ(r.refused, 0); /* on any path: what is offered is taken, and the updates besides */
    free(raw_a);
    free(raw_b);
    return r;
}

static const app bulk = {.start_bps = 512000, .reads = 1};
static const app state = {.start_bps = LINK_BPS / 2, .demand_bps = STATE_BPS, .reads = 1};
static const app both = {.start_bps = 512000, .reads = 1, .updates = 200};
static const app stream = {.start_bps = LINK_BPS / 2, .demand_bps = LINK_BPS * 8 / 10, .reads = 1, .unreliable = 1};

static void test_jitter_alone_costs_no_budget(void)
{
    static const path p = {.queue_ms = 200, .jitter_us = 60000};
    path rare = {.queue_ms = 200, .jitter_us = 120000, .jitter_rare = 5};
    uint64_t got = 0;
    result r = run("jitter, bulk", &p, &bulk);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    CHECK(r.got_bps >= LINK_BPS * 3 / 4);
    for (; rare.jitter_seed < 6; rare.jitter_seed++) /* one run hangs on single packets */
        got += run("rare but larger jitter, bulk", &rare, &bulk).got_bps;
    CHECK(got / 6 >= LINK_BPS * 3 / 10);
    r = run("jitter, state", &p, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
}

static void test_stalls_alone_cost_no_budget(void)
{
    static const path p = {.queue_ms = 200, .jitter_us = 5000, .stall_every_us = 500000, .stall_us = 100000};
    static const path longer = {.queue_ms = 600, .jitter_us = 5000, .stall_every_us = 1500000, .stall_us = 300000};
    result r = run("stalls, bulk", &p, &bulk);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    CHECK(r.got_bps >= LINK_BPS / 2);
    r = run("stalls, state", &p, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    r = run("longer stalls, bulk", &longer, &bulk);
    CHECK(r.got_bps >= LINK_BPS / 2);
}

static void test_a_radio_out_of_reach_costs_no_budget(void)
{
    static const path p = {.queue_ms = 200, .jitter_us = 5000, .outage_every = 1500000, .outage_us = 300000};
    static const path frequent = {.queue_ms = 200, .jitter_us = 5000, .outage_every = 150000, .outage_us = 50000};
    result r = run("outages, bulk", &p, &bulk);
    CHECK(r.got_bps >= LINK_BPS / 2);
    r = run("outages, state", &p, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    r = run("outages, both", &p, &both);
    CHECK(r.got_bps >= LINK_BPS / 2);
    r = run("short and frequent outages, both", &frequent, &both);
    CHECK(r.got_bps >= LINK_BPS / 2);
}

static void test_random_loss_costs_no_budget(void)
{
    static const path p = {.queue_ms = 200, .loss_permille = 500};
    static const path less = {.run_us = 36000000, .queue_ms = 200, .loss_permille = 150};
    static const path spells = {
        .queue_ms = 200, .jitter_us = 5000, .outage_every = 200000, .outage_us = 50000, .outage_spares = 300};
    static const path long_spells = {
        .queue_ms = 200, .jitter_us = 5000, .outage_every = 4000000, .outage_us = 2000000, .outage_spares = 700};
    result r = run("random loss, bulk", &p, &bulk);
    CHECK(r.got_bps >= LINK_BPS / 2);
    r = run("random loss in short spells, both", &spells, &both);
    CHECK(r.got_bps >= LINK_BPS / 2);
    r = run("random loss in long spells, state", &long_spells, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    r = run("random loss, stream", &less, &stream);
    CHECK(r.short_us <= 250000);
}

static void test_reordering_alone_costs_no_budget(void)
{
    static const path p = {.queue_ms = 200, .reorder_us = 60000};
    result r = run("reordering, bulk", &p, &bulk);
    CHECK(r.got_bps >= LINK_BPS / 2);
}

static void test_a_packet_that_was_only_late_is_no_loss(void)
{
    static const path p = {.queue_ms = 200, .reorder_us = 100000};
    static const app steady = {.start_bps = 512000, .demand_bps = LINK_BPS / 10, .reads = 1};
    result r = run("heavy reordering, 1 Mbit/s", &p, &steady);
    CHECK(r.loss_permille <= 100);
}

static void test_someone_elses_download_costs_no_budget(void)
{
    static const path queue = {.queue_ms = 100, .other_window = 60}, losses = {.queue_ms = 10, .other_window = 60};
    static const path bursts = {.queue_ms = 100, .other_window = 60, .other_bursts = 1};
    static const path loss_bursts = {.queue_ms = 10, .other_window = 60, .other_bursts = 1};
    static const path short_stalls = {
        .queue_ms = 100, .other_window = 200, .other_bursts = 1, .stall_every_us = 500000, .stall_us = 50000};
    static const path long_stalls = {
        .queue_ms = 100, .other_window = 30, .other_bursts = 1, .stall_every_us = 700000, .stall_us = 200000};
    result r = run("someone else's queue, state", &queue, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    r = run("someone else's losses, state", &losses, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    r = run("someone else's bursts, state", &bursts, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    r = run("someone else's bursts of loss, state", &loss_bursts, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    r = run("bursts and short stalls, state", &short_stalls, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
    r = run("bursts and long stalls, state", &long_stalls, &state);
    CHECK(r.safe_bps >= LINK_BPS / 2);
}

static void test_someone_elses_losses_leave_no_inflated_budget(void)
{
    static const path p = {.queue_ms = 5, .other_window = 60, .other_every = 4000000, .other_us = 2500000};
    result r = run("someone else comes and goes, bulk", &p, &bulk);
    CHECK(r.safe_max_bps <= LINK_BPS * 3 / 2);
}

static void test_someone_elses_queue_leaves_a_share(void)
{
    static const path p = {.queue_ms = 100, .other_window = 60};
    result r = run("someone else's queue, bulk", &p, &bulk);
    CHECK(r.got_bps >= LINK_BPS / 10);
}

static void test_a_narrower_path_lowers_the_budget(void)
{
    static const path p = {.queue_ms = 400, .middle_bps = 1000000, .last_bps = 1000000};
    path jittery = p;
    result r = run("ten times narrower, bulk", &p, &bulk);
    CHECK(r.safe_max_bps <= 1500000);
    CHECK(r.wait_us <= 200000);
    CHECK(r.got_bps >= 500000);
    jittery.jitter_us = 60000;
    r = run("ten times narrower under jitter, bulk", &jittery, &bulk);
    CHECK(r.wait_us <= 200000);
    CHECK(r.got_bps >= 800000);
}

static void test_a_path_too_narrow_for_state_lowers_the_budget(void)
{
    static const path p = {.queue_ms = 400, .middle_bps = STATE_BPS / 2, .last_bps = STATE_BPS / 2};
    app heedless = state;
    result r = run("too narrow for the state updates", &p, &state);
    CHECK(r.safe_max_bps <= STATE_BPS);
    heedless.heedless = 1;
    r = run("the same, sent regardless", &p, &heedless);
    CHECK(r.safe_max_bps <= STATE_BPS);
}

static void test_jitter_does_not_hide_a_queue_of_our_own(void)
{
    static const path p = {.queue_ms = 400, .reorder_us = 60000};
    result r = run("a queue under jitter, bulk", &p, &bulk);
    CHECK(r.wait_us <= 60000);
}

static void test_a_shallow_queue_bounds_the_budget(void)
{
    static const path p = {.queue_ms = 5}, shallower = {.queue_ms = 3}, lossy = {.queue_ms = 3, .loss_permille = 300};
    static const path wider = {.queue_ms = 20, .middle_bps = LINK_BPS * 2, .last_bps = LINK_BPS * 2};
    app slow = bulk;
    result r = run("shallow queue, bulk", &p, &bulk);
    CHECK(r.safe_max_bps <= LINK_BPS * 3 / 2);
    CHECK(r.got_bps >= LINK_BPS / 2);
    r = run("shallower queue, bulk", &shallower, &bulk);
    CHECK(r.safe_max_bps <= LINK_BPS * 3 / 2);
    CHECK(r.got_bps >= LINK_BPS / 2);
    r = run("shallow queue behind random loss, bulk", &lossy, &bulk);
    CHECK(r.safe_max_bps <= LINK_BPS * 2);
    CHECK(r.got_bps >= LINK_BPS / 2);
    slow.frame_us = 50000; /* what it sends at once is several times the queue */
    r = run("shallow queue, twice the width, 20 fps", &wider, &slow);
    CHECK(r.safe_max_bps <= LINK_BPS * 2 * 3 / 2);
    CHECK(r.got_bps >= LINK_BPS * 2 / 2);
}

static void test_a_path_that_stops_losing_is_not_taken_for_lossy(void)
{
    static const path p = {.run_us = 36000000, .queue_ms = 5, .loss_permille = 500, .loss_ends = 1,
                           .middle_bps = LINK_BPS * 45 / 100, .last_bps = LINK_BPS * 45 / 100};
    result r = run("random loss, then a shallow queue", &p, &stream);
    CHECK(r.safe_max_bps <= LINK_BPS * 3 / 4);
}

static void test_the_budget_returns_when_the_path_does(void)
{
    static const path p = {.queue_ms = 200, .middle_bps = LINK_BPS / 5, .last_bps = LINK_BPS};
    result r = run("narrower for a while, bulk", &p, &bulk);
    CHECK(r.safe_max_bps >= LINK_BPS / 2);
}

/* All that is sent in a frame may be acknowledged before the next one. The delay is judged all the same. */
static void test_a_delay_that_stays_costs_no_budget(void)
{
    static const path moved = {.queue_ms = 200, .later_delay_us = 4 * DELAY_US};
    static const path narrower = {.queue_ms = 200, .middle_bps = LINK_BPS / 5, .last_bps = LINK_BPS / 5};
    app slow = bulk;
    result r = run("out of reach, then farther, bulk", &moved, &bulk);
    CHECK(r.got_bps >= LINK_BPS * 3 / 4);
    slow.frame_us = 50000;
    r = run("five times narrower, 20 fps, bulk", &narrower, &slow);
    CHECK(r.got_bps >= LINK_BPS / 5 * 3 / 4);
}

/* run() looks at that on every path. On these, what waits for a late resend uses up one thing
 * after the other: bytes, the reliable window, messages, chunks. */
static void test_nothing_within_the_budget_is_refused(void)
{
    static const path late = {.queue_ms = 200, .jitter_us = 200000, .loss_permille = 50};
    static const path sooner = {.queue_ms = 200, .jitter_us = 60000, .loss_permille = 50};
    app a = both;
    run("late resends, both", &late, &a);
    a.msg_bytes = 300;
    a.events = 40;
    run("late resends, both and events, 300 bytes", &late, &a);
    a.events = 0;
    a.msg_bytes = 100;
    run("late resends, both, 100 bytes", &sooner, &a);
    a.msg_bytes = 30;
    run("late resends, both, 30 bytes", &sooner, &a);
    a.unreliable = 1;
    run("losses, both, 30 bytes", &sooner, &a);
    a.msg_bytes = 100;
    run("losses, both, 100 bytes", &sooner, &a);
    a = both;
    a.max_chunks = 64;
    run("resends, both, few chunks", &sooner, &a);
}

static void test_a_few_tiny_messages_do_not_close_the_budget(void)
{
    static const path p = {.queue_ms = 200};
    static const app tiny = {.start_bps = LINK_BPS / 2, .demand_bps = 8, .reads = 1, .updates = 4};
    result r = run("tiny updates", &p, &tiny);
    CHECK(r.offered >= LINK_BPS / 2 / 8 * (FRAME_US / 1000) / 1000 * 3 / 4);
}

static void test_reading_the_budget_changes_nothing_sent(void)
{
    static const path p = {.queue_ms = 100, .other_window = 60, .other_bursts = 1};
    static const app blind = {.start_bps = LINK_BPS / 2, .demand_bps = LINK_BPS / 10, .heedless = 1};
    app watching = blind;
    result r = run("never reads the budget", &p, &blind), q;
    watching.reads = 3;
    q = run("reads it and does not care", &p, &watching);
    CHECK_EQ(r.digest, q.digest);
    CHECK_EQ(r.safe_bps, q.safe_bps);
}

static void test_a_slower_tick_costs_no_budget(void)
{
    static const path p = {.queue_ms = 200};
    app slow = bulk;
    for (slow.frame_us = 50000; slow.frame_us <= 100000; slow.frame_us *= 2) {
        result r = run("20 and 10 frames a second, bulk", &p, &slow);
        CHECK(r.got_bps >= LINK_BPS * 3 / 4);
    }
}

static void test_reading_it_again_at_once_changes_nothing(void)
{
    static const path p = {.queue_ms = 100};
    app often = bulk;
    result r = run("reads it once a frame", &p, &bulk), q;
    often.reads = 50;
    q = run("reads it 50 times a frame", &p, &often);
    CHECK_EQ(q.digest, r.digest);
}

int main(void)
{
    test_jitter_alone_costs_no_budget();
    test_stalls_alone_cost_no_budget();
    test_a_radio_out_of_reach_costs_no_budget();
    test_random_loss_costs_no_budget();
    test_reordering_alone_costs_no_budget();
    test_a_packet_that_was_only_late_is_no_loss();
    test_someone_elses_download_costs_no_budget();
    test_someone_elses_losses_leave_no_inflated_budget();
    test_someone_elses_queue_leaves_a_share();
    test_a_narrower_path_lowers_the_budget();
    test_a_path_too_narrow_for_state_lowers_the_budget();
    test_jitter_does_not_hide_a_queue_of_our_own();
    test_a_shallow_queue_bounds_the_budget();
    test_a_path_that_stops_losing_is_not_taken_for_lossy();
    test_the_budget_returns_when_the_path_does();
    test_a_delay_that_stays_costs_no_budget();
    test_nothing_within_the_budget_is_refused();
    test_a_few_tiny_messages_do_not_close_the_budget();
    test_reading_the_budget_changes_nothing_sent();
    test_a_slower_tick_costs_no_budget();
    test_reading_it_again_at_once_changes_nothing();
    return check_done("test_rate");
}
