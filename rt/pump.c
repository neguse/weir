/* Moves datagrams between a transport and the core, batched where the platform allows. */
#include "rt_internal.h"

typedef struct batch {
    uint8_t *bufs; /* mtu bytes each */
    size_t lens[WEIR_RT_BATCH];
    uint8_t addrs[WEIR_RT_BATCH][WEIR_ADDR_MAX];
    size_t addr_lens[WEIR_RT_BATCH];
    uint32_t ecns[WEIR_RT_BATCH];
} batch;

typedef struct weir_rt_pump {
    batch in, out;
    size_t next, end; /* in out: what the core has emitted and the transport has not taken */
    uint8_t *reply;
} weir_rt_pump;

static weir_rt_pump *pump_of(weir_rt *t)
{
    size_t room = (size_t)t->mtu * WEIR_RT_BATCH;
    weir_rt_pump *p = t->pump;
    if (p) return p;
    p = (weir_rt_pump *)malloc(sizeof *p + 2 * room + t->mtu);
    if (!p) return NULL;
    p->next = p->end = 0;
    p->in.bufs = (uint8_t *)(p + 1);
    p->out.bufs = p->in.bufs + room;
    p->reply = p->out.bufs + room;
    return t->pump = p;
}

/* False when the transport has no room for all that the core has emitted. The rest waits, for dropped here it would be
 * lost, and what the core has not emitted stays there, where it can still be replaced or expire. */
static bool send_out(weir_rt *t, weir_rt_pump *p)
{
    batch *b = &p->out;
    size_t i = p->next;
    if (p->end == 0) return true;
    p->next += weir_rt_send_batch(t, b->bufs + i * t->mtu, b->lens + i, b->addrs[i], b->addr_lens + i, WEIR_ECN_ECT0,
                                  p->end - i);
    if (p->next < p->end) return false;
    p->next = p->end = 0;
    return true;
}

size_t weir_rt_server_pump(weir_server *sv, weir_rt *t, uint64_t now_us, uint64_t wall_s)
{
    weir_rt_pump *p;
    batch *in, *out;
    size_t received = 0, n, i, rn;
    uint32_t client;
    if (!sv || !t) return 0;
    p = pump_of(t);
    if (!p) return 0;
    in = &p->in;
    out = &p->out;
    while ((n = weir_rt_recv_batch(t, in->bufs, in->lens, in->addrs[0], in->addr_lens, in->ecns, WEIR_RT_BATCH)) > 0) {
        for (i = 0; i < n; i++) {
            if (in->addr_lens[i] == 0) continue;
            weir_server_recv_ecn(sv, in->bufs + i * t->mtu, in->lens[i], in->addrs[i], in->addr_lens[i], in->ecns[i],
                                 now_us, wall_s, p->reply, t->mtu, &rn);
            if (rn > 0) weir_rt_send(t, p->reply, rn, in->addrs[i], in->addr_lens[i], WEIR_ECN_NONE);
            received++;
        }
        if (n < WEIR_RT_BATCH) break;
    }
    while (send_out(t, p)) {
        for (; p->end < WEIR_RT_BATCH; p->end++) {
            i = p->end;
            out->lens[i] = weir_server_emit(sv, out->bufs + i * t->mtu, t->mtu, out->addrs[i], &out->addr_lens[i],
                                            &client, now_us);
            if (out->lens[i] == 0) { /* that was all */
                send_out(t, p);
                return received;
            }
        }
    }
    weir_server_emit(sv, NULL, 0, in->addrs[0], in->addr_lens, &client, now_us); /* no room: the timers alone */
    return received;
}

size_t weir_rt_client_pump(weir_client *cl, weir_rt *t, const uint8_t *server_addr, size_t addr_len, uint64_t now_us)
{
    weir_rt_pump *p;
    batch *in, *out;
    size_t received = 0, n, i;
    if (!cl || !t) return 0;
    p = pump_of(t);
    if (!p) return 0;
    in = &p->in;
    out = &p->out;
    while ((n = weir_rt_recv_batch(t, in->bufs, in->lens, in->addrs[0], in->addr_lens, in->ecns, WEIR_RT_BATCH)) > 0) {
        for (i = 0; i < n; i++) {
            if (in->ecns[i] != WEIR_ECN_NONE && weir_client_state(cl) == WEIR_CLIENT_CONNECTED &&
                in->bufs[i * t->mtu] >= 8)
                weir_recv_ecn(weir_client_conn(cl), in->bufs + i * t->mtu, in->lens[i], now_us, in->ecns[i]);
            else weir_client_recv(cl, in->bufs + i * t->mtu, in->lens[i], now_us);
            received++;
        }
        if (n < WEIR_RT_BATCH) break;
    }
    for (;;) {
        if (p->end == 0) { /* else one still waits from the last call */
            out->lens[0] = weir_client_emit(cl, out->bufs, t->mtu, now_us);
            if (out->lens[0] == 0) return received;
            p->end = 1;
        }
        if (t->ops->send(t, out->bufs, out->lens[0], server_addr, addr_len, WEIR_ECN_ECT0) < 0) break;
        p->end = 0;
    }
    weir_client_emit(cl, NULL, 0, now_us); /* no room: the timers alone */
    return received;
}
