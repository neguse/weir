/* Moves datagrams between a transport and the core, batched where the platform allows. */
#include "rt_internal.h"

typedef struct batch {
    uint8_t *bufs;
    size_t lens[WEIR_RT_BATCH];
    uint8_t addrs[WEIR_RT_BATCH][WEIR_ADDR_MAX];
    size_t addr_lens[WEIR_RT_BATCH];
    uint32_t ecns[WEIR_RT_BATCH];
} batch;

size_t weir_rt_server_pump(weir_server *sv, weir_rt *t, uint64_t now_us, uint64_t wall_s)
{
    batch in, out;
    size_t received = 0, n, i, pending = 0;
    uint8_t *reply;
    size_t rn;
    uint32_t client;
    if (!sv || !t || !weir_rt_scratch(t)) return 0;
    in.bufs = t->scratch;
    out.bufs = t->scratch + (size_t)t->mtu * WEIR_RT_BATCH;
    reply = out.bufs + (size_t)t->mtu * WEIR_RT_BATCH;
    while ((n = weir_rt_recv_batch(t, in.bufs, in.lens, &in.addrs[0][0], in.addr_lens, in.ecns, WEIR_RT_BATCH)) > 0) {
        for (i = 0; i < n; i++) {
            if (in.addr_lens[i] == 0) continue;
            weir_server_recv_ecn(sv, in.bufs + i * t->mtu, in.lens[i], in.addrs[i], in.addr_lens[i], in.ecns[i], now_us,
                                 wall_s, reply, t->mtu, &rn);
            if (rn > 0) weir_rt_send(t, reply, rn, in.addrs[i], in.addr_lens[i], WEIR_ECN_NONE);
            received++;
        }
        if (n < WEIR_RT_BATCH) break;
    }
    for (;;) {
        size_t len = weir_server_emit(sv, out.bufs + pending * t->mtu, t->mtu, out.addrs[pending],
                                      &out.addr_lens[pending], &client, now_us);
        if (len == 0) break;
        out.lens[pending++] = len;
        if (pending == WEIR_RT_BATCH) {
            weir_rt_send_batch(t, out.bufs, out.lens, &out.addrs[0][0], out.addr_lens, WEIR_ECN_ECT0, pending);
            pending = 0;
        }
    }
    if (pending) weir_rt_send_batch(t, out.bufs, out.lens, &out.addrs[0][0], out.addr_lens, WEIR_ECN_ECT0, pending);
    return received;
}

size_t weir_rt_client_pump(weir_client *cl, weir_rt *t, const uint8_t *server_addr, size_t addr_len, uint64_t now_us)
{
    batch in;
    size_t received = 0, n, i;
    uint8_t *outbuf;
    if (!cl || !t || !weir_rt_scratch(t)) return 0;
    in.bufs = t->scratch;
    outbuf = t->scratch + (size_t)t->mtu * WEIR_RT_BATCH;
    while ((n = weir_rt_recv_batch(t, in.bufs, in.lens, &in.addrs[0][0], in.addr_lens, in.ecns, WEIR_RT_BATCH)) > 0) {
        for (i = 0; i < n; i++) {
            if (in.ecns[i] != WEIR_ECN_NONE && weir_client_state(cl) == WEIR_CLIENT_CONNECTED &&
                in.bufs[i * t->mtu] >= 8)
                weir_recv_ecn(weir_client_conn(cl), in.bufs + i * t->mtu, in.lens[i], now_us, in.ecns[i]);
            else weir_client_recv(cl, in.bufs + i * t->mtu, in.lens[i], now_us);
            received++;
        }
        if (n < WEIR_RT_BATCH) break;
    }
    for (;;) {
        size_t len = weir_client_emit(cl, outbuf, t->mtu, now_us);
        if (len == 0) break;
        if (weir_rt_send(t, outbuf, len, server_addr, addr_len, WEIR_ECN_ECT0) != 0) break;
    }
    return received;
}
