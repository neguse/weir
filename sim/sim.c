#include "sim.h"

#include <string.h>

uint64_t sim_rand(uint64_t *state)
{
    uint64_t z = (*state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

void sim_link_init(sim_link *l, const sim_link_config *cfg, uint64_t seed)
{
    memset(l, 0, sizeof *l);
    l->cfg = *cfg;
    l->rng = seed;
}

int sim_link_push(sim_link *l, uint64_t now_us, const void *data, size_t len)
{
    uint64_t depart, arrive;
    uint32_t i;
    sim_packet *p = NULL;
    if (len > SIM_PACKET_MAX) return -1;
    l->pushed++;
    if (l->cfg.max_datagram && len > l->cfg.max_datagram) {
        l->lost++; /* too big for the path: silently gone, like a black hole */
        return 1;
    }
    if (l->cfg.loss_permille > 0 && (sim_rand(&l->rng) % 1000) < l->cfg.loss_permille) {
        l->lost++;
        return 1;
    }
    depart = now_us > l->busy_until_us ? now_us : l->busy_until_us;
    if (l->cfg.bandwidth_bps > 0) {
        uint64_t queued_bytes = (depart - now_us) * l->cfg.bandwidth_bps / 8000000u;
        if (queued_bytes + len > l->cfg.queue_bytes) {
            l->queue_dropped++;
            return 1;
        }
        l->busy_until_us = depart + (uint64_t)len * 8000000u / l->cfg.bandwidth_bps;
        depart = l->busy_until_us;
    }
    arrive = depart + l->cfg.delay_us;
    if (l->cfg.jitter_us > 0) arrive += sim_rand(&l->rng) % (l->cfg.jitter_us + 1);
    for (i = 0; i < SIM_LINK_CAPACITY; i++) {
        if (!l->pk[i].used) {
            p = &l->pk[i];
            break;
        }
    }
    if (!p) return -1;
    p->used = 1;
    p->arrive_us = arrive;
    p->id = l->next_id++;
    p->len = (uint16_t)len;
    memcpy(p->data, data, len);
    l->count++;
    return 0;
}

size_t sim_link_pop(sim_link *l, uint64_t now_us, void *out, size_t cap)
{
    uint32_t i;
    sim_packet *best = NULL;
    size_t len;
    if (l->count == 0) return 0;
    for (i = 0; i < SIM_LINK_CAPACITY; i++) {
        sim_packet *p = &l->pk[i];
        if (!p->used || p->arrive_us > now_us) continue;
        if (!best || p->arrive_us < best->arrive_us || (p->arrive_us == best->arrive_us && p->id < best->id)) best = p;
    }
    if (!best || best->len > cap) return 0;
    len = best->len;
    memcpy(out, best->data, len);
    best->used = 0;
    l->count--;
    return len;
}
