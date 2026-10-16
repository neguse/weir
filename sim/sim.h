/* Deterministic network link for tests: delay, jitter (reordering), loss and a
 * bandwidth-limited tail-drop queue. Time is the caller's; nothing here reads a clock. */
#ifndef WEIR_SIM_H
#define WEIR_SIM_H

#include <stddef.h>
#include <stdint.h>

#define SIM_PACKET_MAX 1500
#define SIM_LINK_CAPACITY 4096

typedef struct sim_link_config {
    uint64_t delay_us;      /* one-way base delay */
    uint64_t jitter_us;     /* extra delay, uniform in [0, jitter_us]; reorders when larger than the packet gap */
    uint32_t loss_permille; /* 0..1000 */
    uint64_t bandwidth_bps; /* 0 = unlimited */
    uint32_t queue_bytes;   /* bottleneck queue, tail-drop; only with bandwidth_bps > 0 */
    uint32_t max_datagram;  /* larger datagrams vanish, as on a path with a smaller mtu; 0 = SIM_PACKET_MAX */
} sim_link_config;

typedef struct sim_packet {
    uint64_t arrive_us;
    uint64_t id;
    uint16_t len;
    uint8_t used;
    uint8_t data[SIM_PACKET_MAX];
} sim_packet;

typedef struct sim_link {
    sim_link_config cfg;
    uint64_t rng;
    uint64_t busy_until_us;
    uint64_t next_id;
    uint32_t count;
    uint64_t pushed;
    uint64_t lost;
    uint64_t queue_dropped;
    sim_packet pk[SIM_LINK_CAPACITY];
} sim_link;

void sim_link_init(sim_link *l, const sim_link_config *cfg, uint64_t seed);

/* 0 accepted, 1 dropped by loss or queue, -1 if the pool is full or len is too large. */
int sim_link_push(sim_link *l, uint64_t now_us, const void *data, size_t len);

/* Removes and returns the earliest packet whose arrival time is <= now_us, 0 if none. */
size_t sim_link_pop(sim_link *l, uint64_t now_us, void *out, size_t cap);

uint64_t sim_rand(uint64_t *state);

#endif
