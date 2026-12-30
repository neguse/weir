/* Soak over real sockets: a server and a client exchange traffic through whatever the
 * network between them does (run it inside a namespace with netem to emulate WiFi or
 * cellular). Prints what tuning the constants needs: delivery, rtt, rate, losses,
 * spurious losses, probe timeouts, the mtu in use. Not a ctest: it takes seconds and
 * needs the network set up; see tests/soak.sh. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <poll.h>
#endif

#include "../rt/weir_rt.h"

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

int main(int argc, char **argv)
{
    /* soak_rt <bind> <peer> <seconds> [server|client]: one process per side */
    const char *bind_text = argc > 1 ? argv[1] : "127.0.0.1:0";
    const char *peer_text = argc > 2 ? argv[2] : NULL;
    int seconds = argc > 3 ? atoi(argv[3]) : 10;
    int is_server = argc > 4 && strcmp(argv[4], "server") == 0;
    uint8_t server_key[32] = {11, 22, 33}, seed[32] = {4}, user[64] = {0}, random[88], token[WEIR_TOKEN_SIZE];
    weir_rt_udp_config ucfg;
    weir_rt *t;
    uint8_t peer[WEIR_ADDR_MAX];
    size_t peer_len = 0;
    uint64_t start, now, last_report;
    void *raw;
    weir_rt_udp_config_default(&ucfg);
    ucfg.bind_len = (uint8_t)weir_rt_addr_parse(bind_text, ucfg.bind_addr, sizeof ucfg.bind_addr);
    ucfg.mtu = 1500;
    t = weir_rt_udp_open(&ucfg);
    if (!t || ucfg.bind_len == 0) {
        fprintf(stderr, "cannot bind %s\n", bind_text);
        return 2;
    }
    if (peer_text) peer_len = weir_rt_addr_parse(peer_text, peer, sizeof peer);
    weir_rt_random(random, sizeof random);
    start = now = weir_rt_now_us();
    last_report = now;
    if (is_server) {
        weir_server_config cfg;
        weir_server *sv;
        size_t n;
        uint64_t sent_msgs = 0;
        weir_server_config_default(&cfg);
        cfg.conn.max_mtu = 1500;
        cfg.conn.keepalive_us = 5000000;
        cfg.conn.lane_count = 2;
        cfg.conn.lane_priority[1] = 1;
        memcpy(cfg.server_key, server_key, 32);
        n = weir_server_size(&cfg);
        sv = weir_server_init(alloc16(n, &raw), n, &cfg, seed, now);
        while (now < start + (uint64_t)seconds * 1000000 + 2000000) {
            uint32_t client;
            weir_server_event ev[8];
            size_t k, m;
            weir_rt_server_pump(sv, t, now, weir_rt_wall_s());
            m = weir_server_poll(sv, ev, 8);
            for (k = 0; k < m; k++) {
                weir_event last[64]; /* what became of the messages that were on their way */
                printf("server: client %u %s\n", ev[k].client, ev[k].type == WEIR_SV_CONNECTED ? "connected" : "gone");
                if (ev[k].type != WEIR_SV_DISCONNECTED) continue;
                while (weir_poll(weir_server_conn(sv, ev[k].client), last, 64) > 0) {}
                weir_server_release(sv, ev[k].client);
            }
            for (client = 0; client < cfg.max_clients; client++) {
                weir_conn *c = weir_server_conn(sv, client);
                weir_event evs[64];
                weir_msg msg;
                weir_budget b;
                uint8_t payload[1200];
                if (!c) continue;
                weir_poll(c, evs, 64);
                /* state updates on lane 0 at 60 Hz (unreliable, 200 bytes) and bulk on lane 1 within the budget */
                memset(&msg, 0, sizeof msg);
                if (now - start > 1000000 && (now / 16667) != (last_report / 16667)) {
                    msg.mode = WEIR_UNRELIABLE_SEQUENCED;
                    msg.lane = 0;
                    msg.tag = sent_msgs++;
                    memset(payload, 1, 200);
                    weir_send(c, &msg, payload, 200);
                }
                msg.mode = WEIR_RELIABLE_ORDERED;
                msg.lane = 1;
                weir_budget_get(c, now, &msg, 1000, &b);
                while (b.safe_bytes >= 1000) {
                    msg.tag = sent_msgs++;
                    memset(payload, 2, 1000);
                    if (weir_send(c, &msg, payload, 1000) != WEIR_OK) break;
                    b.safe_bytes -= 1000;
                }
            }
            last_report = now;
            nap_ms(1);
            now = weir_rt_now_us();
        }
        for (uint32_t client = 0; client < cfg.max_clients; client++) {
            weir_conn *c = weir_server_conn(sv, client);
            weir_stats st;
            weir_signals sg;
            if (!c) continue;
            weir_stats_get(c, &st);
            weir_signals_get(c, &sg);
            printf("server stats: sent=%llu acked=%llu lost=%llu spurious=%llu pto=%u mtu=%u srtt=%llums minrtt=%llums "
                   "rate_safe=%llukbps rate_est=%llukbps loss=%u/1000 queued=%u msgs=%llu payload=%llu retrans=%llu\n",
                   (unsigned long long)st.packets_sent, (unsigned long long)st.packets_acked,
                   (unsigned long long)st.packets_lost, (unsigned long long)st.packets_lost_spurious, st.pto_count,
                   st.mtu_in_use, (unsigned long long)st.smoothed_rtt_us / 1000, (unsigned long long)st.min_rtt_us / 1000,
                   (unsigned long long)sg.rate_safe_bps / 1000, (unsigned long long)sg.rate_est_bps / 1000,
                   sg.loss_permille, st.queued_bytes, (unsigned long long)st.messages_sent,
                   (unsigned long long)st.payload_bytes_sent, (unsigned long long)st.retransmit_bytes_sent);
        }
        free(raw);
    } else {
        weir_client_config cfg;
        weir_client *cl;
        void *mem;
        size_t n;
        uint64_t got_state = 0, got_bulk = 0, bulk_bytes = 0, state_gap_max = 0, last_state = 0;
        if (peer_len == 0) {
            fprintf(stderr, "client needs a peer address\n");
            return 2;
        }
        weir_client_config_default(&cfg);
        cfg.conn.max_mtu = 1500;
        cfg.conn.keepalive_us = 5000000;
        cfg.conn.lane_count = 2;
        cfg.conn.lane_priority[1] = 1;
        weir_token_write(token, sizeof token, server_key, 0, weir_rt_wall_s() + 60, 1, user, random);
        n = weir_client_size(&cfg);
        mem = alloc16(n, &raw);
        weir_rt_random(random, sizeof random);
        cl = weir_client_init(mem, n, &cfg, token, sizeof token, random, now);
        while (now < start + (uint64_t)seconds * 1000000) {
            weir_event evs[64];
            size_t k, m;
            weir_rt_client_pump(cl, t, peer, peer_len, now);
            m = weir_poll(weir_client_conn(cl), evs, 64);
            for (k = 0; k < m; k++) {
                if (evs[k].type != WEIR_EV_MESSAGE) continue;
                if (evs[k].lane == 0) {
                    if (last_state && now - last_state > state_gap_max) state_gap_max = now - last_state;
                    last_state = now;
                    got_state++;
                } else {
                    got_bulk++;
                    bulk_bytes += evs[k].length;
                }
            }
            if (weir_client_state(cl) == WEIR_CLIENT_DENIED) {
                fprintf(stderr, "denied, reason %u\n", weir_client_deny_reason(cl));
                return 1;
            }
            if (weir_client_state(cl) > WEIR_CLIENT_CONNECTED && m < 64) { /* over, and polled dry: come back */
                printf("client: state=%u after %llu ms, connecting again\n", weir_client_state(cl),
                       (unsigned long long)(now - start) / 1000);
                weir_rt_random(random, sizeof random);
                if (weir_client_reconnect(cl, random, now) != WEIR_OK) return 1;
            }
            nap_ms(1);
            now = weir_rt_now_us();
        }
        {
            weir_stats st;
            weir_signals sg;
            weir_stats_get(weir_client_conn(cl), &st);
            weir_signals_get(weir_client_conn(cl), &sg);
            printf("client: state=%u state_msgs=%llu max_gap=%llums bulk_msgs=%llu bulk=%llu bytes (%llu kbps) "
                   "received=%llu dropped=%llu refused=%llu srtt=%llums mtu=%u\n",
                   weir_client_state(cl), (unsigned long long)got_state, (unsigned long long)state_gap_max / 1000,
                   (unsigned long long)got_bulk, (unsigned long long)bulk_bytes,
                   (unsigned long long)(bulk_bytes * 8 / (uint64_t)(seconds > 1 ? seconds - 1 : 1) / 1000),
                   (unsigned long long)st.packets_received, (unsigned long long)st.packets_dropped,
                   (unsigned long long)st.packets_refused, (unsigned long long)st.smoothed_rtt_us / 1000,
                   st.mtu_in_use);
        }
        weir_client_close(cl);
        weir_rt_client_pump(cl, t, peer, peer_len, now);
        free(raw);
    }
    weir_rt_close(t);
    return 0;
}
