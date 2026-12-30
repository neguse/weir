/* libFuzzer harness for the server: it and a client are fed a script of datagrams, some genuine
 * (moved between them), most arbitrary. The client changes between two addresses and connects
 * again, or another one that has the same token takes its place. Someone sends the datagrams on
 * from the address they do not come from, at times with what comes back there on to the client, and
 * the last RESPONSE once more from the one the client is at. Whatever the script, the server sends
 * to no address where the client has not got an answer to one of its datagrams, no two connections
 * have the same keys, all of them are with the client that was the first to get one, and when one
 * ends, the application has heard what became of every message that it sent on it. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../proto/weir_internal.h"

static void *sv_mem, *cl_mem;
static size_t sv_len, cl_len;
static weir_server_config scfg;
static weir_client_config ccfg;
static uint8_t token[WEIR_TOKEN_SIZE];

/* The key that each connection of this run sends with. */
static uint8_t keys[2048][32];
static size_t keys_n;

/* The key that each RESPONSE of this run was sealed with, and by which client. */
static struct {
    uint8_t key[32];
    uint32_t client;
} answers[2048];
static size_t answers_n;
static uint32_t owner; /* the client that got the first connection */

static void note_answer(weir_client *cl, uint32_t client)
{
    if (answers_n == sizeof answers / sizeof answers[0]) return;
    weir_conn_keys(weir_client_conn(cl), answers[answers_n].key, NULL);
    answers[answers_n++].client = client;
}

static void check_connection(const weir_conn *c)
{
    uint8_t key[32];
    size_t i;
    if (keys_n == sizeof keys / sizeof keys[0] || answers_n == sizeof answers / sizeof answers[0]) return;
    weir_conn_keys(c, keys[keys_n], key);
    for (i = 0; i < keys_n; i++)
        if (memcmp(keys[i], keys[keys_n], 32) == 0) abort();
    keys_n++;
    for (i = 0; i < answers_n && memcmp(answers[i].key, key, 32) != 0;) i++;
    if (i == answers_n || (owner && owner != answers[i].client)) abort();
    owner = answers[i].client;
}

/* Of the messages sent on each slot's connection and on the client's, those of which nothing was reported yet. */
static int unreported[3];

static void send_on(weir_conn *c, const weir_msg *m, const uint8_t *data, size_t len, int *left)
{
    *left += weir_send(c, m, data, len) == WEIR_OK;
}

static void poll_dry(weir_conn *c, int *left)
{
    weir_event ev[32];
    size_t n, k;
    while ((n = weir_poll(c, ev, 32)) > 0)
        for (k = 0; k < n; k++) {
            uint32_t t = ev[k].type;
            *left -= t == WEIR_EV_ACKED || t == WEIR_EV_LOST || t == WEIR_EV_EXPIRED;
        }
}

static void *alloc16(size_t n) { return (void *)(((uintptr_t)malloc(n + 16) + 15u) & ~(uintptr_t)15u); }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    weir_server *sv;
    weir_client *cl;
    uint64_t now = 1, wall = 1000;
    size_t pos = 0, n, rn, alen;
    uint8_t out[1200], reply[1200], addr[WEIR_ADDR_MAX], random[32] = {0};
    static const uint8_t caddr[2][4] = {{1, 2, 3, 4}, {5, 6, 7, 8}};
    uint8_t response[WEIR_RESPONSE_SIZE];
    size_t response_len = 0;
    int at = 0, from, back, heard[2] = {0, 0};
    uint32_t client, tries = 0, who = 1;
    weir_server_event sev[8];
    if (!sv_mem) {
        uint8_t key[32] = {1}, user[WEIR_USER_DATA] = {3}, token_random[88] = {4};
        weir_server_config_default(&scfg);
        scfg.max_clients = 2;
        scfg.conn.send_bytes = scfg.conn.recv_bytes = 16384;
        scfg.conn.max_messages = 16;
        scfg.conn.max_chunks = 32;
        scfg.conn.max_sent_packets = 16;
        scfg.conn.max_sent_refs = 64;
        scfg.conn.max_recv_messages = 32;
        scfg.conn.reliable_window = 16;
        memcpy(scfg.server_key, key, 32);
        sv_len = weir_server_size(&scfg);
        sv_mem = alloc16(sv_len);
        weir_client_config_default(&ccfg);
        ccfg.conn = scfg.conn;
        cl_len = weir_client_size(&ccfg);
        cl_mem = alloc16(cl_len);
        weir_token_write(token, sizeof token, key, 0, 2000, 77, user, token_random);
    }
    {
        uint8_t seed[32] = {2};
        sv = weir_server_init(sv_mem, sv_len, &scfg, seed, now);
        keys_n = answers_n = owner = 0;
        memset(unreported, 0, sizeof unreported);
    }
    weir_st32(random + WEIR_SALT_SIZE, who);
    cl = weir_client_init(cl_mem, cl_len, &ccfg, token, sizeof token, random, now);
    while (pos + 2 <= size) {
        uint8_t op = data[pos] & 7;
        size_t len = data[pos + 1];
        pos += 2;
        if (len > size - pos) len = size - pos;
        switch (op) {
        case 0:
            weir_server_recv(sv, data + pos, len, caddr[at], 4, now, wall, reply, sizeof reply, &rn);
            break;
        case 1: /* again, or another one */
            weir_st32(random, ++tries);
            if (len & 1) {
                weir_st32(random + WEIR_SALT_SIZE, ++who);
                cl = weir_client_init(cl_mem, cl_len, &ccfg, token, sizeof token, random, now);
                unreported[2] = 0;
            } else {
                if (len & 2) { /* it ends the last one first, and nobody hears */
                    weir_client_close(cl);
                    while (weir_client_emit(cl, out, sizeof out, now) > 0) {}
                    poll_dry(weir_client_conn(cl), &unreported[2]);
                }
                if (weir_client_reconnect(cl, random, now) == WEIR_OK ? unreported[2] != 0 : len & 2) abort();
            }
            break;
        case 2:
            weir_client_recv(cl, data + pos, len, now);
            break;
        case 3: /* genuine exchange, of which the server gets a copy from elsewhere if len is odd */
            from = len & 1 ? !at : at;
            back = from == at || (len & 2);
            while ((n = weir_client_emit(cl, out, sizeof out, now)) > 0) {
                if (out[0] == WEIR_HS_RESPONSE) {
                    memcpy(response, out, response_len = n);
                    note_answer(cl, who);
                }
                weir_server_recv(sv, out, n, caddr[from], 4, now, wall, reply, sizeof reply, &rn);
                if (rn == 0 || !back) continue;
                weir_client_recv(cl, reply, rn, now);
                heard[from] = 1;
            }
            while ((n = weir_server_emit(sv, out, sizeof out, addr, &alen, &client, now)) > 0) {
                int to = memcmp(addr, caddr[1], 4) == 0;
                if (!heard[to]) abort();
                if (to == at || (to == from && back)) weir_client_recv(cl, out, n, now);
            }
            break;
        case 4:
            now += (uint64_t)len * 10000;
            wall += len / 100;
            break;
        case 5: {
            weir_msg m;
            uint32_t i;
            memset(&m, 0, sizeof m);
            m.mode = len & 3;
            send_on(weir_client_conn(cl), &m, data + pos, len, &unreported[2]);
            for (i = 0; i < 2; i++) send_on(weir_server_conn(sv, i), &m, data + pos, len, &unreported[i]);
            break;
        }
        case 6: {
            size_t k = weir_server_poll(sv, sev, 8), i;
            for (i = 0; i < k; i++) {
                if (sev[i].type == WEIR_SV_CONNECTED) {
                    check_connection(weir_server_conn(sv, sev[i].client));
                } else {
                    poll_dry(weir_server_conn(sv, sev[i].client), &unreported[sev[i].client]);
                    if (unreported[sev[i].client] != 0) abort();
                    weir_server_release(sv, sev[i].client);
                }
            }
            for (i = 0; i < 2; i++) poll_dry(weir_server_conn(sv, (uint32_t)i), &unreported[i]);
            poll_dry(weir_client_conn(cl), &unreported[2]);
            if (weir_client_state(cl) > WEIR_CLIENT_CONNECTED && unreported[2] != 0) abort();
            break;
        }
        default:
            if (len & 1) weir_client_close(cl);
            else if (len & 2) weir_server_disconnect(sv, len & 4 ? 0 : 1);
            else if (!(len & 4)) at = !at;
            else weir_server_recv(sv, response, response_len, caddr[at], 4, now, wall, reply, sizeof reply, &rn);
            break;
        }
        pos += len;
    }
    return 0;
}
