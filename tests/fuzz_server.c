/* libFuzzer harness for the server: it and a client are fed a script of datagrams, some genuine
 * (moved between them), most arbitrary. The client changes between two addresses, and someone sends
 * its datagrams on from the one it is not at. Whatever the script, the server sends to no address
 * where the client has not got an answer to one of its datagrams. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../ffi/weir.h"

static void *sv_mem, *cl_mem;
static size_t sv_len, cl_len;
static weir_server_config scfg;
static weir_client_config ccfg;
static uint8_t token[WEIR_TOKEN_SIZE];

static void *alloc16(size_t n) { return (void *)(((uintptr_t)malloc(n + 16) + 15u) & ~(uintptr_t)15u); }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    weir_server *sv;
    weir_client *cl;
    uint64_t now = 1, wall = 1000;
    size_t pos = 0, n, rn, alen;
    uint8_t out[1200], reply[1200], addr[WEIR_ADDR_MAX], random[16] = {0};
    static const uint8_t caddr[2][4] = {{1, 2, 3, 4}, {5, 6, 7, 8}};
    int at = 0, from, heard[2] = {0, 0};
    uint32_t client;
    weir_server_event sev[8];
    weir_event ev[32];
    if (!sv_mem) {
        uint8_t key[32] = {1}, seed[32] = {2}, user[WEIR_USER_DATA] = {3}, random[88] = {4};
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
        weir_token_write(token, sizeof token, key, 0, 2000, 77, user, random);
        (void)seed;
    }
    {
        uint8_t seed[32] = {2};
        sv = weir_server_init(sv_mem, sv_len, &scfg, seed, now);
    }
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
        case 1: /* connect again with the token the server gave out */
            random[0]++;
            if (weir_client_resume_token(cl, out, sizeof out) > 0)
                cl = weir_client_init(cl_mem, cl_len, &ccfg, out, WEIR_TOKEN_SIZE, random, now);
            break;
        case 2:
            weir_client_recv(cl, data + pos, len, now);
            break;
        case 3: /* genuine exchange, of which the server gets a copy from elsewhere if len is odd */
            from = len & 1 ? !at : at;
            while ((n = weir_client_emit(cl, out, sizeof out, now)) > 0) {
                weir_server_recv(sv, out, n, caddr[from], 4, now, wall, reply, sizeof reply, &rn);
                if (rn == 0 || from != at) continue;
                weir_client_recv(cl, reply, rn, now);
                heard[at] = 1;
            }
            while ((n = weir_server_emit(sv, out, sizeof out, addr, &alen, &client, now)) > 0) {
                int to = memcmp(addr, caddr[1], 4) == 0;
                if (!heard[to]) abort();
                if (to == at) weir_client_recv(cl, out, n, now);
            }
            break;
        case 4:
            now += (uint64_t)len * 10000;
            wall += len / 100;
            break;
        case 5: {
            weir_msg m;
            memset(&m, 0, sizeof m);
            m.mode = len & 3;
            weir_send(weir_client_conn(cl), &m, data + pos, len);
            if (weir_server_conn(sv, 0)) weir_send(weir_server_conn(sv, 0), &m, data + pos, len);
            break;
        }
        case 6: {
            size_t k = weir_server_poll(sv, sev, 8), i;
            for (i = 0; i < k; i++)
                if (sev[i].type == WEIR_SV_DISCONNECTED) weir_server_release(sv, sev[i].client);
            weir_poll(weir_client_conn(cl), ev, 32);
            if (weir_server_conn(sv, 0)) weir_poll(weir_server_conn(sv, 0), ev, 32);
            break;
        }
        default:
            if (len & 1) weir_client_close(cl);
            else if (len & 2) weir_server_disconnect(sv, len & 4 ? 0 : 1);
            else at = !at;
            break;
        }
        pos += len;
    }
    return 0;
}
