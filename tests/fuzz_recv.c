/* libFuzzer harness: drives one connection with a script of operations so the
 * parser is reached in every state. Build with -fsanitize=fuzzer,address,undefined. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../ffi/weir.h"

static void *mem;
static size_t mem_len;
static weir_config cfg;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    weir_conn *c;
    uint64_t now = 1;
    size_t pos = 0;
    uint8_t out[1200];
    weir_event ev[64];
    if (!mem) {
        weir_config_default(&cfg);
        cfg.send_bytes = 16384;
        cfg.recv_bytes = 16384;
        cfg.max_messages = 16;
        cfg.max_chunks = 32;
        cfg.max_sent_packets = 16;
        cfg.max_sent_refs = 64;
        cfg.max_recv_messages = 32;
        mem_len = weir_conn_size(&cfg);
        mem = (void *)(((uintptr_t)malloc(mem_len + 16) + 15u) & ~(uintptr_t)15u);
    }
    if (size < 1) return 0;
    cfg.local_cid_len = (uint8_t)(data[0] % 9); /* the ids themselves stay zero */
    cfg.remote_cid_len = (uint8_t)((data[0] >> 4) % 9);
    pos = 1;
    c = weir_conn_init(mem, mem_len, &cfg, now);
    while (pos + 2 <= size) {
        uint8_t op = data[pos] & 7;
        size_t len = data[pos + 1];
        pos += 2;
        if (len > size - pos) len = size - pos;
        switch (op) {
        case 0:
        case 1:
        case 2:
            weir_recv(c, data + pos, len, now);
            break;
        case 3:
            weir_send(c, len & 3, data + pos, len, len);
            break;
        case 4:
            now += (uint64_t)len * 1000;
            weir_emit(c, out, sizeof out, now);
            break;
        case 5: {
            size_t n;
            while ((n = weir_emit(c, out, sizeof out, now)) > 0) weir_recv(c, out, n, now);
            break;
        }
        case 6:
            weir_poll(c, ev, len % 64);
            break;
        default:
            now += len;
            break;
        }
        pos += len;
    }
    return 0;
}
