/* libFuzzer harness: drives one connection with a script of operations so the
 * parser is reached in every state. Build with -fsanitize=fuzzer,address,undefined. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "../ffi/weir.h"

static void *mem;
static size_t mem_len;
static weir_config cfg;

/* The AEAD is bypassed so the fuzzer reaches the frame parser; it has its own test. */
static void null_seal(void *ctx, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                      const uint8_t *pt, size_t len, uint8_t *ct, uint8_t *tag)
{
    (void)ctx, (void)key, (void)nonce, (void)aad, (void)aad_len;
    memmove(ct, pt, len);
    memset(tag, 0, 16);
}

static int null_open(void *ctx, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t len, const uint8_t *tag, uint8_t *pt)
{
    (void)ctx, (void)key, (void)nonce, (void)aad, (void)aad_len, (void)tag;
    memmove(pt, ct, len);
    return 0;
}

static const weir_crypto null_crypto = {NULL, null_seal, null_open};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    weir_conn *c;
    uint64_t now = 1;
    size_t pos = 0;
    uint8_t out[1200];
    weir_event ev[64];
    if (!mem) {
        weir_config_default(&cfg);
        cfg.send_bytes = cfg.recv_bytes = 1024; /* a few messages fill them, so they wrap and have gaps */
        cfg.max_messages = 16;
        cfg.max_chunks = 32;
        cfg.max_sent_packets = 16;
        cfg.max_sent_refs = 64;
        cfg.max_recv_messages = 32;
        cfg.lane_count = 2;
        cfg.lane_priority[1] = 1;
        cfg.max_slots = 3;
        mem_len = weir_conn_size(&cfg);
        mem = (void *)(((uintptr_t)malloc(mem_len + 16) + 15u) & ~(uintptr_t)15u);
    }
    if (size < 1) return 0;
    cfg.local_cid_len = (uint8_t)(data[0] % 9); /* the ids themselves stay zero */
    cfg.remote_cid_len = (uint8_t)((data[0] >> 4) % 9);
    pos = 1;
    c = weir_conn_init(mem, mem_len, &cfg, now);
    weir_conn_set_crypto(c, &null_crypto);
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
        case 3: {
            weir_msg m;
            memset(&m, 0, sizeof m);
            m.mode = len & 3;
            m.tag = len;
            m.lane = (len >> 2) & 1;
            m.slot = m.mode < 2 ? (len >> 3) & 3 : 0;
            m.deadline_us = m.mode < 2 && (len & 64) ? now + (len & 7) * 500 : 0;
            weir_send(c, &m, data + pos, len);
            break;
        }
        case 4:
            now += (uint64_t)len * 1000;
            weir_emit(c, out, len & 1 ? 0 : sizeof out, now); /* half the time without room */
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
