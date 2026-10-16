/* Reading a pcap-ng capture written by weir_pcap_write, and replaying the datagrams
 * addressed to one endpoint into a connection at their recorded times: the receive
 * side of a session, including the decryption, runs again exactly as it did. */
#include "rt_internal.h"

#include <stdio.h>

struct weir_pcap_reader {
    FILE *f;
    bool have_keys;
    uint8_t send_key[32];
    uint8_t recv_key[32];
};

static bool rd32(FILE *f, uint32_t *v) { return fread(v, 4, 1, f) == 1; }

weir_pcap_reader *weir_pcap_open_read(const char *path)
{
    weir_pcap_reader *r;
    uint32_t type, len, magic;
    if (!path) return NULL;
    r = (weir_pcap_reader *)calloc(1, sizeof *r);
    if (!r) return NULL;
    r->f = fopen(path, "rb");
    if (!r->f) {
        free(r);
        return NULL;
    }
    if (!rd32(r->f, &type) || !rd32(r->f, &len) || !rd32(r->f, &magic) || type != 0x0A0D0D0Au ||
        magic != 0x1A2B3C4Du || len < 28) {
        fclose(r->f);
        free(r);
        return NULL;
    }
    fseek(r->f, (long)len - 12, SEEK_CUR); /* the rest of the section header */
    return r;
}

/* Next block of type want (or any block when want is 0); body is read into buf. Returns
 * the block type, 0 at the end of the file or on a malformed block. */
static uint32_t next_block(weir_pcap_reader *r, uint8_t *buf, size_t cap, size_t *body_len)
{
    uint32_t type, len, len2;
    size_t body;
    for (;;) {
        if (!rd32(r->f, &type) || !rd32(r->f, &len)) return 0;
        if (len < 12 || (len & 3)) return 0;
        body = len - 12;
        if (body > cap) {
            fseek(r->f, (long)body, SEEK_CUR);
            if (!rd32(r->f, &len2)) return 0;
            continue; /* too large to be one of ours: skipped */
        }
        if (body && fread(buf, 1, body, r->f) != body) return 0;
        if (!rd32(r->f, &len2) || len2 != len) return 0;
        *body_len = body;
        return type;
    }
}

int weir_pcap_next(weir_pcap_reader *r, uint64_t *ts_us, uint8_t *out, size_t cap, size_t *len, uint8_t *src,
                   size_t *src_len, uint8_t *dst, size_t *dst_len)
{
    uint8_t block[65536 + 64];
    size_t body;
    if (!r || !out || !len) return -1;
    for (;;) {
        uint32_t type = next_block(r, block, sizeof block, &body);
        if (type == 0) return 0;
        if (type == 0x80000001u && body == 64) {
            memcpy(r->send_key, block, 32);
            memcpy(r->recv_key, block + 32, 32);
            r->have_keys = true;
            continue;
        }
        if (type != 6 || body < 20) continue; /* only Enhanced Packet Blocks carry datagrams */
        {
            uint32_t ts_hi, ts_lo, cap_len;
            const uint8_t *pk;
            size_t hl, plen;
            memcpy(&ts_hi, block + 4, 4);
            memcpy(&ts_lo, block + 8, 4);
            memcpy(&cap_len, block + 12, 4);
            pk = block + 20;
            if (cap_len > body - 20) continue;
            if (cap_len >= 28 && (pk[0] >> 4) == 4 && pk[9] == 17) {
                hl = 20;
                if (src && src_len) {
                    src[0] = 4;
                    memcpy(src + 1, pk + hl, 2);
                    memcpy(src + 3, pk + 12, 4);
                    *src_len = WEIR_RT_ADDR_V4;
                }
                if (dst && dst_len) {
                    dst[0] = 4;
                    memcpy(dst + 1, pk + hl + 2, 2);
                    memcpy(dst + 3, pk + 16, 4);
                    *dst_len = WEIR_RT_ADDR_V4;
                }
            } else if (cap_len >= 48 && (pk[0] >> 4) == 6 && pk[6] == 17) {
                hl = 40;
                if (src && src_len) {
                    src[0] = 6;
                    memcpy(src + 1, pk + hl, 2);
                    memcpy(src + 3, pk + 8, 16);
                    *src_len = WEIR_RT_ADDR_V6;
                }
                if (dst && dst_len) {
                    dst[0] = 6;
                    memcpy(dst + 1, pk + hl + 2, 2);
                    memcpy(dst + 3, pk + 24, 16);
                    *dst_len = WEIR_RT_ADDR_V6;
                }
            } else {
                continue;
            }
            plen = ((size_t)pk[hl + 4] << 8) | pk[hl + 5];
            if (plen < 8 || hl + plen > cap_len || plen - 8 > cap) continue;
            memcpy(out, pk + hl + 8, plen - 8);
            *len = plen - 8;
            if (ts_us) *ts_us = ((uint64_t)ts_hi << 32) | ts_lo;
            return 1;
        }
    }
}

int weir_pcap_reader_keys(const weir_pcap_reader *r, uint8_t *send_key, uint8_t *recv_key)
{
    if (!r || !r->have_keys) return 0;
    if (send_key) memcpy(send_key, r->send_key, 32);
    if (recv_key) memcpy(recv_key, r->recv_key, 32);
    return 1;
}

void weir_pcap_close_read(weir_pcap_reader *r)
{
    if (!r) return;
    fclose(r->f);
    free(r);
}

size_t weir_pcap_replay(weir_pcap_reader *r, weir_conn *c, const uint8_t *to, size_t to_len, size_t *accepted)
{
    uint8_t buf[65535], src[WEIR_ADDR_MAX], dst[WEIR_ADDR_MAX];
    size_t len, sl, dl, seen = 0, ok = 0;
    uint64_t ts;
    if (!r || !c || !to) return 0;
    while (weir_pcap_next(r, &ts, buf, sizeof buf, &len, src, &sl, dst, &dl) == 1) {
        if (dl != to_len || memcmp(dst, to, dl) != 0) continue;
        seen++;
        if (weir_recv(c, buf, len, ts) == WEIR_OK) ok++;
    }
    if (accepted) *accepted = ok;
    return seen;
}
