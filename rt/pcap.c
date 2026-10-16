/* pcap-ng writer: each datagram inside a synthetic IP + UDP header with the real
 * addresses, link type RAW (101), so Wireshark shows the conversation. Keys go in a
 * local-use block (0x80000001) that readers skip. */
#include "rt_internal.h"

#include <stdio.h>
#ifndef _WIN32
#include <fcntl.h>
#endif

/* The file holds keys: created readable by the owner only, never through a symlink. */
static FILE *open_private(const char *path)
{
#ifdef _WIN32
    return fopen(path, "wb");
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    FILE *f;
    if (fd < 0) return NULL;
    f = fdopen(fd, "wb");
    if (!f) close(fd);
    return f;
#endif
}

struct weir_pcap {
    FILE *f;
};

static void w32(FILE *f, uint32_t v) { fwrite(&v, 4, 1, f); }
static void w16(FILE *f, uint16_t v) { fwrite(&v, 2, 1, f); }

static void pad4(FILE *f, size_t n)
{
    static const uint8_t zero[4] = {0};
    if (n % 4) fwrite(zero, 1, 4 - n % 4, f);
}

static size_t up4(size_t n) { return (n + 3) & ~(size_t)3; }

weir_pcap *weir_pcap_open(const char *path, const char *comment)
{
    weir_pcap *p;
    size_t clen = comment ? strlen(comment) : 0;
    uint32_t shb_len = (uint32_t)(28 + (clen ? 4 + up4(clen) : 0) + 4);
    if (!path) return NULL;
    p = (weir_pcap *)calloc(1, sizeof *p);
    if (!p) return NULL;
    p->f = open_private(path);
    if (!p->f) {
        free(p);
        return NULL;
    }
    /* Section Header Block */
    w32(p->f, 0x0A0D0D0Au);
    w32(p->f, shb_len);
    w32(p->f, 0x1A2B3C4Du);
    w16(p->f, 1);
    w16(p->f, 0);
    fwrite("\xff\xff\xff\xff\xff\xff\xff\xff", 1, 8, p->f);
    if (clen) {
        w16(p->f, 1); /* opt_comment */
        w16(p->f, (uint16_t)clen);
        fwrite(comment, 1, clen, p->f);
        pad4(p->f, clen);
        w32(p->f, 0); /* opt_endofopt */
    }
    w32(p->f, shb_len);
    /* Interface Description Block: LINKTYPE_RAW, microsecond timestamps (the default) */
    w32(p->f, 1);
    w32(p->f, 20);
    w16(p->f, 101);
    w16(p->f, 0);
    w32(p->f, 65535);
    w32(p->f, 20);
    return p;
}

static uint16_t csum16(const uint8_t *d, size_t n)
{
    uint32_t s = 0;
    size_t i;
    for (i = 0; i + 1 < n; i += 2) s += ((uint32_t)d[i] << 8) | d[i + 1];
    if (n & 1) s += (uint32_t)d[n - 1] << 8;
    while (s >> 16) s = (s & 0xffffu) + (s >> 16);
    return (uint16_t)~s;
}

int weir_pcap_write(weir_pcap *p, uint64_t now_us, const void *datagram, size_t len, const uint8_t *src,
                    size_t src_len, const uint8_t *dst, size_t dst_len)
{
    uint8_t hdr[40 + 8];
    size_t hl, total;
    uint32_t blen;
    bool v6;
    if (!p || !datagram || !src || !dst || src_len != dst_len) return -1;
    v6 = src_len == WEIR_RT_ADDR_V6;
    if (!v6 && src_len != WEIR_RT_ADDR_V4) return -1;
    if (len + 8 + (v6 ? 40u : 20u) > 65535) return -1;
    memset(hdr, 0, sizeof hdr);
    if (v6) {
        hdr[0] = 0x60;
        hdr[4] = (uint8_t)((len + 8) >> 8);
        hdr[5] = (uint8_t)(len + 8);
        hdr[6] = 17;
        hdr[7] = 64;
        memcpy(hdr + 8, src + 3, 16);
        memcpy(hdr + 24, dst + 3, 16);
        hl = 40;
    } else {
        hdr[0] = 0x45;
        hdr[2] = (uint8_t)((len + 28) >> 8);
        hdr[3] = (uint8_t)(len + 28);
        hdr[8] = 64;
        hdr[9] = 17;
        memcpy(hdr + 12, src + 3, 4);
        memcpy(hdr + 16, dst + 3, 4);
        {
            uint16_t c = csum16(hdr, 20);
            hdr[10] = (uint8_t)(c >> 8);
            hdr[11] = (uint8_t)c;
        }
        hl = 20;
    }
    memcpy(hdr + hl, src + 1, 2);
    memcpy(hdr + hl + 2, dst + 1, 2);
    hdr[hl + 4] = (uint8_t)((len + 8) >> 8);
    hdr[hl + 5] = (uint8_t)(len + 8);
    hl += 8;
    total = hl + len;
    blen = (uint32_t)(32 + up4(total));
    /* Enhanced Packet Block */
    w32(p->f, 6);
    w32(p->f, blen);
    w32(p->f, 0);
    w32(p->f, (uint32_t)(now_us >> 32));
    w32(p->f, (uint32_t)now_us);
    w32(p->f, (uint32_t)total);
    w32(p->f, (uint32_t)total);
    fwrite(hdr, 1, hl, p->f);
    fwrite(datagram, 1, len, p->f);
    pad4(p->f, total);
    w32(p->f, blen);
    return ferror(p->f) ? -1 : 0;
}

int weir_pcap_keys(weir_pcap *p, const uint8_t *send_key, const uint8_t *recv_key)
{
    if (!p || !send_key || !recv_key) return -1;
    w32(p->f, 0x80000001u);
    w32(p->f, 12 + 64);
    fwrite(send_key, 1, 32, p->f);
    fwrite(recv_key, 1, 32, p->f);
    w32(p->f, 12 + 64);
    return ferror(p->f) ? -1 : 0;
}

void weir_pcap_close(weir_pcap *p)
{
    if (!p) return;
    fclose(p->f);
    free(p);
}
