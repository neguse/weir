#include "weir_internal.h"

size_t weir_varint_size(uint64_t v)
{
    if (v < (1u << 6)) return 1;
    if (v < (1u << 14)) return 2;
    if (v < (1u << 30)) return 4;
    if (v < ((uint64_t)1 << 62)) return 8;
    return 0;
}

size_t weir_varint_write(uint8_t *out, size_t cap, uint64_t v)
{
    uint8_t tmp[8];
    size_t n = weir_varint_size(v);
    size_t i;
    uint64_t x = v;
    if (n == 0 || n > cap) return 0;
    for (i = n; i-- > 0;) {
        tmp[i] = (uint8_t)(x & 0xffu);
        x >>= 8;
    }
    tmp[0] = (uint8_t)(tmp[0] | (uint8_t)((n == 1 ? 0u : n == 2 ? 1u : n == 4 ? 2u : 3u) << 6));
    memcpy(out, tmp, n);
    return n;
}

size_t weir_varint_read(const uint8_t *in, size_t len, uint64_t *v)
{
    uint8_t tmp[8];
    size_t n, i;
    uint64_t x = 0;
    if (len == 0) return 0;
    n = (size_t)1 << (in[0] >> 6);
    if (n > len) return 0;
    memcpy(tmp, in, n);
    tmp[0] &= 0x3fu;
    for (i = 0; i < n; i++) x = (x << 8) | tmp[i];
    *v = x;
    return n;
}

uint32_t weir_pn_len(uint64_t pn, bool has_acked, uint64_t largest_acked)
{
    uint64_t num_unacked = has_acked ? pn - largest_acked : pn + 1;
    uint32_t bits = 1; /* one spare bit beyond RFC 9000 A.2 so late reordered packets still decode */
    uint32_t bytes;
    while (num_unacked) {
        bits++;
        num_unacked >>= 1;
    }
    bytes = (bits + 7) / 8;
    if (bytes < 1) bytes = 1;
    if (bytes > 4) bytes = 4;
    return bytes;
}

void weir_pn_write(uint8_t *out, uint64_t pn, uint32_t len)
{
    uint8_t tmp[4];
    uint32_t i;
    for (i = 0; i < len; i++) tmp[i] = (uint8_t)((pn >> (8u * (len - 1 - i))) & 0xffu);
    memcpy(out, tmp, len);
}

uint64_t weir_pn_read(const uint8_t *in, uint32_t len)
{
    uint8_t tmp[4];
    uint64_t x = 0;
    uint32_t i;
    memcpy(tmp, in, len);
    for (i = 0; i < len; i++) x = (x << 8) | tmp[i];
    return x;
}

uint64_t weir_pn_decode(bool has_received, uint64_t largest_received, uint64_t truncated, uint32_t len)
{
    uint64_t expected = has_received ? largest_received + 1 : 0;
    uint64_t win = (uint64_t)1 << (8u * len);
    uint64_t hwin = win / 2;
    uint64_t mask = win - 1;
    uint64_t candidate = (expected & ~mask) | truncated;
    if (expected >= hwin && candidate <= expected - hwin && candidate < ((uint64_t)1 << 62) - win)
        return candidate + win;
    if (candidate > expected + hwin && candidate >= win) return candidate - win;
    return candidate;
}

size_t weir_ack_write(uint8_t *out, size_t cap, const weir_range *r, uint32_t n, uint64_t ack_delay_us,
                      const uint64_t *ecn)
{
    uint8_t body[WEIR_MAX_RANGES * 16 + 64];
    size_t bl = 0, count_pos, hdr, tail = 0;
    uint32_t i, count = 0;
    if (n == 0 || n > WEIR_MAX_RANGES) return 0;
    if (ecn) tail = weir_varint_size(ecn[0]) + weir_varint_size(ecn[1]) + weir_varint_size(ecn[2]);
    bl += weir_varint_write(body + bl, sizeof body - bl, r[0].hi);
    bl += weir_varint_write(body + bl, sizeof body - bl, ack_delay_us);
    count_pos = bl; /* two-byte varint, patched once the count is known */
    bl += 2;
    bl += weir_varint_write(body + bl, sizeof body - bl, r[0].hi - r[0].lo);
    if (1 + weir_varint_size(bl + tail) + bl + tail > cap) return 0;
    for (i = 1; i < n; i++) {
        uint64_t gap = r[i - 1].lo - r[i].hi - 2;
        uint64_t len = r[i].hi - r[i].lo;
        size_t add = weir_varint_size(gap) + weir_varint_size(len);
        if (1 + weir_varint_size(bl + add + tail) + bl + add + tail > cap) break;
        bl += weir_varint_write(body + bl, sizeof body - bl, gap);
        bl += weir_varint_write(body + bl, sizeof body - bl, len);
        count++;
    }
    body[count_pos] = (uint8_t)(0x40u | (count >> 8));
    body[count_pos + 1] = (uint8_t)(count & 0xffu);
    if (ecn) { /* ECT(0), ECT(1), CE counts, as in a QUIC ACK_ECN frame */
        bl += weir_varint_write(body + bl, sizeof body - bl, ecn[0]);
        bl += weir_varint_write(body + bl, sizeof body - bl, ecn[1]);
        bl += weir_varint_write(body + bl, sizeof body - bl, ecn[2]);
    }
    out[0] = WEIR_FR_ACK;
    hdr = 1 + weir_varint_write(out + 1, cap - 1, bl);
    memcpy(out + hdr, body, bl);
    return hdr + bl;
}

int weir_ack_open(weir_ack_reader *r, const uint8_t *body, size_t len)
{
    size_t n;
    uint64_t count;
    r->p = body;
    r->len = len;
    if ((n = weir_varint_read(r->p, r->len, &r->largest)) == 0) return -1;
    r->p += n;
    r->len -= n;
    if ((n = weir_varint_read(r->p, r->len, &r->ack_delay_us)) == 0) return -1;
    r->p += n;
    r->len -= n;
    if ((n = weir_varint_read(r->p, r->len, &count)) == 0) return -1;
    r->p += n;
    r->len -= n;
    if ((n = weir_varint_read(r->p, r->len, &r->first_range)) == 0) return -1;
    r->p += n;
    r->len -= n;
    if (r->first_range > r->largest) return -1;
    r->remaining = count;
    r->next_lo = r->largest - r->first_range;
    r->first = true;
    return 0;
}

/* After the ranges: ECN counts if present. Returns -1 if the trailer is malformed. */
int weir_ack_ecn(weir_ack_reader *r)
{
    size_t n;
    uint32_t i;
    r->has_ecn = false;
    if (r->len == 0) return 0;
    for (i = 0; i < 3; i++) {
        if ((n = weir_varint_read(r->p, r->len, &r->ecn[i])) == 0) return -1;
        r->p += n;
        r->len -= n;
    }
    r->has_ecn = true;
    return r->len == 0 ? 0 : -1;
}

int weir_ack_next(weir_ack_reader *r, uint64_t *lo, uint64_t *hi)
{
    size_t n;
    uint64_t gap, len;
    if (r->first) {
        r->first = false;
        *lo = r->next_lo;
        *hi = r->largest;
        return 1;
    }
    if (r->remaining == 0) return 0;
    if ((n = weir_varint_read(r->p, r->len, &gap)) == 0) return -1;
    r->p += n;
    r->len -= n;
    if ((n = weir_varint_read(r->p, r->len, &len)) == 0) return -1;
    r->p += n;
    r->len -= n;
    if (r->next_lo < gap + 2) return -1;
    *hi = r->next_lo - gap - 2;
    if (*hi < len) return -1;
    *lo = *hi - len;
    r->next_lo = *lo;
    r->remaining--;
    return 1;
}

bool weir_rangeset_contains(const weir_rangeset *s, uint64_t pn)
{
    uint32_t i;
    for (i = 0; i < s->n; i++) {
        if (pn > s->r[i].hi) return false;
        if (pn >= s->r[i].lo) return true;
    }
    return false;
}

void weir_rangeset_insert(weir_rangeset *s, uint64_t pn)
{
    uint32_t i = 0;
    if (pn < s->floor) return;
    while (i < s->n && s->r[i].lo > pn + 1) i++;
    if (i < s->n && s->r[i].hi + 1 >= pn) {
        if (pn > s->r[i].hi) s->r[i].hi = pn;
        if (pn < s->r[i].lo) s->r[i].lo = pn;
        if (i + 1 < s->n && s->r[i + 1].hi + 1 >= s->r[i].lo) {
            s->r[i].lo = s->r[i + 1].lo;
            memmove(&s->r[i + 1], &s->r[i + 2], (size_t)(s->n - i - 2) * sizeof(weir_range));
            s->n--;
        }
        return;
    }
    if (s->n == WEIR_MAX_RANGES) {
        if (i == s->n) { /* below every tracked range: forget it rather than the newer history */
            s->floor = pn + 1;
            return;
        }
        s->floor = s->r[s->n - 1].hi + 1;
        s->n--;
    }
    memmove(&s->r[i + 1], &s->r[i], (size_t)(s->n - i) * sizeof(weir_range));
    s->r[i].lo = pn;
    s->r[i].hi = pn;
    s->n++;
}
