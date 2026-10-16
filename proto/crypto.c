/* Default AEAD: ChaCha20-Poly1305 (RFC 8439), constant time, no tables.
 * Freestanding C99. Callers may replace it through weir_crypto. */
#include "weir_internal.h"

static uint32_t ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void st64(uint8_t *p, uint64_t v)
{
    st32(p, (uint32_t)v);
    st32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t rotl(uint32_t v, uint32_t n) { return (v << n) | (v >> (32 - n)); }

#define QR(a, b, c, d)                                                                                                 \
    do {                                                                                                               \
        a += b;                                                                                                        \
        d = rotl(d ^ a, 16);                                                                                           \
        c += d;                                                                                                        \
        b = rotl(b ^ c, 12);                                                                                           \
        a += b;                                                                                                        \
        d = rotl(d ^ a, 8);                                                                                            \
        c += d;                                                                                                        \
        b = rotl(b ^ c, 7);                                                                                            \
    } while (0)

static void chacha_block(const uint32_t in[16], uint8_t out[64])
{
    uint32_t x[16];
    uint32_t i;
    memcpy(x, in, sizeof x);
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++) st32(out + 4 * i, x[i] + in[i]);
}

static void chacha_init(uint32_t st[16], const uint8_t *key, const uint8_t *nonce, uint32_t counter)
{
    uint32_t i;
    st[0] = 0x61707865u;
    st[1] = 0x3320646eu;
    st[2] = 0x79622d32u;
    st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) st[4 + i] = ld32(key + 4 * i);
    st[12] = counter;
    st[13] = ld32(nonce);
    st[14] = ld32(nonce + 4);
    st[15] = ld32(nonce + 8);
}

void weir_chacha20_xor(const uint8_t *key, const uint8_t *nonce, uint32_t counter, const uint8_t *in, size_t len,
                       uint8_t *out)
{
    uint32_t st[16];
    uint8_t ks[64];
    size_t i;
    chacha_init(st, key, nonce, counter);
    while (len > 0) {
        size_t n = len < 64 ? len : 64;
        chacha_block(st, ks);
        st[12]++;
        for (i = 0; i < n; i++) out[i] = (uint8_t)(in[i] ^ ks[i]);
        in += n;
        out += n;
        len -= n;
    }
}

/* Poly1305 in radix 2^26 (poly1305-donna). */
typedef struct poly1305 {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
} poly1305;

static void poly_init(poly1305 *p, const uint8_t *key)
{
    p->r[0] = ld32(key + 0) & 0x3ffffffu;
    p->r[1] = (ld32(key + 3) >> 2) & 0x3ffff03u;
    p->r[2] = (ld32(key + 6) >> 4) & 0x3ffc0ffu;
    p->r[3] = (ld32(key + 9) >> 6) & 0x3f03fffu;
    p->r[4] = (ld32(key + 12) >> 8) & 0x00fffffu;
    memset(p->h, 0, sizeof p->h);
    p->pad[0] = ld32(key + 16);
    p->pad[1] = ld32(key + 20);
    p->pad[2] = ld32(key + 24);
    p->pad[3] = ld32(key + 28);
}

static void poly_block(poly1305 *p, const uint8_t *m, uint32_t hibit)
{
    uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4];
    uint64_t d0, d1, d2, d3, d4;
    uint32_t c;
    h0 += ld32(m + 0) & 0x3ffffffu;
    h1 += (ld32(m + 3) >> 2) & 0x3ffffffu;
    h2 += (ld32(m + 6) >> 4) & 0x3ffffffu;
    h3 += (ld32(m + 9) >> 6) & 0x3ffffffu;
    h4 += (ld32(m + 12) >> 8) | hibit;
    d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
    c = (uint32_t)(d0 >> 26);
    h0 = (uint32_t)d0 & 0x3ffffffu;
    d1 += c;
    c = (uint32_t)(d1 >> 26);
    h1 = (uint32_t)d1 & 0x3ffffffu;
    d2 += c;
    c = (uint32_t)(d2 >> 26);
    h2 = (uint32_t)d2 & 0x3ffffffu;
    d3 += c;
    c = (uint32_t)(d3 >> 26);
    h3 = (uint32_t)d3 & 0x3ffffffu;
    d4 += c;
    c = (uint32_t)(d4 >> 26);
    h4 = (uint32_t)d4 & 0x3ffffffu;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffffu;
    h1 += c;
    p->h[0] = h0;
    p->h[1] = h1;
    p->h[2] = h2;
    p->h[3] = h3;
    p->h[4] = h4;
}

static void poly_update(poly1305 *p, const uint8_t *m, size_t len)
{
    while (len >= 16) {
        poly_block(p, m, 1u << 24);
        m += 16;
        len -= 16;
    }
    if (len > 0) {
        uint8_t last[16];
        memset(last, 0, sizeof last);
        memcpy(last, m, len);
        last[len] = 1;
        poly_block(p, last, 0);
    }
}

static void poly_finish(poly1305 *p, uint8_t *tag)
{
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4];
    uint32_t g0, g1, g2, g3, g4, c, mask;
    uint64_t f;
    c = h1 >> 26;
    h1 &= 0x3ffffffu;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffffu;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffffu;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffffu;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ffffffu;
    h1 += c;

    g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x3ffffffu;
    g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ffffffu;
    g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ffffffu;
    g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1; /* all ones when h + 5 did not wrap below 2^130: take g */
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26));
    h1 = ((h1 >> 6) | (h2 << 20));
    h2 = ((h2 >> 12) | (h3 << 14));
    h3 = ((h3 >> 18) | (h4 << 8));

    f = (uint64_t)h0 + p->pad[0];
    h0 = (uint32_t)f;
    f = (uint64_t)h1 + p->pad[1] + (f >> 32);
    h1 = (uint32_t)f;
    f = (uint64_t)h2 + p->pad[2] + (f >> 32);
    h2 = (uint32_t)f;
    f = (uint64_t)h3 + p->pad[3] + (f >> 32);
    h3 = (uint32_t)f;
    st32(tag, h0);
    st32(tag + 4, h1);
    st32(tag + 8, h2);
    st32(tag + 12, h3);
    memset(p, 0, sizeof *p);
}

void weir_poly1305(const uint8_t *key, const uint8_t *m, size_t len, uint8_t *tag)
{
    poly1305 p;
    poly_init(&p, key);
    poly_update(&p, m, len);
    poly_finish(&p, tag);
}

/* The AEAD MAC input is aad, ct and their lengths, each part zero-padded to 16 bytes,
 * fed as whole blocks. */
static void poly_update_padded(poly1305 *p, const uint8_t *m, size_t len)
{
    while (len >= 16) {
        poly_block(p, m, 1u << 24);
        m += 16;
        len -= 16;
    }
    if (len > 0) {
        uint8_t last[16];
        memset(last, 0, sizeof last);
        memcpy(last, m, len);
        poly_block(p, last, 1u << 24);
    }
}

static void aead_tag(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len, const uint8_t *ct,
                     size_t len, uint8_t *tag)
{
    static const uint8_t zero[32] = {0};
    uint8_t otk[32];
    uint8_t lens[16];
    poly1305 p;
    weir_chacha20_xor(key, nonce, 0, zero, 32, otk);
    poly_init(&p, otk);
    memset(otk, 0, sizeof otk);
    poly_update_padded(&p, aad, aad_len);
    poly_update_padded(&p, ct, len);
    st64(lens, (uint64_t)aad_len);
    st64(lens + 8, (uint64_t)len);
    poly_block(&p, lens, 1u << 24);
    poly_finish(&p, tag);
}

/* HChaCha20 (draft-irtf-cfrg-xchacha): a 32-byte subkey from key and 16 bytes of nonce. */
static void hchacha20(const uint8_t *key, const uint8_t *in16, uint8_t *out)
{
    uint32_t x[16];
    uint32_t i;
    x[0] = 0x61707865u;
    x[1] = 0x3320646eu;
    x[2] = 0x79622d32u;
    x[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) x[4 + i] = ld32(key + 4 * i);
    for (i = 0; i < 4; i++) x[12 + i] = ld32(in16 + 4 * i);
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 4; i++) st32(out + 4 * i, x[i]);
    for (i = 0; i < 4; i++) st32(out + 16 + 4 * i, x[12 + i]);
    memset(x, 0, sizeof x);
}

void weir_key_next(const uint8_t *key, uint8_t *next)
{
    static const uint8_t label[16] = "weir key update";
    hchacha20(key, label, next);
}

/* XChaCha20-Poly1305: 24-byte nonces, safe to draw at random. Used for tokens. */
void weir_xaead_seal(const uint8_t *key, const uint8_t *nonce24, const uint8_t *aad, size_t aad_len,
                     const uint8_t *pt, size_t len, uint8_t *ct, uint8_t *tag)
{
    uint8_t sub[32], nonce[12];
    hchacha20(key, nonce24, sub);
    memset(nonce, 0, 4);
    memcpy(nonce + 4, nonce24 + 16, 8);
    weir_chacha20_xor(sub, nonce, 1, pt, len, ct);
    aead_tag(sub, nonce, aad, aad_len, ct, len, tag);
    memset(sub, 0, sizeof sub);
}

int weir_xaead_open(const uint8_t *key, const uint8_t *nonce24, const uint8_t *aad, size_t aad_len, const uint8_t *ct,
                    size_t len, const uint8_t *tag, uint8_t *pt)
{
    uint8_t sub[32], nonce[12], want[16];
    uint32_t diff = 0;
    size_t i;
    hchacha20(key, nonce24, sub);
    memset(nonce, 0, 4);
    memcpy(nonce + 4, nonce24 + 16, 8);
    aead_tag(sub, nonce, aad, aad_len, ct, len, want);
    for (i = 0; i < 16; i++) diff |= (uint32_t)(want[i] ^ tag[i]);
    if (diff == 0) weir_chacha20_xor(sub, nonce, 1, ct, len, pt);
    memset(sub, 0, sizeof sub);
    return diff == 0 ? 0 : -1;
}

static void default_seal(void *ctx, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt, size_t len, uint8_t *ct, uint8_t *tag)
{
    (void)ctx;
    weir_chacha20_xor(key, nonce, 1, pt, len, ct);
    aead_tag(key, nonce, aad, aad_len, ct, len, tag);
}

static int default_open(void *ctx, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t len, const uint8_t *tag, uint8_t *pt)
{
    uint8_t want[16];
    uint32_t diff = 0;
    size_t i;
    (void)ctx;
    aead_tag(key, nonce, aad, aad_len, ct, len, want);
    for (i = 0; i < 16; i++) diff |= (uint32_t)(want[i] ^ tag[i]);
    if (diff != 0) return -1;
    weir_chacha20_xor(key, nonce, 1, ct, len, pt);
    return 0;
}

static const weir_crypto weir_crypto_chacha = {NULL, default_seal, default_open};

const weir_crypto *weir_crypto_default(void) { return &weir_crypto_chacha; }
