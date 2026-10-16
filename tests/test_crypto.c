/* ChaCha20-Poly1305 against the RFC 8439 vectors, plus tamper and alias checks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../proto/weir_internal.h"

#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond);                                                 \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

#include "crypto_vectors.h"

static void test_seal_vector(void)
{
    const weir_crypto *cr = weir_crypto_default();
    uint8_t ct[sizeof enc_pt], tag[16], pt[sizeof enc_pt];
    cr->seal(cr->ctx, enc_key, enc_nonce, enc_aad, sizeof enc_aad, enc_pt, sizeof enc_pt, ct, tag);
    CHECK(memcmp(ct, enc_ct, sizeof enc_ct) == 0);
    CHECK(memcmp(tag, enc_tag, 16) == 0);
    CHECK(cr->open(cr->ctx, enc_key, enc_nonce, enc_aad, sizeof enc_aad, ct, sizeof ct, tag, pt) == 0);
    CHECK(memcmp(pt, enc_pt, sizeof enc_pt) == 0);
}

static void test_open_vector(void)
{
    const weir_crypto *cr = weir_crypto_default();
    uint8_t pt[sizeof dec_ct], ct[sizeof dec_ct], tag[16];
    CHECK(cr->open(cr->ctx, dec_key, dec_nonce, dec_aad, sizeof dec_aad, dec_ct, sizeof dec_ct, dec_tag, pt) == 0);
    CHECK(memcmp(pt, dec_pt, sizeof dec_pt) == 0);
    cr->seal(cr->ctx, dec_key, dec_nonce, dec_aad, sizeof dec_aad, pt, sizeof pt, ct, tag);
    CHECK(memcmp(ct, dec_ct, sizeof dec_ct) == 0);
    CHECK(memcmp(tag, dec_tag, 16) == 0);
}

static void test_tamper(void)
{
    const weir_crypto *cr = weir_crypto_default();
    uint8_t ct[sizeof dec_ct], aad[sizeof dec_aad], tag[16], pt[sizeof dec_ct];
    size_t i;
    for (i = 0; i < sizeof dec_ct; i += 37) {
        memcpy(ct, dec_ct, sizeof ct);
        ct[i] ^= 0x01;
        CHECK(cr->open(cr->ctx, dec_key, dec_nonce, dec_aad, sizeof dec_aad, ct, sizeof ct, dec_tag, pt) != 0);
    }
    for (i = 0; i < 16; i++) {
        memcpy(tag, dec_tag, 16);
        tag[i] ^= 0x80;
        CHECK(cr->open(cr->ctx, dec_key, dec_nonce, dec_aad, sizeof dec_aad, dec_ct, sizeof dec_ct, tag, pt) != 0);
    }
    memcpy(aad, dec_aad, sizeof aad);
    aad[0] ^= 1;
    CHECK(cr->open(cr->ctx, dec_key, dec_nonce, aad, sizeof aad, dec_ct, sizeof dec_ct, dec_tag, pt) != 0);
    CHECK(cr->open(cr->ctx, dec_key, dec_nonce, dec_aad, sizeof dec_aad - 1, dec_ct, sizeof dec_ct, dec_tag, pt) != 0);
    CHECK(cr->open(cr->ctx, dec_key, dec_nonce, dec_aad, sizeof dec_aad, dec_ct, sizeof dec_ct - 1, dec_tag, pt) != 0);
}

/* In-place use with every length around the block and MAC boundaries, and an empty message. */
static void test_alias_lengths(void)
{
    const weir_crypto *cr = weir_crypto_default();
    static const size_t lens[] = {0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1200, 1500};
    uint8_t key[32], nonce[12], aad[7], buf[1500], ref[1500], tag[16];
    size_t k, i;
    for (i = 0; i < 32; i++) key[i] = (uint8_t)(i * 7 + 1);
    for (i = 0; i < 12; i++) nonce[i] = (uint8_t)(0xa0 + i);
    for (i = 0; i < sizeof aad; i++) aad[i] = (uint8_t)(0x50 + i);
    for (k = 0; k < sizeof lens / sizeof lens[0]; k++) {
        size_t n = lens[k];
        for (i = 0; i < n; i++) ref[i] = (uint8_t)(i * 13 + k);
        memcpy(buf, ref, n);
        cr->seal(cr->ctx, key, nonce, aad, sizeof aad, buf, n, buf, tag);
        if (n > 0) CHECK(memcmp(buf, ref, n) != 0);
        CHECK(cr->open(cr->ctx, key, nonce, aad, sizeof aad, buf, n, tag, buf) == 0);
        CHECK(memcmp(buf, ref, n) == 0);
        nonce[11]++;
    }
}

int main(void)
{
    test_seal_vector();
    test_open_vector();
    test_tamper();
    test_alias_lengths();
    printf("test_crypto ok\n");
    return 0;
}
