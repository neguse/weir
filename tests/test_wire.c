#include "../proto/weir_internal.h"
#include "check.h"

static void test_varint(void)
{
    static const uint64_t values[] = {0, 1, 63, 64, 16383, 16384, (1u << 30) - 1, 1u << 30, ((uint64_t)1 << 62) - 1};
    static const size_t sizes[] = {1, 1, 1, 2, 2, 4, 4, 8, 8};
    uint8_t buf[8];
    uint64_t v;
    size_t i;
    for (i = 0; i < sizeof values / sizeof values[0]; i++) {
        size_t n = weir_varint_write(buf, sizeof buf, values[i]);
        CHECK_EQ(n, sizes[i]);
        CHECK_EQ(weir_varint_size(values[i]), sizes[i]);
        CHECK_EQ(weir_varint_read(buf, n, &v), n);
        CHECK_EQ(v, values[i]);
        CHECK_EQ(weir_varint_read(buf, n - 1, &v), 0);
        CHECK_EQ(weir_varint_write(buf, n - 1, values[i]), 0);
    }
    CHECK_EQ(weir_varint_size((uint64_t)1 << 62), 0);
    CHECK_EQ(weir_varint_write(buf, sizeof buf, (uint64_t)1 << 62), 0);
    CHECK_EQ(weir_varint_read(buf, 0, &v), 0);
}

static void test_pn(void)
{
    struct {
        uint64_t largest_acked;
        bool has_acked;
        uint64_t pn;
    } cases[] = {
        {0, false, 0},        {0, false, 1},        {0, false, 300},      {5, true, 6},       {5, true, 200},
        {5, true, 1000},      {100000, true, 100001}, {100000, true, 170000}, {1u << 20, true, (1u << 20) + 5000000},
        {0, true, (uint64_t)1 << 30}, /* four-byte packet number */
    };
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t buf[4];
        uint32_t len = weir_pn_len(cases[i].pn, cases[i].has_acked, cases[i].largest_acked);
        uint64_t largest_recv, lo, hi;
        CHECK(len >= 1 && len <= 4);
        weir_pn_write(buf, cases[i].pn, len);
        /* the receiver may have seen anything from largest_acked up to pn-1, or a few beyond pn */
        lo = cases[i].has_acked ? cases[i].largest_acked : 0;
        hi = cases[i].pn + 2;
        for (largest_recv = lo; largest_recv <= hi; largest_recv += (hi - lo) / 7 + 1) {
            bool has = cases[i].has_acked || largest_recv > 0;
            uint64_t got = weir_pn_decode(has, largest_recv, weir_pn_read(buf, len), len);
            if (got != cases[i].pn)
                fprintf(stderr, "pn case %zu largest_recv=%llu got=%llu\n", i, (unsigned long long)largest_recv,
                        (unsigned long long)got);
            CHECK_EQ(got, cases[i].pn);
        }
    }
    /* RFC 9000 A.3 worked example */
    CHECK_EQ(weir_pn_decode(true, 0xa82f30ea, 0x9b32, 2), 0xa82f9b32);
}

static void test_rangeset(void)
{
    weir_rangeset s;
    uint32_t i;
    memset(&s, 0, sizeof s);
    weir_rangeset_insert(&s, 5);
    weir_rangeset_insert(&s, 7);
    weir_rangeset_insert(&s, 6); /* merges into one range */
    CHECK_EQ(s.n, 1);
    CHECK_EQ(s.r[0].lo, 5);
    CHECK_EQ(s.r[0].hi, 7);
    weir_rangeset_insert(&s, 2);
    weir_rangeset_insert(&s, 10);
    CHECK_EQ(s.n, 3);
    CHECK_EQ(s.r[0].lo, 10);
    CHECK_EQ(s.r[1].lo, 5);
    CHECK_EQ(s.r[2].lo, 2);
    CHECK(weir_rangeset_contains(&s, 6));
    CHECK(weir_rangeset_contains(&s, 2));
    CHECK(!weir_rangeset_contains(&s, 3));
    CHECK(!weir_rangeset_contains(&s, 11));
    weir_rangeset_insert(&s, 8);
    weir_rangeset_insert(&s, 9); /* bridges 5..7 and 10 */
    CHECK_EQ(s.n, 2);
    CHECK_EQ(s.r[0].lo, 5);
    CHECK_EQ(s.r[0].hi, 10);
    weir_rangeset_insert(&s, 6); /* duplicate: no change */
    CHECK_EQ(s.n, 2);

    memset(&s, 0, sizeof s);
    for (i = 0; i < 2 * WEIR_MAX_RANGES + 2; i += 2) weir_rangeset_insert(&s, i);
    CHECK_EQ(s.n, WEIR_MAX_RANGES);
    CHECK_EQ(s.r[0].hi, 2 * WEIR_MAX_RANGES);
    CHECK(!weir_rangeset_contains(&s, 0)); /* lowest dropped */
    weir_rangeset_insert(&s, 0);           /* below everything while full: ignored */
    CHECK_EQ(s.n, WEIR_MAX_RANGES);
}

static void test_ack_frame(void)
{
    weir_range r[4] = {{90, 100}, {80, 85}, {70, 70}, {0, 10}};
    uint8_t buf[128];
    size_t n, i;
    weir_ack_reader rd;
    uint64_t lo, hi;
    n = weir_ack_write(buf, sizeof buf, r, 4, 1234, NULL);
    CHECK(n > 0);
    CHECK_EQ(buf[0], WEIR_FR_ACK);
    CHECK_EQ(buf[1], n - 2); /* length varint, single byte */
    CHECK_EQ(weir_ack_open(&rd, buf + 2, n - 2), 0);
    CHECK_EQ(rd.largest, 100);
    CHECK_EQ(rd.ack_delay_us, 1234);
    for (i = 0; i < 4; i++) {
        CHECK_EQ(weir_ack_next(&rd, &lo, &hi), 1);
        CHECK_EQ(lo, r[i].lo);
        CHECK_EQ(hi, r[i].hi);
    }
    CHECK_EQ(weir_ack_next(&rd, &lo, &hi), 0);

    /* truncation keeps the newest ranges */
    n = weir_ack_write(buf, 9, r, 4, 1234, NULL); /* room for the header and first range only */
    CHECK(n > 0 && n <= 9);
    CHECK_EQ(weir_ack_open(&rd, buf + 2, n - 2), 0);
    CHECK_EQ(weir_ack_next(&rd, &lo, &hi), 1);
    CHECK_EQ(hi, 100);
    CHECK_EQ(weir_ack_next(&rd, &lo, &hi), 0);
    CHECK_EQ(weir_ack_write(buf, 3, r, 4, 1234, NULL), 0);
    {
        uint64_t ecn[3] = {5, 0, 70000};
        n = weir_ack_write(buf, sizeof buf, r, 4, 1234, ecn);
        CHECK(n > 0);
        CHECK_EQ(weir_ack_open(&rd, buf + 2, n - 2), 0);
        while (weir_ack_next(&rd, &lo, &hi) == 1) {
        }
        CHECK_EQ(weir_ack_ecn(&rd), 0);
        CHECK(rd.has_ecn);
        CHECK_EQ(rd.ecn[0], 5);
        CHECK_EQ(rd.ecn[2], 70000);
        n = weir_ack_write(buf, sizeof buf, r, 4, 1234, NULL);
        CHECK_EQ(weir_ack_open(&rd, buf + 2, n - 2), 0);
        while (weir_ack_next(&rd, &lo, &hi) == 1) {
        }
        CHECK_EQ(weir_ack_ecn(&rd), 0);
        CHECK(!rd.has_ecn);
        CHECK_EQ(weir_ack_open(&rd, buf + 2, n - 1), 0); /* one stray byte after the ranges */
        while (weir_ack_next(&rd, &lo, &hi) == 1) {
        }
        CHECK_EQ(weir_ack_ecn(&rd), -1);
    }

    /* malformed: first range larger than largest */
    buf[0] = 5;
    buf[1] = 0;
    buf[2] = 0;
    buf[3] = 9;
    CHECK_EQ(weir_ack_open(&rd, buf, 4), -1);
    /* malformed: gap underflows */
    buf[0] = 5;
    buf[1] = 0;
    buf[2] = 1;
    buf[3] = 0;
    buf[4] = 10;
    buf[5] = 0;
    CHECK_EQ(weir_ack_open(&rd, buf, 6), 0);
    CHECK_EQ(weir_ack_next(&rd, &lo, &hi), 1);
    CHECK_EQ(weir_ack_next(&rd, &lo, &hi), -1);
}

int main(void)
{
    test_varint();
    test_pn();
    test_rangeset();
    test_ack_frame();
    return check_done("test_wire");
}
