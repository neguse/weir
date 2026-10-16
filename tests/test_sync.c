/* The priority accumulator: order, budget, fairness, updates and removal. */
#include <stdlib.h>
#include <string.h>

#include "../sync/weir_sync.h"
#include "check.h"

static void *alloc16(size_t size, void **raw)
{
    uint8_t *p = (uint8_t *)malloc(size + 16);
    *raw = p;
    return p ? (void *)(((uintptr_t)p + 15u) & ~(uintptr_t)15u) : NULL;
}

static weir_sync *open_sync(uint32_t max, void **raw)
{
    weir_sync_config cfg;
    size_t n;
    weir_sync *s;
    weir_sync_config_default(&cfg);
    cfg.max_entities = max;
    n = weir_sync_size(&cfg);
    CHECK(n > 0);
    s = weir_sync_init(alloc16(n, raw), n, &cfg);
    CHECK(s != NULL);
    return s;
}

/* Higher accumulated priority goes first; the budget is spent on what fits. */
static void test_order_and_budget(void)
{
    void *raw;
    weir_sync *s = open_sync(16, &raw);
    uint64_t ids[8];
    CHECK_EQ(weir_sync_set(s, 1, 10, 100), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 2, 30, 100), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 3, 20, 100), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 4, 25, 1000), WEIR_OK); /* too dear for this budget */
    CHECK_EQ(weir_sync_count(s), 4);
    CHECK_EQ(weir_sync_pick(s, 1000, 250, ids, 8), 2);
    CHECK_EQ(ids[0], 2);
    CHECK_EQ(ids[1], 3);
    CHECK_EQ(weir_sync_last_sent(s, 2), 1000);
    CHECK_EQ(weir_sync_last_sent(s, 1), 0);
    CHECK_EQ(weir_sync_accumulated(s, 2), 0);
    CHECK_EQ(weir_sync_accumulated(s, 1), 10);
    CHECK_EQ(weir_sync_accumulated(s, 4), 25);
    /* next tick: 1 has 20, 2 has 30, 3 has 20, 4 has 50 but never fits; ties by id */
    CHECK_EQ(weir_sync_pick(s, 2000, 300, ids, 8), 3);
    CHECK_EQ(ids[0], 2);
    CHECK_EQ(ids[1], 1);
    CHECK_EQ(ids[2], 3);
    CHECK_EQ(weir_sync_pick(s, 3000, 1000, ids, 8), 1); /* the big one gets a big budget: it is the most overdue */
    CHECK_EQ(ids[0], 4);
    CHECK_EQ(weir_sync_pick(s, 4000, 0, ids, 8), 0);
    free(raw);
}

/* A low priority entity is picked less often, never never. */
static void test_no_starvation(void)
{
    void *raw;
    weir_sync *s = open_sync(16, &raw);
    uint64_t ids[8];
    int i, picks_low = 0, picks_high = 0;
    CHECK_EQ(weir_sync_set(s, 100, 1, 50), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 200, 20, 50), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 300, 20, 50), WEIR_OK);
    for (i = 0; i < 100; i++) {
        size_t n = weir_sync_pick(s, (uint64_t)(i + 1) * 1000, 50, ids, 8), k; /* room for one */
        for (k = 0; k < n; k++) {
            if (ids[k] == 100) picks_low++;
            else picks_high++;
        }
    }
    CHECK(picks_low >= 2 && picks_low <= 6);
    CHECK_EQ(picks_low + picks_high, 100);
    free(raw);
}

static void test_update_remove_capacity(void)
{
    void *raw;
    weir_sync *s = open_sync(4, &raw);
    uint64_t ids[8];
    uint64_t k;
    CHECK_EQ(weir_sync_set(s, 1, 1, 10), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 2, 1, 10), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 3, 1, 10), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 4, 1, 10), WEIR_OK);
    CHECK_EQ(weir_sync_set(s, 5, 1, 10), WEIR_E_NOSPACE);
    CHECK_EQ(weir_sync_set(s, 4, 99, 10), WEIR_OK); /* an update, not a new entry */
    CHECK_EQ(weir_sync_count(s), 4);
    CHECK_EQ(weir_sync_pick(s, 1, 10, ids, 8), 1);
    CHECK_EQ(ids[0], 4);
    CHECK_EQ(weir_sync_remove(s, 4), WEIR_OK);
    CHECK_EQ(weir_sync_remove(s, 4), WEIR_E_INVALID);
    CHECK_EQ(weir_sync_count(s), 3);
    /* churn through many ids in the fourth slot: tombstones are compacted and nothing is lost */
    for (k = 10; k < 10000; k++) {
        CHECK_EQ(weir_sync_set(s, k, 1, 10), WEIR_OK);
        CHECK_EQ(weir_sync_remove(s, k), WEIR_OK);
    }
    CHECK_EQ(weir_sync_count(s), 3);
    CHECK_EQ(weir_sync_set(s, 5, 1, 10), WEIR_OK);
    CHECK_EQ(weir_sync_count(s), 4);
    CHECK_EQ(weir_sync_pick(s, 2, 1000, ids, 8), 4);
    CHECK_EQ(weir_sync_accumulated(s, 1), 0);
    CHECK_EQ(weir_sync_last_sent(s, 5), 2);
    free(raw);
}

int main(void)
{
    test_order_and_budget();
    test_no_starvation();
    test_update_remove_capacity();
    return check_done("test_sync");
}
