/* Priority accumulator: open-addressing table by id, a sort of the live entries by
 * accumulated priority per pick. Freestanding: no allocation after init, no recursion. */
#include <string.h>

#include "weir_sync.h"

#define ALIGN16(x) (((x) + (size_t)15) & ~(size_t)15)
#define EMPTY 0u
#define LIVE 1u
#define TOMB 2u

typedef struct entry {
    uint64_t id;
    uint64_t acc;
    uint64_t last_sent;
    uint32_t priority;
    uint32_t cost;
    uint8_t state;
} entry;

struct weir_sync {
    weir_sync_config cfg;
    entry *tab;
    uint32_t *order; /* scratch for the pick sort */
    uint32_t cap;    /* table slots, a power of two above max_entities */
    uint32_t count;
    uint32_t used; /* live + tombstones */
};

void weir_sync_config_default(weir_sync_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->max_entities = 1024;
}

static uint32_t table_cap(uint32_t n)
{
    uint32_t c = 16;
    while (c < n * 2) c <<= 1;
    return c;
}

size_t weir_sync_size(const weir_sync_config *cfg)
{
    size_t o;
    uint32_t cap;
    if (!cfg || cfg->max_entities == 0 || cfg->max_entities > (1u << 24)) return 0;
    cap = table_cap(cfg->max_entities);
    o = ALIGN16(sizeof(struct weir_sync));
    o += ALIGN16(sizeof(entry) * cap);
    o += ALIGN16(sizeof(uint32_t) * cfg->max_entities);
    return o;
}

weir_sync *weir_sync_init(void *mem, size_t mem_len, const weir_sync_config *cfg)
{
    weir_sync *s;
    size_t need = weir_sync_size(cfg), o;
    if (!mem || need == 0 || mem_len < need || ((uintptr_t)mem & 15u) != 0) return NULL;
    memset(mem, 0, need);
    s = (weir_sync *)mem;
    s->cfg = *cfg;
    s->cap = table_cap(cfg->max_entities);
    o = ALIGN16(sizeof(struct weir_sync));
    s->tab = (entry *)((uint8_t *)mem + o);
    o += ALIGN16(sizeof(entry) * s->cap);
    s->order = (uint32_t *)((uint8_t *)mem + o);
    return s;
}

static uint32_t hash_id(uint64_t id)
{
    id ^= id >> 33;
    id *= 0xff51afd7ed558ccdull;
    id ^= id >> 33;
    id *= 0xc4ceb9fe1a85ec53ull;
    id ^= id >> 33;
    return (uint32_t)id;
}

static uint32_t find(const weir_sync *s, uint64_t id)
{
    uint32_t i = hash_id(id) & (s->cap - 1), n;
    for (n = 0; n < s->cap; n++, i = (i + 1) & (s->cap - 1)) {
        const entry *e = &s->tab[i];
        if (e->state == EMPTY) return UINT32_MAX;
        if (e->state == LIVE && e->id == id) return i;
    }
    return UINT32_MAX;
}

int weir_sync_set(weir_sync *s, uint64_t id, uint32_t priority, uint32_t cost)
{
    uint32_t i, n, slot = UINT32_MAX;
    if (!s) return WEIR_E_INVALID;
    i = find(s, id);
    if (i != UINT32_MAX) {
        s->tab[i].priority = priority;
        s->tab[i].cost = cost;
        return WEIR_OK;
    }
    if (s->count >= s->cfg.max_entities) return WEIR_E_NOSPACE;
    if (s->used + 1 >= s->cap - s->cap / 8) {
        /* tombstones have piled up: drop them and reinsert the live entries, since
         * clearing a tombstone breaks the probe chains through it */
        uint32_t k;
        for (k = 0; k < s->cap; k++)
            if (s->tab[k].state == TOMB) s->tab[k].state = EMPTY;
        for (k = 0; k < s->cap; k++) {
            entry e = s->tab[k];
            uint32_t j;
            if (e.state != LIVE) continue;
            s->tab[k].state = EMPTY;
            j = hash_id(e.id) & (s->cap - 1);
            while (s->tab[j].state == LIVE) j = (j + 1) & (s->cap - 1);
            s->tab[j] = e;
        }
        s->used = s->count;
    }
    i = hash_id(id) & (s->cap - 1);
    for (n = 0; n < s->cap; n++, i = (i + 1) & (s->cap - 1)) {
        if (s->tab[i].state == LIVE) continue;
        slot = i;
        if (s->tab[i].state == EMPTY) s->used++;
        break;
    }
    if (slot == UINT32_MAX) return WEIR_E_NOSPACE;
    s->tab[slot].id = id;
    s->tab[slot].acc = 0;
    s->tab[slot].last_sent = 0;
    s->tab[slot].priority = priority;
    s->tab[slot].cost = cost;
    s->tab[slot].state = LIVE;
    s->count++;
    return WEIR_OK;
}

int weir_sync_remove(weir_sync *s, uint64_t id)
{
    uint32_t i;
    if (!s) return WEIR_E_INVALID;
    i = find(s, id);
    if (i == UINT32_MAX) return WEIR_E_INVALID;
    s->tab[i].state = TOMB;
    s->count--;
    return WEIR_OK;
}

uint32_t weir_sync_count(const weir_sync *s) { return s ? s->count : 0; }

/* Heap sort of the live indices by accumulated priority, highest first; ties by id so
 * the order is deterministic. */
static int before(const weir_sync *s, uint32_t a, uint32_t b)
{
    const entry *ea = &s->tab[a], *eb = &s->tab[b];
    if (ea->acc != eb->acc) return ea->acc > eb->acc;
    return ea->id < eb->id;
}

static void sift_down(weir_sync *s, uint32_t *h, uint32_t n, uint32_t i)
{
    for (;;) {
        uint32_t l = 2 * i + 1, r = l + 1, m = i;
        if (l < n && before(s, h[i], h[l])) m = l; /* min-heap on "before": the last sorted is the first */
        if (r < n && before(s, h[m], h[r])) m = r;
        if (m == i) return;
        {
            uint32_t t = h[i];
            h[i] = h[m];
            h[m] = t;
        }
        i = m;
    }
}

size_t weir_sync_pick(weir_sync *s, uint64_t now_us, uint32_t budget_bytes, uint64_t *out_ids, size_t cap)
{
    uint32_t n = 0, i, k;
    size_t picked = 0;
    uint64_t remaining = budget_bytes;
    if (!s || !out_ids) return 0;
    for (i = 0; i < s->cap; i++) {
        entry *e = &s->tab[i];
        if (e->state != LIVE) continue;
        e->acc += e->priority;
        s->order[n++] = i;
    }
    if (n == 0) return 0;
    /* heap sort so order[] ends highest first */
    for (k = n / 2; k-- > 0;) sift_down(s, s->order, n, k);
    for (k = n; k-- > 1;) {
        uint32_t t = s->order[0];
        s->order[0] = s->order[k];
        s->order[k] = t;
        sift_down(s, s->order, k, 0);
    }
    for (k = 0; k < n && picked < cap; k++) {
        entry *e = &s->tab[s->order[k]];
        if (e->cost > remaining) continue;
        if (e->acc == 0) break; /* nothing left that wants to go */
        remaining -= e->cost;
        e->acc = 0;
        e->last_sent = now_us;
        out_ids[picked++] = e->id;
    }
    return picked;
}

uint64_t weir_sync_last_sent(const weir_sync *s, uint64_t id)
{
    uint32_t i = s ? find(s, id) : UINT32_MAX;
    return i == UINT32_MAX ? 0 : s->tab[i].last_sent;
}

uint64_t weir_sync_accumulated(const weir_sync *s, uint64_t id)
{
    uint32_t i = s ? find(s, id) : UINT32_MAX;
    return i == UINT32_MAX ? 0 : s->tab[i].acc;
}
