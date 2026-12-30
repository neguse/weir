/* Weir sync: a priority accumulator for replication, the TNL / Halo Reach idea as an
 * optional module above proto. It knows nothing but opaque ids, priorities, cost
 * estimates and when each id last went out; the application decides what an id is and
 * what to put on the wire for it. One instance per receiver. C99 freestanding. */
#ifndef WEIR_SYNC_H
#define WEIR_SYNC_H

#include <stddef.h>
#include <stdint.h>

#include "../ffi/weir.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct weir_sync weir_sync;

typedef struct weir_sync_config {
    uint32_t max_entities;
} weir_sync_config;

WEIR_API void weir_sync_config_default(weir_sync_config *cfg);
WEIR_API size_t weir_sync_size(const weir_sync_config *cfg);
/* mem must be 16-byte aligned and hold weir_sync_size(cfg) bytes. */
WEIR_API weir_sync *weir_sync_init(void *mem, size_t mem_len, const weir_sync_config *cfg);

/* Adds or updates an entity. priority is what accumulates per pick call (relevance to
 * this receiver, importance, anything the application scores); cost is the bytes one
 * update is expected to take. WEIR_E_NOSPACE when max_entities are registered. */
WEIR_API int weir_sync_set(weir_sync *s, uint64_t id, uint32_t priority, uint32_t cost);
WEIR_API int weir_sync_remove(weir_sync *s, uint64_t id);
WEIR_API uint32_t weir_sync_count(const weir_sync *s);

/* One tick: every entity accumulates its priority, then the highest accumulated ones
 * are picked while their costs fit budget_bytes, which is what weir_budget_get says for the
 * messages they will go in (an entity that does not fit is passed over for cheaper ones).
 * Picked entities start again from zero, so nothing starves:
 * low priority only means fewer picks. Returns how many ids were written. */
WEIR_API size_t weir_sync_pick(weir_sync *s, uint64_t now_us, uint32_t budget_bytes, uint64_t *out_ids, size_t cap);

/* When the id was last picked (0 if never), and its accumulated priority right now. */
WEIR_API uint64_t weir_sync_last_sent(const weir_sync *s, uint64_t id);
WEIR_API uint64_t weir_sync_accumulated(const weir_sync *s, uint64_t id);

#ifdef __cplusplus
}
#endif

#endif
