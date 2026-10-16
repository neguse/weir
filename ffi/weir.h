/* Weir public API. This header is the whole API: proto/ implements it,
 * dotnet/ binds it. C99, no libc beyond memcpy/memcmp/memset. */
#ifndef WEIR_H
#define WEIR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(WEIR_SHARED) && defined(_WIN32)
#if defined(WEIR_BUILD)
#define WEIR_API __declspec(dllexport)
#else
#define WEIR_API __declspec(dllimport)
#endif
#elif defined(WEIR_SHARED) && defined(__GNUC__)
#define WEIR_API __attribute__((visibility("default")))
#else
#define WEIR_API
#endif

#define WEIR_CID_MAX 8
#define WEIR_MAX_FRAGMENTS 128

enum weir_mode {
    WEIR_UNRELIABLE = 0,
    WEIR_UNRELIABLE_SEQUENCED = 1,
    WEIR_RELIABLE_UNORDERED = 2,
    WEIR_RELIABLE_ORDERED = 3
};

enum weir_result {
    WEIR_OK = 0,
    WEIR_E_INVALID = -1, /* bad argument */
    WEIR_E_TOOBIG = -2,  /* message exceeds the limit for its mode */
    WEIR_E_NOSPACE = -3, /* buffers full: retry after acks arrive or events are polled */
    WEIR_E_DROPPED = -4  /* datagram not accepted: malformed, duplicate, or not ours */
};

enum weir_event_type {
    WEIR_EV_MESSAGE = 1, /* payload at weir_recv_base() + offset, valid until the next weir_poll */
    WEIR_EV_ACKED = 2,   /* the message carrying tag reached the peer */
    WEIR_EV_LOST = 3     /* an unreliable message carrying tag was declared lost; nothing is resent */
};

/* All structs are blittable: fixed-width fields, no pointers. */
typedef struct weir_event {
    uint32_t type;
    uint32_t mode;
    uint64_t tag;
    uint32_t offset;
    uint32_t length;
} weir_event;

typedef struct weir_config {
    uint8_t local_cid[WEIR_CID_MAX];  /* expected on datagrams we receive */
    uint8_t remote_cid[WEIR_CID_MAX]; /* written on datagrams we send */
    uint8_t local_cid_len;
    uint8_t remote_cid_len;
    uint16_t mtu;               /* max datagram size we emit */
    uint32_t send_bytes;        /* outgoing message buffer */
    uint32_t recv_bytes;        /* incoming message buffer */
    uint32_t max_messages;      /* outgoing messages alive at once; also the receive window per reliable mode */
    uint32_t max_chunks;        /* outgoing fragments alive at once */
    uint32_t max_sent_packets;  /* unacknowledged packets tracked for loss detection */
    uint32_t max_sent_refs;     /* fragment references held by tracked packets */
    uint32_t max_recv_messages; /* incoming messages buffered until polled */
    uint32_t initial_rtt_us;
    uint32_t max_ack_delay_us;
    uint32_t granularity_us;
    uint32_t packet_threshold;   /* packets reordered before a loss is declared */
    uint32_t time_threshold_num; /* time threshold = max(srtt, latest_rtt) * num / 8 */
    uint32_t pto_backoff_max;    /* probe timeout doubles per expiry up to 2^this */
} weir_config;

typedef struct weir_stats {
    uint64_t packets_sent;
    uint64_t packets_acked;
    uint64_t packets_lost;
    uint64_t packets_received;
    uint64_t packets_dropped;
    uint64_t bytes_sent;         /* datagram bytes, headers and acks included */
    uint64_t payload_bytes_sent; /* message bytes only, retransmissions included */
    uint64_t bytes_received;
    uint64_t messages_sent;
    uint64_t messages_delivered;
    uint64_t smoothed_rtt_us;
    uint64_t rtt_var_us;
    uint64_t min_rtt_us;
    uint64_t latest_rtt_us;
    uint32_t pto_count;
    uint32_t queued_bytes; /* message bytes not yet acknowledged */
} weir_stats;

typedef struct weir_conn weir_conn;

WEIR_API void weir_config_default(weir_config *cfg);

/* Bytes of memory weir_conn_init needs for cfg, or 0 if cfg is invalid. */
WEIR_API size_t weir_conn_size(const weir_config *cfg);

/* mem must be 16-byte aligned and hold weir_conn_size(cfg) bytes. The connection owns
 * nothing else and never allocates. Returns NULL if mem is too small or cfg is invalid. */
WEIR_API weir_conn *weir_conn_init(void *mem, size_t mem_len, const weir_config *cfg, uint64_t now_us);

/* Queue a message. tag is handed back in WEIR_EV_ACKED / WEIR_EV_LOST. */
WEIR_API int weir_send(weir_conn *c, uint32_t mode, const void *data, size_t len, uint64_t tag);

/* Feed one received datagram. */
WEIR_API int weir_recv(weir_conn *c, const void *datagram, size_t len, uint64_t now_us);

/* Run timers and build the next datagram to send. Returns its length, 0 if there is
 * nothing to send right now. cap must be at least cfg.mtu. Call until it returns 0. */
WEIR_API size_t weir_emit(weir_conn *c, void *out, size_t cap, uint64_t now_us);

/* Time (us) at which weir_emit should be called next; 0 if it should be called now;
 * UINT64_MAX if nothing is pending. */
WEIR_API uint64_t weir_next_timeout(const weir_conn *c);

/* Drain pending events into out. Message payloads handed out by the previous call
 * are released by this call. Returns the number of events written. */
WEIR_API size_t weir_poll(weir_conn *c, weir_event *out, size_t cap);

WEIR_API const uint8_t *weir_recv_base(const weir_conn *c);

WEIR_API void weir_stats_get(const weir_conn *c, weir_stats *out);

#ifdef __cplusplus
}
#endif

#endif
