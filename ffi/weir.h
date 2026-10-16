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
#define WEIR_LANES_MAX 16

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
    WEIR_E_NOSPACE = -3, /* send: buffers or the reliable window are full, retry after acks or polls;
                            recv: no room for the datagram, it is not acknowledged and the peer resends */
    WEIR_E_DROPPED = -4, /* datagram not accepted: malformed, duplicate, or not ours */
    WEIR_E_CLOSED = -5   /* the connection reported WEIR_EV_TIMEOUT and no longer sends */
};

enum weir_event_type {
    WEIR_EV_MESSAGE = 1, /* payload at weir_recv_base() + offset, valid until the next weir_poll */
    WEIR_EV_ACKED = 2,   /* the message carrying tag reached the peer */
    WEIR_EV_LOST = 3,    /* an unreliable message carrying tag was declared lost; nothing is resent.
                            A late ack can still prove it arrived (weir_stats.packets_lost_spurious) */
    WEIR_EV_TIMEOUT = 4, /* nothing from the peer for peer_timeout_us while data was outstanding;
                            reported once, after which weir_emit sends nothing */
    WEIR_EV_EXPIRED = 5  /* an unreliable message was never sent: its deadline passed or a newer
                            message took its slot */
};

/* All structs are blittable: fixed-width fields, no pointers. */
typedef struct weir_event {
    uint32_t type;
    uint32_t mode;
    uint32_t lane;
    uint32_t offset;
    uint32_t length;
    uint32_t reserved;
    uint64_t tag;
} weir_event;

/* How to send one message. Lanes are scheduled by lane_priority, then lane_weight;
 * each lane orders its reliable messages on its own, so a stalled lane never holds
 * another back. slot and deadline_us are for unreliable modes only. */
typedef struct weir_msg {
    uint64_t tag;         /* handed back in WEIR_EV_ACKED / LOST / EXPIRED */
    uint64_t deadline_us; /* 0: none. Not on the wire by then: WEIR_EV_EXPIRED, nothing sent */
    uint32_t lane;        /* < lane_count */
    uint32_t mode;        /* enum weir_mode */
    uint32_t slot;        /* 0: none. 1..max_slots: a latest-value channel; an unsent message in the
                             same lane and slot is expired by this one */
    uint32_t reserved;
} weir_msg;

typedef struct weir_config {
    uint8_t local_cid[WEIR_CID_MAX];  /* expected on datagrams we receive */
    uint8_t remote_cid[WEIR_CID_MAX]; /* written on datagrams we send */
    uint8_t local_cid_len;
    uint8_t remote_cid_len;
    uint8_t send_key[32]; /* AEAD key for datagrams we send; the peer's recv_key */
    uint8_t recv_key[32]; /* AEAD key for datagrams we receive */
    uint16_t mtu;         /* max datagram size we emit and accept, AEAD tag included */
    uint32_t send_bytes;        /* outgoing message buffer */
    uint32_t recv_bytes;        /* incoming message buffer */
    uint32_t max_messages;      /* outgoing messages alive at once, all modes */
    uint32_t reliable_window;   /* per lane and reliable mode: sequence span allowed in flight on send
                                   and buffered on receive. Peers must use the same value. */
    uint32_t lane_count;        /* 1..WEIR_LANES_MAX, same on both peers */
    uint8_t lane_priority[WEIR_LANES_MAX]; /* lower goes first, strictly */
    uint8_t lane_weight[WEIR_LANES_MAX];   /* share of the bytes among lanes of equal priority, 1..255 */
    uint32_t max_slots;         /* latest-value slots per lane; 0 disables weir_msg.slot */
    uint32_t max_chunks;        /* outgoing fragments alive at once */
    uint32_t max_sent_packets;  /* unacknowledged packets tracked for loss detection */
    uint32_t max_sent_refs;     /* fragment references held by tracked packets */
    uint32_t max_recv_messages; /* incoming messages buffered until polled */
    uint32_t initial_rtt_us;
    uint32_t max_ack_delay_us;
    uint32_t granularity_us;
    uint32_t packet_threshold;   /* packets reordered before a loss is declared */
    uint32_t time_threshold_num; /* time threshold = max(srtt, latest_rtt) * num / 8 */
    uint32_t pto_backoff_max;    /* probe timeout doubles per expiry up to 2^this; probes must keep coming
                                    often enough that a lossy but live peer answers within peer_timeout_us */
    uint32_t peer_timeout_us;    /* WEIR_EV_TIMEOUT after this long without any datagram from the peer
                                    while data is outstanding; 0 disables */
} weir_config;

typedef struct weir_stats {
    uint64_t packets_sent;
    uint64_t packets_acked;
    uint64_t packets_lost;
    uint64_t packets_lost_spurious; /* declared lost, then acknowledged after all */
    uint64_t packets_received;
    uint64_t packets_dropped; /* malformed, duplicate or not ours */
    uint64_t packets_refused; /* WEIR_E_NOSPACE on receive */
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

/* AEAD primitive. The default is ChaCha20-Poly1305 (RFC 8439) from proto/crypto.c; a
 * connection can be given another with weir_conn_set_crypto. key is 32 bytes, nonce 12,
 * tag 16; ct may alias pt and pt may alias ct. open returns 0 when the tag verifies. */
typedef struct weir_crypto {
    void *ctx;
    void (*seal)(void *ctx, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                 const uint8_t *pt, size_t len, uint8_t *ct, uint8_t *tag);
    int (*open)(void *ctx, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                const uint8_t *ct, size_t len, const uint8_t *tag, uint8_t *pt);
} weir_crypto;

WEIR_API const weir_crypto *weir_crypto_default(void);

WEIR_API void weir_config_default(weir_config *cfg);

/* Bytes of memory weir_conn_init needs for cfg, or 0 if cfg is invalid. */
WEIR_API size_t weir_conn_size(const weir_config *cfg);

/* mem must be 16-byte aligned and hold weir_conn_size(cfg) bytes. The connection owns
 * nothing else and never allocates. Returns NULL if mem is too small or cfg is invalid. */
WEIR_API weir_conn *weir_conn_init(void *mem, size_t mem_len, const weir_config *cfg, uint64_t now_us);

/* Replaces the AEAD implementation; the default is weir_crypto_default(). */
WEIR_API void weir_conn_set_crypto(weir_conn *c, const weir_crypto *crypto);

/* Queue a message; data is copied. */
WEIR_API int weir_send(weir_conn *c, const weir_msg *m, const void *data, size_t len);

/* Feed one received datagram. WEIR_OK, WEIR_E_DROPPED, or WEIR_E_NOSPACE when the receive
 * buffer is full: the datagram is then not acknowledged and its reliable contents come
 * again once events have been polled. */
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

/* Most events that can be pending at once; a weir_poll with this cap drains everything. */
WEIR_API size_t weir_event_capacity(const weir_conn *c);

WEIR_API const uint8_t *weir_recv_base(const weir_conn *c);

WEIR_API void weir_stats_get(const weir_conn *c, weir_stats *out);

#ifdef __cplusplus
}
#endif

#endif
