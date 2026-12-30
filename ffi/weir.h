/* The public API of the core: proto/ implements it. The sockets in rt/weir_rt.h and the
 * replication helper in sync/weir_sync.h are optional and come on top; dotnet/ binds all
 * three. C99, no libc beyond memcpy/memmove/memcmp/memset. */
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
#define WEIR_ADDR_MAX 32  /* opaque transport address: bytes the runtime understands */
#define WEIR_USER_DATA 64 /* bytes the token issuer hands to the server with each client */
#define WEIR_TOKEN_SIZE 264

enum weir_mode {
    WEIR_UNRELIABLE = 0,
    WEIR_UNRELIABLE_SEQUENCED = 1,
    WEIR_RELIABLE_UNORDERED = 2,
    WEIR_RELIABLE_ORDERED = 3
};

enum weir_result {
    WEIR_OK = 0,
    WEIR_E_INVALID = -1, /* bad argument, or too early for the call */
    WEIR_E_TOOBIG = -2,  /* message exceeds the limit for its mode, needs more than all of send_bytes or
                            max_chunks, or is reliable and longer than the peer can ever hold: see recv_bytes */
    WEIR_E_NOSPACE = -3, /* send: buffers or the reliable window are full, retry after acks or polls;
                            recv: no room for the datagram, it is not acknowledged and the peer resends */
    WEIR_E_DROPPED = -4, /* datagram not accepted: malformed, duplicate, or not ours */
    WEIR_E_CLOSED = -5   /* the connection is over, or about to be, and takes no more messages */
};

enum weir_event_type {
    WEIR_EV_MESSAGE = 1, /* payload at weir_recv_base() + offset, valid until the next weir_poll */
    WEIR_EV_ACKED = 2,   /* the message carrying tag reached the peer */
    WEIR_EV_LOST = 3,    /* an unreliable message carrying tag was declared lost; nothing is resent.
                            A late ack can still prove it arrived (weir_stats.packets_lost_spurious).
                            Also every unacknowledged message, any mode, when the connection ends or
                            never comes about, and a reliable one queued before connecting that the peer
                            turns out unable to hold */
    WEIR_EV_TIMEOUT = 4, /* nothing from the peer for peer_timeout_us while data was outstanding;
                            reported once, after which weir_emit sends nothing */
    WEIR_EV_EXPIRED = 5, /* an unreliable message was never sent: its deadline passed or a newer
                            message took its slot */
    WEIR_EV_CLOSED = 6,  /* the peer closed the connection; reported once, after which weir_emit
                            sends nothing */
    WEIR_EV_MOVED = 7    /* at the client: its address has changed, because it is on another network
                            or its NAT forgot it, and the server goes on sending to the old one. It
                            learns this from the answer to what it sends, if only a keepalive.
                            Reported once, after which weir_emit sends nothing.
                            weir_client_reconnect makes another connection */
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

/* How to send one message. Lanes are scheduled by lane_priority, then lane_weight. Within a
 * lane, what was lost goes first, then messages go in the order they were sent. Each lane
 * orders its reliable messages on its own, so one that waits for a lost message never holds
 * another back. Lanes share the peer's room for reliable messages by priority and weight too:
 * while a large one waits for enough of it, lanes of lower priority start none. Unreliable
 * messages need none of that room, and pass. slot and deadline_us are for unreliable modes
 * only. */
typedef struct weir_msg {
    uint64_t tag;         /* handed back in WEIR_EV_ACKED / LOST / EXPIRED */
    uint64_t deadline_us; /* 0: none. Not on the wire by then: WEIR_EV_EXPIRED, nothing sent */
    uint32_t lane;        /* < lane_count */
    uint32_t mode;        /* enum weir_mode */
    uint32_t slot;        /* 0: none. 1..max_slots: a latest-value channel; an unsent message in the
                             same lane and slot is expired by this one */
    uint32_t reserved;
} weir_msg;

/* Both peers must have the same mtu, lane_count and reliable_window: nothing compares them. */
typedef struct weir_config {
    uint8_t local_cid[WEIR_CID_MAX];  /* expected on datagrams we receive */
    uint8_t remote_cid[WEIR_CID_MAX]; /* written on datagrams we send */
    uint8_t local_cid_len;
    uint8_t remote_cid_len;
    uint8_t send_key[32]; /* AEAD key for datagrams we send; the peer's recv_key */
    uint8_t recv_key[32]; /* AEAD key for datagrams we receive */
    uint16_t mtu;         /* datagram size that always passes: what we emit until probing proves more,
                             and the chunk size messages are cut into. AEAD tag included */
    uint16_t max_mtu;     /* above mtu: probe the path with padded PINGs up to this size and emit
                             datagrams that large once one was acknowledged (DPLPMTUD). Datagrams up
                             to this size are accepted. 0: no probing */
    uint32_t send_bytes;        /* outgoing message buffer: a message stays until it is acknowledged
                                   or lost. The budget fills three quarters. Bulk data over a path that
                                   loses packets needs room for the few round trips a resend can take */
    uint32_t recv_bytes;        /* incoming message buffer. Reliable messages get seven eighths of it, and
                                   none longer than that can arrive: the handshake tells the peer, whose
                                   weir_send refuses it. Ordered ones that wait for a missing one stay
                                   here, so a small buffer slows bulk data down, but never stops it */
    uint32_t max_messages;      /* outgoing messages alive at once, all modes */
    uint32_t reliable_window;   /* per lane and reliable mode: sequence span allowed in flight on send
                                   and buffered on receive, from the oldest message not yet acknowledged
                                   on. Bulk data needs one as long as what goes out while a message is
                                   sent again */
    uint32_t lane_count;        /* 1..WEIR_LANES_MAX */
    uint8_t lane_priority[WEIR_LANES_MAX]; /* lower goes first, strictly */
    uint8_t lane_weight[WEIR_LANES_MAX];   /* share of the bytes among lanes of equal priority, 1..255 */
    uint32_t lane_timeout_us[WEIR_LANES_MAX]; /* while the lane has data in flight, silence this long is
                                                 WEIR_EV_TIMEOUT even if peer_timeout_us is longer; 0: none */
    uint32_t max_slots;         /* latest-value slots per lane; 0 disables weir_msg.slot */
    uint32_t initial_peer_credit; /* without the handshake: reliable bytes the peer is assumed to buffer before
                                     its first FLOW frame tells, at most seven eighths of its recv_bytes.
                                     A message longer than that is not refused then, but waits forever, and
                                     so do the reliable ones of lanes scheduled after it */
    uint32_t max_chunks;        /* outgoing fragments alive at once */
    uint32_t max_sent_packets;  /* unacknowledged packets tracked for loss detection */
    uint32_t max_sent_refs;     /* fragment references held by tracked packets */
    uint32_t max_recv_messages; /* incoming messages buffered until polled, besides the ordered ones that
                                   wait for a missing one: there is room for a window of those in every lane */
    uint32_t initial_rtt_us;
    uint32_t max_ack_delay_us;
    uint32_t granularity_us;
    uint32_t packet_threshold;   /* packets reordered before a loss is declared */
    uint32_t time_threshold_num; /* time threshold = max(srtt, latest_rtt) * num / 8 */
    uint32_t pto_backoff_max;    /* probe timeout doubles per expiry up to 2^this; probes must keep coming
                                    often enough that a lossy but live peer answers within peer_timeout_us */
    uint32_t peer_timeout_us;    /* WEIR_EV_TIMEOUT after this long without any datagram from the peer
                                    while data is outstanding, or while idle with keepalives on (then the
                                    bound is at least three keepalive intervals); 0 disables */
    uint32_t keepalive_us;       /* a PING goes out after this long without sending anything; 0 disables.
                                    Lets an idle peer's death be noticed, and keeps a NAT from forgetting
                                    a client that says little, which would end the connection */
    uint32_t key_update_packets; /* rotate the keys after this many packets sent with one pair; 0 leaves
                                    rotation to weir_conn_rotate_keys */
    uint32_t send_aggregate_us;  /* hold fresh data this long, counted from the first weir_emit that sees
                                    it, so it leaves in fewer, fuller datagrams (radio wake-ups); resends,
                                    acks and probes never wait. 0: off */
    /* Send rate control. The budget tracks the rate the network confirmed, between min and
     * max (0: no max). Queueing delay or loss that lasts lowers it, and it returns if sending
     * less did not help; ECN marks lower it with the fall time constant. It rises with the
     * rise one as deliveries prove more is fine. Sending little does not lower it.
     * Nothing is dropped to keep to the rate: data beyond the budget queues, and leaves at up to
     * a quarter more than safe and probe. So only an application that keeps to the budget stays
     * within max on average. Acks, probes for lost packets and CLOSE are never held. */
    uint64_t initial_rate_bps;
    uint64_t min_rate_bps;
    uint64_t max_rate_bps;
    uint32_t rate_fall_us;
    uint32_t rate_rise_us;
    uint32_t pacing_quantum_us; /* data leaves at the controlled rate in bursts this long */
} weir_config;


typedef struct weir_stats {
    uint64_t packets_sent;
    uint64_t packets_acked;
    uint64_t packets_lost;
    uint64_t packets_lost_spurious; /* declared lost, then acknowledged after all */
    uint64_t packets_received;
    uint64_t packets_dropped; /* malformed, duplicate or not ours */
    uint64_t packets_refused; /* WEIR_E_NOSPACE on receive */
    uint64_t packets_ce;      /* received with ECN CE */
    uint64_t bytes_sent;      /* datagram bytes: the sum of the six below */
    uint64_t payload_bytes_sent;    /* message bytes on their first trip */
    uint64_t retransmit_bytes_sent; /* message bytes sent again */
    uint64_t header_bytes_sent;     /* packet headers, frame headers and AEAD tags */
    uint64_t ack_bytes_sent;
    uint64_t ping_bytes_sent;    /* probes and keepalives */
    uint64_t padding_bytes_sent; /* weir_probe */
    uint64_t bytes_received;
    uint64_t messages_sent;
    uint64_t messages_delivered;
    uint64_t smoothed_rtt_us;
    uint64_t rtt_var_us;
    uint64_t min_rtt_us;
    uint64_t latest_rtt_us;
    uint32_t pto_count;
    uint32_t queued_bytes; /* message bytes not yet acknowledged */
    uint32_t mtu_in_use;   /* largest datagram the path carried, from mtu up to max_mtu */
    uint32_t mtu_probes;   /* probe datagrams sent */
    uint32_t key_updates;  /* key rotations, started here or followed from the peer */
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

/* Tells the peer the connection is over: the next three datagrams carry CLOSE, then the
 * connection sends nothing and weir_send returns WEIR_E_CLOSED. When a connection ends,
 * in this way or in any other, every message not yet acknowledged is reported WEIR_EV_LOST,
 * so what to send again after reconnecting is exact. */
WEIR_API void weir_conn_close(weir_conn *c);

/* After the process slept (background, suspend): timers restart from now so the gap is not
 * taken for a dead peer, and a keepalive goes out at once. A clock jump of more than half
 * the peer timeout between two calls is treated the same way without this call. */
WEIR_API void weir_conn_resume(weir_conn *c, uint64_t now_us);

/* Moves both directions to the next keys, derived one way from the current ones (the key
 * phase bit tells the peer, which follows with its own). WEIR_E_NOSPACE while the previous
 * rotation has not been acknowledged yet, WEIR_E_INVALID before the first ack. */
WEIR_API int weir_conn_rotate_keys(weir_conn *c);

/* The keys in use, 32 bytes each, for a capture that someone is to read (weir_pcap_keys in
 * rt/weir_rt.h). A client has those of its connection from WEIR_CLIENT_CONNECTED on. */
WEIR_API void weir_conn_keys(const weir_conn *c, uint8_t *send_key, uint8_t *recv_key);

/* Queue a message; data is copied. */
WEIR_API int weir_send(weir_conn *c, const weir_msg *m, const void *data, size_t len);

/* Feed one received datagram. WEIR_OK, WEIR_E_DROPPED, or WEIR_E_NOSPACE when the receive
 * buffer is full, because the application polls too rarely or too many messages are there only
 * in part: the datagram is then not acknowledged and its reliable contents come again. */
WEIR_API int weir_recv(weir_conn *c, const void *datagram, size_t len, uint64_t now_us);
/* Same, with the datagram's ECN codepoint (enum weir_ecn); CE marks reach the peer's rate control. */
WEIR_API int weir_recv_ecn(weir_conn *c, const void *datagram, size_t len, uint64_t now_us, uint32_t ecn);

/* Run timers and build the next datagram to send. Returns its length, 0 if there is
 * nothing to send right now. cap must be at least cfg.mtu; datagrams larger than that
 * (probing, or an mtu already proven) are only built when cap holds them. Call until it
 * returns 0. While there is no room to send another, call it with a cap of 0 (out may be
 * NULL): only the timers run, and weir_next_timeout says when to look for room again. */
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

/* Bytes the application may hand to weir_send now: safe is what the network has carried
 * without queueing, probe is what it may try on top, a quarter of safe and zero at
 * max_rate_bps. Both are payload bytes: header, tag and ack overhead is already taken off, and
 * so is what weir_send took and has not sent yet. */
typedef struct weir_budget {
    uint32_t safe_bytes;
    uint32_t probe_bytes;
} weir_budget;

/* What the rate control sees. Rates are bits per second. */
typedef struct weir_signals {
    uint64_t rtt_us;
    uint64_t min_rtt_us;
    uint64_t queue_delay_us;    /* rtt_us above the usual: queueing somewhere on the path, or jitter */
    uint64_t jitter_us;         /* rtt variation */
    uint64_t one_way_us;        /* rtt / 2: no clock sync, so an estimate */
    int64_t trend_us_per_s;     /* slope of recent rtt samples; positive while a queue builds */
    uint64_t rate_est_bps;      /* rate at which bytes left the path in the last round, lost ones too */
    uint64_t rate_safe_bps;
    uint64_t rate_probe_bps;
    uint32_t loss_permille;     /* packets lost of all sent in a round trip, 64 at least; one only late is not */
    uint32_t ecn_ce_permille;   /* packets the peer received marked CE in the last round */
    uint32_t queued_bytes;      /* message bytes not yet acknowledged */
    uint32_t unsent_bytes;      /* message bytes not yet on the wire */
    uint32_t app_limited;       /* 1 when the application, not the budget, bounded the last round */
    uint32_t at_max;            /* 1 when safe sits at max_rate_bps */
    uint32_t flow_blocked;      /* 1 while fresh reliable data waits for the peer's buffer credit */
    uint64_t credit_bytes;      /* reliable bytes the peer can still take */
} weir_signals;

/* The budget for messages like m, of len bytes each. Ask before each message and send it if the sum
 * covers it. One answer is good for several that are alike, as many as it covers:
 *
 *     weir_budget_get(c, now, &m, len, &b);
 *     if (b.safe_bytes + b.probe_bytes >= len) weir_send(c, &m, data, len);
 *
 * The budget holds what the rate lets through in 50 ms, or from one read to the next where that usually
 * takes longer, up to a second. It covers a longer message whole once half of that has gathered. What
 * goes out beyond the budget comes off the next ones, up to as much as it holds. It closes while more
 * awaits its ack than the safe rate accounts for, so it stops soon after the acks do.
 *
 * weir_send takes what the budget covers: it leaves a quarter of send_bytes free for what is sent
 * whatever the budget says, and an eighth of max_messages, max_chunks and the reliable_window that m
 * goes through. A message too long for what that leaves is covered once nothing else is there.
 * What weir_send would never take is covered as well, so that its error tells why. */
WEIR_API void weir_budget_get(weir_conn *c, uint64_t now_us, const weir_msg *m, size_t len, weir_budget *out);
WEIR_API void weir_signals_get(const weir_conn *c, weir_signals *out);
/* Both 0 keep the configured bounds. max 0 means no ceiling. */
WEIR_API void weir_set_rate_bounds(weir_conn *c, uint64_t min_bps, uint64_t max_bps);
/* Asks for bytes of padding to go out, paced like data, so the probe budget gets used
 * when the application has nothing worth sending. */
WEIR_API int weir_probe(weir_conn *c, uint32_t bytes);

/* Trace hook: called from inside weir_* with no allocation; must not call back in. */
enum weir_trace_kind {
    WEIR_TR_SENT = 1,     /* a = packet number, b = bytes */
    WEIR_TR_RECEIVED = 2, /* a = packet number, b = bytes */
    WEIR_TR_ACKED = 3,    /* a = packet number, b = rtt sample or 0 */
    WEIR_TR_LOST = 4,     /* a = packet number, b = 1 if later found spurious */
    WEIR_TR_DROPPED = 5,  /* a = bytes, b = 0 malformed or unauthenticated, 1 duplicate, 2 refused */
    WEIR_TR_RATE = 6      /* a = safe bps, b = probe bps */
};
typedef void (*weir_trace_fn)(void *ctx, uint32_t kind, uint64_t now_us, uint64_t a, uint64_t b);
WEIR_API void weir_conn_set_trace(weir_conn *c, weir_trace_fn fn, void *ctx);

/* ECN codepoint of a received datagram, from the IP header, for weir_recv_ecn. */
enum weir_ecn { WEIR_ECN_NONE = 0, WEIR_ECN_ECT1 = 1, WEIR_ECN_ECT0 = 2, WEIR_ECN_CE = 3 };

/* ---- connect tokens ----
 * The token issuer (a backend the server trusts) and the server share server_key. A token
 * carries two keys that the connection's are made from; the private part only the server can
 * read. The client hands the whole token to weir_client_init.
 *
 * Keep a token secret: hand it to the client over HTTPS, and write it to no log. Whoever has it
 * can connect with it before the client does. Whoever also has what the client and the server
 * have sent each other, from the start, can read that and come back in the client's place.
 *
 * A token is good until expire_s, which is Unix time, and for one weir_client: the first that
 * connects with it. That one can come back with it (weir_client_reconnect) until expire_s, and
 * past that for as long as the server has its connection and for return_window_s after it ended.
 * It cannot any more once the application has called weir_server_disconnect, or somebody has
 * connected with another token for the same client_id. The server knows all this of the
 * connections that it has and of the last ones that ended, at least three times max_clients. To a
 * server that has restarted, or to another one, every token is new. So let a token expire soon,
 * and have the issuer write another one for a client that is refused.
 *
 * random is 88 bytes: two keys and a nonce, drawn by the issuer. Returns WEIR_TOKEN_SIZE, or 0
 * if out is too small. */
WEIR_API size_t weir_token_write(uint8_t *out, size_t cap, const uint8_t *server_key, uint32_t version,
                                 uint64_t expire_s, uint64_t client_id, const uint8_t *user_data,
                                 const uint8_t *random);

/* ---- client ----
 * Runs the handshake, then drives its connection. Before WEIR_CLIENT_CONNECTED the
 * connection accepts weir_send and queues; nothing goes out until the server accepted. */
enum weir_client_state {
    WEIR_CLIENT_CONNECTING = 0,
    WEIR_CLIENT_CONNECTED = 1,
    WEIR_CLIENT_DENIED = 2,  /* see weir_client_deny_reason */
    WEIR_CLIENT_FAILED = 3,  /* no answer within handshake_timeout_us, or our address changed just as
                                the connection began */
    WEIR_CLIENT_CLOSED = 4   /* the connection was closed by either side, or has ended by
                                WEIR_EV_TIMEOUT or WEIR_EV_MOVED */
};

enum weir_deny_reason {
    WEIR_DENY_VERSION = 1, /* weir_client_server_version tells what the server runs */
    WEIR_DENY_FULL = 2,
    WEIR_DENY_TOKEN = 3    /* no longer good, or for another weir_client: see weir_token_write */
};

typedef struct weir_client_config {
    weir_config conn; /* cids and keys come from the handshake */
    uint32_t version;
    uint32_t handshake_timeout_us;
    uint32_t retry_interval_us;
} weir_client_config;

typedef struct weir_client weir_client;

WEIR_API void weir_client_config_default(weir_client_config *cfg);
WEIR_API size_t weir_client_size(const weir_client_config *cfg);
/* random: 32 bytes, drawn anew for each call. The connection's keys are made from them too, and
 * the server knows the client by them when it comes back. */
WEIR_API weir_client *weir_client_init(void *mem, size_t mem_len, const weir_client_config *cfg, const uint8_t *token,
                                       size_t token_len, const uint8_t *random, uint64_t now_us);
/* Connects again with the same token, once the last connection or try is over (weir_client_close
 * ends one) and weir_poll has given all its events. WEIR_E_INVALID before that. The weir_conn is
 * where it was, but as weir_client_init left it: what was set on it is gone. random: 16 bytes,
 * drawn anew for each call. */
WEIR_API int weir_client_reconnect(weir_client *cl, const uint8_t *random, uint64_t now_us);
WEIR_API int weir_client_recv(weir_client *cl, const void *datagram, size_t len, uint64_t now_us);
WEIR_API size_t weir_client_emit(weir_client *cl, void *out, size_t cap, uint64_t now_us);
WEIR_API uint64_t weir_client_next_timeout(const weir_client *cl);
WEIR_API uint32_t weir_client_state(const weir_client *cl);
WEIR_API uint32_t weir_client_deny_reason(const weir_client *cl);
WEIR_API uint32_t weir_client_server_version(const weir_client *cl);
WEIR_API weir_conn *weir_client_conn(weir_client *cl);
WEIR_API void weir_client_close(weir_client *cl);

/* ---- server ----
 * One socket, many connections, fixed memory. What answers a datagram comes back from
 * weir_server_recv; data goes out through weir_server_emit. Addresses are opaque bytes
 * the runtime understands (up to WEIR_ADDR_MAX). wall_s is Unix time, for token expiry. */
enum weir_server_event_type {
    WEIR_SV_CONNECTED = 1,   /* client, client_id; user data via weir_server_user_data */
    WEIR_SV_DISCONNECTED = 2 /* reason below; the slot stays until weir_server_release */
};

enum weir_disconnect_reason {
    WEIR_DC_TIMEOUT = 1,
    WEIR_DC_CLOSED = 2,  /* the client sent CLOSE */
    WEIR_DC_LOCAL = 3,   /* weir_server_disconnect */
    WEIR_DC_REPLACED = 4 /* the same client_id connected again. Who had this connection, on another device
                            for one, gets WEIR_EV_CLOSED */
};

typedef struct weir_server_event {
    uint32_t type;
    uint32_t client;
    uint64_t client_id;
    uint32_t reason;
    uint32_t reserved;
} weir_server_event;

typedef struct weir_server_config {
    weir_config conn; /* template for every connection; cids and keys are assigned */
    uint32_t version;
    uint32_t max_clients;
    uint8_t server_key[32];        /* shared with the token issuer */
    uint32_t handshake_timeout_us; /* how long a challenge cookie stays valid */
    uint32_t return_window_s;      /* how long after a connection ended its token still brings the client back */
    uint32_t requests_per_second;  /* connection requests answered per source address */
} weir_server_config;

typedef struct weir_server weir_server;

WEIR_API void weir_server_config_default(weir_server_config *cfg);
WEIR_API size_t weir_server_size(const weir_server_config *cfg);
/* seed: 32 random bytes, drawn anew for each call. */
WEIR_API weir_server *weir_server_init(void *mem, size_t mem_len, const weir_server_config *cfg, const uint8_t *seed,
                                       uint64_t now_us);
/* Feeds one datagram from addr. When *reply_len comes back nonzero, reply (at least
 * conn.mtu bytes) holds an answer to send to addr: a step of the handshake or, for a client
 * whose connection is at another address, word of that (WEIR_EV_MOVED). */
WEIR_API int weir_server_recv(weir_server *sv, const void *datagram, size_t len, const uint8_t *addr, size_t addr_len,
                              uint64_t now_us, uint64_t wall_s, uint8_t *reply, size_t reply_cap, size_t *reply_len);
/* Same, with the datagram's ECN codepoint (enum weir_ecn) for the client's rate control. */
WEIR_API int weir_server_recv_ecn(weir_server *sv, const void *datagram, size_t len, const uint8_t *addr,
                                  size_t addr_len, uint32_t ecn, uint64_t now_us, uint64_t wall_s, uint8_t *reply,
                                  size_t reply_cap, size_t *reply_len);
/* Next datagram from any connection, with its destination. 0 if nothing is due. A cap of 0
 * is for want of room, as in weir_emit. client is the number of the connection. One that was
 * replaced is still told so after weir_server_release, when that number may be another's. */
WEIR_API size_t weir_server_emit(weir_server *sv, void *out, size_t cap, uint8_t *addr, size_t *addr_len,
                                 uint32_t *client, uint64_t now_us);
WEIR_API uint64_t weir_server_next_timeout(const weir_server *sv);
WEIR_API size_t weir_server_poll(weir_server *sv, weir_server_event *out, size_t cap);
WEIR_API weir_conn *weir_server_conn(weir_server *sv, uint32_t client);
WEIR_API const uint8_t *weir_server_user_data(const weir_server *sv, uint32_t client);
WEIR_API uint64_t weir_server_client_id(const weir_server *sv, uint32_t client);
WEIR_API const uint8_t *weir_server_client_addr(const weir_server *sv, uint32_t client, size_t *addr_len);
/* Closes the connection. The client's token does not bring it back. */
WEIR_API void weir_server_disconnect(weir_server *sv, uint32_t client);
/* Frees a slot reported WEIR_SV_DISCONNECTED once its connection has been polled dry. */
WEIR_API void weir_server_release(weir_server *sv, uint32_t client);
WEIR_API uint32_t weir_server_max_clients(const weir_server *sv);

#ifdef __cplusplus
}
#endif

#endif
