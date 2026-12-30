/* Connection state machine: lanes and send queues, packet tracking, ack ranges,
 * RACK/PTO loss detection, reassembly and ordered delivery.
 * Freestanding C99: no allocation after init, no floating point, no recursion. */
#include "weir_internal.h"

#define ALIGN16(x) (((x) + (size_t)15) & ~(size_t)15)
#define WEIR_ACK_RESERVE 128     /* ACK bytes kept in every data packet: under heavy loss a shorter ACK leaves out
                                    packets that arrived, and the peer sends them again */
#define WEIR_MSG_OVERHEAD_MAX 21 /* largest MSG frame header: type, len, lane, seq, total, offset */
#define WEIR_RANGES_MAX 16       /* received byte ranges a message can be waiting on at once */
#define WEIR_PTO_PROBES 2        /* ack-eliciting packets sent per probe timeout */
#define WEIR_MIN_MTU 256
#define WEIR_TAG 16         /* AEAD tag at the end of every datagram */
#define WEIR_REFUSED_PNS 32 /* packet numbers refused for lack of space, so their duplicates are dropped */
/* Reordering adaptation after RFC 8985 (RACK): the time threshold grows by min_rtt/4 in each
 * round trip that shows a spurious loss, the packet threshold follows the largest reordering
 * seen, and both relax after this many loss rounds without new evidence. Not yet measured on
 * WiFi or cellular. */
#define WEIR_REO_MULT_MAX 16
#define WEIR_REO_PERSIST 16
#define WEIR_REO_PKTS_MAX 64
#define WEIR_VT_SCALE 256 /* virtual time advances by bytes * scale / weight */
/* Rate control, all placeholders until measured on real links: the queueing delay that
 * counts as overuse, how far a cut goes, how much a round may add, the budget a quiet
 * application can accumulate, and the samples the rtt trend is fitted on. */
#define WEIR_QUEUE_THRESHOLD_MIN_US 5000
#define WEIR_CUT_NUM 7 /* overuse: target = rate * 7/8 */
#define WEIR_GROW_NUM 5 /* clear: target = rate * 5/4 */
#define WEIR_BUDGET_CAP_US 50000
#define WEIR_TICK_MAX_US 1000000 /* who reads the budget less often than that has no tick */
#define WEIR_RATE_SAMPLES 8
#define WEIR_TREND_SAMPLES 16
#define WEIR_JUDGE_PACKETS 16           /* late packets in a row, over a round trip, before a queue is believed */
#define WEIR_USUAL_PACKETS 32           /* rtt samples in a block, over two round trips */
#define WEIR_USUAL_BLOCKS 8             /* steps in which the usual rtt is forgotten */
#define WEIR_LOSS_PACKETS 64            /* losses are judged over no fewer: an eighth of less than that is chance */
#define WEIR_INFLIGHT_MIN_PACKETS 4     /* the budget never holds back a sender with less than this out */
#define WEIR_MIN_RTT_WINDOW_US 10000000 /* the lowest and the usual rtt are forgotten after this long */
#define WEIR_PMTU_STEP 16               /* the search stops when the range is this narrow */
#define WEIR_PMTU_RETRY_US 60000000     /* after a black hole, or to look for a larger path, probe again */
#define WEIR_PMTU_PROBE_PINGS 3         /* a probe is given up after this many losses at one size */
#define WEIR_PMTU_HOLE_LOSSES 6         /* large data datagrams lost in a row with none acknowledged */
#define WEIR_SLEEP_MIN_US 10000000      /* a gap between calls this long is a sleep, if no timeout says sooner */

enum { CH_FREE = 0, CH_QUEUED = 1, CH_INFLIGHT = 2 };
/* What lanes share out, by priority and then by weight: the wire, and the room the peer has for reliable messages. */
enum { OF_WIRE = 0, OF_CREDIT = 1 };
enum { Q_NONE = 0, Q_RESEND = 1, Q_RELIABLE = 2, Q_UNRELIABLE = 3 }; /* the last two: not sent yet */
/* Sent records: INFLIGHT and ACKONLY await an ack; LOST awaits a late ack that would make
 * the loss spurious; DONE is finished. MARK_* exist only inside process_ack. */
enum { PK_INFLIGHT = 1, PK_ACKONLY = 2, PK_LOST = 3, PK_DONE = 4, PK_MARK_ACKED = 5, PK_MARK_SPURIOUS = 6 };
/* The experiment that is on: what was sent before the cut is leaving, or nothing comes back at
 * all; the delay is being looked at again; losses are being counted again. */
enum { TRIAL_NONE = 0, TRIAL_LEAVING = 1, TRIAL_DELAY = 2, TRIAL_LOSS = 3 };
enum { RS_EMPTY = 0, RS_PARTIAL = 1, RS_COMPLETE = 2, RS_DELIVERED = 3 };

typedef struct chunk {
    uint64_t last_pn;
    uint64_t serial; /* send order; resends go out oldest first */
    uint32_t msg;
    uint32_t gen;
    uint32_t off;
    uint32_t len;
    uint32_t part;  /* its first bytes, which go in one datagram: all of it unless the path shrank. Never more than
                       an earlier datagram of the same gen carried */
    uint32_t fresh; /* its last bytes, never sent yet: what is sent again counts as overhead */
    uint32_t prev;  /* send queue, or free list through next */
    uint32_t next;
    uint8_t state;
    uint8_t queue;
} chunk;

/* The bytes of one message in a ring. */
typedef struct extent {
    uint32_t off;
    uint32_t len;
    uint32_t prev; /* in the order they were taken; free ones are linked through next */
    uint32_t next;
    bool handed;   /* incoming: the application may read it until the next weir_poll */
} extent;

/* A message buffer. A message lies in one piece, after the newest or, if it does not fit there, at
 * the front. The oldest one still held is where the free part ends: the room of what goes in
 * between is a gap, out of use until ring_close_up. */
typedef struct ring {
    uint8_t *buf;
    extent *extents;
    uint32_t cap;
    uint32_t used; /* bytes in extents */
    uint32_t oldest;
    uint32_t newest;
    uint32_t count;
    uint32_t spares; /* extents not in use */
    uint32_t spare;
} ring;

typedef struct msg {
    uint64_t tag;
    uint64_t seq;
    uint64_t deadline;
    uint32_t bytes_done; /* acknowledged bytes; chunks are cut and re-cut, bytes are what count */
    uint32_t mprev; /* live list of the same lane and reliable mode: the oldest bounds the window */
    uint32_t mnext;
    uint32_t slot;
    uint8_t lane;
    uint8_t mode;
    uint8_t credited; /* its whole length is charged to the peer's credit once its first chunk goes */
} msg;

typedef struct sent {
    uint64_t pn;
    uint64_t time_sent;
    uint64_t ref_first;
    uint32_t ref_count;
    uint32_t bytes;
    uint8_t state;
    uint8_t probe; /* an mtu probe: its fate sets the search range */
    uint32_t nth;  /* in its tally, from 1; 0: in none */
} sent;

/* Packets sent one after the other, and how many of them were lost. */
typedef struct tally {
    uint64_t pn;    /* no packet before this one is among them */
    uint64_t since; /* when the first left, when the last did, and the bytes of all but the first */
    uint64_t until;
    uint64_t bytes;
    uint32_t count;
    uint32_t lost;
    uint32_t last;    /* the nth of the last one lost */
    uint32_t run;     /* how many were lost in a row up to that one, */
    uint32_t longest; /* and at most */
} tally;

typedef struct tsample {
    uint64_t t;
    uint64_t v;
} tsample;

typedef struct ref {
    uint32_t chunk;
    uint32_t gen;
} ref;

/* Fragments carry byte offsets, so a message arrives as ranges that merge; the sender
 * may re-cut a chunk when the path mtu shrinks, so ranges can overlap. */
typedef struct rslot {
    uint32_t extent;
    uint32_t len;
    uint32_t nranges;
    uint32_t rng[WEIR_RANGES_MAX][2]; /* [lo, hi), sorted, disjoint */
    uint8_t state;
} rslot;

typedef struct queue {
    uint32_t head;
    uint32_t tail;
} queue;

typedef struct lane {
    queue q[3]; /* Q_RESEND, Q_RELIABLE and Q_UNRELIABLE, see queue_of */
    uint32_t inflight; /* chunks on the wire: a lane with a timeout of its own watches them */
    uint64_t had[2];   /* OF_WIRE and OF_CREDIT: the bytes it took, by its weight */
    uint32_t unbegun;  /* bytes of reliable messages that have no credit yet */
    uint64_t next_seq[4];
    uint32_t mode_head[2]; /* reliable unordered, reliable ordered */
    uint32_t mode_tail[2];
    uint64_t rwin_base[2];
    bool has_useq;
    uint64_t last_useq;
} lane;

struct weir_conn {
    weir_config cfg;
    weir_crypto crypto;
    uint8_t *scratch; /* decrypted frames of the datagram being received */
    uint32_t max_chunk;
    uint32_t gen_counter;
    uint64_t serial_counter;

    ring outgoing;
    msg *msgs; /* the bytes of msgs[i] are outgoing.extents[i] */
    chunk *chunks;
    uint32_t chunk_cap;
    uint32_t chunk_free;
    uint32_t chunk_free_count;
    lane lanes[WEIR_LANES_MAX];
    uint32_t *slot_msg; /* [lane][slot]: the unsent message holding the slot, or WEIR_NONE */
    sent *sent;         /* ring in packet number order; sent_tail is the index of the oldest record */
    uint32_t sent_cap;
    uint32_t sent_tail;
    uint32_t sent_count;
    uint64_t next_pn;
    ref *refs;
    uint32_t ref_cap;
    uint64_t ref_head;
    uint64_t ref_tail;

    bool has_acked;
    uint64_t largest_acked;
    bool has_rtt;
    uint64_t srtt;
    uint64_t rttvar;
    uint64_t min_rtt;
    uint64_t latest_rtt;
    uint64_t loss_timer;
    uint64_t pto_timer;
    uint64_t last_ae_sent;
    uint32_t pto_count;
    uint32_t inflight_ae;
    uint32_t probes_pending;
    uint32_t probed; /* the last chunk that had its turn in a probe */
    bool reorder_seen;
    uint32_t reo_mult;
    uint32_t reo_pkts;
    uint32_t reo_persist;
    uint64_t reo_round_end;
    uint64_t reo_grow_end;
    bool timed_out;
    bool peer_closed;
    uint32_t close_pending; /* CLOSE datagrams still to send */
    uint64_t waiting_since; /* when inflight_ae last went from 0 to 1 */
    uint64_t last_recv_time;

    /* rate control; rates in bytes per second */
    uint64_t rate_safe;
    uint64_t rate_probe;
    uint64_t rate_est;
    uint64_t rate_min;
    uint64_t rate_max; /* 0: none */
    uint64_t round_end_pn;
    uint64_t round_start;
    uint64_t round_left; /* bytes that had left the path when the round began, delivered or lost */
    uint64_t round_min_rtt;
    uint64_t min_rtt_stamp; /* when min_rtt was last set */
    uint32_t round_sent;
    bool round_app_limited;
    uint32_t loss_permille;
    uint32_t ce_permille;
    uint64_t ce_reported; /* CE count the peer last acknowledged */
    uint64_t ce_round_base;
    tsample trend_s[WEIR_TREND_SAMPLES];
    uint32_t trend_n;
    uint32_t trend_next;
    int64_t trend;
    uint64_t cc_updated;
    int64_t pace_credit;
    uint64_t pace_rest; /* millionths of a byte, as the two below */
    uint64_t pace_last;
    int64_t budget_safe;
    int64_t budget_probe;
    uint64_t budget_safe_rest;
    uint64_t budget_probe_rest;
    uint64_t budget_last;
    uint64_t budget_read; /* the last time */
    uint64_t budget_gap;  /* the usual time between two reads */
    uint64_t budget_long; /* the longest message offered on credit since nothing was owed */
    uint64_t sent_bytes; /* of packets that ask for an ack, as the next one */
    uint64_t acked_bytes;

    /* whose delay is it, whose loss: see usual_low */
    uint64_t block[WEIR_USUAL_PACKETS]; /* rtt samples, sorted */
    uint64_t block_last;
    uint32_t block_n;
    uint64_t usual_median[WEIR_USUAL_BLOCKS]; /* the lowest in each step; 0: none */
    uint64_t usual_high[WEIR_USUAL_BLOCKS];   /* what seven samples in eight are within, the mean in each step */
    uint64_t high_sum;                        /* of the present step */
    uint32_t high_n;
    uint32_t usual_next;
    uint64_t usual_turn;    /* when the next step begins */
    uint32_t late_n;        /* 0 while packets come back in the usual time */
    uint64_t late_pn;       /* the first packet sent after the lateness was noticed */
    uint64_t late_since;    /* when that was, and the three below then */
    uint64_t late_last;
    uint64_t late_sent;
    uint64_t late_acked;
    uint32_t late_inflight;
    uint64_t late_rtt;      /* the lowest rtt among packets sent since */
    tally loss_open;        /* of what is being sent */
    tally loss_due;         /* of what was sent before that: acks are still coming in */
    bool loss_again;        /* there were too many among those before, too */
    uint32_t loss_usual;    /* permille: what sending less did not cure */
    uint64_t loss_told;     /* when that was found */
    uint8_t trial;
    bool trial_again;       /* the delay was still growing at the first look */
    uint64_t trial_pn;      /* the first packet sent after the cut */
    uint64_t trial_level;   /* the rtt or loss the cut is to cure */
    uint64_t trial_rate;    /* the safe rate to return to if it does not */
    uint32_t unsent_bytes;
    uint32_t inflight_bytes;
    uint32_t probe_pending; /* padding bytes weir_probe asked for */
    weir_trace_fn trace;
    void *trace_ctx;
    uint64_t ecn_counts[3]; /* ECT(0), ECT(1), CE received */

    /* keepalive and NAT binding lifetime */
    uint64_t last_send_time;
    uint64_t last_call_time;
    uint64_t ka_interval;
    uint64_t ka_pn; /* the keepalive awaiting its ack, or WEIR_NO_TIME */
    bool ka_due;
    bool ka_locked; /* learning stopped: a longer interval lost the binding */

    /* our address changed: the peer sends there once it has back what it told only there */
    uint8_t path_asked[WEIR_PATH_PROOF];    /* the last PATH_CHALLENGE received */
    uint8_t path_answered[WEIR_PATH_PROOF]; /* the last PATH_RESPONSE received */
    bool path_due;                          /* the answer goes out next */
    uint64_t path_pn;                       /* the last packet with the answer, until its ack; or WEIR_NO_TIME */

    /* key rotation: the phase bit says which key sealed a packet */
    uint8_t prev_recv_key[32];
    uint32_t send_phase;
    uint32_t recv_phase;
    bool rotate_pending;     /* our new send key awaits its first ack */
    bool rotate_ping;        /* send something to acknowledge under the new key if nothing else goes */
    uint64_t rotate_pn;      /* first packet number sealed with the current send key */
    uint64_t recv_rotate_pn; /* first packet number opened with the current receive key */
    uint32_t key_packets;    /* packets sent with the current send key */

    /* send aggregation: the oldest fresh data waits until this time */
    uint64_t aggregate_until;

    /* the last emit had no room to send: when to look for some again; else WEIR_NO_TIME */
    uint64_t room_timer;

    /* byte flow control: fresh reliable bytes stop at the peer's credit; we advertise ours */
    uint64_t sent_data;     /* reliable payload bytes sent for the first time */
    uint64_t peer_max_data; /* what the peer allows, cumulative */
    uint32_t peer_room;     /* the longest reliable message it can hold; UINT32_MAX if nobody told */
    uint64_t handed_data;   /* reliable payload bytes handed to the application */
    uint64_t freed_data;    /* of these, back from it */
    uint64_t adv_max_data;  /* what we last advertised */
    bool flow_due;          /* our credit grew enough that the peer should hear */
    uint64_t flow_probe_at; /* not before this */

    /* path mtu discovery: binary search between what passed and what did not */
    uint32_t pmtu;
    uint32_t pmtu_lo;
    uint32_t pmtu_hi;
    uint32_t pmtu_probe_size;
    uint32_t pmtu_fails;
    uint64_t pmtu_probe_pn; /* probe in flight, or WEIR_NO_TIME */
    uint64_t pmtu_next;     /* when to probe next, WEIR_NO_TIME when the search is over */
    uint32_t pmtu_hole;     /* large data datagrams lost since one was acknowledged */

    ring incoming;
    rslot *rslots; /* [lane][reliable mode][seq % rwin] */
    uint32_t rwin;
    weir_rangeset recvd;
    uint64_t refused_pn[WEIR_REFUSED_PNS];
    uint32_t refused_n;
    uint32_t refused_next;
    bool has_recv_pn;
    uint64_t largest_recv_pn;
    uint64_t largest_recv_time;
    bool ack_pending;
    uint64_t ack_timer;
    uint32_t ae_unacked;

    weir_event *ev;
    uint32_t *ev_extent;
    uint32_t ev_cap;
    uint64_t ev_head;
    uint64_t ev_tail;
    uint32_t ev_reserved;

    weir_stats st;
};

typedef struct layout {
    size_t total;
    size_t scratch, outgoing, out_extents, msgs, chunks, slot_msg, sent, refs;
    size_t incoming, in_extents, rslots, ev, ev_extent;
    uint32_t in_count;
    uint32_t ev_cap;
} layout;

static uint64_t umax(uint64_t a, uint64_t b) { return a > b ? a : b; }
static uint64_t umin(uint64_t a, uint64_t b) { return a < b ? a : b; }

/* ---- message buffers ---- */

static void ring_init(ring *r, uint8_t *buf, uint32_t cap, extent *extents, uint32_t count)
{
    uint32_t i;
    r->buf = buf;
    r->cap = cap;
    r->extents = extents;
    r->count = r->spares = count;
    for (i = 0; i < count; i++) extents[i].next = i + 1 < count ? i + 1 : WEIR_NONE;
    r->oldest = r->newest = WEIR_NONE;
}

static uint32_t ring_head(const ring *r) { return r->extents[r->newest].off + r->extents[r->newest].len; }

/* The longest message that fits: it lies in one piece, so this is not the byte count. */
static uint32_t ring_room(const ring *r)
{
    uint32_t head, tail;
    if (r->oldest == WEIR_NONE) return r->cap;
    head = ring_head(r);
    tail = r->extents[r->oldest].off;
    if (head < tail) return tail - head - 1;
    return (uint32_t)umax(r->cap - head, tail > 0 ? tail - 1 : 0);
}

static uint32_t ring_take(ring *r, uint32_t len)
{
    uint32_t i = r->spare, off = 0;
    extent *n;
    if (i == WEIR_NONE || len > ring_room(r)) return WEIR_NONE;
    if (r->newest != WEIR_NONE) {
        off = ring_head(r);
        if (off >= r->extents[r->oldest].off && r->cap - off < len) off = 0;
    }
    n = &r->extents[i];
    r->spare = n->next;
    r->spares--;
    n->off = off;
    n->len = len;
    n->handed = false;
    n->prev = r->newest;
    n->next = WEIR_NONE;
    if (r->newest != WEIR_NONE) r->extents[r->newest].next = i;
    else r->oldest = i;
    r->newest = i;
    r->used += len;
    return i;
}

static void ring_give(ring *r, uint32_t i)
{
    extent *g = &r->extents[i];
    if (g->prev != WEIR_NONE) r->extents[g->prev].next = g->next;
    else r->oldest = g->next;
    if (g->next != WEIR_NONE) r->extents[g->next].prev = g->prev;
    else r->newest = g->prev;
    g->next = r->spare;
    r->spare = i;
    r->spares++;
    r->used -= g->len;
}

/* Free bytes outside the longest piece. */
static uint32_t ring_gaps(const ring *r) { return r->cap - r->used - ring_room(r); }

static uint8_t *ring_at(const ring *r, uint32_t i) { return r->buf + r->extents[i].off; }

static void ring_move(ring *r, uint32_t i, uint32_t off)
{
    extent *m = &r->extents[i];
    if (m->off != off) memmove(r->buf + off, r->buf + m->off, m->len);
    m->off = off;
}

/* Messages move up against the two ends of the buffer, in the order they lie in: what is free is
 * then one piece. */
static void ring_close_up(ring *r)
{
    uint32_t i, first = r->extents[r->oldest].off, low = 0, high = r->cap;
    for (i = r->newest; i != WEIR_NONE; i = r->extents[i].prev)
        if (r->extents[i].off >= first) ring_move(r, i, high -= r->extents[i].len);
    for (i = r->oldest; i != WEIR_NONE; i = r->extents[i].next)
        if (r->extents[i].off < first) {
            ring_move(r, i, low);
            low += r->extents[i].len;
        }
}

static int64_t pace_cap(const weir_conn *c);
static void loss_begin(weir_conn *c);
static void set_pto_timer(weir_conn *c);
static sent *sent_at(weir_conn *c, uint32_t i);
static bool conn_over(const weir_conn *c);
static void chunk_release(weir_conn *c, uint32_t ci);
static void msg_finish(weir_conn *c, uint32_t mi, uint32_t ev_type);

static uint32_t header_max(const weir_config *cfg) { return 1u + cfg->remote_cid_len + 4u; }

/* Payload a chunk may carry in one datagram of this size. */
static uint32_t chunk_limit(const weir_conn *c, uint32_t datagram)
{
    return datagram - header_max(&c->cfg) - WEIR_ACK_RESERVE - WEIR_MSG_OVERHEAD_MAX - WEIR_TAG;
}

static bool compute_layout(const weir_config *cfg, layout *L)
{
    size_t o = ALIGN16(sizeof(struct weir_conn));
    uint32_t i;
    if (cfg->local_cid_len > WEIR_CID_MAX || cfg->remote_cid_len > WEIR_CID_MAX) return false;
    if (cfg->mtu < WEIR_MIN_MTU) return false;
    if (cfg->max_mtu && cfg->max_mtu < cfg->mtu) return false;
    if (cfg->send_bytes == 0 || cfg->recv_bytes == 0 || cfg->max_messages == 0 || cfg->reliable_window == 0 ||
        cfg->max_chunks == 0 || cfg->max_sent_packets < 2 || cfg->max_sent_refs == 0 || cfg->max_recv_messages == 0)
        return false;
    if (cfg->max_messages > (1u << 24) || cfg->reliable_window > (1u << 24) || cfg->max_recv_messages > (1u << 24) ||
        cfg->max_chunks > (1u << 24) || cfg->max_sent_packets > (1u << 24) || cfg->max_sent_refs > (1u << 24) ||
        cfg->max_slots > (1u << 16))
        return false;
    if (cfg->packet_threshold == 0 || cfg->time_threshold_num < 8 || cfg->granularity_us == 0 ||
        cfg->initial_rtt_us == 0 || cfg->pto_backoff_max > 16)
        return false;
    if (cfg->lane_count == 0 || cfg->lane_count > WEIR_LANES_MAX) return false;
    if (cfg->initial_rate_bps < 8 || cfg->min_rate_bps < 8 || cfg->rate_fall_us == 0 || cfg->rate_rise_us == 0 ||
        cfg->pacing_quantum_us == 0 || (cfg->max_rate_bps && cfg->max_rate_bps < cfg->min_rate_bps))
        return false;
    for (i = 0; i < cfg->lane_count; i++)
        if (cfg->lane_weight[i] == 0) return false;
    L->scratch = o;
    o += ALIGN16(cfg->max_mtu > cfg->mtu ? cfg->max_mtu : cfg->mtu);
    L->outgoing = o;
    o += ALIGN16(cfg->send_bytes);
    L->out_extents = o;
    o += ALIGN16(sizeof(extent) * cfg->max_messages);
    L->msgs = o;
    o += ALIGN16(sizeof(msg) * cfg->max_messages);
    L->chunks = o;
    o += ALIGN16(sizeof(chunk) * cfg->max_chunks);
    L->slot_msg = o;
    o += ALIGN16(sizeof(uint32_t) * cfg->max_slots * cfg->lane_count);
    L->sent = o;
    o += ALIGN16(sizeof(sent) * cfg->max_sent_packets);
    L->refs = o;
    o += ALIGN16(sizeof(ref) * cfg->max_sent_refs);
    L->incoming = o;
    o += ALIGN16(cfg->recv_bytes);
    /* ordered messages waiting for a missing one stay until it is here: there must be an extent left for it */
    L->in_count = cfg->max_recv_messages + cfg->reliable_window * cfg->lane_count;
    L->in_extents = o;
    o += ALIGN16(sizeof(extent) * L->in_count);
    L->rslots = o;
    o += ALIGN16(sizeof(rslot) * cfg->reliable_window * 2 * cfg->lane_count);
    L->ev_cap = cfg->max_messages + L->in_count + 1; /* + 1: WEIR_EV_TIMEOUT */
    L->ev = o;
    o += ALIGN16(sizeof(weir_event) * L->ev_cap);
    L->ev_extent = o;
    o += ALIGN16(sizeof(uint32_t) * L->ev_cap);
    L->total = o;
    return true;
}

void weir_config_default(weir_config *cfg)
{
    uint32_t i;
    memset(cfg, 0, sizeof *cfg);
    cfg->mtu = 1200;
    cfg->send_bytes = 256u * 1024u;
    cfg->recv_bytes = 256u * 1024u;
    cfg->max_messages = 1024;
    cfg->reliable_window = 1024;
    cfg->lane_count = 1;
    for (i = 0; i < WEIR_LANES_MAX; i++) cfg->lane_weight[i] = 1;
    cfg->max_chunks = 2048;
    cfg->max_sent_packets = 1024;
    cfg->max_sent_refs = 4096;
    cfg->max_recv_messages = 1024;
    cfg->initial_rtt_us = 100000;
    cfg->max_ack_delay_us = 10000;
    cfg->granularity_us = 1000;
    cfg->packet_threshold = 3;
    cfg->time_threshold_num = 9;
    cfg->pto_backoff_max = 1; /* low, so a live peer behind heavy loss is heard before peer_timeout_us */
    cfg->peer_timeout_us = 30000000;
    cfg->initial_rate_bps = 512000;
    cfg->min_rate_bps = 64000;
    cfg->max_rate_bps = 0;
    cfg->rate_fall_us = 100000;
    cfg->rate_rise_us = 500000;
    cfg->pacing_quantum_us = 1000;
    cfg->initial_peer_credit = 65536;
}

size_t weir_conn_size(const weir_config *cfg)
{
    layout L;
    if (!cfg || !compute_layout(cfg, &L)) return 0;
    return L.total;
}

weir_conn *weir_conn_init(void *mem, size_t mem_len, const weir_config *cfg, uint64_t now_us)
{
    layout L;
    weir_conn *c;
    uint32_t i, k;
    uint8_t *base = (uint8_t *)mem;
    if (!mem || !cfg || !compute_layout(cfg, &L) || mem_len < L.total) return NULL;
    if (((uintptr_t)mem & 15u) != 0) return NULL;
    memset(mem, 0, L.total);
    c = (weir_conn *)mem;
    c->cfg = *cfg;
    c->crypto = *weir_crypto_default();
    c->max_chunk = chunk_limit(c, cfg->mtu);
    c->scratch = base + L.scratch;
    ring_init(&c->outgoing, base + L.outgoing, cfg->send_bytes, (extent *)(base + L.out_extents), cfg->max_messages);
    c->msgs = (msg *)(base + L.msgs);
    for (i = 0; i < WEIR_LANES_MAX; i++) {
        lane *l = &c->lanes[i];
        for (k = 0; k < 3; k++) l->q[k].head = l->q[k].tail = WEIR_NONE;
        l->mode_head[0] = l->mode_head[1] = l->mode_tail[0] = l->mode_tail[1] = WEIR_NONE;
    }
    c->slot_msg = (uint32_t *)(base + L.slot_msg);
    for (i = 0; i < cfg->max_slots * cfg->lane_count; i++) c->slot_msg[i] = WEIR_NONE;
    c->chunks = (chunk *)(base + L.chunks);
    c->chunk_cap = cfg->max_chunks;
    for (i = 0; i < c->chunk_cap; i++) c->chunks[i].next = i + 1 < c->chunk_cap ? i + 1 : WEIR_NONE;
    c->chunk_free = 0;
    c->chunk_free_count = c->chunk_cap;
    c->sent = (sent *)(base + L.sent);
    c->sent_cap = cfg->max_sent_packets;
    c->refs = (ref *)(base + L.refs);
    c->ref_cap = cfg->max_sent_refs;
    c->srtt = cfg->initial_rtt_us;
    c->rttvar = cfg->initial_rtt_us / 2;
    c->min_rtt = WEIR_NO_TIME;
    c->loss_timer = WEIR_NO_TIME;
    c->pto_timer = WEIR_NO_TIME;
    c->last_ae_sent = now_us;
    c->last_recv_time = now_us;
    ring_init(&c->incoming, base + L.incoming, cfg->recv_bytes, (extent *)(base + L.in_extents), L.in_count);
    c->rslots = (rslot *)(base + L.rslots);
    c->rwin = cfg->reliable_window;
    c->ack_timer = WEIR_NO_TIME;
    c->ev = (weir_event *)(base + L.ev);
    c->ev_extent = (uint32_t *)(base + L.ev_extent);
    c->ev_cap = L.ev_cap;
    c->ev_reserved = 1; /* the timeout event always has a slot */
    c->rate_min = cfg->min_rate_bps / 8;
    c->rate_max = cfg->max_rate_bps / 8;
    c->rate_safe = cfg->initial_rate_bps / 8;
    if (c->rate_safe < c->rate_min) c->rate_safe = c->rate_min;
    if (c->rate_max && c->rate_safe > c->rate_max) c->rate_safe = c->rate_max;
    c->rate_est = c->rate_safe;
    c->rate_probe = c->rate_max && c->rate_safe >= c->rate_max ? 0 : c->rate_safe / 4;
    c->round_start = now_us;
    c->cc_updated = now_us;
    loss_begin(c);
    c->pace_last = now_us;
    c->pace_credit = pace_cap(c); /* a fresh connection may burst one quantum */
    c->budget_last = now_us;
    c->budget_read = now_us;
    c->last_send_time = now_us;
    c->last_call_time = now_us;
    c->ka_interval = cfg->keepalive_us;
    c->ka_pn = WEIR_NO_TIME;
    c->path_pn = WEIR_NO_TIME;
    c->pmtu = cfg->mtu;
    c->pmtu_lo = cfg->mtu;
    c->pmtu_hi = cfg->max_mtu > cfg->mtu ? cfg->max_mtu : cfg->mtu;
    c->pmtu_probe_size = c->pmtu_hi; /* the first probe tries the maximum: usually it passes */
    c->pmtu_probe_pn = WEIR_NO_TIME;
    c->pmtu_next = cfg->max_mtu > cfg->mtu ? 0 : WEIR_NO_TIME;
    c->aggregate_until = WEIR_NO_TIME;
    c->room_timer = WEIR_NO_TIME;
    c->peer_max_data = cfg->initial_peer_credit;
    c->peer_room = UINT32_MAX;
    return c;
}

/* ---- byte flow control ----
 * The receiver advertises the reliable bytes the application is done with plus seven eighths
 * of its buffer; the sender never sends fresh reliable bytes past it. The last eighth is for
 * unreliable messages, however many reliable ones wait, and for gaps. */

static uint64_t credit_now(const weir_conn *c) { return c->freed_data + c->incoming.cap - c->incoming.cap / 8; }

/* Room grew enough since the last advertisement to be worth a datagram of its own. */
static bool flow_should_advertise(const weir_conn *c)
{
    uint64_t now_credit = credit_now(c);
    return now_credit > c->adv_max_data && now_credit - c->adv_max_data >= c->incoming.cap / 8;
}

/* Effective silence limit: the shortest lane timeout among lanes with data in flight. */
static uint64_t peer_limit(const weir_conn *c)
{
    uint64_t limit = c->cfg.peer_timeout_us ? c->cfg.peer_timeout_us : WEIR_NO_TIME;
    uint32_t i;
    for (i = 0; i < c->cfg.lane_count; i++)
        if (c->lanes[i].inflight > 0 && c->cfg.lane_timeout_us[i] && c->cfg.lane_timeout_us[i] < limit)
            limit = c->cfg.lane_timeout_us[i];
    return limit;
}

/* ---- key rotation ---- */

static void rotate_send_key(weir_conn *c)
{
    uint8_t next[32];
    weir_key_next(c->cfg.send_key, next);
    memcpy(c->cfg.send_key, next, 32);
    memset(next, 0, sizeof next);
    c->send_phase ^= 1u;
    c->rotate_pending = true;
    c->rotate_ping = true;
    c->rotate_pn = c->next_pn;
    c->key_packets = 0;
    c->st.key_updates++;
}

int weir_conn_rotate_keys(weir_conn *c)
{
    if (!c) return WEIR_E_INVALID;
    if (conn_over(c) || c->close_pending) return WEIR_E_CLOSED;
    if (!c->has_acked && !c->has_recv_pn) return WEIR_E_INVALID; /* the peer has not been heard yet */
    if (c->rotate_pending) return WEIR_E_NOSPACE;
    rotate_send_key(c);
    return WEIR_OK;
}

/* Picks the key for a received packet from its phase bit. A packet of the other phase
 * numbered after the current key came in is the peer rotating: the next key opens it and
 * becomes current; numbered before, it is a late packet of the previous key. */
static int open_packet(weir_conn *c, uint32_t phase, uint64_t pn, const uint8_t *nonce, const uint8_t *in, size_t hdr,
                       size_t body, const uint8_t *tag, uint8_t *out)
{
    uint8_t next[32];
    int r;
    if (phase == c->recv_phase)
        return c->crypto.open(c->crypto.ctx, c->cfg.recv_key, nonce, in, hdr, in + hdr, body, tag, out);
    if (pn < c->recv_rotate_pn)
        return c->crypto.open(c->crypto.ctx, c->prev_recv_key, nonce, in, hdr, in + hdr, body, tag, out);
    weir_key_next(c->cfg.recv_key, next);
    r = c->crypto.open(c->crypto.ctx, next, nonce, in, hdr, in + hdr, body, tag, out);
    if (r == 0) {
        memcpy(c->prev_recv_key, c->cfg.recv_key, 32);
        memcpy(c->cfg.recv_key, next, 32);
        c->recv_phase = phase;
        c->recv_rotate_pn = pn;
        /* the peer moved first: follow. If it was answering ours, both sides are done. */
        if (c->send_phase != phase) rotate_send_key(c);
    }
    memset(next, 0, sizeof next);
    return r;
}

/* ---- path mtu ---- */

static uint32_t max_accept(const weir_conn *c) { return c->cfg.max_mtu > c->cfg.mtu ? c->cfg.max_mtu : c->cfg.mtu; }

static void pmtu_plan(weir_conn *c, uint64_t now)
{
    if (c->pmtu_hi - c->pmtu_lo < WEIR_PMTU_STEP) { /* settled: look again later for a larger path */
        c->pmtu_next = c->pmtu < c->cfg.max_mtu ? now + WEIR_PMTU_RETRY_US : WEIR_NO_TIME;
        c->pmtu_lo = c->pmtu;
        c->pmtu_hi = c->cfg.max_mtu;
        c->pmtu_probe_size = c->cfg.max_mtu;
        return;
    }
    c->pmtu_probe_size = (c->pmtu_lo + c->pmtu_hi + 1) / 2;
    c->pmtu_next = now;
}

static void pmtu_probe_result(weir_conn *c, uint32_t size, bool passed, uint64_t now)
{
    c->pmtu_probe_pn = WEIR_NO_TIME;
    if (passed) {
        c->pmtu = size;
        c->pmtu_lo = size;
        c->pmtu_fails = 0;
    } else if (++c->pmtu_fails < WEIR_PMTU_PROBE_PINGS) {
        c->pmtu_next = now; /* the same size again: one loss proves little */
        return;
    } else {
        c->pmtu_hi = size - 1;
        c->pmtu_fails = 0;
    }
    pmtu_plan(c, now);
}

/* Data in large datagrams stopped getting through (probes alone prove nothing: their
 * loss is the search at work): back to the size that always passes. */
static void pmtu_black_hole(weir_conn *c, uint64_t now)
{
    c->pmtu_hole = 0;
    if (c->pmtu == c->cfg.mtu) return;
    c->pmtu = c->cfg.mtu;
    c->pmtu_lo = c->cfg.mtu;
    c->pmtu_hi = c->cfg.max_mtu;
    c->pmtu_probe_size = c->cfg.max_mtu;
    c->pmtu_fails = 0;
    c->pmtu_probe_pn = WEIR_NO_TIME;
    c->pmtu_next = now + WEIR_PMTU_RETRY_US;
}

/* ---- keepalive ---- */

static bool ka_learning(const weir_conn *c) { return c->cfg.keepalive_max_us > c->cfg.keepalive_us && !c->ka_locked; }

static void ka_answered(weir_conn *c)
{
    c->ka_pn = WEIR_NO_TIME;
    if (!ka_learning(c)) return;
    c->ka_interval = umin(c->ka_interval + c->ka_interval / 4, c->cfg.keepalive_max_us);
}

/* The peer saw us at another address: the binding died somewhere inside the last interval. */
static void ka_rebound(weir_conn *c)
{
    c->st.rebinds++;
    c->ka_locked = true;
    c->ka_interval = umax(c->cfg.keepalive_us, c->ka_interval * 3 / 4);
}

/* Whatever goes out keeps the NAT binding, an ack too, so a PING is only for silence. */
static uint64_t ka_timer(const weir_conn *c)
{
    return c->cfg.keepalive_us ? c->last_send_time + c->ka_interval : WEIR_NO_TIME;
}

/* Idle peers are given three intervals of silence before they count as gone. */
static uint64_t idle_deadline(const weir_conn *c)
{
    uint64_t limit = peer_limit(c), idle = WEIR_NO_TIME;
    if (c->cfg.peer_timeout_us && c->cfg.keepalive_us)
        idle = c->last_recv_time + umax(c->cfg.peer_timeout_us, 3 * c->ka_interval);
    if (c->inflight_ae > 0 && limit != WEIR_NO_TIME)
        idle = umin(idle, umax(c->waiting_since, c->last_recv_time) + limit);
    return idle;
}

uint32_t weir_conn_own_credit(const weir_conn *c)
{
    uint64_t credit = credit_now(c);
    return credit > UINT32_MAX ? UINT32_MAX : (uint32_t)credit;
}

static void conn_resume(weir_conn *c, uint64_t now)
{
    c->last_recv_time = now;
    c->last_send_time = now;
    c->waiting_since = now;
    c->last_ae_sent = now;
    c->pace_last = now;
    c->budget_last = now;
    c->budget_read = now;
    c->cc_updated = now;
    c->round_start = now;
    c->trial = TRIAL_NONE; /* the time asleep is neither a delay nor an answer */
    c->late_n = c->block_n = 0;
    loss_begin(c);
    c->loss_timer = WEIR_NO_TIME;
    c->ka_due = c->cfg.keepalive_us > 0; /* the binding is probably gone: say hello now */
    c->pto_count = 0;
    if (c->cfg.max_mtu > c->cfg.mtu && c->pmtu_probe_pn == WEIR_NO_TIME) c->pmtu_next = now; /* new path, maybe */
}

void weir_conn_resume(weir_conn *c, uint64_t now_us)
{
    if (!c || c->timed_out || c->peer_closed) return;
    conn_resume(c, now_us);
    set_pto_timer(c);
    c->last_call_time = now_us;
}

/* A gap between calls longer than the peer could survive means we slept, not the peer. */
static void note_call(weir_conn *c, uint64_t now)
{
    uint64_t limit = c->cfg.peer_timeout_us ? c->cfg.peer_timeout_us / 2 : WEIR_SLEEP_MIN_US;
    if (now > c->last_call_time + umax(limit, WEIR_SLEEP_MIN_US / 2)) {
        conn_resume(c, now);
        set_pto_timer(c);
    }
    c->last_call_time = now;
}

void weir_conn_set_trace(weir_conn *c, weir_trace_fn fn, void *ctx)
{
    if (!c) return;
    c->trace = fn;
    c->trace_ctx = ctx;
}

static void trace(weir_conn *c, uint32_t kind, uint64_t now, uint64_t a, uint64_t b)
{
    if (c->trace) c->trace(c->trace_ctx, kind, now, a, b);
}

void weir_conn_set_crypto(weir_conn *c, const weir_crypto *crypto)
{
    if (!c || !crypto || !crypto->seal || !crypto->open) return;
    c->crypto = *crypto;
}

/* Only before the first datagram. */
void weir_conn_set_keys(weir_conn *c, const uint8_t *send_key, const uint8_t *recv_key)
{
    memcpy(c->cfg.send_key, send_key, 32);
    memcpy(c->cfg.recv_key, recv_key, 32);
}

void weir_conn_keys(const weir_conn *c, uint8_t *send_key, uint8_t *recv_key)
{
    if (!c) return;
    if (send_key) memcpy(send_key, c->cfg.send_key, 32);
    if (recv_key) memcpy(recv_key, c->cfg.recv_key, 32);
}

void weir_conn_set_remote_cid(weir_conn *c, const uint8_t *cid, uint8_t len)
{
    memcpy(c->cfg.remote_cid, cid, len);
    c->cfg.remote_cid_len = len;
}

/* Over for good: timed out, closed by the peer, or closed here with the CLOSE datagrams sent. */
static bool conn_over(const weir_conn *c) { return c->timed_out || c->peer_closed; }

static void msg_lose(weir_conn *c, uint32_t mi)
{
    uint32_t ci;
    for (ci = 0; ci < c->chunk_cap; ci++)
        if (c->chunks[ci].state != CH_FREE && c->chunks[ci].msg == mi) chunk_release(c, ci);
    msg_finish(c, mi, WEIR_EV_LOST);
}

/* The handshake told what the peer can hold. A message queued before that and longer than all of it can never arrive:
 * it is lost, and those behind it close up. */
void weir_conn_set_peer_credit(weir_conn *c, uint32_t bytes)
{
    uint32_t i, k, mi, next;
    c->peer_max_data = c->peer_room = bytes;
    for (i = 0; i < c->cfg.lane_count; i++)
        for (k = 0; k < 2; k++) {
            uint64_t *seq = &c->lanes[i].next_seq[WEIR_RELIABLE_UNORDERED + k];
            *seq = 0;
            for (mi = c->lanes[i].mode_head[k]; mi != WEIR_NONE; mi = next) {
                uint32_t len = c->outgoing.extents[mi].len;
                next = c->msgs[mi].mnext;
                if (len <= bytes) {
                    c->msgs[mi].seq = (*seq)++;
                } else {
                    c->unsent_bytes -= len;
                    c->lanes[i].unbegun -= len;
                    msg_lose(c, mi);
                }
            }
        }
}

/* The connection ended: every message not yet acknowledged is reported lost, so the
 * application knows exactly what to send again after reconnecting. */
static void fail_live_messages(weir_conn *c)
{
    uint32_t i;
    while (c->outgoing.oldest != WEIR_NONE) msg_lose(c, c->outgoing.oldest);
    for (i = 0; i < c->cfg.lane_count; i++) c->lanes[i].unbegun = 0;
    c->unsent_bytes = 0;
}

bool weir_conn_closed(const weir_conn *c) { return conn_over(c); }

void weir_conn_close(weir_conn *c)
{
    if (!c || conn_over(c) || c->close_pending) return;
    c->close_pending = 3; /* and no wait for an ack: a peer that misses all of them times out */
    c->loss_timer = c->pto_timer = WEIR_NO_TIME;
    c->probes_pending = 0;
}

/* Nonce: the packet number, big-endian, in the low 8 bytes. Each direction has its own
 * key and never reuses a packet number, so no per-direction IV is needed. */
static void packet_nonce(uint8_t *nonce, uint64_t pn)
{
    uint32_t i;
    memset(nonce, 0, 4);
    for (i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(pn >> (8u * (7 - i)));
}

/* ---- events ---- */

/* Room for a message, and the slot of the event that will tell of it. */
static uint32_t take_room(weir_conn *c, ring *r, uint32_t len)
{
    uint32_t i;
    if ((c->ev_head - c->ev_tail) + c->ev_reserved >= c->ev_cap) return WEIR_NONE;
    i = ring_take(r, len);
    if (i != WEIR_NONE) c->ev_reserved++;
    return i;
}

static void ev_push(weir_conn *c, uint32_t type, uint32_t lane_id, uint32_t mode, uint64_t tag, uint32_t held)
{
    weir_event *e = &c->ev[c->ev_head % c->ev_cap];
    e->type = type;
    e->mode = mode;
    e->lane = lane_id;
    e->offset = 0; /* a message can move until it is handed over */
    e->length = held == WEIR_NONE ? 0 : c->incoming.extents[held].len;
    e->reserved = 0;
    e->tag = tag;
    c->ev_extent[c->ev_head % c->ev_cap] = held;
    c->ev_head++;
    c->ev_reserved--;
}

/* ---- send side bookkeeping ---- */

static queue *queue_of(weir_conn *c, uint32_t lane_id, uint8_t q) { return &c->lanes[lane_id].q[q - 1]; }

/* Whose turn comes first: strictly by priority, then who had less. */
static bool turn_before(const weir_conn *c, uint32_t of, uint32_t a, uint32_t b)
{
    const uint8_t *prio = c->cfg.lane_priority;
    return prio[a] != prio[b] ? prio[a] < prio[b] : c->lanes[a].had[of] < c->lanes[b].had[of];
}

/* The lane takes a turn. waiting: lanes that wait for theirs and keep it. The others of its priority keep up with it,
 * or one that wanted nothing for a while would have saved up turns to take all at once. */
static void turn_take(weir_conn *c, uint32_t of, uint32_t lane_id, uint64_t bytes, uint32_t waiting)
{
    uint64_t *had = &c->lanes[lane_id].had[of];
    uint32_t i;
    for (i = 0; i < c->cfg.lane_count; i++)
        if (!(waiting & (1u << i)) && c->cfg.lane_priority[i] == c->cfg.lane_priority[lane_id])
            c->lanes[i].had[of] = umax(c->lanes[i].had[of], *had);
    *had += bytes * WEIR_VT_SCALE / c->cfg.lane_weight[lane_id];
}

/* The lane's next reliable message waits for credit: for the whole of it, which is what the peer reserves at the first
 * fragment, and on top of what lanes that come first are owed. If small messages took the room as it comes, a large one
 * of another lane would never have enough. One already begun is never held, or the receiver could sit on a partial one
 * forever. */
static bool lane_held(const weir_conn *c, uint32_t lane_id)
{
    const lane *l = &c->lanes[lane_id];
    uint32_t ci = l->q[Q_RELIABLE - 1].head, i;
    uint64_t need;
    if (ci == WEIR_NONE || c->msgs[c->chunks[ci].msg].credited) return false;
    need = c->sent_data + c->outgoing.extents[c->chunks[ci].msg].len;
    for (i = 0; i < c->cfg.lane_count; i++) {
        const lane *o = &c->lanes[i];
        if (!turn_before(c, OF_CREDIT, i, lane_id)) continue;
        if (c->cfg.lane_priority[i] != c->cfg.lane_priority[lane_id]) need += o->unbegun;
        else need += umin(o->unbegun, (l->had[OF_CREDIT] - o->had[OF_CREDIT]) * c->cfg.lane_weight[i] / WEIR_VT_SCALE);
    }
    return need > c->peer_max_data;
}

/* The first chunk of a reliable message goes, so the peer reserves room for all of it. */
static void take_credit(weir_conn *c, uint32_t mi)
{
    uint32_t lane_id = c->msgs[mi].lane, len = c->outgoing.extents[mi].len, waiting = 0, i;
    for (i = 0; i < c->cfg.lane_count; i++)
        if (c->lanes[i].unbegun > 0) waiting |= 1u << i;
    turn_take(c, OF_CREDIT, lane_id, len, waiting);
    c->lanes[lane_id].unbegun -= len;
    c->msgs[mi].credited = 1;
    c->sent_data += len;
}

static bool any_held(const weir_conn *c)
{
    uint32_t i;
    for (i = 0; i < c->cfg.lane_count; i++)
        if (lane_held(c, i)) return true;
    return false;
}

/* The lane has something that may go now. */
static bool lane_ready(const weir_conn *c, uint32_t lane_id)
{
    const lane *l = &c->lanes[lane_id];
    return l->q[Q_RESEND - 1].head != WEIR_NONE || l->q[Q_UNRELIABLE - 1].head != WEIR_NONE ||
           (l->q[Q_RELIABLE - 1].head != WEIR_NONE && !lane_held(c, lane_id));
}

static bool any_ready(const weir_conn *c)
{
    uint32_t i;
    for (i = 0; i < c->cfg.lane_count; i++)
        if (lane_ready(c, i)) return true;
    return false;
}

/* When to ping for a FLOW frame: all that is left waits for credit, and nothing in flight will bring an ack. */
static uint64_t flow_probe_due(const weir_conn *c)
{
    return any_held(c) && !any_ready(c) && c->inflight_ae == 0 ? c->flow_probe_at : WEIR_NO_TIME;
}

static bool resend_waiting(const weir_conn *c)
{
    uint32_t i;
    for (i = 0; i < c->cfg.lane_count; i++)
        if (c->lanes[i].q[Q_RESEND - 1].head != WEIR_NONE) return true;
    return false;
}

static void queue_push(weir_conn *c, uint8_t q, uint32_t idx)
{
    chunk *ch = &c->chunks[idx];
    queue *Q = queue_of(c, c->msgs[ch->msg].lane, q);
    ch->queue = q;
    ch->next = WEIR_NONE;
    ch->prev = Q->tail;
    if (Q->tail != WEIR_NONE) c->chunks[Q->tail].next = idx;
    else Q->head = idx;
    Q->tail = idx;
}

/* Inserts by serial so the chunk the receiver is waiting for goes out first. Lost
 * chunks are detected roughly in send order, so the walk from the tail is short. */
static void queue_push_sorted(weir_conn *c, uint8_t q, uint32_t idx)
{
    chunk *ch = &c->chunks[idx];
    queue *Q = queue_of(c, c->msgs[ch->msg].lane, q);
    uint32_t at = Q->tail;
    while (at != WEIR_NONE && c->chunks[at].serial > ch->serial) at = c->chunks[at].prev;
    if (at == Q->tail) {
        queue_push(c, q, idx);
        return;
    }
    ch->queue = q;
    ch->prev = at;
    if (at == WEIR_NONE) {
        ch->next = Q->head;
        Q->head = idx;
    } else {
        ch->next = c->chunks[at].next;
        c->chunks[at].next = idx;
    }
    c->chunks[ch->next].prev = idx;
}

static void queue_remove(weir_conn *c, uint32_t idx)
{
    chunk *ch = &c->chunks[idx];
    queue *Q;
    if (ch->queue == Q_NONE) return;
    Q = queue_of(c, c->msgs[ch->msg].lane, ch->queue);
    if (ch->prev != WEIR_NONE) c->chunks[ch->prev].next = ch->next;
    else Q->head = ch->next;
    if (ch->next != WEIR_NONE) c->chunks[ch->next].prev = ch->prev;
    else Q->tail = ch->prev;
    ch->queue = Q_NONE;
    ch->prev = ch->next = WEIR_NONE;
}

static void chunk_release(weir_conn *c, uint32_t ci)
{
    chunk *ch = &c->chunks[ci];
    queue_remove(c, ci);
    if (ch->state == CH_INFLIGHT) c->lanes[c->msgs[ch->msg].lane].inflight--;
    ch->state = CH_FREE;
    ch->next = c->chunk_free;
    c->chunk_free = ci;
    c->chunk_free_count++;
}

static uint32_t *slot_ref(weir_conn *c, const msg *m)
{
    return &c->slot_msg[(size_t)m->lane * c->cfg.max_slots + (m->slot - 1)];
}

static void msg_finish(weir_conn *c, uint32_t mi, uint32_t ev_type)
{
    msg *m = &c->msgs[mi];
    lane *l = &c->lanes[m->lane];
    ev_push(c, ev_type, m->lane, m->mode, m->tag, WEIR_NONE);
    if (m->mode >= WEIR_RELIABLE_UNORDERED) {
        uint32_t k = m->mode == WEIR_RELIABLE_ORDERED ? 1u : 0u;
        if (m->mprev != WEIR_NONE) c->msgs[m->mprev].mnext = m->mnext;
        else l->mode_head[k] = m->mnext;
        if (m->mnext != WEIR_NONE) c->msgs[m->mnext].mprev = m->mprev;
        else l->mode_tail[k] = m->mprev;
    }
    if (m->slot != 0 && *slot_ref(c, m) == mi) *slot_ref(c, m) = WEIR_NONE;
    ring_give(&c->outgoing, mi);
}

/* A chunk on the wire goes again. */
static void chunk_requeue(weir_conn *c, uint32_t ci)
{
    chunk *ch = &c->chunks[ci];
    ch->state = CH_QUEUED;
    c->lanes[c->msgs[ch->msg].lane].inflight--;
    queue_push_sorted(c, Q_RESEND, ci);
}

static void chunk_acked(weir_conn *c, uint32_t ci)
{
    chunk *ch = &c->chunks[ci];
    uint32_t mi = ch->msg;
    msg *m = &c->msgs[mi];
    if (ch->state == CH_FREE) return;
    m->bytes_done += ch->part;
    if (ch->part < ch->len) { /* the rest is next, and older datagrams say nothing about it */
        ch->gen = ++c->gen_counter;
        ch->off += ch->part;
        ch->len -= ch->part;
        ch->part = ch->len;
        if (ch->state == CH_INFLIGHT) chunk_requeue(c, ci);
        return;
    }
    chunk_release(c, ci);
    if (m->bytes_done >= c->outgoing.extents[mi].len) msg_finish(c, mi, WEIR_EV_ACKED);
}

static void chunk_lost(weir_conn *c, uint32_t ci, uint64_t pn)
{
    chunk *ch = &c->chunks[ci];
    uint32_t mi = ch->msg;
    if (ch->state != CH_INFLIGHT || ch->last_pn != pn) return;
    if (c->msgs[mi].mode >= WEIR_RELIABLE_UNORDERED) {
        chunk_requeue(c, ci);
    } else {
        chunk_release(c, ci);
        msg_finish(c, mi, WEIR_EV_LOST);
    }
}

/* An unreliable message that will not be sent: its deadline passed or a newer value
 * took its slot. Such messages have exactly one chunk, still queued. */
static void msg_expire(weir_conn *c, uint32_t mi)
{
    msg *m = &c->msgs[mi];
    uint32_t ci;
    for (ci = c->lanes[m->lane].q[Q_UNRELIABLE - 1].head; ci != WEIR_NONE; ci = c->chunks[ci].next)
        if (c->chunks[ci].msg == mi) break;
    if (ci != WEIR_NONE) {
        c->unsent_bytes -= c->chunks[ci].len;
        chunk_release(c, ci);
    }
    msg_finish(c, mi, WEIR_EV_EXPIRED);
}

/* ---- rate control ----
 * A round lasts until the first packet sent in it is acknowledged, so a round trip at least.
 * At its end the rate at which bytes left the path is the estimate, and the safe rate grows
 * towards a quarter more, or falls on ECN marks, with the rise or fall time constant.
 * Delays and losses are judged packet by packet instead, and answered with an experiment. */

static uint64_t rate_bound(const weir_conn *c, uint64_t r)
{
    if (r < c->rate_min) r = c->rate_min;
    if (c->rate_max && r > c->rate_max) r = c->rate_max;
    return r;
}

static void rate_set_probe(weir_conn *c)
{
    c->rate_probe = (c->rate_max && c->rate_safe >= c->rate_max) ? 0 : c->rate_safe / 4;
}

static void rate_set(weir_conn *c, uint64_t rate, uint64_t now)
{
    c->rate_safe = rate_bound(c, rate);
    c->cc_updated = now;
    rate_set_probe(c);
    trace(c, WEIR_TR_RATE, now, c->rate_safe * 8, c->rate_probe * 8);
}

static void rate_follow(weir_conn *c, uint64_t target, uint64_t now)
{
    uint64_t dt = now > c->cc_updated ? now - c->cc_updated : 0;
    uint64_t tau = target < c->rate_safe ? c->cfg.rate_fall_us : c->cfg.rate_rise_us;
    if (dt >= tau) rate_set(c, target, now);
    else if (target > c->rate_safe) rate_set(c, c->rate_safe + (target - c->rate_safe) * dt / tau, now);
    else rate_set(c, c->rate_safe - (c->rate_safe - target) * dt / tau, now);
}

static void trend_push(weir_conn *c, uint64_t now, uint64_t rtt)
{
    c->trend_s[c->trend_next].t = now;
    c->trend_s[c->trend_next].v = rtt;
    c->trend_next = (c->trend_next + 1) % WEIR_TREND_SAMPLES;
    if (c->trend_n < WEIR_TREND_SAMPLES) c->trend_n++;
}

/* Least squares slope of the recent rtt samples, in microseconds per second. */
static void trend_fit(weir_conn *c)
{
    int64_t n = c->trend_n, sx = 0, sy = 0, sxx = 0, sxy = 0, den;
    uint64_t t0;
    uint32_t i;
    if (n < 4) {
        c->trend = 0;
        return;
    }
    t0 = c->trend_s[(c->trend_next + WEIR_TREND_SAMPLES - (uint32_t)n) % WEIR_TREND_SAMPLES].t;
    for (i = 0; i < (uint32_t)n; i++) {
        const tsample *sm = &c->trend_s[(c->trend_next + WEIR_TREND_SAMPLES - (uint32_t)n + i) % WEIR_TREND_SAMPLES];
        int64_t x = (int64_t)((sm->t - t0) / 1000); /* ms, keeps the sums in range */
        int64_t y = (int64_t)sm->v;
        sx += x;
        sy += y;
        sxx += x * x;
        sxy += x * y;
    }
    den = n * sxx - sx * sx;
    c->trend = den == 0 ? 0 : (n * sxy - sx * sy) * 1000 / den;
}

static void round_begin(weir_conn *c, uint64_t now)
{
    c->round_end_pn = c->next_pn;
    c->round_start = now;
    c->round_left = c->sent_bytes - c->inflight_bytes;
    c->round_min_rtt = WEIR_NO_TIME;
    c->round_sent = 0;
    c->round_app_limited = false;
    c->ce_round_base = c->ce_reported;
}

/* Whose delay is it? How late a packet is says nothing: a Wi-Fi access point that holds
 * everything for 100 ms looks worse than a full queue. What differs is what happens to the
 * packets sent after the lateness was noticed. Jitter and stalls let some of them through in
 * the usual time; a standing queue delays every one.
 *
 * Nor is every queue ours to shorten, or every loss: a radio may lose half of everything at
 * any rate. Only an experiment tells: send less for a moment and look again. What we cause
 * shrinks with what we send, and the cut stays. The rest is someone else's or the path's own:
 * the rate comes back, and that much counts as usual from then on.
 *
 * The usual rtt is the lowest median of small blocks of samples. The lowest sample would be a
 * lucky one on a jittery path, and every other packet would look late against it. It is
 * remembered for long, or a queue of our own that grows slowly would become the usual. */
static uint64_t usual_low(const weir_conn *c, const uint64_t *steps)
{
    uint64_t low = WEIR_NO_TIME;
    uint32_t i;
    for (i = 0; i < WEIR_USUAL_BLOCKS; i++)
        if (steps[i] && steps[i] < low) low = steps[i];
    return low == WEIR_NO_TIME ? c->srtt : low;
}

static uint64_t usual_rtt(const weir_conn *c) { return usual_low(c, c->usual_median); }

static uint64_t late_margin(uint64_t usual) { return umax(usual / 8, WEIR_QUEUE_THRESHOLD_MIN_US); }

/* What the safe rate keeps out until a packet is late, and extra_us longer. Where jitter makes
 * more than a few late, until all but those are back: it would never carry the safe rate else. */
static uint64_t inflight_cap(const weir_conn *c, uint64_t extra_us)
{
    uint64_t usual = usual_rtt(c);
    uint64_t back = umax(usual + late_margin(usual), usual_low(c, c->usual_high));
    return umax(c->rate_safe * (back + extra_us) / 1000000, WEIR_INFLIGHT_MIN_PACKETS * (uint64_t)c->cfg.mtu);
}

/* However many packets an ack covers, a block spans two round trips at least. */
static void usual_sample(weir_conn *c, uint64_t rtt, uint64_t now)
{
    uint32_t i;
    if (now < c->block_last + c->srtt / WEIR_JUDGE_PACKETS) return;
    c->block_last = now;
    for (i = c->block_n++; i > 0 && c->block[i - 1] > rtt; i--) c->block[i] = c->block[i - 1];
    c->block[i] = rtt;
    if (c->block_n < WEIR_USUAL_PACKETS) return;
    c->block_n = 0;
    if (now >= c->usual_turn) {
        c->usual_turn = now + WEIR_MIN_RTT_WINDOW_US / WEIR_USUAL_BLOCKS;
        c->usual_next = (c->usual_next + 1) % WEIR_USUAL_BLOCKS;
        c->usual_median[c->usual_next] = WEIR_NO_TIME;
        c->high_sum = c->high_n = 0;
    }
    i = c->usual_next;
    c->usual_median[i] = umin(c->usual_median[i], c->block[WEIR_USUAL_PACKETS / 2 - 1]);
    c->high_sum += c->block[WEIR_USUAL_PACKETS / 8 * 7 - 1];
    c->usual_high[i] = c->high_sum / ++c->high_n;
}

/* Sends seven eighths of what got through. One experiment at a time: a delay takes over from
 * a loss still being looked at, and returns to the rate before both. */
static void trial_start(weir_conn *c, uint8_t trial, uint64_t level, uint64_t got, uint64_t now)
{
    if (c->trial == TRIAL_NONE) c->trial_rate = c->rate_safe;
    c->trial = trial;
    c->trial_level = level;
    c->trial_pn = c->next_pn;
    rate_set(c, umin(got, c->rate_safe) * WEIR_CUT_NUM / 8, now);
}

static void trial_undo(weir_conn *c, uint64_t now)
{
    c->trial = TRIAL_NONE;
    rate_set(c, umax(c->trial_rate, c->rate_safe), now);
}

/* Not ours: this delay and no more is the usual one, with the spread there was. Learning
 * either afresh from the next samples would chase a queue of our own. */
static void delay_accept(weir_conn *c)
{
    uint64_t spread = usual_low(c, c->usual_high) - usual_rtt(c);
    memset(c->usual_median, 0, sizeof c->usual_median);
    memset(c->usual_high, 0, sizeof c->usual_high);
    c->usual_median[c->usual_next] = c->late_rtt;
    c->usual_high[c->usual_next] = c->high_sum = c->late_rtt + spread;
    c->high_n = 1;
    c->block_n = 0;
}

/* Every packet sent since the lateness was noticed came back late. */
static void delay_judge(weir_conn *c, uint64_t now)
{
    uint64_t got = (c->acked_bytes - c->late_acked) * 1000000 / umax(now - c->late_since, 1);
    uint64_t sent_since = c->sent_bytes - c->late_sent;
    if (c->trial == TRIAL_DELAY) {
        if (4 * c->late_rtt <= 3 * c->trial_level) {
            c->trial_rate = 0; /* it shrinks with what we have out: ours, and only growth leads back up */
        } else if (c->trial_again || 4 * c->late_rtt < 5 * c->trial_level) {
            trial_undo(c, now);
            delay_accept(c);
            return;
        } else {
            c->trial_again = true; /* the path was still changing: look once more */
        }
    } else {
        /* neither filling the path nor piling up in it: not ours, without asking */
        if (2 * (uint64_t)c->inflight_bytes < inflight_cap(c, 0) &&
            4 * (uint64_t)c->inflight_bytes <= 4 * (uint64_t)c->late_inflight + sent_since) {
            delay_accept(c);
            return;
        }
        c->trial_again = false;
    }
    trial_start(c, TRIAL_LEAVING, c->late_rtt, got, now);
}

static void delay_sample(weir_conn *c, uint64_t pn, uint64_t rtt, uint64_t now)
{
    uint64_t usual;
    usual_sample(c, rtt, now);
    usual = usual_rtt(c);
    if (rtt <= usual + late_margin(usual)) {
        c->late_n = 0;
        if (c->trial == TRIAL_LEAVING && pn < c->trial_pn) trial_undo(c, now); /* over before the cut could cure it */
        else if (c->trial != TRIAL_LOSS) c->trial = TRIAL_NONE; /* a cut that cured it stays */
        return;
    }
    if (c->trial == TRIAL_LEAVING && pn >= c->trial_pn) {
        c->trial = TRIAL_DELAY;
        c->late_n = 0;
    }
    if (c->late_n == 0) {
        c->late_n = 1;
        c->late_pn = c->next_pn;
        c->late_since = now;
        c->late_sent = c->sent_bytes;
        c->late_acked = c->acked_bytes;
        c->late_inflight = c->inflight_bytes;
        c->late_rtt = WEIR_NO_TIME;
        return;
    }
    if (pn < c->late_pn) return;
    c->late_rtt = umin(c->late_rtt, rtt);
    if (now < c->late_last + c->srtt / WEIR_JUDGE_PACKETS) return;
    c->late_last = now;
    if (c->late_n++ < WEIR_JUDGE_PACKETS) return;
    c->late_n = 0;
    delay_judge(c, now);
}

static void tally_begin(tally *t, uint64_t pn)
{
    memset(t, 0, sizeof *t);
    t->pn = pn;
}

/* From the next packet on. */
static void loss_begin(weir_conn *c)
{
    tally_begin(&c->loss_open, c->next_pn);
    tally_begin(&c->loss_due, c->next_pn);
}

static void loss_sent(weir_conn *c, sent *s)
{
    tally *t = &c->loss_open;
    if (t->count == 0) t->since = s->time_sent;
    else t->bytes += s->bytes;
    t->until = s->time_sent;
    s->nth = ++t->count;
}

/* The one a packet is in, if there is still to be a verdict on it. */
static tally *loss_tally(weir_conn *c, const sent *s)
{
    if (s->nth == 0 || s->pn < c->loss_due.pn) return NULL;
    return s->pn < c->loss_open.pn ? &c->loss_due : &c->loss_open;
}

static void loss_declared(weir_conn *c, const sent *s)
{
    tally *t = loss_tally(c, s);
    if (!t) return;
    t->run = s->nth == t->last + 1 ? t->run + 1 : 1;
    t->last = s->nth;
    if (t->run > t->longest) t->longest = t->run;
    t->lost++;
}

/* It was only late. The longest run still has it, and can be longer than all that is lost. */
static void loss_revoked(weir_conn *c, const sent *s)
{
    tally *t = loss_tally(c, s);
    if (t) t->lost--;
}

/* A full queue goes on delivering, so what it drops is spread among what gets through. While a
 * radio is out of reach nothing does: the longest run is left out. And a loss that is gone by
 * itself would look cured by any cut, so it has to last before a cut can tell anything. */
static void loss_judge(weir_conn *c, const tally *t, uint64_t now)
{
    uint64_t left = t->bytes * 1000000 / umax(t->until - t->since, 1); /* how fast they were sent */
    uint32_t spread = t->lost > t->longest ? (t->lost - t->longest) * 1000 / (t->count - t->longest) : 0;
    bool again = c->loss_again;
    c->loss_permille = t->lost * 1000 / t->count;
    c->loss_again = false;
    if (now > c->loss_told + WEIR_MIN_RTT_WINDOW_US) c->loss_usual = 0; /* the path may have changed */
    if (c->trial == TRIAL_LOSS) {
        /* what is still lost is the path's own. The rest was ours, and so was that much of the rate */
        if (spread < c->trial_level) c->trial_rate = c->trial_rate * (1000 - c->trial_level) / (1000 - spread);
        c->loss_usual = spread;
        c->loss_told = now;
        trial_undo(c, now);
    } else if (c->trial == TRIAL_NONE && 8 * (1000 - spread) < WEIR_CUT_NUM * (1000 - c->loss_usual) &&
               2 * left >= c->rate_safe) { /* below half of what is safe it is not us */
        if (again) {
            trial_start(c, TRIAL_LOSS, spread, left * (1000 - c->loss_permille) / 1000, now);
            loss_begin(c); /* what was sent before the cut tells nothing about it */
        } else {
            c->loss_again = true;
        }
    }
}

/* At the end of a round all that was sent before it has had a round trip to be acknowledged. Every packet
 * counts: the first ones of a burst alone find the queue empty. */
static void loss_round(weir_conn *c, uint64_t now)
{
    tally due = c->loss_due;
    if (c->loss_open.count >= WEIR_LOSS_PACKETS) {
        c->loss_due = c->loss_open;
        tally_begin(&c->loss_open, c->next_pn);
    } else {
        tally_begin(&c->loss_due, c->loss_open.pn);
    }
    if (due.count > 0) loss_judge(c, &due, now);
}

static void round_end(weir_conn *c, uint64_t now)
{
    uint64_t dur = now > c->round_start ? now - c->round_start : 1;
    uint64_t ce = c->ce_reported - c->ce_round_base;
    if (now > c->min_rtt_stamp + WEIR_MIN_RTT_WINDOW_US && c->round_min_rtt != WEIR_NO_TIME) {
        c->min_rtt = c->round_min_rtt; /* the path may have changed: start over from this round */
        c->min_rtt_stamp = now;
    }
    /* what left the path, delivered or lost. What was sent would overstate it, as a round shorter
     * than the application's frame holds one burst; what was delivered would halve with every
     * other packet lost to the radio. */
    c->rate_est = (c->sent_bytes - c->inflight_bytes - c->round_left) * 1000000 / dur;
    c->ce_permille = c->round_sent ? (uint32_t)(ce * 1000 / c->round_sent) : 0;
    trend_fit(c);
    if (ce > 0) rate_follow(c, rate_bound(c, umin(c->rate_est, c->rate_safe) * WEIR_CUT_NUM / 8), now);
    else rate_follow(c, rate_bound(c, umax(c->rate_safe, c->rate_est * WEIR_GROW_NUM / 4)), now);
    loss_round(c, now);
    round_begin(c, now);
}

/* Two probe timeouts in a row: nothing was heard for several rtts, so the rate is
 * halved at once. One alone is common under random loss and proves little. A silence is no
 * verdict either: if the first packets after it are on time, it was a stall or a radio out of
 * reach, and the rate returns. */
static void rate_on_pto(weir_conn *c, uint64_t now)
{
    if (c->pto_count < 2) return;
    if (c->trial == TRIAL_NONE) c->trial_rate = c->rate_safe;
    c->trial = TRIAL_LEAVING;
    c->trial_pn = WEIR_NO_TIME; /* no packet is the answer to a cut that nothing got through */
    rate_set(c, c->rate_safe / 2, now);
    round_begin(c, now);
}

/* Pacing: data leaves at safe + probe with a quarter of headroom, in bursts of one quantum.
 * While losses are looked at again, what was queued before the cut must not outrun it. */
static uint64_t pace_rate(const weir_conn *c)
{
    return c->trial == TRIAL_LOSS ? c->rate_safe : (c->rate_safe + c->rate_probe) * 5 / 4;
}

static int64_t pace_cap(const weir_conn *c)
{
    int64_t cap = (int64_t)(pace_rate(c) * c->cfg.pacing_quantum_us / 1000000);
    return cap < 2 * (int64_t)c->cfg.mtu ? 2 * (int64_t)c->cfg.mtu : cap;
}

/* What a rate lets through in so long. Less than a byte stays for the next time, or who calls often
 * gets nothing at all. */
static int64_t grown(uint64_t *rest, uint64_t rate, uint64_t dt)
{
    uint64_t sum = rate * dt + *rest;
    *rest = sum % 1000000;
    return (int64_t)(sum / 1000000);
}

static void pace_refill(weir_conn *c, uint64_t now)
{
    uint64_t rate = pace_rate(c);
    int64_t cap = pace_cap(c);
    if (now > c->pace_last) {
        c->pace_credit += grown(&c->pace_rest, rate, now - c->pace_last);
        c->pace_last = now;
    }
    if (c->pace_credit > cap) c->pace_credit = cap;
}

static uint64_t pace_next(const weir_conn *c)
{
    uint64_t rate = pace_rate(c);
    if (c->pace_credit > 0) return c->pace_last;
    return c->pace_last + ((uint64_t)(1 - c->pace_credit) * 1000000 + rate - 1) / rate;
}

/* Budget: credit grows with the rates and is spent by what leaves; the application
 * sees payload bytes, so the per-packet overhead comes off, and what it already queued
 * but has not left yet is not offered twice. */
static uint64_t budget_hold(const weir_conn *c) { return umax(WEIR_BUDGET_CAP_US, c->budget_gap); }

static int64_t budget_cap(const weir_conn *c)
{
    /* at low rates the window is less than a message: two datagrams can always gather,
     * which is also the burst the pacer lets out (seen on the netem soak at 64 kbps) */
    return (int64_t)umax(c->rate_safe * budget_hold(c) / 1000000, 2 * (uint64_t)c->cfg.mtu);
}

static void budget_refill(weir_conn *c, uint64_t now)
{
    int64_t cap_safe = budget_cap(c);
    int64_t cap_probe = (int64_t)(c->rate_probe * budget_hold(c) / 1000000);
    if (now > c->budget_last) {
        c->budget_safe += grown(&c->budget_safe_rest, c->rate_safe, now - c->budget_last);
        c->budget_probe += grown(&c->budget_probe_rest, c->rate_probe, now - c->budget_last);
        c->budget_last = now;
    }
    if (c->budget_safe > cap_safe) c->budget_safe = cap_safe;
    if (c->budget_probe > cap_probe) c->budget_probe = cap_probe;
}

/* What neither safe nor probe covers is owed, or going a little over each time would be for free.
 * No more than safe can hold, or a message that was offered on credit: whoever does not ask for a
 * while has a budget again soon after. */
static void budget_spend(weir_conn *c, uint64_t now, uint64_t bytes)
{
    int64_t most = (int64_t)umax((uint64_t)budget_cap(c), c->budget_long), part;
    budget_refill(c, now);
    c->budget_safe -= (int64_t)bytes;
    if (c->budget_safe < 0) {
        part = -c->budget_safe < c->budget_probe ? -c->budget_safe : c->budget_probe;
        c->budget_safe += part;
        c->budget_probe -= part;
    }
    if (c->budget_safe < -most) c->budget_safe = -most;
}

/* How many messages that need so much each a limit has room for. One that needs more than the limit
 * goes when nothing else is there. */
static uint64_t room_for(uint64_t limit, uint64_t used, uint64_t need)
{
    limit = umax(limit, need);
    return limit > used ? (limit - used) / need : 0;
}

/* How many messages like this one weir_send can take, short of what stays free for those the
 * application sends whatever the budget says: a quarter of the buffer, an eighth of what counts messages. */
static uint64_t send_room(const weir_conn *c, const weir_msg *d, uint64_t len)
{
    uint32_t msgs = c->outgoing.count, chunks = c->chunk_cap, whole = chunk_limit(c, c->pmtu);
    uint64_t n = room_for((uint64_t)c->outgoing.cap * 3 / 4, c->outgoing.used, len);
    n = umin(n, room_for((uint64_t)msgs * 7 / 8, msgs - c->outgoing.spares, 1));
    n = umin(n, room_for((uint64_t)chunks * 7 / 8, chunks - c->chunk_free_count, (len + whole - 1) / whole));
    if ((d->mode == WEIR_RELIABLE_UNORDERED || d->mode == WEIR_RELIABLE_ORDERED) && d->lane < c->cfg.lane_count) {
        const lane *l = &c->lanes[d->lane];
        uint32_t oldest = l->mode_head[d->mode - WEIR_RELIABLE_UNORDERED];
        uint64_t span = oldest == WEIR_NONE ? 0 : l->next_seq[d->mode] - c->msgs[oldest].seq;
        n = umin(n, room_for((uint64_t)c->cfg.reliable_window * 7 / 8, span, 1));
    }
    return n;
}

void weir_budget_get(weir_conn *c, uint64_t now_us, const weir_msg *m, size_t len, weir_budget *out)
{
    uint64_t gap;
    int64_t eff_num, eff_den, whole, safe, probe, room, fits;
    if (!out) return;
    out->safe_bytes = out->probe_bytes = 0;
    if (!c || !m || conn_over(c) || c->close_pending) return;
    budget_refill(c, now_us);
    /* One pause is not a slower tick: past fifty milliseconds the gap at most doubles each time. It
     * shrinks by time, as some read more than once a frame. */
    gap = umin(umax(2 * c->budget_gap, WEIR_BUDGET_CAP_US), WEIR_TICK_MAX_US);
    gap = umin(gap, now_us > c->budget_read ? now_us - c->budget_read : 0);
    c->budget_read = now_us;
    c->budget_gap -= umin(c->budget_gap, (gap + 7) / 8);
    c->budget_gap = umax(c->budget_gap, gap);
    if (c->budget_safe >= 0 && c->unsent_bytes == 0) c->budget_long = 0;
    whole = (int64_t)umin(umax(len, 1), UINT32_MAX);
    eff_num = c->max_chunk; /* payload per full packet */
    eff_den = c->cfg.mtu;
    safe = c->budget_safe * eff_num / eff_den - (int64_t)c->unsent_bytes;
    probe = c->budget_probe * eff_num / eff_den - (int64_t)c->probe_pending;
    /* A message can be longer than all that the credit holds, and would wait forever. Half of that is
     * enough for any: the rest is owed. */
    if (safe < whole && safe >= budget_cap(c) / 2 * eff_num / eff_den) {
        safe = whole;
        c->budget_long = umax(c->budget_long, (uint64_t)(whole * eff_den / eff_num));
    }
    if (safe < 0) { /* the backlog eats into probe before anything is offered */
        probe += safe;
        safe = 0;
    }
    if (probe < 0) probe = 0;
    /* Acks that stop coming close the offer long before anyone can tell a stall from a queue.
     * Until the next read the application needs enough to go on with; for a look at whose
     * delay it is, half of it all has to leave. */
    room = (int64_t)inflight_cap(c, c->budget_gap) / (c->trial == TRIAL_LEAVING || c->trial == TRIAL_DELAY ? 2 : 1);
    room = (room - (int64_t)c->inflight_bytes) * eff_num / eff_den - (int64_t)c->unsent_bytes;
    if (room > 0 && room < whole) room = whole;
    fits = (int64_t)send_room(c, m, (uint64_t)whole) * whole;
    if (room > fits) room = fits;
    if (room < 0) room = 0;
    if (safe > room) safe = room;
    if (probe > room - safe) probe = room - safe;
    out->safe_bytes = safe > UINT32_MAX ? UINT32_MAX : (uint32_t)safe;
    out->probe_bytes = probe > UINT32_MAX ? UINT32_MAX : (uint32_t)probe;
}

void weir_signals_get(const weir_conn *c, weir_signals *out)
{
    if (!c || !out) return;
    memset(out, 0, sizeof *out);
    out->rtt_us = c->srtt;
    out->min_rtt_us = c->min_rtt == WEIR_NO_TIME ? 0 : c->min_rtt;
    {
        uint64_t usual = usual_rtt(c);
        out->queue_delay_us = c->srtt > usual ? c->srtt - usual : 0;
    }
    out->jitter_us = c->rttvar;
    out->one_way_us = c->srtt / 2;
    out->trend_us_per_s = c->trend;
    out->rate_est_bps = c->rate_est * 8;
    out->rate_safe_bps = c->rate_safe * 8;
    out->rate_probe_bps = c->rate_probe * 8;
    out->loss_permille = c->loss_permille;
    out->ecn_ce_permille = c->ce_permille;
    out->queued_bytes = c->outgoing.used;
    out->unsent_bytes = c->unsent_bytes;
    out->app_limited = c->round_app_limited;
    out->at_max = c->rate_max && c->rate_safe >= c->rate_max;
    out->flow_blocked = any_held(c);
    out->credit_bytes = c->peer_max_data > c->sent_data ? c->peer_max_data - c->sent_data : 0;
}

void weir_set_rate_bounds(weir_conn *c, uint64_t min_bps, uint64_t max_bps)
{
    if (!c) return;
    if (min_bps == 0 && max_bps == 0) {
        c->rate_min = c->cfg.min_rate_bps / 8;
        c->rate_max = c->cfg.max_rate_bps / 8;
    } else {
        if (min_bps) c->rate_min = min_bps / 8;
        c->rate_max = max_bps / 8;
        if (c->rate_max && c->rate_max < c->rate_min) c->rate_max = c->rate_min;
    }
    c->rate_safe = rate_bound(c, c->rate_safe);
    rate_set_probe(c);
}

int weir_probe(weir_conn *c, uint32_t bytes)
{
    if (!c) return WEIR_E_INVALID;
    if (conn_over(c) || c->close_pending) return WEIR_E_CLOSED;
    if (bytes > UINT32_MAX - c->probe_pending) return WEIR_E_TOOBIG;
    c->probe_pending += bytes;
    return WEIR_OK;
}

/* ---- sent packet records ---- */

static sent *sent_at(weir_conn *c, uint32_t i) { return &c->sent[(c->sent_tail + i) % c->sent_cap]; }

static uint32_t sent_lower_bound(weir_conn *c, uint64_t pn)
{
    uint32_t lo = 0, hi = c->sent_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (sent_at(c, mid)->pn < pn) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static uint64_t pto_base(const weir_conn *c)
{
    return c->srtt + umax(4 * c->rttvar, c->cfg.granularity_us) + c->cfg.max_ack_delay_us;
}

static void update_ref_tail(weir_conn *c)
{
    uint32_t i;
    for (i = 0; i < c->sent_count; i++) {
        const sent *s = sent_at(c, i);
        if (s->state == PK_INFLIGHT) {
            c->ref_tail = s->ref_first;
            return;
        }
    }
    c->ref_tail = c->ref_head;
}

/* Drops finished records from the oldest end. A lost or ack-only record stays while an
 * ack for it is still plausible: a late ack turns a declared loss into a spurious one. */
static void sent_trim(weir_conn *c, uint64_t now)
{
    uint64_t ttl = 2 * pto_base(c);
    while (c->sent_count > 0) {
        const sent *s = sent_at(c, 0);
        if (s->state == PK_INFLIGHT) break;
        if (s->state != PK_DONE && now < s->time_sent + ttl) break;
        c->sent_tail = (c->sent_tail + 1) % c->sent_cap;
        c->sent_count--;
    }
    update_ref_tail(c);
}

/* Makes room for one more record, evicting waiting records if it must.
 * False only when every record is in flight. */
static bool sent_make_room(weir_conn *c, uint64_t now)
{
    uint32_t i, j = 0;
    sent_trim(c, now);
    if (c->sent_count < c->sent_cap) return true;
    for (i = 0; i < c->sent_count; i++) {
        const sent *s = sent_at(c, i);
        if (s->state != PK_INFLIGHT) continue;
        if (j != i) *sent_at(c, j) = *s;
        j++;
    }
    c->sent_count = j;
    update_ref_tail(c);
    return c->sent_count < c->sent_cap;
}

static void sent_push(weir_conn *c, uint64_t pn, uint64_t now, uint64_t ref_first, uint32_t ref_count, uint32_t bytes,
                      uint8_t state)
{
    sent *s = &c->sent[(c->sent_tail + c->sent_count) % c->sent_cap];
    s->pn = pn;
    s->time_sent = now;
    s->ref_first = ref_first;
    s->ref_count = ref_count;
    s->bytes = bytes;
    s->state = state;
    s->probe = 0;
    s->nth = 0;
    c->sent_count++;
}

static void resolve_refs(weir_conn *c, const sent *s, bool acked)
{
    uint64_t i;
    for (i = 0; i < s->ref_count; i++) {
        const ref *r = &c->refs[(s->ref_first + i) % c->ref_cap];
        if (c->chunks[r->chunk].gen != r->gen) continue;
        if (acked) chunk_acked(c, r->chunk);
        else chunk_lost(c, r->chunk, s->pn);
    }
}

static void packet_resolved(weir_conn *c, sent *s, bool acked)
{
    s->state = acked ? PK_DONE : PK_LOST;
    c->inflight_ae--;
    c->inflight_bytes -= s->bytes;
    if (s->probe && s->pn == c->pmtu_probe_pn) pmtu_probe_result(c, s->bytes, acked, s->time_sent);
    if (!s->probe && s->bytes > c->cfg.mtu) { /* large data: lost in a row means the path shrank */
        if (acked) c->pmtu_hole = 0;
        else if (++c->pmtu_hole >= WEIR_PMTU_HOLE_LOSSES) pmtu_black_hole(c, s->time_sent);
    }
    resolve_refs(c, s, acked);
    if (acked) {
        c->st.packets_acked++;
        c->acked_bytes += s->bytes;
    } else {
        c->st.packets_lost++;
        loss_declared(c, s);
    }
}

/* A packet declared lost was acknowledged after all: its data arrived, so whatever was
 * queued again on its behalf can go, and the reordering window was too small. */
static void packet_spurious(weir_conn *c, sent *s, uint64_t now)
{
    s->state = PK_DONE;
    if (s->probe && s->bytes > c->pmtu) { /* the probe did get through after all */
        c->pmtu = s->bytes;
        c->pmtu_lo = s->bytes;
    }
    resolve_refs(c, s, true);
    c->st.packets_lost_spurious++;
    c->acked_bytes += s->bytes;
    loss_revoked(c, s);
    trace(c, WEIR_TR_LOST, now, s->pn, 1);
    c->reo_persist = WEIR_REO_PERSIST;
    if (now < c->reo_grow_end) return; /* the window grows one step per RTT */
    c->reo_grow_end = now + c->srtt;
    c->reo_mult = c->reo_mult < WEIR_REO_MULT_MAX ? c->reo_mult + 1 : WEIR_REO_MULT_MAX;
}

/* distance: how many packets beyond this one had been acknowledged before it was. */
static void note_reordering(weir_conn *c, uint64_t distance)
{
    c->reorder_seen = true;
    if (c->reo_mult == 0) c->reo_mult = 1;
    if (distance > WEIR_REO_PKTS_MAX) distance = WEIR_REO_PKTS_MAX;
    if ((uint32_t)distance > c->reo_pkts) c->reo_pkts = (uint32_t)distance;
    c->reo_persist = WEIR_REO_PERSIST;
}

static uint64_t reorder_window(const weir_conn *c)
{
    uint64_t base = c->has_rtt ? c->min_rtt : c->srtt;
    return umin(base / 4 * c->reo_mult, c->srtt);
}

/* A loss round is one RTT in which losses were declared. After WEIR_REO_PERSIST rounds
 * without new reordering evidence the thresholds relax to their base. */
static void reorder_round(weir_conn *c, uint64_t now)
{
    if (now < c->reo_round_end) return;
    c->reo_round_end = now + c->srtt;
    if (c->reo_persist == 0 || --c->reo_persist > 0) return;
    c->reo_pkts = 0;
    c->reo_mult = c->reorder_seen ? 1 : 0;
}

static void set_pto_timer(weir_conn *c)
{
    uint32_t shift = c->pto_count > c->cfg.pto_backoff_max ? c->cfg.pto_backoff_max : c->pto_count;
    if (c->inflight_ae == 0 || c->timed_out) {
        c->pto_timer = WEIR_NO_TIME;
        return;
    }
    c->pto_timer = c->last_ae_sent + (pto_base(c) << shift);
}

static void detect_lost(weir_conn *c, uint64_t now)
{
    uint64_t loss_delay, lost_send_time;
    uint32_t i, threshold, declared = 0;
    c->loss_timer = WEIR_NO_TIME;
    if (!c->has_acked) return;
    loss_delay = umax(c->srtt, c->latest_rtt) * c->cfg.time_threshold_num / 8 + reorder_window(c);
    loss_delay = umax(loss_delay, c->cfg.granularity_us);
    lost_send_time = now > loss_delay ? now - loss_delay : 0;
    threshold = c->reo_pkts + 1 > c->cfg.packet_threshold ? c->reo_pkts + 1 : c->cfg.packet_threshold;
    for (i = 0; i < c->sent_count; i++) {
        sent *s = sent_at(c, i);
        if (s->pn >= c->largest_acked) break;
        if (s->state != PK_INFLIGHT) continue;
        if (s->time_sent <= lost_send_time || c->largest_acked >= s->pn + threshold) {
            packet_resolved(c, s, false);
            trace(c, WEIR_TR_LOST, now, s->pn, 0);
            declared++;
        } else {
            c->loss_timer = umin(c->loss_timer, s->time_sent + loss_delay);
        }
    }
    if (declared) reorder_round(c, now);
    sent_trim(c, now);
    set_pto_timer(c);
}

static void update_rtt(weir_conn *c, uint64_t latest, uint64_t ack_delay, uint64_t now)
{
    uint64_t adjusted;
    c->latest_rtt = latest;
    c->round_min_rtt = umin(c->round_min_rtt, latest);
    if (!c->has_rtt) {
        c->has_rtt = true;
        c->min_rtt = latest;
        c->min_rtt_stamp = now;
        c->srtt = latest;
        c->rttvar = latest / 2;
        return;
    }
    if (latest <= c->min_rtt) {
        c->min_rtt = latest;
        c->min_rtt_stamp = now;
    }
    ack_delay = umin(ack_delay, c->cfg.max_ack_delay_us);
    adjusted = latest;
    if (latest >= c->min_rtt + ack_delay) adjusted = latest - ack_delay;
    c->rttvar = (3 * c->rttvar + (c->srtt > adjusted ? c->srtt - adjusted : adjusted - c->srtt)) / 4;
    c->srtt = (7 * c->srtt + adjusted) / 8;
}

/* Returns -1 if the frame is malformed; it is parsed in full before any state changes.
 * Newly acked packets are resolved in ascending order so the application sees events
 * in send order. */
static int process_ack(weir_conn *c, const uint8_t *body, size_t len, uint64_t now)
{
    weir_ack_reader rd;
    uint64_t lo, hi, largest_time = 0, prev_largest = c->largest_acked;
    uint32_t i, first = WEIR_NONE;
    bool newly = false, largest_is_new = false;
    int rc;
    if (weir_ack_open(&rd, body, len) != 0 || rd.largest >= c->next_pn) return -1;
    while ((rc = weir_ack_next(&rd, &lo, &hi)) == 1) {
    }
    if (rc < 0 || weir_ack_ecn(&rd) != 0) return -1;
    if (rd.has_ecn && rd.ecn[2] > c->ce_reported) c->ce_reported = rd.ecn[2];
    weir_ack_open(&rd, body, len);
    while (weir_ack_next(&rd, &lo, &hi) == 1) {
        for (i = sent_lower_bound(c, lo); i < c->sent_count; i++) {
            sent *s = sent_at(c, i);
            if (s->pn > hi) break;
            if (s->state == PK_INFLIGHT) {
                s->state = PK_MARK_ACKED;
            } else if (s->state == PK_LOST) {
                s->state = PK_MARK_SPURIOUS;
            } else if (s->state == PK_ACKONLY) {
                s->state = PK_DONE;
                if (s->pn == rd.largest) {
                    largest_is_new = true;
                    largest_time = s->time_sent;
                }
                continue;
            } else {
                continue;
            }
            if (i < first) first = i;
        }
    }
    for (i = first; i < c->sent_count; i++) {
        sent *s = sent_at(c, i);
        uint64_t held;
        if (s->state != PK_MARK_ACKED && s->state != PK_MARK_SPURIOUS) continue;
        newly = true;
        if (s->pn == rd.largest) {
            largest_is_new = true;
            largest_time = s->time_sent;
        }
        if (c->has_acked && s->pn < prev_largest) note_reordering(c, prev_largest - s->pn);
        trace(c, WEIR_TR_ACKED, now, s->pn, s->pn == rd.largest && now > s->time_sent ? now - s->time_sent : 0);
        if (s->pn == c->ka_pn) ka_answered(c);
        if (s->pn == c->path_pn) c->path_pn = WEIR_NO_TIME;
        if (s->state == PK_MARK_ACKED) packet_resolved(c, s, true);
        else packet_spurious(c, s, now);
        /* every packet, not only the largest: that one overtook the others. The time the peer
         * held its ack is no delay of the path. */
        held = umin(rd.ack_delay_us, c->cfg.max_ack_delay_us);
        if (c->has_rtt) delay_sample(c, s->pn, now > s->time_sent + held ? now - s->time_sent - held : 0, now);
    }
    if (!c->has_acked || rd.largest > c->largest_acked) {
        c->has_acked = true;
        c->largest_acked = rd.largest;
    }
    if (c->rotate_pending && c->largest_acked >= c->rotate_pn) c->rotate_pending = c->rotate_ping = false;
    if (!newly) return 0;
    if (largest_is_new) {
        update_rtt(c, now > largest_time ? now - largest_time : 0, rd.ack_delay_us, now);
        trend_push(c, now, c->latest_rtt);
    }
    c->pto_count = 0;
    c->probes_pending = 0;
    detect_lost(c, now);
    if (c->largest_acked >= c->round_end_pn) round_end(c, now);
    return 0;
}

/* Nothing awaits an acknowledgement, so the unanswered packets are probes: forgetting
 * them ends the exchange instead of probing for their acks until one gets through. */
static void forget_inflight(weir_conn *c, uint64_t now)
{
    uint32_t i;
    for (i = 0; i < c->sent_count; i++) {
        sent *s = sent_at(c, i);
        if (s->state != PK_INFLIGHT) continue;
        s->state = PK_DONE;
        if (s->probe && s->pn == c->pmtu_probe_pn) pmtu_probe_result(c, s->bytes, false, now); /* unanswered: too big */
    }
    c->inflight_ae = 0;
    c->inflight_bytes = 0;
    sent_trim(c, now);
}

static void run_timers(weir_conn *c, uint64_t now)
{
    if (conn_over(c) || c->close_pending) return;
    if (c->loss_timer != WEIR_NO_TIME && c->loss_timer <= now) detect_lost(c, now);
    if (c->pto_timer != WEIR_NO_TIME && c->pto_timer <= now) {
        c->pto_timer = WEIR_NO_TIME;
        if (c->outgoing.oldest == WEIR_NONE && c->path_pn == WEIR_NO_TIME) {
            forget_inflight(c, now);
        } else {
            c->pto_count++;
            c->st.pto_count++;
            c->probes_pending = WEIR_PTO_PROBES;
            rate_on_pto(c, now);
        }
    }
    if (ka_timer(c) <= now) c->ka_due = true;
    if (idle_deadline(c) <= now) {
        c->timed_out = true;
        c->loss_timer = c->pto_timer = WEIR_NO_TIME;
        c->probes_pending = 0;
        fail_live_messages(c);
        ev_push(c, WEIR_EV_TIMEOUT, 0, 0, 0, WEIR_NONE);
    }
}

/* ---- weir_send ---- */

int weir_send(weir_conn *c, const weir_msg *d, const void *data, size_t len)
{
    uint32_t nchunks, whole, i, mi, k = 0;
    uint32_t len32 = (uint32_t)len;
    msg *m;
    lane *l;
    bool reliable;
    if (!c || !d || d->mode > WEIR_RELIABLE_ORDERED || d->lane >= c->cfg.lane_count || (len > 0 && !data))
        return WEIR_E_INVALID;
    reliable = d->mode >= WEIR_RELIABLE_UNORDERED;
    if (reliable && (d->slot != 0 || d->deadline_us != 0)) return WEIR_E_INVALID;
    if (d->slot > c->cfg.max_slots) return WEIR_E_INVALID;
    if (conn_over(c) || c->close_pending) return WEIR_E_CLOSED;
    if (len > UINT32_MAX) return WEIR_E_TOOBIG;
    whole = chunk_limit(c, c->pmtu);
    if (!reliable && len32 > whole) return WEIR_E_TOOBIG;
    if (len32 > (uint64_t)WEIR_MAX_FRAGMENTS * c->max_chunk) return WEIR_E_TOOBIG; /* the bound the peer applies */
    if (reliable && len32 > c->peer_room) return WEIR_E_TOOBIG;                    /* it would wait forever */
    nchunks = len32 == 0 ? 1 : (len32 + whole - 1) / whole;
    if (len32 > c->outgoing.cap || nchunks > c->chunk_cap) return WEIR_E_TOOBIG; /* there is never room */
    l = &c->lanes[d->lane];
    if (reliable) {
        k = d->mode == WEIR_RELIABLE_ORDERED ? 1u : 0u;
        if (l->mode_head[k] != WEIR_NONE &&
            l->next_seq[d->mode] - c->msgs[l->mode_head[k]].seq >= c->cfg.reliable_window)
            return WEIR_E_NOSPACE;
    }
    if (d->slot != 0) {
        uint32_t *sr = &c->slot_msg[(size_t)d->lane * c->cfg.max_slots + (d->slot - 1)];
        if (*sr != WEIR_NONE) msg_expire(c, *sr); /* the value it carried is stale now */
    }
    /* Closing up copies all that is held, so only if the message fits then, and not for the last
     * 1/32: a buffer that is kept full would be copied for every few bytes that leave it. */
    if (ring_room(&c->outgoing) < len32 && c->outgoing.cap - c->outgoing.used > umax(len32, c->outgoing.cap / 32))
        ring_close_up(&c->outgoing);
    if (c->chunk_free_count < nchunks || (mi = take_room(c, &c->outgoing, len32)) == WEIR_NONE) return WEIR_E_NOSPACE;
    if (len32 > 0) memcpy(ring_at(&c->outgoing, mi), data, len32);
    m = &c->msgs[mi];
    m->tag = d->tag;
    m->seq = d->mode == WEIR_UNRELIABLE ? 0 : l->next_seq[d->mode]++;
    m->deadline = d->deadline_us;
    m->bytes_done = 0;
    m->slot = d->slot;
    m->lane = (uint8_t)d->lane;
    m->mode = (uint8_t)d->mode;
    m->credited = 0;
    m->mprev = m->mnext = WEIR_NONE;
    if (reliable) {
        l->unbegun += len32;
        m->mprev = l->mode_tail[k];
        if (l->mode_tail[k] != WEIR_NONE) c->msgs[l->mode_tail[k]].mnext = mi;
        else l->mode_head[k] = mi;
        l->mode_tail[k] = mi;
    }
    if (d->slot != 0) *slot_ref(c, m) = mi;
    for (i = 0; i < nchunks; i++) {
        uint32_t ci = c->chunk_free;
        chunk *ch = &c->chunks[ci];
        c->chunk_free = ch->next;
        c->chunk_free_count--;
        ch->msg = mi;
        ch->gen = ++c->gen_counter;
        ch->off = i * whole;
        ch->len = (i + 1 == nchunks) ? len32 - ch->off : whole;
        ch->part = ch->fresh = ch->len;
        ch->last_pn = 0;
        ch->serial = ++c->serial_counter;
        ch->state = CH_QUEUED;
        ch->queue = Q_NONE;
        queue_push(c, reliable ? Q_RELIABLE : Q_UNRELIABLE, ci);
    }
    c->unsent_bytes += len32;
    c->st.messages_sent++;
    return WEIR_OK;
}

/* ---- weir_emit ---- */

static bool refs_full(const weir_conn *c) { return c->ref_head - c->ref_tail >= c->ref_cap; }

static void force_lose_oldest(weir_conn *c, uint64_t now)
{
    uint32_t i;
    for (i = 0; i < c->sent_count; i++) {
        sent *s = sent_at(c, i);
        if (s->state == PK_INFLIGHT) {
            packet_resolved(c, s, false);
            break;
        }
    }
    sent_trim(c, now);
    set_pto_timer(c);
}

static size_t write_chunk_frame(weir_conn *c, uint8_t *out, size_t cap, uint32_t ci)
{
    chunk *ch = &c->chunks[ci];
    msg *m = &c->msgs[ch->msg];
    uint32_t len = c->outgoing.extents[ch->msg].len;
    bool frag = ch->off != 0 || ch->part != len;
    uint8_t type = WEIR_FR_MSG;
    size_t body = ch->part, n, pos;
    if (m->mode == WEIR_UNRELIABLE_SEQUENCED || m->mode == WEIR_RELIABLE_ORDERED) type |= WEIR_FR_MSG_ORDERED;
    if (m->mode >= WEIR_RELIABLE_UNORDERED) type |= WEIR_FR_MSG_RELIABLE;
    if (frag) type |= WEIR_FR_MSG_FRAGMENT;
    body += weir_varint_size(m->lane);
    if (m->mode != WEIR_UNRELIABLE) body += weir_varint_size(m->seq);
    if (frag) body += weir_varint_size(len) + weir_varint_size(ch->off);
    n = 1 + weir_varint_size(body) + body;
    if (n > cap) return 0;
    out[0] = type;
    pos = 1 + weir_varint_write(out + 1, cap - 1, body);
    pos += weir_varint_write(out + pos, cap - pos, m->lane);
    if (m->mode != WEIR_UNRELIABLE) pos += weir_varint_write(out + pos, cap - pos, m->seq);
    if (frag) {
        pos += weir_varint_write(out + pos, cap - pos, len);
        pos += weir_varint_write(out + pos, cap - pos, ch->off);
    }
    memcpy(out + pos, ring_at(&c->outgoing, ch->msg) + ch->off, ch->part);
    return pos + ch->part;
}

/* A PADDING frame that carries want bytes, or what room leaves beside its header; want tells how many. */
static size_t write_padding(uint8_t *out, size_t room, size_t *want)
{
    size_t pos = 1 + weir_varint_size(room); /* the length of what fits takes no more than that of room */
    if (*want > room - pos) *want = room - pos;
    out[0] = WEIR_FR_PADDING;
    pos = 1 + weir_varint_write(out + 1, room - 1, *want);
    memset(out + pos, 0, *want);
    return pos + *want;
}

/* The oldest in-flight reliable chunk, to carry in a probe. While probes go unanswered the second of
 * each two takes the others in turn: the peer may have to refuse the oldest until one of them is there. */
static uint32_t probe_candidate(weir_conn *c)
{
    bool in_turn = c->pto_count > 1 && c->probes_pending < WEIR_PTO_PROBES;
    uint32_t i, n, best = WEIR_NONE;
    for (n = 1; n <= c->chunk_cap; n++) {
        i = (c->probed + n) % c->chunk_cap;
        if (c->chunks[i].state != CH_INFLIGHT || c->msgs[c->chunks[i].msg].mode < WEIR_RELIABLE_UNORDERED) continue;
        if (best == WEIR_NONE || c->chunks[i].serial < c->chunks[best].serial) best = i;
        if (in_turn) {
            c->probed = i;
            break;
        }
    }
    return best;
}

/* The lane that is ready and whose turn comes first. blocked: lanes whose next chunk did not fit in this packet. */
static uint32_t pick_lane(const weir_conn *c, uint32_t blocked)
{
    uint32_t i, best = WEIR_NONE;
    for (i = 0; i < c->cfg.lane_count; i++)
        if (!(blocked & (1u << i)) && (best == WEIR_NONE || turn_before(c, OF_WIRE, i, best)) && lane_ready(c, i))
            best = i;
    return best;
}

/* Of a reliable chunk cut for larger datagrams, only what fits goes. The rest becomes a chunk of its own or, while none
 * is free, waits until that part has arrived: whatever is in use, every chunk gets through. */
static void chunk_fit(weir_conn *c, uint32_t ci, uint32_t limit)
{
    chunk *ch = &c->chunks[ci], *rest;
    uint32_t ri = c->chunk_free;
    if (c->msgs[ch->msg].mode < WEIR_RELIABLE_UNORDERED) return;
    if (ch->part > limit) ch->part = limit;
    if (ch->part == ch->len || ri == WEIR_NONE) return;
    rest = &c->chunks[ri];
    c->chunk_free = rest->next;
    c->chunk_free_count--;
    *rest = *ch;
    rest->gen = ++c->gen_counter;
    rest->off += ch->part;
    rest->len = rest->part = ch->len - ch->part;
    rest->fresh = (uint32_t)umin(ch->fresh, rest->len);
    ch->len = ch->part;
    ch->fresh -= rest->fresh;
    queue_push_sorted(c, ch->queue, ri); /* same serial: right behind */
}

/* The next chunk of a lane: resends, then what is new in the order it was sent, but unreliable messages
 * pass reliable ones that wait for the peer's credit. Expires unreliable ones whose deadline passed. */
static uint32_t lane_next_chunk(weir_conn *c, uint32_t lane_id, uint64_t now)
{
    lane *l = &c->lanes[lane_id];
    uint32_t ci = lane_held(c, lane_id) ? WEIR_NONE : l->q[Q_RELIABLE - 1].head, un;
    if (l->q[Q_RESEND - 1].head != WEIR_NONE) return l->q[Q_RESEND - 1].head;
    while ((un = l->q[Q_UNRELIABLE - 1].head) != WEIR_NONE) {
        uint64_t deadline = c->msgs[c->chunks[un].msg].deadline;
        /* unreliable never fragments: the path may have shrunk under it */
        if (c->chunks[un].len <= chunk_limit(c, c->pmtu) && (deadline == 0 || now < deadline)) break;
        msg_expire(c, c->chunks[un].msg);
    }
    return ci == WEIR_NONE || (un != WEIR_NONE && c->chunks[un].serial < c->chunks[ci].serial) ? un : ci;
}

/* A datagram of one frame that nobody waits for: it is not tracked, and its loss tells nothing. */
static size_t write_lone(weir_conn *c, uint8_t *out, uint8_t type, const uint8_t *body, size_t len, uint64_t now)
{
    uint64_t pn = c->next_pn++;
    uint32_t pn_len = weir_pn_len(pn, c->has_acked, c->largest_acked);
    uint8_t nonce[12];
    size_t hdr = 1u + c->cfg.remote_cid_len + pn_len, pos = hdr;
    out[0] = (uint8_t)(WEIR_FIRST_SHORT | (c->send_phase ? WEIR_FIRST_KEY_PHASE : 0u) | (pn_len - 1));
    memcpy(out + 1, c->cfg.remote_cid, c->cfg.remote_cid_len);
    weir_pn_write(out + hdr - pn_len, pn, pn_len);
    out[pos++] = type;
    out[pos++] = (uint8_t)len;
    if (len > 0) memcpy(out + pos, body, len);
    pos += len;
    packet_nonce(nonce, pn);
    c->crypto.seal(c->crypto.ctx, c->cfg.send_key, nonce, out, hdr, out + hdr, pos - hdr, out + hdr, out + pos);
    pos += WEIR_TAG;
    c->st.packets_sent++;
    c->st.bytes_sent += pos;
    c->st.header_bytes_sent += pos;
    trace(c, WEIR_TR_SENT, now, pn, pos);
    return pos;
}

size_t weir_emit(weir_conn *c, void *out_v, size_t cap, uint64_t now)
{
    uint8_t *out = (uint8_t *)out_v;
    bool have_data, held, flow_probe, ack_due, must_send, room, ack_eliciting = false;
    size_t pos, limit, n, hdr;
    uint32_t pn_len, size, blocked = 0;
    uint8_t nonce[12];
    uint64_t pn, ref_first;
    uint32_t ref_count = 0, payload = 0, resent = 0, chunks_written = 0, ack_len = 0, pad_len = 0, ping_len = 0;
    bool paced_out = false;
    if (!c) return 0;
    note_call(c, now);
    run_timers(c, now);
    c->room_timer = out && cap >= c->cfg.mtu ? WEIR_NO_TIME : now + WEIR_ROOM_RETRY_US;
    if (conn_over(c) || c->room_timer != WEIR_NO_TIME) return 0;
    if (c->close_pending) {
        /* Only CLOSE goes out now; the third one ends the connection. */
        pos = write_lone(c, out, WEIR_FR_CLOSE, NULL, 0, now);
        c->last_send_time = now;
        if (--c->close_pending == 0) { /* same end state as a peer close */
            c->peer_closed = true;
            fail_live_messages(c);
        }
        return pos;
    }
    have_data = any_ready(c) || c->probe_pending > 0;
    held = any_held(c);
    if (!held) c->flow_probe_at = 0;
    flow_probe = flow_probe_due(c) <= now;
    ack_due = (c->ack_pending && c->ack_timer <= now) || c->flow_due;
    pace_refill(c, now);
    if (c->pmtu_next <= now && c->pmtu_probe_pn == WEIR_NO_TIME && c->has_acked && c->pace_credit > 0 &&
        cap >= c->pmtu_probe_size && sent_make_room(c, now)) {
        /* an mtu probe: PING and padding alone, so its loss costs nothing but itself */
        size_t want;
        pn = c->next_pn;
        pn_len = weir_pn_len(pn, c->has_acked, c->largest_acked);
        hdr = 1u + c->cfg.remote_cid_len + pn_len;
        out[0] = (uint8_t)(WEIR_FIRST_SHORT | (c->send_phase ? WEIR_FIRST_KEY_PHASE : 0u) | (pn_len - 1));
        memcpy(out + 1, c->cfg.remote_cid, c->cfg.remote_cid_len);
        weir_pn_write(out + hdr - pn_len, pn, pn_len);
        pos = hdr;
        out[pos++] = WEIR_FR_PING;
        out[pos++] = 0;
        want = c->pmtu_probe_size - WEIR_TAG - pos;
        pos += write_padding(out + pos, want, &want);
        packet_nonce(nonce, pn);
        c->crypto.seal(c->crypto.ctx, c->cfg.send_key, nonce, out, hdr, out + hdr, pos - hdr, out + hdr, out + pos);
        pos += WEIR_TAG;
        c->next_pn++;
        if (c->inflight_ae == 0) c->waiting_since = now;
        sent_push(c, pn, now, c->ref_head, 0, (uint32_t)pos, PK_INFLIGHT);
        c->sent[(c->sent_tail + c->sent_count - 1) % c->sent_cap].probe = 1;
        c->inflight_ae++;
        c->inflight_bytes += (uint32_t)pos;
        c->sent_bytes += pos;
        c->last_ae_sent = now;
        set_pto_timer(c);
        c->pace_credit -= (int64_t)pos;
        c->pmtu_probe_pn = pn;
        c->pmtu_next = WEIR_NO_TIME; /* until this one is resolved */
        c->last_send_time = now;
        c->st.packets_sent++;
        c->st.mtu_probes++;
        c->st.bytes_sent += pos;
        c->st.ping_bytes_sent += 2;
        c->st.padding_bytes_sent += want;
        c->st.header_bytes_sent += pos - 2 - want;
        trace(c, WEIR_TR_SENT, now, pn, pos);
        return pos;
    }
    if (c->cfg.send_aggregate_us && c->aggregate_until == WEIR_NO_TIME && (any_ready(c) || held))
        c->aggregate_until = now + c->cfg.send_aggregate_us;
    if (have_data && !c->probes_pending && c->pace_credit <= 0) {
        have_data = false; /* data waits for the pacer; acks and probes do not */
        paced_out = true;
    }
    if (have_data && !c->probes_pending && c->aggregate_until != WEIR_NO_TIME && now < c->aggregate_until &&
        !resend_waiting(c)) {
        /* fresh data only: let it pile up for a while and leave together */
        have_data = false;
        paced_out = true;
    }
    if (!have_data && !held && !paced_out && !c->probes_pending) c->round_app_limited = true;
    must_send = c->probes_pending || c->ka_due || c->path_due || c->rotate_ping || flow_probe;
    if (!have_data && !ack_due && !must_send) return 0;
    room = sent_make_room(c, now);
    if (must_send && !room) { /* it needs a record all the same: the oldest packet in flight gives up its own */
        force_lose_oldest(c, now);
        room = sent_make_room(c, now);
    }
    if (c->probes_pending && !have_data) {
        uint32_t ci = probe_candidate(c);
        if (ci != WEIR_NONE) {
            chunk_requeue(c, ci);
            have_data = true;
        }
    }
    if (!room || refs_full(c)) have_data = false;
    size = cap < c->pmtu ? (uint32_t)cap : c->pmtu;
    /* Unanswered more than once: the path may have shrunk, and only the ack of a datagram that fits tells what was
     * lost before it. */
    if (c->probes_pending && c->pto_count > 1) size = c->cfg.mtu;
    limit = size - WEIR_TAG;
    pn = c->next_pn;
    pn_len = weir_pn_len(pn, c->has_acked, c->largest_acked);
    out[0] = (uint8_t)(WEIR_FIRST_SHORT | (c->send_phase ? WEIR_FIRST_KEY_PHASE : 0u) | (pn_len - 1));
    memcpy(out + 1, c->cfg.remote_cid, c->cfg.remote_cid_len);
    pos = 1 + c->cfg.remote_cid_len;
    weir_pn_write(out + pos, pn, pn_len);
    pos += pn_len;

    if (c->ack_pending && c->recvd.n > 0) {
        size_t ack_cap = have_data ? (limit - pos < WEIR_ACK_RESERVE ? limit - pos : WEIR_ACK_RESERVE) : limit - pos;
        uint64_t delay = now > c->largest_recv_time ? now - c->largest_recv_time : 0;
        bool ecn = c->ecn_counts[0] || c->ecn_counts[1] || c->ecn_counts[2];
        n = weir_ack_write(out + pos, ack_cap, c->recvd.r, c->recvd.n, delay, ecn ? c->ecn_counts : NULL);
        if (n > 0) {
            pos += n;
            ack_len = (uint32_t)n;
            c->ack_pending = false;
            c->ack_timer = WEIR_NO_TIME;
            c->ae_unacked = 0;
        }
    }
    /* FLOW rides on every acknowledgement: an advertisement lost with one datagram would
     * otherwise leave the peer holding back on a limit it has long outgrown */
    if ((ack_len > 0 || flow_should_advertise(c)) && limit - pos >= 1 + 1 + 8) {
        uint64_t credit = credit_now(c);
        out[pos++] = WEIR_FR_FLOW;
        n = weir_varint_size(credit);
        out[pos++] = (uint8_t)n;
        pos += weir_varint_write(out + pos, limit - pos, credit);
        ack_len += (uint32_t)(2 + n);
        c->adv_max_data = credit;
        c->flow_due = false;
    }
    /* ahead of the data, which may fill what is left of every datagram there is */
    if ((c->path_due || (c->probes_pending && c->path_pn != WEIR_NO_TIME)) && limit - pos >= 2 + WEIR_PATH_PROOF) {
        out[pos++] = WEIR_FR_PATH_RESPONSE;
        out[pos++] = WEIR_PATH_PROOF;
        memcpy(out + pos, c->path_asked, WEIR_PATH_PROOF);
        pos += WEIR_PATH_PROOF;
        ping_len = 2 + WEIR_PATH_PROOF;
        ack_eliciting = true;
        c->path_due = false;
        c->path_pn = pn;
    }

    ref_first = c->ref_head;
    while (have_data && !refs_full(c)) {
        uint32_t li = pick_lane(c, blocked), ci, first;
        chunk *ch;
        if (li == WEIR_NONE) break;
        ci = lane_next_chunk(c, li, now);
        if (ci == WEIR_NONE) { /* all expired */
            blocked |= 1u << li;
            continue;
        }
        chunk_fit(c, ci, chunk_limit(c, size));
        n = write_chunk_frame(c, out + pos, limit - pos, ci);
        if (n == 0) {
            blocked |= 1u << li;
            continue;
        }
        pos += n;
        ch = &c->chunks[ci];
        queue_remove(c, ci);
        first = ch->fresh > ch->len - ch->part ? ch->fresh - (ch->len - ch->part) : 0; /* of the part, never sent */
        ch->fresh -= first;
        c->unsent_bytes -= first;
        resent += ch->part - first;
        if (!c->msgs[ch->msg].credited && c->msgs[ch->msg].mode >= WEIR_RELIABLE_UNORDERED) take_credit(c, ch->msg);
        ch->state = CH_INFLIGHT;
        c->lanes[li].inflight++;
        ch->last_pn = pn;
        /* on the wire: no longer replaceable */
        if (c->msgs[ch->msg].slot != 0) *slot_ref(c, &c->msgs[ch->msg]) = WEIR_NONE;
        c->refs[c->ref_head % c->ref_cap].chunk = ci;
        c->refs[c->ref_head % c->ref_cap].gen = ch->gen;
        c->ref_head++;
        ref_count++;
        payload += ch->part;
        chunks_written++;
        turn_take(c, OF_WIRE, li, n, blocked); /* any other that was ready had more */
    }
    if (!any_ready(c) && !any_held(c)) c->aggregate_until = WEIR_NO_TIME; /* before that, the rest has waited already */
    if (chunks_written > 0) ack_eliciting = true;
    if (have_data && c->probe_pending > 0 && limit - pos > 3) {
        /* padding fills what is left; alone it goes with a PING so it is acknowledged */
        size_t want = c->probe_pending;
        if (!ack_eliciting && limit - pos > 2 + 3) {
            out[pos++] = WEIR_FR_PING;
            out[pos++] = 0;
            ping_len += 2;
            ack_eliciting = true;
        }
        pos += write_padding(out + pos, limit - pos, &want);
        pad_len = (uint32_t)want;
        c->probe_pending -= (uint32_t)want;
    }
    hdr = 1u + c->cfg.remote_cid_len + pn_len;
    /* a probe needs something to acknowledge; a keepalive only needs the datagram to exist;
     * a key rotation needs one acknowledged packet under the new key */
    if (((c->probes_pending || c->rotate_ping) && !ack_eliciting && limit - pos >= 2) || (c->ka_due && pos == hdr)) {
        out[pos++] = WEIR_FR_PING;
        out[pos++] = 0;
        ping_len += 2;
        ack_eliciting = true;
        if (c->ka_due && !c->probes_pending) c->ka_pn = pn;
    }
    if (flow_probe && !ack_eliciting && limit - pos >= 2) {
        out[pos++] = WEIR_FR_PING;
        out[pos++] = 0;
        ping_len += 2;
        ack_eliciting = true;
        c->flow_probe_at = now + pto_base(c);
    }
    if (ack_eliciting) c->rotate_ping = false;
    if (pos == hdr) return 0;
    c->ka_due = false;
    c->last_send_time = now;
    packet_nonce(nonce, pn);
    c->crypto.seal(c->crypto.ctx, c->cfg.send_key, nonce, out, hdr, out + hdr, pos - hdr, out + hdr, out + pos);
    pos += WEIR_TAG;

    c->next_pn++;
    if (c->cfg.key_update_packets && ++c->key_packets >= c->cfg.key_update_packets && c->has_acked &&
        !c->rotate_pending)
        rotate_send_key(c);
    if (ack_eliciting) {
        if (c->inflight_ae == 0) c->waiting_since = now;
        sent_push(c, pn, now, ref_first, ref_count, (uint32_t)pos, PK_INFLIGHT);
        c->inflight_ae++;
        c->inflight_bytes += (uint32_t)pos;
        c->sent_bytes += pos;
        c->last_ae_sent = now;
        if (c->probes_pending) c->probes_pending--;
        set_pto_timer(c);
        c->round_sent++;
        loss_sent(c, sent_at(c, c->sent_count - 1));
        if (chunks_written > 0 || pad_len > 0) {
            c->pace_credit -= (int64_t)pos;
            budget_spend(c, now, pos);
        }
    } else if (room) {
        sent_push(c, pn, now, c->ref_head, 0, (uint32_t)pos, PK_ACKONLY); /* kept only for an RTT sample */
    }
    c->st.packets_sent++;
    c->st.bytes_sent += pos;
    c->st.payload_bytes_sent += payload - resent;
    c->st.retransmit_bytes_sent += resent;
    c->st.ack_bytes_sent += ack_len;
    c->st.ping_bytes_sent += ping_len;
    c->st.padding_bytes_sent += pad_len;
    c->st.header_bytes_sent += pos - payload - ack_len - ping_len - pad_len;
    trace(c, WEIR_TR_SENT, now, pn, pos);
    return pos;
}

uint64_t weir_next_timeout(const weir_conn *c)
{
    uint64_t t;
    if (!c || conn_over(c)) return WEIR_NO_TIME;
    if (c->room_timer != WEIR_NO_TIME) return c->room_timer;
    if (c->probes_pending || c->close_pending) return 0;
    if ((any_ready(c) || c->probe_pending) && c->inflight_ae < c->sent_cap && !refs_full(c)) {
        t = c->pace_credit > 0 ? 0 : pace_next(c);
        if (c->aggregate_until != WEIR_NO_TIME && !resend_waiting(c)) t = umax(t, c->aggregate_until);
    } else {
        t = WEIR_NO_TIME;
    }
    if (c->ka_due || c->path_due || c->rotate_ping || c->flow_due) return 0;
    t = umin(t, umin(flow_probe_due(c), umin(c->ack_timer, umin(c->loss_timer, c->pto_timer))));
    t = umin(t, umin(ka_timer(c), idle_deadline(c)));
    return t; /* mtu probes ride on traffic: they never wake an idle connection */
}

size_t weir_conn_path_challenge(weir_conn *c, uint8_t *out, const uint8_t *proof, uint64_t now)
{
    return conn_over(c) ? 0 : write_lone(c, out, WEIR_FR_PATH_CHALLENGE, proof, WEIR_PATH_PROOF, now);
}

bool weir_conn_path_answered(const weir_conn *c, const uint8_t *proof)
{
    return memcmp(c->path_answered, proof, WEIR_PATH_PROOF) == 0;
}

/* What is in flight went to where the peer no longer is. It goes again without the wait that had grown since. */
void weir_conn_path_moved(weir_conn *c)
{
    c->pto_count = 0;
    set_pto_timer(c);
}

/* ---- receive side ---- */

static void deliver(weir_conn *c, uint32_t lane_id, uint32_t mode, uint32_t held)
{
    ev_push(c, WEIR_EV_MESSAGE, lane_id, mode, 0, held);
    c->st.messages_delivered++;
}

static rslot *rslot_at(weir_conn *c, uint32_t lane_id, uint32_t w, uint64_t seq)
{
    return &c->rslots[((size_t)lane_id * 2 + w) * c->rwin + (size_t)(seq % c->rwin)];
}

static void advance_window(weir_conn *c, uint32_t lane_id, uint32_t w, uint32_t mode)
{
    lane *l = &c->lanes[lane_id];
    for (;;) {
        rslot *s = rslot_at(c, lane_id, w, l->rwin_base[w]);
        if (mode == WEIR_RELIABLE_ORDERED && s->state == RS_COMPLETE) {
            deliver(c, lane_id, mode, s->extent);
            s->state = RS_DELIVERED;
        }
        if (s->state != RS_DELIVERED) return;
        s->state = RS_EMPTY;
        l->rwin_base[w]++;
    }
}

/* Merges [lo, hi) into the slot's received ranges. -1 when it would need more ranges
 * than the slot holds (the fragment then waits for a resend that fills a hole). */
static int range_add(rslot *s, uint32_t lo, uint32_t hi)
{
    uint32_t i = 0, j, k;
    while (i < s->nranges && s->rng[i][1] < lo) i++;
    j = i;
    while (j < s->nranges && s->rng[j][0] <= hi) j++;
    if (i == j) { /* touches nothing: a new range at i */
        if (s->nranges == WEIR_RANGES_MAX) return -1;
        for (k = s->nranges; k > i; k--) {
            s->rng[k][0] = s->rng[k - 1][0];
            s->rng[k][1] = s->rng[k - 1][1];
        }
        s->rng[i][0] = lo;
        s->rng[i][1] = hi;
        s->nranges++;
        return 0;
    }
    if (s->rng[i][0] < lo) lo = s->rng[i][0];
    if (s->rng[j - 1][1] > hi) hi = s->rng[j - 1][1];
    s->rng[i][0] = lo;
    s->rng[i][1] = hi;
    for (k = i + 1; j < s->nranges; k++, j++) {
        s->rng[k][0] = s->rng[j][0];
        s->rng[k][1] = s->rng[j][1];
    }
    s->nranges = k;
    return 0;
}

/* 0 ok, -1 malformed, -2 out of resources (packet must not be acknowledged) */
static int handle_msg(weir_conn *c, uint8_t type, const uint8_t *body, size_t len)
{
    bool reliable = (type & WEIR_FR_MSG_RELIABLE) != 0;
    bool ordered = (type & WEIR_FR_MSG_ORDERED) != 0;
    bool frag = (type & WEIR_FR_MSG_FRAGMENT) != 0;
    uint32_t mode = (reliable ? 2u : 0u) + (ordered ? 1u : 0u);
    uint64_t lane_id, seq = 0, total = 0, offset = 0;
    size_t n;
    uint32_t held, w;
    lane *l;
    rslot *s;
    if (frag && !reliable) return -1;
    if ((n = weir_varint_read(body, len, &lane_id)) == 0) return -1;
    body += n;
    len -= n;
    if (lane_id >= c->cfg.lane_count) return -1;
    l = &c->lanes[lane_id];
    if (mode != WEIR_UNRELIABLE) {
        if ((n = weir_varint_read(body, len, &seq)) == 0) return -1;
        body += n;
        len -= n;
    }
    if (frag) {
        if ((n = weir_varint_read(body, len, &total)) == 0) return -1;
        body += n;
        len -= n;
        if ((n = weir_varint_read(body, len, &offset)) == 0) return -1;
        body += n;
        len -= n;
        /* a message is at most WEIR_MAX_FRAGMENTS datagrams of the agreed size */
        if (len == 0 || total > (uint64_t)WEIR_MAX_FRAGMENTS * max_accept(c) || offset >= total || len > total - offset)
            return -1;
    }
    if (len > UINT32_MAX) return -1;

    if (mode == WEIR_UNRELIABLE || mode == WEIR_UNRELIABLE_SEQUENCED) {
        if (mode == WEIR_UNRELIABLE_SEQUENCED) {
            if (l->has_useq && seq <= l->last_useq) return 0;
            l->has_useq = true;
            l->last_useq = seq;
        }
        if ((held = take_room(c, &c->incoming, (uint32_t)len)) == WEIR_NONE) return -2;
        memcpy(ring_at(&c->incoming, held), body, len);
        deliver(c, (uint32_t)lane_id, mode, held);
        return 0;
    }

    w = mode == WEIR_RELIABLE_ORDERED ? 1 : 0;
    if (seq < l->rwin_base[w]) return 0;
    if (seq >= l->rwin_base[w] + c->rwin) return -2;
    s = rslot_at(c, (uint32_t)lane_id, w, seq);
    if (s->state == RS_COMPLETE || s->state == RS_DELIVERED) return 0;
    if (!frag) {
        if (s->state != RS_EMPTY) {
            /* the whole message after fragments of it: it may have been re-cut either way */
            total = s->len;
            offset = 0;
            if (len != total) return -1;
        } else {
            if ((held = take_room(c, &c->incoming, (uint32_t)len)) == WEIR_NONE) return -2;
            memcpy(ring_at(&c->incoming, held), body, len);
            s->extent = held;
            s->len = (uint32_t)len;
            s->nranges = 1;
            s->rng[0][0] = 0;
            s->rng[0][1] = (uint32_t)len;
            goto complete;
        }
    }
    if (s->state == RS_EMPTY) {
        /* the whole message is reserved now, as the sender charged it */
        if ((held = take_room(c, &c->incoming, (uint32_t)total)) == WEIR_NONE) return -2;
        s->extent = held;
        s->len = (uint32_t)total;
        s->nranges = 0;
        s->state = RS_PARTIAL;
    } else if (s->len != total) {
        return -1;
    }
    if (range_add(s, (uint32_t)offset, (uint32_t)(offset + len)) < 0) return -2; /* too torn up: later */
    memcpy(ring_at(&c->incoming, s->extent) + offset, body, len);
    if (!(s->nranges == 1 && s->rng[0][0] == 0 && s->rng[0][1] == s->len)) return 0;
complete:
    if (mode == WEIR_RELIABLE_UNORDERED) {
        deliver(c, (uint32_t)lane_id, mode, s->extent);
        s->state = RS_DELIVERED;
    } else {
        s->state = RS_COMPLETE;
    }
    advance_window(c, (uint32_t)lane_id, w, mode);
    return 0;
}

int weir_recv(weir_conn *c, const void *datagram, size_t len, uint64_t now)
{
    return weir_recv_ecn(c, datagram, len, now, WEIR_ECN_NONE);
}

int weir_recv_ecn(weir_conn *c, const void *datagram, size_t len, uint64_t now, uint32_t ecn)
{
    const uint8_t *in = (const uint8_t *)datagram;
    const uint8_t *p, *end;
    uint8_t first, nonce[12];
    uint32_t pn_len, i;
    uint64_t pn;
    size_t hdr;
    bool ack_eliciting = false, ack_seen = false, closing = false, rebound = false;
    if (!c || !datagram) return WEIR_E_INVALID;
    c->st.bytes_received += len;
    if (len < 1 || len > max_accept(c) || conn_over(c)) goto drop;
    note_call(c, now);
    first = in[0];
    if ((first & WEIR_FIRST_SHORT_MASK) != WEIR_FIRST_SHORT) goto drop;
    pn_len = (first & WEIR_FIRST_PN_MASK) + 1;
    hdr = 1u + c->cfg.local_cid_len + pn_len;
    if (len < hdr + WEIR_TAG) goto drop;
    if (memcmp(in + 1, c->cfg.local_cid, c->cfg.local_cid_len) != 0) goto drop;
    pn = weir_pn_decode(c->has_recv_pn, c->largest_recv_pn, weir_pn_read(in + 1 + c->cfg.local_cid_len, pn_len),
                        pn_len);
    if (pn < c->recvd.floor || weir_rangeset_contains(&c->recvd, pn)) goto duplicate;
    for (i = 0; i < c->refused_n; i++)
        if (c->refused_pn[i] == pn) goto duplicate;
    packet_nonce(nonce, pn);
    if (open_packet(c, (first & WEIR_FIRST_KEY_PHASE) ? 1u : 0u, pn, nonce, in, hdr, len - hdr - WEIR_TAG,
                    in + len - WEIR_TAG, c->scratch) != 0)
        goto drop;
    p = c->scratch;
    end = c->scratch + (len - hdr - WEIR_TAG);

    while (p < end) {
        uint8_t type = *p++;
        uint64_t flen;
        size_t n = weir_varint_read(p, (size_t)(end - p), &flen);
        if (n == 0) goto drop;
        p += n;
        if (flen > (uint64_t)(end - p)) goto drop;
        if (type == WEIR_FR_PADDING) {
        } else if (type == WEIR_FR_PING) {
            ack_eliciting = true;
        } else if (type == WEIR_FR_ACK) {
            if (!ack_seen && process_ack(c, p, (size_t)flen, now) != 0) goto drop;
            ack_seen = true; /* one ACK frame per packet is used; more are skipped */
        } else if (type == WEIR_FR_CLOSE) {
            closing = true;
        } else if (type == WEIR_FR_FLOW) {
            uint64_t v;
            if (weir_varint_read(p, (size_t)flen, &v) == 0) goto drop;
            if (v > c->peer_max_data) c->peer_max_data = v;
        } else if (type == WEIR_FR_PATH_CHALLENGE) {
            if (flen != WEIR_PATH_PROOF) goto drop;
            /* the server asks after each datagram from there, until it has the answer */
            if (memcmp(c->path_asked, p, WEIR_PATH_PROOF) != 0) rebound = true;
            memcpy(c->path_asked, p, WEIR_PATH_PROOF);
            c->path_due = true;
        } else if (type == WEIR_FR_PATH_RESPONSE) {
            if (flen != WEIR_PATH_PROOF) goto drop;
            memcpy(c->path_answered, p, WEIR_PATH_PROOF);
            ack_eliciting = true;
        } else if ((type & WEIR_FR_MSG_MASK) == WEIR_FR_MSG) {
            int r = handle_msg(c, type, p, (size_t)flen);
            if (r == -1) goto drop;
            if (r == -2) goto refuse;
            ack_eliciting = true;
        } else {
            ack_eliciting = true; /* unknown frame: skipped, still acknowledged */
        }
        p += flen;
    }

    weir_rangeset_insert(&c->recvd, pn);
    if (!c->has_recv_pn || pn > c->largest_recv_pn) {
        bool in_order = c->has_recv_pn && pn == c->largest_recv_pn + 1;
        c->has_recv_pn = true;
        c->largest_recv_pn = pn;
        c->largest_recv_time = now;
        if (ack_eliciting && !in_order && c->st.packets_received > 0) c->ack_timer = now;
    } else if (ack_eliciting) {
        c->ack_timer = now; /* reordered: tell the peer right away */
    }
    if (ack_eliciting) {
        c->ack_pending = true;
        c->ae_unacked++;
        if (c->ae_unacked >= 2) c->ack_timer = now;
        else if (c->ack_timer == WEIR_NO_TIME) c->ack_timer = now + c->cfg.max_ack_delay_us;
    }
    c->last_recv_time = now;
    c->st.packets_received++;
    if (ecn == WEIR_ECN_ECT0) c->ecn_counts[0]++;
    else if (ecn == WEIR_ECN_ECT1) c->ecn_counts[1]++;
    else if (ecn == WEIR_ECN_CE) {
        c->ecn_counts[2]++;
        c->st.packets_ce++;
        c->ack_timer = now; /* congestion news travels at once */
    }
    trace(c, WEIR_TR_RECEIVED, now, pn, len);
    if (rebound) ka_rebound(c);
    if (closing) {
        c->peer_closed = true;
        c->close_pending = 0;
        c->loss_timer = c->pto_timer = WEIR_NO_TIME;
        c->probes_pending = 0;
        fail_live_messages(c);
        ev_push(c, WEIR_EV_CLOSED, 0, 0, 0, WEIR_NONE);
    }
    return WEIR_OK;
refuse:
    /* Remembered so a duplicate does not deliver its unreliable messages twice. */
    c->refused_pn[c->refused_next] = pn;
    c->refused_next = (c->refused_next + 1) % WEIR_REFUSED_PNS;
    if (c->refused_n < WEIR_REFUSED_PNS) c->refused_n++;
    c->last_recv_time = now;
    c->st.packets_refused++;
    trace(c, WEIR_TR_DROPPED, now, len, 2);
    return WEIR_E_NOSPACE;
duplicate:
    c->st.packets_dropped++;
    trace(c, WEIR_TR_DROPPED, now, len, 1);
    return WEIR_E_DROPPED;
drop:
    c->st.packets_dropped++;
    trace(c, WEIR_TR_DROPPED, now, len, 0);
    return WEIR_E_DROPPED;
}

/* ---- weir_poll ---- */

size_t weir_poll(weir_conn *c, weir_event *out, size_t cap)
{
    uint32_t i, next;
    size_t n = 0;
    if (!c) return 0;
    for (i = c->incoming.oldest; i != WEIR_NONE; i = next) {
        next = c->incoming.extents[i].next;
        if (c->incoming.extents[i].handed) ring_give(&c->incoming, i);
    }
    c->freed_data = c->handed_data;
    /* The application holds none now, so messages can move. What the peer may still send has to fit in
     * one piece, or the message that others wait for could stay out, and they would never leave: gaps
     * get no more than half of what is not promised. */
    if (ring_gaps(&c->incoming) > c->incoming.cap / 16) ring_close_up(&c->incoming);
    /* room freed for a peer that has been sending: tell it without waiting for its next packet */
    if (!conn_over(c) && c->freed_data > 0 && flow_should_advertise(c)) c->flow_due = true;
    while (n < cap && c->ev_tail < c->ev_head) {
        uint32_t slot = (uint32_t)(c->ev_tail % c->ev_cap);
        out[n] = c->ev[slot];
        if (out[n].type == WEIR_EV_MESSAGE) {
            extent *held = &c->incoming.extents[c->ev_extent[slot]];
            held->handed = true;
            out[n].offset = held->off;
            if (out[n].mode >= WEIR_RELIABLE_UNORDERED) c->handed_data += held->len;
        }
        c->ev_tail++;
        n++;
    }
    return n;
}

size_t weir_event_capacity(const weir_conn *c) { return c ? c->ev_cap : 0; }

const uint8_t *weir_recv_base(const weir_conn *c) { return c ? c->incoming.buf : NULL; }

void weir_stats_get(const weir_conn *c, weir_stats *out)
{
    if (!c || !out) return;
    *out = c->st;
    out->smoothed_rtt_us = c->srtt;
    out->rtt_var_us = c->rttvar;
    out->min_rtt_us = c->min_rtt == WEIR_NO_TIME ? 0 : c->min_rtt;
    out->latest_rtt_us = c->latest_rtt;
    out->queued_bytes = c->outgoing.used;
    out->keepalive_interval_us = (uint32_t)c->ka_interval;
    out->mtu_in_use = c->pmtu;
}

