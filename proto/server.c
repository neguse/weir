/* Server side: stateless handshake (cookies carry everything the server needs between
 * CHALLENGE and RESPONSE), and a fixed pool of connections looked up by connection id. Whoever
 * sends a datagram can put any source address on it. So a connection sends to the address where
 * the client answered the CHALLENGE, and any other gets small answers, one for each datagram. */
#include "weir_internal.h"

#define ALIGN16(x) (((x) + (size_t)15) & ~(size_t)15)
#define WEIR_RATE_BUCKETS 64

enum { SL_FREE = 0, SL_ACTIVE = 1, SL_DONE = 2 };

/* A token that has made a connection. However many it made, it takes one entry: a client that comes and goes does not
 * crowd out the others. */
typedef struct token_use {
    uint64_t tag;
    uint64_t client_id;
    uint64_t cookie; /* the number of the cookie that made the last connection */
    uint64_t until;  /* the token is good until then, even past its expire_s */
    bool revoked;    /* it is not any more, even before its expire_s */
    uint8_t secret[WEIR_SECRET_SIZE]; /* of the client that made the first connection */
} token_use;

typedef struct slot {
    weir_conn *conn;
    token_use *token; /* the one that made the connection */
    uint64_t client_id;
    uint32_t gen;
    uint32_t reason;
    uint8_t state;
    uint8_t addr_len;
    uint8_t addr[WEIR_ADDR_MAX];
    uint8_t user[WEIR_USER_DATA];
} slot;

/* Tells a client that another connection has taken the place of its own. It is made when that happens and outlives the
 * connection, which the application may release, with all that it has set on it, before this goes out. */
typedef struct farewell {
    uint32_t client;
    uint8_t left; /* how many times it is still to go out */
    uint8_t len;
    uint8_t addr_len;
    uint8_t addr[WEIR_ADDR_MAX];
    uint8_t datagram[1 + 4 + 2 + 16]; /* first byte | packet number | CLOSE | tag */
} farewell;

typedef struct bucket {
    uint64_t key;
    uint64_t window;
    uint32_t count;
} bucket;

struct weir_server {
    weir_server_config cfg;
    uint8_t cookie_key[32];
    uint8_t drbg_key[32];
    uint64_t drbg_ctr;
    uint64_t cookie_seq;
    uint64_t challenge_seq;
    uint64_t accept_seq;
    slot *slots;
    uint8_t *conn_base;
    size_t conn_size;
    uint32_t cursor;
    uint32_t gen_counter;
    token_use *tokens;
    bucket rate[WEIR_RATE_BUCKETS];
    weir_server_event *events;
    uint32_t ev_cap;
    uint64_t ev_head;
    uint64_t ev_tail;
    farewell *farewells; /* max_clients of them */
    uint64_t fw_head;
    uint64_t fw_tail;
    uint64_t fw_at; /* the next one waits until then */
};

void weir_server_config_default(weir_server_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    weir_config_default(&cfg->conn);
    cfg->max_clients = 64;
    cfg->handshake_timeout_us = 10000000;
    cfg->return_window_s = 300;
    cfg->requests_per_second = 10;
}

static void conn_template(const weir_server_config *cfg, weir_config *out)
{
    *out = cfg->conn;
    out->local_cid_len = WEIR_CID_MAX; /* slot and generation */
    out->remote_cid_len = 0;           /* a client has one connection */
}

/* How many tokens to remember, those of the connections that are there among them. A RESPONSE seen on the wire can come
 * again for handshake_timeout_us, so it has to be more than connect in that time. */
static uint32_t token_cap(const weir_server_config *cfg) { return cfg->max_clients > 64 ? cfg->max_clients * 4 : 256; }

size_t weir_server_size(const weir_server_config *cfg)
{
    weir_config cc;
    size_t n, o;
    if (!cfg || cfg->max_clients == 0 || cfg->max_clients > (1u << 20) || cfg->handshake_timeout_us == 0) return 0;
    conn_template(cfg, &cc);
    n = weir_conn_size(&cc);
    if (n == 0) return 0;
    o = ALIGN16(sizeof(struct weir_server));
    o += ALIGN16(sizeof(slot) * cfg->max_clients);
    o += ALIGN16(sizeof(weir_server_event) * cfg->max_clients * 4);
    o += ALIGN16(sizeof(token_use) * token_cap(cfg));
    o += ALIGN16(sizeof(farewell) * cfg->max_clients);
    o += ALIGN16(n) * cfg->max_clients;
    return o;
}

/* ChaCha20 keystream from the seed: deterministic, unpredictable without the seed. */
static void server_random(weir_server *sv, uint8_t *out, size_t n)
{
    uint8_t nonce[12];
    memset(out, 0, n);
    weir_hs_nonce(nonce, 0xffffffffu, sv->drbg_ctr++);
    weir_chacha20_xor(sv->drbg_key, nonce, 0, out, n, out);
}

weir_server *weir_server_init(void *mem, size_t mem_len, const weir_server_config *cfg, const uint8_t *seed,
                              uint64_t now_us)
{
    weir_server *sv;
    weir_config cc;
    size_t need = weir_server_size(cfg), o;
    uint8_t start[16];
    (void)now_us;
    if (!mem || need == 0 || mem_len < need || !seed) return NULL;
    if (((uintptr_t)mem & 15u) != 0) return NULL;
    memset(mem, 0, need);
    sv = (weir_server *)mem;
    sv->cfg = *cfg;
    memcpy(sv->drbg_key, seed, 32);
    server_random(sv, sv->cookie_key, 32);
    /* These make the nonces, and a client that asks before a restart and after it gets both answers under one key. */
    server_random(sv, start, sizeof start);
    sv->challenge_seq = weir_ld64(start);
    sv->accept_seq = weir_ld64(start + 8);
    o = ALIGN16(sizeof(struct weir_server));
    sv->slots = (slot *)((uint8_t *)mem + o);
    o += ALIGN16(sizeof(slot) * cfg->max_clients);
    sv->events = (weir_server_event *)((uint8_t *)mem + o);
    sv->ev_cap = cfg->max_clients * 4;
    o += ALIGN16(sizeof(weir_server_event) * sv->ev_cap);
    sv->tokens = (token_use *)((uint8_t *)mem + o);
    o += ALIGN16(sizeof(token_use) * token_cap(cfg));
    sv->farewells = (farewell *)((uint8_t *)mem + o);
    o += ALIGN16(sizeof(farewell) * cfg->max_clients);
    sv->conn_base = (uint8_t *)mem + o;
    conn_template(cfg, &cc);
    sv->conn_size = ALIGN16(weir_conn_size(&cc));
    return sv;
}

static void push_event(weir_server *sv, uint32_t type, uint32_t client, uint64_t client_id, uint32_t reason)
{
    weir_server_event *e;
    if (sv->ev_head - sv->ev_tail >= sv->ev_cap) sv->ev_tail++; /* the application stopped polling */
    e = &sv->events[sv->ev_head % sv->ev_cap];
    e->type = type;
    e->client = client;
    e->client_id = client_id;
    e->reason = reason;
    e->reserved = 0;
    sv->ev_head++;
}

static uint64_t addr_hash(const uint8_t *addr, size_t len)
{
    uint64_t h = 1469598103934665603ull;
    size_t i;
    for (i = 0; i < len; i++) h = (h ^ addr[i]) * 1099511628211ull;
    return h ^ len;
}

static bool rate_allow(weir_server *sv, const uint8_t *addr, size_t addr_len, uint64_t now)
{
    uint64_t key = addr_hash(addr, addr_len) | 1u;
    bucket *b = &sv->rate[key % WEIR_RATE_BUCKETS];
    uint64_t window = now / 1000000;
    if (b->key != key || b->window != window) {
        b->key = key;
        b->window = window;
        b->count = 0;
    }
    return ++b->count <= sv->cfg.requests_per_second;
}

/* NULL for a token that has made no connection, or whose entry another one has taken since. */
static token_use *find_token(const weir_server *sv, uint64_t tag)
{
    uint32_t i, n = token_cap(&sv->cfg);
    for (i = 0; i < n; i++)
        if (sv->tokens[i].tag == tag) return &sv->tokens[i];
    return NULL;
}

/* The one whose connection ended first makes room. There are more entries than connections, so there is one. */
static token_use *oldest_token(const weir_server *sv)
{
    token_use *use = sv->tokens;
    uint32_t i, n = token_cap(&sv->cfg);
    for (i = 1; i < n; i++)
        if (sv->tokens[i].until < use->until) use = &sv->tokens[i];
    return use;
}

static uint32_t find_client(const weir_server *sv, uint64_t client_id, uint8_t state)
{
    uint32_t i;
    for (i = 0; i < sv->cfg.max_clients; i++)
        if (sv->slots[i].state == state && sv->slots[i].client_id == client_id) return i;
    return WEIR_NONE;
}

static void slot_cid(const slot *sl, uint32_t index, uint8_t *cid)
{
    weir_st32(cid, index);
    weir_st32(cid + 4, sl->gen);
}

static size_t write_accept(weir_server *sv, uint8_t *out, size_t cap, const uint8_t *s2c, uint32_t status,
                           uint32_t client)
{
    uint8_t body[WEIR_ACCEPT_BODY], nonce[12];
    size_t n = WEIR_HS_HEADER + sizeof body + 16;
    if (cap < n) return 0;
    memset(body, 0, sizeof body);
    body[0] = (uint8_t)status;
    weir_st32(body + 1, sv->cfg.version);
    if (status == 0) {
        slot *sl = &sv->slots[client];
        slot_cid(sl, client, body + 5);
        weir_st32(body + 5 + WEIR_CID_MAX, weir_conn_own_credit(sl->conn));
    }
    out[0] = WEIR_HS_ACCEPT;
    weir_st32(out + 1, sv->cfg.version);
    weir_st64(out + 5, sv->accept_seq);
    weir_hs_nonce(nonce, WEIR_NONCE_ACCEPT, sv->accept_seq++);
    weir_crypto_default()->seal(NULL, s2c, nonce, out, WEIR_HS_HEADER, body, sizeof body, out + WEIR_HS_HEADER,
                                out + WEIR_HS_HEADER + sizeof body);
    return n;
}

static void finish_slot(weir_server *sv, uint32_t i, uint32_t reason, uint64_t now)
{
    slot *sl = &sv->slots[i];
    if (sl->state != SL_ACTIVE) return;
    sl->state = SL_DONE;
    sl->token->until = now + (uint64_t)sv->cfg.return_window_s * 1000000;
    push_event(sv, WEIR_SV_DISCONNECTED, i, sl->client_id, reason);
}

/* Ends a connection in favour of another one of the same client. That client is back, or this is another device and
 * the one before is to hear that it is out. buf is for a datagram. */
static void replace(weir_server *sv, uint32_t i, uint8_t *buf, size_t cap, uint64_t now)
{
    slot *sl = &sv->slots[i];
    farewell f;
    size_t n;
    memset(&f, 0, sizeof f);
    f.client = i;
    f.addr_len = sl->addr_len;
    memcpy(f.addr, sl->addr, sl->addr_len);
    weir_conn_close(sl->conn);
    while ((n = weir_emit(sl->conn, buf, cap, now)) > 0) {
        f.left++;
        f.len = (uint8_t)n;
        memcpy(f.datagram, buf, n);
    }
    if (f.left > 0) {
        sv->farewells[sv->fw_head % sv->cfg.max_clients] = f;
        if (sv->fw_head - sv->fw_tail < sv->cfg.max_clients) sv->fw_head++; /* else it is where the oldest was */
        sv->fw_at = now;
    }
    finish_slot(sv, i, WEIR_DC_REPLACED, now);
}

/* A client that holds the token's key and hears what goes to its address: give it a connection and an ACCEPT, unless
 * another client has connected with the token. A token lives as long as its client stays, and whoever came across it in
 * that time, in a log for one, would take the client's place. A cookie makes one connection, and none once the token
 * has made one with a later cookie: a RESPONSE can come again, from the client or from whoever saw it. cookie is what
 * was sealed in it, but with the connection's keys, not the token's, and body is what else the RESPONSE had sealed. */
static size_t accept_client(weir_server *sv, const uint8_t *cookie, uint64_t number, const uint8_t *body, uint64_t now,
                            uint8_t *reply, size_t cap)
{
    uint64_t client_id = weir_ld64(cookie), tag = weir_ld64(cookie + WEIR_CK_TOKEN);
    token_use *use = find_token(sv, tag);
    const uint8_t *s2c = cookie + WEIR_CK_S2C, *user = cookie + WEIR_CK_USER, *addr = cookie + WEIR_CK_ADDR;
    const uint8_t *secret = body + WEIR_RS_SECRET;
    size_t addr_len = cookie[WEIR_CK_ADDR_LEN];
    uint32_t i = find_client(sv, client_id, SL_ACTIVE), free_slot = WEIR_NONE;
    weir_config cc;
    slot *sl;
    if (use && (use->revoked || !weir_same16(use->secret, secret)))
        return write_accept(sv, reply, cap, s2c, WEIR_DENY_TOKEN, 0);
    if (use && number <= use->cookie) {
        /* our ACCEPT was lost, if this is the cookie that made the connection and that one is still here */
        bool here = number == use->cookie && i != WEIR_NONE && sv->slots[i].token == use;
        return here ? write_accept(sv, reply, cap, s2c, 0, i) : 0;
    }
    if (i != WEIR_NONE) replace(sv, i, reply, cap, now);
    for (i = 0; i < sv->cfg.max_clients; i++)
        if (sv->slots[i].state == SL_FREE) {
            free_slot = i;
            break;
        }
    if (free_slot == WEIR_NONE || sv->ev_head - sv->ev_tail + 2 > sv->ev_cap) {
        /* The slot that it had goes free once the application releases it. The client asks again until then. */
        if (find_client(sv, client_id, SL_DONE) != WEIR_NONE) return 0;
        return write_accept(sv, reply, cap, s2c, WEIR_DENY_FULL, 0);
    }
    if (!use) use = oldest_token(sv);
    *use = (token_use){tag, client_id, number, WEIR_NO_TIME, false, {0}};
    memcpy(use->secret, secret, WEIR_SECRET_SIZE);
    /* Whoever has a token that the client had before is not to take the connection from it. */
    for (i = 0; i < token_cap(&sv->cfg); i++)
        if (sv->tokens[i].client_id == client_id && sv->tokens[i].tag != tag) sv->tokens[i].revoked = true;
    sl = &sv->slots[free_slot];
    memset(sl, 0, sizeof *sl);
    sl->state = SL_ACTIVE;
    sl->gen = ++sv->gen_counter;
    sl->client_id = client_id;
    sl->token = use;
    sl->addr_len = (uint8_t)addr_len;
    memcpy(sl->addr, addr, addr_len);
    memcpy(sl->user, user, WEIR_USER_DATA);
    conn_template(&sv->cfg, &cc);
    slot_cid(sl, free_slot, cc.local_cid);
    memcpy(cc.send_key, s2c, 32);
    memcpy(cc.recv_key, cookie + WEIR_CK_C2S, 32);
    sl->conn = weir_conn_init(sv->conn_base + sv->conn_size * free_slot, sv->conn_size, &cc, now);
    weir_conn_set_peer_credit(sl->conn, weir_ld32(body));
    push_event(sv, WEIR_SV_CONNECTED, free_slot, client_id, 0);
    return write_accept(sv, reply, cap, s2c, 0, free_slot);
}

/* A cookie for the client if it hears what goes to addr, sealed with the key of what this answers. cookie is what to
 * put in it, but for the address. */
static size_t write_challenge(weir_server *sv, uint8_t *out, size_t cap, const uint8_t *key, uint8_t *cookie,
                              const uint8_t *addr, size_t addr_len)
{
    uint8_t nonce[12], *body = out + WEIR_HS_HEADER;
    if (cap < WEIR_HS_HEADER + WEIR_COOKIE_SIZE + 16) return 0;
    cookie[WEIR_CK_ADDR_LEN] = (uint8_t)addr_len;
    memset(cookie + WEIR_CK_ADDR, 0, WEIR_ADDR_MAX);
    memcpy(cookie + WEIR_CK_ADDR, addr, addr_len);
    out[0] = WEIR_HS_CHALLENGE;
    weir_st32(out + 1, sv->cfg.version);
    weir_st64(out + 5, sv->challenge_seq);
    weir_st64(body, sv->cookie_seq);
    weir_hs_nonce(nonce, WEIR_NONCE_COOKIE, sv->cookie_seq++);
    weir_crypto_default()->seal(NULL, sv->cookie_key, nonce, NULL, 0, cookie, WEIR_COOKIE_PLAIN, body + 8,
                                body + 8 + WEIR_COOKIE_PLAIN);
    weir_hs_nonce(nonce, WEIR_NONCE_CHALLENGE, sv->challenge_seq++);
    weir_crypto_default()->seal(NULL, key, nonce, out, WEIR_HS_HEADER, body, WEIR_COOKIE_SIZE, body,
                                body + WEIR_COOKIE_SIZE);
    return WEIR_HS_HEADER + WEIR_COOKIE_SIZE + 16;
}

static size_t handle_request(weir_server *sv, const uint8_t *d, size_t len, const uint8_t *addr, size_t addr_len,
                             uint64_t now, uint64_t wall_s, uint8_t *reply, size_t cap)
{
    const uint8_t *core = d + 5;
    const token_use *use;
    uint8_t plain[WEIR_TOKEN_PRIVATE], cookie[WEIR_COOKIE_PLAIN], key[32];
    uint64_t tag;
    size_t n;
    if (len != WEIR_REQUEST_SIZE || !rate_allow(sv, addr, addr_len, now)) return 0;
    if (weir_token_open(core, sv->cfg.server_key, plain) != 0) return 0;
    tag = weir_ld64(core + WEIR_TOKEN_CORE - 8);
    weir_hs_key(plain + 44, core + WEIR_TOKEN_CORE, NULL, key);
    if (weir_ld32(d + 1) != sv->cfg.version || weir_ld32(plain) != sv->cfg.version)
        return write_accept(sv, reply, cap, key, WEIR_DENY_VERSION, 0);
    use = find_token(sv, tag);
    if (wall_s > weir_ld64(core) && !(use && now <= use->until))
        return write_accept(sv, reply, cap, key, WEIR_DENY_TOKEN, 0);
    memcpy(cookie, plain + 4, 8);
    memcpy(cookie + WEIR_CK_C2S, plain + 12, 64);
    memcpy(cookie + WEIR_CK_USER, plain + 76, WEIR_USER_DATA);
    weir_st64(cookie + WEIR_CK_ISSUED, now);
    weir_st64(cookie + WEIR_CK_TOKEN, tag);
    n = write_challenge(sv, reply, cap, key, cookie, addr, addr_len);
    memset(plain, 0, sizeof plain);
    memset(cookie, 0, sizeof cookie);
    return n;
}

static size_t handle_response(weir_server *sv, const uint8_t *d, size_t len, const uint8_t *addr, size_t addr_len,
                              uint64_t now, uint8_t *reply, size_t cap)
{
    const uint8_t *cookie = d + WEIR_HS_HEADER, *salt = cookie + WEIR_COOKIE_SIZE, *sealed = salt + WEIR_SALT_SIZE;
    uint8_t plain[WEIR_COOKIE_PLAIN], keys[64], nonce[12], body[WEIR_RESPONSE_BODY];
    uint64_t issued;
    if (len != WEIR_RESPONSE_SIZE || weir_ld32(d + 1) != sv->cfg.version) return 0;
    weir_hs_nonce(nonce, WEIR_NONCE_COOKIE, weir_ld64(cookie));
    if (weir_crypto_default()->open(NULL, sv->cookie_key, nonce, NULL, 0, cookie + 8, WEIR_COOKIE_PLAIN,
                                    cookie + 8 + WEIR_COOKIE_PLAIN, plain) != 0)
        return 0;
    issued = weir_ld64(plain + WEIR_CK_ISSUED);
    if (now < issued || now - issued > sv->cfg.handshake_timeout_us) return 0;
    weir_hs_key(plain + WEIR_CK_C2S, salt, cookie, keys);
    weir_hs_key(plain + WEIR_CK_S2C, salt, cookie, keys + 32);
    /* The tag proves that the client holds the token's key. */
    weir_hs_nonce(nonce, WEIR_NONCE_RESPONSE, weir_ld64(d + 5));
    if (weir_crypto_default()->open(NULL, keys, nonce, d, (size_t)(sealed - d), sealed, sizeof body,
                                    sealed + sizeof body, body) != 0)
        return 0;
    /* The client's address has changed since the CHALLENGE, or someone sends its RESPONSE on from elsewhere. It has yet
     * to show that it hears what goes there. The new cookie is good for no longer than the one in the RESPONSE. */
    if (plain[WEIR_CK_ADDR_LEN] != addr_len || memcmp(plain + WEIR_CK_ADDR, addr, addr_len) != 0)
        return rate_allow(sv, addr, addr_len, now)
                   ? write_challenge(sv, reply, cap, keys + 32, plain, addr, addr_len)
                   : 0;
    memcpy(plain + WEIR_CK_C2S, keys, sizeof keys);
    return accept_client(sv, plain, weir_ld64(cookie), body, now, reply, cap);
}

int weir_server_recv(weir_server *sv, const void *datagram, size_t len, const uint8_t *addr, size_t addr_len,
                     uint64_t now_us, uint64_t wall_s, uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
    return weir_server_recv_ecn(sv, datagram, len, addr, addr_len, WEIR_ECN_NONE, now_us, wall_s, reply, reply_cap,
                                reply_len);
}

int weir_server_recv_ecn(weir_server *sv, const void *datagram, size_t len, const uint8_t *addr, size_t addr_len,
                         uint32_t ecn, uint64_t now_us, uint64_t wall_s, uint8_t *reply, size_t reply_cap,
                         size_t *reply_len)
{
    const uint8_t *d = (const uint8_t *)datagram;
    uint32_t index;
    slot *sl;
    int r;
    if (reply_len) *reply_len = 0;
    if (!sv || !datagram || !addr || addr_len == 0 || addr_len > WEIR_ADDR_MAX || !reply || !reply_len ||
        reply_cap < sv->cfg.conn.mtu)
        return WEIR_E_INVALID;
    if (len == 0) return WEIR_E_DROPPED;
    if ((d[0] & WEIR_FIRST_LONG_MASK) == WEIR_FIRST_LONG) {
        if (len < WEIR_HS_HEADER) return WEIR_E_DROPPED;
        if (d[0] == WEIR_HS_REQUEST)
            *reply_len = handle_request(sv, d, len, addr, addr_len, now_us, wall_s, reply, reply_cap);
        else if (d[0] == WEIR_HS_RESPONSE)
            *reply_len = handle_response(sv, d, len, addr, addr_len, now_us, reply, reply_cap);
        return WEIR_OK;
    }
    if ((d[0] & WEIR_FIRST_SHORT_MASK) != WEIR_FIRST_SHORT || len < 1 + WEIR_CID_MAX) return WEIR_E_DROPPED;
    index = weir_ld32(d + 1);
    if (index >= sv->cfg.max_clients) return WEIR_E_DROPPED;
    sl = &sv->slots[index];
    if (sl->state != SL_ACTIVE || sl->gen != weir_ld32(d + 5)) return WEIR_E_DROPPED;
    r = weir_recv_ecn(sl->conn, datagram, len, now_us, ecn);
    if (r == WEIR_E_DROPPED) return r;
    if (sl->addr_len != addr_len || memcmp(sl->addr, addr, addr_len) != 0)
        *reply_len = weir_conn_tell_moved(sl->conn, reply, now_us);
    if (weir_conn_closed(sl->conn)) finish_slot(sv, index, WEIR_DC_CLOSED, now_us);
    return r;
}

size_t weir_server_emit(weir_server *sv, void *out, size_t cap, uint8_t *addr, size_t *addr_len, uint32_t *client,
                        uint64_t now_us)
{
    uint32_t k;
    if (!sv || !addr || !addr_len) return 0;
    if (sv->fw_tail < sv->fw_head) {
        farewell *f = &sv->farewells[sv->fw_tail % sv->cfg.max_clients];
        if (out && cap >= sv->cfg.conn.mtu) {
            if (--f->left == 0) sv->fw_tail++;
            memcpy(out, f->datagram, f->len);
            memcpy(addr, f->addr, f->addr_len);
            *addr_len = f->addr_len;
            if (client) *client = f->client;
            return f->len;
        }
        sv->fw_at = now_us + WEIR_ROOM_RETRY_US;
    }
    for (k = 0; k < sv->cfg.max_clients; k++) {
        uint32_t i = (sv->cursor + k) % sv->cfg.max_clients;
        slot *sl = &sv->slots[i];
        size_t n;
        if (sl->state != SL_ACTIVE) continue;
        n = weir_emit(sl->conn, out, cap, now_us);
        if (weir_conn_closed(sl->conn)) finish_slot(sv, i, sl->reason ? sl->reason : WEIR_DC_TIMEOUT, now_us);
        if (n == 0) continue;
        sv->cursor = i + 1;
        memcpy(addr, sl->addr, sl->addr_len);
        *addr_len = sl->addr_len;
        if (client) *client = i;
        return n;
    }
    return 0;
}

uint64_t weir_server_next_timeout(const weir_server *sv)
{
    uint64_t t = WEIR_NO_TIME;
    uint32_t i;
    if (!sv) return t;
    if (sv->fw_tail < sv->fw_head) t = sv->fw_at;
    for (i = 0; i < sv->cfg.max_clients; i++) {
        const slot *sl = &sv->slots[i];
        if (sl->state != SL_ACTIVE) continue;
        {
            uint64_t u = weir_next_timeout(sl->conn);
            if (u < t) t = u;
        }
    }
    return t;
}

size_t weir_server_poll(weir_server *sv, weir_server_event *out, size_t cap)
{
    size_t n = 0;
    if (!sv || !out) return 0;
    while (n < cap && sv->ev_tail < sv->ev_head) out[n++] = sv->events[sv->ev_tail++ % sv->ev_cap];
    return n;
}

static slot *slot_in_use(const weir_server *sv, uint32_t client)
{
    if (!sv || client >= sv->cfg.max_clients || sv->slots[client].state == SL_FREE) return NULL;
    return &sv->slots[client];
}

weir_conn *weir_server_conn(weir_server *sv, uint32_t client)
{
    slot *sl = slot_in_use(sv, client);
    return sl ? sl->conn : NULL;
}

const uint8_t *weir_server_user_data(const weir_server *sv, uint32_t client)
{
    slot *sl = slot_in_use(sv, client);
    return sl ? sl->user : NULL;
}

uint64_t weir_server_client_id(const weir_server *sv, uint32_t client)
{
    slot *sl = slot_in_use(sv, client);
    return sl ? sl->client_id : 0;
}

const uint8_t *weir_server_client_addr(const weir_server *sv, uint32_t client, size_t *addr_len)
{
    slot *sl = slot_in_use(sv, client);
    if (!sl) return NULL;
    if (addr_len) *addr_len = sl->addr_len;
    return sl->addr;
}

void weir_server_disconnect(weir_server *sv, uint32_t client)
{
    slot *sl = slot_in_use(sv, client);
    if (!sl || sl->state != SL_ACTIVE) return;
    sl->reason = WEIR_DC_LOCAL;
    sl->token->revoked = true;
    weir_conn_close(sl->conn); /* the CLOSE datagrams go out through weir_server_emit */
}

void weir_server_release(weir_server *sv, uint32_t client)
{
    slot *sl = slot_in_use(sv, client);
    if (!sl || sl->state != SL_DONE) return;
    sl->state = SL_FREE;
}

uint32_t weir_server_max_clients(const weir_server *sv) { return sv ? sv->cfg.max_clients : 0; }
