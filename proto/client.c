/* Client side of the handshake: REQUEST until a CHALLENGE, RESPONSE until an ACCEPT, then
 * the connection runs. The connection exists from the start with the token's keys, so the
 * application can queue messages before the server has answered. */
#include "weir_internal.h"

#define ALIGN16(x) (((x) + (size_t)15) & ~(size_t)15)

struct weir_client {
    weir_client_config cfg;
    weir_conn *conn;
    uint8_t token[WEIR_TOKEN_SIZE];
    uint8_t cookie[WEIR_COOKIE_SIZE];
    uint8_t resume[WEIR_TOKEN_SIZE];
    size_t resume_len;
    uint32_t state;
    uint32_t deny_reason;
    uint32_t server_version;
    bool have_cookie;
    uint64_t started;
    uint64_t next_send;
    uint64_t resp_seq;
};

void weir_client_config_default(weir_client_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    weir_config_default(&cfg->conn);
    cfg->handshake_timeout_us = 10000000;
    cfg->retry_interval_us = 250000;
}

static bool conn_config(const weir_client_config *cfg, weir_config *out)
{
    *out = cfg->conn;
    out->local_cid_len = 0;
    out->remote_cid_len = WEIR_CID_MAX; /* assigned by the server at accept */
    return cfg->retry_interval_us > 0 && cfg->handshake_timeout_us > 0;
}

size_t weir_client_size(const weir_client_config *cfg)
{
    weir_config cc;
    size_t n;
    if (!cfg || !conn_config(cfg, &cc)) return 0;
    n = weir_conn_size(&cc);
    return n == 0 ? 0 : ALIGN16(sizeof(struct weir_client)) + n;
}

weir_client *weir_client_init(void *mem, size_t mem_len, const weir_client_config *cfg, const uint8_t *token,
                              size_t token_len, uint64_t now_us)
{
    weir_client *cl;
    weir_config cc;
    size_t need = weir_client_size(cfg), off;
    if (!mem || need == 0 || mem_len < need || !token || token_len != WEIR_TOKEN_SIZE) return NULL;
    if (((uintptr_t)mem & 15u) != 0) return NULL;
    memset(mem, 0, need);
    cl = (weir_client *)mem;
    cl->cfg = *cfg;
    memcpy(cl->token, token, WEIR_TOKEN_SIZE);
    conn_config(cfg, &cc);
    memcpy(cc.send_key, token + WEIR_TOK_C2S, 32);
    memcpy(cc.recv_key, token + WEIR_TOK_S2C, 32);
    off = ALIGN16(sizeof(struct weir_client));
    cl->conn = weir_conn_init((uint8_t *)mem + off, mem_len - off, &cc, now_us);
    if (!cl->conn) return NULL;
    cl->state = WEIR_CLIENT_CONNECTING;
    cl->started = now_us;
    cl->next_send = now_us;
    return cl;
}

static void client_fail(weir_client *cl, uint32_t state, uint32_t reason)
{
    cl->state = state;
    cl->deny_reason = reason;
}

static int handle_challenge(weir_client *cl, const uint8_t *d, size_t len)
{
    uint8_t nonce[12];
    size_t body = WEIR_COOKIE_SIZE;
    if (len != WEIR_HS_HEADER + body + 16) return WEIR_E_DROPPED;
    weir_hs_nonce(nonce, WEIR_NONCE_CHALLENGE, weir_ld64(d + 5));
    if (weir_crypto_default()->open(NULL, cl->token + WEIR_TOK_S2C, nonce, d, WEIR_HS_HEADER, d + WEIR_HS_HEADER, body,
                                    d + WEIR_HS_HEADER + body, cl->cookie) != 0)
        return WEIR_E_DROPPED;
    cl->have_cookie = true;
    cl->next_send = 0; /* answer right away */
    return WEIR_OK;
}

/* ACCEPT body: status u8, server version u32, cid length u8, cid 8, resume token length u16, token. */
static int handle_accept(weir_client *cl, const uint8_t *d, size_t len, uint64_t now)
{
    uint8_t nonce[12], body[WEIR_ACCEPT_BODY];
    size_t blen;
    uint32_t status;
    (void)now;
    if (len < WEIR_HS_HEADER + 16 || len - WEIR_HS_HEADER - 16 > sizeof body) return WEIR_E_DROPPED;
    blen = len - WEIR_HS_HEADER - 16;
    weir_hs_nonce(nonce, WEIR_NONCE_ACCEPT, weir_ld64(d + 5));
    if (weir_crypto_default()->open(NULL, cl->token + WEIR_TOK_S2C, nonce, d, WEIR_HS_HEADER, d + WEIR_HS_HEADER, blen,
                                    d + len - 16, body) != 0)
        return WEIR_E_DROPPED;
    if (blen < 6) return WEIR_E_DROPPED;
    status = body[0];
    cl->server_version = weir_ld32(body + 1);
    if (status != 0) {
        if (cl->state == WEIR_CLIENT_CONNECTING) client_fail(cl, WEIR_CLIENT_DENIED, status);
        return WEIR_OK;
    }
    if (blen != sizeof body || body[5] > WEIR_CID_MAX) return WEIR_E_DROPPED;
    if (cl->state != WEIR_CLIENT_CONNECTING) return WEIR_OK; /* a repeat of one already taken */
    weir_conn_set_remote_cid(cl->conn, body + 6, body[5]);
    cl->resume_len = (size_t)body[14] | ((size_t)body[15] << 8);
    if (cl->resume_len > WEIR_TOKEN_SIZE) cl->resume_len = 0;
    memcpy(cl->resume, body + 16, WEIR_TOKEN_SIZE);
    weir_conn_set_peer_credit(cl->conn, weir_ld32(body + 16 + WEIR_TOKEN_SIZE));
    cl->state = WEIR_CLIENT_CONNECTED;
    return WEIR_OK;
}

int weir_client_recv(weir_client *cl, const void *datagram, size_t len, uint64_t now_us)
{
    const uint8_t *d = (const uint8_t *)datagram;
    if (!cl || !datagram || len == 0) return WEIR_E_INVALID;
    if ((d[0] & WEIR_FIRST_LONG_MASK) == WEIR_FIRST_LONG) {
        /* the version in the header is authenticated with the packet; a server on another
         * version says so in a sealed ACCEPT, so it is not filtered here */
        if (len < WEIR_HS_HEADER) return WEIR_E_DROPPED;
        if (d[0] == WEIR_HS_CHALLENGE) return cl->state == WEIR_CLIENT_CONNECTING ? handle_challenge(cl, d, len) : WEIR_E_DROPPED;
        if (d[0] == WEIR_HS_ACCEPT) return handle_accept(cl, d, len, now_us);
        return WEIR_E_DROPPED;
    }
    return weir_recv(cl->conn, datagram, len, now_us);
}

/* Our receive credit behind the first pos bytes; the tag proves the client holds the token's key. */
static void seal_credit(weir_client *cl, uint8_t *out, size_t pos, uint32_t kind, uint64_t seq)
{
    uint8_t nonce[12], body[WEIR_CREDIT_BODY];
    weir_hs_nonce(nonce, kind, seq);
    weir_st32(body, weir_conn_own_credit(cl->conn));
    weir_crypto_default()->seal(NULL, cl->token + WEIR_TOK_C2S, nonce, out, pos, body, sizeof body, out + pos,
                                out + pos + sizeof body);
}

static size_t write_request(weir_client *cl, uint8_t *out, size_t cap)
{
    if (cap < WEIR_REQUEST_SIZE) return 0;
    memset(out, 0, WEIR_REQUEST_SIZE);
    out[0] = WEIR_HS_REQUEST;
    weir_st32(out + 1, cl->cfg.version);
    out[5] = cl->token[WEIR_TOK_KIND];
    memcpy(out + 6, cl->token + WEIR_TOK_EXPIRE, 8);
    memcpy(out + 14, cl->token + WEIR_TOK_NONCE, 24);
    memcpy(out + 38, cl->token + WEIR_TOK_SEALED, WEIR_TOKEN_SEALED);
    seal_credit(cl, out, WEIR_REQUEST_CREDIT, WEIR_NONCE_REQUEST, 0); /* the same every time it is sent */
    return WEIR_REQUEST_SIZE;
}

static size_t write_response(weir_client *cl, uint8_t *out, size_t cap)
{
    if (cap < WEIR_RESPONSE_SIZE) return 0;
    memset(out, 0, WEIR_RESPONSE_SIZE);
    out[0] = WEIR_HS_RESPONSE;
    weir_st32(out + 1, cl->cfg.version);
    weir_st64(out + 5, cl->resp_seq);
    memcpy(out + WEIR_HS_HEADER, cl->cookie, WEIR_COOKIE_SIZE);
    seal_credit(cl, out, WEIR_HS_HEADER + WEIR_COOKIE_SIZE, WEIR_NONCE_RESPONSE, cl->resp_seq++);
    return WEIR_RESPONSE_SIZE;
}

size_t weir_client_emit(weir_client *cl, void *out, size_t cap, uint64_t now_us)
{
    size_t n;
    if (!cl) return 0;
    if (cl->state == WEIR_CLIENT_CONNECTED) {
        n = weir_emit(cl->conn, out, cap, now_us);
        if (weir_conn_closed(cl->conn)) cl->state = WEIR_CLIENT_CLOSED;
        return n;
    }
    if (cl->state != WEIR_CLIENT_CONNECTING) return 0;
    if (now_us >= cl->started + cl->cfg.handshake_timeout_us) {
        client_fail(cl, WEIR_CLIENT_FAILED, 0);
        return 0;
    }
    if (now_us < cl->next_send) return 0;
    if (!out) cap = 0;
    n = cl->have_cookie ? write_response(cl, (uint8_t *)out, cap) : write_request(cl, (uint8_t *)out, cap);
    cl->next_send = now_us + (n > 0 ? cl->cfg.retry_interval_us : WEIR_ROOM_RETRY_US);
    return n;
}

uint64_t weir_client_next_timeout(const weir_client *cl)
{
    if (!cl) return WEIR_NO_TIME;
    if (cl->state == WEIR_CLIENT_CONNECTED) return weir_next_timeout(cl->conn);
    if (cl->state != WEIR_CLIENT_CONNECTING) return WEIR_NO_TIME;
    return cl->next_send;
}

uint32_t weir_client_state(const weir_client *cl)
{
    if (!cl) return WEIR_CLIENT_FAILED;
    if (cl->state == WEIR_CLIENT_CONNECTED && weir_conn_closed(cl->conn)) return WEIR_CLIENT_CLOSED;
    return cl->state;
}

uint32_t weir_client_deny_reason(const weir_client *cl) { return cl ? cl->deny_reason : 0; }

uint32_t weir_client_server_version(const weir_client *cl) { return cl ? cl->server_version : 0; }

weir_conn *weir_client_conn(weir_client *cl) { return cl ? cl->conn : NULL; }

size_t weir_client_resume_token(const weir_client *cl, uint8_t *out, size_t cap)
{
    if (!cl || !out || cl->resume_len == 0 || cap < cl->resume_len) return 0;
    memcpy(out, cl->resume, cl->resume_len);
    return cl->resume_len;
}

void weir_client_close(weir_client *cl)
{
    if (!cl) return;
    if (cl->state == WEIR_CLIENT_CONNECTED) weir_conn_close(cl->conn);
    else if (cl->state == WEIR_CLIENT_CONNECTING) cl->state = WEIR_CLIENT_CLOSED;
}
